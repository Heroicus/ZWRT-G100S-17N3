// SPDX-License-Identifier: GPL-2.0-only
//! Crash-recoverable generational WAL transactional configuration engine.
//!
//! State machine:
//! `Idle -> Staging -> Precheck -> Journaled (WAL fsync barrier) -> Applied -> Confirmed | RolledBack | Expired`
//!
//! Core guarantees:
//! - Three-class authority enforcement (`Managed` / `Structured` / `External`): declarative writes
//!   to `External` packages or paths are rejected before mutating state.
//! - Durable WAL-before-apply: snapshot, candidate, backups, and `journal.toml` (`Journaled`) are
//!   fsynced (file + parent dir) BEFORE modifying the active configuration or managed target files.
//! - External drift detection: compares live on-disk SHA-256 + mtime + size fingerprints against
//!   the last confirmed `HeadManifest` and returns explicit `TxError::ExternalDrift` instead of
//!   silently clobbering external/second-writer edits.
//! - Verified rollback & crash recovery: `recover_incomplete_tx()` resolves incomplete `Staging`,
//!   `Precheck`, `Journaled`, and `Applied` transactions, verifying snapshot SHA-256 before restore
//!   and verifying active file SHA-256 after restore.

use std::collections::BTreeMap;
use std::fmt;
use std::fs;
use std::path::{Path, PathBuf};
use std::thread;
use std::time::{Duration, Instant};

use zte_sys::json::JsonWriter;
use zte_sys::libc_ffi::realtime_sec;

use crate::authority::{AuthorityRegistry, AuthorityViolation, DiffAuthoritySummary, DomainAuthority};
use crate::diff::{diff_configs, TxGuardHandshake, TxGuardState};
use crate::hash::{sha256_file, sha256_hex, FileFingerprint};
use crate::schema::{fsync_dir, write_file_atomic, ZwrtConfig};
use crate::toml::{parse_toml, serialize_toml, TomlTable, TomlValue};
use crate::validate::{preflight_check, PreflightReport};

pub const DEFAULT_CONFIRM_TIMEOUT_SECS: u64 = 60;
const STATE_FILE_NAME: &str = "tx_state.toml";
const JOURNAL_FILE_NAME: &str = "journal.toml";
const HEAD_MANIFEST_FILE_NAME: &str = "head_manifest.toml";
const SNAPSHOT_FILE_NAME: &str = "snapshot.toml";
const CANDIDATE_FILE_NAME: &str = "candidate.toml";
const BACKUPS_DIR_NAME: &str = "backups";
const DEFAULT_ACTIVE_NAME: &str = "active.toml";

/// Legacy-compatible high-level status exposed to CLI and existing callers.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TxStatus {
    Idle,
    Pending,
    Confirmed,
    RolledBack,
    Expired,
}

impl TxStatus {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Idle => "idle",
            Self::Pending => "pending",
            Self::Confirmed => "confirmed",
            Self::RolledBack => "rolled_back",
            Self::Expired => "expired",
        }
    }

    pub fn from_str_name(s: &str) -> Self {
        match s {
            "pending" => Self::Pending,
            "confirmed" => Self::Confirmed,
            "rolled_back" => Self::RolledBack,
            "expired" => Self::Expired,
            _ => Self::Idle,
        }
    }
}

/// Full crash-recoverable transaction state machine phase recorded in the WAL journal.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TxPhase {
    Idle,
    Staging,
    Precheck,
    Journaled,
    Applied,
    Confirmed,
    RolledBack,
    Expired,
    Aborted,
}

impl TxPhase {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Idle => "idle",
            Self::Staging => "staging",
            Self::Precheck => "precheck",
            Self::Journaled => "journaled",
            Self::Applied => "applied",
            Self::Confirmed => "confirmed",
            Self::RolledBack => "rolled_back",
            Self::Expired => "expired",
            Self::Aborted => "aborted",
        }
    }

    pub fn from_str_name(s: &str) -> Self {
        match s {
            "staging" => Self::Staging,
            "precheck" => Self::Precheck,
            "journaled" => Self::Journaled,
            "applied" => Self::Applied,
            "confirmed" => Self::Confirmed,
            "rolled_back" => Self::RolledBack,
            "expired" => Self::Expired,
            "aborted" => Self::Aborted,
            _ => Self::Idle,
        }
    }

    pub const fn to_tx_status(self) -> TxStatus {
        match self {
            Self::Idle | Self::Staging | Self::Precheck | Self::Aborted => TxStatus::Idle,
            Self::Journaled | Self::Applied => TxStatus::Pending,
            Self::Confirmed => TxStatus::Confirmed,
            Self::RolledBack => TxStatus::RolledBack,
            Self::Expired => TxStatus::Expired,
        }
    }

    pub const fn is_in_flight(self) -> bool {
        matches!(
            self,
            Self::Staging | Self::Precheck | Self::Journaled | Self::Applied
        )
    }
}

/// Category of external on-disk modification detected against recorded baseline fingerprints.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DriftKind {
    Modified,
    Deleted,
    UnexpectedlyCreated,
}

impl DriftKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Modified => "modified",
            Self::Deleted => "deleted",
            Self::UnexpectedlyCreated => "unexpectedly_created",
        }
    }
}

/// Single file whose on-disk content or existence diverged from the committed HEAD baseline.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DriftedFile {
    pub path: String,
    pub kind: DriftKind,
    pub expected_sha256: String,
    pub actual_sha256: String,
    pub expected_size: u64,
    pub actual_size: u64,
    pub expected_mtime_sec: u64,
    pub actual_mtime_sec: u64,
}

impl DriftedFile {
    pub fn write_json(&self, w: &mut JsonWriter) {
        w.begin_obj();
        w.kv_str("path", &self.path);
        w.kv_str("kind", self.kind.as_str());
        w.kv_str("expected_sha256", &self.expected_sha256);
        w.kv_str("actual_sha256", &self.actual_sha256);
        w.kv_u64("expected_size", self.expected_size);
        w.kv_u64("actual_size", self.actual_size);
        w.kv_u64("expected_mtime_sec", self.expected_mtime_sec);
        w.kv_u64("actual_mtime_sec", self.actual_mtime_sec);
        w.end_obj();
    }
}

/// Structured report describing external writer drift across tracked managed files.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DriftReport {
    pub has_drift: bool,
    pub baseline_generation: u64,
    pub drifted_files: Vec<DriftedFile>,
}

impl DriftReport {
    pub fn to_json(&self) -> String {
        let mut w = JsonWriter::with_capacity(512);
        self.write_json(&mut w);
        w.into_string()
    }

    pub fn write_json(&self, w: &mut JsonWriter) {
        w.begin_obj();
        w.kv_bool("has_drift", self.has_drift);
        w.kv_u64("baseline_generation", self.baseline_generation);
        w.kv_u64("drifted_count", self.drifted_files.len() as u64);
        w.key_arr("drifted_files");
        for f in &self.drifted_files {
            f.write_json(w);
        }
        w.end_arr();
        w.end_obj();
    }

    pub fn to_text(&self) -> String {
        if !self.has_drift {
            return format!(
                "NO EXTERNAL DRIFT (baseline_generation={})\n",
                self.baseline_generation
            );
        }
        let mut out = format!(
            "EXTERNAL DRIFT DETECTED (baseline_generation={}, count={})\n",
            self.baseline_generation,
            self.drifted_files.len()
        );
        for d in &self.drifted_files {
            out.push_str(&format!(
                "  [{}] {}: expected={} actual={}\n",
                d.kind.as_str(),
                d.path,
                if d.expected_sha256.is_empty() {
                    "<absent>"
                } else {
                    &d.expected_sha256
                },
                if d.actual_sha256.is_empty() {
                    "<absent>"
                } else {
                    &d.actual_sha256
                }
            ));
        }
        out
    }
}

/// Typed transaction error distinguishing ExternalDrift, AuthorityViolation, preflight rejection,
/// generation conflicts, and WAL integrity failures.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TxError {
    PreflightFailed(PreflightReport),
    AuthorityViolation(AuthorityViolation),
    ExternalDrift(DriftReport),
    TransactionAlreadyPending { tx_id: String, phase: TxPhase },
    StaleGeneration { expected: u64, actual: u64 },
    IntegrityMismatch {
        path: String,
        expected_sha256: String,
        actual_sha256: String,
    },
    InvalidTransition { current_phase: TxPhase, attempted: String },
    Io(String),
}

impl fmt::Display for TxError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::PreflightFailed(r) => {
                write!(f, "preflight validation rejected candidate config:\n{}", r.to_text())
            }
            Self::AuthorityViolation(v) => write!(f, "{v}"),
            Self::ExternalDrift(d) => write!(f, "ExternalDrift: {}", d.to_text().trim_end()),
            Self::TransactionAlreadyPending { tx_id, phase } => write!(
                f,
                "transaction '{}' is already in progress (phase={}; confirm, rollback, or recover first)",
                tx_id,
                phase.as_str()
            ),
            Self::StaleGeneration { expected, actual } => write!(
                f,
                "stale generation fence rejected write: expected generation {expected}, current HEAD is {actual}"
            ),
            Self::IntegrityMismatch {
                path,
                expected_sha256,
                actual_sha256,
            } => write!(
                f,
                "WAL integrity mismatch for '{}': expected sha256={}, actual={}",
                path, expected_sha256, actual_sha256
            ),
            Self::InvalidTransition {
                current_phase,
                attempted,
            } => write!(
                f,
                "invalid transaction transition '{}' from phase '{}'",
                attempted,
                current_phase.as_str()
            ),
            Self::Io(msg) => f.write_str(msg),
        }
    }
}

impl std::error::Error for TxError {}

impl TxError {
    pub const fn code(&self) -> &'static str {
        match self {
            Self::PreflightFailed(_) => "PREFLIGHT_FAILED",
            Self::AuthorityViolation(_) => "AUTHORITY_VIOLATION",
            Self::ExternalDrift(_) => "EXTERNAL_DRIFT",
            Self::TransactionAlreadyPending { .. } => "TX_ALREADY_PENDING",
            Self::StaleGeneration { .. } => "STALE_GENERATION",
            Self::IntegrityMismatch { .. } => "WAL_INTEGRITY_MISMATCH",
            Self::InvalidTransition { .. } => "INVALID_TRANSITION",
            Self::Io(_) => "IO_ERROR",
        }
    }
}

/// Additional managed/structured file to atomically project alongside `config.toml`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ManagedFileWrite {
    pub package_name: String,
    pub target_path: PathBuf,
    pub content: String,
}

/// Options controlling transactional authority checks, drift policy, and multi-file projection.
#[derive(Clone, Debug)]
pub struct TxOptions {
    pub timeout_secs: u64,
    pub expected_generation: Option<u64>,
    pub allow_external_domain: bool,
    pub allow_external_drift: bool,
    pub extra_managed_writes: Vec<ManagedFileWrite>,
    pub registry: AuthorityRegistry,
}

impl Default for TxOptions {
    fn default() -> Self {
        Self {
            timeout_secs: DEFAULT_CONFIRM_TIMEOUT_SECS,
            expected_generation: None,
            allow_external_domain: false,
            allow_external_drift: false,
            extra_managed_writes: Vec::new(),
            registry: AuthorityRegistry::ferro_default(),
        }
    }
}

/// Committed HEAD generation manifest persisted in `state_dir/head_manifest.toml`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct HeadManifest {
    pub generation: u64,
    pub tx_id: String,
    pub confirmed_at_sec: u64,
    pub active_fingerprint: FileFingerprint,
    pub tracked_fingerprints: BTreeMap<String, FileFingerprint>,
}

impl HeadManifest {
    pub fn load(state_dir: &Path) -> Result<Option<Self>, String> {
        let path = state_dir.join(HEAD_MANIFEST_FILE_NAME);
        if !path.exists() {
            return Ok(None);
        }
        let text = fs::read_to_string(&path)
            .map_err(|e| format!("failed to read head manifest '{}': {e}", path.display()))?;
        let root = parse_toml(&text).map_err(|e| e.to_string())?;
        let Some(head) = root.get("head").and_then(|v| v.as_table()) else {
            return Ok(None);
        };
        let active_fingerprint = head
            .get("active")
            .and_then(|v| v.as_table())
            .map(FileFingerprint::from_toml_table)
            .unwrap_or_default();
        let mut tracked_fingerprints = BTreeMap::new();
        if let Some(arr) = head.get("tracked").and_then(|v| v.as_array()) {
            for item in arr {
                if let Some(t) = item.as_table() {
                    let fp = FileFingerprint::from_toml_table(t);
                    if !fp.path.is_empty() {
                        tracked_fingerprints.insert(fp.path.clone(), fp);
                    }
                }
            }
        }
        Ok(Some(Self {
            generation: head
                .get("generation")
                .and_then(|v| v.as_u64())
                .unwrap_or(0),
            tx_id: head
                .get("tx_id")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string(),
            confirmed_at_sec: head
                .get("confirmed_at_sec")
                .and_then(|v| v.as_u64())
                .unwrap_or(0),
            active_fingerprint,
            tracked_fingerprints,
        }))
    }

    pub fn save(&self, state_dir: &Path) -> Result<(), String> {
        let mut head = TomlTable::new();
        head.insert("generation".into(), TomlValue::Int(self.generation as i64));
        head.insert("tx_id".into(), TomlValue::String(self.tx_id.clone()));
        head.insert(
            "confirmed_at_sec".into(),
            TomlValue::Int(self.confirmed_at_sec as i64),
        );
        head.insert(
            "active".into(),
            TomlValue::Table(self.active_fingerprint.to_toml_table()),
        );
        if !self.tracked_fingerprints.is_empty() {
            let arr = self
                .tracked_fingerprints
                .values()
                .map(|fp| TomlValue::Table(fp.to_toml_table()))
                .collect();
            head.insert("tracked".into(), TomlValue::Array(arr));
        }
        let mut root = TomlTable::new();
        root.insert("head".into(), TomlValue::Table(head));
        write_file_atomic(
            &state_dir.join(HEAD_MANIFEST_FILE_NAME),
            &serialize_toml(&root),
        )
    }
}

/// Journal entry for a single projected managed target file.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ManagedTargetRecord {
    pub package_name: String,
    pub authority: DomainAuthority,
    pub target_path: String,
    pub backup_path: String,
    pub existed_before: bool,
    pub baseline_sha256: String,
    pub target_sha256: String,
    pub applied: bool,
}

impl ManagedTargetRecord {
    fn to_toml_table(&self) -> TomlTable {
        let mut t = TomlTable::new();
        t.insert(
            "package_name".into(),
            TomlValue::String(self.package_name.clone()),
        );
        t.insert(
            "authority".into(),
            TomlValue::String(self.authority.as_str().to_string()),
        );
        t.insert(
            "target_path".into(),
            TomlValue::String(self.target_path.clone()),
        );
        t.insert(
            "backup_path".into(),
            TomlValue::String(self.backup_path.clone()),
        );
        t.insert("existed_before".into(), TomlValue::Bool(self.existed_before));
        t.insert(
            "baseline_sha256".into(),
            TomlValue::String(self.baseline_sha256.clone()),
        );
        t.insert(
            "target_sha256".into(),
            TomlValue::String(self.target_sha256.clone()),
        );
        t.insert("applied".into(), TomlValue::Bool(self.applied));
        t
    }

    fn from_toml_table(t: &TomlTable) -> Self {
        Self {
            package_name: t
                .get("package_name")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string(),
            authority: DomainAuthority::from_str_name(
                t.get("authority").and_then(|v| v.as_str()).unwrap_or("external"),
            ),
            target_path: t
                .get("target_path")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string(),
            backup_path: t
                .get("backup_path")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string(),
            existed_before: t
                .get("existed_before")
                .and_then(|v| v.as_bool())
                .unwrap_or(false),
            baseline_sha256: t
                .get("baseline_sha256")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string(),
            target_sha256: t
                .get("target_sha256")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string(),
            applied: t.get("applied").and_then(|v| v.as_bool()).unwrap_or(false),
        }
    }
}

/// Append-only phase transition record inside `TxJournal`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct JournalTransition {
    pub phase: TxPhase,
    pub at_sec: u64,
    pub note: String,
}

impl JournalTransition {
    fn to_toml_table(&self) -> TomlTable {
        let mut t = TomlTable::new();
        t.insert(
            "phase".into(),
            TomlValue::String(self.phase.as_str().to_string()),
        );
        t.insert("at_sec".into(), TomlValue::Int(self.at_sec as i64));
        t.insert("note".into(), TomlValue::String(self.note.clone()));
        t
    }

    fn from_toml_table(t: &TomlTable) -> Self {
        Self {
            phase: TxPhase::from_str_name(
                t.get("phase").and_then(|v| v.as_str()).unwrap_or("idle"),
            ),
            at_sec: t.get("at_sec").and_then(|v| v.as_u64()).unwrap_or(0),
            note: t
                .get("note")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string(),
        }
    }
}

/// Durable Write-Ahead Log (WAL) persisted at `state_dir/journal.toml`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TxJournal {
    pub tx_id: String,
    pub generation: u64,
    pub prev_generation: u64,
    pub phase: TxPhase,
    pub authority_scope: DomainAuthority,
    pub requires_confirm: bool,
    pub started_at_sec: u64,
    pub applied_at_sec: u64,
    pub deadline_sec: u64,
    pub timeout_secs: u64,
    pub finished_at_sec: u64,
    pub active_config_path: String,
    pub active_existed_before: bool,
    pub snapshot_path: String,
    pub candidate_path: String,
    pub snapshot_sha256: String,
    pub candidate_sha256: String,
    pub diff_count: usize,
    pub message: String,
    pub targets: Vec<ManagedTargetRecord>,
    pub history: Vec<JournalTransition>,
}

impl Default for TxJournal {
    fn default() -> Self {
        Self {
            tx_id: String::new(),
            generation: 0,
            prev_generation: 0,
            phase: TxPhase::Idle,
            authority_scope: DomainAuthority::Structured,
            requires_confirm: false,
            started_at_sec: 0,
            applied_at_sec: 0,
            deadline_sec: 0,
            timeout_secs: 0,
            finished_at_sec: 0,
            active_config_path: String::new(),
            active_existed_before: false,
            snapshot_path: String::new(),
            candidate_path: String::new(),
            snapshot_sha256: String::new(),
            candidate_sha256: String::new(),
            diff_count: 0,
            message: "no active transaction".to_string(),
            targets: Vec::new(),
            history: Vec::new(),
        }
    }
}

impl TxJournal {
    pub fn load(state_dir: &Path) -> Result<Option<Self>, String> {
        let path = state_dir.join(JOURNAL_FILE_NAME);
        if !path.exists() {
            return Ok(None);
        }
        let text = fs::read_to_string(&path)
            .map_err(|e| format!("failed to read tx journal '{}': {e}", path.display()))?;
        let root = parse_toml(&text).map_err(|e| e.to_string())?;
        let Some(j) = root.get("journal").and_then(|v| v.as_table()) else {
            return Ok(None);
        };
        let mut targets = Vec::new();
        if let Some(arr) = j.get("targets").and_then(|v| v.as_array()) {
            for item in arr {
                if let Some(t) = item.as_table() {
                    targets.push(ManagedTargetRecord::from_toml_table(t));
                }
            }
        }
        let mut history = Vec::new();
        if let Some(arr) = j.get("history").and_then(|v| v.as_array()) {
            for item in arr {
                if let Some(t) = item.as_table() {
                    history.push(JournalTransition::from_toml_table(t));
                }
            }
        }
        Ok(Some(Self {
            tx_id: j
                .get("tx_id")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string(),
            generation: j.get("generation").and_then(|v| v.as_u64()).unwrap_or(0),
            prev_generation: j
                .get("prev_generation")
                .and_then(|v| v.as_u64())
                .unwrap_or(0),
            phase: TxPhase::from_str_name(
                j.get("phase").and_then(|v| v.as_str()).unwrap_or("idle"),
            ),
            authority_scope: DomainAuthority::from_str_name(
                j.get("authority_scope")
                    .and_then(|v| v.as_str())
                    .unwrap_or("structured"),
            ),
            requires_confirm: j
                .get("requires_confirm")
                .and_then(|v| v.as_bool())
                .unwrap_or(false),
            started_at_sec: j
                .get("started_at_sec")
                .and_then(|v| v.as_u64())
                .unwrap_or(0),
            applied_at_sec: j
                .get("applied_at_sec")
                .and_then(|v| v.as_u64())
                .unwrap_or(0),
            deadline_sec: j.get("deadline_sec").and_then(|v| v.as_u64()).unwrap_or(0),
            timeout_secs: j.get("timeout_secs").and_then(|v| v.as_u64()).unwrap_or(0),
            finished_at_sec: j
                .get("finished_at_sec")
                .and_then(|v| v.as_u64())
                .unwrap_or(0),
            active_config_path: j
                .get("active_config_path")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string(),
            active_existed_before: j
                .get("active_existed_before")
                .and_then(|v| v.as_bool())
                .unwrap_or(true),
            snapshot_path: j
                .get("snapshot_path")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string(),
            candidate_path: j
                .get("candidate_path")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string(),
            snapshot_sha256: j
                .get("snapshot_sha256")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string(),
            candidate_sha256: j
                .get("candidate_sha256")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string(),
            diff_count: j.get("diff_count").and_then(|v| v.as_u64()).unwrap_or(0) as usize,
            message: j
                .get("message")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string(),
            targets,
            history,
        }))
    }

    fn record_phase(&mut self, phase: TxPhase, at_sec: u64, note: impl Into<String>) {
        let note_s = note.into();
        self.phase = phase;
        self.history.push(JournalTransition {
            phase,
            at_sec,
            note: note_s,
        });
    }

    pub fn save(&self, state_dir: &Path) -> Result<(), String> {
        let mut j = TomlTable::new();
        j.insert("tx_id".into(), TomlValue::String(self.tx_id.clone()));
        j.insert("generation".into(), TomlValue::Int(self.generation as i64));
        j.insert(
            "prev_generation".into(),
            TomlValue::Int(self.prev_generation as i64),
        );
        j.insert(
            "phase".into(),
            TomlValue::String(self.phase.as_str().to_string()),
        );
        j.insert(
            "authority_scope".into(),
            TomlValue::String(self.authority_scope.as_str().to_string()),
        );
        j.insert(
            "requires_confirm".into(),
            TomlValue::Bool(self.requires_confirm),
        );
        j.insert(
            "started_at_sec".into(),
            TomlValue::Int(self.started_at_sec as i64),
        );
        j.insert(
            "applied_at_sec".into(),
            TomlValue::Int(self.applied_at_sec as i64),
        );
        j.insert(
            "deadline_sec".into(),
            TomlValue::Int(self.deadline_sec as i64),
        );
        j.insert(
            "timeout_secs".into(),
            TomlValue::Int(self.timeout_secs as i64),
        );
        j.insert(
            "finished_at_sec".into(),
            TomlValue::Int(self.finished_at_sec as i64),
        );
        j.insert(
            "active_config_path".into(),
            TomlValue::String(self.active_config_path.clone()),
        );
        j.insert(
            "active_existed_before".into(),
            TomlValue::Bool(self.active_existed_before),
        );
        j.insert(
            "snapshot_path".into(),
            TomlValue::String(self.snapshot_path.clone()),
        );
        j.insert(
            "candidate_path".into(),
            TomlValue::String(self.candidate_path.clone()),
        );
        j.insert(
            "snapshot_sha256".into(),
            TomlValue::String(self.snapshot_sha256.clone()),
        );
        j.insert(
            "candidate_sha256".into(),
            TomlValue::String(self.candidate_sha256.clone()),
        );
        j.insert("diff_count".into(), TomlValue::Int(self.diff_count as i64));
        j.insert("message".into(), TomlValue::String(self.message.clone()));

        if !self.targets.is_empty() {
            j.insert(
                "targets".into(),
                TomlValue::Array(
                    self.targets
                        .iter()
                        .map(|t| TomlValue::Table(t.to_toml_table()))
                        .collect(),
                ),
            );
        }
        if !self.history.is_empty() {
            j.insert(
                "history".into(),
                TomlValue::Array(
                    self.history
                        .iter()
                        .map(|h| TomlValue::Table(h.to_toml_table()))
                        .collect(),
                ),
            );
        }

        let mut root = TomlTable::new();
        root.insert("journal".into(), TomlValue::Table(j));
        write_file_atomic(&state_dir.join(JOURNAL_FILE_NAME), &serialize_toml(&root))
    }

    pub fn to_transaction_state(&self) -> TransactionState {
        TransactionState {
            tx_id: self.tx_id.clone(),
            status: self.phase.to_tx_status(),
            phase: self.phase,
            generation: self.generation,
            authority_scope: self.authority_scope,
            started_at_sec: self.started_at_sec,
            deadline_sec: self.deadline_sec,
            timeout_secs: self.timeout_secs,
            active_config_path: self.active_config_path.clone(),
            snapshot_path: self.snapshot_path.clone(),
            candidate_path: self.candidate_path.clone(),
            snapshot_sha256: self.snapshot_sha256.clone(),
            candidate_sha256: self.candidate_sha256.clone(),
            diff_count: self.diff_count,
            message: self.message.clone(),
        }
    }
}

/// Public snapshot of the current transaction state (compatible with existing `zwrt-txcfg` callers).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TransactionState {
    pub tx_id: String,
    pub status: TxStatus,
    pub phase: TxPhase,
    pub generation: u64,
    pub authority_scope: DomainAuthority,
    pub started_at_sec: u64,
    pub deadline_sec: u64,
    pub timeout_secs: u64,
    pub active_config_path: String,
    pub snapshot_path: String,
    pub candidate_path: String,
    pub snapshot_sha256: String,
    pub candidate_sha256: String,
    pub diff_count: usize,
    pub message: String,
}

impl Default for TransactionState {
    fn default() -> Self {
        Self {
            tx_id: String::new(),
            status: TxStatus::Idle,
            phase: TxPhase::Idle,
            generation: 0,
            authority_scope: DomainAuthority::Structured,
            started_at_sec: 0,
            deadline_sec: 0,
            timeout_secs: 0,
            active_config_path: String::new(),
            snapshot_path: String::new(),
            candidate_path: String::new(),
            snapshot_sha256: String::new(),
            candidate_sha256: String::new(),
            diff_count: 0,
            message: "no active transaction".to_string(),
        }
    }
}

impl TransactionState {
    pub fn remaining_secs(&self, now_sec: u64) -> u64 {
        if self.status != TxStatus::Pending {
            return 0;
        }
        self.deadline_sec.saturating_sub(now_sec)
    }

    pub fn to_json(&self, now_sec: u64) -> String {
        let mut w = JsonWriter::with_capacity(640);
        w.begin_obj();
        w.kv_str("tx_id", &self.tx_id);
        w.kv_str("status", self.status.as_str());
        w.kv_str("phase", self.phase.as_str());
        w.kv_u64("generation", self.generation);
        w.kv_str("authority_scope", self.authority_scope.as_str());
        w.kv_u64("started_at_sec", self.started_at_sec);
        w.kv_u64("deadline_sec", self.deadline_sec);
        w.kv_u64("timeout_secs", self.timeout_secs);
        w.kv_u64("remaining_secs", self.remaining_secs(now_sec));
        w.kv_str("active_config_path", &self.active_config_path);
        w.kv_str("snapshot_path", &self.snapshot_path);
        w.kv_str("candidate_path", &self.candidate_path);
        w.kv_str("snapshot_sha256", &self.snapshot_sha256);
        w.kv_str("candidate_sha256", &self.candidate_sha256);
        w.kv_u64("diff_count", self.diff_count as u64);
        w.kv_str("message", &self.message);
        w.end_obj();
        w.into_string()
    }

    fn save(&self, state_dir: &Path) -> Result<(), String> {
        let mut t = TomlTable::new();
        t.insert("tx_id".into(), TomlValue::String(self.tx_id.clone()));
        t.insert(
            "status".into(),
            TomlValue::String(self.status.as_str().to_string()),
        );
        t.insert(
            "phase".into(),
            TomlValue::String(self.phase.as_str().to_string()),
        );
        t.insert("generation".into(), TomlValue::Int(self.generation as i64));
        t.insert(
            "authority_scope".into(),
            TomlValue::String(self.authority_scope.as_str().to_string()),
        );
        t.insert(
            "started_at_sec".into(),
            TomlValue::Int(self.started_at_sec as i64),
        );
        t.insert(
            "deadline_sec".into(),
            TomlValue::Int(self.deadline_sec as i64),
        );
        t.insert(
            "timeout_secs".into(),
            TomlValue::Int(self.timeout_secs as i64),
        );
        t.insert(
            "active_config_path".into(),
            TomlValue::String(self.active_config_path.clone()),
        );
        t.insert(
            "snapshot_path".into(),
            TomlValue::String(self.snapshot_path.clone()),
        );
        t.insert(
            "candidate_path".into(),
            TomlValue::String(self.candidate_path.clone()),
        );
        t.insert(
            "snapshot_sha256".into(),
            TomlValue::String(self.snapshot_sha256.clone()),
        );
        t.insert(
            "candidate_sha256".into(),
            TomlValue::String(self.candidate_sha256.clone()),
        );
        t.insert("diff_count".into(), TomlValue::Int(self.diff_count as i64));
        t.insert("message".into(), TomlValue::String(self.message.clone()));

        let mut root = TomlTable::new();
        root.insert("transaction".into(), TomlValue::Table(t));
        write_file_atomic(&state_dir.join(STATE_FILE_NAME), &serialize_toml(&root))
    }

    fn load(state_dir: &Path) -> Result<Self, String> {
        if let Some(journal) = TxJournal::load(state_dir)? {
            return Ok(journal.to_transaction_state());
        }
        let path = state_dir.join(STATE_FILE_NAME);
        if !path.exists() {
            return Ok(Self::default());
        }
        let text = fs::read_to_string(&path)
            .map_err(|e| format!("failed to read tx state '{}': {e}", path.display()))?;
        let root = parse_toml(&text).map_err(|e| e.to_string())?;
        let Some(t) = root.get("transaction").and_then(|v| v.as_table()) else {
            return Ok(Self::default());
        };
        let status = TxStatus::from_str_name(
            t.get("status").and_then(|v| v.as_str()).unwrap_or("idle"),
        );
        let phase = t
            .get("phase")
            .and_then(|v| v.as_str())
            .map(TxPhase::from_str_name)
            .unwrap_or(match status {
                TxStatus::Idle => TxPhase::Idle,
                TxStatus::Pending => TxPhase::Applied,
                TxStatus::Confirmed => TxPhase::Confirmed,
                TxStatus::RolledBack => TxPhase::RolledBack,
                TxStatus::Expired => TxPhase::Expired,
            });
        Ok(Self {
            tx_id: t
                .get("tx_id")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string(),
            status,
            phase,
            generation: t.get("generation").and_then(|v| v.as_u64()).unwrap_or(0),
            authority_scope: DomainAuthority::from_str_name(
                t.get("authority_scope")
                    .and_then(|v| v.as_str())
                    .unwrap_or("structured"),
            ),
            started_at_sec: t
                .get("started_at_sec")
                .and_then(|v| v.as_u64())
                .unwrap_or(0),
            deadline_sec: t.get("deadline_sec").and_then(|v| v.as_u64()).unwrap_or(0),
            timeout_secs: t.get("timeout_secs").and_then(|v| v.as_u64()).unwrap_or(0),
            active_config_path: t
                .get("active_config_path")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string(),
            snapshot_path: t
                .get("snapshot_path")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string(),
            candidate_path: t
                .get("candidate_path")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string(),
            snapshot_sha256: t
                .get("snapshot_sha256")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string(),
            candidate_sha256: t
                .get("candidate_sha256")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string(),
            diff_count: t.get("diff_count").and_then(|v| v.as_u64()).unwrap_or(0) as usize,
            message: t
                .get("message")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string(),
        })
    }
}

/// Outcome category produced by `recover_incomplete_tx()`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RecoveryAction {
    NoOpClean,
    CleanedUnappliedStaging,
    RolledBackFromJournaled,
    RolledBackExpired,
    RolledBackUnconfirmedOnBoot,
    StillPendingValid,
    StillPendingWithExternalDrift,
}

impl RecoveryAction {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::NoOpClean => "noop_clean",
            Self::CleanedUnappliedStaging => "cleaned_unapplied_staging",
            Self::RolledBackFromJournaled => "rolled_back_from_journaled",
            Self::RolledBackExpired => "rolled_back_expired",
            Self::RolledBackUnconfirmedOnBoot => "rolled_back_unconfirmed_on_boot",
            Self::StillPendingValid => "still_pending_valid",
            Self::StillPendingWithExternalDrift => "still_pending_with_external_drift",
        }
    }
}

/// Structured audit report returned by `recover_incomplete_tx()`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RecoveryReport {
    pub action: RecoveryAction,
    pub tx_id: String,
    pub previous_phase: TxPhase,
    pub final_phase: TxPhase,
    pub restored_files: Vec<String>,
    pub verified_sha256: Option<String>,
    pub drift: Option<DriftReport>,
    pub message: String,
}

impl RecoveryReport {
    pub fn to_json(&self) -> String {
        let mut w = JsonWriter::with_capacity(512);
        w.begin_obj();
        w.kv_str("action", self.action.as_str());
        w.kv_str("tx_id", &self.tx_id);
        w.kv_str("previous_phase", self.previous_phase.as_str());
        w.kv_str("final_phase", self.final_phase.as_str());
        w.key_arr("restored_files");
        for p in &self.restored_files {
            w.val_str(p);
        }
        w.end_arr();
        w.kv_opt_str("verified_sha256", self.verified_sha256.as_deref());
        w.key("drift");
        match &self.drift {
            Some(d) => d.write_json(&mut w),
            None => w.val_null(),
        }
        w.kv_str("message", &self.message);
        w.end_obj();
        w.into_string()
    }
}

fn compare_fingerprint(expected: &FileFingerprint, actual: &FileFingerprint) -> Option<DriftedFile> {
    if expected.matches_content(actual) {
        return None;
    }
    let kind = match (expected.exists, actual.exists) {
        (true, false) => DriftKind::Deleted,
        (false, true) => DriftKind::UnexpectedlyCreated,
        _ => DriftKind::Modified,
    };
    Some(DriftedFile {
        path: actual.path.clone(),
        kind,
        expected_sha256: expected.sha256.clone(),
        actual_sha256: actual.sha256.clone(),
        expected_size: expected.size,
        actual_size: actual.size,
        expected_mtime_sec: expected.mtime_sec,
        actual_mtime_sec: actual.mtime_sec,
    })
}

/// Detect whether an external writer modified `active_config_path` or any tracked managed file
/// since the last confirmed HEAD generation in `state_dir`.
pub fn detect_external_drift(
    state_dir: &Path,
    active_config_path: &Path,
    extra_tracked_paths: &[PathBuf],
) -> Result<DriftReport, String> {
    let Some(head) = HeadManifest::load(state_dir)? else {
        return Ok(DriftReport {
            has_drift: false,
            baseline_generation: 0,
            drifted_files: Vec::new(),
        });
    };

    let mut drifted_files = Vec::new();
    let active_str = active_config_path.to_string_lossy().to_string();
    if !head.active_fingerprint.path.is_empty() && head.active_fingerprint.path == active_str {
        let live = FileFingerprint::capture(active_config_path)?;
        if let Some(d) = compare_fingerprint(&head.active_fingerprint, &live) {
            drifted_files.push(d);
        }
    }

    for (tracked_path, expected_fp) in &head.tracked_fingerprints {
        let live = FileFingerprint::capture(Path::new(tracked_path))?;
        if let Some(d) = compare_fingerprint(expected_fp, &live) {
            drifted_files.push(d);
        }
    }

    // Check any caller-requested extra paths already tracked in HEAD
    for p in extra_tracked_paths {
        let ps = p.to_string_lossy().to_string();
        if head.tracked_fingerprints.contains_key(&ps) || head.active_fingerprint.path == ps {
            continue;
        }
        // Not yet in HEAD baseline -> no drift to report yet.
    }

    Ok(DriftReport {
        has_drift: !drifted_files.is_empty(),
        baseline_generation: head.generation,
        drifted_files,
    })
}

/// Explicitly adopt current on-disk managed files into `HeadManifest` after inspecting drift
/// (e.g., when transitioning back from compatibility/manual mode to managed mode).
pub fn adopt_external_drift(
    state_dir: &Path,
    active_config_path: &Path,
    tracked_paths: &[PathBuf],
    now_sec: u64,
) -> Result<HeadManifest, String> {
    fs::create_dir_all(state_dir)
        .map_err(|e| format!("failed to create state dir '{}': {e}", state_dir.display()))?;
    let prev = HeadManifest::load(state_dir)?;
    let next_gen = prev.as_ref().map(|h| h.generation.saturating_add(1)).unwrap_or(1);
    let mut tracked_fingerprints = BTreeMap::new();
    for p in tracked_paths {
        let fp = FileFingerprint::capture(p)?;
        tracked_fingerprints.insert(fp.path.clone(), fp);
    }
    let manifest = HeadManifest {
        generation: next_gen,
        tx_id: format!("adopt-{}-{}", now_sec, std::process::id()),
        confirmed_at_sec: now_sec,
        active_fingerprint: FileFingerprint::capture(active_config_path)?,
        tracked_fingerprints,
    };
    manifest.save(state_dir)?;
    Ok(manifest)
}

/// Query current transaction status inside `state_dir`.
pub fn tx_status(state_dir: &Path) -> Result<TransactionState, String> {
    TransactionState::load(state_dir)
}

/// Read the raw durable WAL journal if present.
pub fn tx_journal(state_dir: &Path) -> Result<Option<TxJournal>, String> {
    TxJournal::load(state_dir)
}

fn persist_journal_and_state(state_dir: &Path, journal: &TxJournal) -> Result<TransactionState, String> {
    journal.save(state_dir)?;
    let state = journal.to_transaction_state();
    state.save(state_dir)?;
    Ok(state)
}

/// Full typed transactional engine entrypoint executing the complete durable state machine:
/// `Staging -> Precheck -> Journaled (WAL fsync barrier) -> Applied`.
pub fn begin_tx_at(
    state_dir: &Path,
    active_config_path: &Path,
    new_cfg: &ZwrtConfig,
    opts: &TxOptions,
    now_sec: u64,
) -> Result<(TransactionState, DiffAuthoritySummary), TxError> {
    fs::create_dir_all(state_dir)
        .map_err(|e| TxError::Io(format!("failed to create state dir '{}': {e}", state_dir.display())))?;

    // Reject concurrent in-flight transaction before touching any state.
    if let Some(existing) = TxJournal::load(state_dir).map_err(TxError::Io)? {
        if existing.phase.is_in_flight() {
            return Err(TxError::TransactionAlreadyPending {
                tx_id: existing.tx_id,
                phase: existing.phase,
            });
        }
    } else {
        let legacy = TransactionState::load(state_dir).map_err(TxError::Io)?;
        if legacy.status == TxStatus::Pending {
            return Err(TxError::TransactionAlreadyPending {
                tx_id: legacy.tx_id,
                phase: legacy.phase,
            });
        }
    }

    // Generation fence check against committed HEAD.
    let head = HeadManifest::load(state_dir).map_err(TxError::Io)?;
    let prev_generation = head.as_ref().map(|h| h.generation).unwrap_or(0);
    if let Some(expected) = opts.expected_generation {
        if expected != prev_generation {
            return Err(TxError::StaleGeneration {
                expected,
                actual: prev_generation,
            });
        }
    }

    // External drift guard (must reject silent overwrite before mutating anything!).
    if !opts.allow_external_drift {
        let extra_paths: Vec<PathBuf> = opts
            .extra_managed_writes
            .iter()
            .map(|w| w.target_path.clone())
            .collect();
        let drift = detect_external_drift(state_dir, active_config_path, &extra_paths)
            .map_err(TxError::Io)?;
        if drift.has_drift {
            return Err(TxError::ExternalDrift(drift));
        }
    }

    // Load baseline config & compute diff + authority classification.
    let active_existed_before = active_config_path.exists();
    let old_cfg = if active_existed_before {
        ZwrtConfig::load_file(active_config_path).map_err(TxError::Io)?
    } else {
        ZwrtConfig::default()
    };
    let diff = diff_configs(&old_cfg, new_cfg);
    let authority_summary = opts
        .registry
        .authorize_diff(&diff, opts.allow_external_domain)
        .map_err(TxError::AuthorityViolation)?;

    // Enforce authority boundary on every additional managed UCI/file write BEFORE staging.
    let mut target_authorities: Vec<DomainAuthority> = Vec::with_capacity(opts.extra_managed_writes.len());
    for extra in &opts.extra_managed_writes {
        let auth = opts
            .registry
            .authorize_uci_write(&extra.package_name)
            .map_err(TxError::AuthorityViolation)?;
        target_authorities.push(auth);
    }

    let timeout = opts.timeout_secs.max(1);
    let generation = prev_generation.saturating_add(1);
    let tx_id = format!("tx-g{}-{}-{}", generation, now_sec, std::process::id());
    let snapshot_path = state_dir.join(SNAPSHOT_FILE_NAME);
    let candidate_path = state_dir.join(CANDIDATE_FILE_NAME);

    let dominant = if target_authorities.iter().any(|a| *a == DomainAuthority::Managed)
        || !authority_summary.managed_paths.is_empty()
    {
        DomainAuthority::Managed
    } else {
        authority_summary.dominant_authority()
    };

    // === Phase 1: STAGING ===
    let mut journal = TxJournal {
        tx_id: tx_id.clone(),
        generation,
        prev_generation,
        phase: TxPhase::Staging,
        authority_scope: dominant,
        requires_confirm: dominant.requires_confirmed_tx() || opts.timeout_secs > 0,
        started_at_sec: now_sec,
        applied_at_sec: 0,
        deadline_sec: now_sec.saturating_add(timeout),
        timeout_secs: timeout,
        finished_at_sec: 0,
        active_config_path: active_config_path.to_string_lossy().to_string(),
        active_existed_before,
        snapshot_path: snapshot_path.to_string_lossy().to_string(),
        candidate_path: candidate_path.to_string_lossy().to_string(),
        snapshot_sha256: String::new(),
        candidate_sha256: String::new(),
        diff_count: diff.len(),
        message: format!("staging transaction '{}' ({} changes)", tx_id, diff.len()),
        targets: Vec::new(),
        history: Vec::new(),
    };
    journal.record_phase(
        TxPhase::Staging,
        now_sec,
        format!("staged {} config changes, {} target files", diff.len(), opts.extra_managed_writes.len()),
    );
    journal.save(state_dir).map_err(TxError::Io)?;

    // === Phase 2: PRECHECK ===
    journal.record_phase(TxPhase::Precheck, now_sec, "running preflight safety checks");
    journal.save(state_dir).map_err(TxError::Io)?;

    let report = preflight_check(new_cfg);
    if !report.ok {
        journal.record_phase(
            TxPhase::Aborted,
            now_sec,
            format!("preflight rejected with {} errors", report.errors().len()),
        );
        journal.finished_at_sec = now_sec;
        journal.deadline_sec = 0;
        journal.message = "aborted during precheck".to_string();
        let _ = persist_journal_and_state(state_dir, &journal);
        return Err(TxError::PreflightFailed(report));
    }

    // === Phase 3: JOURNALED (WAL FSYNC BARRIER — BEFORE TOUCHING ACTIVE FILES!) ===
    let snapshot_text = if active_existed_before {
        fs::read_to_string(active_config_path)
            .map_err(|e| TxError::Io(format!("failed to read active config '{}': {e}", active_config_path.display())))?
    } else {
        old_cfg.to_toml()
    };
    let candidate_text = new_cfg.to_toml();
    let snapshot_sha256 = sha256_hex(snapshot_text.as_bytes());
    let candidate_sha256 = sha256_hex(candidate_text.as_bytes());

    write_file_atomic(&snapshot_path, &snapshot_text).map_err(TxError::Io)?;
    write_file_atomic(&candidate_path, &candidate_text).map_err(TxError::Io)?;

    // Snapshot every extra managed target file before mutating any of them.
    if !opts.extra_managed_writes.is_empty() {
        let backup_dir = state_dir.join(BACKUPS_DIR_NAME);
        fs::create_dir_all(&backup_dir)
            .map_err(|e| TxError::Io(format!("failed to create backup dir: {e}")))?;
        for (idx, extra) in opts.extra_managed_writes.iter().enumerate() {
            let auth = target_authorities[idx];
            let existed_before = extra.target_path.exists();
            let backup_path = backup_dir.join(format!("target_{idx}_{}.bak", extra.package_name));
            let baseline_sha256 = if existed_before {
                let raw = fs::read(&extra.target_path).map_err(|e| {
                    TxError::Io(format!(
                        "failed to read managed target '{}' for backup: {e}",
                        extra.target_path.display()
                    ))
                })?;
                let sha = sha256_hex(&raw);
                crate::schema::write_bytes_atomic(&backup_path, &raw).map_err(TxError::Io)?;
                sha
            } else {
                String::new()
            };
            let target_sha256 = sha256_hex(extra.content.as_bytes());
            journal.targets.push(ManagedTargetRecord {
                package_name: extra.package_name.clone(),
                authority: auth,
                target_path: extra.target_path.to_string_lossy().to_string(),
                backup_path: backup_path.to_string_lossy().to_string(),
                existed_before,
                baseline_sha256,
                target_sha256,
                applied: false,
            });
        }
    }

    journal.snapshot_sha256 = snapshot_sha256;
    journal.candidate_sha256 = candidate_sha256.clone();
    journal.record_phase(
        TxPhase::Journaled,
        now_sec,
        "WAL barrier fsynced: snapshot, candidate, and target backups durable",
    );
    journal.message = format!(
        "WAL journaled generation {generation}; applying candidate"
    );
    // Persist BOTH journal and tx_state BEFORE modifying active_config_path so any crash
    // during apply leaves a recoverable Journaled WAL on disk!
    persist_journal_and_state(state_dir, &journal).map_err(TxError::Io)?;

    // === Phase 4: APPLIED ===
    if let Err(e) = write_file_atomic(active_config_path, &candidate_text) {
        // Immediate fail-safe rollback on write error
        let _ = restore_from_journal(state_dir, &mut journal, TxPhase::RolledBack, now_sec, &format!("apply write failed: {e}"));
        return Err(TxError::Io(e));
    }
    // Read-back SHA-256 verification of active config write
    let (actual_sha, _) = sha256_file(active_config_path).map_err(TxError::Io)?;
    if actual_sha != candidate_sha256 {
        let _ = restore_from_journal(
            state_dir,
            &mut journal,
            TxPhase::RolledBack,
            now_sec,
            "post-apply active config SHA-256 verification failed",
        );
        return Err(TxError::IntegrityMismatch {
            path: active_config_path.to_string_lossy().to_string(),
            expected_sha256: candidate_sha256,
            actual_sha256: actual_sha,
        });
    }

    // Apply extra managed target files in deterministic order; roll back all on any error.
    for (idx, extra) in opts.extra_managed_writes.iter().enumerate() {
        if let Err(e) = write_file_atomic(&extra.target_path, &extra.content) {
            let _ = restore_from_journal(
                state_dir,
                &mut journal,
                TxPhase::RolledBack,
                now_sec,
                &format!("failed to apply managed target '{}': {e}", extra.package_name),
            );
            return Err(TxError::Io(e));
        }
        let (written_sha, _) = sha256_file(&extra.target_path).map_err(TxError::Io)?;
        let expected_target_sha = journal.targets[idx].target_sha256.clone();
        if written_sha != expected_target_sha {
            let _ = restore_from_journal(
                state_dir,
                &mut journal,
                TxPhase::RolledBack,
                now_sec,
                "post-apply managed target SHA-256 verification failed",
            );
            return Err(TxError::IntegrityMismatch {
                path: extra.target_path.to_string_lossy().to_string(),
                expected_sha256: expected_target_sha,
                actual_sha256: written_sha,
            });
        }
        journal.targets[idx].applied = true;
    }

    journal.applied_at_sec = now_sec;
    journal.record_phase(
        TxPhase::Applied,
        now_sec,
        format!("applied and SHA-256 verified; awaiting confirmation within {timeout}s"),
    );
    journal.message = format!(
        "awaiting confirmation within {timeout}s ({} changes)",
        diff.len()
    );
    let state = persist_journal_and_state(state_dir, &journal).map_err(TxError::Io)?;
    Ok((state, authority_summary))
}

/// Start a transactional `commit confirmed` operation inside `state_dir` (active config at `state_dir/active.toml`).
pub fn begin_confirmed(
    state_dir: &Path,
    new_cfg: &ZwrtConfig,
    timeout_secs: u64,
) -> Result<TransactionState, String> {
    let active_path = state_dir.join(DEFAULT_ACTIVE_NAME);
    begin_confirmed_at(
        state_dir,
        &active_path,
        new_cfg,
        timeout_secs,
        realtime_sec(),
    )
}

/// Start a transactional `commit confirmed` targeting an explicit active config path (e.g. `/etc/zwrt/config.toml`).
pub fn begin_confirmed_for_path(
    state_dir: &Path,
    active_config_path: &Path,
    new_cfg: &ZwrtConfig,
    timeout_secs: u64,
) -> Result<TransactionState, String> {
    begin_confirmed_at(
        state_dir,
        active_config_path,
        new_cfg,
        timeout_secs,
        realtime_sec(),
    )
}

/// Deterministic timestamp variant of `begin_confirmed` for exact unit testing.
pub fn begin_confirmed_at(
    state_dir: &Path,
    active_config_path: &Path,
    new_cfg: &ZwrtConfig,
    timeout_secs: u64,
    now_sec: u64,
) -> Result<TransactionState, String> {
    let opts = TxOptions {
        timeout_secs,
        ..TxOptions::default()
    };
    begin_tx_at(state_dir, active_config_path, new_cfg, &opts, now_sec)
        .map(|(st, _)| st)
        .map_err(|e| e.to_string())
}

/// Typed confirmation verifying no external writer tampered with the applied config during the
/// pending window, then advancing the durable `HeadManifest` to the new generation.
pub fn confirm_tx_at(state_dir: &Path, now_sec: u64) -> Result<TransactionState, TxError> {
    let Some(mut journal) = TxJournal::load(state_dir).map_err(TxError::Io)? else {
        return Err(TxError::InvalidTransition {
            current_phase: TxPhase::Idle,
            attempted: "confirm".to_string(),
        });
    };
    if journal.phase != TxPhase::Applied {
        return Err(TxError::InvalidTransition {
            current_phase: journal.phase,
            attempted: "confirm".to_string(),
        });
    }
    if journal.deadline_sec > 0 && now_sec >= journal.deadline_sec {
        return Err(TxError::InvalidTransition {
            current_phase: TxPhase::Applied,
            attempted: "confirm_expired".to_string(),
        });
    }

    // Verify active config has not been externally overwritten while pending.
    let active_path = if journal.active_config_path.is_empty() {
        state_dir.join(DEFAULT_ACTIVE_NAME)
    } else {
        PathBuf::from(&journal.active_config_path)
    };
    let live_active = FileFingerprint::capture(&active_path).map_err(TxError::Io)?;
    if !live_active.exists || live_active.sha256 != journal.candidate_sha256 {
        let drifted = DriftedFile {
            path: live_active.path.clone(),
            kind: if live_active.exists {
                DriftKind::Modified
            } else {
                DriftKind::Deleted
            },
            expected_sha256: journal.candidate_sha256.clone(),
            actual_sha256: live_active.sha256.clone(),
            expected_size: 0,
            actual_size: live_active.size,
            expected_mtime_sec: journal.applied_at_sec,
            actual_mtime_sec: live_active.mtime_sec,
        };
        return Err(TxError::ExternalDrift(DriftReport {
            has_drift: true,
            baseline_generation: journal.generation,
            drifted_files: vec![drifted],
        }));
    }

    // Capture live post-confirm fingerprints for all tracked managed targets.
    let mut tracked_fingerprints = HeadManifest::load(state_dir)
        .map_err(TxError::Io)?
        .map(|h| h.tracked_fingerprints)
        .unwrap_or_default();
    let mut drifted_targets = Vec::new();
    for target in &journal.targets {
        let tp = Path::new(&target.target_path);
        let live = FileFingerprint::capture(tp).map_err(TxError::Io)?;
        if !live.exists || live.sha256 != target.target_sha256 {
            drifted_targets.push(DriftedFile {
                path: live.path.clone(),
                kind: if live.exists {
                    DriftKind::Modified
                } else {
                    DriftKind::Deleted
                },
                expected_sha256: target.target_sha256.clone(),
                actual_sha256: live.sha256.clone(),
                expected_size: 0,
                actual_size: live.size,
                expected_mtime_sec: journal.applied_at_sec,
                actual_mtime_sec: live.mtime_sec,
            });
        } else {
            tracked_fingerprints.insert(live.path.clone(), live);
        }
    }
    if !drifted_targets.is_empty() {
        return Err(TxError::ExternalDrift(DriftReport {
            has_drift: true,
            baseline_generation: journal.generation,
            drifted_files: drifted_targets,
        }));
    }

    // Advance HEAD manifest atomically BEFORE finalizing journal as Confirmed.
    let head = HeadManifest {
        generation: journal.generation,
        tx_id: journal.tx_id.clone(),
        confirmed_at_sec: now_sec,
        active_fingerprint: live_active,
        tracked_fingerprints,
    };
    head.save(state_dir).map_err(TxError::Io)?;

    journal.finished_at_sec = now_sec;
    journal.deadline_sec = 0;
    journal.record_phase(
        TxPhase::Confirmed,
        now_sec,
        format!("HEAD advanced to generation {}", journal.generation),
    );
    journal.message = format!("transaction '{}' confirmed permanently", journal.tx_id);
    persist_journal_and_state(state_dir, &journal).map_err(TxError::Io)
}

/// Confirm the currently pending transaction, making the new configuration permanent.
pub fn confirm(state_dir: &Path) -> Result<TransactionState, String> {
    confirm_tx_at(state_dir, realtime_sec()).map_err(|e| e.to_string())
}

fn restore_from_journal(
    state_dir: &Path,
    journal: &mut TxJournal,
    final_phase: TxPhase,
    now_sec: u64,
    reason: &str,
) -> Result<(TransactionState, Vec<String>), TxError> {
    let snap_path = if journal.snapshot_path.is_empty() {
        state_dir.join(SNAPSHOT_FILE_NAME)
    } else {
        PathBuf::from(&journal.snapshot_path)
    };
    let active_path = if journal.active_config_path.is_empty() {
        state_dir.join(DEFAULT_ACTIVE_NAME)
    } else {
        PathBuf::from(&journal.active_config_path)
    };

    let snap_text = fs::read_to_string(&snap_path).map_err(|e| {
        TxError::Io(format!(
            "failed to read rollback snapshot '{}': {e}",
            snap_path.display()
        ))
    })?;
    let actual_snap_sha = sha256_hex(snap_text.as_bytes());
    if !journal.snapshot_sha256.is_empty() && actual_snap_sha != journal.snapshot_sha256 {
        return Err(TxError::IntegrityMismatch {
            path: snap_path.to_string_lossy().to_string(),
            expected_sha256: journal.snapshot_sha256.clone(),
            actual_sha256: actual_snap_sha,
        });
    }
    // Verify snapshot parses cleanly as valid TOML before replacing active config.
    let _ = ZwrtConfig::from_toml(&snap_text)
        .map_err(|e| TxError::Io(format!("corrupt snapshot TOML: {e}")))?;

    let mut restored_files = Vec::new();
    // Restore active config atomically and verify post-restore SHA-256!
    write_file_atomic(&active_path, &snap_text).map_err(TxError::Io)?;
    let (restored_sha, _) = sha256_file(&active_path).map_err(TxError::Io)?;
    if restored_sha != actual_snap_sha {
        return Err(TxError::IntegrityMismatch {
            path: active_path.to_string_lossy().to_string(),
            expected_sha256: actual_snap_sha,
            actual_sha256: restored_sha,
        });
    }
    restored_files.push(active_path.to_string_lossy().to_string());

    // Restore extra managed targets in reverse order.
    for target in journal.targets.iter().rev() {
        let tp = Path::new(&target.target_path);
        if target.existed_before {
            let bp = Path::new(&target.backup_path);
            let backup_bytes = fs::read(bp).map_err(|e| {
                TxError::Io(format!(
                    "failed to read managed target backup '{}': {e}",
                    bp.display()
                ))
            })?;
            let backup_sha = sha256_hex(&backup_bytes);
            if !target.baseline_sha256.is_empty() && backup_sha != target.baseline_sha256 {
                return Err(TxError::IntegrityMismatch {
                    path: target.backup_path.clone(),
                    expected_sha256: target.baseline_sha256.clone(),
                    actual_sha256: backup_sha,
                });
            }
            crate::schema::write_bytes_atomic(tp, &backup_bytes).map_err(TxError::Io)?;
            let (post_sha, _) = sha256_file(tp).map_err(TxError::Io)?;
            if post_sha != backup_sha {
                return Err(TxError::IntegrityMismatch {
                    path: target.target_path.clone(),
                    expected_sha256: backup_sha,
                    actual_sha256: post_sha,
                });
            }
            restored_files.push(target.target_path.clone());
        } else if tp.exists() {
            fs::remove_file(tp).map_err(|e| {
                TxError::Io(format!(
                    "failed to remove newly created target '{}' during rollback: {e}",
                    tp.display()
                ))
            })?;
            if let Some(parent) = tp.parent() {
                let _ = fsync_dir(parent);
            }
            restored_files.push(target.target_path.clone());
        }
    }

    // Refresh HEAD manifest fingerprints if a HEAD already existed so rollback doesn't look like drift.
    if let Some(mut head) = HeadManifest::load(state_dir).map_err(TxError::Io)? {
        head.active_fingerprint = FileFingerprint::capture(&active_path).map_err(TxError::Io)?;
        for target in &journal.targets {
            if target.existed_before {
                let fp = FileFingerprint::capture(Path::new(&target.target_path))
                    .map_err(TxError::Io)?;
                head.tracked_fingerprints.insert(fp.path.clone(), fp);
            } else {
                head.tracked_fingerprints.remove(&target.target_path);
            }
        }
        head.save(state_dir).map_err(TxError::Io)?;
    }

    journal.finished_at_sec = now_sec;
    journal.deadline_sec = 0;
    journal.record_phase(final_phase, now_sec, reason.to_string());
    journal.message = format!("transaction '{}' reverted: {reason}", journal.tx_id);
    let state = persist_journal_and_state(state_dir, journal).map_err(TxError::Io)?;
    Ok((state, restored_files))
}

/// Typed rollback verifying snapshot integrity and post-restore active config SHA-256.
pub fn rollback_tx_at(
    state_dir: &Path,
    final_phase: TxPhase,
    reason: &str,
    now_sec: u64,
) -> Result<TransactionState, TxError> {
    let Some(mut journal) = TxJournal::load(state_dir).map_err(TxError::Io)? else {
        return Err(TxError::InvalidTransition {
            current_phase: TxPhase::Idle,
            attempted: "rollback".to_string(),
        });
    };
    if !matches!(journal.phase, TxPhase::Journaled | TxPhase::Applied) {
        return Err(TxError::InvalidTransition {
            current_phase: journal.phase,
            attempted: "rollback".to_string(),
        });
    }
    let (state, _) = restore_from_journal(state_dir, &mut journal, final_phase, now_sec, reason)?;
    Ok(state)
}

/// Roll back the pending transaction immediately, atomically restoring the pre-commit snapshot.
pub fn rollback(state_dir: &Path) -> Result<TransactionState, String> {
    rollback_tx_at(
        state_dir,
        TxPhase::RolledBack,
        "manual rollback completed",
        realtime_sec(),
    )
    .map_err(|e| e.to_string())
}

/// Check whether a pending transaction has passed its confirmation deadline;
/// if expired, automatically reverts the active config from snapshot and returns `Ok(Some(state))`.
pub fn check_expired(state_dir: &Path) -> Result<Option<TransactionState>, String> {
    check_expired_at(state_dir, realtime_sec())
}

/// Deterministic timestamp variant of `check_expired` for unit tests and daemon watchdogs.
pub fn check_expired_at(
    state_dir: &Path,
    now_sec: u64,
) -> Result<Option<TransactionState>, String> {
    let state = TransactionState::load(state_dir)?;
    if state.status != TxStatus::Pending {
        return Ok(None);
    }
    if now_sec >= state.deadline_sec {
        let reverted = rollback_tx_at(
            state_dir,
            TxPhase::Expired,
            "confirmation deadline elapsed (auto-rollback)",
            now_sec,
        )
        .map_err(|e| e.to_string())?;
        Ok(Some(reverted))
    } else {
        Ok(None)
    }
}

/// Recover any incomplete transaction left on disk after a crash, power loss, or process restart.
pub fn recover_incomplete_tx(state_dir: &Path) -> Result<RecoveryReport, TxError> {
    recover_incomplete_tx_at(state_dir, realtime_sec(), false)
}

/// Deterministic crash-recovery entrypoint.
/// - `Staging` / `Precheck`: active config was never modified; marks WAL `Aborted`.
/// - `Journaled`: crash occurred across the apply barrier; verifies snapshot SHA-256 and rolls back.
/// - `Applied`: if `force_rollback_on_boot` is true or `now_sec >= deadline_sec`, rolls back and
///   verifies restored SHA-256; otherwise checks active config integrity and reports still-pending status.
pub fn recover_incomplete_tx_at(
    state_dir: &Path,
    now_sec: u64,
    force_rollback_on_boot: bool,
) -> Result<RecoveryReport, TxError> {
    let Some(mut journal) = TxJournal::load(state_dir).map_err(TxError::Io)? else {
        return Ok(RecoveryReport {
            action: RecoveryAction::NoOpClean,
            tx_id: String::new(),
            previous_phase: TxPhase::Idle,
            final_phase: TxPhase::Idle,
            restored_files: Vec::new(),
            verified_sha256: None,
            drift: None,
            message: "no WAL journal present; state clean".to_string(),
        });
    };

    let prev_phase = journal.phase;
    match prev_phase {
        TxPhase::Idle
        | TxPhase::Confirmed
        | TxPhase::RolledBack
        | TxPhase::Expired
        | TxPhase::Aborted => Ok(RecoveryReport {
            action: RecoveryAction::NoOpClean,
            tx_id: journal.tx_id,
            previous_phase: prev_phase,
            final_phase: prev_phase,
            restored_files: Vec::new(),
            verified_sha256: None,
            drift: None,
            message: format!("last transaction already terminal (phase={})", prev_phase.as_str()),
        }),

        TxPhase::Staging | TxPhase::Precheck => {
            journal.finished_at_sec = now_sec;
            journal.deadline_sec = 0;
            journal.record_phase(
                TxPhase::Aborted,
                now_sec,
                format!(
                    "crash recovery cleaned incomplete unapplied phase '{}'",
                    prev_phase.as_str()
                ),
            );
            journal.message = format!(
                "recovered incomplete transaction '{}' (aborted before apply)",
                journal.tx_id
            );
            persist_journal_and_state(state_dir, &journal).map_err(TxError::Io)?;
            Ok(RecoveryReport {
                action: RecoveryAction::CleanedUnappliedStaging,
                tx_id: journal.tx_id,
                previous_phase: prev_phase,
                final_phase: TxPhase::Aborted,
                restored_files: Vec::new(),
                verified_sha256: None,
                drift: None,
                message: journal.message,
            })
        }

        TxPhase::Journaled => {
            let expected_snap = journal.snapshot_sha256.clone();
            let (st, restored) = restore_from_journal(
                state_dir,
                &mut journal,
                TxPhase::RolledBack,
                now_sec,
                "crash recovery rolled back interrupted apply from WAL barrier",
            )?;
            Ok(RecoveryReport {
                action: RecoveryAction::RolledBackFromJournaled,
                tx_id: st.tx_id,
                previous_phase: prev_phase,
                final_phase: TxPhase::RolledBack,
                restored_files: restored,
                verified_sha256: Some(expected_snap),
                drift: None,
                message: st.message,
            })
        }

        TxPhase::Applied => {
            if force_rollback_on_boot {
                let expected_snap = journal.snapshot_sha256.clone();
                let (st, restored) = restore_from_journal(
                    state_dir,
                    &mut journal,
                    TxPhase::RolledBack,
                    now_sec,
                    "boot recovery rolled back unconfirmed transaction",
                )?;
                return Ok(RecoveryReport {
                    action: RecoveryAction::RolledBackUnconfirmedOnBoot,
                    tx_id: st.tx_id,
                    previous_phase: prev_phase,
                    final_phase: TxPhase::RolledBack,
                    restored_files: restored,
                    verified_sha256: Some(expected_snap),
                    drift: None,
                    message: st.message,
                });
            }
            if now_sec >= journal.deadline_sec {
                let expected_snap = journal.snapshot_sha256.clone();
                let (st, restored) = restore_from_journal(
                    state_dir,
                    &mut journal,
                    TxPhase::Expired,
                    now_sec,
                    "crash recovery rolled back expired pending transaction",
                )?;
                return Ok(RecoveryReport {
                    action: RecoveryAction::RolledBackExpired,
                    tx_id: st.tx_id,
                    previous_phase: prev_phase,
                    final_phase: TxPhase::Expired,
                    restored_files: restored,
                    verified_sha256: Some(expected_snap),
                    drift: None,
                    message: st.message,
                });
            }

            // Still within confirmation window: verify live active config hasn't drifted!
            let active_path = PathBuf::from(&journal.active_config_path);
            let live = FileFingerprint::capture(&active_path).map_err(TxError::Io)?;
            if !live.exists || live.sha256 != journal.candidate_sha256 {
                let drift = DriftReport {
                    has_drift: true,
                    baseline_generation: journal.generation,
                    drifted_files: vec![DriftedFile {
                        path: live.path.clone(),
                        kind: if live.exists {
                            DriftKind::Modified
                        } else {
                            DriftKind::Deleted
                        },
                        expected_sha256: journal.candidate_sha256.clone(),
                        actual_sha256: live.sha256.clone(),
                        expected_size: 0,
                        actual_size: live.size,
                        expected_mtime_sec: journal.applied_at_sec,
                        actual_mtime_sec: live.mtime_sec,
                    }],
                };
                return Ok(RecoveryReport {
                    action: RecoveryAction::StillPendingWithExternalDrift,
                    tx_id: journal.tx_id,
                    previous_phase: prev_phase,
                    final_phase: TxPhase::Applied,
                    restored_files: Vec::new(),
                    verified_sha256: Some(live.sha256),
                    drift: Some(drift),
                    message: "pending transaction detected external drift on active config"
                        .to_string(),
                });
            }

            Ok(RecoveryReport {
                action: RecoveryAction::StillPendingValid,
                tx_id: journal.tx_id,
                previous_phase: prev_phase,
                final_phase: TxPhase::Applied,
                restored_files: Vec::new(),
                verified_sha256: Some(live.sha256),
                drift: None,
                message: format!(
                    "pending transaction valid ({}s remaining)",
                    journal.deadline_sec.saturating_sub(now_sec)
                ),
            })
        }
    }
}

// ---------------------------------------------------------------------------
// On-Demand `txguard` Subprocess Executor (0 Resident RAM When Idle)
// ---------------------------------------------------------------------------

pub const DEFAULT_TXGUARD_POLL_MS: u64 = 200;

/// Options for the on-demand `txguard` confirmation watchdog executor.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TxGuardRunOptions {
    pub tx_id: String,
    pub state_dir: PathBuf,
    pub timeout_secs: u64,
    /// Optional explicit transaction generation; `0` auto-detects from `journal.toml`.
    pub generation: u64,
    /// Expected management URL recorded in `txguard.toml`.
    pub expected_management_path: String,
    /// Poll interval in milliseconds while observing `journal.toml` (clamped `10..=1000`).
    pub poll_interval_ms: u64,
    /// Optional millisecond timeout override for fast tests (`None` uses `timeout_secs`).
    pub timeout_ms_override: Option<u64>,
}

impl TxGuardRunOptions {
    pub fn new(tx_id: impl Into<String>, state_dir: impl Into<PathBuf>, timeout_secs: u64) -> Self {
        Self {
            tx_id: tx_id.into(),
            state_dir: state_dir.into(),
            timeout_secs: timeout_secs.max(1),
            generation: 0,
            expected_management_path: String::new(),
            poll_interval_ms: DEFAULT_TXGUARD_POLL_MS,
            timeout_ms_override: None,
        }
    }
}

/// Terminal outcome of an on-demand `txguard` invocation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TxGuardOutcome {
    /// Transaction was confirmed before timeout; `txguard` disarmed cleanly.
    DisarmedConfirmed,
    /// Transaction was already terminal or superseded externally; `txguard` exited cleanly.
    DisarmedAlreadyTerminal,
    /// Confirmation timeout elapsed; `txguard` executed verified `rollback_tx_at`.
    AutoRolledBack,
}

impl TxGuardOutcome {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::DisarmedConfirmed => "disarmed_confirmed",
            Self::DisarmedAlreadyTerminal => "disarmed_already_terminal",
            Self::AutoRolledBack => "auto_rolled_back",
        }
    }
}

/// Structured audit report returned by `run_txguard()`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TxGuardRunReport {
    pub tx_id: String,
    pub generation: u64,
    pub guard_pid: u32,
    pub outcome: TxGuardOutcome,
    pub final_phase: TxPhase,
    pub state: TxGuardState,
    pub message: String,
}

impl TxGuardRunReport {
    pub fn to_json(&self) -> String {
        let mut w = JsonWriter::with_capacity(384);
        w.begin_obj();
        w.kv_str("tx_id", &self.tx_id);
        w.kv_u64("generation", self.generation);
        w.kv_u64("guard_pid", self.guard_pid as u64);
        w.kv_str("outcome", self.outcome.as_str());
        w.kv_str("final_phase", self.final_phase.as_str());
        w.kv_str("state", self.state.as_str());
        w.kv_str("message", &self.message);
        w.end_obj();
        w.into_string()
    }
}

/// Run the on-demand `txguard` confirmation watchdog for `opts.tx_id`:
/// 1. Atomically writes `<state_dir>/txguard.toml` via `TxGuardHandshake::arm_ready` (`state = "ready"`).
/// 2. Polls `<state_dir>/journal.toml` using a monotonic clock (immune to NTP wall-clock jumps)
///    until either `opts.tx_id` reaches a terminal phase (`Confirmed` / `RolledBack` / `Expired` /
///    `Aborted`), a newer generation supersedes it, or `timeout` elapses.
/// 3. On timeout while `opts.tx_id` is still `Journaled` or `Applied`, automatically executes
///    verified `rollback_tx_at(..., TxPhase::Expired, ...)` and transitions `txguard.toml` to
///    `TriggeredAutoRollback`, then exits immediately (0 resident RAM when idle).
pub fn run_txguard(opts: &TxGuardRunOptions) -> Result<TxGuardRunReport, TxError> {
    if opts.tx_id.trim().is_empty() {
        return Err(TxError::Io(
            "txguard requires a non-empty --tx-id".to_string(),
        ));
    }
    fs::create_dir_all(&opts.state_dir).map_err(|e| {
        TxError::Io(format!(
            "txguard failed to create state dir '{}': {e}",
            opts.state_dir.display()
        ))
    })?;

    let initial_generation = if opts.generation > 0 {
        opts.generation
    } else {
        TxJournal::load(&opts.state_dir)
            .map_err(TxError::Io)?
            .filter(|j| j.tx_id == opts.tx_id)
            .map(|j| j.generation)
            .unwrap_or(0)
    };

    let guard_pid = std::process::id();
    let armed_at_sec = realtime_sec();
    let timeout_secs = opts.timeout_secs.max(1);
    let mut hs = TxGuardHandshake::arm_ready(
        &opts.state_dir,
        &opts.tx_id,
        initial_generation,
        guard_pid,
        armed_at_sec,
        timeout_secs,
        &opts.expected_management_path,
    )
    .map_err(TxError::Io)?;

    let start_mono = Instant::now();
    let deadline_dur = match opts.timeout_ms_override {
        Some(ms) => Duration::from_millis(ms.max(1)),
        None => Duration::from_secs(timeout_secs),
    };
    let poll_dur = Duration::from_millis(opts.poll_interval_ms.clamp(10, 1000));
    let mut transitioned_observing = false;

    loop {
        if let Some(j) = TxJournal::load(&opts.state_dir).map_err(TxError::Io)? {
            if j.tx_id == opts.tx_id {
                if hs.generation == 0 && j.generation > 0 {
                    hs.generation = j.generation;
                }
                match j.phase {
                    TxPhase::Confirmed => {
                        hs.transition(&opts.state_dir, TxGuardState::DisarmedConfirmed)
                            .map_err(TxError::Io)?;
                        return Ok(TxGuardRunReport {
                            tx_id: opts.tx_id.clone(),
                            generation: hs.generation,
                            guard_pid,
                            outcome: TxGuardOutcome::DisarmedConfirmed,
                            final_phase: TxPhase::Confirmed,
                            state: TxGuardState::DisarmedConfirmed,
                            message: format!(
                                "txguard disarmed: transaction '{}' confirmed",
                                opts.tx_id
                            ),
                        });
                    }
                    TxPhase::RolledBack | TxPhase::Expired | TxPhase::Aborted | TxPhase::Idle => {
                        let next_state = if j.phase == TxPhase::Expired {
                            TxGuardState::TriggeredAutoRollback
                        } else {
                            TxGuardState::NotRequired
                        };
                        hs.transition(&opts.state_dir, next_state)
                            .map_err(TxError::Io)?;
                        return Ok(TxGuardRunReport {
                            tx_id: opts.tx_id.clone(),
                            generation: hs.generation,
                            guard_pid,
                            outcome: TxGuardOutcome::DisarmedAlreadyTerminal,
                            final_phase: j.phase,
                            state: next_state,
                            message: format!(
                                "txguard disarmed: transaction '{}' already terminal (phase={})",
                                opts.tx_id,
                                j.phase.as_str()
                            ),
                        });
                    }
                    TxPhase::Applied => {
                        // Allow initial `Ready` state to remain observable for one poll tick before
                        // moving into `Observing` countdown state.
                        if !transitioned_observing && start_mono.elapsed() >= poll_dur {
                            hs.transition(&opts.state_dir, TxGuardState::Observing)
                                .map_err(TxError::Io)?;
                            transitioned_observing = true;
                        }
                    }
                    TxPhase::Staging | TxPhase::Precheck | TxPhase::Journaled => {}
                }
            } else if !j.tx_id.is_empty() && hs.generation > 0 && j.generation > hs.generation {
                hs.transition(&opts.state_dir, TxGuardState::NotRequired)
                    .map_err(TxError::Io)?;
                return Ok(TxGuardRunReport {
                    tx_id: opts.tx_id.clone(),
                    generation: hs.generation,
                    guard_pid,
                    outcome: TxGuardOutcome::DisarmedAlreadyTerminal,
                    final_phase: j.phase,
                    state: TxGuardState::NotRequired,
                    message: format!(
                        "txguard disarmed: superseded by newer transaction '{}' (gen={})",
                        j.tx_id, j.generation
                    ),
                });
            }
        }

        let elapsed = start_mono.elapsed();
        if elapsed >= deadline_dur {
            // Final journal re-read right at deadline to prevent racing with a last-moment confirm.
            let final_journal = TxJournal::load(&opts.state_dir).map_err(TxError::Io)?;
            if let Some(j) = final_journal {
                if j.tx_id == opts.tx_id {
                    if hs.generation == 0 && j.generation > 0 {
                        hs.generation = j.generation;
                    }
                    match j.phase {
                        TxPhase::Confirmed => {
                            hs.transition(&opts.state_dir, TxGuardState::DisarmedConfirmed)
                                .map_err(TxError::Io)?;
                            return Ok(TxGuardRunReport {
                                tx_id: opts.tx_id.clone(),
                                generation: hs.generation,
                                guard_pid,
                                outcome: TxGuardOutcome::DisarmedConfirmed,
                                final_phase: TxPhase::Confirmed,
                                state: TxGuardState::DisarmedConfirmed,
                                message: format!(
                                    "txguard disarmed at deadline: transaction '{}' confirmed",
                                    opts.tx_id
                                ),
                            });
                        }
                        TxPhase::Journaled | TxPhase::Applied => {
                            match rollback_tx_at(
                                &opts.state_dir,
                                TxPhase::Expired,
                                "txguard confirmation timeout expired (auto-rollback)",
                                realtime_sec(),
                            ) {
                                Ok(st) => {
                                    hs.generation = st.generation;
                                    hs.transition(
                                        &opts.state_dir,
                                        TxGuardState::TriggeredAutoRollback,
                                    )
                                    .map_err(TxError::Io)?;
                                    return Ok(TxGuardRunReport {
                                        tx_id: opts.tx_id.clone(),
                                        generation: hs.generation,
                                        guard_pid,
                                        outcome: TxGuardOutcome::AutoRolledBack,
                                        final_phase: st.phase,
                                        state: TxGuardState::TriggeredAutoRollback,
                                        message: st.message,
                                    });
                                }
                                Err(TxError::InvalidTransition {
                                    current_phase: TxPhase::Confirmed,
                                    ..
                                }) => {
                                    hs.transition(
                                        &opts.state_dir,
                                        TxGuardState::DisarmedConfirmed,
                                    )
                                    .map_err(TxError::Io)?;
                                    return Ok(TxGuardRunReport {
                                        tx_id: opts.tx_id.clone(),
                                        generation: hs.generation,
                                        guard_pid,
                                        outcome: TxGuardOutcome::DisarmedConfirmed,
                                        final_phase: TxPhase::Confirmed,
                                        state: TxGuardState::DisarmedConfirmed,
                                        message: format!(
                                            "txguard disarmed: concurrent confirm completed for '{}'",
                                            opts.tx_id
                                        ),
                                    });
                                }
                                Err(TxError::InvalidTransition { current_phase, .. })
                                    if !current_phase.is_in_flight() =>
                                {
                                    hs.transition(&opts.state_dir, TxGuardState::NotRequired)
                                        .map_err(TxError::Io)?;
                                    return Ok(TxGuardRunReport {
                                        tx_id: opts.tx_id.clone(),
                                        generation: hs.generation,
                                        guard_pid,
                                        outcome: TxGuardOutcome::DisarmedAlreadyTerminal,
                                        final_phase: current_phase,
                                        state: TxGuardState::NotRequired,
                                        message: format!(
                                            "txguard disarmed: transaction '{}' already transitioned to {}",
                                            opts.tx_id,
                                            current_phase.as_str()
                                        ),
                                    });
                                }
                                Err(e) => return Err(e),
                            }
                        }
                        TxPhase::Staging | TxPhase::Precheck => {
                            let rep = recover_incomplete_tx_at(
                                &opts.state_dir,
                                realtime_sec(),
                                false,
                            )?;
                            hs.transition(&opts.state_dir, TxGuardState::NotRequired)
                                .map_err(TxError::Io)?;
                            return Ok(TxGuardRunReport {
                                tx_id: opts.tx_id.clone(),
                                generation: hs.generation,
                                guard_pid,
                                outcome: TxGuardOutcome::DisarmedAlreadyTerminal,
                                final_phase: rep.final_phase,
                                state: TxGuardState::NotRequired,
                                message: rep.message,
                            });
                        }
                        other => {
                            hs.transition(&opts.state_dir, TxGuardState::NotRequired)
                                .map_err(TxError::Io)?;
                            return Ok(TxGuardRunReport {
                                tx_id: opts.tx_id.clone(),
                                generation: hs.generation,
                                guard_pid,
                                outcome: TxGuardOutcome::DisarmedAlreadyTerminal,
                                final_phase: other,
                                state: TxGuardState::NotRequired,
                                message: format!(
                                    "txguard timed out with transaction '{}' already in {}",
                                    opts.tx_id,
                                    other.as_str()
                                ),
                            });
                        }
                    }
                }
            }

            // No matching active journal for opts.tx_id: exit cleanly without touching unrelated tx.
            hs.transition(&opts.state_dir, TxGuardState::NotRequired)
                .map_err(TxError::Io)?;
            return Ok(TxGuardRunReport {
                tx_id: opts.tx_id.clone(),
                generation: hs.generation,
                guard_pid,
                outcome: TxGuardOutcome::DisarmedAlreadyTerminal,
                final_phase: TxPhase::Idle,
                state: TxGuardState::NotRequired,
                message: format!(
                    "txguard timed out without active journal matching tx_id='{}'",
                    opts.tx_id
                ),
            });
        }

        let remaining = deadline_dur.saturating_sub(elapsed);
        thread::sleep(remaining.min(poll_dur));
    }
}

#[cfg(test)]
mod confirm_expiry_tests {
    use super::*;

    #[test]
    fn confirm_tx_at_rejects_expired_deadline() {
        let dir = PathBuf::from(format!("/tmp/zwrt_txcfg_exp_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let active = dir.join("config.toml");
        let base = ZwrtConfig::default();
        base.save_atomic(&active).unwrap();

        let mut cand = base.clone();
        cand.system.hostname = "exp-test".to_string();
        let opts = TxOptions {
            timeout_secs: 30,
            ..TxOptions::default()
        };
        let (st, _) = begin_tx_at(&dir, &active, &cand, &opts, 2000).unwrap();
        assert_eq!(st.deadline_sec, 2030);

        let err = confirm_tx_at(&dir, 2030).unwrap_err();
        assert_eq!(
            err,
            TxError::InvalidTransition {
                current_phase: TxPhase::Applied,
                attempted: "confirm_expired".to_string(),
            }
        );

        let err_late = confirm_tx_at(&dir, 2099).unwrap_err();
        assert_eq!(err_late, err);

        // Confirming before deadline still succeeds.
        let ok = confirm_tx_at(&dir, 2029).unwrap();
        assert_eq!(ok.phase, TxPhase::Confirmed);

        let _ = fs::remove_dir_all(&dir);
    }
}
