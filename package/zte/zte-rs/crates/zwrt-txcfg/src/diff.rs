// SPDX-License-Identifier: GPL-2.0-only
//! Structured configuration diff engine (human text + RFC 8259 JSON), OpenAPI-aligned
//! `TxDiffRequest` / `TxDiffResponse` planner with secret redaction and executor impact mapping,
//! and on-demand `txguard` automatic timeout rollback contract.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::Path;

use zte_sys::json::JsonWriter;

use crate::authority::{AuthorityRegistry, DomainAuthority};
use crate::hash::sha256_hex;
use crate::schema::{write_file_atomic, ZwrtConfig};
use crate::secrets::redact_value_for_path;
use crate::toml::{flatten_toml, parse_toml, serialize_toml, TomlTable, TomlValue};
use crate::validate::preflight_check;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DiffKind {
    Added,
    Removed,
    Changed,
}

impl DiffKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Added => "added",
            Self::Removed => "removed",
            Self::Changed => "changed",
        }
    }

    pub const fn to_tx_op(self) -> TxChangeOp {
        match self {
            Self::Added => TxChangeOp::Create,
            Self::Removed => TxChangeOp::Delete,
            Self::Changed => TxChangeOp::Update,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DiffEntry {
    pub path: String,
    pub kind: DiffKind,
    pub old_value: Option<String>,
    pub new_value: Option<String>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ConfigDiff {
    pub entries: Vec<DiffEntry>,
}

impl ConfigDiff {
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Return a copy of this diff with all unsealed plaintext secret values scrubbed to
    /// `***REDACTED***` (versioned `secret://...` references remain visible).
    pub fn redacted(&self) -> Self {
        let entries = self
            .entries
            .iter()
            .map(|e| DiffEntry {
                path: e.path.clone(),
                kind: e.kind,
                old_value: e
                    .old_value
                    .as_deref()
                    .map(|v| redact_value_for_path(&e.path, v).0),
                new_value: e
                    .new_value
                    .as_deref()
                    .map(|v| redact_value_for_path(&e.path, v).0),
            })
            .collect();
        Self { entries }
    }

    /// Render deterministic unified-style human-readable text diff.
    pub fn to_text(&self) -> String {
        if self.entries.is_empty() {
            return "(no configuration changes)\n".to_string();
        }
        let mut out = String::with_capacity(self.entries.len() * 64);
        for e in &self.entries {
            match e.kind {
                DiffKind::Added => {
                    out.push_str(&format!(
                        "+ {} = {}\n",
                        e.path,
                        e.new_value.as_deref().unwrap_or("")
                    ));
                }
                DiffKind::Removed => {
                    out.push_str(&format!(
                        "- {} = {}\n",
                        e.path,
                        e.old_value.as_deref().unwrap_or("")
                    ));
                }
                DiffKind::Changed => {
                    out.push_str(&format!(
                        "~ {}: {} -> {}\n",
                        e.path,
                        e.old_value.as_deref().unwrap_or(""),
                        e.new_value.as_deref().unwrap_or("")
                    ));
                }
            }
        }
        out
    }

    /// Render diff as RFC 8259 JSON.
    pub fn to_json(&self) -> String {
        let mut w = JsonWriter::with_capacity(self.entries.len() * 96 + 64);
        w.begin_obj();
        w.kv_u64("change_count", self.entries.len() as u64);
        w.key_arr("changes");
        for e in &self.entries {
            w.begin_obj();
            w.kv_str("path", &e.path);
            w.kv_str("kind", e.kind.as_str());
            w.kv_opt_str("old", e.old_value.as_deref());
            w.kv_opt_str("new", e.new_value.as_deref());
            w.end_obj();
        }
        w.end_arr();
        w.end_obj();
        w.into_string()
    }
}

/// Compute exact key-level diff between two `ZwrtConfig` instances.
pub fn diff_configs(old: &ZwrtConfig, new: &ZwrtConfig) -> ConfigDiff {
    let old_flat = flatten_toml(&old.to_toml_table());
    let new_flat = flatten_toml(&new.to_toml_table());

    let mut all_keys: BTreeSet<&String> = BTreeSet::new();
    for k in old_flat.keys() {
        all_keys.insert(k);
    }
    for k in new_flat.keys() {
        all_keys.insert(k);
    }

    let mut entries = Vec::new();
    for key in all_keys {
        match (old_flat.get(key), new_flat.get(key)) {
            (None, Some(nv)) => entries.push(DiffEntry {
                path: key.clone(),
                kind: DiffKind::Added,
                old_value: None,
                new_value: Some(nv.clone()),
            }),
            (Some(ov), None) => entries.push(DiffEntry {
                path: key.clone(),
                kind: DiffKind::Removed,
                old_value: Some(ov.clone()),
                new_value: None,
            }),
            (Some(ov), Some(nv)) if ov != nv => entries.push(DiffEntry {
                path: key.clone(),
                kind: DiffKind::Changed,
                old_value: Some(ov.clone()),
                new_value: Some(nv.clone()),
            }),
            _ => {}
        }
    }

    ConfigDiff { entries }
}

/// Compute secret-redacted key-level diff safe for API responses and audit logs.
pub fn diff_configs_redacted(old: &ZwrtConfig, new: &ZwrtConfig) -> ConfigDiff {
    diff_configs(old, new).redacted()
}

// ---------------------------------------------------------------------------
// OpenAPI `TxDiffRequest` / `TxDiffResponse` Contract (docs/ferroos/api/openapi.yaml)
// ---------------------------------------------------------------------------

/// Structured change operation aligned with `openapi.yaml#/components/schemas/TxChangeItem`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TxChangeOp {
    Create,
    Update,
    Delete,
    Reorder,
}

impl TxChangeOp {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Create => "create",
            Self::Update => "update",
            Self::Delete => "delete",
            Self::Reorder => "reorder",
        }
    }

    pub fn from_str_name(s: &str) -> Option<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "create" => Some(Self::Create),
            "update" => Some(Self::Update),
            "delete" => Some(Self::Delete),
            "reorder" => Some(Self::Reorder),
            _ => None,
        }
    }
}

/// Rollback mechanism class aligned with `openapi.yaml#/components/schemas/TxDiffResponse/rollback_class`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RollbackClass {
    TxguardAutoRollback,
    SnapshotCompensate,
    MultiFileCompensate,
    OpticalSafetyStateMachine,
    DeviceValidatedCompensate,
}

impl RollbackClass {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::TxguardAutoRollback => "txguard_auto_rollback",
            Self::SnapshotCompensate => "snapshot_compensate",
            Self::MultiFileCompensate => "multi_file_compensate",
            Self::OpticalSafetyStateMachine => "optical_safety_state_machine",
            Self::DeviceValidatedCompensate => "device_validated_compensate",
        }
    }
}

/// Single change item in `POST /api/v2/tx/diff`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TxChangeItem {
    pub domain: String,
    pub object_type: String,
    pub object_id: String,
    pub operation: TxChangeOp,
    pub values: BTreeMap<String, String>,
}

/// Structured preview request aligned with `openapi.yaml#/components/schemas/TxDiffRequest`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TxDiffRequest {
    pub base_generation: u64,
    pub capability_revision: String,
    pub request_id: String,
    pub changes: Vec<TxChangeItem>,
}

/// Normalized, secret-redacted change entry emitted in `TxDiffResponse.normalized_changes`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NormalizedChange {
    pub domain: String,
    pub path: String,
    pub authority: DomainAuthority,
    pub operation: TxChangeOp,
    pub old_value: Option<String>,
    pub new_value: Option<String>,
    pub redacted: bool,
}

impl NormalizedChange {
    pub fn write_json(&self, w: &mut JsonWriter) {
        w.begin_obj();
        w.kv_str("domain", &self.domain);
        w.kv_str("path", &self.path);
        w.kv_str("authority", self.authority.as_str());
        w.kv_str("operation", self.operation.as_str());
        w.kv_opt_str("old_value", self.old_value.as_deref());
        w.kv_opt_str("new_value", self.new_value.as_deref());
        w.kv_bool("redacted", self.redacted);
        w.end_obj();
    }
}

/// Per-target projection diff item emitted in `TxDiffResponse.projection_diff`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProjectionDiffEntry {
    pub target_uci: String,
    pub executor: String,
    pub authority: DomainAuthority,
    pub path: String,
    pub kind: DiffKind,
    pub old_value: Option<String>,
    pub new_value: Option<String>,
    pub redacted: bool,
}

impl ProjectionDiffEntry {
    pub fn write_json(&self, w: &mut JsonWriter) {
        w.begin_obj();
        w.kv_str("target_uci", &self.target_uci);
        w.kv_str("executor", &self.executor);
        w.kv_str("authority", self.authority.as_str());
        w.kv_str("path", &self.path);
        w.kv_str("kind", self.kind.as_str());
        w.kv_opt_str("old_value", self.old_value.as_deref());
        w.kv_opt_str("new_value", self.new_value.as_deref());
        w.kv_bool("redacted", self.redacted);
        w.end_obj();
    }
}

/// Impact & executor fan-out summary aligned with `TxDiffResponse.impact`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct TxImpactSummary {
    pub affected_domains: Vec<String>,
    pub affected_executors: Vec<String>,
    pub shared_fault_domain_warnings: Vec<String>,
}

impl TxImpactSummary {
    pub fn write_json(&self, w: &mut JsonWriter) {
        w.begin_obj();
        w.key_arr("affected_domains");
        for d in &self.affected_domains {
            w.val_str(d);
        }
        w.end_arr();
        w.key_arr("affected_executors");
        for e in &self.affected_executors {
            w.val_str(e);
        }
        w.end_arr();
        w.key_arr("shared_fault_domain_warnings");
        for warn in &self.shared_fault_domain_warnings {
            w.val_str(warn);
        }
        w.end_arr();
        w.end_obj();
    }
}

/// Blocking conflict entry aligned with `TxDiffResponse.conflicts` and `ApiError` uppercase codes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TxDiffConflict {
    pub code: String,
    pub path: String,
    pub message: String,
}

impl TxDiffConflict {
    pub fn write_json(&self, w: &mut JsonWriter) {
        w.begin_obj();
        w.kv_str("code", &self.code);
        w.kv_str("path", &self.path);
        w.kv_str("message", &self.message);
        w.end_obj();
    }
}

// ---------------------------------------------------------------------------
// On-Demand `txguard` Auto-Timeout Rollback Contract
// ---------------------------------------------------------------------------

/// Lifecycle state of the on-demand `txguard` rollback watchdog.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TxGuardState {
    /// No `txguard` needed (pure Structured non-reachability edit).
    NotRequired,
    /// `txguard` process spawned and verifying WAL snapshot before projection apply.
    Arming,
    /// `txguard` completed READY handshake; projection may now proceed.
    Ready,
    /// Candidate applied; `txguard` counting down confirmation deadline.
    Observing,
    /// Explicit confirmation received; `txguard` disarmed cleanly.
    DisarmedConfirmed,
    /// Confirmation window elapsed; `txguard` triggered verified auto-rollback.
    TriggeredAutoRollback,
}

impl TxGuardState {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::NotRequired => "not_required",
            Self::Arming => "arming",
            Self::Ready => "ready",
            Self::Observing => "observing",
            Self::DisarmedConfirmed => "disarmed_confirmed",
            Self::TriggeredAutoRollback => "triggered_auto_rollback",
        }
    }

    pub fn from_str_name(s: &str) -> Self {
        match s.trim() {
            "arming" => Self::Arming,
            "ready" => Self::Ready,
            "observing" => Self::Observing,
            "disarmed_confirmed" => Self::DisarmedConfirmed,
            "triggered_auto_rollback" => Self::TriggeredAutoRollback,
            _ => Self::NotRequired,
        }
    }
}

/// Declarative on-demand `txguard` contract included in every `TxDiffResponse`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TxGuardContract {
    pub required: bool,
    pub state: TxGuardState,
    pub rollback_class: RollbackClass,
    pub confirm_timeout_secs: u64,
    pub ready_handshake_timeout_secs: u64,
    pub expected_management_path: String,
}

impl TxGuardContract {
    pub fn write_json(&self, w: &mut JsonWriter) {
        w.begin_obj();
        w.kv_bool("required", self.required);
        w.kv_str("state", self.state.as_str());
        w.kv_str("rollback_class", self.rollback_class.as_str());
        w.kv_u64("confirm_timeout_secs", self.confirm_timeout_secs);
        w.kv_u64(
            "ready_handshake_timeout_secs",
            self.ready_handshake_timeout_secs,
        );
        w.kv_str("expected_management_path", &self.expected_management_path);
        w.end_obj();
    }
}

/// Persisted `txguard` handshake record written atomically under `<state_dir>/txguard.toml`.
/// Enforces the `transaction-domains.yaml` write-sequence invariant:
/// `WAL fsynced -> spawn txguard -> verify READY handshake -> apply projection -> observe -> confirm/rollback`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TxGuardHandshake {
    pub tx_id: String,
    pub generation: u64,
    pub guard_pid: u32,
    pub state: TxGuardState,
    pub armed_at_sec: u64,
    pub deadline_sec: u64,
    pub expected_management_path: String,
}

const TXGUARD_FILE_NAME: &str = "txguard.toml";

impl TxGuardHandshake {
    pub fn arm_ready(
        state_dir: &Path,
        tx_id: impl Into<String>,
        generation: u64,
        guard_pid: u32,
        now_sec: u64,
        timeout_secs: u64,
        expected_management_path: impl Into<String>,
    ) -> Result<Self, String> {
        let hs = Self {
            tx_id: tx_id.into(),
            generation,
            guard_pid,
            state: TxGuardState::Ready,
            armed_at_sec: now_sec,
            deadline_sec: now_sec.saturating_add(timeout_secs.max(1)),
            expected_management_path: expected_management_path.into(),
        };
        hs.save(state_dir)?;
        Ok(hs)
    }

    pub fn transition(
        &mut self,
        state_dir: &Path,
        next_state: TxGuardState,
    ) -> Result<(), String> {
        self.state = next_state;
        self.save(state_dir)
    }

    /// True if confirmation deadline has elapsed while `txguard` is still armed/observing.
    pub fn should_auto_rollback(&self, now_sec: u64) -> bool {
        matches!(self.state, TxGuardState::Ready | TxGuardState::Observing)
            && now_sec >= self.deadline_sec
    }

    /// True iff `txguard` completed READY handshake for `(tx_id, generation)` and projection is allowed.
    pub fn verify_ready_for(&self, tx_id: &str, generation: u64) -> Result<(), String> {
        if self.tx_id != tx_id || self.generation != generation {
            return Err(format!(
                "txguard handshake mismatch: expected tx='{}' gen={}, found tx='{}' gen={}",
                tx_id, generation, self.tx_id, self.generation
            ));
        }
        if self.state != TxGuardState::Ready {
            return Err(format!(
                "txguard is not READY (current state: {})",
                self.state.as_str()
            ));
        }
        Ok(())
    }

    pub fn save(&self, state_dir: &Path) -> Result<(), String> {
        let mut t = TomlTable::new();
        t.insert("tx_id".into(), TomlValue::String(self.tx_id.clone()));
        t.insert("generation".into(), TomlValue::Int(self.generation as i64));
        t.insert("guard_pid".into(), TomlValue::Int(self.guard_pid as i64));
        t.insert(
            "state".into(),
            TomlValue::String(self.state.as_str().to_string()),
        );
        t.insert("armed_at_sec".into(), TomlValue::Int(self.armed_at_sec as i64));
        t.insert("deadline_sec".into(), TomlValue::Int(self.deadline_sec as i64));
        t.insert(
            "expected_management_path".into(),
            TomlValue::String(self.expected_management_path.clone()),
        );
        let mut root = TomlTable::new();
        root.insert("txguard".into(), TomlValue::Table(t));
        write_file_atomic(&state_dir.join(TXGUARD_FILE_NAME), &serialize_toml(&root))
    }

    pub fn load(state_dir: &Path) -> Result<Option<Self>, String> {
        let path = state_dir.join(TXGUARD_FILE_NAME);
        if !path.exists() {
            return Ok(None);
        }
        let text = fs::read_to_string(&path)
            .map_err(|e| format!("failed to read txguard handshake '{}': {e}", path.display()))?;
        let root = parse_toml(&text).map_err(|e| e.to_string())?;
        let Some(t) = root.get("txguard").and_then(|v| v.as_table()) else {
            return Ok(None);
        };
        Ok(Some(Self {
            tx_id: t
                .get("tx_id")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string(),
            generation: t.get("generation").and_then(|v| v.as_u64()).unwrap_or(0),
            guard_pid: t.get("guard_pid").and_then(|v| v.as_u64()).unwrap_or(0) as u32,
            state: TxGuardState::from_str_name(
                t.get("state").and_then(|v| v.as_str()).unwrap_or("not_required"),
            ),
            armed_at_sec: t.get("armed_at_sec").and_then(|v| v.as_u64()).unwrap_or(0),
            deadline_sec: t.get("deadline_sec").and_then(|v| v.as_u64()).unwrap_or(0),
            expected_management_path: t
                .get("expected_management_path")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string(),
        }))
    }
}

/// Complete structured preview response aligned with `openapi.yaml#/components/schemas/TxDiffResponse`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TxDiffResponse {
    pub request_id: String,
    pub base_generation: u64,
    pub capability_revision: String,
    pub normalized_changes: Vec<NormalizedChange>,
    pub projection_diff: Vec<ProjectionDiffEntry>,
    pub impact: TxImpactSummary,
    pub required_capabilities: Vec<String>,
    pub warnings: Vec<String>,
    pub conflicts: Vec<TxDiffConflict>,
    pub rollback_class: RollbackClass,
    pub estimated_disruption: String,
    pub confirmation_required: bool,
    pub expected_management_path: String,
    pub plan_revision: String,
    pub txguard: TxGuardContract,
}

impl TxDiffResponse {
    pub fn has_conflicts(&self) -> bool {
        !self.conflicts.is_empty()
    }

    pub fn to_json(&self) -> String {
        let mut w = JsonWriter::with_capacity(2048);
        w.begin_obj();
        w.kv_str("request_id", &self.request_id);
        w.kv_u64("base_generation", self.base_generation);
        w.kv_str("capability_revision", &self.capability_revision);
        w.key_arr("normalized_changes");
        for c in &self.normalized_changes {
            c.write_json(&mut w);
        }
        w.end_arr();
        w.key_arr("projection_diff");
        for p in &self.projection_diff {
            p.write_json(&mut w);
        }
        w.end_arr();
        w.key("impact");
        self.impact.write_json(&mut w);
        w.key_arr("required_capabilities");
        for cap in &self.required_capabilities {
            w.val_str(cap);
        }
        w.end_arr();
        w.key_arr("warnings");
        for warn in &self.warnings {
            w.val_str(warn);
        }
        w.end_arr();
        w.key_arr("conflicts");
        for conf in &self.conflicts {
            conf.write_json(&mut w);
        }
        w.end_arr();
        w.kv_str("rollback_class", self.rollback_class.as_str());
        w.kv_str("estimated_disruption", &self.estimated_disruption);
        w.kv_bool("confirmation_required", self.confirmation_required);
        w.kv_str("expected_management_path", &self.expected_management_path);
        w.kv_str("plan_revision", &self.plan_revision);
        w.key("txguard");
        self.txguard.write_json(&mut w);
        w.end_obj();
        w.into_string()
    }
}

struct DomainExecutionMeta {
    domain_id: &'static str,
    target_uci: &'static str,
    executor: &'static str,
    capability: &'static str,
    rollback_class: RollbackClass,
    default_confirm_secs: u64,
}

fn resolve_path_execution_meta(path: &str) -> DomainExecutionMeta {
    let root = path.split(['.', '[']).next().unwrap_or("");
    match root {
        "lan" => {
            if path.contains("dhcp") || path.contains("dns") || path.contains("static_leases") || path.contains("local_domain") {
                DomainExecutionMeta {
                    domain_id: "dhcp_dns_core",
                    target_uci: "dhcp",
                    executor: "txcfg-dhcp-dns",
                    capability: "lan.dhcp_dns",
                    rollback_class: RollbackClass::TxguardAutoRollback,
                    default_confirm_secs: 60,
                }
            } else {
                DomainExecutionMeta {
                    domain_id: "network_core",
                    target_uci: "network",
                    executor: "txcfg-network",
                    capability: "network.lan_bridge",
                    rollback_class: RollbackClass::TxguardAutoRollback,
                    default_confirm_secs: 60,
                }
            }
        }
        "wan" => DomainExecutionMeta {
            domain_id: "multiwan_routing",
            target_uci: "network",
            executor: "txcfg-multiwan",
            capability: "network.multiwan",
            rollback_class: RollbackClass::TxguardAutoRollback,
            default_confirm_secs: 60,
        },
        "wifi" => DomainExecutionMeta {
            domain_id: "wireless_core",
            target_uci: "wireless",
            executor: "txcfg-wireless",
            capability: "wifi.mt7996",
            rollback_class: RollbackClass::TxguardAutoRollback,
            default_confirm_secs: 90,
        },
        "firewall" => DomainExecutionMeta {
            domain_id: "firewall_core",
            target_uci: "firewall",
            executor: "txcfg-firewall",
            capability: "firewall.fw4",
            rollback_class: RollbackClass::TxguardAutoRollback,
            default_confirm_secs: 60,
        },
        "pon" => DomainExecutionMeta {
            domain_id: "pon_uplink",
            target_uci: "pon",
            executor: "txcfg-pon",
            capability: "pon.xgpon",
            rollback_class: RollbackClass::TxguardAutoRollback,
            default_confirm_secs: 90,
        },
        "control_plane" => DomainExecutionMeta {
            domain_id: "system_access",
            target_uci: "uhttpd",
            executor: "txcfg-access",
            capability: "control_plane.ferro_apid",
            rollback_class: RollbackClass::TxguardAutoRollback,
            default_confirm_secs: 60,
        },
        "system" => {
            if matches!(
                path,
                "system.ssh_enabled"
                    | "system.ssh_port"
                    | "system.http_port"
                    | "system.https_enabled"
                    | "system.admin_allow_lan"
            ) {
                DomainExecutionMeta {
                    domain_id: "system_access",
                    target_uci: "dropbear",
                    executor: "txcfg-access",
                    capability: "system.management_access",
                    rollback_class: RollbackClass::TxguardAutoRollback,
                    default_confirm_secs: 60,
                }
            } else {
                DomainExecutionMeta {
                    domain_id: "system_general",
                    target_uci: "system",
                    executor: "adapter-system",
                    capability: "system.general",
                    rollback_class: RollbackClass::SnapshotCompensate,
                    default_confirm_secs: 0,
                }
            }
        }
        "sqm" => {
            if path.contains("iptv") {
                DomainExecutionMeta {
                    domain_id: "iptv_service",
                    target_uci: "zte_iptv",
                    executor: "adapter-iptv",
                    capability: "iptv.multicast",
                    rollback_class: RollbackClass::MultiFileCompensate,
                    default_confirm_secs: 0,
                }
            } else {
                DomainExecutionMeta {
                    domain_id: "sqm_qos",
                    target_uci: "sqm-npu",
                    executor: "adapter-sqm",
                    capability: "npu.sqm_qos",
                    rollback_class: RollbackClass::SnapshotCompensate,
                    default_confirm_secs: 0,
                }
            }
        }
        "fttr" => DomainExecutionMeta {
            domain_id: "fttr_olt",
            target_uci: "zte_fttr",
            executor: "adapter-fttr-exclusive-owner",
            capability: "fttr.uni56_olt",
            rollback_class: RollbackClass::OpticalSafetyStateMachine,
            default_confirm_secs: 0,
        },
        "mesh" => DomainExecutionMeta {
            domain_id: "roaming_mesh",
            target_uci: "zte_roam",
            executor: "adapter-roam-mesh",
            capability: "wifi.roam_mesh",
            rollback_class: RollbackClass::SnapshotCompensate,
            default_confirm_secs: 0,
        },
        "storage" => DomainExecutionMeta {
            domain_id: "storage_fstab",
            target_uci: "fstab",
            executor: "adapter-storage",
            capability: "storage.usb_ksmbd",
            rollback_class: RollbackClass::DeviceValidatedCompensate,
            default_confirm_secs: 0,
        },
        _ => DomainExecutionMeta {
            domain_id: "third_party_extensions",
            target_uci: "external",
            executor: "d3-cgroup-sandbox",
            capability: "external.task_domain",
            rollback_class: RollbackClass::SnapshotCompensate,
            default_confirm_secs: 0,
        },
    }
}

fn expected_mgmt_url(cfg: &ZwrtConfig) -> String {
    if cfg.system.https_enabled {
        format!("https://{}:443", cfg.lan.ipaddr)
    } else if cfg.system.http_port == 80 {
        format!("http://{}", cfg.lan.ipaddr)
    } else {
        format!("http://{}:{}", cfg.lan.ipaddr, cfg.system.http_port)
    }
}

/// Evaluate a structured `TxDiffRequest` against `current` and `candidate` configs, producing
/// an OpenAPI-compliant `TxDiffResponse` with:
/// - Redacted change & projection diffs (NEVER echoing unsealed plaintext passwords/keys)
/// - Three-class authority conflict checking (`AUTHORITY_VIOLATION`)
/// - Stale generation check (`TX_CONFLICT` when `req.base_generation != live_generation`)
/// - Preflight validation conflicts (`PREFLIGHT_FAILED`)
/// - Affected domain & executor mapping + shared fault-domain reachability warnings
/// - On-demand `TxGuardContract` (`60s` / `90s` for `Managed`, `NotRequired` for pure `Structured`)
pub fn evaluate_tx_diff(
    current: &ZwrtConfig,
    candidate: &ZwrtConfig,
    req: &TxDiffRequest,
    live_generation: u64,
    registry: &AuthorityRegistry,
) -> TxDiffResponse {
    let raw_diff = diff_configs(current, candidate);
    let mut normalized_changes = Vec::with_capacity(raw_diff.len());
    let mut projection_diff = Vec::with_capacity(raw_diff.len());
    let mut affected_domains = BTreeSet::new();
    let mut affected_executors = BTreeSet::new();
    let mut required_capabilities = BTreeSet::new();
    let mut fault_warnings = BTreeSet::new();
    let mut warnings = Vec::new();
    let mut conflicts = Vec::new();

    if req.base_generation != live_generation {
        conflicts.push(TxDiffConflict {
            code: "TX_CONFLICT".to_string(),
            path: "base_generation".to_string(),
            message: format!(
                "base_generation={} does not match current HEAD generation {}",
                req.base_generation, live_generation
            ),
        });
    }

    let mut confirmation_required = false;
    let mut max_confirm_secs = 0u64;
    let mut rollback_class = RollbackClass::SnapshotCompensate;
    let mut any_redacted = false;

    for entry in &raw_diff.entries {
        let authority = registry.classify_config_path(&entry.path);
        let meta = resolve_path_execution_meta(&entry.path);

        let (old_redacted, old_was_redacted) = match &entry.old_value {
            Some(v) => {
                let (rv, red) = redact_value_for_path(&entry.path, v);
                (Some(rv), red)
            }
            None => (None, false),
        };
        let (new_redacted, new_was_redacted) = match &entry.new_value {
            Some(v) => {
                let (rv, red) = redact_value_for_path(&entry.path, v);
                (Some(rv), red)
            }
            None => (None, false),
        };
        let redacted = old_was_redacted || new_was_redacted;
        if redacted {
            any_redacted = true;
        }

        if authority == DomainAuthority::External {
            conflicts.push(TxDiffConflict {
                code: "AUTHORITY_VIOLATION".to_string(),
                path: entry.path.clone(),
                message: format!(
                    "path '{}' belongs to External authority and cannot be modified via declarative tx",
                    entry.path
                ),
            });
        }

        if authority.requires_confirmed_tx() {
            confirmation_required = true;
            max_confirm_secs = max_confirm_secs.max(meta.default_confirm_secs.max(60));
            rollback_class = RollbackClass::TxguardAutoRollback;
        } else if !confirmation_required {
            // Pick highest-specificity structured rollback class when no Managed domain is touched.
            rollback_class = match (rollback_class, meta.rollback_class) {
                (RollbackClass::OpticalSafetyStateMachine, _)
                | (_, RollbackClass::OpticalSafetyStateMachine) => {
                    RollbackClass::OpticalSafetyStateMachine
                }
                (RollbackClass::MultiFileCompensate, _)
                | (_, RollbackClass::MultiFileCompensate) => RollbackClass::MultiFileCompensate,
                (RollbackClass::DeviceValidatedCompensate, _)
                | (_, RollbackClass::DeviceValidatedCompensate) => {
                    RollbackClass::DeviceValidatedCompensate
                }
                _ => RollbackClass::SnapshotCompensate,
            };
        }

        affected_domains.insert(meta.domain_id.to_string());
        affected_executors.insert(meta.executor.to_string());
        required_capabilities.insert(meta.capability.to_string());

        if matches!(
            entry.path.as_str(),
            "lan.ipaddr"
                | "lan.cidr"
                | "lan.netmask"
                | "lan.ports"
                | "firewall.lan_input"
                | "system.ssh_port"
                | "system.http_port"
                | "system.https_enabled"
        ) {
            fault_warnings.insert(format!(
                "modifying '{}' affects management reachability fault domain; txguard auto-rollback armed",
                entry.path
            ));
        }

        normalized_changes.push(NormalizedChange {
            domain: meta.domain_id.to_string(),
            path: entry.path.clone(),
            authority,
            operation: entry.kind.to_tx_op(),
            old_value: old_redacted.clone(),
            new_value: new_redacted.clone(),
            redacted,
        });

        projection_diff.push(ProjectionDiffEntry {
            target_uci: meta.target_uci.to_string(),
            executor: meta.executor.to_string(),
            authority,
            path: entry.path.clone(),
            kind: entry.kind,
            old_value: old_redacted,
            new_value: new_redacted,
            redacted,
        });
    }

    // Also inspect any explicit request-level External domain changes even if config diff was empty.
    for item in &req.changes {
        let auth = registry.classify_uci_package(&item.domain);
        if auth == DomainAuthority::External
            && !conflicts.iter().any(|c| c.path == item.domain)
        {
            conflicts.push(TxDiffConflict {
                code: "AUTHORITY_VIOLATION".to_string(),
                path: item.domain.clone(),
                message: format!(
                    "requested change on External domain '{}' is forbidden in declarative transactions",
                    item.domain
                ),
            });
        }
    }

    // Run preflight validation on candidate and fold errors into conflicts, warnings into warnings.
    let preflight = preflight_check(candidate);
    for issue in &preflight.issues {
        match issue.severity {
            crate::validate::IssueSeverity::Error => {
                conflicts.push(TxDiffConflict {
                    code: issue.code.clone(),
                    path: issue.path.clone(),
                    message: issue.message.clone(),
                });
            }
            crate::validate::IssueSeverity::Warning => {
                warnings.push(format!("{} ({}): {}", issue.code, issue.path, issue.message));
            }
        }
    }

    if any_redacted {
        warnings.push(
            "sensitive plaintext fields were redacted in preview; seal into SecretVault before disk persistence"
                .to_string(),
        );
    }

    let estimated_disruption = if affected_domains.contains("network_core")
        || affected_domains.contains("system_access")
    {
        "management_reconnect_expected"
    } else if affected_domains.contains("multiwan_routing")
        || affected_domains.contains("pon_uplink")
    {
        "wan_redial_expected"
    } else if affected_domains.contains("wireless_core") {
        "wireless_reassoc_expected"
    } else if !normalized_changes.is_empty() {
        "service_reload"
    } else {
        "none"
    }
    .to_string();

    let expected_management_path = expected_mgmt_url(candidate);
    let confirm_timeout_secs = if confirmation_required {
        max_confirm_secs.max(candidate.control_plane.require_confirm_secs)
    } else {
        0
    };

    let txguard = TxGuardContract {
        required: confirmation_required,
        state: if confirmation_required {
            TxGuardState::Arming
        } else {
            TxGuardState::NotRequired
        },
        rollback_class,
        confirm_timeout_secs,
        ready_handshake_timeout_secs: if confirmation_required { 5 } else { 0 },
        expected_management_path: expected_management_path.clone(),
    };

    // Deterministic plan revision hash over base_generation + capability_revision + normalized changes
    let mut digest_src = format!(
        "gen={}|cap={}|",
        req.base_generation, req.capability_revision
    );
    for c in &normalized_changes {
        digest_src.push_str(&format!(
            "{}:{}={:?}->{:?};",
            c.path,
            c.operation.as_str(),
            c.old_value,
            c.new_value
        ));
    }
    let plan_revision = format!("plan-{}", &sha256_hex(digest_src.as_bytes())[..16]);

    TxDiffResponse {
        request_id: req.request_id.clone(),
        base_generation: req.base_generation,
        capability_revision: req.capability_revision.clone(),
        normalized_changes,
        projection_diff,
        impact: TxImpactSummary {
            affected_domains: affected_domains.into_iter().collect(),
            affected_executors: affected_executors.into_iter().collect(),
            shared_fault_domain_warnings: fault_warnings.into_iter().collect(),
        },
        required_capabilities: required_capabilities.into_iter().collect(),
        warnings,
        conflicts,
        rollback_class,
        estimated_disruption,
        confirmation_required,
        expected_management_path,
        plan_revision,
        txguard,
    }
}
