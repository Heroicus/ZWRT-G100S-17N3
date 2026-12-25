// SPDX-License-Identifier: GPL-2.0-only
//! Canonical contract schemas shared by `ferro-upgrade`, `ferro-pkg-restore`, and `ferro-apid`.

use crate::json::{self, JsonValue};
use crate::sha256::is_valid_sha256_hex;

pub const FERRO_MANIFEST_REL_PATH: &str = "etc/backup/ferro-manifest.json";
pub const FERRO_MANIFEST_SCHEMA: &str = "ferro-backup/v1";

pub const PKG_RESTORE_MANIFEST_REL_PATH: &str = "etc/backup/pkg-restore-manifest.json";
pub const PKG_RESTORE_MANIFEST_SCHEMA: u64 = 1;

pub const PKG_RESTORE_STATE_REL_PATH: &str = "etc/backup/pkg-restore-state.json";
pub const PKG_RESTORE_STATUS_RUN_PATH: &str = "/run/ferro/pkg-restore-status.json";

pub const CONFIG_RESTORED_MARKER_PATH: &str = "/overlay/.zwrt/config-restored.json";
pub const FERRO_APK_LOCK_PATH: &str = "/var/lock/ferro-apk.lock";
pub const FERRO_PKG_RESTORE_LOCK_PATH: &str = "/var/lock/ferro-pkg-restore.lock";

/// Strict APK/OpenWrt package name validator: `^[a-zA-Z0-9][a-zA-Z0-9._+-]{0,95}$`.
/// Rejects empty strings, leading `-`/`.`/`_`/`+`, flag injections (`--allow-untrusted`),
/// globs (`*`), path traversals (`../`), whitespace, and non-ASCII characters.
pub fn is_valid_pkg_name(name: &str) -> bool {
    let bytes = name.as_bytes();
    if bytes.is_empty() || bytes.len() > 96 {
        return false;
    }
    if !bytes[0].is_ascii_alphanumeric() {
        return false;
    }
    bytes[1..]
        .iter()
        .all(|&b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'+' | b'-'))
}

// ============================================================================
// 1. FerroBackupManifest (etc/backup/ferro-manifest.json)
// ============================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BackupProfile {
    Upgrade,
    WebConfig,
}

impl BackupProfile {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Upgrade => "upgrade",
            Self::WebConfig => "web-config",
        }
    }

    pub fn from_str(s: &str) -> Result<Self, String> {
        match s {
            "upgrade" => Ok(Self::Upgrade),
            "web-config" => Ok(Self::WebConfig),
            other => Err(format!("invalid backup profile '{other}'")),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ManifestEntry {
    pub path: String,
    pub kind: String,
    pub mode: u32,
    pub size: u64,
    pub sha256: Option<String>,
    pub link_target: Option<String>,
}

impl ManifestEntry {
    pub fn to_json(&self) -> JsonValue {
        let mut fields = vec![
            ("path".to_string(), JsonValue::Str(self.path.clone())),
            ("kind".to_string(), JsonValue::Str(self.kind.clone())),
            ("mode".to_string(), JsonValue::Uint(self.mode as u64)),
            ("size".to_string(), JsonValue::Uint(self.size)),
        ];
        if let Some(ref h) = self.sha256 {
            fields.push(("sha256".to_string(), JsonValue::Str(h.clone())));
        }
        if let Some(ref t) = self.link_target {
            fields.push(("link_target".to_string(), JsonValue::Str(t.clone())));
        }
        JsonValue::Object(fields)
    }

    pub fn from_json(v: &JsonValue) -> Result<Self, String> {
        let path = req_str(v, "path")?;
        let kind = req_str(v, "kind")?;
        let mode = v
            .get_u64("mode")
            .ok_or_else(|| "manifest entry missing 'mode'".to_string())? as u32;
        let size = v
            .get_u64("size")
            .ok_or_else(|| "manifest entry missing 'size'".to_string())?;
        let sha256 = opt_str(v, "sha256")?;
        if let Some(ref h) = sha256 {
            if !is_valid_sha256_hex(h) {
                return Err(format!("invalid sha256 digest for entry '{path}'"));
            }
        }
        let link_target = opt_str(v, "link_target")?;
        Ok(Self {
            path,
            kind,
            mode,
            size,
            sha256: sha256.map(|s| s.to_ascii_lowercase()),
            link_target,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SkippedItem {
    pub path: String,
    pub reason: String,
}

impl SkippedItem {
    pub fn to_json(&self) -> JsonValue {
        JsonValue::Object(vec![
            ("path".to_string(), JsonValue::Str(self.path.clone())),
            ("reason".to_string(), JsonValue::Str(self.reason.clone())),
        ])
    }

    pub fn from_json(v: &JsonValue) -> Result<Self, String> {
        Ok(Self {
            path: req_str(v, "path")?,
            reason: req_str(v, "reason")?,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FerroBackupManifest {
    pub schema: String,
    pub profile: BackupProfile,
    pub board: String,
    pub compat_version: String,
    pub ferro_version: String,
    pub created_at: u64,
    pub config_entry_count: u64,
    pub total_uncompressed_bytes: u64,
    pub preserved_binaries: Vec<String>,
    pub skipped: Vec<SkippedItem>,
    pub entries: Vec<ManifestEntry>,
}

impl FerroBackupManifest {
    pub fn to_json(&self) -> JsonValue {
        JsonValue::Object(vec![
            ("schema".to_string(), JsonValue::Str(self.schema.clone())),
            (
                "profile".to_string(),
                JsonValue::Str(self.profile.as_str().to_string()),
            ),
            ("board".to_string(), JsonValue::Str(self.board.clone())),
            (
                "compat_version".to_string(),
                JsonValue::Str(self.compat_version.clone()),
            ),
            (
                "ferro_version".to_string(),
                JsonValue::Str(self.ferro_version.clone()),
            ),
            ("created_at".to_string(), JsonValue::Uint(self.created_at)),
            (
                "config_entry_count".to_string(),
                JsonValue::Uint(self.config_entry_count),
            ),
            (
                "total_uncompressed_bytes".to_string(),
                JsonValue::Uint(self.total_uncompressed_bytes),
            ),
            (
                "preserved_binaries".to_string(),
                str_vec_to_json(&self.preserved_binaries),
            ),
            (
                "skipped".to_string(),
                JsonValue::Array(self.skipped.iter().map(SkippedItem::to_json).collect()),
            ),
            (
                "entries".to_string(),
                JsonValue::Array(self.entries.iter().map(ManifestEntry::to_json).collect()),
            ),
        ])
    }

    pub fn to_json_string(&self) -> String {
        self.to_json().to_json_string()
    }

    pub fn to_json_pretty(&self) -> String {
        self.to_json().to_json_pretty()
    }

    pub fn from_json(v: &JsonValue) -> Result<Self, String> {
        let schema = req_str(v, "schema")?;
        if schema != FERRO_MANIFEST_SCHEMA {
            return Err(format!(
                "unsupported ferro backup manifest schema '{schema}' (expected '{FERRO_MANIFEST_SCHEMA}')"
            ));
        }
        let profile = BackupProfile::from_str(&req_str(v, "profile")?)?;
        let board = opt_str(v, "board")?.unwrap_or_default();
        let compat_version = opt_str(v, "compat_version")?.unwrap_or_default();
        let ferro_version = opt_str(v, "ferro_version")?.unwrap_or_default();
        let created_at = v.get_u64("created_at").unwrap_or(0);
        let config_entry_count = v
            .get_u64("config_entry_count")
            .ok_or_else(|| "ferro backup manifest missing 'config_entry_count'".to_string())?;
        let total_uncompressed_bytes = v
            .get_u64("total_uncompressed_bytes")
            .ok_or_else(|| "ferro backup manifest missing 'total_uncompressed_bytes'".to_string())?;
        let preserved_binaries = opt_str_vec(v, "preserved_binaries")?;
        let skipped = match v.get("skipped") {
            Some(JsonValue::Array(arr)) => arr
                .iter()
                .map(SkippedItem::from_json)
                .collect::<Result<Vec<_>, _>>()?,
            None | Some(JsonValue::Null) => Vec::new(),
            _ => return Err("ferro backup manifest 'skipped' must be an array".to_string()),
        };
        let entries_arr = v
            .get_array("entries")
            .ok_or_else(|| "ferro backup manifest missing 'entries' array".to_string())?;
        let entries = entries_arr
            .iter()
            .map(ManifestEntry::from_json)
            .collect::<Result<Vec<_>, _>>()?;

        Ok(Self {
            schema,
            profile,
            board,
            compat_version,
            ferro_version,
            created_at,
            config_entry_count,
            total_uncompressed_bytes,
            preserved_binaries,
            skipped,
            entries,
        })
    }

    pub fn parse(raw: &str) -> Result<Self, String> {
        let v = json::parse(raw)?;
        Self::from_json(&v)
    }
}

// ============================================================================
// 2. PkgRestoreManifest (etc/backup/pkg-restore-manifest.json)
// ============================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RestoreSource {
    Sysupgrade,
    WebBackup,
    LegacySynthesized,
}

impl RestoreSource {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Sysupgrade => "sysupgrade",
            Self::WebBackup => "web_backup",
            Self::LegacySynthesized => "legacy_synthesized",
        }
    }

    pub fn from_str(s: &str) -> Result<Self, String> {
        match s {
            "sysupgrade" => Ok(Self::Sysupgrade),
            "web_backup" => Ok(Self::WebBackup),
            "legacy_synthesized" => Ok(Self::LegacySynthesized),
            other => Err(format!("invalid restore source '{other}'")),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CustomApkKey {
    pub name: String,
    pub sha256: String,
}

impl CustomApkKey {
    pub fn to_json(&self) -> JsonValue {
        JsonValue::Object(vec![
            ("name".to_string(), JsonValue::Str(self.name.clone())),
            ("sha256".to_string(), JsonValue::Str(self.sha256.clone())),
        ])
    }

    pub fn from_json(v: &JsonValue) -> Result<Self, String> {
        let name = req_str(v, "name")?;
        let sha256 = req_str(v, "sha256")?;
        if !is_valid_sha256_hex(&sha256) {
            return Err(format!("invalid sha256 for custom APK key '{name}'"));
        }
        Ok(Self {
            name,
            sha256: sha256.to_ascii_lowercase(),
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RawBinaryEntry {
    pub id: String,
    pub path: String,
    pub sha256: Option<String>,
    pub size: u64,
    pub status: String,
    pub skip_reason: Option<String>,
    pub init_script: Option<String>,
    pub enabled: bool,
}

impl RawBinaryEntry {
    pub fn to_json(&self) -> JsonValue {
        let mut fields = vec![
            ("id".to_string(), JsonValue::Str(self.id.clone())),
            ("path".to_string(), JsonValue::Str(self.path.clone())),
        ];
        if let Some(ref h) = self.sha256 {
            fields.push(("sha256".to_string(), JsonValue::Str(h.clone())));
        }
        fields.push(("size".to_string(), JsonValue::Uint(self.size)));
        fields.push(("status".to_string(), JsonValue::Str(self.status.clone())));
        if let Some(ref r) = self.skip_reason {
            fields.push(("skip_reason".to_string(), JsonValue::Str(r.clone())));
        }
        if let Some(ref s) = self.init_script {
            fields.push(("init_script".to_string(), JsonValue::Str(s.clone())));
        }
        fields.push(("enabled".to_string(), JsonValue::Bool(self.enabled)));
        JsonValue::Object(fields)
    }

    pub fn from_json(v: &JsonValue) -> Result<Self, String> {
        let id = req_str(v, "id")?;
        let path = req_str(v, "path")?;
        let sha256 = opt_str(v, "sha256")?;
        if let Some(ref h) = sha256 {
            if !is_valid_sha256_hex(h) {
                return Err(format!("invalid sha256 for raw binary '{id}'"));
            }
        }
        let size = v.get_u64("size").unwrap_or(0);
        let status = req_str(v, "status")?;
        let skip_reason = opt_str(v, "skip_reason")?;
        let init_script = opt_str(v, "init_script")?;
        let enabled = v.get_bool("enabled").unwrap_or(false);
        Ok(Self {
            id,
            path,
            sha256: sha256.map(|s| s.to_ascii_lowercase()),
            size,
            status,
            skip_reason,
            init_script,
            enabled,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GeoAssetEntry {
    pub path: String,
    pub sha256: Option<String>,
    pub size: u64,
    pub status: String,
    pub skip_reason: Option<String>,
}

impl GeoAssetEntry {
    pub fn to_json(&self) -> JsonValue {
        let mut fields = vec![("path".to_string(), JsonValue::Str(self.path.clone()))];
        if let Some(ref h) = self.sha256 {
            fields.push(("sha256".to_string(), JsonValue::Str(h.clone())));
        }
        if self.size > 0 {
            fields.push(("size".to_string(), JsonValue::Uint(self.size)));
        }
        fields.push(("status".to_string(), JsonValue::Str(self.status.clone())));
        if let Some(ref r) = self.skip_reason {
            fields.push(("skip_reason".to_string(), JsonValue::Str(r.clone())));
        }
        JsonValue::Object(fields)
    }

    pub fn from_json(v: &JsonValue) -> Result<Self, String> {
        let path = req_str(v, "path")?;
        let sha256 = opt_str(v, "sha256")?;
        if let Some(ref h) = sha256 {
            if !is_valid_sha256_hex(h) {
                return Err(format!("invalid sha256 for geo asset '{path}'"));
            }
        }
        let size = v.get_u64("size").unwrap_or(0);
        let status = req_str(v, "status")?;
        let skip_reason = opt_str(v, "skip_reason")?;
        Ok(Self {
            path,
            sha256: sha256.map(|s| s.to_ascii_lowercase()),
            size,
            status,
            skip_reason,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PkgRestoreManifest {
    pub schema: u64,
    pub source: RestoreSource,
    pub created_at: u64,
    pub from_version: String,
    pub from_kernel: String,
    pub from_vermagic: String,
    pub board: String,
    pub apk_world: Vec<String>,
    pub disabled_services: Vec<String>,
    pub custom_apk_keys: Vec<CustomApkKey>,
    pub raw_binaries: Vec<RawBinaryEntry>,
    pub geo_assets: Vec<GeoAssetEntry>,
}

impl PkgRestoreManifest {
    pub fn to_json(&self) -> JsonValue {
        JsonValue::Object(vec![
            ("schema".to_string(), JsonValue::Uint(self.schema)),
            (
                "source".to_string(),
                JsonValue::Str(self.source.as_str().to_string()),
            ),
            ("created_at".to_string(), JsonValue::Uint(self.created_at)),
            (
                "from_version".to_string(),
                JsonValue::Str(self.from_version.clone()),
            ),
            (
                "from_kernel".to_string(),
                JsonValue::Str(self.from_kernel.clone()),
            ),
            (
                "from_vermagic".to_string(),
                JsonValue::Str(self.from_vermagic.clone()),
            ),
            ("board".to_string(), JsonValue::Str(self.board.clone())),
            ("apk_world".to_string(), str_vec_to_json(&self.apk_world)),
            (
                "disabled_services".to_string(),
                str_vec_to_json(&self.disabled_services),
            ),
            (
                "custom_apk_keys".to_string(),
                JsonValue::Array(
                    self.custom_apk_keys
                        .iter()
                        .map(CustomApkKey::to_json)
                        .collect(),
                ),
            ),
            (
                "raw_binaries".to_string(),
                JsonValue::Array(
                    self.raw_binaries
                        .iter()
                        .map(RawBinaryEntry::to_json)
                        .collect(),
                ),
            ),
            (
                "geo_assets".to_string(),
                JsonValue::Array(self.geo_assets.iter().map(GeoAssetEntry::to_json).collect()),
            ),
        ])
    }

    pub fn to_json_string(&self) -> String {
        self.to_json().to_json_string()
    }

    pub fn to_json_pretty(&self) -> String {
        self.to_json().to_json_pretty()
    }

    pub fn from_json(v: &JsonValue) -> Result<Self, String> {
        let schema = v
            .get_u64("schema")
            .ok_or_else(|| "pkg-restore-manifest missing 'schema'".to_string())?;
        if schema != PKG_RESTORE_MANIFEST_SCHEMA {
            return Err(format!(
                "unsupported pkg-restore-manifest schema {schema} (expected {PKG_RESTORE_MANIFEST_SCHEMA})"
            ));
        }
        let source = RestoreSource::from_str(&req_str(v, "source")?)?;
        let created_at = v.get_u64("created_at").unwrap_or(0);
        let from_version = opt_str(v, "from_version")?.unwrap_or_default();
        let from_kernel = opt_str(v, "from_kernel")?.unwrap_or_default();
        let from_vermagic = opt_str(v, "from_vermagic")?.unwrap_or_default();
        let board = opt_str(v, "board")?.unwrap_or_default();
        let apk_world = opt_str_vec(v, "apk_world")?;
        for pkg in &apk_world {
            if !is_valid_pkg_name(pkg) {
                return Err(format!("invalid package name '{pkg}' in apk_world"));
            }
        }
        let disabled_services = opt_str_vec(v, "disabled_services")?;
        let custom_apk_keys = match v.get("custom_apk_keys") {
            Some(JsonValue::Array(arr)) => arr
                .iter()
                .map(CustomApkKey::from_json)
                .collect::<Result<Vec<_>, _>>()?,
            None | Some(JsonValue::Null) => Vec::new(),
            _ => return Err("pkg-restore-manifest 'custom_apk_keys' must be an array".to_string()),
        };
        let raw_binaries = match v.get("raw_binaries") {
            Some(JsonValue::Array(arr)) => arr
                .iter()
                .map(RawBinaryEntry::from_json)
                .collect::<Result<Vec<_>, _>>()?,
            None | Some(JsonValue::Null) => Vec::new(),
            _ => return Err("pkg-restore-manifest 'raw_binaries' must be an array".to_string()),
        };
        let geo_assets = match v.get("geo_assets") {
            Some(JsonValue::Array(arr)) => arr
                .iter()
                .map(GeoAssetEntry::from_json)
                .collect::<Result<Vec<_>, _>>()?,
            None | Some(JsonValue::Null) => Vec::new(),
            _ => return Err("pkg-restore-manifest 'geo_assets' must be an array".to_string()),
        };

        Ok(Self {
            schema,
            source,
            created_at,
            from_version,
            from_kernel,
            from_vermagic,
            board,
            apk_world,
            disabled_services,
            custom_apk_keys,
            raw_binaries,
            geo_assets,
        })
    }

    pub fn parse(raw: &str) -> Result<Self, String> {
        let v = json::parse(raw)?;
        Self::from_json(&v)
    }
}

// ============================================================================
// 3. PkgRestoreState (etc/backup/pkg-restore-state.json & /run/ferro/...)
// ============================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TerminalReason {
    NotFound,
    AbiMismatch,
    LocalKmodsDisabled,
    NoSpace,
    RemovedByUser,
}

impl TerminalReason {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::NotFound => "not_found",
            Self::AbiMismatch => "abi_mismatch",
            Self::LocalKmodsDisabled => "local_kmods_disabled",
            Self::NoSpace => "no_space",
            Self::RemovedByUser => "removed_by_user",
        }
    }

    pub fn from_str(s: &str) -> Result<Self, String> {
        match s {
            "not_found" => Ok(Self::NotFound),
            "abi_mismatch" => Ok(Self::AbiMismatch),
            "local_kmods_disabled" => Ok(Self::LocalKmodsDisabled),
            "no_space" => Ok(Self::NoSpace),
            "removed_by_user" => Ok(Self::RemovedByUser),
            other => Err(format!("invalid terminal reason '{other}'")),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PkgItemStatus {
    Pending,
    Installed,
    SatisfiedInRom,
    FailedTransient,
    FailedTerminal(TerminalReason),
}

impl PkgItemStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Pending => "pending",
            Self::Installed => "installed",
            Self::SatisfiedInRom => "satisfied_in_rom",
            Self::FailedTransient => "failed_transient",
            Self::FailedTerminal(_) => "failed_terminal",
        }
    }

    pub fn terminal_reason(self) -> Option<TerminalReason> {
        match self {
            Self::FailedTerminal(r) => Some(r),
            _ => None,
        }
    }

    pub fn is_done(self) -> bool {
        matches!(
            self,
            Self::Installed | Self::SatisfiedInRom | Self::FailedTerminal(_)
        )
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RestoreOverallState {
    Idle,
    Pending,
    WaitingWan,
    WaitingNtp,
    Running,
    Completed,
    CompletedWithWarnings,
    Failed,
}

impl RestoreOverallState {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Idle => "idle",
            Self::Pending => "pending",
            Self::WaitingWan => "waiting_wan",
            Self::WaitingNtp => "waiting_ntp",
            Self::Running => "running",
            Self::Completed => "completed",
            Self::CompletedWithWarnings => "completed_with_warnings",
            Self::Failed => "failed",
        }
    }

    pub fn from_str(s: &str) -> Result<Self, String> {
        match s {
            "idle" => Ok(Self::Idle),
            "pending" => Ok(Self::Pending),
            "waiting_wan" => Ok(Self::WaitingWan),
            "waiting_ntp" => Ok(Self::WaitingNtp),
            "running" => Ok(Self::Running),
            "completed" => Ok(Self::Completed),
            "completed_with_warnings" => Ok(Self::CompletedWithWarnings),
            "failed" => Ok(Self::Failed),
            other => Err(format!("invalid restore overall state '{other}'")),
        }
    }

    pub fn is_completed(self) -> bool {
        matches!(self, Self::Completed | Self::CompletedWithWarnings)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PkgItemState {
    pub name: String,
    pub status: PkgItemStatus,
    pub detail: Option<String>,
    pub attempts: u32,
}

impl PkgItemState {
    pub fn to_json(&self) -> JsonValue {
        let mut fields = vec![
            ("name".to_string(), JsonValue::Str(self.name.clone())),
            (
                "status".to_string(),
                JsonValue::Str(self.status.as_str().to_string()),
            ),
        ];
        if let Some(reason) = self.status.terminal_reason() {
            fields.push((
                "terminal_reason".to_string(),
                JsonValue::Str(reason.as_str().to_string()),
            ));
        }
        if let Some(ref d) = self.detail {
            fields.push(("detail".to_string(), JsonValue::Str(d.clone())));
        }
        fields.push(("attempts".to_string(), JsonValue::Uint(self.attempts as u64)));
        JsonValue::Object(fields)
    }

    pub fn from_json(v: &JsonValue) -> Result<Self, String> {
        let name = req_str(v, "name")?;
        if !is_valid_pkg_name(&name) {
            return Err(format!("invalid package name '{name}' in restore state"));
        }
        let status_str = req_str(v, "status")?;
        let status = match status_str.as_str() {
            "pending" => PkgItemStatus::Pending,
            "installed" => PkgItemStatus::Installed,
            "satisfied_in_rom" => PkgItemStatus::SatisfiedInRom,
            "failed_transient" => PkgItemStatus::FailedTransient,
            "failed_terminal" => {
                let r = req_str(v, "terminal_reason")?;
                PkgItemStatus::FailedTerminal(TerminalReason::from_str(&r)?)
            }
            other => return Err(format!("invalid pkg item status '{other}'")),
        };
        let detail = opt_str(v, "detail")?;
        let attempts = v.get_u64("attempts").unwrap_or(0) as u32;
        Ok(Self {
            name,
            status,
            detail,
            attempts,
        })
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct PkgRestoreCounts {
    pub total: usize,
    pub installed: usize,
    pub satisfied_in_rom: usize,
    pub pending: usize,
    pub failed_transient: usize,
    pub failed_terminal: usize,
}

impl PkgRestoreCounts {
    pub fn to_json(&self) -> JsonValue {
        JsonValue::Object(vec![
            ("total".to_string(), JsonValue::Uint(self.total as u64)),
            (
                "installed".to_string(),
                JsonValue::Uint(self.installed as u64),
            ),
            (
                "satisfied_in_rom".to_string(),
                JsonValue::Uint(self.satisfied_in_rom as u64),
            ),
            ("pending".to_string(), JsonValue::Uint(self.pending as u64)),
            (
                "failed_transient".to_string(),
                JsonValue::Uint(self.failed_transient as u64),
            ),
            (
                "failed_terminal".to_string(),
                JsonValue::Uint(self.failed_terminal as u64),
            ),
        ])
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PkgRestoreState {
    pub schema: u64,
    pub state: RestoreOverallState,
    pub reason: Option<String>,
    pub updated_at: u64,
    pub dismissed: bool,
    pub npu_offload_rearmed: bool,
    pub items: Vec<PkgItemState>,
    pub raw_binaries: Vec<RawBinaryEntry>,
    pub geo_assets: Vec<GeoAssetEntry>,
}

impl PkgRestoreState {
    pub fn counts(&self) -> PkgRestoreCounts {
        let mut c = PkgRestoreCounts {
            total: self.items.len(),
            ..Default::default()
        };
        for item in &self.items {
            match item.status {
                PkgItemStatus::Installed => c.installed += 1,
                PkgItemStatus::SatisfiedInRom => c.satisfied_in_rom += 1,
                PkgItemStatus::Pending => c.pending += 1,
                PkgItemStatus::FailedTransient => c.failed_transient += 1,
                PkgItemStatus::FailedTerminal(_) => c.failed_terminal += 1,
            }
        }
        c
    }

    /// Mark `pkg_name` as `FailedTerminal(RemovedByUser)` if tracked so background restore
    /// never re-installs a package the user explicitly uninstalled.
    pub fn mark_removed_by_user(&mut self, pkg_name: &str) -> bool {
        if let Some(item) = self.items.iter_mut().find(|i| i.name == pkg_name) {
            item.status = PkgItemStatus::FailedTerminal(TerminalReason::RemovedByUser);
            item.detail = Some("removed by user".to_string());
            true
        } else {
            false
        }
    }

    pub fn to_json(&self) -> JsonValue {
        let mut fields = vec![
            ("schema".to_string(), JsonValue::Uint(self.schema)),
            (
                "state".to_string(),
                JsonValue::Str(self.state.as_str().to_string()),
            ),
        ];
        if let Some(ref r) = self.reason {
            fields.push(("reason".to_string(), JsonValue::Str(r.clone())));
        }
        fields.push(("updated_at".to_string(), JsonValue::Uint(self.updated_at)));
        fields.push(("dismissed".to_string(), JsonValue::Bool(self.dismissed)));
        fields.push((
            "npu_offload_rearmed".to_string(),
            JsonValue::Bool(self.npu_offload_rearmed),
        ));
        fields.push(("counts".to_string(), self.counts().to_json()));
        fields.push((
            "items".to_string(),
            JsonValue::Array(self.items.iter().map(PkgItemState::to_json).collect()),
        ));
        fields.push((
            "raw_binaries".to_string(),
            JsonValue::Array(
                self.raw_binaries
                    .iter()
                    .map(RawBinaryEntry::to_json)
                    .collect(),
            ),
        ));
        fields.push((
            "geo_assets".to_string(),
            JsonValue::Array(self.geo_assets.iter().map(GeoAssetEntry::to_json).collect()),
        ));
        JsonValue::Object(fields)
    }

    pub fn to_json_string(&self) -> String {
        self.to_json().to_json_string()
    }

    pub fn to_json_pretty(&self) -> String {
        self.to_json().to_json_pretty()
    }

    pub fn from_json(v: &JsonValue) -> Result<Self, String> {
        let schema = v.get_u64("schema").unwrap_or(1);
        if schema != 1 {
            return Err(format!("unsupported pkg-restore-state schema {schema}"));
        }
        let state = RestoreOverallState::from_str(&req_str(v, "state")?)?;
        let reason = opt_str(v, "reason")?;
        let updated_at = v.get_u64("updated_at").unwrap_or(0);
        let dismissed = v.get_bool("dismissed").unwrap_or(false);
        let npu_offload_rearmed = v.get_bool("npu_offload_rearmed").unwrap_or(false);
        let items = match v.get("items") {
            Some(JsonValue::Array(arr)) => arr
                .iter()
                .map(PkgItemState::from_json)
                .collect::<Result<Vec<_>, _>>()?,
            None | Some(JsonValue::Null) => Vec::new(),
            _ => return Err("pkg-restore-state 'items' must be an array".to_string()),
        };
        let raw_binaries = match v.get("raw_binaries") {
            Some(JsonValue::Array(arr)) => arr
                .iter()
                .map(RawBinaryEntry::from_json)
                .collect::<Result<Vec<_>, _>>()?,
            None | Some(JsonValue::Null) => Vec::new(),
            _ => return Err("pkg-restore-state 'raw_binaries' must be an array".to_string()),
        };
        let geo_assets = match v.get("geo_assets") {
            Some(JsonValue::Array(arr)) => arr
                .iter()
                .map(GeoAssetEntry::from_json)
                .collect::<Result<Vec<_>, _>>()?,
            None | Some(JsonValue::Null) => Vec::new(),
            _ => return Err("pkg-restore-state 'geo_assets' must be an array".to_string()),
        };
        Ok(Self {
            schema,
            state,
            reason,
            updated_at,
            dismissed,
            npu_offload_rearmed,
            items,
            raw_binaries,
            geo_assets,
        })
    }

    pub fn parse(raw: &str) -> Result<Self, String> {
        let v = json::parse(raw)?;
        Self::from_json(&v)
    }
}

// ============================================================================
// 4. ConfigRestoredMarker (/overlay/.zwrt/config-restored.json)
// ============================================================================

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConfigRestoredMarker {
    pub status: String,
    pub boot_id: String,
    pub archive_sha256: String,
}

impl ConfigRestoredMarker {
    pub fn is_ok(&self) -> bool {
        self.status == "ok"
    }

    pub fn to_json(&self) -> JsonValue {
        JsonValue::Object(vec![
            ("status".to_string(), JsonValue::Str(self.status.clone())),
            ("boot_id".to_string(), JsonValue::Str(self.boot_id.clone())),
            (
                "archive_sha256".to_string(),
                JsonValue::Str(self.archive_sha256.clone()),
            ),
        ])
    }

    pub fn to_json_string(&self) -> String {
        self.to_json().to_json_string()
    }

    pub fn from_json(v: &JsonValue) -> Result<Self, String> {
        let status = req_str(v, "status")?;
        if status != "ok" && status != "failed" {
            return Err(format!("invalid config-restored status '{status}'"));
        }
        let boot_id = req_str(v, "boot_id")?;
        let archive_sha256 = req_str(v, "archive_sha256")?;
        if !archive_sha256.is_empty() && !is_valid_sha256_hex(&archive_sha256) {
            return Err("invalid archive_sha256 in config-restored marker".to_string());
        }
        Ok(Self {
            status,
            boot_id,
            archive_sha256: archive_sha256.to_ascii_lowercase(),
        })
    }

    pub fn parse(raw: &str) -> Result<Self, String> {
        let v = json::parse(raw)?;
        Self::from_json(&v)
    }
}

// ============================================================================
// Shared JSON extraction helpers
// ============================================================================

fn req_str(v: &JsonValue, key: &str) -> Result<String, String> {
    v.get_str(key)
        .map(|s| s.to_string())
        .ok_or_else(|| format!("missing or non-string field '{key}'"))
}

fn opt_str(v: &JsonValue, key: &str) -> Result<Option<String>, String> {
    match v.get(key) {
        None | Some(JsonValue::Null) => Ok(None),
        Some(JsonValue::Str(s)) => Ok(Some(s.clone())),
        _ => Err(format!("field '{key}' must be a string or null")),
    }
}

fn opt_str_vec(v: &JsonValue, key: &str) -> Result<Vec<String>, String> {
    match v.get(key) {
        None | Some(JsonValue::Null) => Ok(Vec::new()),
        Some(JsonValue::Array(arr)) => {
            let mut out = Vec::with_capacity(arr.len());
            for item in arr {
                let s = item
                    .as_str()
                    .ok_or_else(|| format!("array '{key}' must contain only strings"))?;
                out.push(s.to_string());
            }
            Ok(out)
        }
        _ => Err(format!("field '{key}' must be an array of strings")),
    }
}

fn str_vec_to_json(items: &[String]) -> JsonValue {
    JsonValue::Array(items.iter().cloned().map(JsonValue::Str).collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    const SAMPLE_SHA: &str = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";

    #[test]
    fn valid_and_adversarial_pkg_names() {
        for good in [
            "a",
            "tailscale",
            "sing-box",
            "kmod-fs-btrfs",
            "libstdcpp6",
            "luci-app-zte-pon",
            "foo.bar_baz+1-2",
            &"a".repeat(96),
        ] {
            assert!(is_valid_pkg_name(good), "expected valid: {good}");
        }

        for bad in [
            "",
            "-foo",
            "--allow-untrusted",
            "--force",
            ".hidden",
            "..",
            "../etc/passwd",
            "_under",
            "+plus",
            "foo*",
            "foo bar",
            "foo\tbar",
            "foo\nbar",
            "!negated",
            "pkg@edge",
            "pkg=1.0",
            "pkg>=1.0",
            "pkg/sub",
            "pkg\\sub",
            "中文包",
            &"a".repeat(97),
        ] {
            assert!(!is_valid_pkg_name(bad), "expected rejected: {bad:?}");
        }
    }

    #[test]
    fn ferro_backup_manifest_roundtrip() {
        let m = FerroBackupManifest {
            schema: FERRO_MANIFEST_SCHEMA.to_string(),
            profile: BackupProfile::Upgrade,
            board: "zte,g100s-17n3".to_string(),
            compat_version: "2.0".to_string(),
            ferro_version: "6.0.0".to_string(),
            created_at: 1_766_620_000,
            config_entry_count: 2,
            total_uncompressed_bytes: 12345,
            preserved_binaries: vec!["/usr/bin/mihomo".to_string()],
            skipped: vec![SkippedItem {
                path: "/usr/bin/lucky".to_string(),
                reason: "low_tmp_budget".to_string(),
            }],
            entries: vec![
                ManifestEntry {
                    path: "etc/config/network".to_string(),
                    kind: "file".to_string(),
                    mode: 0o644,
                    size: 512,
                    sha256: Some(SAMPLE_SHA.to_string()),
                    link_target: None,
                },
                ManifestEntry {
                    path: "etc/rc.d/S99mihomo".to_string(),
                    kind: "symlink".to_string(),
                    mode: 0o777,
                    size: 0,
                    sha256: None,
                    link_target: Some("../init.d/mihomo".to_string()),
                },
            ],
        };

        let raw = m.to_json_pretty();
        let decoded = FerroBackupManifest::parse(&raw).unwrap();
        assert_eq!(decoded, m);

        // Wrong schema rejected
        let bad_schema = raw.replace("ferro-backup/v1", "ferro-backup/v99");
        assert!(FerroBackupManifest::parse(&bad_schema).is_err());
    }

    #[test]
    fn pkg_restore_manifest_and_state_roundtrip() {
        let manifest = PkgRestoreManifest {
            schema: PKG_RESTORE_MANIFEST_SCHEMA,
            source: RestoreSource::Sysupgrade,
            created_at: 1_766_620_000,
            from_version: "5.0.10".to_string(),
            from_kernel: "7.3.10".to_string(),
            from_vermagic: "0123456789abcdef0123456789abcdef".to_string(),
            board: "zte,g100s-17n3".to_string(),
            apk_world: vec!["tailscale".to_string(), "kmod-fs-btrfs".to_string()],
            disabled_services: vec!["aria2".to_string()],
            custom_apk_keys: vec![CustomApkKey {
                name: "thirdparty.pem".to_string(),
                sha256: SAMPLE_SHA.to_string(),
            }],
            raw_binaries: vec![
                RawBinaryEntry {
                    id: "mihomo".to_string(),
                    path: "/usr/bin/mihomo".to_string(),
                    sha256: Some(SAMPLE_SHA.to_string()),
                    size: 24_117_248,
                    status: "preserved".to_string(),
                    skip_reason: None,
                    init_script: Some("/etc/init.d/mihomo".to_string()),
                    enabled: true,
                },
                RawBinaryEntry {
                    id: "lucky".to_string(),
                    path: "/usr/bin/lucky".to_string(),
                    sha256: None,
                    size: 12_582_912,
                    status: "skipped".to_string(),
                    skip_reason: Some("low_tmp_budget".to_string()),
                    init_script: None,
                    enabled: true,
                },
            ],
            geo_assets: vec![GeoAssetEntry {
                path: "/etc/mihomo/geoip.metadb".to_string(),
                sha256: Some(SAMPLE_SHA.to_string()),
                size: 4_000_000,
                status: "preserved".to_string(),
                skip_reason: None,
            }],
        };
        let raw_m = manifest.to_json_string();
        assert_eq!(PkgRestoreManifest::parse(&raw_m).unwrap(), manifest);

        // Poisoned package name in apk_world rejected
        let poisoned = raw_m.replace("tailscale", "--allow-untrusted");
        assert!(PkgRestoreManifest::parse(&poisoned).is_err());

        let mut state = PkgRestoreState {
            schema: 1,
            state: RestoreOverallState::CompletedWithWarnings,
            reason: Some("partial_terminal".to_string()),
            updated_at: 1_766_620_100,
            dismissed: false,
            npu_offload_rearmed: true,
            items: vec![
                PkgItemState {
                    name: "tailscale".to_string(),
                    status: PkgItemStatus::Installed,
                    detail: None,
                    attempts: 1,
                },
                PkgItemState {
                    name: "kmod-fs-btrfs".to_string(),
                    status: PkgItemStatus::FailedTerminal(TerminalReason::AbiMismatch),
                    detail: Some("kernel vermagic mismatch".to_string()),
                    attempts: 1,
                },
                PkgItemState {
                    name: "aria2".to_string(),
                    status: PkgItemStatus::Pending,
                    detail: None,
                    attempts: 0,
                },
            ],
            raw_binaries: manifest.raw_binaries.clone(),
            geo_assets: manifest.geo_assets.clone(),
        };
        assert!(state.mark_removed_by_user("aria2"));
        assert!(!state.mark_removed_by_user("nonexistent"));
        let counts = state.counts();
        assert_eq!(counts.total, 3);
        assert_eq!(counts.installed, 1);
        assert_eq!(counts.failed_terminal, 2);

        let raw_s = state.to_json_pretty();
        assert_eq!(PkgRestoreState::parse(&raw_s).unwrap(), state);
    }

    #[test]
    fn config_restored_marker_roundtrip() {
        let marker = ConfigRestoredMarker {
            status: "ok".to_string(),
            boot_id: "550e8400-e29b-41d4-a716-446655440000".to_string(),
            archive_sha256: SAMPLE_SHA.to_string(),
        };
        assert!(marker.is_ok());
        let raw = marker.to_json_string();
        assert_eq!(ConfigRestoredMarker::parse(&raw).unwrap(), marker);

        let bad = raw.replace("\"ok\"", "\"weird\"");
        assert!(ConfigRestoredMarker::parse(&bad).is_err());
    }
}
