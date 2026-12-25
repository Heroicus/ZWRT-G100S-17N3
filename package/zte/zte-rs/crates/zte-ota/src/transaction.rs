// SPDX-License-Identifier: GPL-2.0-only
//! One writer, signed bytes as authority, explicit handoff, LuCI-decoupled control-plane health
//! probing, single-UBI anti-brick boundary enforcement, and post-reboot confirmation receipt.

use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::os::fd::AsRawFd;
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::thread;
use std::time::Duration;

use zte_sys::json::JsonWriter;

use crate::board::{
    detect_device, normalize_board, resolve_sysroot, DeviceInfo, FlashTopology,
};
use crate::config::OtaConfig;
use crate::engine::OtaOps;
use crate::json::{parse_json, ChannelRelease, JsonValue, OtaManifest};
use crate::semver::SemVer;
use crate::sha256::is_valid_sha256_hex;
use crate::state::{
    atomic_write, CheckCache, OtaState, Phase, CHECK_CACHE_PATH, RUNTIME_DIR, STAGING_DIR,
};
use crate::transport::{MAX_MANIFEST_BYTES, MAX_SIGNATURE_BYTES};

const LOCK: &str = "/tmp/zte-ota/transaction.lock";
const CANCEL: &str = "/tmp/zte-ota/cancel";
pub const HANDOFF: &str = "/tmp/zte-ota/handoff.json";
pub const RECEIPT: &str = "/overlay/.zwrt/upgrade-receipt.json";
pub const CONFIG_RESTORED_MARKER: &str = "/overlay/.zwrt/config-restored.json";
pub const BOOT_CONFIRM_FAILURE_MARKER: &str = "/overlay/.zwrt/upgrade-confirm-failed.json";
const MANIFEST: &str = "/tmp/zte-ota/latest.json";
const SIGNATURE: &str = "/tmp/zte-ota/latest.json.sig";
const PUBKEY: &str = "/rom/usr/share/zte-ota/keys/release-current.pub";
const BOOT_ID: &str = "/proc/sys/kernel/random/boot_id";

/// Primary FerroOS 4.0 control-plane Unix Domain Socket path.
pub const FERRO_APID_SOCKET_PATH: &str = "/run/ferro/apid.sock";
/// Primary FerroOS 4.0 control-plane HTTP healthz endpoint over UDS.
pub const FERRO_APID_HEALTHZ_PATH: &str = "/api/healthz";
/// Local control-plane readiness marker (used when UDS is unavailable or during early init).
pub const FERRO_CONTROL_PLANE_READY_FLAG: &str = "/run/ferro/control-plane.ready";
/// Legacy 3.x rpcd/LuCI ubus objects (compatibility fallback ONLY).
pub const LEGACY_UBUS_OBJECTS: &[&str] = &["luci.zte-ota", "zte.pon"];

const HEALTHZ_TIMEOUT: Duration = Duration::from_secs(3);
const MAX_HEALTHZ_RESPONSE_BYTES: u64 = 16 * 1024;

// ---------------------------------------------------------------------------
// Neutral Control-Plane Health Probe Abstraction (P0-09)
// ---------------------------------------------------------------------------

/// Which health-probe transport verified management-plane readiness.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProbeBackend {
    FerroApidUds,
    LocalControlPlaneMarker,
    LegacyUbusFallback,
    SyntheticTest,
}

impl ProbeBackend {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::FerroApidUds => "ferro_apid_uds",
            Self::LocalControlPlaneMarker => "local_control_plane_marker",
            Self::LegacyUbusFallback => "legacy_ubus_fallback",
            Self::SyntheticTest => "synthetic_test",
        }
    }
}

/// Control-plane probing policy supporting smooth 3.x -> 4.0 dual-mode transition.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ControlPlaneProbePolicy {
    /// FerroOS 4.0 default transition policy:
    /// 1. Probe `ferro-apid` over UDS `/run/ferro/apid.sock` `GET /api/healthz`
    /// 2. Else probe local control-plane marker `/run/ferro/control-plane.ready`
    /// 3. Else (only when neither 4.0 control-plane endpoint is present) fall back to
    ///    legacy `ubus` (`luci.zte-ota` + `zte.pon`) for 3.x compatibility.
    DualModeFerroFirst,
    /// Pure FerroOS 4.0 no-LuCI mode: strictly prohibits falling back to legacy LuCI/rpcd ubus.
    FerroOnly,
    /// Explicit 3.x legacy ubus mode.
    LegacyUbusOnly,
}

/// Structured output returned by `ControlPlaneHealthProbe::probe`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HealthProbeReport {
    pub healthy: bool,
    pub backend: ProbeBackend,
    pub control_plane_ready: bool,
    pub pon_interface_ready: Option<bool>,
    pub management_lan_ready: Option<bool>,
    pub head_valid: Option<bool>,
    pub used_legacy_fallback: bool,
    pub detail: String,
}

impl HealthProbeReport {
    pub fn write_json(&self, jw: &mut JsonWriter) {
        jw.begin_obj();
        jw.kv_bool("healthy", self.healthy);
        jw.kv_str("backend", self.backend.as_str());
        jw.kv_bool("control_plane_ready", self.control_plane_ready);
        match self.pon_interface_ready {
            Some(v) => jw.kv_bool("pon_interface_ready", v),
            None => jw.kv_null("pon_interface_ready"),
        }
        match self.management_lan_ready {
            Some(v) => jw.kv_bool("management_lan_ready", v),
            None => jw.kv_null("management_lan_ready"),
        }
        match self.head_valid {
            Some(v) => jw.kv_bool("head_valid", v),
            None => jw.kv_null("head_valid"),
        }
        jw.kv_bool("used_legacy_fallback", self.used_legacy_fallback);
        jw.kv_str("detail", &self.detail);
        jw.end_obj();
    }
}

/// Neutral control-plane health probe interface decoupled from LuCI/rpcd.
pub trait ControlPlaneHealthProbe {
    fn probe(
        &self,
        root: Option<&Path>,
        current_boot_id: &str,
    ) -> Result<HealthProbeReport, String>;
}

type LegacyUbusChecker = Box<dyn Fn(&str) -> Result<bool, String>>;

/// Production & testable implementation of `ControlPlaneHealthProbe`.
pub struct DefaultControlPlaneHealthProbe {
    pub policy: ControlPlaneProbePolicy,
    pub socket_override: Option<PathBuf>,
    pub marker_override: Option<PathBuf>,
    legacy_ubus_checker: Option<LegacyUbusChecker>,
}

impl Default for DefaultControlPlaneHealthProbe {
    fn default() -> Self {
        Self::dual_mode()
    }
}

impl DefaultControlPlaneHealthProbe {
    /// Dual-mode smooth transition probe: FerroOS 4.0 UDS / ready marker first, legacy ubus fallback.
    pub fn dual_mode() -> Self {
        Self {
            policy: ControlPlaneProbePolicy::DualModeFerroFirst,
            socket_override: None,
            marker_override: None,
            legacy_ubus_checker: None,
        }
    }

    /// Strict FerroOS 4.0 probe with zero LuCI/rpcd ubus fallback.
    pub fn ferro_only() -> Self {
        Self {
            policy: ControlPlaneProbePolicy::FerroOnly,
            socket_override: None,
            marker_override: None,
            legacy_ubus_checker: None,
        }
    }

    /// Legacy 3.x ubus-only probe (`luci.zte-ota` + `zte.pon`).
    pub fn legacy_only() -> Self {
        Self {
            policy: ControlPlaneProbePolicy::LegacyUbusOnly,
            socket_override: None,
            marker_override: None,
            legacy_ubus_checker: None,
        }
    }

    /// Override Unix socket path (useful for deterministic UDS tests where `$TMPDIR` exceeds 104B `sun_path`).
    pub fn with_socket_path(mut self, path: PathBuf) -> Self {
        self.socket_override = Some(path);
        self
    }

    /// Override local readiness marker path.
    pub fn with_marker_path(mut self, path: PathBuf) -> Self {
        self.marker_override = Some(path);
        self
    }

    /// Inject a deterministic legacy ubus object availability checker for unit tests.
    pub fn with_legacy_ubus_checker<F>(mut self, checker: F) -> Self
    where
        F: Fn(&str) -> Result<bool, String> + 'static,
    {
        self.legacy_ubus_checker = Some(Box::new(checker));
        self
    }

    fn resolve_socket(&self, root: Option<&Path>) -> PathBuf {
        self.socket_override
            .clone()
            .unwrap_or_else(|| resolve_sysroot(root, FERRO_APID_SOCKET_PATH))
    }

    fn resolve_marker(&self, root: Option<&Path>) -> PathBuf {
        self.marker_override
            .clone()
            .unwrap_or_else(|| resolve_sysroot(root, FERRO_CONTROL_PLANE_READY_FLAG))
    }

    fn check_ubus_object(&self, object: &str) -> Result<bool, String> {
        if let Some(ref checker) = self.legacy_ubus_checker {
            return checker(object);
        }
        let output = Command::new("/bin/ubus")
            .args(["-t", "3", "list", object])
            .stdin(Stdio::null())
            .stderr(Stdio::null())
            .output()
            .map_err(|e| format!("ubus 探测失败 ({object}): {e}"))?;
        Ok(output.status.success() && String::from_utf8_lossy(&output.stdout).trim() == object)
    }

    fn probe_legacy_ubus(&self) -> Result<HealthProbeReport, String> {
        for object in LEGACY_UBUS_OBJECTS {
            if !self.check_ubus_object(object)? {
                return Err(format!("兼容管理服务尚未就绪 (ubus 对象 {object} 未注册)"));
            }
        }
        Ok(HealthProbeReport {
            healthy: true,
            backend: ProbeBackend::LegacyUbusFallback,
            control_plane_ready: true,
            pon_interface_ready: Some(true),
            management_lan_ready: None,
            head_valid: None,
            used_legacy_fallback: true,
            detail: "legacy ubus fallback verified luci.zte-ota and zte.pon".to_string(),
        })
    }
}

/// Probe `ferro-apid` over HTTP/1.1 Unix Domain Socket (`GET /api/healthz`).
/// Never requires WAN internet connectivity (`wan_internet_required_for_confirm = false`).
pub fn probe_ferro_apid_uds(
    socket_path: &Path,
    current_boot_id: &str,
) -> Result<HealthProbeReport, String> {
    let mut stream = UnixStream::connect(socket_path)
        .map_err(|e| format!("无法连接控制面 UDS '{}': {e}", socket_path.display()))?;
    let _ = stream.set_read_timeout(Some(HEALTHZ_TIMEOUT));
    let _ = stream.set_write_timeout(Some(HEALTHZ_TIMEOUT));

    let req = format!(
        "GET {FERRO_APID_HEALTHZ_PATH} HTTP/1.1\r\nHost: localhost\r\nUser-Agent: zte-ota/4.0\r\nConnection: close\r\n\r\n"
    );
    stream
        .write_all(req.as_bytes())
        .map_err(|e| format!("发送控制面健康探针请求失败: {e}"))?;
    let _ = stream.flush();

    let mut raw = Vec::new();
    stream
        .take(MAX_HEALTHZ_RESPONSE_BYTES + 1)
        .read_to_end(&mut raw)
        .map_err(|e| format!("读取控制面健康探针响应失败: {e}"))?;
    if raw.is_empty() || raw.len() as u64 > MAX_HEALTHZ_RESPONSE_BYTES {
        return Err("控制面健康探针响应长度异常".into());
    }

    let text = String::from_utf8(raw).map_err(|_| "控制面健康探针返回非 UTF-8 数据".to_string())?;
    let (head, body) = text
        .split_once("\r\n\r\n")
        .or_else(|| text.split_once("\n\n"))
        .ok_or_else(|| "控制面健康探针 HTTP 响应缺少消息体".to_string())?;
    let status_line = head.lines().next().unwrap_or("").trim();
    let status_code = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse::<u16>().ok())
        .unwrap_or(0);
    if status_code != 200 {
        return Err(format!(
            "控制面健康探针返回非 200 状态 ({status_code})"
        ));
    }

    let json = parse_json(body.trim())
        .map_err(|e| format!("控制面健康探针返回非法 JSON: {e}"))?;
    evaluate_healthz_payload(&json, current_boot_id, ProbeBackend::FerroApidUds)
}

fn evaluate_healthz_payload(
    json: &JsonValue,
    current_boot_id: &str,
    backend: ProbeBackend,
) -> Result<HealthProbeReport, String> {
    let ok_flag = json.get("ok").and_then(JsonValue::as_bool_lenient);
    let healthy_flag = json.get("healthy").and_then(JsonValue::as_bool_lenient);
    let ready_flag = json.get("ready").and_then(JsonValue::as_bool_lenient);
    let status_str = json
        .get_str("status")
        .map(|s| s.trim().to_ascii_lowercase());

    let explicit_unhealthy = ok_flag == Some(false)
        || healthy_flag == Some(false)
        || ready_flag == Some(false)
        || matches!(
            status_str.as_deref(),
            Some("error" | "unhealthy" | "degraded" | "starting" | "down" | "locked")
        );
    let explicit_healthy = ok_flag == Some(true)
        || healthy_flag == Some(true)
        || ready_flag == Some(true)
        || matches!(status_str.as_deref(), Some("ok" | "healthy" | "ready"));

    if explicit_unhealthy || !explicit_healthy {
        return Err("控制面报告尚未健康就绪".into());
    }

    if let Some(reported_boot) = json.get_str("boot_id").map(str::trim).filter(|s| !s.is_empty()) {
        if !current_boot_id.is_empty() && reported_boot != current_boot_id {
            return Err("控制面启动标识与当前内核 boot_id 不一致".into());
        }
    }

    let control_plane_ready = json
        .get("control_plane_ready")
        .and_then(JsonValue::as_bool_lenient)
        .unwrap_or(true);
    let head_valid = json
        .get("head_valid")
        .and_then(JsonValue::as_bool_lenient);
    let management_lan_ready = json
        .get("management_lan_ready")
        .or_else(|| json.get("lan_ready"))
        .and_then(JsonValue::as_bool_lenient);
    let pon_interface_ready = json
        .get("pon_interface_ready")
        .or_else(|| json.get("pon_ready"))
        .and_then(JsonValue::as_bool_lenient);

    if !control_plane_ready {
        return Err("控制面核心管理能力尚未就绪".into());
    }
    if head_valid == Some(false) {
        return Err("配置 HEAD 代际尚未验证通过".into());
    }
    if management_lan_ready == Some(false) {
        return Err("管理 LAN 接口尚未就绪".into());
    }
    if pon_interface_ready == Some(false) {
        return Err("本机 PON 管理接口尚未注册就绪".into());
    }

    Ok(HealthProbeReport {
        healthy: true,
        backend,
        control_plane_ready: true,
        pon_interface_ready,
        management_lan_ready,
        head_valid,
        used_legacy_fallback: false,
        detail: format!("verified healthy via {}", backend.as_str()),
    })
}

/// Probe local control-plane readiness marker file (e.g. `/run/ferro/control-plane.ready`).
pub fn probe_local_control_plane_marker(
    marker_path: &Path,
    current_boot_id: &str,
) -> Result<HealthProbeReport, String> {
    let mut data = String::new();
    File::open(marker_path)
        .and_then(|f| f.take(4097).read_to_string(&mut data))
        .map_err(|e| format!("无法读取控制面就绪标记 '{}': {e}", marker_path.display()))?;
    let trimmed = data.trim();
    if trimmed.is_empty() || trimmed.len() > 4096 {
        return Err("控制面就绪标记内容无效".into());
    }
    if trimmed.starts_with('{') {
        let json = parse_json(trimmed)
            .map_err(|e| format!("控制面就绪标记 JSON 无效: {e}"))?;
        return evaluate_healthz_payload(
            &json,
            current_boot_id,
            ProbeBackend::LocalControlPlaneMarker,
        );
    }
    if trimmed == "ok" || trimmed == "ready" {
        return Ok(HealthProbeReport {
            healthy: true,
            backend: ProbeBackend::LocalControlPlaneMarker,
            control_plane_ready: true,
            pon_interface_ready: None,
            management_lan_ready: None,
            head_valid: None,
            used_legacy_fallback: false,
            detail: "verified healthy via local control-plane marker".to_string(),
        });
    }
    if let Some((status, boot)) = trimmed.split_once(':') {
        if matches!(status.trim(), "ok" | "ready") {
            let b = boot.trim();
            if !current_boot_id.is_empty() && b != current_boot_id {
                return Err("控制面就绪标记属于旧启动周期（boot_id 不匹配）".into());
            }
            return Ok(HealthProbeReport {
                healthy: true,
                backend: ProbeBackend::LocalControlPlaneMarker,
                control_plane_ready: true,
                pon_interface_ready: None,
                management_lan_ready: None,
                head_valid: None,
                used_legacy_fallback: false,
                detail: "verified healthy via boot-bound local control-plane marker".to_string(),
            });
        }
    }
    Err("控制面就绪标记报告未就绪".into())
}

impl ControlPlaneHealthProbe for DefaultControlPlaneHealthProbe {
    fn probe(
        &self,
        root: Option<&Path>,
        current_boot_id: &str,
    ) -> Result<HealthProbeReport, String> {
        if self.policy == ControlPlaneProbePolicy::LegacyUbusOnly {
            return self.probe_legacy_ubus();
        }

        let sock = self.resolve_socket(root);
        let sock_exists = fs::symlink_metadata(&sock).is_ok();
        let marker = self.resolve_marker(root);
        let marker_exists = fs::symlink_metadata(&marker).is_ok();

        // 1. Primary FerroOS 4.0 probe: `ferro-apid` UDS `/run/ferro/apid.sock` `/api/healthz`
        if sock_exists {
            match probe_ferro_apid_uds(&sock, current_boot_id) {
                Ok(report) => return Ok(report),
                Err(uds_err) => {
                    // If a local marker also exists and passes, accept it; otherwise report UDS failure
                    // without silently falling back to legacy LuCI in a 4.0 environment.
                    if marker_exists {
                        if let Ok(marker_rep) =
                            probe_local_control_plane_marker(&marker, current_boot_id)
                        {
                            return Ok(marker_rep);
                        }
                    }
                    return Err(uds_err);
                }
            }
        }

        // 2. Secondary FerroOS 4.0 probe: local control-plane readiness flag
        if marker_exists {
            return probe_local_control_plane_marker(&marker, current_boot_id);
        }

        // 3. Dual-mode compatibility fallback (ONLY when neither 4.0 endpoint exists)
        match self.policy {
            ControlPlaneProbePolicy::DualModeFerroFirst => self.probe_legacy_ubus(),
            ControlPlaneProbePolicy::FerroOnly => Err(
                "FerroOS 控制面未就绪（/run/ferro/apid.sock 与本地控制面就绪标记均不存在）".into(),
            ),
            ControlPlaneProbePolicy::LegacyUbusOnly => unreachable!(),
        }
    }
}

// ---------------------------------------------------------------------------
// Single-UBI Rollback Disposition & Terminal Failure Record (P0-09)
// ---------------------------------------------------------------------------

/// Explicit rollback/recovery action reflecting physical NAND/UBI layout constraints.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RollbackDisposition {
    /// Production 3-board `single-ubi` layout has NO old rootfs slot to revert to;
    /// terminal confirmation failure marks `Phase::Error`, persists failure diagnostics,
    /// keeps the receipt, and signals config/RAM/console recovery.
    SingleUbiNoFirmwareSlotRollback,
    /// Production `single-ubi` layout where a config-level rollback hook was also triggered
    /// (explicitly distinguishing config rollback from nonexistent A/B OS slot rollback).
    SingleUbiConfigRollbackTriggered,
    /// Legacy compat 3.0 layout with an explicit 16 MiB `rescue` MTD partition.
    RescueSlotAvailable,
}

impl RollbackDisposition {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::SingleUbiNoFirmwareSlotRollback => "single_ubi_no_firmware_slot_rollback",
            Self::SingleUbiConfigRollbackTriggered => "single_ubi_config_rollback_triggered",
            Self::RescueSlotAvailable => "rescue_slot_available",
        }
    }
}

/// Durable failure diagnostic persisted at `/overlay/.zwrt/upgrade-confirm-failed.json`
/// when post-reboot OTA boot confirmation fails or times out.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BootConfirmFailureRecord {
    pub transaction_id: String,
    pub boot_id: String,
    pub target_version: String,
    pub board: String,
    pub compat_version: Option<String>,
    pub flash_topology: FlashTopology,
    pub supports_automatic_slot_rollback: bool,
    pub rollback_disposition: RollbackDisposition,
    pub attempts: u32,
    pub timed_out: bool,
    pub error: String,
    pub recorded_at: u64,
}

impl BootConfirmFailureRecord {
    pub fn to_json(&self) -> String {
        let mut jw = JsonWriter::with_capacity(512);
        jw.begin_obj();
        jw.kv_str("transaction_id", &self.transaction_id);
        jw.kv_str("boot_id", &self.boot_id);
        jw.kv_str("target_version", &self.target_version);
        jw.kv_str("board", &self.board);
        jw.kv_opt_str("compat_version", self.compat_version.as_deref());
        jw.kv_str("flash_topology", self.flash_topology.as_str());
        jw.kv_bool(
            "supports_automatic_slot_rollback",
            self.supports_automatic_slot_rollback,
        );
        jw.kv_str("rollback_disposition", self.rollback_disposition.as_str());
        jw.kv_u64("attempts", self.attempts as u64);
        jw.kv_bool("timed_out", self.timed_out);
        jw.kv_str("error", &self.error);
        jw.kv_u64("recorded_at", self.recorded_at);
        jw.end_obj();
        jw.into_string()
    }

    pub fn save(&self, root: Option<&Path>) -> Result<(), String> {
        let path = resolve_sysroot(root, BOOT_CONFIRM_FAILURE_MARKER);
        atomic_write(&path, self.to_json().as_bytes()).map_err(|e| e.to_string())
    }
}

/// Structured outcome returned by `confirm_boot_with_timeout`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BootConfirmOutcome {
    pub confirmed: bool,
    pub attempts_used: u32,
    pub probe_report: Option<HealthProbeReport>,
    pub flash_topology: FlashTopology,
    pub compat_version: Option<String>,
    pub rollback_disposition: Option<RollbackDisposition>,
    pub failure_record: Option<BootConfirmFailureRecord>,
    pub state_json: String,
}

// ---------------------------------------------------------------------------
// Core OTA Transaction Locking, Signature Verification & Handoff
// ---------------------------------------------------------------------------

/// sysupgrade canonicalizes image paths before selecting online/local policy.
/// Refuse a symlink rather than allowing /tmp/zte-ota/... to turn into a local upload.
pub fn regular_image(image: &Path) -> Result<(), String> {
    if !matches!(
        image.to_str(),
        Some(crate::state::FIRMWARE_PART_PATH | crate::state::FIRMWARE_READY_PATH)
    ) || !fs::symlink_metadata(image).is_ok_and(|meta| meta.is_file() && meta.uid() == 0)
        || fs::canonicalize(image).map_err(|e| e.to_string())? != image
    {
        return Err("在线固件路径或文件类型异常".into());
    }
    Ok(())
}

extern "C" {
    fn flock(fd: i32, operation: i32) -> i32;
}

/// Closing the file releases the lock. Never unlink this inode, including during cancellation.
pub fn lock(root: Option<&Path>) -> Result<File, String> {
    for dir in [STAGING_DIR, RUNTIME_DIR] {
        let path = resolve_sysroot(root, dir);
        fs::DirBuilder::new()
            .mode(0o700)
            .recursive(true)
            .create(&path)
            .map_err(|e| e.to_string())?;
        let meta = fs::symlink_metadata(&path).map_err(|e| e.to_string())?;
        if !meta.is_dir() || (root.is_none() && meta.uid() != 0) || meta.mode() & 0o022 != 0 {
            return Err("升级目录权限不安全".into());
        }
    }
    let file = OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(false)
        .mode(0o600)
        .open(resolve_sysroot(root, LOCK))
        .map_err(|e| e.to_string())?;
    // The just-spawned worker may run before its parent has saved the handoff PID.
    for _ in 0..20 {
        if unsafe { flock(file.as_raw_fd(), 2 | 4) } == 0 {
            // LOCK_EX | LOCK_NB
            return Ok(file);
        }
        let err = io::Error::last_os_error();
        if err.kind() != io::ErrorKind::WouldBlock {
            return Err(err.to_string());
        }
        thread::sleep(Duration::from_millis(10));
    }
    Err("已有升级操作正在进行，请稍后重试".into())
}

pub fn writable(root: Option<&Path>) -> Result<File, String> {
    let guard = lock(root)?;
    if resolve_sysroot(root, HANDOFF).exists() || OtaState::load(root).phase == Phase::Flashing {
        return Err("正在写入固件，无法执行其他操作".into());
    }
    Ok(guard)
}

pub fn remove(root: Option<&Path>, path: &str) -> Result<(), String> {
    match fs::remove_file(resolve_sysroot(root, path)) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(e.to_string()),
    }
}

pub fn invalidate(root: Option<&Path>) -> Result<(), String> {
    // Invalidate before committing settings; a crash can cause a cache miss, not stale authority.
    for path in [CHECK_CACHE_PATH, MANIFEST, SIGNATURE] {
        remove(root, path)?;
    }
    Ok(())
}

pub fn request_cancel(root: Option<&Path>) -> Result<(), String> {
    if OtaState::load(root).phase != Phase::Downloading {
        return Err("当前没有可取消的下载".into());
    }
    // Only a notification. The owning process closes its own pipe, kills and reaps its child.
    atomic_write(&resolve_sysroot(root, CANCEL), b"1").map_err(|e| e.to_string())
}

pub fn cancelled(root: Option<&Path>) -> bool {
    resolve_sysroot(root, CANCEL).exists()
}

pub fn reset_cancel(root: Option<&Path>) -> Result<(), String> {
    remove(root, CANCEL)
}

fn read(root: Option<&Path>, path: &str, max: u64) -> Result<String, String> {
    let mut data = String::new();
    File::open(resolve_sysroot(root, path))
        .and_then(|file| file.take(max + 1).read_to_string(&mut data))
        .map_err(|_| format!("无法读取升级凭据：{path}"))?;
    if data.is_empty() || data.len() as u64 > max {
        return Err("升级凭据长度错误".into());
    }
    Ok(data)
}

fn line(root: Option<&Path>, path: &str) -> Result<String, String> {
    Ok(read(root, path, 256)?.trim().to_string())
}

pub fn usign(body: &Path, signature: &Path) -> Result<(), String> {
    let ok = Command::new("/usr/bin/usign")
        .args(["-V", "-p", PUBKEY, "-m"])
        .arg(body)
        .arg("-x")
        .arg(signature)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .map_err(|_| "无法启动签名验证".to_string())?;
    if !ok.success() {
        return Err("更新签名无效或设备未安装正式密钥".into());
    }
    Ok(())
}

pub fn fetch(root: Option<&Path>, ops: &dyn OtaOps, url: &str) -> Result<OtaManifest, String> {
    let body = ops.fetch_text(url)?;
    let signature = ops.fetch_text(&format!("{url}.sig"))?;
    if body.len() as u64 > MAX_MANIFEST_BYTES || signature.len() as u64 > MAX_SIGNATURE_BYTES {
        return Err("更新信息过大".into());
    }
    atomic_write(&resolve_sysroot(root, MANIFEST), body.as_bytes()).map_err(|e| e.to_string())?;
    atomic_write(&resolve_sysroot(root, SIGNATURE), signature.as_bytes())
        .map_err(|e| e.to_string())?;
    authenticated(root, ops)
}

fn authenticated(root: Option<&Path>, ops: &dyn OtaOps) -> Result<OtaManifest, String> {
    let body = read(root, MANIFEST, MAX_MANIFEST_BYTES)?;
    let _ = read(root, SIGNATURE, MAX_SIGNATURE_BYTES)?;
    ops.authenticate(
        &resolve_sysroot(root, MANIFEST),
        &resolve_sysroot(root, SIGNATURE),
    )?;
    OtaManifest::parse(&body, ops.allow_http())
}

pub fn check_release(
    root: Option<&Path>,
    release: &ChannelRelease,
    now: u64,
) -> Result<(), String> {
    let installed = line(root, "/rom/etc/zwrt_sequence")?
        .parse::<u64>()
        .map_err(|_| "当前固件序号无效".to_string())?;
    let version = line(root, "/rom/etc/zwrt_version")?;
    let parsed_version = SemVer::parse(&version)
        .map_err(|_| "更新版本过旧或与当前安装记录冲突".to_string())?;
    let parsed_release = SemVer::parse(&release.version)
        .map_err(|_| "更新版本过旧或与当前安装记录冲突".to_string())?;
    if installed == 0
        || version != line(root, "/etc/zwrt_version")?
        || release.release_sequence < installed
        || (release.release_sequence == installed
            && (parsed_release != parsed_version || release.build_id != line(root, "/rom/etc/zwrt_build")?))
    {
        return Err("更新版本过旧或与当前安装记录冲突".into());
    }
    if now >= release.expires_at || (root.is_none() && now < 1_735_689_600) {
        return Err("更新信息已过期或设备时间未同步".into());
    }
    Ok(())
}

/// Cached JSON is UI data, never a trust anchor. Re-verify the exact signed bytes at
/// each privilege boundary, even if a previous invocation just verified them.
pub fn release(
    root: Option<&Path>,
    ops: &dyn OtaOps,
    cache: &CheckCache,
) -> Result<ChannelRelease, String> {
    let config = OtaConfig::load(root);
    let manifest = authenticated(root, ops)?;
    let entry = manifest.channel(&cache.channel).ok_or("此频道暂无更新")?;
    check_release(root, entry, ops.now_sec())?;
    let device = detect_device(root);
    let board = entry.boards.get(&device.board).ok_or("设备型号不匹配")?;
    if cache.channel != config.channel
        || cache.board != device.board
        || cache.current_version != device.current_version
        || cache.checked_at > ops.now_sec()
        || !config
            .manifest_candidates(None)
            .iter()
            .any(|c| c.url == cache.manifest_url)
        || cache.latest_version.as_ref() != Some(&entry.version)
        || cache.sha256.as_ref() != Some(&board.sha256)
        || cache.size != board.size
        || cache.filename.as_ref() != Some(&board.filename)
        || cache.download_url.as_ref() != Some(&board.url)
        || device.compat_version.as_ref() != Some(&board.compat_version)
        || cache.artifact_compat_version.as_ref() != Some(&board.compat_version)
    {
        return Err("缓存与已签名的更新信息不一致，请重新检查".into());
    }
    Ok(entry.clone())
}

pub fn target(
    root: Option<&Path>,
    ops: &dyn OtaOps,
    state: &OtaState,
) -> Result<ChannelRelease, String> {
    let cache = CheckCache::load(root).ok_or("请重新检查更新")?;
    let release = release(root, ops, &cache)?;
    let current = SemVer::parse(&cache.current_version)?;
    if current < SemVer::parse(&release.min_version)?
        || current >= SemVer::parse(&release.version)?
        || state.version != cache.latest_version
        || state.bytes_total != cache.size
        || state.expected_sha256 != cache.sha256
    {
        return Err("已下载的固件与目标版本不一致，请重新下载".into());
    }
    Ok(release)
}

fn uuid(s: &str) -> bool {
    s.len() == 36
        && s.bytes().enumerate().all(|(i, b)| {
            if matches!(i, 8 | 13 | 18 | 23) {
                b == b'-'
            } else {
                b.is_ascii_hexdigit()
            }
        })
}

pub fn handoff(
    root: Option<&Path>,
    release: &ChannelRelease,
    image_hash: &str,
    keep: bool,
) -> Result<(String, String), String> {
    let id = line(root, "/proc/sys/kernel/random/uuid")?;
    let boot = line(root, BOOT_ID)?;
    if !uuid(&id) || !uuid(&boot) || id == boot {
        return Err("系统启动标识无效".into());
    }
    let device = detect_device(root);
    let mut json = JsonWriter::with_capacity(640);
    json.begin_obj();
    json.kv_str("transaction_id", &id);
    json.kv_str("boot_id_before", &boot);
    json.kv_str("target_version", &release.version);
    json.kv_str("target_build_id", &release.build_id);
    json.kv_u64("release_sequence", release.release_sequence);
    json.kv_str("image_sha256", image_hash);
    json.kv_bool("keep_config", keep);
    json.kv_str("board", &device.board);
    json.kv_opt_str("compat_version", device.compat_version.as_deref());
    json.kv_str("flash_topology", device.flash_topology.as_str());
    json.end_obj();
    atomic_write(&resolve_sysroot(root, HANDOFF), json.into_string().as_bytes())
        .map_err(|e| e.to_string())?;
    Ok((id, boot))
}

fn verify_boot_invariants(
    root: Option<&Path>,
    receipt: &JsonValue,
) -> Result<(String, DeviceInfo), String> {
    let boot = line(root, BOOT_ID)?;
    let before = receipt
        .get_str("boot_id_before")
        .filter(|s| uuid(s))
        .ok_or("缺少原系统启动标识")?;
    let target = receipt.get_str("target_version").ok_or("缺少目标版本")?;
    let build = receipt.get_str("target_build_id").ok_or("缺少构建记录")?;
    let seq = receipt
        .get_u64("release_sequence")
        .filter(|&v| v != 0)
        .ok_or("缺少升级序号")?;
    let keep = receipt
        .get_bool("keep_config")
        .ok_or("缺少配置恢复记录")?;
    let Ok(parsed_target) = SemVer::parse(target) else {
        return Err("未能确认本次升级的启动记录".into());
    };
    if !uuid(&boot)
        || boot == before
        || receipt
            .get_str("transaction_id")
            .filter(|s| uuid(s))
            .is_none()
        || !receipt
            .get_str("image_sha256")
            .is_some_and(is_valid_sha256_hex)
        || build.len() != 40
        || !build.bytes().all(|b| b.is_ascii_hexdigit())
    {
        return Err("未能确认本次升级的启动记录".into());
    }
    for prefix in ["/rom/etc", "/etc"] {
        let installed_ver = line(root, &format!("{prefix}/zwrt_version"))?;
        if SemVer::parse(&installed_ver).ok().as_ref() != Some(&parsed_target)
            || build != line(root, &format!("{prefix}/zwrt_build"))?
            || seq.to_string() != line(root, &format!("{prefix}/zwrt_sequence"))?
        {
            return Err("设备未进入预期的新固件".into());
        }
    }

    // Verify board, compat_version, and single-UBI flash topology invariant!
    let device = detect_device(root);
    let Some(live_compat) = device.compat_version.as_deref() else {
        return Err("启动后无法验证本地 Flash compat_version 不变量".into());
    };
    if device.flash_topology == FlashTopology::Unsupported {
        return Err("启动后检测到不受支持的存储拓扑".into());
    }
    let expected_board_norm = receipt
        .get_str("board")
        .filter(|s| !s.trim().is_empty())
        .map(normalize_board);
    let expected_compat_opt = receipt
        .get_str("compat_version")
        .map(str::trim)
        .filter(|s| !s.is_empty());
    // Allow one-way transition from legacy 256M bridge receipt (1.0) onto unified 17N3 (2.0).
    let is_unified_17n3_upgrade = expected_board_norm.as_deref() == Some("zte,g100p-17n3-256m")
        && matches!(expected_compat_opt, None | Some("1.0"))
        && device.board == "zte,g100s-17n3"
        && live_compat == "2.0";

    if let Some(ref expected_board) = expected_board_norm {
        if *expected_board != device.board && !is_unified_17n3_upgrade {
            return Err(format!(
                "板型不变量冲突：收据记录 '{}'，当前启动板型 '{}'",
                expected_board, device.board
            ));
        }
    }
    if let Some(expected_compat) = expected_compat_opt {
        if expected_compat != live_compat && !is_unified_17n3_upgrade {
            return Err(format!(
                "compat_version 不变量冲突：期望 '{}'，当前 '{}'",
                expected_compat, live_compat
            ));
        }
    }

    let mounts = read(root, "/proc/mounts", 65536)?;
    let mounted = |point: &str, kind: &str| {
        mounts.lines().any(|row| {
            let mut parts = row.split_whitespace().skip(1);
            parts.next() == Some(point)
                && parts.next() == Some(kind)
                && parts
                    .next()
                    .is_some_and(|opts| opts.split(',').any(|s| s == "rw"))
        })
    };
    if !mounted("/overlay", "ubifs") || !mounted("/", "overlay") {
        return Err("新系统的配置存储区未正常挂载".into());
    }
    if keep
        && (receipt.get_bool("backup_verified") != Some(true)
            || !is_config_restore_confirmed(root))
    {
        return Err("新固件已启动，但原有配置未确认恢复".into());
    }
    Ok((boot, device))
}

fn is_config_restore_confirmed(root: Option<&Path>) -> bool {
    // 1. Check volatile preinit status first so an explicit "failed" is never masked.
    if let Ok(tmp_status) = line(root, "/tmp/zwrt-config-restored") {
        return tmp_status == "ok";
    }
    // 2. Fallback to persistent marker (survives reboot between S95done and S99boot-confirm).
    let Ok(raw) = read(root, CONFIG_RESTORED_MARKER, 4096) else {
        return false;
    };
    let Ok(val) = parse_json(&raw) else {
        return false;
    };
    val.get_str("status") == Some("ok")
}

fn check_receipt_with_probe(
    root: Option<&Path>,
    receipt: &JsonValue,
    probe: &dyn ControlPlaneHealthProbe,
) -> Result<(HealthProbeReport, DeviceInfo), String> {
    let (boot, device) = verify_boot_invariants(root, receipt)?;
    let report = probe.probe(root, &boot)?;
    if !report.healthy || !report.control_plane_ready {
        return Err("管理控制面尚未就绪".into());
    }
    Ok((report, device))
}

fn check_receipt_with_ops(
    root: Option<&Path>,
    receipt: &JsonValue,
    ops: &dyn OtaOps,
) -> Result<(HealthProbeReport, DeviceInfo), String> {
    let (boot, device) = verify_boot_invariants(root, receipt)?;
    let report = ops.probe_control_plane(root, &boot)?;
    if !report.healthy || !report.control_plane_ready {
        return Err("管理控制面尚未就绪".into());
    }
    Ok((report, device))
}

fn write_confirmed_state(
    root: Option<&Path>,
    ops: &dyn OtaOps,
    receipt: &JsonValue,
    report: &HealthProbeReport,
    device: &DeviceInfo,
) -> Result<String, String> {
    let mut state = OtaState::idle(ops.now_sec(), None);
    state.transaction_id = receipt.get_str("transaction_id").map(str::to_owned);
    state.version = receipt.get_str("target_version").map(str::to_owned);
    state.phase = Phase::Confirmed;
    state.message = Some(if report.used_legacy_fallback {
        format!(
            "新固件已启动，升级确认完成（兼容回退探针: {}, 拓扑: {}）",
            report.backend.as_str(),
            device.flash_topology.as_str()
        )
    } else {
        format!(
            "新固件已启动，升级确认完成（控制面探针: {}, 拓扑: {}）",
            report.backend.as_str(),
            device.flash_topology.as_str()
        )
    });
    state.save(root).map_err(|e| e.to_string())?;
    remove(root, RECEIPT)?;
    let _ = remove(root, BOOT_CONFIRM_FAILURE_MARKER);
    let _ = remove(root, CONFIG_RESTORED_MARKER);
    Ok(state.to_json())
}

fn record_terminal_boot_failure(
    root: Option<&Path>,
    ops: &dyn OtaOps,
    receipt: &JsonValue,
    err_msg: &str,
    attempts: u32,
    timed_out: bool,
    config_rollback_triggered: bool,
) -> Result<BootConfirmFailureRecord, String> {
    let device = detect_device(root);
    let boot_id = line(root, BOOT_ID).unwrap_or_default();
    let disposition = if device.flash_topology.supports_automatic_slot_rollback() {
        RollbackDisposition::RescueSlotAvailable
    } else if config_rollback_triggered {
        RollbackDisposition::SingleUbiConfigRollbackTriggered
    } else {
        RollbackDisposition::SingleUbiNoFirmwareSlotRollback
    };

    let mut state = OtaState::idle(ops.now_sec(), None);
    state.transaction_id = receipt.get_str("transaction_id").map(str::to_owned);
    state.version = receipt.get_str("target_version").map(str::to_owned);
    state.phase = Phase::Error;
    state.error = Some(err_msg.to_string());
    state.message = Some(match disposition {
        RollbackDisposition::SingleUbiNoFirmwareSlotRollback => {
            "单 UBI 分区布局不支持自动切回旧固件槽，已标记确认失败并保留诊断收据".into()
        }
        RollbackDisposition::SingleUbiConfigRollbackTriggered => {
            "单 UBI 分区布局无旧固件槽，已触发配置级回滚并标记启动确认失败".into()
        }
        RollbackDisposition::RescueSlotAvailable => {
            "启动确认失败，设备具备独立 rescue 分区可供恢复".into()
        }
    });
    state.save(root).map_err(|e| e.to_string())?;

    let record = BootConfirmFailureRecord {
        transaction_id: receipt
            .get_str("transaction_id")
            .unwrap_or("")
            .to_string(),
        boot_id,
        target_version: receipt.get_str("target_version").unwrap_or("").to_string(),
        board: device.board,
        compat_version: device.compat_version,
        flash_topology: device.flash_topology,
        supports_automatic_slot_rollback: device.flash_topology.supports_automatic_slot_rollback(),
        rollback_disposition: disposition,
        attempts,
        timed_out,
        error: err_msg.to_string(),
        recorded_at: ops.now_sec(),
    };
    record.save(root)?;
    Ok(record)
}

pub fn boot_confirm(root: Option<&Path>, ops: &dyn OtaOps) -> Result<String, String> {
    confirm_attempt(root, ops, true)
}

pub fn boot_confirm_with_probe(
    root: Option<&Path>,
    ops: &dyn OtaOps,
    probe: &dyn ControlPlaneHealthProbe,
) -> Result<String, String> {
    confirm_attempt_with_probe(root, ops, probe, true)
}

pub fn confirm_attempt(
    root: Option<&Path>,
    ops: &dyn OtaOps,
    final_attempt: bool,
) -> Result<String, String> {
    let _guard = writable(root)?;
    if !matches!(
        OtaState::load(root).phase,
        Phase::Idle | Phase::Error | Phase::Confirmed
    ) {
        return Err("当前已有新的升级任务".into());
    }
    let receipt = parse_json(&read(root, RECEIPT, 4096)?)?;
    match check_receipt_with_ops(root, &receipt, ops) {
        Ok((report, device)) => write_confirmed_state(root, ops, &receipt, &report, &device),
        // Early rcS probes are not terminal failures. A client must not stop
        // waiting just because the control plane is still starting up.
        Err(e) if !final_attempt => Err(e),
        Err(e) => {
            let _ = record_terminal_boot_failure(root, ops, &receipt, &e, 1, false, false)?;
            Err(e)
        }
    }
}

/// Probe-injected variant of `confirm_attempt` (supports FerroOS 4.0 UDS, local marker, or 3.x fallback).
pub fn confirm_attempt_with_probe(
    root: Option<&Path>,
    ops: &dyn OtaOps,
    probe: &dyn ControlPlaneHealthProbe,
    final_attempt: bool,
) -> Result<String, String> {
    let _guard = writable(root)?;
    if !matches!(
        OtaState::load(root).phase,
        Phase::Idle | Phase::Error | Phase::Confirmed
    ) {
        return Err("当前已有新的升级任务".into());
    }
    let receipt = parse_json(&read(root, RECEIPT, 4096)?)?;
    match check_receipt_with_probe(root, &receipt, probe) {
        Ok((report, device)) => write_confirmed_state(root, ops, &receipt, &report, &device),
        Err(e) if !final_attempt => Err(e),
        Err(e) => {
            let _ = record_terminal_boot_failure(root, ops, &receipt, &e, 1, false, false)?;
            Err(e)
        }
    }
}

/// Execute bounded-attempt post-reboot health confirmation with explicit timeout failure marking
/// and optional config-level rollback callback (honoring `single-ubi` physical boundaries).
pub fn confirm_boot_with_timeout<F>(
    root: Option<&Path>,
    ops: &dyn OtaOps,
    probe: &dyn ControlPlaneHealthProbe,
    max_attempts: u32,
    poll_interval: Duration,
    mut on_timeout_rollback: F,
) -> Result<BootConfirmOutcome, String>
where
    F: FnMut(&DeviceInfo, &str) -> Result<bool, String>,
{
    let _guard = writable(root)?;
    if !matches!(
        OtaState::load(root).phase,
        Phase::Idle | Phase::Error | Phase::Confirmed
    ) {
        return Err("当前已有新的升级任务".into());
    }
    let receipt = parse_json(&read(root, RECEIPT, 4096)?)?;
    let attempts = max_attempts.max(1);
    let mut last_err = String::from("启动健康确认超时");

    for attempt in 1..=attempts {
        match check_receipt_with_probe(root, &receipt, probe) {
            Ok((report, device)) => {
                let state_json = write_confirmed_state(root, ops, &receipt, &report, &device)?;
                return Ok(BootConfirmOutcome {
                    confirmed: true,
                    attempts_used: attempt,
                    probe_report: Some(report),
                    flash_topology: device.flash_topology,
                    compat_version: device.compat_version,
                    rollback_disposition: None,
                    failure_record: None,
                    state_json,
                });
            }
            Err(e) => {
                last_err = e;
                if attempt < attempts && !poll_interval.is_zero() {
                    thread::sleep(poll_interval);
                }
            }
        }
    }

    // All confirmation attempts exhausted -> invoke optional rollback/compensation hook,
    // record explicit single-UBI/rescue disposition, persist durable failure marker, and preserve RECEIPT!
    let device = detect_device(root);
    let config_rollback_triggered = on_timeout_rollback(&device, &last_err).unwrap_or(false);
    let timeout_msg = format!(
        "启动健康确认超时（共尝试 {} 次）：{}",
        attempts, last_err
    );
    let failure_record = record_terminal_boot_failure(
        root,
        ops,
        &receipt,
        &timeout_msg,
        attempts,
        true,
        config_rollback_triggered,
    )?;
    let state_json = OtaState::load(root).to_json();
    Ok(BootConfirmOutcome {
        confirmed: false,
        attempts_used: attempts,
        probe_report: None,
        flash_topology: failure_record.flash_topology,
        compat_version: failure_record.compat_version.clone(),
        rollback_disposition: Some(failure_record.rollback_disposition),
        failure_record: Some(failure_record),
        state_json,
    })
}

/// A short-lived child lets the control plane acknowledge the transaction before sysupgrade
/// tears down management. An early sysupgrade failure must not leave a stuck lockout.
pub fn launch_flash(id: &str, ops: &dyn OtaOps) -> Result<String, String> {
    use crate::state::FIRMWARE_READY_PATH;

    let _guard = lock(None)?;
    let mut state = OtaState::load(None);
    if !uuid(id) || state.phase != Phase::Flashing || state.transaction_id.as_deref() != Some(id) {
        return Err("当前没有匹配的升级事务".into());
    }
    let result = (|| -> Result<(), String> {
        let plan = parse_json(&read(None, HANDOFF, 4096)?)?;
        let signed = target(None, ops, &state)?;
        if plan.get_str("transaction_id") != Some(id)
            || plan.get_str("target_version") != Some(signed.version.as_str())
            || plan.get_str("target_build_id") != Some(signed.build_id.as_str())
            || plan.get_u64("release_sequence") != Some(signed.release_sequence)
            || plan.get_bool("keep_config") != Some(state.keep_config)
            || plan.get_str("image_sha256") != state.expected_sha256.as_deref()
        {
            return Err("升级凭据已发生变化".into());
        }
        thread::sleep(Duration::from_secs(2));
        check_release(None, &signed, ops.now_sec())?;
        regular_image(Path::new(FIRMWARE_READY_PATH))?;
        let mut cmd = Command::new("/sbin/sysupgrade");
        if !state.keep_config {
            cmd.arg("-n");
        }
        // Spawning is the last point at which the handoff plan may be invalidated.
        // Once the child runs, OpenWrt stage2 takes over: it kills remaining
        // processes (including this worker) and the sysupgrade child can exit
        // non-zero or signaled while the flash is still proceeding. Its exit
        // status is not a failure signal, and handoff.json must remain in place
        // for stage2's g100_bind_handoff. Post-reboot boot-confirm owns the
        // outcome.
        let mut child = cmd
            .arg(FIRMWARE_READY_PATH)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .map_err(|e| format!("系统未能接管升级，请检查固件和配置备份: {e}"))?;
        let _ = child.wait();
        Ok(())
    })();
    if let Err(reason) = result {
        state.phase = Phase::Error;
        state.error = Some(reason.clone());
        state.updated_at = ops.now_sec();
        state.save(None).map_err(|e| e.to_string())?;
        remove(None, HANDOFF)?;
        return Err(reason);
    }
    Ok(state.to_json())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};

    static SEQ: AtomicU64 = AtomicU64::new(0);

    fn make_boot_fixture(tag: &str, live_board: &str, mtd: &str, receipt_board: &str, receipt_compat: Option<&str>) -> PathBuf {
        let id = SEQ.fetch_add(1, Ordering::Relaxed);
        let root = std::env::temp_dir().join(format!(
            "zte-ota-tx-{tag}-{}-{id}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&root);
        for dir in ["proc/device-tree", "proc/sys/kernel/random", "rom/etc", "etc", "overlay/.zwrt", "var/run/zte-ota"] {
            fs::create_dir_all(root.join(dir)).unwrap();
        }
        fs::write(root.join("proc/device-tree/compatible"), format!("{live_board}\0zte,zx279133\0")).unwrap();
        fs::write(root.join("proc/mtd"), mtd).unwrap();
        fs::write(root.join("proc/meminfo"), "MemTotal: 475136 kB\nMemAvailable: 300000 kB\n").unwrap();
        fs::write(root.join("proc/mounts"), "ubi0:rootfs_data /overlay ubifs rw 0 0\noverlayfs:/overlay / overlay rw 0 0\n").unwrap();
        fs::write(root.join("proc/sys/kernel/random/boot_id"), "cccccccc-cccc-cccc-cccc-cccccccccccc\n").unwrap();
        for prefix in ["rom/etc", "etc"] {
            fs::write(root.join(prefix).join("zwrt_version"), "4.3.0\n").unwrap();
            fs::write(root.join(prefix).join("zwrt_build"), format!("{}\n", "b".repeat(40))).unwrap();
            fs::write(root.join(prefix).join("zwrt_sequence"), "430\n").unwrap();
        }
        let compat_field = receipt_compat
            .map(|c| format!(r#","compat_version":"{c}""#))
            .unwrap_or_default();
        let receipt = format!(
            r#"{{"transaction_id":"dddddddd-dddd-dddd-dddd-dddddddddddd","boot_id_before":"aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa","target_version":"4.3.0","target_build_id":"{}","release_sequence":430,"image_sha256":"{}","keep_config":false,"backup_verified":false,"board":"{receipt_board}"{compat_field}}}"#,
            "b".repeat(40),
            "c".repeat(64)
        );
        fs::write(root.join("overlay/.zwrt/upgrade-receipt.json"), receipt).unwrap();
        root
    }

    #[test]
    fn verify_boot_invariants_allows_one_way_256m_to_unified_17n3_and_blocks_cross_board() {
        let mtd_256m = "mtd4: 01000000 00020000 \"kernel\"\nmtd5: 0d500000 00020000 \"ubi\"\n";
        let mtd_512m = "mtd4: 01000000 00040000 \"kernel\"\nmtd5: 1d000000 00040000 \"ubi\"\n";

        for expected_compat in [Some("1.0"), None] {
            let root = make_boot_fixture("bridge-ok", "zte,g100s-17n3", mtd_256m, "zte,g100p-17n3-256m", expected_compat);
            let receipt = parse_json(&read(Some(&root), RECEIPT, 4096).unwrap()).unwrap();
            let (_, dev) = verify_boot_invariants(Some(&root), &receipt).expect("256m->unified 17n3 should pass");
            assert_eq!(dev.board, "zte,g100s-17n3");
            assert_eq!(dev.compat_version.as_deref(), Some("2.0"));
            let _ = fs::remove_dir_all(&root);
        }

        // Tampered compat=2.0 on a 256m receipt must be rejected.
        let tampered = make_boot_fixture("bridge-bad-compat", "zte,g100s-17n3", mtd_256m, "zte,g100p-17n3-256m", Some("2.0"));
        let r_bad = parse_json(&read(Some(&tampered), RECEIPT, 4096).unwrap()).unwrap();
        assert!(verify_boot_invariants(Some(&tampered), &r_bad).is_err());
        let _ = fs::remove_dir_all(&tampered);

        // Cross-board transitions (256m->17n6, 17n3->17n6, 17n6->17n3, 17n3->256m) must stay blocked.
        for (tag, live, mtd, rec_board, rec_compat) in [
            ("256m-to-n6", "zte,g100p-17n6", mtd_512m, "zte,g100p-17n3-256m", Some("1.0")),
            ("17n3-to-n6", "zte,g100p-17n6", mtd_512m, "zte,g100s-17n3", Some("2.0")),
            ("n6-to-17n3", "zte,g100s-17n3", mtd_512m, "zte,g100p-17n6", Some("2.0")),
            ("17n3-to-256m", "zte,g100p-17n3-256m", mtd_256m, "zte,g100s-17n3", Some("2.0")),
        ] {
            let root = make_boot_fixture(tag, live, mtd, rec_board, rec_compat);
            let receipt = parse_json(&read(Some(&root), RECEIPT, 4096).unwrap()).unwrap();
            assert!(verify_boot_invariants(Some(&root), &receipt).is_err(), "{tag} must fail");
            let _ = fs::remove_dir_all(&root);
        }
    }

    #[test]
    fn verify_boot_invariants_handles_legacy_receipt_without_board_or_compat() {
        let mtd_512m = "mtd4: 01000000 00040000 \"kernel\"\nmtd5: 1d000000 00040000 \"ubi\"\n";
        let root = make_boot_fixture("legacy-no-board", "zte,g100s-17n3", mtd_512m, "zte,g100s-17n3", None);
        let legacy_receipt = format!(
            r#"{{"transaction_id":"dddddddd-dddd-dddd-dddd-dddddddddddd","boot_id_before":"aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa","target_version":"4.3.0","target_build_id":"{}","release_sequence":430,"image_sha256":"{}","keep_config":false,"backup_verified":false}}"#,
            "b".repeat(40),
            "c".repeat(64)
        );
        fs::write(root.join("overlay/.zwrt/upgrade-receipt.json"), legacy_receipt).unwrap();
        let receipt = parse_json(&read(Some(&root), RECEIPT, 4096).unwrap()).unwrap();
        let (_, dev) = verify_boot_invariants(Some(&root), &receipt).expect("legacy receipt should pass");
        assert_eq!(dev.board, "zte,g100s-17n3");
        assert_eq!(dev.compat_version.as_deref(), Some("2.0"));
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn verify_boot_invariants_accepts_persistent_config_restored_marker_and_cleans_on_confirm() {
        let mtd_512m = "mtd4: 01000000 00040000 \"kernel\"\nmtd5: 1d000000 00040000 \"ubi\"\n";
        let root = make_boot_fixture(
            "persistent-marker",
            "zte,g100s-17n3",
            mtd_512m,
            "zte,g100s-17n3",
            Some("2.0"),
        );
        fs::create_dir_all(root.join("tmp")).unwrap();
        let keep_receipt = format!(
            r#"{{"transaction_id":"dddddddd-dddd-dddd-dddd-dddddddddddd","boot_id_before":"aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa","target_version":"4.3.0","target_build_id":"{}","release_sequence":430,"image_sha256":"{}","keep_config":true,"backup_verified":true,"board":"zte,g100s-17n3","compat_version":"2.0"}}"#,
            "b".repeat(40),
            "c".repeat(64)
        );
        fs::write(root.join("overlay/.zwrt/upgrade-receipt.json"), &keep_receipt).unwrap();
        let receipt = parse_json(&keep_receipt).unwrap();

        // Neither /tmp/zwrt-config-restored nor persistent marker -> fails
        assert!(verify_boot_invariants(Some(&root), &receipt).is_err());

        // Simulated reboot between S95done and S99boot-confirm:
        // /tmp/zwrt-config-restored is gone, persistent /overlay/.zwrt/config-restored.json == "ok" -> passes!
        let marker_path = root.join("overlay/.zwrt/config-restored.json");
        fs::write(
            &marker_path,
            format!(
                r#"{{"status":"ok","boot_id":"bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb","archive_sha256":"{}"}}"#,
                "e".repeat(64)
            ),
        )
        .unwrap();
        assert!(verify_boot_invariants(Some(&root), &receipt).is_ok());

        // Explicit /tmp/zwrt-config-restored == "failed" must NOT be masked by persistent marker
        fs::write(root.join("tmp/zwrt-config-restored"), "failed\n").unwrap();
        assert!(verify_boot_invariants(Some(&root), &receipt).is_err());
        fs::remove_file(root.join("tmp/zwrt-config-restored")).unwrap();

        // Persistent marker status == "failed" -> fails
        fs::write(
            &marker_path,
            r#"{"status":"failed","boot_id":"bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb","archive_sha256":""}"#,
        )
        .unwrap();
        assert!(verify_boot_invariants(Some(&root), &receipt).is_err());

        // Restore valid persistent marker and verify write_confirmed_state cleans it up
        fs::write(
            &marker_path,
            r#"{"status":"ok","boot_id":"bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb","archive_sha256":""}"#,
        )
        .unwrap();
        let ops = crate::engine::LinuxOtaOps;
        let report = HealthProbeReport {
            backend: ProbeBackend::LocalControlPlaneMarker,
            healthy: true,
            control_plane_ready: true,
            pon_interface_ready: None,
            management_lan_ready: None,
            head_valid: None,
            used_legacy_fallback: false,
            detail: "ok".to_string(),
        };
        let (_, dev) = verify_boot_invariants(Some(&root), &receipt).unwrap();
        write_confirmed_state(Some(&root), &ops, &receipt, &report, &dev).unwrap();
        assert!(!marker_path.exists(), "config-restored.json must be removed on boot_confirm");
        assert!(!root.join("overlay/.zwrt/upgrade-receipt.json").exists());

        let _ = fs::remove_dir_all(&root);
    }
}
