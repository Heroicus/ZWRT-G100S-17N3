// SPDX-License-Identifier: GPL-2.0-only
//! Unified bounded 90s boot-confirmation watchdog (`zte-ota boot-watchdog [--ota-only]`).
//!
//! Replaces both `g100s-boot-confirm` (236L shell) and `zte-ota-confirm` (17L shell) with
//! a single `FERRO_BOOT_CONFIRM_LOCK`-serialized state machine:
//! - Eliminates concurrent receipt theft & premature 60s `Phase::Error` poisoning
//! - Treats 0-byte / corrupt `upgrade-receipt.json` as non-blocking warning for U-Boot re-arm
//! - Serializes `fw_printenv` / `fw_setenv` under `FERRO_UBOOT_ENV_LOCK` with atomic
//!   `/tmp/fw_env.config.<pid>` derived from `/proc/mtd` SPI-NAND geometry.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::thread;
use std::time::Duration;

use ferro_common::atomic_io;
use ferro_common::locks::{self, FERRO_BOOT_CONFIRM_LOCK, FERRO_UBOOT_ENV_LOCK};
use zte_sys::json::JsonWriter;

use crate::board::resolve_sysroot;
use crate::engine::OtaOps;
use crate::json::parse_json;
use crate::transaction::{
    confirm_attempt_with_probe, ControlPlaneHealthProbe, DefaultControlPlaneHealthProbe, RECEIPT,
};

pub const WATCHDOG_BUDGET_SECS: u64 = 90;
pub const TARGET_BOOTCMD: &str = "run zwrt_arm1";
const BOOT_ID_PATH: &str = "/proc/sys/kernel/random/boot_id";
/// Secondary singleton lock for full (`!ota_only`) watchdogs so a 2nd full watchdog yields
/// immediately while a full watchdog NEVER yields U-Boot re-arm to a concurrent `--ota-only` caller.
const FERRO_BOOT_CONFIRM_FULL_LOCK: &str = "/var/lock/ferro-boot-confirm.full.lock";

static CFG_TMP_SEQ: AtomicU64 = AtomicU64::new(0);

/// Backoff delay schedule: `1, 1, 2, 2, 4, 5, 5, ...` seconds.
pub fn watchdog_step_delay_secs(attempt_index: usize) -> u64 {
    match attempt_index {
        0 => 1,
        1 => 1,
        2 => 2,
        3 => 2,
        4 => 4,
        _ => 5,
    }
}

/// Platform operations abstraction for deterministic host fault-injection tests.
pub trait WatchdogOps {
    fn is_ram_rescue(&self, sysroot: Option<&Path>) -> bool;
    fn is_overlay_ubifs_rw(&self, sysroot: Option<&Path>) -> bool;
    fn is_dropbear_alive(&self, sysroot: Option<&Path>) -> bool;
    fn is_br_lan_up(&self, sysroot: Option<&Path>) -> bool;
    fn fw_printenv(&self, cfg_path: &Path, var: &str) -> Result<String, String>;
    fn fw_setenv(&self, cfg_path: &Path, var: &str, val: &str) -> Result<(), String>;
    fn sleep(&self, dur: Duration);
    fn log(&self, is_warn: bool, msg: &str);
}

#[derive(Debug, Default, Clone, Copy)]
pub struct RealWatchdogOps;

impl WatchdogOps for RealWatchdogOps {
    fn is_ram_rescue(&self, sysroot: Option<&Path>) -> bool {
        if resolve_sysroot(sysroot, "/proc/device-tree/chosen/linux,initrd-start").exists() {
            return true;
        }
        let Ok(mounts) = fs::read_to_string(resolve_sysroot(sysroot, "/proc/mounts")) else {
            return false;
        };
        mounts.lines().any(|line| {
            let mut cols = line.split_whitespace();
            let dev = cols.next();
            let mp = cols.next();
            let fstype = cols.next();
            mp == Some("/")
                && ((dev == Some("rootfs") && fstype == Some("rootfs"))
                    || (dev == Some("tmpfs") && fstype == Some("tmpfs")))
        })
    }

    fn is_overlay_ubifs_rw(&self, sysroot: Option<&Path>) -> bool {
        let Ok(mounts) = fs::read_to_string(resolve_sysroot(sysroot, "/proc/mounts")) else {
            return false;
        };
        mounts.lines().any(|line| {
            let mut cols = line.split_whitespace();
            let _dev = cols.next();
            let mp = cols.next();
            let fstype = cols.next();
            let opts = cols.next();
            mp == Some("/overlay")
                && fstype == Some("ubifs")
                && opts.is_some_and(|o| o.split(',').any(|tok| tok == "rw"))
        })
    }

    fn is_dropbear_alive(&self, sysroot: Option<&Path>) -> bool {
        let proc_dir = resolve_sysroot(sysroot, "/proc");
        let Ok(entries) = fs::read_dir(&proc_dir) else {
            return false;
        };
        for entry in entries.flatten() {
            let name = entry.file_name();
            let s = name.to_string_lossy();
            if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
                continue;
            }
            let pdir = entry.path();
            if let Ok(status) = fs::read_to_string(pdir.join("status")) {
                if status.lines().any(|l| {
                    l.strip_prefix("State:")
                        .map(|v| v.trim_start())
                        .is_some_and(|v| v.starts_with('Z') || v.starts_with('X'))
                }) {
                    continue;
                }
            }
            if let Ok(comm) = fs::read_to_string(pdir.join("comm")) {
                if comm.trim() == "dropbear" {
                    return true;
                }
            }
            if let Ok(cmdline) = fs::read(pdir.join("cmdline")) {
                if let Some(arg0) = cmdline.split(|&b| b == 0).next() {
                    let arg0_s = String::from_utf8_lossy(arg0);
                    let base = arg0_s.rsplit('/').next().unwrap_or(&arg0_s);
                    if base == "dropbear" {
                        return true;
                    }
                }
            }
        }
        false
    }

    fn is_br_lan_up(&self, sysroot: Option<&Path>) -> bool {
        let flags_path = resolve_sysroot(sysroot, "/sys/class/net/br-lan/flags");
        if let Ok(raw) = fs::read_to_string(&flags_path) {
            let trimmed = raw.trim();
            let hex = trimmed
                .strip_prefix("0x")
                .or_else(|| trimmed.strip_prefix("0X"))
                .unwrap_or(trimmed);
            if let Ok(flags) = u32::from_str_radix(hex, 16) {
                return (flags & 0x1) != 0; // IFF_UP
            }
        }
        let op_path = resolve_sysroot(sysroot, "/sys/class/net/br-lan/operstate");
        if let Ok(state) = fs::read_to_string(&op_path) {
            if matches!(state.trim(), "up" | "unknown") {
                return true;
            }
        }
        false
    }

    fn fw_printenv(&self, cfg_path: &Path, var: &str) -> Result<String, String> {
        let out = Command::new("fw_printenv")
            .arg("-c")
            .arg(cfg_path)
            .arg("-n")
            .arg(var)
            .stdin(Stdio::null())
            .stderr(Stdio::null())
            .output()
            .map_err(|e| format!("fw_printenv exec failed: {e}"))?;
        if !out.status.success() {
            return Err(format!("fw_printenv {var} exited with {}", out.status));
        }
        Ok(String::from_utf8_lossy(&out.stdout).trim().to_string())
    }

    fn fw_setenv(&self, cfg_path: &Path, var: &str, val: &str) -> Result<(), String> {
        let status = Command::new("fw_setenv")
            .arg("-c")
            .arg(cfg_path)
            .arg(var)
            .arg(val)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .map_err(|e| format!("fw_setenv exec failed: {e}"))?;
        if status.success() {
            Ok(())
        } else {
            Err(format!("fw_setenv {var} exited with {status}"))
        }
    }

    fn sleep(&self, dur: Duration) {
        if !dur.is_zero() {
            thread::sleep(dur);
        }
    }

    fn log(&self, is_warn: bool, msg: &str) {
        let prio = if is_warn { "daemon.warn" } else { "daemon.notice" };
        let _ = Command::new("logger")
            .args(["-t", "g100s-boot-confirm", "-p", prio, msg])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
    }
}

/// Derive `/tmp/fw_env.config` content directly from `/proc/mtd` SPI-NAND geometry
/// (matches `zwrt-env-init-cfg` exact rules in pure Rust).
pub fn build_fw_env_config(sysroot: Option<&Path>) -> Result<String, String> {
    let mtd_text = fs::read_to_string(resolve_sysroot(sysroot, "/proc/mtd"))
        .map_err(|e| format!("failed reading /proc/mtd: {e}"))?;
    for line in mtd_text.lines() {
        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.len() >= 4 && cols[3] == "\"u-boot-env\"" {
            let dev = cols[0].trim_end_matches(':');
            if dev.is_empty() || !dev.bytes().all(|b| b.is_ascii_alphanumeric()) {
                return Err(format!("invalid u-boot-env mtd device '{dev}'"));
            }
            let size = cols[1];
            let erasesz = cols[2];
            let sect = match (size, erasesz) {
                ("00080000", "00080000") => "0x80000 1",
                ("00080000", "00040000") => "0x40000 2",
                ("00080000", "00020000") => "0x20000 1",
                _ => {
                    return Err(format!(
                        "unexpected u-boot-env geometry: dev={dev} size={size} erasesize={erasesz}"
                    ));
                }
            };
            let dev_path = resolve_sysroot(sysroot, &format!("/dev/{dev}"));
            if !dev_path.exists() {
                return Err(format!("/dev/{dev} missing"));
            }
            return Ok(format!("/dev/{dev} 0x0 0x20000 {sect}\n"));
        }
    }
    Err("u-boot-env partition not found".into())
}

struct TempFwEnvConfig(PathBuf);

impl TempFwEnvConfig {
    fn create(sysroot: Option<&Path>) -> Result<Self, String> {
        let content = build_fw_env_config(sysroot)?;
        let seq = CFG_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let path = resolve_sysroot(
            sysroot,
            &format!("/tmp/fw_env.config.{}.{seq}", std::process::id()),
        );
        atomic_io::write_atomic_str(&path, &content, 0o600)
            .map_err(|e| format!("failed writing {}: {e}", path.display()))?;
        Ok(Self(path))
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempFwEnvConfig {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.0);
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum ReceiptState {
    Absent,
    CorruptOrEmpty(String),
    Valid,
}

fn inspect_receipt(sysroot: Option<&Path>) -> ReceiptState {
    let path = resolve_sysroot(sysroot, RECEIPT);
    let Ok(meta) = fs::metadata(&path) else {
        return ReceiptState::Absent;
    };
    if meta.len() == 0 {
        return ReceiptState::CorruptOrEmpty("0-byte empty upgrade-receipt.json".into());
    }
    let Ok(text) = fs::read_to_string(&path) else {
        return ReceiptState::CorruptOrEmpty("unreadable upgrade-receipt.json".into());
    };
    let trimmed = text.trim();
    if trimmed.is_empty() {
        return ReceiptState::CorruptOrEmpty("whitespace-only upgrade-receipt.json".into());
    }
    if parse_json(trimmed).is_err() {
        return ReceiptState::CorruptOrEmpty("malformed JSON in upgrade-receipt.json".into());
    }
    ReceiptState::Valid
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WatchdogOutcome {
    pub skipped_already_running: bool,
    pub skipped_noop: bool,
    pub confirmed: bool,
    pub ota_receipt_confirmed: bool,
    pub uboot_rearmed: bool,
    pub elapsed_secs: u64,
    pub attempts: u32,
    pub backend: String,
    pub warning: Option<String>,
    pub detail: String,
}

impl WatchdogOutcome {
    pub fn to_json(&self) -> String {
        let mut jw = JsonWriter::with_capacity(512);
        jw.begin_obj();
        jw.kv_bool("ok", self.confirmed || self.skipped_already_running || self.skipped_noop);
        jw.kv_bool("skipped_already_running", self.skipped_already_running);
        jw.kv_bool("skipped_noop", self.skipped_noop);
        jw.kv_bool("confirmed", self.confirmed);
        jw.kv_bool("ota_receipt_confirmed", self.ota_receipt_confirmed);
        jw.kv_bool("uboot_rearmed", self.uboot_rearmed);
        jw.kv_u64("elapsed_secs", self.elapsed_secs);
        jw.kv_u64("attempts", self.attempts as u64);
        jw.kv_str("backend", &self.backend);
        jw.kv_opt_str("warning", self.warning.as_deref());
        jw.kv_str("detail", &self.detail);
        jw.end_obj();
        jw.into_string()
    }
}

fn read_boot_id(sysroot: Option<&Path>) -> String {
    fs::read_to_string(resolve_sysroot(sysroot, BOOT_ID_PATH))
        .ok()
        .map(|s| s.trim().to_string())
        .unwrap_or_default()
}

/// Run the unified 90s boot-confirmation watchdog.
pub fn run_boot_watchdog(
    sysroot: Option<&Path>,
    ota_only: bool,
    ota_ops: &dyn OtaOps,
    wd_ops: &dyn WatchdogOps,
    probe: &dyn ControlPlaneHealthProbe,
) -> Result<WatchdogOutcome, String> {
    let root_path = sysroot.unwrap_or_else(|| Path::new("/"));

    // 1. Singleton advisory locking (strict lock order: FULL_LOCK -> FERRO_BOOT_CONFIRM_LOCK):
    //    - Full (`!ota_only`) watchdog acquires non-blocking FULL_LOCK (so a 2nd full watchdog
    //      yields cleanly) and then blocking FERRO_BOOT_CONFIRM_LOCK (so it NEVER skips base
    //      health checks or U-Boot re-arm if an `--ota-only` caller grabbed the lock first!).
    //    - `--ota-only` uses non-blocking try_acquire on FERRO_BOOT_CONFIRM_LOCK and yields
    //      immediately if a full watchdog (or another `--ota-only`) already holds it.
    let _full_guard = if !ota_only {
        match locks::try_acquire_under(root_path, FERRO_BOOT_CONFIRM_FULL_LOCK)
            .map_err(|e| format!("failed acquiring full boot-confirm lock: {e}"))?
        {
            Some(g) => Some(g),
            None => {
                return Ok(WatchdogOutcome {
                    skipped_already_running: true,
                    skipped_noop: false,
                    confirmed: false,
                    ota_receipt_confirmed: false,
                    uboot_rearmed: false,
                    elapsed_secs: 0,
                    attempts: 0,
                    backend: "none".into(),
                    warning: None,
                    detail: "another full boot-watchdog instance holds FERRO_BOOT_CONFIRM_FULL_LOCK"
                        .into(),
                });
            }
        }
    } else {
        None
    };

    let _singleton_guard = if ota_only {
        match locks::try_acquire_under(root_path, FERRO_BOOT_CONFIRM_LOCK)
            .map_err(|e| format!("failed acquiring boot-confirm lock: {e}"))?
        {
            Some(g) => g,
            None => {
                return Ok(WatchdogOutcome {
                    skipped_already_running: true,
                    skipped_noop: false,
                    confirmed: false,
                    ota_receipt_confirmed: false,
                    uboot_rearmed: false,
                    elapsed_secs: 0,
                    attempts: 0,
                    backend: "none".into(),
                    warning: None,
                    detail: "another boot-watchdog instance holds FERRO_BOOT_CONFIRM_LOCK".into(),
                });
            }
        }
    } else {
        locks::acquire_under(root_path, FERRO_BOOT_CONFIRM_LOCK)
            .map_err(|e| format!("failed acquiring boot-confirm lock: {e}"))?
    };

    if !ota_only && wd_ops.is_ram_rescue(sysroot) {
        return Ok(WatchdogOutcome {
            skipped_already_running: false,
            skipped_noop: true,
            confirmed: false,
            ota_receipt_confirmed: false,
            uboot_rearmed: false,
            elapsed_secs: 0,
            attempts: 0,
            backend: "ram-rescue".into(),
            warning: None,
            detail: "running from RAM rescue image; skipping boot confirmation".into(),
        });
    }

    let mut warning: Option<String> = None;
    let receipt_state = inspect_receipt(sysroot);
    let mut has_valid_receipt = match &receipt_state {
        ReceiptState::Absent => false,
        ReceiptState::Valid => true,
        ReceiptState::CorruptOrEmpty(reason) => {
            let msg = format!(
                "corrupt/empty OTA receipt ({reason}); treating as non-blocking for U-Boot re-arm"
            );
            wd_ops.log(true, &msg);
            warning = Some(msg);
            false
        }
    };

    // Determine whether U-Boot `bootcmd` needs re-arming (under FERRO_UBOOT_ENV_LOCK).
    let mut need_uboot_rearm = false;
    let mut prev_bootcmd = String::new();
    if !ota_only {
        let _uboot_guard = locks::acquire_under(root_path, FERRO_UBOOT_ENV_LOCK)
            .map_err(|e| format!("failed acquiring U-Boot env lock: {e}"))?;
        if let Ok(cfg) = TempFwEnvConfig::create(sysroot) {
            let perm = wd_ops.fw_printenv(cfg.path(), "zwrt_perm").unwrap_or_default();
            if perm == "1" {
                let cur_bc = wd_ops.fw_printenv(cfg.path(), "bootcmd").unwrap_or_default();
                if cur_bc == "run zwrt_arm2" || cur_bc == "run zwrt_rescue" {
                    need_uboot_rearm = true;
                    prev_bootcmd = cur_bc;
                }
            }
        }
    }

    if !need_uboot_rearm && !has_valid_receipt {
        return Ok(WatchdogOutcome {
            skipped_already_running: false,
            skipped_noop: true,
            confirmed: false,
            ota_receipt_confirmed: false,
            uboot_rearmed: false,
            elapsed_secs: 0,
            attempts: 0,
            backend: "noop".into(),
            warning,
            detail: "no pending U-Boot re-arm or valid OTA receipt".into(),
        });
    }

    // 2. Bounded 90s confirmation loop (`1, 1, 2, 2, 4, 5, 5...` seconds).
    let mut elapsed_secs = 0u64;
    let mut attempts = 0u32;
    let mut confirmed = false;
    let mut ota_receipt_confirmed = false;
    let mut backend = String::from("unknown");
    let mut last_err = String::from("system health predicates not yet ready");

    loop {
        attempts += 1;

        let base_ok = if ota_only {
            true
        } else {
            wd_ops.is_overlay_ubifs_rw(sysroot)
                && wd_ops.is_dropbear_alive(sysroot)
                && wd_ops.is_br_lan_up(sysroot)
        };

        if base_ok {
            if has_valid_receipt {
                match confirm_attempt_with_probe(sysroot, ota_ops, probe, false) {
                    Ok(_) => {
                        has_valid_receipt = false;
                        ota_receipt_confirmed = true;
                        backend = "zte-ota:receipt-confirm".into();
                        confirmed = true;
                        break;
                    }
                    Err(e) => {
                        last_err = e;
                    }
                }
            } else {
                let boot_id = read_boot_id(sysroot);
                match probe.probe(sysroot, &boot_id) {
                    Ok(report) if report.healthy && report.control_plane_ready => {
                        backend = report.backend.as_str().to_string();
                        confirmed = true;
                        break;
                    }
                    Ok(_) => {
                        last_err = "control plane reported not ready".into();
                    }
                    Err(e) => {
                        last_err = e;
                    }
                }
            }
        }

        if elapsed_secs >= WATCHDOG_BUDGET_SECS {
            break;
        }
        let step = watchdog_step_delay_secs((attempts - 1) as usize)
            .min(WATCHDOG_BUDGET_SECS - elapsed_secs);
        wd_ops.sleep(Duration::from_secs(step));
        elapsed_secs += step;
    }

    if !confirmed {
        // Terminal failure ONLY after the full 90s budget expires (never prematurely at 60s).
        if has_valid_receipt {
            let _ = confirm_attempt_with_probe(sysroot, ota_ops, probe, true);
        }
        let msg = if need_uboot_rearm {
            format!(
                "Boot NOT confirmed healthy after {elapsed_secs}s (leaving bootcmd={prev_bootcmd} for auto-rescue): {last_err}"
            )
        } else {
            format!("OTA boot confirmation failed after {elapsed_secs}s: {last_err}")
        };
        wd_ops.log(true, &msg);
        return Ok(WatchdogOutcome {
            skipped_already_running: false,
            skipped_noop: false,
            confirmed: false,
            ota_receipt_confirmed,
            uboot_rearmed: false,
            elapsed_secs,
            attempts,
            backend,
            warning,
            detail: msg,
        });
    }

    // 3. Re-arm U-Boot `bootcmd="run zwrt_arm1"` under `FERRO_UBOOT_ENV_LOCK` with atomic config.
    let mut uboot_rearmed = false;
    if need_uboot_rearm {
        let _uboot_guard = locks::acquire_under(root_path, FERRO_UBOOT_ENV_LOCK)
            .map_err(|e| format!("failed acquiring U-Boot env lock for re-arm: {e}"))?;
        let cfg = TempFwEnvConfig::create(sysroot)?;
        let perm = wd_ops.fw_printenv(cfg.path(), "zwrt_perm").unwrap_or_default();
        if perm == "1" {
            if let Err(e) = wd_ops.fw_setenv(cfg.path(), "bootcmd", TARGET_BOOTCMD) {
                wd_ops.log(true, &format!("ERROR: fw_setenv failed while re-arming bootcmd: {e}"));
                return Err(e);
            }
            uboot_rearmed = true;
            let msg = format!(
                "Confirmed healthy via {backend} (prev={prev_bootcmd}); re-armed bootcmd={TARGET_BOOTCMD}"
            );
            wd_ops.log(false, &msg);
        }
    }

    Ok(WatchdogOutcome {
        skipped_already_running: false,
        skipped_noop: false,
        confirmed: true,
        ota_receipt_confirmed,
        uboot_rearmed,
        elapsed_secs,
        attempts,
        backend,
        warning,
        detail: if uboot_rearmed {
            format!("confirmed healthy and re-armed bootcmd={TARGET_BOOTCMD}")
        } else {
            "confirmed healthy".into()
        },
    })
}

pub fn run_cli_boot_watchdog(args: &[String], ota_ops: &dyn OtaOps) -> Result<String, (i32, String)> {
    let mut ota_only = false;
    let mut root: Option<PathBuf> = None;
    let mut i = 0;
    while i < args.len() {
        let a = args[i].as_str();
        if let Some(v) = a.strip_prefix("--root=") {
            root = Some(PathBuf::from(v));
            i += 1;
        } else {
            match a {
                "--ota-only" => {
                    ota_only = true;
                    i += 1;
                }
                "--root" => {
                    let v = args
                        .get(i + 1)
                        .ok_or_else(|| (2, "--root requires a directory path".to_string()))?;
                    root = Some(PathBuf::from(v));
                    i += 2;
                }
                other => {
                    return Err((2, format!("unknown boot-watchdog option '{other}'")));
                }
            }
        }
    }

    let probe = DefaultControlPlaneHealthProbe::dual_mode();
    let outcome = run_boot_watchdog(root.as_deref(), ota_only, ota_ops, &RealWatchdogOps, &probe)
        .map_err(|e| (1, e))?;
    Ok(outcome.to_json())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::engine::DownloadProgressContext;
    use crate::state::{OtaState, Phase};
    use crate::transaction::{HealthProbeReport, ProbeBackend};
    use std::cell::Cell;
    use std::collections::BTreeMap;
    use std::sync::{Arc, Mutex};

    static SEQ: AtomicU64 = AtomicU64::new(0);

    fn temp_root(tag: &str) -> PathBuf {
        let id = SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "zte-ota-watchdog-{tag}-{}-{id}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    struct StubOtaOps {
        now: u64,
    }

    impl OtaOps for StubOtaOps {
        fn now_sec(&self) -> u64 {
            self.now
        }
        fn fetch_text(&self, _url: &str) -> Result<String, String> {
            Err("unused".into())
        }
        fn download_file(
            &self,
            _url: &str,
            _dest_path: &Path,
            _ctx: &mut DownloadProgressContext<'_>,
        ) -> Result<(), String> {
            Err("unused".into())
        }
        fn run_sysupgrade_test(&self, _image_path: &Path, _keep_config: bool) -> Result<(), String> {
            Ok(())
        }
        fn spawn_sysupgrade_flash(&self, _image_path: &Path, _keep_config: bool) -> Result<(), String> {
            Ok(())
        }
        fn spawn_background_worker(&self, _worker_args: &[String]) -> Result<u32, String> {
            Ok(1)
        }
        fn authenticate(&self, _body: &Path, _signature: &Path) -> Result<(), String> {
            Ok(())
        }
    }

    struct MockWatchdogOps {
        env: Mutex<BTreeMap<String, String>>,
        setenv_calls: Mutex<Vec<(String, String)>>,
        slept_secs: Arc<Mutex<u64>>,
        overlay_ok: bool,
        dropbear_ok: bool,
        br_lan_ok: bool,
        ram_rescue: bool,
        sleep_real_ms: u64,
    }

    impl MockWatchdogOps {
        fn new(perm: &str, bootcmd: &str) -> Self {
            let mut env = BTreeMap::new();
            env.insert("zwrt_perm".into(), perm.into());
            env.insert("bootcmd".into(), bootcmd.into());
            Self {
                env: Mutex::new(env),
                setenv_calls: Mutex::new(Vec::new()),
                slept_secs: Arc::new(Mutex::new(0)),
                overlay_ok: true,
                dropbear_ok: true,
                br_lan_ok: true,
                ram_rescue: false,
                sleep_real_ms: 0,
            }
        }
    }

    impl WatchdogOps for MockWatchdogOps {
        fn is_ram_rescue(&self, _sysroot: Option<&Path>) -> bool {
            self.ram_rescue
        }
        fn is_overlay_ubifs_rw(&self, _sysroot: Option<&Path>) -> bool {
            self.overlay_ok
        }
        fn is_dropbear_alive(&self, _sysroot: Option<&Path>) -> bool {
            self.dropbear_ok
        }
        fn is_br_lan_up(&self, _sysroot: Option<&Path>) -> bool {
            self.br_lan_ok
        }
        fn fw_printenv(&self, cfg_path: &Path, var: &str) -> Result<String, String> {
            assert!(cfg_path.is_file(), "atomic fw_env.config must exist during fw_printenv");
            self.env
                .lock()
                .unwrap()
                .get(var)
                .cloned()
                .ok_or_else(|| format!("missing var {var}"))
        }
        fn fw_setenv(&self, cfg_path: &Path, var: &str, val: &str) -> Result<(), String> {
            assert!(cfg_path.is_file(), "atomic fw_env.config must exist during fw_setenv");
            self.env
                .lock()
                .unwrap()
                .insert(var.to_string(), val.to_string());
            self.setenv_calls
                .lock()
                .unwrap()
                .push((var.to_string(), val.to_string()));
            Ok(())
        }
        fn sleep(&self, dur: Duration) {
            *self.slept_secs.lock().unwrap() += dur.as_secs();
            if self.sleep_real_ms > 0 {
                thread::sleep(Duration::from_millis(self.sleep_real_ms));
            }
        }
        fn log(&self, _is_warn: bool, _msg: &str) {}
    }

    struct DelayedProbe {
        slept_secs: Arc<Mutex<u64>>,
        ready_at_sec: u64,
        observed_at_60s_not_error: Cell<bool>,
        root: PathBuf,
    }

    impl ControlPlaneHealthProbe for DelayedProbe {
        fn probe(&self, _root: Option<&Path>, _boot_id: &str) -> Result<HealthProbeReport, String> {
            let now = *self.slept_secs.lock().unwrap();
            if now == 60 {
                let st = OtaState::load(Some(&self.root));
                if st.phase != Phase::Error {
                    self.observed_at_60s_not_error.set(true);
                }
            }
            if now >= self.ready_at_sec {
                Ok(HealthProbeReport {
                    healthy: true,
                    backend: ProbeBackend::FerroApidUds,
                    control_plane_ready: true,
                    pon_interface_ready: Some(true),
                    management_lan_ready: Some(true),
                    head_valid: Some(true),
                    used_legacy_fallback: false,
                    detail: "delayed probe healthy".into(),
                })
            } else {
                Err(format!("control plane still starting at t={now}s"))
            }
        }
    }

    fn seed_watchdog_root(root: &Path, with_valid_receipt: bool) {
        fs::create_dir_all(root.join("proc/device-tree")).unwrap();
        fs::create_dir_all(root.join("proc/sys/kernel/random")).unwrap();
        fs::create_dir_all(root.join("dev")).unwrap();
        fs::create_dir_all(root.join("etc")).unwrap();
        fs::create_dir_all(root.join("rom/etc")).unwrap();
        fs::create_dir_all(root.join("overlay/.zwrt")).unwrap();
        fs::create_dir_all(root.join("tmp")).unwrap();
        fs::write(
            root.join("proc/device-tree/compatible"),
            b"zte,g100s-17n3\0zte,zx279133\0",
        )
        .unwrap();
        fs::write(
            root.join("proc/mtd"),
            "dev: size erasesize name\n\
             mtd1: 00080000 00040000 \"u-boot-env\"\n\
             mtd4: 01000000 00040000 \"kernel\"\n\
             mtd5: 1d000000 00040000 \"ubi\"\n",
        )
        .unwrap();
        fs::write(root.join("dev/mtd1"), b"").unwrap();
        fs::write(
            root.join("proc/mounts"),
            "ubi0_1 /overlay ubifs rw,relatime 0 0\noverlayfs:/overlay / overlay rw 0 0\n",
        )
        .unwrap();
        let new_boot = "cccccccc-cccc-cccc-cccc-cccccccccccc";
        fs::write(root.join("proc/sys/kernel/random/boot_id"), new_boot).unwrap();
        let build = "123456789abcdef0123456789abcdef012345678";
        for p in ["rom/etc", "etc"] {
            fs::write(root.join(format!("{p}/zwrt_version")), "5.0.12\n").unwrap();
            fs::write(root.join(format!("{p}/zwrt_build")), format!("{build}\n")).unwrap();
            fs::write(root.join(format!("{p}/zwrt_sequence")), "512\n").unwrap();
        }
        fs::write(root.join("tmp/zwrt-config-restored"), "ok\n").unwrap();
        if with_valid_receipt {
            let receipt = format!(
                r#"{{"transaction_id":"bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb","boot_id_before":"aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa","target_version":"5.0.12","target_build_id":"{build}","release_sequence":512,"image_sha256":"{}","keep_config":true,"backup_verified":true,"board":"zte,g100s-17n3","compat_version":"2.0"}}"#,
                "a".repeat(64)
            );
            fs::write(root.join("overlay/.zwrt/upgrade-receipt.json"), receipt).unwrap();
        }
    }

    #[test]
    fn concurrent_watchdog_and_ota_only_yields_single_winner_zero_false_error() {
        let root = temp_root("concurrent");
        seed_watchdog_root(&root, true);

        let held = locks::acquire_under(&root, FERRO_BOOT_CONFIRM_LOCK).unwrap();
        let ota_ops = StubOtaOps { now: 1_760_000_000 };
        let wd_ops = MockWatchdogOps::new("1", "run zwrt_arm2");
        let probe = DelayedProbe {
            slept_secs: Arc::clone(&wd_ops.slept_secs),
            ready_at_sec: 0,
            observed_at_60s_not_error: Cell::new(false),
            root: root.clone(),
        };

        // `--ota-only` while primary watchdog holds lock -> clean yield, zero error, receipt untouched
        let out_contended =
            run_boot_watchdog(Some(&root), true, &ota_ops, &wd_ops, &probe).unwrap();
        assert!(out_contended.skipped_already_running);
        assert!(root.join("overlay/.zwrt/upgrade-receipt.json").exists());
        assert_ne!(OtaState::load(Some(&root)).phase, Phase::Error);
        drop(held);

        // Primary watchdog runs and confirms BOTH receipt & U-Boot arm1 atomically
        let out_win = run_boot_watchdog(Some(&root), false, &ota_ops, &wd_ops, &probe).unwrap();
        assert!(out_win.confirmed);
        assert!(out_win.ota_receipt_confirmed);
        assert!(out_win.uboot_rearmed);
        assert_eq!(OtaState::load(Some(&root)).phase, Phase::Confirmed);
        assert!(!root.join("overlay/.zwrt/upgrade-receipt.json").exists());
        assert_eq!(
            wd_ops.setenv_calls.lock().unwrap().as_slice(),
            &[("bootcmd".to_string(), TARGET_BOOTCMD.to_string())]
        );

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn zero_byte_corrupt_receipt_does_not_block_uboot_rearm() {
        let root = temp_root("zero-byte-receipt");
        seed_watchdog_root(&root, false);
        fs::write(root.join("overlay/.zwrt/upgrade-receipt.json"), b"").unwrap();

        let ota_ops = StubOtaOps { now: 1_760_000_000 };
        let wd_ops = MockWatchdogOps::new("1", "run zwrt_rescue");
        let probe = DelayedProbe {
            slept_secs: Arc::clone(&wd_ops.slept_secs),
            ready_at_sec: 0,
            observed_at_60s_not_error: Cell::new(false),
            root: root.clone(),
        };

        let out = run_boot_watchdog(Some(&root), false, &ota_ops, &wd_ops, &probe).unwrap();
        assert!(out.confirmed);
        assert!(out.uboot_rearmed, "0-byte receipt must NEVER block bootcmd re-arm");
        assert!(out.warning.as_deref().is_some_and(|w| w.contains("0-byte")));
        assert_eq!(
            wd_ops.env.lock().unwrap().get("bootcmd").map(String::as_str),
            Some(TARGET_BOOTCMD)
        );

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn slow_control_plane_at_65s_succeeds_within_90s_without_premature_60s_error() {
        let root = temp_root("slow-65s");
        seed_watchdog_root(&root, true);

        let ota_ops = StubOtaOps { now: 1_760_000_000 };
        let wd_ops = MockWatchdogOps::new("1", "run zwrt_arm2");
        let probe = DelayedProbe {
            slept_secs: Arc::clone(&wd_ops.slept_secs),
            ready_at_sec: 65,
            observed_at_60s_not_error: Cell::new(false),
            root: root.clone(),
        };

        let out = run_boot_watchdog(Some(&root), false, &ota_ops, &wd_ops, &probe).unwrap();
        assert!(out.confirmed);
        assert!(out.ota_receipt_confirmed);
        assert!(out.uboot_rearmed);
        assert_eq!(out.elapsed_secs, 65);
        assert!(
            probe.observed_at_60s_not_error.get(),
            "must NOT prematurely poison Phase::Error at t=60s"
        );
        assert_eq!(OtaState::load(Some(&root)).phase, Phase::Confirmed);

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn uboot_env_flock_serializes_and_zwrt_perm_0_is_noop() {
        let root = temp_root("perm0");
        seed_watchdog_root(&root, false);

        let ota_ops = StubOtaOps { now: 1_760_000_000 };
        let wd_ops = MockWatchdogOps::new("0", "run zwrt_arm2");
        let probe = DelayedProbe {
            slept_secs: Arc::clone(&wd_ops.slept_secs),
            ready_at_sec: 0,
            observed_at_60s_not_error: Cell::new(false),
            root: root.clone(),
        };

        let out = run_boot_watchdog(Some(&root), false, &ota_ops, &wd_ops, &probe).unwrap();
        assert!(out.skipped_noop);
        assert!(!out.uboot_rearmed);
        assert!(wd_ops.setenv_calls.lock().unwrap().is_empty());

        // Verify FERRO_UBOOT_ENV_LOCK file was created under root
        assert!(locks::resolve_path(&root, FERRO_UBOOT_ENV_LOCK).exists());

        // Verify atomic temp fw_env.config.<pid> files were cleaned up
        let leftover: Vec<_> = fs::read_dir(root.join("tmp"))
            .unwrap()
            .flatten()
            .filter(|e| e.file_name().to_string_lossy().starts_with("fw_env.config."))
            .collect();
        assert!(leftover.is_empty(), "temp fw_env.config must be removed on drop");

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn ota_only_winning_lock_first_never_prevents_full_watchdog_uboot_rearm() {
        let root = temp_root("ota-only-first");
        seed_watchdog_root(&root, true);

        let ota_ops = StubOtaOps { now: 1_760_000_000 };
        let wd_ops = Arc::new(MockWatchdogOps::new("1", "run zwrt_arm2"));

        // 1. Simulate `--ota-only` winning FERRO_BOOT_CONFIRM_LOCK first while full watchdog starts
        let ota_lock = locks::acquire_under(&root, FERRO_BOOT_CONFIRM_LOCK).unwrap();
        let root_bg = root.clone();
        let wd_bg = Arc::clone(&wd_ops);
        let full_thread = thread::spawn(move || {
            let ota_ops_bg = StubOtaOps { now: 1_760_000_001 };
            let probe_bg = DelayedProbe {
                slept_secs: Arc::clone(&wd_bg.slept_secs),
                ready_at_sec: 0,
                observed_at_60s_not_error: Cell::new(false),
                root: root_bg.clone(),
            };
            run_boot_watchdog(Some(&root_bg), false, &ota_ops_bg, wd_bg.as_ref(), &probe_bg)
                .unwrap()
        });

        // Wait briefly so full watchdog acquires FULL_LOCK and blocks on FERRO_BOOT_CONFIRM_LOCK;
        // verify a 2nd concurrent full watchdog STILL yields cleanly via FULL_LOCK!
        thread::sleep(Duration::from_millis(60));
        let probe_dup = DelayedProbe {
            slept_secs: Arc::clone(&wd_ops.slept_secs),
            ready_at_sec: 0,
            observed_at_60s_not_error: Cell::new(false),
            root: root.clone(),
        };
        let dup_out =
            run_boot_watchdog(Some(&root), false, &ota_ops, wd_ops.as_ref(), &probe_dup).unwrap();
        assert!(
            dup_out.skipped_already_running,
            "2nd full watchdog must yield immediately on FERRO_BOOT_CONFIRM_FULL_LOCK"
        );

        // Simulate `--ota-only` confirming & deleting receipt, then releasing lock without re-arming U-Boot
        let _ = fs::remove_file(root.join("overlay/.zwrt/upgrade-receipt.json"));
        drop(ota_lock);

        // Full watchdog wakes, verifies overlay+dropbear+br-lan+control_plane, and STILL re-arms bootcmd!
        let full_out = full_thread.join().unwrap();
        assert!(full_out.confirmed);
        assert!(
            full_out.uboot_rearmed,
            "full watchdog must STILL re-arm bootcmd=run zwrt_arm1 after --ota-only finishes"
        );
        assert_eq!(
            wd_ops.env.lock().unwrap().get("bootcmd").map(String::as_str),
            Some(TARGET_BOOTCMD)
        );

        let _ = fs::remove_dir_all(&root);
    }
}
