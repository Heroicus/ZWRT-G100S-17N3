// SPDX-License-Identifier: GPL-2.0-only
//! Live OpenWrt execution guards, UCI helpers, and delayed reload strategies.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::thread;
use std::time::Duration;

use zte_sys::libc_ffi::realtime_sec;

use crate::infra::sys::write_file_atomic;
use crate::snapshot::resolve_in_sysroot;

use super::model::SETUP_DONE_MARKER_PATH;

// ============================================================================
// Live OpenWrt Execution Helpers (strictly gated off in tests & sysroot mode)
// ============================================================================

pub(super) fn is_live_execution(sysroot: Option<&Path>, tx_state_dir: &Path) -> bool {
    !cfg!(test) && sysroot.is_none() && crate::live_hw::is_live_openwrt(tx_state_dir)
}

pub(super) fn setup_done_path(sysroot: Option<&Path>) -> PathBuf {
    resolve_in_sysroot(sysroot, SETUP_DONE_MARKER_PATH)
}

pub(super) fn is_setup_completed(sysroot: Option<&Path>) -> bool {
    setup_done_path(sysroot).is_file()
}

/// Atomically persist `/etc/ferro-setup.done` (under `sysroot` during isolated tests, or
/// on real OpenWrt hardware when `is_live_execution` is true).
pub(super) fn mark_setup_completed(
    sysroot: Option<&Path>,
    tx_state_dir: &Path,
    reason: &str,
) -> Result<bool, String> {
    if sysroot.is_none() && !is_live_execution(sysroot, tx_state_dir) {
        return Ok(false);
    }
    let path = setup_done_path(sysroot);
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).map_err(|e| format!("无法创建完成标记目录: {e}"))?;
    }
    let content = format!(
        "completed=1\nreason={reason}\ntimestamp={}\n",
        realtime_sec()
    );
    write_file_atomic(&path, &content)?;
    Ok(true)
}

pub(super) fn uci_set_live(key: &str, val: &str, sensitive: bool) -> Result<(), String> {
    let arg = format!("{key}={val}");
    let (code, _, stderr) = crate::live_hw::run_cmd_capture_timeout("uci", &["set", &arg], 3000)?;
    if code != 0 {
        if sensitive {
            return Err(format!("uci set {key} 失败 (exit {code})"));
        }
        let msg = stderr.trim();
        return Err(if msg.is_empty() {
            format!("uci set {key} 失败 (exit {code})")
        } else {
            format!("uci set {key} 失败: {msg}")
        });
    }
    Ok(())
}

pub(super) fn uci_delete_quiet_live(key: &str) {
    let _ = crate::live_hw::run_cmd_capture_timeout("uci", &["-q", "delete", key], 3000);
}

pub(super) fn uci_add_list_live(key: &str, val: &str) -> Result<(), String> {
    let arg = format!("{key}={val}");
    let (code, _, stderr) =
        crate::live_hw::run_cmd_capture_timeout("uci", &["add_list", &arg], 3000)?;
    if code != 0 {
        let msg = stderr.trim();
        return Err(if msg.is_empty() {
            format!("uci add_list {key} 失败 (exit {code})")
        } else {
            format!("uci add_list {key} 失败: {msg}")
        });
    }
    Ok(())
}

pub(super) fn uci_commit_live(pkg: &str) -> Result<(), String> {
    let (code, _, stderr) =
        crate::live_hw::run_cmd_capture_timeout("uci", &["commit", pkg], 3000)?;
    if code != 0 {
        let msg = stderr.trim();
        return Err(if msg.is_empty() {
            format!("uci commit {pkg} 失败 (exit {code})")
        } else {
            format!("uci commit {pkg} 失败: {msg}")
        });
    }
    Ok(())
}

pub(super) fn run_reload_sync(program: &str, args: &[&str], timeout_ms: u64) -> Result<(), String> {
    let (code, _, stderr) = crate::live_hw::run_cmd_capture_timeout(program, args, timeout_ms)?;
    if code != 0 {
        let msg = stderr.trim();
        return Err(if msg.is_empty() {
            format!("{program} 执行失败 (exit {code})")
        } else {
            format!("{program} 执行失败: {msg}")
        });
    }
    Ok(())
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum WifiReloadPlan {
    None,
    /// Full dual-band `/sbin/wifi down` -> 1s -> `/sbin/wifi up` so OpenWrt 25.12 + mt7996e
    /// MLO (`zte-mld0`) never loses 2.4G `link0` after a single-radio UCI change.
    FullDualBandRestart,
    /// Invoke `/usr/sbin/zte-wifi7 set-mlo <0|1>` to atomically merge/split MLO config.
    ToggleMlo(bool),
}

/// Decide the safest non-destructive wireless reload strategy without partial `wifi reload`.
pub(super) fn select_wifi_reload_plan(
    has_wifi7_bin: bool,
    before_mlo: bool,
    before_mlo_active: Option<bool>,
    want_mlo: bool,
    uci_dirty: bool,
) -> WifiReloadPlan {
    if has_wifi7_bin && before_mlo != want_mlo {
        return WifiReloadPlan::ToggleMlo(want_mlo);
    }
    if uci_dirty || (want_mlo && before_mlo && before_mlo_active != Some(true)) {
        return WifiReloadPlan::FullDualBandRestart;
    }
    WifiReloadPlan::None
}

/// Dispatch connectivity-sensitive reloads (`network reload`, `zte-wifi7 set-mlo`)
/// on a short 150ms delay so the HTTP 200 JSON receipt finishes reaching the browser first.
pub(super) fn spawn_delayed_reload(program: &'static str, args: Vec<String>) {
    let _ = thread::Builder::new()
        .name("ferro-setup-reload".to_string())
        .stack_size(64 * 1024)
        .spawn(move || {
            thread::sleep(Duration::from_millis(150));
            let _ = Command::new(program)
                .args(&args)
                .env_remove("LD_PRELOAD")
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status();
        });
}

pub(super) fn spawn_delayed_wifi_full_restart() {
    let _ = thread::Builder::new()
        .name("ferro-setup-wifi-restart".to_string())
        .stack_size(64 * 1024)
        .spawn(move || {
            thread::sleep(Duration::from_millis(300));
            let Ok(_wifi_lock) = crate::domains_net::try_lock_wifi_write(
                Path::new(crate::domains_net::WIFI7_LOCK_PATH),
                5000,
            ) else {
                eprintln!("ferro-apid: setup wifi restart skipped (wifi lock busy)");
                return;
            };
            let wifi_bin = if Path::new("/sbin/wifi").exists() {
                "/sbin/wifi"
            } else {
                "wifi"
            };
            for (idx, subcmd) in ["down", "up"].iter().enumerate() {
                if idx > 0 {
                    thread::sleep(Duration::from_secs(1));
                }
                let _ = Command::new(wifi_bin)
                    .arg(subcmd)
                    .env_remove("LD_PRELOAD")
                    .stdin(Stdio::null())
                    .stdout(Stdio::null())
                    .stderr(Stdio::null())
                    .status();
            }
        });
}
