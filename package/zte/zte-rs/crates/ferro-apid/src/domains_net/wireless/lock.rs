// SPDX-License-Identifier: GPL-2.0-only
//! Cross-process Wi-Fi 7 / wireless mutation lock and coalesced dual-band restart.

use std::fs;
use std::path::Path;
use std::sync::Mutex;
use std::thread;
use std::time::Duration;

pub(crate) const WIFI7_LOCK_PATH: &str = "/var/run/zte-wifi7/lock";

pub(crate) struct WifiLockGuard(std::os::raw::c_int);

impl Drop for WifiLockGuard {
    fn drop(&mut self) {
        unsafe {
            let _ = zte_sys::libc_ffi::flock(self.0, zte_sys::libc_ffi::LOCK_UN);
            zte_sys::libc_ffi::close(self.0);
        }
    }
}

/// Acquire the shared cross-process Wi-Fi 7 / wireless mutation lock (`/var/run/zte-wifi7/lock`).
/// Callers invoking `/usr/sbin/zte-wifi7` MUST NOT hold this guard (the helper locks it itself).
pub(crate) fn try_lock_wifi_write(lock_path: &Path, wait_ms: u64) -> Result<WifiLockGuard, String> {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;
    use zte_sys::libc_ffi::{close, flock, open, LOCK_EX, LOCK_NB, O_CLOEXEC, O_CREAT, O_WRONLY};

    if let Some(parent) = lock_path.parent() {
        fs::create_dir_all(parent)
            .map_err(|e| format!("无法创建无线锁目录 {}: {e}", parent.display()))?;
    }
    let c_path = CString::new(lock_path.as_os_str().as_bytes())
        .map_err(|_| "无线锁路径无效".to_string())?;
    let fd = unsafe { open(c_path.as_ptr(), O_WRONLY | O_CREAT | O_CLOEXEC, 0o600) };
    if fd < 0 {
        return Err(format!("无法打开无线锁文件 {}", lock_path.display()));
    }
    let start = std::time::Instant::now();
    loop {
        if unsafe { flock(fd, LOCK_EX | LOCK_NB) } == 0 {
            return Ok(WifiLockGuard(fd));
        }
        if start.elapsed().as_millis() as u64 >= wait_ms {
            unsafe {
                close(fd);
            }
            return Err("MLO 正在切换或无线配置忙，请稍后再试".to_string());
        }
        thread::sleep(Duration::from_millis(25));
    }
}

static WIFI_RESTART_LOCK: Mutex<()> = Mutex::new(());
static WIFI_RESTART_GEN: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
pub(in crate::domains_net) const FULL_WIFI_RESTART_SEQUENCE: &[&str] = &["down", "up"];

fn wifi_bin() -> &'static str {
    if Path::new("/sbin/wifi").exists() {
        "/sbin/wifi"
    } else {
        "wifi"
    }
}

/// Non-blocking, serialized, coalesced full dual-band wireless restart (`wifi down` -> `wifi up`).
pub(super) fn spawn_full_wifi_restart() {
    let my_gen = WIFI_RESTART_GEN.fetch_add(1, std::sync::atomic::Ordering::AcqRel) + 1;
    let _ = thread::Builder::new()
        .name("ferro-wifi-rst".to_string())
        .stack_size(64 * 1024)
        .spawn(move || {
            thread::sleep(Duration::from_millis(800));
            if WIFI_RESTART_GEN.load(std::sync::atomic::Ordering::Acquire) != my_gen {
                return;
            }
            let _guard = WIFI_RESTART_LOCK.lock().unwrap_or_else(|e| e.into_inner());
            if WIFI_RESTART_GEN.load(std::sync::atomic::Ordering::Acquire) != my_gen {
                return;
            }
            let Ok(_flock) = try_lock_wifi_write(Path::new(WIFI7_LOCK_PATH), 5000) else {
                eprintln!("ferro-apid: wifi restart skipped (wifi lock busy)");
                return;
            };
            let bin = wifi_bin();
            for (idx, subcmd) in FULL_WIFI_RESTART_SEQUENCE.iter().enumerate() {
                if idx > 0 {
                    thread::sleep(Duration::from_millis(1000));
                }
                let timeout_ms = if *subcmd == "down" { 15_000 } else { 20_000 };
                let _ = crate::live_hw::run_cmd_capture_timeout(bin, &[*subcmd], timeout_ms);
            }
            crate::live_hw::invalidate_live_caches_for_pkg("wireless");
        });
}
