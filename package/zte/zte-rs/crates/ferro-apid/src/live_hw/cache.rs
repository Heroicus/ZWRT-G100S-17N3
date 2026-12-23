// SPDX-License-Identifier: GPL-2.0-only
//! TTL cache coordination, command execution with timeouts, live UCI writes,
//! and shared sysfs/JSON/MAC/number parsing primitives.

use std::fs;
use std::io::Read;
use std::path::Path;
use std::process::{Command, Stdio};
use std::sync::{Mutex, OnceLock};
use std::time::Duration;

use zte_sys::libc_ffi::monotonic_ms;

pub(super) struct TtlCache<T> {
    pub(super) fetched_ms: u64,
    pub(super) generation: u64,
    pub(super) value: Option<T>,
}

impl<T> TtlCache<T> {
    pub(super) fn new() -> Self {
        Self {
            fetched_ms: 0,
            generation: 0,
            value: None,
        }
    }
}

/// Execute an external command with a hard wall-clock deadline (`timeout_ms`), killing the
/// child process if it hangs. Returns `(exit_code, stdout, stderr, timed_out)` and preserves
/// any partial stdout/stderr collected before timeout (critical for `traceroute` / `ping`).
pub fn run_cmd_capture_timeout_partial(
    program: &str,
    args: &[&str],
    timeout_ms: u64,
) -> Result<(i32, String, String, bool), String> {
    run_cmd_capture_timeout_inner(program, args, None, timeout_ms)
}

/// Execute an external command with optional piped stdin bytes (immediately closed for EOF)
/// and a hard wall-clock deadline (`timeout_ms`). Never places sensitive payloads on argv.
pub fn run_cmd_capture_timeout_with_stdin(
    program: &str,
    args: &[&str],
    stdin_data: Option<&[u8]>,
    timeout_ms: u64,
) -> Result<(i32, String, String), String> {
    let (code, stdout, stderr, timed_out) =
        run_cmd_capture_timeout_inner(program, args, stdin_data, timeout_ms)?;
    if timed_out {
        return Err(format!("{program} timed out after {timeout_ms}ms"));
    }
    Ok((code, stdout, stderr))
}

fn run_cmd_capture_timeout_inner(
    program: &str,
    args: &[&str],
    stdin_data: Option<&[u8]>,
    timeout_ms: u64,
) -> Result<(i32, String, String, bool), String> {
    let mut cmd = Command::new(program);
    cmd.args(args)
        .env_remove("LD_PRELOAD")
        .stdin(if stdin_data.is_some() {
            Stdio::piped()
        } else {
            Stdio::null()
        })
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut child = cmd.spawn().map_err(|e| format!("spawn {program}: {e}"))?;

    if let Some(payload) = stdin_data {
        if let Some(mut stdin_pipe) = child.stdin.take() {
            let owned = payload.to_vec();
            std::thread::spawn(move || {
                use std::io::Write;
                let _ = stdin_pipe.write_all(&owned);
                let _ = stdin_pipe.flush();
            });
        }
    }

    let mut stdout_pipe = child.stdout.take();
    let mut stderr_pipe = child.stderr.take();
    let out_handle = std::thread::spawn(move || {
        let mut buf = Vec::with_capacity(4096);
        if let Some(ref mut r) = stdout_pipe {
            let _ = r.take(512 * 1024).read_to_end(&mut buf);
        }
        String::from_utf8_lossy(&buf).into_owned()
    });
    let err_handle = std::thread::spawn(move || {
        let mut buf = Vec::with_capacity(1024);
        if let Some(ref mut r) = stderr_pipe {
            let _ = r.take(128 * 1024).read_to_end(&mut buf);
        }
        String::from_utf8_lossy(&buf).into_owned()
    });

    let deadline = monotonic_ms().saturating_add(timeout_ms.max(100));
    let mut timed_out = false;
    let status = loop {
        match child.try_wait() {
            Ok(Some(st)) => break Some(st),
            Ok(None) => {
                if monotonic_ms() >= deadline {
                    timed_out = true;
                    let _ = child.kill();
                    let _ = child.wait();
                    break None;
                }
                std::thread::sleep(Duration::from_millis(12));
            }
            Err(e) => return Err(format!("wait {program}: {e}")),
        }
    };

    let stdout = out_handle.join().unwrap_or_default();
    let stderr = err_handle.join().unwrap_or_default();
    let code = if timed_out {
        124
    } else {
        status.and_then(|s| s.code()).unwrap_or(-1)
    };
    Ok((code, stdout, stderr, timed_out))
}

/// Execute an external command with a hard wall-clock deadline (`timeout_ms`), killing the
/// child process if it hangs so API worker threads can never be wedged by stuck write commands.
pub fn run_cmd_capture_timeout(
    program: &str,
    args: &[&str],
    timeout_ms: u64,
) -> Result<(i32, String, String), String> {
    let (code, stdout, stderr, timed_out) =
        run_cmd_capture_timeout_partial(program, args, timeout_ms)?;
    if timed_out {
        return Err(format!("{program} timed out after {timeout_ms}ms"));
    }
    Ok((code, stdout, stderr))
}

pub(super) fn run_cmd_stdout(program: &str, args: &[&str]) -> Option<String> {
    let (code, stdout, _) = run_cmd_capture_timeout(program, args, 3000).ok()?;
    if code != 0 {
        return None;
    }
    let s = stdout.trim().to_string();
    if s.is_empty() {
        None
    } else {
        Some(s)
    }
}

/// True ONLY when running on a real OpenWrt router (`sysroot.is_none()` and not a temp test dir).
pub fn is_live_openwrt(tx_state_dir: &Path) -> bool {
    crate::infra::sys::is_live_openwrt(tx_state_dir)
}

/// Check real OpenWrt boot-autostart status by inspecting `/etc/rc.d/S*<name>` symlinks.
pub fn check_init_enabled(sysroot: Option<&Path>, name: &str) -> bool {
    let rc_dir = match sysroot {
        Some(r) => r.join("etc/rc.d"),
        None => std::path::PathBuf::from("/etc/rc.d"),
    };
    let Ok(entries) = fs::read_dir(&rc_dir) else {
        return false;
    };
    for ent in entries.flatten() {
        let fname = ent.file_name().to_string_lossy().to_string();
        if fname.starts_with('S') && fname.len() > 3 && &fname[3..] == name {
            return true;
        }
    }
    false
}

pub(super) fn cached_string(
    cell: &'static OnceLock<Mutex<TtlCache<String>>>,
    ttl_ms: u64,
    fetcher: fn() -> Option<String>,
) -> Option<String> {
    let mtx = cell.get_or_init(|| Mutex::new(TtlCache::new()));
    // True per-cache singleflight: hold this cache's dedicated mutex across a cold
    // refresh so concurrent first-load REST + SSE callers share one probe instead of
    // running 3x parallel collectors on a dual-core A53.
    let mut g = mtx.lock().unwrap_or_else(|e| e.into_inner());
    let now = monotonic_ms();
    if g.value.is_some() && now.saturating_sub(g.fetched_ms) < ttl_ms {
        return g.value.clone();
    }
    let fresh = fetcher();
    let now2 = monotonic_ms();
    if fresh.is_some() {
        g.fetched_ms = now2;
        g.value = fresh.clone();
        return fresh;
    }
    // Never mark a failed fetch as fresh: serve stale cache only inside 3x TTL grace window.
    if g.value.is_some() && now2.saturating_sub(g.fetched_ms) < ttl_ms.saturating_mul(3) {
        return g.value.clone();
    }
    g.value = None;
    None
}

pub(super) fn is_valid_json_obj(s: &str) -> bool {
    let t = s.trim();
    t.starts_with('{') && t.ends_with('}')
}

/// Tuned hardware collector cache TTLs (zero-fork in-process collectors with immediate write-path
/// invalidation so dual-core A53 routers keep low CPU even under concurrent SSE + REST).
pub const TTL_PON_HOME_MS: u64 = 4_000;
pub const TTL_NPU_STATUS_MS: u64 = 10_000;
pub const TTL_WIFI7_STATUS_MS: u64 = 15_000;
pub const TTL_LOWLAT_STATUS_MS: u64 = 10_000;
pub const TTL_SQM_STATUS_MS: u64 = 5_000;

pub(super) static CACHE_PON_HOME: OnceLock<Mutex<TtlCache<String>>> = OnceLock::new();
pub(super) static CACHE_NPU_STATUS: OnceLock<Mutex<TtlCache<String>>> = OnceLock::new();
pub(super) static CACHE_WIFI7_STATUS: OnceLock<Mutex<TtlCache<String>>> = OnceLock::new();
pub(super) static CACHE_WIFI7_GEN: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
pub(super) static CACHE_MRU_STATUS: OnceLock<Mutex<TtlCache<String>>> = OnceLock::new();
pub(super) static CACHE_LOWLAT_STATUS: OnceLock<Mutex<TtlCache<String>>> = OnceLock::new();
pub(super) static CACHE_SQM_STATUS: OnceLock<Mutex<TtlCache<String>>> = OnceLock::new();

fn clear_string_cache(cell: &OnceLock<Mutex<TtlCache<String>>>) {
    if let Some(mtx) = cell.get() {
        let mut g = mtx.lock().unwrap_or_else(|e| e.into_inner());
        g.fetched_ms = 0;
        g.value = None;
    }
}

fn clear_wifi7_cache() {
    let gen = CACHE_WIFI7_GEN.fetch_add(1, std::sync::atomic::Ordering::AcqRel) + 1;
    if let Some(mtx) = CACHE_WIFI7_STATUS.get() {
        let mut g = mtx.lock().unwrap_or_else(|e| e.into_inner());
        g.generation = g.generation.max(gen);
        g.fetched_ms = 0;
        g.value = None;
    }
}

/// Immediately invalidate cached live hardware snapshots whose backing UCI package changed.
pub fn invalidate_live_caches_for_pkg(pkg: &str) {
    match pkg {
        "sqm-npu" | "zte_sqm" | "zte_lowlat" => {
            clear_string_cache(&CACHE_SQM_STATUS);
            clear_string_cache(&CACHE_LOWLAT_STATUS);
            clear_string_cache(&CACHE_NPU_STATUS);
        }
        "wireless" | "zte_mesh" | "zmesh" | "prplmesh" | "zte_roam" => {
            clear_wifi7_cache();
            clear_string_cache(&CACHE_MRU_STATUS);
            clear_string_cache(&CACHE_NPU_STATUS);
            clear_string_cache(&CACHE_PON_HOME);
        }
        "pon" | "zte_pon" | "network" => {
            clear_string_cache(&CACHE_PON_HOME);
            clear_string_cache(&CACHE_NPU_STATUS);
        }
        _ => {}
    }
}

/// Immediately invalidate all live hardware string caches (e.g. after explicit state mutations).
pub fn invalidate_all_live_caches() {
    clear_string_cache(&CACHE_PON_HOME);
    clear_string_cache(&CACHE_NPU_STATUS);
    clear_wifi7_cache();
    clear_string_cache(&CACHE_MRU_STATUS);
    clear_string_cache(&CACHE_LOWLAT_STATUS);
    clear_string_cache(&CACHE_SQM_STATUS);
}

pub(super) fn read_line_trimmed(path: &str) -> Option<String> {
    let raw = fs::read_to_string(path).ok()?;
    let line = raw.lines().next()?.trim();
    if line.is_empty() {
        None
    } else {
        Some(line.to_string())
    }
}

pub(super) fn read_u64_file(path: &str, def: u64) -> u64 {
    read_line_trimmed(path)
        .and_then(|s| s.parse::<u64>().ok())
        .unwrap_or(def)
}

pub(super) fn read_i32_file(path: &str, def: i32) -> i32 {
    read_line_trimmed(path)
        .and_then(|s| s.parse::<i32>().ok())
        .unwrap_or(def)
}

pub(super) fn pct_u64(num: u64, den: u64) -> u32 {
    if den == 0 {
        return 0;
    }
    ((num.saturating_mul(100).saturating_add(den / 2)) / den).min(100) as u32
}

pub(super) use crate::infra::json::extract_json_value_raw;

pub(super) fn parse_mac_hex(s: &str) -> Option<[u8; 6]> {
    let s = s.trim();
    if s.len() < 17 {
        return None;
    }
    let head = &s[..17];
    let mut out = [0u8; 6];
    for (idx, part) in head.split(':').enumerate() {
        if idx >= 6 || part.len() != 2 {
            return None;
        }
        out[idx] = u8::from_str_radix(part, 16).ok()?;
    }
    if out == [0; 6] || out == [0xff; 6] {
        return None;
    }
    Some(out)
}

pub(super) fn parse_after_token_u64(line: &str, key: &str) -> Option<u64> {
    let idx = line.find(key)?;
    let rest = &line[idx + key.len()..];
    let tok = rest.split(|c: char| !c.is_ascii_digit()).next()?;
    tok.parse::<u64>().ok()
}

pub(super) use crate::infra::json::extract_json_u64_flex as extract_u64_field;

/// Apply real OpenWrt UCI commands (`uci set ...`, `uci commit <pkg>`) and optional reload
/// strictly when running on real hardware (`sysroot.is_none()`).
pub fn apply_uci_live(
    sysroot: Option<&Path>,
    pkg: &str,
    sets: &[(&str, String)],
    reload_args: Option<(&str, &[&str])>,
) -> Result<(), String> {
    if sysroot.is_some() {
        return Ok(());
    }
    for (key, val) in sets {
        let arg = format!("{key}={val}");
        let status = Command::new("uci")
            .args(["set", &arg])
            .env_remove("LD_PRELOAD")
            .status()
            .map_err(|e| format!("uci set {key}: {e}"))?;
        if !status.success() {
            return Err(format!("uci set {key} exited non-zero"));
        }
    }
    let commit = Command::new("uci")
        .args(["commit", pkg])
        .env_remove("LD_PRELOAD")
        .status()
        .map_err(|e| format!("uci commit {pkg}: {e}"))?;
    if !commit.success() {
        return Err(format!("uci commit {pkg} failed"));
    }
    invalidate_live_caches_for_pkg(pkg);
    if let Some((prog, args)) = reload_args {
        let (code, _, stderr) = run_cmd_capture_timeout(prog, args, 12_000)?;
        if code != 0 {
            let detail = stderr.trim();
            return Err(if detail.is_empty() {
                format!("{prog} exited with code {code}")
            } else {
                format!("{prog} exited with code {code}: {detail}")
            });
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn run_cmd_capture_timeout_with_stdin_delivers_payload_and_eof() {
        let (code, out, _) =
            run_cmd_capture_timeout_with_stdin("cat", &[], Some(br#"{"ok":true}"#), 3000).unwrap();
        assert_eq!(code, 0);
        assert_eq!(out, r#"{"ok":true}"#);
    }

    #[test]
    fn live_hw_cache_ttls_and_explicit_invalidation_reduce_overhead() {
        use std::sync::atomic::{AtomicUsize, Ordering};

        assert_eq!(TTL_PON_HOME_MS, 4_000);
        assert_eq!(TTL_NPU_STATUS_MS, 10_000);
        assert_eq!(TTL_WIFI7_STATUS_MS, 15_000);
        assert_eq!(TTL_LOWLAT_STATUS_MS, 10_000);
        assert_eq!(TTL_SQM_STATUS_MS, 5_000);

        static TEST_CELL: OnceLock<Mutex<TtlCache<String>>> = OnceLock::new();
        static CALLS: AtomicUsize = AtomicUsize::new(0);
        fn mock_fetch() -> Option<String> {
            std::thread::sleep(Duration::from_millis(25));
            let n = CALLS.fetch_add(1, Ordering::SeqCst) + 1;
            Some(format!("{{\"seq\":{n}}}"))
        }

        // Concurrent cold-cache callers must coalesce into a single fetch (true singleflight).
        let handles: Vec<_> = (0..4)
            .map(|_| std::thread::spawn(|| cached_string(&TEST_CELL, 60_000, mock_fetch).unwrap()))
            .collect();
        for h in handles {
            assert_eq!(h.join().unwrap(), "{\"seq\":1}");
        }
        assert_eq!(CALLS.load(Ordering::SeqCst), 1);

        clear_string_cache(&TEST_CELL);
        let v3 = cached_string(&TEST_CELL, 60_000, mock_fetch).unwrap();
        assert_eq!(v3, "{\"seq\":2}");
        assert_eq!(CALLS.load(Ordering::SeqCst), 2);
    }
}
