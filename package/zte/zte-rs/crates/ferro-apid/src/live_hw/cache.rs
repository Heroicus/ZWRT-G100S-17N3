// SPDX-License-Identifier: GPL-2.0-only
//! TTL cache coordination, command execution with timeouts, live UCI writes,
//! and shared sysfs/JSON/MAC/number parsing primitives.

use std::fs;
use std::io::{self, Read, Write};
use std::os::raw::{c_int, c_ulong};
use std::os::unix::io::AsRawFd;
use std::path::Path;
use std::process::{Command, Stdio};
use std::sync::{Mutex, OnceLock};
#[cfg(any(not(target_os = "linux"), test))]
use std::time::Duration;

use zte_sys::libc_ffi::{
    fcntl, monotonic_ms, poll, pollfd, EINTR, F_GETFL, F_SETFL, O_NONBLOCK, POLLERR, POLLHUP,
    POLLIN, POLLOUT,
};

pub(super) struct TtlCache<T> {
    pub(super) fetched_ms: u64,
    pub(super) generation: u64,
    pub(super) value: Option<T>,
    refreshing: bool,
}

impl<T> TtlCache<T> {
    pub(super) fn new() -> Self {
        Self {
            fetched_ms: 0,
            generation: 0,
            value: None,
            refreshing: false,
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

fn set_fd_nonblocking(fd: c_int) {
    let fl = unsafe { fcntl(fd, F_GETFL) };
    if fl >= 0 {
        unsafe {
            let _ = fcntl(fd, F_SETFL, fl | O_NONBLOCK);
        }
    }
}

fn drain_nonblocking_reader<R: Read>(
    reader_opt: &mut Option<R>,
    dst: &mut Vec<u8>,
    max_keep: usize,
    scratch: &mut [u8; 4096],
) {
    let Some(ref mut r) = reader_opt else {
        return;
    };
    loop {
        match r.read(scratch) {
            Ok(0) => {
                *reader_opt = None;
                break;
            }
            Ok(n) => {
                if dst.len() < max_keep {
                    let keep = n.min(max_keep - dst.len());
                    dst.extend_from_slice(&scratch[..keep]);
                }
            }
            Err(ref e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(ref e) if e.kind() == io::ErrorKind::WouldBlock => break,
            Err(_) => {
                *reader_opt = None;
                break;
            }
        }
    }
}

fn pump_nonblocking_stdin<W: Write>(
    writer_opt: &mut Option<W>,
    payload: &[u8],
    offset: &mut usize,
) {
    let Some(ref mut w) = writer_opt else {
        return;
    };
    while *offset < payload.len() {
        match w.write(&payload[*offset..]) {
            Ok(0) => {
                *writer_opt = None;
                return;
            }
            Ok(n) => {
                *offset += n;
            }
            Err(ref e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(ref e) if e.kind() == io::ErrorKind::WouldBlock => return,
            Err(_) => {
                *writer_opt = None;
                return;
            }
        }
    }
    let _ = w.flush();
    *writer_opt = None;
}

#[cfg(target_os = "linux")]
fn wait_child_until_deadline(
    child: &mut std::process::Child,
    deadline_ms: u64,
) -> Result<(Option<std::process::ExitStatus>, bool), io::Error> {
    use std::os::raw::{c_long, c_uint};
    use zte_sys::libc_ffi::close;

    const SYS_PIDFD_OPEN: c_long = 434;
    extern "C" {
        fn syscall(num: c_long, ...) -> c_long;
    }

    if let Some(st) = child.try_wait()? {
        return Ok((Some(st), false));
    }
    let now = monotonic_ms();
    if now >= deadline_ms {
        let _ = child.kill();
        let _ = child.wait();
        return Ok((None, true));
    }
    let pidfd = unsafe { syscall(SYS_PIDFD_OPEN, child.id() as c_int, 0 as c_uint) as c_int };
    if pidfd >= 0 {
        loop {
            if let Some(st) = child.try_wait()? {
                unsafe {
                    close(pidfd);
                }
                return Ok((Some(st), false));
            }
            let cur = monotonic_ms();
            if cur >= deadline_ms {
                unsafe {
                    close(pidfd);
                }
                let _ = child.kill();
                let _ = child.wait();
                return Ok((None, true));
            }
            let mut pfd = pollfd {
                fd: pidfd,
                events: POLLIN,
                revents: 0,
            };
            let rem = deadline_ms.saturating_sub(cur).min(i32::MAX as u64) as c_int;
            let rc = unsafe { poll(&mut pfd, 1, rem) };
            if rc < 0 && io::Error::last_os_error().raw_os_error() == Some(EINTR) {
                continue;
            }
        }
    }
    loop {
        if let Some(st) = child.try_wait()? {
            return Ok((Some(st), false));
        }
        if monotonic_ms() >= deadline_ms {
            let _ = child.kill();
            let _ = child.wait();
            return Ok((None, true));
        }
        std::thread::sleep(std::time::Duration::from_millis(2));
    }
}

#[cfg(not(target_os = "linux"))]
fn wait_child_until_deadline(
    child: &mut std::process::Child,
    deadline_ms: u64,
) -> Result<(Option<std::process::ExitStatus>, bool), io::Error> {
    loop {
        if let Some(st) = child.try_wait()? {
            return Ok((Some(st), false));
        }
        if monotonic_ms() >= deadline_ms {
            let _ = child.kill();
            let _ = child.wait();
            return Ok((None, true));
        }
        std::thread::sleep(Duration::from_millis(2));
    }
}

fn run_cmd_capture_timeout_inner(
    program: &str,
    args: &[&str],
    stdin_data: Option<&[u8]>,
    timeout_ms: u64,
) -> Result<(i32, String, String, bool), String> {
    const MAX_STDOUT_BYTES: usize = 512 * 1024;
    const MAX_STDERR_BYTES: usize = 128 * 1024;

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

    let mut stdin_pipe = child.stdin.take();
    let mut stdout_pipe = child.stdout.take();
    let mut stderr_pipe = child.stderr.take();

    if let Some(ref p) = stdin_pipe {
        set_fd_nonblocking(p.as_raw_fd());
    }
    if let Some(ref p) = stdout_pipe {
        set_fd_nonblocking(p.as_raw_fd());
    }
    if let Some(ref p) = stderr_pipe {
        set_fd_nonblocking(p.as_raw_fd());
    }

    let mut in_offset = 0usize;
    if let Some(payload) = stdin_data {
        pump_nonblocking_stdin(&mut stdin_pipe, payload, &mut in_offset);
    } else {
        stdin_pipe = None;
    }

    let mut out_buf = Vec::with_capacity(4096);
    let mut err_buf = Vec::with_capacity(1024);
    let mut scratch = [0u8; 4096];
    let deadline = monotonic_ms().saturating_add(timeout_ms.max(100));

    while stdin_pipe.is_some() || stdout_pipe.is_some() || stderr_pipe.is_some() {
        let now = monotonic_ms();
        if now >= deadline {
            break;
        }
        let mut pfds = [pollfd::default(); 3];
        let mut tags = [0u8; 3];
        let mut nfds = 0usize;

        if let Some(ref p) = stdin_pipe {
            pfds[nfds] = pollfd {
                fd: p.as_raw_fd(),
                events: POLLOUT,
                revents: 0,
            };
            tags[nfds] = 1;
            nfds += 1;
        }
        if let Some(ref p) = stdout_pipe {
            pfds[nfds] = pollfd {
                fd: p.as_raw_fd(),
                events: POLLIN,
                revents: 0,
            };
            tags[nfds] = 2;
            nfds += 1;
        }
        if let Some(ref p) = stderr_pipe {
            pfds[nfds] = pollfd {
                fd: p.as_raw_fd(),
                events: POLLIN,
                revents: 0,
            };
            tags[nfds] = 3;
            nfds += 1;
        }

        let rem_ms = deadline.saturating_sub(now).min(i32::MAX as u64) as c_int;
        let rc = unsafe { poll(pfds.as_mut_ptr(), nfds as c_ulong, rem_ms) };
        if rc < 0 {
            if io::Error::last_os_error().raw_os_error() == Some(EINTR) {
                continue;
            }
            break;
        }
        if rc == 0 {
            continue;
        }
        for i in 0..nfds {
            let rev = pfds[i].revents;
            if rev == 0 {
                continue;
            }
            match tags[i] {
                1 if (rev & (POLLOUT | POLLERR | POLLHUP)) != 0 => {
                    if let Some(payload) = stdin_data {
                        pump_nonblocking_stdin(&mut stdin_pipe, payload, &mut in_offset);
                    } else {
                        stdin_pipe = None;
                    }
                }
                2 if (rev & (POLLIN | POLLERR | POLLHUP)) != 0 => {
                    drain_nonblocking_reader(
                        &mut stdout_pipe,
                        &mut out_buf,
                        MAX_STDOUT_BYTES,
                        &mut scratch,
                    );
                }
                3 if (rev & (POLLIN | POLLERR | POLLHUP)) != 0 => {
                    drain_nonblocking_reader(
                        &mut stderr_pipe,
                        &mut err_buf,
                        MAX_STDERR_BYTES,
                        &mut scratch,
                    );
                }
                _ => {}
            }
        }
    }

    // Final non-blocking drain before closing pipes (preserves partial output on timeout).
    drain_nonblocking_reader(&mut stdout_pipe, &mut out_buf, MAX_STDOUT_BYTES, &mut scratch);
    drain_nonblocking_reader(&mut stderr_pipe, &mut err_buf, MAX_STDERR_BYTES, &mut scratch);
    drop(stdin_pipe);
    drop(stdout_pipe);
    drop(stderr_pipe);

    let (status, timed_out) =
        wait_child_until_deadline(&mut child, deadline).map_err(|e| format!("wait {program}: {e}"))?;

    let stdout = String::from_utf8_lossy(&out_buf).into_owned();
    let stderr = String::from_utf8_lossy(&err_buf).into_owned();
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

#[allow(dead_code)]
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

/// Probes that can call ubus (including the enclosing home snapshot) must not
/// hold a cache mutex during I/O. One reader refreshes, the others take a
/// bounded previous sample, or None if there is no usable sample yet.
pub(super) fn cached_probe<T: Clone>(
    cell: &OnceLock<Mutex<TtlCache<T>>>,
    ttl_ms: u64,
    probe: impl FnOnce() -> Option<T>,
) -> Option<T> {
    let cache = cell.get_or_init(|| Mutex::new(TtlCache::new()));
    let mut slot = cache.lock().unwrap_or_else(|e| e.into_inner());
    let age = monotonic_ms().saturating_sub(slot.fetched_ms);
    let grace_ms = ttl_ms.saturating_mul(3);
    if slot.refreshing || (slot.value.is_some() && age < ttl_ms) {
        return slot.value.as_ref().filter(|_| age < grace_ms).cloned();
    }
    let generation = slot.generation;
    slot.refreshing = true;
    drop(slot);

    let fresh = probe();
    let mut slot = cache.lock().unwrap_or_else(|e| e.into_inner());
    if slot.generation == generation {
        slot.refreshing = false;
        let now = monotonic_ms();
        if fresh.is_some() {
            slot.fetched_ms = now;
            slot.value = fresh;
        } else if now.saturating_sub(slot.fetched_ms) >= grace_ms {
            slot.value = None;
        }
    }
    slot.value.clone()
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

fn clear_cache<T>(cell: &OnceLock<Mutex<TtlCache<T>>>) {
    if let Some(mtx) = cell.get() {
        let mut g = mtx.lock().unwrap_or_else(|e| e.into_inner());
        g.generation = g.generation.wrapping_add(1);
        g.refreshing = false;
        g.fetched_ms = 0;
        g.value = None;
    }
}

fn clear_wifi7_cache() {
    clear_cache(&super::wireless::CACHE_WIFI_CLIENTS);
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
            clear_cache(&CACHE_SQM_STATUS);
            clear_cache(&CACHE_LOWLAT_STATUS);
            clear_cache(&CACHE_NPU_STATUS);
        }
        "wireless" | "zte_mesh" | "zmesh" | "prplmesh" | "zte_roam" => {
            clear_wifi7_cache();
            clear_cache(&CACHE_MRU_STATUS);
            clear_cache(&CACHE_NPU_STATUS);
            clear_cache(&CACHE_PON_HOME);
        }
        "pon" | "zte_pon" | "network" => {
            clear_cache(&CACHE_PON_HOME);
            clear_cache(&CACHE_NPU_STATUS);
            super::network::invalidate_wan_selection_cache();
        }
        _ => {}
    }
}

/// Immediately invalidate all live hardware string caches (e.g. after explicit state mutations).
pub fn invalidate_all_live_caches() {
    clear_cache(&CACHE_PON_HOME);
    clear_cache(&CACHE_NPU_STATUS);
    clear_wifi7_cache();
    clear_cache(&CACHE_MRU_STATUS);
    clear_cache(&CACHE_LOWLAT_STATUS);
    clear_cache(&CACHE_SQM_STATUS);
    super::network::invalidate_wan_selection_cache();
    crate::domains_ops::invalidate_system_services_cache();
}

/// Release large cached telemetry buffers after all SSE viewers have been disconnected for 15s
/// so musl `mallocng` can return physical pages to the kernel.
pub fn shrink_idle_live_caches() {
    invalidate_all_live_caches();
    super::network::clear_network_caches();
    super::pon::clear_pon_caches();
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

        // Large (>128 KiB) piped stdin -> stdout round-trip with 0 helper threads (no pipe deadlock).
        let big = vec![b'x'; 180 * 1024];
        let (code2, out2, _) =
            run_cmd_capture_timeout_with_stdin("cat", &[], Some(&big), 5000).unwrap();
        assert_eq!(code2, 0);
        assert_eq!(out2.len(), big.len());

        // Timeout preserves partial stdout and kills stuck child cleanly.
        let (code3, partial, _, timed_out) =
            run_cmd_capture_timeout_partial("sh", &["-c", "printf partial_ok; sleep 5"], 150)
                .unwrap();
        assert!(timed_out);
        assert_eq!(code3, 124);
        assert_eq!(partial, "partial_ok");
    }

    #[test]
    fn probe_does_not_lock_readers_or_publish_after_invalidation() {
        use std::sync::{mpsc, Arc};
        let cell = OnceLock::new();
        let old = Arc::new("old");
        let ttl = 3_000;
        cached_probe(&cell, ttl, || Some(old.clone()));
        let slot = cell.get().unwrap();
        slot.lock().unwrap().fetched_ms = monotonic_ms().saturating_sub(ttl + 1);
        let (started, ready) = mpsc::channel();
        let (resume, wait) = mpsc::channel();
        std::thread::scope(|scope| {
            let shared = &cell;
            let slow = scope.spawn(move || {
                cached_probe(shared, ttl, || {
                    started.send(()).unwrap();
                    wait.recv_timeout(Duration::from_secs(3)).unwrap();
                    Some(Arc::new("invalidated"))
                })
            });
            ready.recv_timeout(Duration::from_secs(3)).unwrap();
            assert!(slot.try_lock().is_ok(), "probe is running under the cache lock");
            let hit = cached_probe(&cell, ttl, || panic!("duplicate probe")).unwrap();
            assert!(Arc::ptr_eq(&old, &hit));
            clear_cache(&cell);
            let new = cached_probe(&cell, ttl, || Some(Arc::new("new"))).unwrap();
            resume.send(()).unwrap();
            assert!(Arc::ptr_eq(&new, &slow.join().unwrap().unwrap()));
            assert!(Arc::ptr_eq(&new, &cached_probe(&cell, ttl, || None).unwrap()));
        });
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

        clear_cache(&TEST_CELL);
        let v3 = cached_string(&TEST_CELL, 60_000, mock_fetch).unwrap();
        assert_eq!(v3, "{\"seq\":2}");
        assert_eq!(CALLS.load(Ordering::SeqCst), 2);
    }
}
