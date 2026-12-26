// SPDX-License-Identifier: GPL-2.0-only
//! Shared filesystem, atomic write, process inspection, detached spawning,
//! live OpenWrt gating, and `uci` CLI primitives for `ferro-apid`.

use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::Path;
use std::process::{Command, Stdio};

use crate::crypto::random_hex_token;
use crate::snapshot::resolve_in_sysroot;

const UCI_TIMEOUT_MS: u64 = 3000;

/// Read a file as trimmed UTF-8, returning `None` on I/O error or whitespace-only content.
/// Preserves internal newlines (unlike single-line helpers).
pub(crate) fn read_sys_str(path: &Path) -> Option<String> {
    fs::read_to_string(path)
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
}

/// Returns `true` if `s` contains ASCII control bytes (`< 0x20` or `0x7f`).
pub(crate) fn has_control_chars(s: &str) -> bool {
    s.bytes().any(|b| b < 0x20 || b == 0x7f)
}

/// Best-effort `chmod 0600` on Unix; no-op on non-Unix targets.
pub(crate) fn chmod_0600_quiet(path: &Path) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(path, fs::Permissions::from_mode(0o600));
    }
    #[cfg(not(unix))]
    {
        let _ = path;
    }
}

/// Atomically write `content` to `path` with explicit Unix permission bits `mode`.
/// Uses a sibling hidden temp file with `create_new(true)`, `sync_all()`, and `rename()`,
/// removing the temp file on any write/sync/rename failure.
pub(crate) fn write_atomic_mode(path: &Path, content: &[u8], mode: u32) -> Result<(), String> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)
                .map_err(|e| format!("failed creating parent directory: {e}"))?;
        }
    }
    let fname = path
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("ferro");
    let tmp = path.with_file_name(format!(
        ".{fname}.{}.{}.tmp",
        std::process::id(),
        &random_hex_token()[..8]
    ));
    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(mode);
    }
    let mut f = opts
        .open(&tmp)
        .map_err(|e| format!("failed creating temp file: {e}"))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = f.set_permissions(fs::Permissions::from_mode(mode));
    }
    #[cfg(not(unix))]
    {
        let _ = mode;
    }
    if let Err(e) = f.write_all(content).and_then(|()| f.sync_all()) {
        drop(f);
        let _ = fs::remove_file(&tmp);
        return Err(format!("failed writing temp file: {e}"));
    }
    drop(f);
    fs::rename(&tmp, path).map_err(|e| {
        let _ = fs::remove_file(&tmp);
        format!("failed replacing {} atomically: {e}", path.display())
    })?;
    if let Some(parent) = path.parent() {
        let dir = if parent.as_os_str().is_empty() {
            Path::new(".")
        } else {
            parent
        };
        if let Ok(df) = fs::File::open(dir) {
            if let Err(e) = df.sync_all() {
                let raw = e.raw_os_error().unwrap_or(0);
                // Ignore EINVAL (22), EBADF (9), EROFS (30) on filesystems without dir fsync.
                if !matches!(raw, 9 | 22 | 30) {
                    return Err(format!("failed fsyncing parent directory {}: {e}", dir.display()));
                }
            }
        }
    }
    Ok(())
}

/// Atomically write UTF-8 `content` to `path` with mode `0o600`.
pub(crate) fn write_atomic_0600(path: &Path, content: &str) -> Result<(), String> {
    write_atomic_mode(path, content.as_bytes(), 0o600)
}

/// Atomically write UTF-8 `content` to `path` with mode `0o644`.
pub(crate) fn write_atomic_0644(path: &Path, content: &str) -> Result<(), String> {
    write_atomic_mode(path, content.as_bytes(), 0o644)
}

/// Atomically write UTF-8 `content` to `path` with mode `0o644`.
pub(crate) fn write_file_atomic(path: &Path, content: &str) -> Result<(), String> {
    write_atomic_0644(path, content)
}

/// True ONLY when running on a real OpenWrt router (`tx_state_dir` is not under `/tmp/` or a
/// test path). Deliberately omits `!cfg!(test)` to preserve `live_hw` semantics.
pub(crate) fn is_live_openwrt(tx_state_dir: &Path) -> bool {
    if !cfg!(target_os = "linux") {
        return false;
    }
    if !Path::new("/etc/openwrt_release").exists() {
        return false;
    }
    let s = tx_state_dir.to_string_lossy();
    !s.starts_with("/tmp/") && !s.contains("test")
}

/// True ONLY when running on a real OpenWrt host with `/sbin/uci` present and `tx_state_dir`
/// not containing `/fa4_`. Deliberately omits `!cfg!(test)` to preserve `domains_net` semantics.
pub(crate) fn is_live_openwrt_host(tx_state_dir: &Path) -> bool {
    let s = tx_state_dir.to_string_lossy();
    !s.contains("/fa4_") && is_live_openwrt(tx_state_dir) && Path::new("/sbin/uci").exists()
}

/// True ONLY when running on live OpenWrt hardware with `sysroot.is_none()`, `/etc/config`
/// present, and not under `cargo test`.
pub(crate) fn is_live_openwrt_sysroot(sysroot: Option<&Path>) -> bool {
    !cfg!(test)
        && cfg!(target_os = "linux")
        && sysroot.is_none()
        && Path::new("/etc/openwrt_release").exists()
        && Path::new("/etc/config").is_dir()
}

/// Locate the OpenWrt `uci` binary (`/sbin/uci` -> `/usr/sbin/uci` -> `"uci"`).
pub(crate) fn uci_bin() -> &'static str {
    if Path::new("/sbin/uci").exists() {
        "/sbin/uci"
    } else if Path::new("/usr/sbin/uci").exists() {
        "/usr/sbin/uci"
    } else {
        "uci"
    }
}

/// Run `uci <args...>` with a 3000ms hard timeout and `LD_PRELOAD` stripped.
pub(crate) fn run_uci(args: &[&str]) -> Result<String, String> {
    let (code, stdout, stderr) =
        crate::live_hw::run_cmd_capture_timeout(uci_bin(), args, UCI_TIMEOUT_MS)?;
    if code != 0 {
        let err = stderr.trim();
        return Err(if err.is_empty() {
            format!("uci {:?} exited {code}", args)
        } else {
            format!("uci {:?}: {err}", args)
        });
    }
    Ok(stdout.trim().to_string())
}

/// Run `uci -q <args...>` with a 3000ms hard timeout, returning `true` iff exit code is 0.
pub(crate) fn run_uci_quiet(args: &[&str]) -> bool {
    let mut full = Vec::with_capacity(args.len() + 1);
    full.push("-q");
    full.extend_from_slice(args);
    crate::live_hw::run_cmd_capture_timeout(uci_bin(), &full, UCI_TIMEOUT_MS)
        .map(|(code, _, _)| code == 0)
        .unwrap_or(false)
}

/// Run `uci set "<key>=<val>"` verbatim without trimming `val` (preserves leading/trailing
/// spaces in secrets such as Wi-Fi passphrases).
pub(crate) fn run_uci_set_kv(key: &str, val: &str) -> Result<(), String> {
    let arg = format!("{key}={val}");
    run_uci(&["set", &arg]).map(|_| ())
}

/// Call `setsid(2)` for the current process (intended for `CommandExt::pre_exec`).
/// No-op on non-Unix targets.
pub(crate) fn setsid_current() {
    #[cfg(unix)]
    {
        extern "C" {
            fn setsid() -> std::os::raw::c_int;
        }
        unsafe {
            let _ = setsid();
        }
    }
}

/// Reap a child process without blocking the caller or racing concurrent `Command::output()`:
/// - On Linux 7.3 (`#[cfg(target_os = "linux")]`), uses an on-demand global single-queue
///   `ChildReaper` backed by `SYS_pidfd_open` (434) + `poll()`: `0` threads when idle, at most
///   `1` lightweight `64 KiB` thread while children are alive, calling `.wait()` only on the
///   specific exited `Child` (never `waitpid(-1)`), and exiting automatically once empty.
/// - On non-Linux hosts (e.g. macOS unit tests) or if `pidfd_open` is unavailable, falls back
///   cleanly to a `64 KiB` stack `child.wait()` thread.
pub(crate) fn reap_child(mut child: std::process::Child) {
    if let Ok(Some(_)) = child.try_wait() {
        return;
    }
    #[cfg(target_os = "linux")]
    {
        if linux_reaper::enqueue(child) {
            return;
        }
    }
    #[cfg(not(target_os = "linux"))]
    {
        spawn_fallback_reap_thread(child);
    }
}

fn spawn_fallback_reap_thread(mut child: std::process::Child) {
    let _ = std::thread::Builder::new()
        .name("reap".into())
        .stack_size(64 * 1024)
        .spawn(move || {
            let _ = child.wait();
        });
}

#[cfg(target_os = "linux")]
mod linux_reaper {
    use std::os::raw::{c_int, c_long, c_uint, c_ulong, c_void};
    use std::process::Child;
    use std::sync::{Mutex, OnceLock};
    use zte_sys::libc_ffi::{
        close, poll, pollfd, read, write, EINTR, O_CLOEXEC, O_NONBLOCK, POLLERR, POLLHUP, POLLIN,
    };

    // asm-generic/unistd.h & x86_64 unistd_64.h both assign 434 to pidfd_open.
    const SYS_PIDFD_OPEN: c_long = 434;

    extern "C" {
        fn syscall(num: c_long, ...) -> c_long;
        fn pipe2(fds: *mut c_int, flags: c_int) -> c_int;
    }

    struct ReaperEntry {
        child: Child,
        pidfd: c_int,
    }

    struct ReaperQueue {
        pending: Vec<ReaperEntry>,
        worker_running: bool,
        wake_r: c_int,
        wake_w: c_int,
    }

    static REAPER: OnceLock<Option<Mutex<ReaperQueue>>> = OnceLock::new();

    fn reaper_queue() -> Option<&'static Mutex<ReaperQueue>> {
        REAPER
            .get_or_init(|| {
                let mut fds = [-1, -1];
                if unsafe { pipe2(fds.as_mut_ptr(), O_NONBLOCK | O_CLOEXEC) } != 0 {
                    return None;
                }
                Some(Mutex::new(ReaperQueue {
                    pending: Vec::new(),
                    worker_running: false,
                    wake_r: fds[0],
                    wake_w: fds[1],
                }))
            })
            .as_ref()
    }

    fn drain_wake_pipe(fd: c_int) {
        let mut scratch = [0u8; 64];
        while unsafe { read(fd, scratch.as_mut_ptr() as *mut c_void, scratch.len()) } > 0 {}
    }

    fn run_reaper_worker(mtx: &'static Mutex<ReaperQueue>) {
        let mut active: Vec<ReaperEntry> = Vec::new();
        let mut pfds: Vec<pollfd> = Vec::new();

        loop {
            let wake_r = {
                let mut q = mtx.lock().unwrap_or_else(|e| e.into_inner());
                drain_wake_pipe(q.wake_r);
                active.append(&mut q.pending);
                if active.is_empty() {
                    active.shrink_to_fit();
                    q.pending.shrink_to_fit();
                    q.worker_running = false;
                    return;
                }
                q.wake_r
            };

            pfds.clear();
            pfds.push(pollfd {
                fd: wake_r,
                events: POLLIN,
                revents: 0,
            });
            for entry in &active {
                pfds.push(pollfd {
                    fd: entry.pidfd,
                    events: POLLIN,
                    revents: 0,
                });
            }

            let rc = unsafe { poll(pfds.as_mut_ptr(), pfds.len() as c_ulong, -1) };
            if rc < 0 {
                let err = std::io::Error::last_os_error().raw_os_error().unwrap_or(0);
                if err == EINTR {
                    continue;
                }
            }

            let mut idx = active.len();
            while idx > 0 {
                idx -= 1;
                let rev = pfds[idx + 1].revents;
                let ready = (rev & (POLLIN | POLLERR | POLLHUP)) != 0;
                if ready {
                    let mut entry = active.swap_remove(idx);
                    let _ = entry.child.wait();
                    unsafe {
                        close(entry.pidfd);
                    }
                }
            }
        }
    }

    pub(super) fn enqueue(mut child: Child) -> bool {
        let Some(mtx) = reaper_queue() else {
            super::spawn_fallback_reap_thread(child);
            return true;
        };
        let pid = child.id() as c_int;
        if pid <= 0 {
            let _ = child.try_wait();
            return true;
        }
        let pidfd = unsafe { syscall(SYS_PIDFD_OPEN, pid, 0 as c_uint) as c_int };
        if pidfd < 0 {
            if let Ok(Some(_)) = child.try_wait() {
                return true;
            }
            super::spawn_fallback_reap_thread(child);
            return true;
        }

        let mut q = mtx.lock().unwrap_or_else(|e| e.into_inner());
        q.pending.push(ReaperEntry { child, pidfd });
        if !q.worker_running {
            let spawn_res = std::thread::Builder::new()
                .name("ferro-reap".into())
                .stack_size(64 * 1024)
                .spawn(move || run_reaper_worker(mtx));
            match spawn_res {
                Ok(_) => {
                    q.worker_running = true;
                }
                Err(_) => {
                    if let Some(entry) = q.pending.pop() {
                        unsafe {
                            close(entry.pidfd);
                        }
                        super::spawn_fallback_reap_thread(entry.child);
                    }
                }
            }
        } else {
            let byte = [b'w'];
            unsafe {
                let _ = write(q.wake_w, byte.as_ptr() as *const c_void, 1);
            }
        }
        true
    }
}

fn reap_detached_child(child: std::process::Child) {
    reap_child(child);
}

/// Fire-and-forget spawn with `LD_PRELOAD` stripped and standard streams redirected to `/dev/null`
/// (prevents background helper stdout/stderr JSON from leaking into `ferro-apid` procd syslog).
/// Skips missing absolute paths.
pub(crate) fn spawn_detached(prog: &str, args: &[&str]) {
    if prog.starts_with('/') && !Path::new(prog).exists() {
        return;
    }
    if let Ok(child) = Command::new(prog)
        .args(args)
        .env_remove("LD_PRELOAD")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
    {
        reap_detached_child(child);
    }
}

/// Fire-and-forget spawn with `LD_PRELOAD` stripped and stdin/stdout/stderr redirected to null.
/// Skips missing absolute paths.
pub(crate) fn spawn_detached_quiet(prog: &str, args: &[&str]) {
    if prog.starts_with('/') && !Path::new(prog).exists() {
        return;
    }
    if let Ok(child) = Command::new(prog)
        .args(args)
        .env_remove("LD_PRELOAD")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
    {
        reap_detached_child(child);
    }
}

/// Spawn a session-detached (`setsid`) shell command via `sh -c` with `LD_PRELOAD` stripped
/// and standard streams redirected to null.
pub(crate) fn spawn_detached_shell_cmd(shell_cmd: &str) -> Result<(), String> {
    let mut cmd = Command::new("sh");
    cmd.args(["-c", shell_cmd])
        .env_remove("LD_PRELOAD")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        unsafe {
            cmd.pre_exec(|| {
                setsid_current();
                Ok(())
            });
        }
    }
    let child = cmd
        .spawn()
        .map_err(|e| format!("启动后台系统指令失败: {e}"))?;
    reap_detached_child(child);
    Ok(())
}

fn proc_stat_is_zombie(stat: &str) -> bool {
    let Some(close_paren) = stat.rfind(')') else {
        return false;
    };
    let rest = stat[close_paren + 1..].trim_start();
    matches!(rest.as_bytes().first(), Some(b'Z' | b'X' | b'x'))
}

fn proc_status_is_zombie(status: &str) -> bool {
    status.lines().any(|l| {
        l.strip_prefix("State:").is_some_and(|rest| {
            matches!(rest.trim_start().as_bytes().first(), Some(b'Z' | b'X' | b'x'))
        })
    })
}

fn proc_entry_is_zombie(pdir: &Path) -> bool {
    if let Ok(stat) = fs::read_to_string(pdir.join("stat")) {
        if proc_stat_is_zombie(&stat) {
            return true;
        }
    }
    if let Ok(status) = fs::read_to_string(pdir.join("status")) {
        if proc_status_is_zombie(&status) {
            return true;
        }
    }
    false
}

fn proc_name_matches(comm: &str, names: &[&str]) -> bool {
    let comm_b = comm.as_bytes();
    names.iter().any(|&n| {
        let nb = n.as_bytes();
        comm_b == nb || (nb.len() > 15 && comm_b == &nb[..15])
    })
}

/// Return sorted PIDs under `proc_root` matching any name in `names`, excluding zombie/dead
/// (`Z`/`X`/`x`) entries in `stat` or `status`. Handles Linux 15-byte `comm` truncation and
/// falls back to the basename of the first non-empty `cmdline` NUL-delimited element.
pub(crate) fn scan_all_proc_pids_for_names(proc_root: &Path, names: &[&str]) -> Vec<u32> {
    let Ok(rd) = fs::read_dir(proc_root) else {
        return Vec::new();
    };
    let mut pids: Vec<u32> = Vec::new();
    for entry in rd.flatten() {
        let fname = entry.file_name();
        let Some(s) = fname.to_str() else { continue };
        if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
            continue;
        }
        let Ok(pid) = s.parse::<u32>() else { continue };
        let pdir = entry.path();
        if proc_entry_is_zombie(&pdir) {
            continue;
        }
        if let Ok(comm) = fs::read_to_string(pdir.join("comm")) {
            let trimmed = comm.trim();
            if proc_name_matches(trimmed, names) {
                pids.push(pid);
                continue;
            }
        }
        if let Ok(cmdline) = fs::read(pdir.join("cmdline")) {
            if let Some(first) = cmdline.split(|&b| b == 0).find(|part| !part.is_empty()) {
                let argv0 = String::from_utf8_lossy(first);
                let base = argv0.rsplit('/').next().unwrap_or(&argv0);
                if names.contains(&base) {
                    pids.push(pid);
                }
            }
        }
    }
    pids.sort_unstable();
    pids
}

/// Return the lowest live PID under `proc_root` matching any name in `names`.
pub(crate) fn scan_proc_for_names(proc_root: &Path, names: &[&str]) -> Option<u32> {
    scan_all_proc_pids_for_names(proc_root, names)
        .into_iter()
        .next()
}

/// Return `true` if any live (non-zombie/non-dead) process under `<sysroot>/proc` matches
/// one of `proc_names`.
pub(crate) fn is_proc_running(sysroot: Option<&Path>, proc_names: &[&str]) -> bool {
    let proc_dir = resolve_in_sysroot(sysroot, "/proc");
    scan_proc_for_names(&proc_dir, proc_names).is_some()
}

/// Strict 17-byte colon-separated ASCII hex MAC validator (`XX:XX:XX:XX:XX:XX`).
pub(crate) fn is_valid_mac_colon(s: &str) -> bool {
    let bytes = s.as_bytes();
    bytes.len() == 17
        && bytes
            .iter()
            .enumerate()
            .all(|(i, &b)| if i % 3 == 2 { b == b':' } else { b.is_ascii_hexdigit() })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    fn make_tmp(tag: &str) -> PathBuf {
        let p = PathBuf::from(format!("/tmp/fa4_infra_sys_{}_{}", std::process::id(), tag));
        let _ = fs::remove_dir_all(&p);
        fs::create_dir_all(&p).unwrap();
        p
    }

    #[test]
    fn read_sys_str_trims_and_preserves_inner_newlines() {
        let dir = make_tmp("read_sys");
        let f = dir.join("multi.txt");
        fs::write(&f, "  line1\nline2  \n").unwrap();
        assert_eq!(read_sys_str(&f).as_deref(), Some("line1\nline2"));

        let empty = dir.join("empty.txt");
        fs::write(&empty, " \t\n ").unwrap();
        assert_eq!(read_sys_str(&empty), None);
        assert_eq!(read_sys_str(&dir.join("missing")), None);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn has_control_chars_detects_c0_and_del() {
        assert!(!has_control_chars(""));
        assert!(!has_control_chars("hello 世界 ~"));
        assert!(has_control_chars("a\0b"));
        assert!(has_control_chars("a\nb"));
        assert!(has_control_chars("a\x1fb"));
        assert!(has_control_chars("a\x7fb"));
    }

    #[test]
    fn write_atomic_and_chmod_work() {
        let dir = make_tmp("atomic");
        let secret = dir.join("nested/secret.conf");
        write_atomic_0600(&secret, "pass =  keep spaces \n").unwrap();
        assert_eq!(fs::read_to_string(&secret).unwrap(), "pass =  keep spaces \n");

        let public = dir.join("public.conf");
        write_atomic_0644(&public, "ok=1\n").unwrap();
        assert_eq!(fs::read_to_string(&public).unwrap(), "ok=1\n");

        let atomic = dir.join("atomic.conf");
        write_file_atomic(&atomic, "v=2\n").unwrap();
        assert_eq!(fs::read_to_string(&atomic).unwrap(), "v=2\n");

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                fs::metadata(&secret).unwrap().permissions().mode() & 0o777,
                0o600
            );
            assert_eq!(
                fs::metadata(&public).unwrap().permissions().mode() & 0o777,
                0o644
            );
            chmod_0600_quiet(&public);
            assert_eq!(
                fs::metadata(&public).unwrap().permissions().mode() & 0o777,
                0o600
            );
        }
        chmod_0600_quiet(&dir.join("does_not_exist"));

        // Ensure no sibling temporary files remain after atomic rename.
        let leftover: Vec<_> = fs::read_dir(&dir)
            .unwrap()
            .flatten()
            .filter(|e| e.file_name().to_string_lossy().ends_with(".tmp"))
            .collect();
        assert!(leftover.is_empty());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn live_openwrt_gates_respect_exact_semantics() {
        assert!(!is_live_openwrt(Path::new("/tmp/tx_state")));
        assert!(!is_live_openwrt(Path::new("/var/lib/ferro_test_state")));
        assert!(!is_live_openwrt_host(Path::new("/var/lib/fa4_demo")));
        assert!(!is_live_openwrt_sysroot(None));
        assert!(!is_live_openwrt_sysroot(Some(Path::new("/var/lib/sysroot"))));
    }

    #[test]
    fn scan_proc_handles_truncation_cmdline_and_zombies() {
        let root = make_tmp("proc");
        let proc_dir = root.join("proc");

        let mk = |pid: &str, comm: Option<&str>, cmdline: Option<&[u8]>, stat: Option<&str>, status: Option<&str>| {
            let p = proc_dir.join(pid);
            fs::create_dir_all(&p).unwrap();
            if let Some(c) = comm {
                fs::write(p.join("comm"), c).unwrap();
            }
            if let Some(cl) = cmdline {
                fs::write(p.join("cmdline"), cl).unwrap();
            }
            if let Some(st) = stat {
                fs::write(p.join("stat"), st).unwrap();
            }
            if let Some(ss) = status {
                fs::write(p.join("status"), ss).unwrap();
            }
        };

        // 15-byte truncated comm match (live)
        mk("200", Some("very-long-daemo\n"), None, Some("200 (a)b) S 1\n"), None);
        // cmdline basename fallback with leading NUL byte (live)
        mk(
            "100",
            Some("wrapper\n"),
            Some(b"\0/usr/sbin/very-long-daemon-bin\0--fg\0"),
            Some("100 (wrapper) R 1\n"),
            None,
        );
        // Filtered zombies / dead processes across stat & status (Z, X, x)
        mk("150", Some("very-long-daemo\n"), None, Some("150 (d) Z 1\n"), None);
        mk("160", Some("very-long-daemo\n"), None, Some("160 (d) X 1\n"), None);
        mk("170", Some("very-long-daemo\n"), None, Some("170 (d) x 1\n"), None);
        mk(
            "180",
            Some("very-long-daemo\n"),
            None,
            None,
            Some("Name:\tvery-long-daemo\nState:\tZ (zombie)\n"),
        );
        mk(
            "190",
            Some("very-long-daemo\n"),
            None,
            None,
            Some("Name:\tvery-long-daemo\nState:\tx (dead)\n"),
        );
        // Non-numeric / "+123" entries must be ignored
        mk("+50", Some("very-long-daemo\n"), None, None, None);
        mk("self", Some("very-long-daemo\n"), None, None, None);

        let names = ["very-long-daemon-bin"];
        assert_eq!(scan_all_proc_pids_for_names(&proc_dir, &names), vec![100, 200]);
        assert_eq!(scan_proc_for_names(&proc_dir, &names), Some(100));
        assert!(is_proc_running(Some(&root), &names));
        assert!(!is_proc_running(Some(&root), &["nonexistent-daemon-中文名超长测试"]));
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn uci_bin_is_non_empty_and_mac_validation_is_strict() {
        assert!(!uci_bin().is_empty());
        assert!(is_valid_mac_colon("aa:bb:cc:dd:ee:ff"));
        assert!(is_valid_mac_colon("AA:01:23:45:67:89"));
        assert!(!is_valid_mac_colon("aa:bb:cc:dd:ee:f"));
        assert!(!is_valid_mac_colon("aa:bb:cc:dd:ee:ff:00"));
        assert!(!is_valid_mac_colon("aa-bb-cc-dd-ee-ff"));
        assert!(!is_valid_mac_colon("gg:bb:cc:dd:ee:ff"));
    }

    #[test]
    fn detached_spawners_reap_children_leaving_zero_zombies() {
        let dir = make_tmp("reap");
        let p1 = dir.join("p1.pid");
        let p2 = dir.join("p2.pid");
        let p3 = dir.join("p3.pid");

        let c1 = format!("echo $$ > '{}'", p1.display());
        let c2 = format!("echo $$ > '{}'", p2.display());
        let c3 = format!("echo $$ > '{}'", p3.display());

        spawn_detached("sh", &["-c", &c1]);
        spawn_detached_quiet("sh", &["-c", &c2]);
        spawn_detached_shell_cmd(&c3).unwrap();

        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(3);
        let mut all_reaped = false;
        while std::time::Instant::now() < deadline {
            let pids: Vec<i32> = [&p1, &p2, &p3]
                .iter()
                .filter_map(|p| fs::read_to_string(p).ok()?.trim().parse::<i32>().ok())
                .collect();
            if pids.len() == 3 {
                #[cfg(unix)]
                {
                    extern "C" {
                        fn kill(pid: std::os::raw::c_int, sig: std::os::raw::c_int) -> std::os::raw::c_int;
                    }
                    // Once waitpid() has reaped every exited child, kill(pid, 0) fails with ESRCH (-1).
                    if pids.iter().all(|&pid| unsafe { kill(pid, 0) != 0 }) {
                        all_reaped = true;
                        break;
                    }
                }
                #[cfg(not(unix))]
                {
                    all_reaped = true;
                    break;
                }
            }
            std::thread::sleep(std::time::Duration::from_millis(20));
        }
        assert!(all_reaped, "detached children were not reaped within 3s");
        let _ = fs::remove_dir_all(&dir);
    }
}
