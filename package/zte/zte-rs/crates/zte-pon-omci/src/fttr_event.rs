// SPDX-License-Identifier: GPL-2.0-only
//! FTTR link events of `zte-pond`: atomic `/tmp/zte-pon-fttr.state` + `"zte-pon"` hotplug subsystem.
//! Exact Rust port of upstream `fttr_event.h` / `fttr_event.c` (#422).

use std::ffi::CString;
use std::fs::{self, OpenOptions, Permissions};
use std::io::Write;
use std::os::raw::{c_char, c_int, c_long, c_void};
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};

use crate::os_ffi::{close, open, EINTR, O_RDWR, SIGPIPE};

pub const ZTE_PON_FTTR_STATE_PATH: &str = "/tmp/zte-pon-fttr.state";
pub const ZTE_HOTPLUG_CALL: &str = "/sbin/hotplug-call";
pub const ZTE_HOTPLUG_DIR: &str = "/etc/hotplug.d/zte-pon";
pub const ZTE_FTTR_OLT_ID_MAX: usize = 20;
const FTTR_TOK_MAX: usize = 23;
const DEFAULT_CLOSE_FD: c_int = 1024;
#[cfg(all(
    target_os = "linux",
    any(
        target_arch = "aarch64",
        target_arch = "x86_64",
        target_arch = "arm",
        target_arch = "riscv64"
    )
))]
const SYS_CLOSE_RANGE: c_long = 436;

const STDIN_FILENO: c_int = 0;
const STDOUT_FILENO: c_int = 1;
const STDERR_FILENO: c_int = 2;
const SIG_DFL: usize = 0;
const SIG_SETMASK: c_int = if cfg!(target_os = "macos") { 3 } else { 2 };
const SC_OPEN_MAX: c_int = if cfg!(target_os = "macos") { 5 } else { 4 };

#[cfg(target_os = "linux")]
#[repr(C)]
#[derive(Clone, Copy)]
struct SigSet {
    val: [u64; 16],
}

#[cfg(not(target_os = "linux"))]
#[repr(C)]
#[derive(Clone, Copy)]
struct SigSet {
    val: u32,
}

impl SigSet {
    const fn empty() -> Self {
        #[cfg(target_os = "linux")]
        {
            Self { val: [0; 16] }
        }
        #[cfg(not(target_os = "linux"))]
        {
            Self { val: 0 }
        }
    }
}

extern "C" {
    fn fork() -> c_int;
    fn _exit(status: c_int) -> !;
    fn waitpid(pid: c_int, status: *mut c_int, options: c_int) -> c_int;
    fn dup2(oldfd: c_int, newfd: c_int) -> c_int;
    fn sysconf(name: c_int) -> c_long;
    fn signal(sig: c_int, handler: usize) -> usize;
    fn sigemptyset(set: *mut SigSet) -> c_int;
    fn sigprocmask(how: c_int, set: *const SigSet, oldset: *mut SigSet) -> c_int;
    fn execve(
        path: *const c_char,
        argv: *const *const c_char,
        envp: *const *const c_char,
    ) -> c_int;
    #[cfg(all(
        target_os = "linux",
        any(
            target_arch = "aarch64",
            target_arch = "x86_64",
            target_arch = "arm",
            target_arch = "riscv64"
        )
    ))]
    fn syscall(num: c_long, ...) -> c_long;
}

static STATE_TMP_SEQ: AtomicU64 = AtomicU64::new(1);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FttrEvent {
    None = 0,
    Ready = 1,
    Down = 2,
}

#[derive(Clone, Copy, Debug)]
pub struct FttrEventConfig<'a> {
    pub state_path: &'a Path,
    pub hotplug_call: &'a Path,
    pub hotplug_dir: &'a Path,
}

impl<'a> FttrEventConfig<'a> {
    pub fn default_paths() -> Self {
        Self {
            state_path: Path::new(ZTE_PON_FTTR_STATE_PATH),
            hotplug_call: Path::new(ZTE_HOTPLUG_CALL),
            hotplug_dir: Path::new(ZTE_HOTPLUG_DIR),
        }
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct FttrEventState {
    pub ready: bool,
    pub auth_ok: bool,
    pub olt_id: String,
    pub state_file_dirty: bool,
}

/// Keep only ASCII `[A-Za-z0-9._:-]`, at most `max_len` bytes.
pub fn sanitize_token(src: &str, max_len: usize) -> String {
    let mut out = String::with_capacity(src.len().min(max_len));
    for &b in src.as_bytes() {
        if out.len() >= max_len {
            break;
        }
        if b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b':' | b'-') {
            out.push(b as char);
        }
    }
    out
}

fn compute_max_close_fd(open_max: c_long) -> c_int {
    if open_max <= 3 {
        DEFAULT_CLOSE_FD
    } else {
        c_int::try_from(open_max).unwrap_or(c_int::MAX)
    }
}

/// Close all inherited file descriptors `>= 3` using only async-signal-safe syscalls.
/// On Linux >= 5.9, `close_range(3, u32::MAX, 0)` closes every FD in one call with no cap;
/// otherwise fall back to `3..fallback_max_fd` without an artificial 65536 ceiling.
unsafe fn close_inherited_fds(fallback_max_fd: c_int) {
    #[cfg(all(
        target_os = "linux",
        any(
            target_arch = "aarch64",
            target_arch = "x86_64",
            target_arch = "arm",
            target_arch = "riscv64"
        )
    ))]
    {
        if syscall(SYS_CLOSE_RANGE, 3 as c_long, u32::MAX as c_long, 0 as c_long) == 0 {
            return;
        }
    }
    for fd in 3..fallback_max_fd {
        let _ = close(fd);
    }
}

fn normalize_ifname_mode(ifname_raw: &str, mode_raw: &str) -> (String, String) {
    let mut ifname = sanitize_token(ifname_raw, FTTR_TOK_MAX);
    if ifname.is_empty() {
        ifname.push_str("pon");
    }
    let mut mode = sanitize_token(mode_raw, FTTR_TOK_MAX);
    if mode.is_empty() {
        mode.push_str("gpon");
    }
    (ifname, mode)
}

fn write_state_file(
    state_path: &Path,
    action: &str,
    ifname: &str,
    mode: &str,
    olt_id: &str,
    auth_ok: bool,
) -> std::io::Result<()> {
    let body = format!(
        "ACTION={action}\nIFNAME={ifname}\nPON_MODE={mode}\nOLT_EQUIPMENT_ID={olt_id}\nAUTH_STATUS={}\n",
        if auth_ok { "1" } else { "0" }
    );
    let Some(parent) = state_path.parent().filter(|p| !p.as_os_str().is_empty()) else {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "state path has no parent directory",
        ));
    };
    let pid = std::process::id();
    let seq = STATE_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let base = state_path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("zte-pon-fttr.state");
    let tmp_path = parent.join(format!("{base}.tmp.{pid}.{seq}"));

    let res = (|| -> std::io::Result<()> {
        let mut f = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&tmp_path)?;
        f.set_permissions(Permissions::from_mode(0o644))?;
        f.write_all(body.as_bytes())?;
        f.flush()?;
        drop(f);
        fs::rename(&tmp_path, state_path)?;
        Ok(())
    })();
    if res.is_err() {
        let _ = fs::remove_file(&tmp_path);
    }
    res
}

fn is_executable_file(path: &Path) -> bool {
    match fs::metadata(path) {
        Ok(m) => m.is_file() && (m.permissions().mode() & 0o111) != 0,
        Err(_) => false,
    }
}

/// Run `/sbin/hotplug-call zte-pon` detached via double-fork.
/// Prepares all `CString` argv/envp buffers before `fork()`, closes inherited fds `>= 3`
/// (`close_range` on Linux, uncapped `sysconf(_SC_OPEN_MAX)` fallback otherwise),
/// redirects grandchild stdin/stdout/stderr to `/dev/null`, and resets `SIGPIPE` + signal mask.
fn run_hotplug(
    cfg: FttrEventConfig<'_>,
    action: &str,
    ifname: &str,
    mode: &str,
    olt_id: &str,
    auth_ok: bool,
) {
    if !cfg.hotplug_dir.exists() || !is_executable_file(cfg.hotplug_call) {
        return;
    }
    let Some(call_str) = cfg.hotplug_call.to_str() else {
        return;
    };
    let Ok(c_call) = CString::new(call_str) else {
        return;
    };
    let Ok(c_argv0) = CString::new("hotplug-call") else {
        return;
    };
    let Ok(c_subsys) = CString::new("zte-pon") else {
        return;
    };
    let Ok(c_devnull) = CString::new("/dev/null") else {
        return;
    };

    let mut env_cstrings: Vec<CString> = Vec::new();
    for (k, v) in std::env::vars_os() {
        let (Some(ks), Some(vs)) = (k.to_str(), v.to_str()) else {
            continue;
        };
        if matches!(
            ks,
            "ACTION" | "IFNAME" | "PON_MODE" | "OLT_EQUIPMENT_ID" | "AUTH_STATUS"
        ) {
            continue;
        }
        if let Ok(entry) = CString::new(format!("{ks}={vs}")) {
            env_cstrings.push(entry);
        }
    }
    for (k, v) in [
        ("ACTION", action),
        ("IFNAME", ifname),
        ("PON_MODE", mode),
        ("OLT_EQUIPMENT_ID", olt_id),
        ("AUTH_STATUS", if auth_ok { "1" } else { "0" }),
    ] {
        if let Ok(entry) = CString::new(format!("{k}={v}")) {
            env_cstrings.push(entry);
        }
    }

    let argv: [*const c_char; 3] = [c_argv0.as_ptr(), c_subsys.as_ptr(), std::ptr::null()];
    let mut envp: Vec<*const c_char> = env_cstrings.iter().map(|s| s.as_ptr()).collect();
    envp.push(std::ptr::null());

    let max_fd = compute_max_close_fd(unsafe { sysconf(SC_OPEN_MAX) });

    // SAFETY: Parent only waits on the immediate child; child forks again and executes only
    // async-signal-safe syscalls before execve/_exit without allocating heap memory.
    let pid = unsafe { fork() };
    if pid < 0 {
        return;
    }
    if pid == 0 {
        unsafe {
            let gpid = fork();
            if gpid < 0 {
                _exit(1);
            }
            if gpid > 0 {
                _exit(0);
            }
            close_inherited_fds(max_fd);
            let null_fd = open(c_devnull.as_ptr(), O_RDWR, 0);
            if null_fd >= 0 {
                let _ = dup2(null_fd, STDIN_FILENO);
                let _ = dup2(null_fd, STDOUT_FILENO);
                let _ = dup2(null_fd, STDERR_FILENO);
                if null_fd > STDERR_FILENO {
                    let _ = close(null_fd);
                }
            }
            let _ = signal(SIGPIPE, SIG_DFL);
            let mut none = SigSet::empty();
            let _ = sigemptyset(&mut none);
            let _ = sigprocmask(SIG_SETMASK, &none, std::ptr::null_mut());
            let _ = execve(c_call.as_ptr(), argv.as_ptr(), envp.as_ptr());
            _exit(127);
        }
    }
    loop {
        let rc = unsafe { waitpid(pid, std::ptr::null_mut::<c_int>() as *mut c_int, 0) };
        if rc >= 0 {
            break;
        }
        let err = std::io::Error::last_os_error().raw_os_error();
        if err != Some(EINTR) {
            break;
        }
    }
    let _ = (c_call, c_argv0, c_subsys, c_devnull, env_cstrings, envp, argv);
}

fn emit(
    cfg: FttrEventConfig<'_>,
    action: &str,
    ifname_raw: &str,
    mode_raw: &str,
    olt_id: &str,
    auth_ok: bool,
) -> bool {
    let (ifname, mode) = normalize_ifname_mode(ifname_raw, mode_raw);
    let ok = write_state_file(cfg.state_path, action, &ifname, &mode, olt_id, auth_ok).is_ok();
    run_hotplug(cfg, action, &ifname, &mode, olt_id, auth_ok);
    ok
}

impl FttrEventState {
    /// Daemon start: if a previous instance left `ACTION=fttr_ready` in the state file,
    /// turn it into `fttr_down` (state file + hotplug) naming the previous OLT.
    pub fn start_with_cfg(
        &mut self,
        ifname: &str,
        mode: &str,
        cfg: FttrEventConfig<'_>,
    ) -> FttrEvent {
        self.ready = false;
        self.auth_ok = false;
        self.olt_id.clear();
        self.state_file_dirty = false;

        let Ok(content) = fs::read_to_string(cfg.state_path) else {
            return FttrEvent::None;
        };
        let mut was_ready = false;
        let mut prev_olt_id = String::new();
        for line in content.lines() {
            let trimmed = line.trim_end_matches('\r');
            if trimmed == "ACTION=fttr_ready" {
                was_ready = true;
            } else if let Some(val) = trimmed.strip_prefix("OLT_EQUIPMENT_ID=") {
                prev_olt_id = sanitize_token(val, ZTE_FTTR_OLT_ID_MAX);
            }
        }
        if !was_ready {
            return FttrEvent::None;
        }
        if !emit(cfg, "fttr_down", ifname, mode, &prev_olt_id, false) {
            self.olt_id = prev_olt_id;
            self.state_file_dirty = true;
        }
        FttrEvent::Down
    }

    pub fn start(&mut self, ifname: &str, mode: &str) -> FttrEvent {
        self.start_with_cfg(ifname, mode, FttrEventConfig::default_paths())
    }

    /// Compare live state against the last reported event; emit state file + hotplug on transition.
    pub fn sync_with_cfg(
        &mut self,
        in_service: bool,
        olt_id_raw: &str,
        auth_status: i32,
        ifname: &str,
        mode: &str,
        cfg: FttrEventConfig<'_>,
    ) -> FttrEvent {
        let olt_id = sanitize_token(olt_id_raw, ZTE_FTTR_OLT_ID_MAX);
        // 1 = passed, negative = never reported by the OLT
        let auth_ok = auth_status == 1 || auth_status < 0;

        if in_service && !olt_id.is_empty() {
            if self.ready && self.auth_ok == auth_ok && self.olt_id == olt_id {
                if self.state_file_dirty {
                    let (ifn, md) = normalize_ifname_mode(ifname, mode);
                    if write_state_file(cfg.state_path, "fttr_ready", &ifn, &md, &self.olt_id, auth_ok)
                        .is_ok()
                    {
                        self.state_file_dirty = false;
                    }
                }
                return FttrEvent::None;
            }
            self.ready = true;
            self.auth_ok = auth_ok;
            self.olt_id = olt_id;
            self.state_file_dirty =
                !emit(cfg, "fttr_ready", ifname, mode, &self.olt_id, auth_ok);
            return FttrEvent::Ready;
        }
        if !self.ready {
            if self.state_file_dirty {
                let (ifn, md) = normalize_ifname_mode(ifname, mode);
                if write_state_file(cfg.state_path, "fttr_down", &ifn, &md, &self.olt_id, false)
                    .is_ok()
                {
                    self.olt_id.clear();
                    self.state_file_dirty = false;
                }
            }
            return FttrEvent::None;
        }
        // fttr_down names the OLT that went away
        let ok = emit(cfg, "fttr_down", ifname, mode, &self.olt_id, false);
        self.ready = false;
        self.auth_ok = false;
        if ok {
            self.olt_id.clear();
            self.state_file_dirty = false;
        } else {
            self.state_file_dirty = true;
        }
        FttrEvent::Down
    }

    pub fn sync(
        &mut self,
        in_service: bool,
        olt_id_raw: &str,
        auth_status: i32,
        ifname: &str,
        mode: &str,
    ) -> FttrEvent {
        self.sync_with_cfg(
            in_service,
            olt_id_raw,
            auth_status,
            ifname,
            mode,
            FttrEventConfig::default_paths(),
        )
    }

    /// Daemon stop: emit `fttr_down` only when `fttr_ready` was the last reported event.
    pub fn stop_with_cfg(
        &mut self,
        ifname: &str,
        mode: &str,
        cfg: FttrEventConfig<'_>,
    ) -> FttrEvent {
        self.sync_with_cfg(false, "", -1, ifname, mode, cfg)
    }

    pub fn stop(&mut self, ifname: &str, mode: &str) -> FttrEvent {
        self.stop_with_cfg(ifname, mode, FttrEventConfig::default_paths())
    }
}

#[cfg(test)]
pub(crate) fn test_check_max_close_fd() {
    assert_eq!(compute_max_close_fd(256), 256);
    assert_eq!(compute_max_close_fd(1024), 1024);
    assert_eq!(compute_max_close_fd(4096), 4096);
    assert_eq!(compute_max_close_fd(65_536), 65_536);
    assert_eq!(compute_max_close_fd(1_048_576), 1_048_576);
    assert_eq!(compute_max_close_fd(c_long::MAX), c_int::MAX);
    assert_eq!(compute_max_close_fd(-1), DEFAULT_CLOSE_FD);
    assert_eq!(compute_max_close_fd(0), DEFAULT_CLOSE_FD);
}

#[allow(dead_code)]
fn _keep_c_void(_p: *mut c_void) {}
