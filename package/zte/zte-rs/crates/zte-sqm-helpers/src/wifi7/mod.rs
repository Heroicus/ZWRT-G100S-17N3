// SPDX-License-Identifier: GPL-2.0-only
//! Wi-Fi 7 MLO controller (`zte-wifi7`): flock concurrency guard, JSON reply, and detached worker.

mod apply;
mod atomic_io;
pub mod engine;
#[cfg(test)]
#[path = "engine_tests.rs"]
mod engine_tests;
mod lowlat;
pub mod parsers;
mod plan;
mod probe;
mod state;

use std::ffi::CString;
use std::fs;
use std::io::{Read, Write};
use std::os::raw::c_int;
use std::os::unix::ffi::OsStrExt;
use std::sync::atomic::{AtomicU64, Ordering};
use zte_sys::json::JsonWriter;
use zte_sys::libc_ffi::{
    close, clock_gettime, flock, getpid, open, signal, timespec, CLOCK_REALTIME, LOCK_EX, LOCK_NB,
    LOCK_UN, O_CLOEXEC, O_CREAT, O_RDONLY, O_RDWR, O_WRONLY, SIGHUP, SIG_IGN,
};

use self::engine::{
    now_unix_sec, read_op_state, run_pending_zmesh_sync_once, write_op_state_atomic, MloState,
    OpState, Wifi7Context, INTERRUPTED_OP_MSG, OP_DEFAULT_DEADLINE_SECS, STATE_DIR,
};
use self::parsers::{parse_apply_options_json, sanitize_ssid_for_json, ApplyOptions};
use crate::common::{resolve_path, UmaskGuard};

extern "C" {
    fn fork() -> c_int;
    fn dup2(oldfd: c_int, newfd: c_int) -> c_int;
    fn isatty(fd: c_int) -> c_int;
    fn _exit(status: c_int) -> !;
}

static OP_SEQ: AtomicU64 = AtomicU64::new(0);
const MAX_STDIN_OPTS_BYTES: u64 = 4096;

pub fn render_reply_json(st: &MloState, err: &str) -> String {
    let ok = err.is_empty();
    let clean_ssid = sanitize_ssid_for_json(&st.ssid);
    let restore_mode = if st.restore_mode.is_empty() {
        "none"
    } else {
        st.restore_mode.as_str()
    };
    let op_phase = if st.op_phase.is_empty() {
        "idle"
    } else {
        st.op_phase.as_str()
    };
    let mut w = JsonWriter::with_capacity(768);
    w.begin_obj();
    w.kv_bool("ok", ok);
    w.kv_str("error", err);
    w.key_obj("mlo");
    w.kv_bool("supported", st.supported);
    w.kv_bool("configured", st.configured);
    w.kv_bool("managed", st.managed);
    w.kv_bool("legacy", st.legacy);
    w.kv_bool("active", st.active);
    w.kv_u64("links", st.links as u64);
    w.kv_bool("pending", st.pending);
    w.kv_str("ssid", &clean_ssid);
    w.kv_str("encryption", &st.encryption);
    w.kv_str("reason", &st.reason);
    w.kv_str("last_error", &st.last_error);
    w.kv_bool("can_enable", st.can_enable);
    w.kv_bool("can_disable", st.can_disable);
    w.key_arr("required_confirmations");
    for item in &st.required_confirmations {
        w.val_str(item);
    }
    w.end_arr();
    w.kv_bool("snapshot_available", st.snapshot_available);
    w.kv_bool("credentials_changed", st.credentials_changed);
    w.kv_str("restore_mode", restore_mode);
    w.kv_str("operation_id", &st.operation_id);
    w.kv_str("op_target", &st.op_target);
    w.kv_str("op_phase", op_phase);
    w.kv_str("op_result", &st.op_result);
    w.kv_u64("op_deadline_sec", st.op_deadline_sec);
    w.kv_str("warning", &st.warning);
    w.kv_str("primary_2g", &st.primary_2g);
    w.kv_str("primary_5g", &st.primary_5g);
    w.end_obj();
    w.end_obj();
    w.into_string()
}

fn print_reply(st: &MloState, err: &str) {
    let out = render_reply_json(st, err);
    let mut stdout = std::io::stdout().lock();
    let _ = writeln!(stdout, "{out}");
    let _ = stdout.flush();
}

/// Non-blocking lock probe that immediately unlocks and closes, so read-only
/// `status` queries never block or preempt a mutating `set-mlo`/`heal` lock.
fn probe_lock_busy(lock_path: &std::path::Path) -> bool {
    let Ok(c_lock) = CString::new(lock_path.as_os_str().as_bytes()) else {
        return false;
    };
    let fd = unsafe { open(c_lock.as_ptr(), O_RDONLY | O_CLOEXEC, 0) };
    if fd < 0 {
        return false;
    }
    let busy = unsafe { flock(fd, LOCK_EX | LOCK_NB) != 0 };
    if !busy {
        unsafe {
            let _ = flock(fd, LOCK_UN);
        }
    }
    unsafe {
        close(fd);
    }
    busy
}

fn next_operation_id(state_dir: &std::path::Path) -> String {
    let mut ts = timespec::default();
    unsafe {
        let _ = clock_gettime(CLOCK_REALTIME, &mut ts);
    }
    let ms = (ts.tv_sec.max(0) as u64)
        .saturating_mul(1000)
        .saturating_add((ts.tv_nsec.max(0) as u64) / 1_000_000);
    let pid = unsafe { getpid() } as u64;
    let seq = OP_SEQ.fetch_add(1, Ordering::Relaxed);
    let prev = read_op_state(state_dir)
        .map(|s| s.operation_id)
        .unwrap_or_default();
    let mut cand = format!("{ms}-{pid}-{seq}");
    let mut bump = 1u64;
    while cand == prev {
        cand = format!("{ms}-{pid}-{seq}-{bump}");
        bump += 1;
    }
    cand
}

fn record_operation_start(
    state_dir: &std::path::Path,
    op_id: &str,
    op_target: &str,
) -> std::io::Result<OpState> {
    let op = OpState {
        operation_id: op_id.to_string(),
        op_target: op_target.to_string(),
        op_phase: "pending".to_string(),
        op_result: String::new(),
        warning: String::new(),
        op_deadline_sec: now_unix_sec().saturating_add(OP_DEFAULT_DEADLINE_SECS),
    };
    write_op_state_atomic(state_dir, &op)?;
    Ok(op)
}

fn read_optional_stdin_options() -> Result<ApplyOptions, String> {
    if unsafe { isatty(0) } != 0 {
        return Ok(ApplyOptions::default());
    }
    let mut buf = Vec::new();
    let mut reader = std::io::stdin().lock().take(MAX_STDIN_OPTS_BYTES + 1);
    reader
        .read_to_end(&mut buf)
        .map_err(|_| "无法读取切换选项".to_string())?;
    if buf.len() as u64 > MAX_STDIN_OPTS_BYTES {
        return Err("切换选项数据过长".to_string());
    }
    let text = String::from_utf8(buf).map_err(|_| "切换选项必须是有效 UTF-8".to_string())?;
    parse_apply_options_json(&text)
}

fn repair_interrupted_op_state(state_dir: &std::path::Path, op: &mut OpState) {
    op.op_phase = "failed".to_string();
    op.op_result = INTERRUPTED_OP_MSG.to_string();
    op.op_deadline_sec = 0;
    if let Err(e) = write_op_state_atomic(state_dir, op) {
        op.op_result.push_str(&format!("（状态文件更新失败：{e}）"));
    }
}

fn load_op_state(state_dir: &std::path::Path, ctx: &mut Wifi7Context, lock_held: bool) {
    let mut op = read_op_state(state_dir).unwrap_or_else(|| OpState {
        op_phase: "idle".to_string(),
        ..OpState::default()
    });
    if op.op_phase == "pending" && !ctx.state.pending {
        if lock_held {
            repair_interrupted_op_state(state_dir, &mut op);
        } else {
            // Brief non-blocking lock probe prevents a read-only status call from
            // clobbering a worker that acquired the lock right after probe_lock_busy.
            let lock_path = state_dir.join("lock");
            let fd = CString::new(lock_path.as_os_str().as_bytes())
                .ok()
                .map(|c| unsafe { open(c.as_ptr(), O_RDONLY | O_CLOEXEC, 0) })
                .unwrap_or(-1);
            if fd >= 0 && unsafe { flock(fd, LOCK_EX | LOCK_NB) } != 0 {
                unsafe { close(fd) };
                ctx.state.pending = true;
                if let Some(rechecked) = read_op_state(state_dir) {
                    op = rechecked;
                }
            } else {
                if let Some(rechecked) = read_op_state(state_dir) {
                    op = rechecked;
                }
                if op.op_phase == "pending" {
                    repair_interrupted_op_state(state_dir, &mut op);
                }
                if fd >= 0 {
                    unsafe {
                        let _ = flock(fd, LOCK_UN);
                        close(fd);
                    }
                }
            }
        }
    }
    ctx.state.operation_id = op.operation_id;
    ctx.state.op_target = op.op_target;
    ctx.state.op_phase = if op.op_phase.is_empty() {
        "idle".to_string()
    } else {
        op.op_phase
    };
    ctx.state.op_result = op.op_result;
    ctx.state.op_deadline_sec = if ctx.state.op_phase == "pending" {
        op.op_deadline_sec
    } else {
        0
    };
    if !op.warning.is_empty() {
        ctx.state.warning = op.warning;
    }
    ctx.state.last_error = if ctx.state.op_phase == "failed" {
        ctx.state.op_result.clone()
    } else {
        String::new()
    };
}

/// Thread-safe, zero-fork Wi-Fi 7 MLO status JSON collector for `ferro-apid`.
///
/// Strictly avoids `UmaskGuard::set` (must never mutate process-global umask across
/// multithreaded `ferro-apid` workers). Performs a non-blocking `flock` probe on the
/// existing lock file without holding it, runs read-only `ctx.prepare()`, and loads `op.state`.
pub fn status_json() -> String {
    let mut ctx = Wifi7Context::new();
    let state_dir = resolve_path(STATE_DIR);
    if probe_lock_busy(&state_dir.join("lock")) {
        ctx.state.pending = true;
    }
    ctx.prepare();
    load_op_state(&state_dir, &mut ctx, false);
    render_reply_json(&ctx.state, "")
}

/// Execution strategy for `set-mlo` background work (`Fork` in production CLI, `Sync` in unit tests).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ApplyMode {
    Fork,
    Sync,
}

pub fn run(cli_args: &[String]) -> i32 {
    run_with_mode(cli_args, ApplyMode::Fork)
}

pub fn run_with_mode(cli_args: &[String], mode: ApplyMode) -> i32 {
    let cmd = cli_args.first().map(|s| s.as_str()).unwrap_or("");
    let arg = cli_args.get(1).map(|s| s.as_str()).unwrap_or("");
    let opts = if matches!((cmd, cli_args.len(), arg), ("set-mlo", 2, "0" | "1")) {
        match read_optional_stdin_options() {
            Ok(o) => o,
            Err(err) => {
                let st = MloState::default();
                print_reply(&st, &err);
                return 0;
            }
        }
    } else {
        ApplyOptions::default()
    };
    run_with_options(cli_args, mode, &opts)
}

pub fn run_with_options(cli_args: &[String], mode: ApplyMode, opts: &ApplyOptions) -> i32 {
    let _umask = UmaskGuard::set(0o077);
    let mut ctx = Wifi7Context::new();
    let cmd = cli_args.first().map(|s| s.as_str()).unwrap_or("");
    // Only the synchronous defaults hook uses the process exit status.
    let mut exit_code = i32::from(cmd == "migrate-lowlat");
    let state_dir = resolve_path(STATE_DIR);
    let arg = cli_args.get(1).map(|s| s.as_str()).unwrap_or("");

    // Read-only `status` must never create or hold the exclusive lock.
    if cmd == "status" && cli_args.len() == 1 {
        if probe_lock_busy(&state_dir.join("lock")) {
            ctx.state.pending = true;
        }
        ctx.prepare();
        load_op_state(&state_dir, &mut ctx, false);
        print_reply(&ctx.state, "");
        return exit_code;
    }

    if fs::create_dir_all(&state_dir).is_err() {
        print_reply(&ctx.state, "无法建立运行状态目录");
        return exit_code;
    }

    let lock_path = state_dir.join("lock");
    let Ok(c_lock) = CString::new(lock_path.as_os_str().as_bytes()) else {
        print_reply(&ctx.state, "无法建立运行状态目录");
        return exit_code;
    };
    let lock_fd = unsafe { open(c_lock.as_ptr(), O_WRONLY | O_CREAT | O_CLOEXEC, 0o600) };
    if lock_fd < 0 {
        print_reply(&ctx.state, "无法建立运行状态目录");
        return exit_code;
    }

    let locked = unsafe { flock(lock_fd, LOCK_EX | LOCK_NB) == 0 };
    if !locked {
        ctx.state.pending = true;
    }

    if locked
        && matches!(
            (cmd, cli_args.len(), arg),
            ("migrate-lowlat", 1, _) | ("heal", 1, _) | ("set-mlo", 2, "0" | "1")
        )
    {
        ctx.prepare_for_write_with_options(opts);
    } else {
        ctx.prepare_with_options(opts);
    }
    load_op_state(&state_dir, &mut ctx, locked);
    let mut run_deferred_sync = false;

    match (cmd, cli_args.len(), arg) {
        ("heal", 1, _) => {
            if ctx.state.pending {
                print_reply(&ctx.state, "已有无线操作正在处理");
                exit_code = 1;
            } else {
                match ctx.heal_mlo() {
                    Ok(_) => {
                        print_reply(&ctx.state, "");
                        exit_code = 0;
                    }
                    Err(err) => {
                        print_reply(&ctx.state, err);
                        exit_code = 1;
                    }
                }
            }
        }
        ("migrate-lowlat", 1, _) => match ctx.migrate_lowlat() {
            Ok(()) => {
                print_reply(&ctx.state, "");
                exit_code = 0;
            }
            Err(err) => print_reply(&ctx.state, err),
        },
        ("set-mlo", 2, "0") | ("set-mlo", 2, "1") => {
            let target: u8 = if arg == "1" { 1 } else { 0 };
            if ctx.state.pending {
                print_reply(&ctx.state, "已有无线操作正在处理");
            } else if target == 1 && ctx.state.legacy {
                let err = ctx.state.reason.clone();
                print_reply(&ctx.state, &err);
            } else if target == 1 && ctx.state.managed {
                if ctx.state.active {
                    print_reply(&ctx.state, "");
                } else {
                    let err = ctx.state.reason.clone();
                    print_reply(&ctx.state, &err);
                }
            } else if target == 1
                && (!ctx.state.can_enable || !ctx.state.required_confirmations.is_empty())
            {
                let err = ctx.state.reason.clone();
                print_reply(&ctx.state, &err);
            } else if target == 0 && !ctx.state.managed {
                print_reply(&ctx.state, "");
            } else if target == 0 && !ctx.state.can_disable {
                let err = ctx.state.reason.clone();
                print_reply(&ctx.state, &err);
            } else {
                let previous: u8 = if ctx.state.configured { 1 } else { 0 };
                let op_target = if target == 1 { "enable" } else { "disable" };
                let op_id = next_operation_id(&state_dir);
                let op = match record_operation_start(&state_dir, &op_id, op_target) {
                    Ok(o) => o,
                    Err(e) => {
                        let err = format!("无法写入切换任务状态，未启动切换任务：{e}");
                        ctx.state.op_phase = "failed".to_string();
                        ctx.state.op_result = err.clone();
                        ctx.state.op_deadline_sec = 0;
                        ctx.state.last_error = err.clone();
                        print_reply(&ctx.state, &err);
                        unsafe {
                            close(lock_fd);
                        }
                        return exit_code;
                    }
                };
                ctx.state.operation_id = op.operation_id;
                ctx.state.op_target = op.op_target;
                ctx.state.op_phase = op.op_phase;
                ctx.state.op_result.clear();
                ctx.state.op_deadline_sec = op.op_deadline_sec;
                ctx.state.warning.clear();
                ctx.state.pending = true;
                ctx.state.last_error.clear();

                match mode {
                    ApplyMode::Sync => {
                        print_reply(&ctx.state, "");
                        ctx.run_apply(target, previous);
                        run_deferred_sync = true;
                    }
                    ApplyMode::Fork => {
                        let _ = std::io::stdout().flush();
                        let pid = unsafe { fork() };
                        if pid < 0 {
                            ctx.state.pending = false;
                            let mut err = "无法启动无线切换任务".to_string();
                            let failed = OpState {
                                operation_id: ctx.state.operation_id.clone(),
                                op_target: ctx.state.op_target.clone(),
                                op_phase: "failed".to_string(),
                                op_result: err.clone(),
                                warning: String::new(),
                                op_deadline_sec: 0,
                            };
                            if let Err(e) = write_op_state_atomic(&state_dir, &failed) {
                                err.push_str(&format!("（状态文件写入失败：{e}）"));
                            }
                            ctx.state.op_phase = "failed".to_string();
                            ctx.state.op_result = err.clone();
                            ctx.state.op_deadline_sec = 0;
                            ctx.state.last_error = err.clone();
                            print_reply(&ctx.state, &err);
                        } else if pid == 0 {
                            // Detached child holds lock_fd until apply() + finish() complete.
                            unsafe {
                                signal(SIGHUP, SIG_IGN);
                                let devnull = b"/dev/null\0".as_ptr() as *const _;
                                let null_fd = open(devnull, O_RDWR, 0);
                                if null_fd >= 0 {
                                    let _ = dup2(null_fd, 0);
                                    let _ = dup2(null_fd, 1);
                                    let _ = dup2(null_fd, 2);
                                    if null_fd > 2 {
                                        close(null_fd);
                                    }
                                }
                            }
                            let res = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                                ctx.run_apply(target, previous);
                            }));
                            let child_rc = if res.is_err() {
                                let failed = OpState {
                                    operation_id: ctx.state.operation_id.clone(),
                                    op_target: ctx.state.op_target.clone(),
                                    op_phase: "failed".to_string(),
                                    op_result: INTERRUPTED_OP_MSG.to_string(),
                                    warning: String::new(),
                                    op_deadline_sec: 0,
                                };
                                let _ = write_op_state_atomic(&state_dir, &failed);
                                1
                            } else {
                                0
                            };
                            unsafe {
                                close(lock_fd);
                            }
                            run_pending_zmesh_sync_once();
                            unsafe {
                                _exit(child_rc);
                            }
                        } else {
                            // Parent prints immediate pending reply and closes its dup of lock_fd.
                            print_reply(&ctx.state, "");
                        }
                    }
                }
            }
        }
        _ => {
            print_reply(&ctx.state, "参数无效");
        }
    }

    unsafe {
        close(lock_fd);
    }
    if run_deferred_sync {
        run_pending_zmesh_sync_once();
    }
    exit_code
}

#[cfg(test)]
mod status_json_tests {
    use super::*;

    extern "C" {
        fn umask(mask: u32) -> u32;
    }

    #[test]
    fn wifi7_status_json_returns_valid_json_without_mutating_process_umask() {
        let before = unsafe {
            let cur = umask(0o022);
            umask(cur);
            cur
        };
        let out = status_json();
        let after = unsafe {
            let cur = umask(0o022);
            umask(cur);
            cur
        };
        assert_eq!(before, after, "wifi7::status_json must never alter process umask");
        assert!(out.starts_with("{\"ok\":true,"), "{out}");
        assert!(out.contains("\"mlo\":{"), "{out}");
        for field in [
            "\"supported\":",
            "\"configured\":",
            "\"managed\":",
            "\"legacy\":",
            "\"active\":",
            "\"links\":",
            "\"pending\":",
            "\"ssid\":",
            "\"reason\":",
            "\"last_error\":",
            "\"can_enable\":",
            "\"can_disable\":",
            "\"required_confirmations\":",
            "\"snapshot_available\":",
            "\"credentials_changed\":",
            "\"restore_mode\":",
            "\"operation_id\":",
            "\"op_target\":",
            "\"op_phase\":",
            "\"op_result\":",
            "\"op_deadline_sec\":",
            "\"warning\":",
            "\"primary_2g\":",
            "\"primary_5g\":",
        ] {
            assert!(out.contains(field), "missing {field} in {out}");
        }
        assert!(out.ends_with('}'), "{out}");
    }
}
