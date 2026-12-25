// SPDX-License-Identifier: GPL-2.0-only
//! Shared constants, locks, minimal JSON/UCI parsers, OS/process helpers,
//! secret redaction, and the Layer 1 -> Layer 2 `AppDetailReply` DTO.

use std::collections::BTreeSet;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::net::IpAddr;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::{Mutex, MutexGuard};
use std::thread;
use std::time::{Duration, Instant};

use zte_sys::libc_ffi::{kill as libc_kill, SIGTERM};

use crate::infra::sys::{scan_all_proc_pids_for_names, setsid_current};
pub(super) use crate::infra::sys::{has_control_chars, scan_proc_for_names, write_atomic_0600};
pub(super) use crate::infra::uci::{is_uci_truthy as is_truthy, UciDoc};
pub(super) use crate::snapshot::resolve_in_sysroot as resolve_path;

const MAX_LOG_LINES: usize = 60;
const MAX_DEDICATED_LOG_BYTES: u64 = 256 * 1024;
pub(super) const DEFAULT_LUCKY_PORT: u16 = 16601;
const SIGKILL: i32 = 9;
const STOP_WAIT_MAX_MS: u64 = 1500;
pub(super) const TPROXY_SELF_MARK: &str = "0xff";
pub(super) const PROXY_ENGINES: [&str; 3] = ["sing-box", "xray-core", "mihomo"];

/// Guards only brief local config file load/save sections — NEVER held across blocking CLI commands!
static APP_STORE_LOCK: Mutex<()> = Mutex::new(());
/// Serializes live transparent proxy start/stop/tproxy switching without blocking other apps or GETs.
static PROXY_CTL_LOCK: Mutex<()> = Mutex::new(());

/// Combined in-process mutex + cross-process `flock(2)` guard for [`ferro_common::locks::FERRO_PROXY_CTL_LOCK`].
/// Drop order guarantees the cross-process flock is released before the in-process mutex.
pub(crate) struct ProxyCtlLockGuard {
    _flock: Option<ferro_common::flock::FileLock>,
    _mutex: MutexGuard<'static, ()>,
}

pub(super) fn lock_store() -> MutexGuard<'static, ()> {
    APP_STORE_LOCK.lock().unwrap_or_else(|e| e.into_inner())
}

pub(super) fn lock_proxy_ctl() -> ProxyCtlLockGuard {
    let mutex = PROXY_CTL_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    // Best-effort cross-process lock: always active as root on OpenWrt (/var/lock/ferro-proxy-ctl.lock);
    // gracefully degrades to in-process mutex on unprivileged macOS/Linux host unit tests where /var/lock is read-only.
    let flock = ferro_common::locks::acquire(ferro_common::locks::FERRO_PROXY_CTL_LOCK).ok();
    ProxyCtlLockGuard {
        _flock: flock,
        _mutex: mutex,
    }
}

pub(crate) fn lock_proxy_ctl_under(sysroot: Option<&Path>) -> ProxyCtlLockGuard {
    let mutex = PROXY_CTL_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let flock = match sysroot {
        Some(root) => {
            ferro_common::locks::acquire_under(root, ferro_common::locks::FERRO_PROXY_CTL_LOCK).ok()
        }
        None => ferro_common::locks::acquire(ferro_common::locks::FERRO_PROXY_CTL_LOCK).ok(),
    };
    ProxyCtlLockGuard {
        _flock: flock,
        _mutex: mutex,
    }
}


/// Layer 1 -> Layer 2 action completion descriptor (keeps module graph strictly acyclic).
pub(super) struct AppDetailReply {
    pub(super) action: String,
    pub(super) applied_live: bool,
    pub(super) message: String,
    /// `true` preserves live-path behavior in `proxy.rs` (`sysroot = None`).
    pub(super) use_live_sysroot: bool,
    /// Tailscale AuthURL fallback.
    pub(super) tailscale_login_url_fallback: Option<String>,
    /// Mihomo version override.
    pub(super) version: Option<String>,
}

// ---------------------------------------------------------------------------
// Minimal zero-dependency RFC 8259 JSON parser (bounded depth)
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, PartialEq)]
pub(super) enum JVal {
    Null,
    Bool(bool),
    Num(f64),
    Uint(u64),
    Str(String),
    Arr(Vec<JVal>),
    Obj(Vec<(String, JVal)>),
}

impl JVal {
    pub(super) fn get(&self, key: &str) -> Option<&JVal> {
        let JVal::Obj(entries) = self else {
            return None;
        };
        entries.iter().rev().find(|(k, _)| k == key).map(|(_, v)| v)
    }

    pub(super) fn has_key(&self, key: &str) -> bool {
        self.get(key).is_some()
    }

    pub(super) fn as_str(&self) -> Option<&str> {
        match self {
            JVal::Str(s) => Some(s.as_str()),
            _ => None,
        }
    }

    pub(super) fn as_bool_flex(&self) -> Option<bool> {
        match self {
            JVal::Bool(b) => Some(*b),
            JVal::Uint(n) => Some(*n != 0),
            JVal::Num(f) => Some(*f != 0.0),
            JVal::Str(s) => match s.trim().to_ascii_lowercase().as_str() {
                "1" | "true" | "yes" | "on" => Some(true),
                "0" | "false" | "no" | "off" => Some(false),
                _ => None,
            },
            _ => None,
        }
    }

    pub(super) fn as_u64_flex(&self) -> Option<u64> {
        match self {
            JVal::Uint(n) => Some(*n),
            JVal::Num(f) if *f >= 0.0 && f.is_finite() => Some(*f as u64),
            JVal::Str(s) => s.trim().parse::<u64>().ok(),
            _ => None,
        }
    }

    pub(super) fn as_arr(&self) -> Option<&[JVal]> {
        match self {
            JVal::Arr(v) => Some(v.as_slice()),
            _ => None,
        }
    }

    pub(super) fn as_obj(&self) -> Option<&[(String, JVal)]> {
        match self {
            JVal::Obj(v) => Some(v.as_slice()),
            _ => None,
        }
    }
}

pub(super) struct JsonParser<'a> {
    bytes: &'a [u8],
    pos: usize,
    depth: usize,
}

impl<'a> JsonParser<'a> {
    pub(super) fn parse(input: &'a str) -> Option<JVal> {
        let mut p = Self {
            bytes: input.as_bytes(),
            pos: 0,
            depth: 0,
        };
        let val = p.parse_val()?;
        p.skip_ws();
        if p.pos == p.bytes.len() {
            Some(val)
        } else {
            None
        }
    }

    fn skip_ws(&mut self) {
        while self.pos < self.bytes.len()
            && matches!(self.bytes[self.pos], b' ' | b'\t' | b'\r' | b'\n')
        {
            self.pos += 1;
        }
    }

    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    fn parse_val(&mut self) -> Option<JVal> {
        if self.depth > 32 {
            return None;
        }
        self.skip_ws();
        match self.peek()? {
            b'{' => self.parse_obj(),
            b'[' => self.parse_arr(),
            b'"' => self.parse_str().map(JVal::Str),
            b't' => {
                if self.bytes[self.pos..].starts_with(b"true") {
                    self.pos += 4;
                    Some(JVal::Bool(true))
                } else {
                    None
                }
            }
            b'f' => {
                if self.bytes[self.pos..].starts_with(b"false") {
                    self.pos += 5;
                    Some(JVal::Bool(false))
                } else {
                    None
                }
            }
            b'n' => {
                if self.bytes[self.pos..].starts_with(b"null") {
                    self.pos += 4;
                    Some(JVal::Null)
                } else {
                    None
                }
            }
            b'-' | b'0'..=b'9' => self.parse_num(),
            _ => None,
        }
    }

    fn parse_obj(&mut self) -> Option<JVal> {
        self.pos += 1;
        self.depth += 1;
        let mut entries = Vec::new();
        self.skip_ws();
        if self.peek() == Some(b'}') {
            self.pos += 1;
            self.depth -= 1;
            return Some(JVal::Obj(entries));
        }
        loop {
            self.skip_ws();
            if self.peek() != Some(b'"') {
                return None;
            }
            let key = self.parse_str()?;
            self.skip_ws();
            if self.peek() != Some(b':') {
                return None;
            }
            self.pos += 1;
            let val = self.parse_val()?;
            entries.push((key, val));
            self.skip_ws();
            match self.peek() {
                Some(b',') => self.pos += 1,
                Some(b'}') => {
                    self.pos += 1;
                    self.depth -= 1;
                    return Some(JVal::Obj(entries));
                }
                _ => return None,
            }
        }
    }

    fn parse_arr(&mut self) -> Option<JVal> {
        self.pos += 1;
        self.depth += 1;
        let mut items = Vec::new();
        self.skip_ws();
        if self.peek() == Some(b']') {
            self.pos += 1;
            self.depth -= 1;
            return Some(JVal::Arr(items));
        }
        loop {
            let val = self.parse_val()?;
            items.push(val);
            self.skip_ws();
            match self.peek() {
                Some(b',') => self.pos += 1,
                Some(b']') => {
                    self.pos += 1;
                    self.depth -= 1;
                    return Some(JVal::Arr(items));
                }
                _ => return None,
            }
        }
    }

    fn parse_hex4(&mut self) -> Option<u16> {
        if self.pos + 4 > self.bytes.len() {
            return None;
        }
        let s = std::str::from_utf8(&self.bytes[self.pos..self.pos + 4]).ok()?;
        let v = u16::from_str_radix(s, 16).ok()?;
        self.pos += 4;
        Some(v)
    }

    fn parse_str(&mut self) -> Option<String> {
        if self.peek() != Some(b'"') {
            return None;
        }
        self.pos += 1;
        let mut out = String::new();
        while self.pos < self.bytes.len() {
            let b = self.bytes[self.pos];
            if b == b'"' {
                self.pos += 1;
                return Some(out);
            }
            if b == b'\\' {
                self.pos += 1;
                if self.pos >= self.bytes.len() {
                    return None;
                }
                let esc = self.bytes[self.pos];
                self.pos += 1;
                match esc {
                    b'"' => out.push('"'),
                    b'\\' => out.push('\\'),
                    b'/' => out.push('/'),
                    b'b' => out.push('\x08'),
                    b'f' => out.push('\x0c'),
                    b'n' => out.push('\n'),
                    b'r' => out.push('\r'),
                    b't' => out.push('\t'),
                    b'u' => {
                        let code = self.parse_hex4()?;
                        if (0xD800..=0xDBFF).contains(&code)
                            && self.pos + 2 <= self.bytes.len()
                            && &self.bytes[self.pos..self.pos + 2] == b"\\u"
                        {
                            self.pos += 2;
                            let low = self.parse_hex4()?;
                            if (0xDC00..=0xDFFF).contains(&low) {
                                let cp = 0x10000
                                    + (((code as u32 - 0xD800) << 10) | (low as u32 - 0xDC00));
                                if let Some(ch) = char::from_u32(cp) {
                                    out.push(ch);
                                }
                            }
                        } else if let Some(ch) = char::from_u32(code as u32) {
                            out.push(ch);
                        }
                    }
                    _ => return None,
                }
            } else if b < 0x20 {
                return None;
            } else {
                let s = std::str::from_utf8(&self.bytes[self.pos..]).ok()?;
                let ch = s.chars().next()?;
                out.push(ch);
                self.pos += ch.len_utf8();
            }
        }
        None
    }

    fn parse_num(&mut self) -> Option<JVal> {
        let start = self.pos;
        if self.peek() == Some(b'-') {
            self.pos += 1;
        }
        let mut has_digit = false;
        while let Some(b'0'..=b'9') = self.peek() {
            has_digit = true;
            self.pos += 1;
        }
        if !has_digit {
            return None;
        }
        let mut is_float = false;
        if self.peek() == Some(b'.') {
            is_float = true;
            self.pos += 1;
            while let Some(b'0'..=b'9') = self.peek() {
                self.pos += 1;
            }
        }
        if matches!(self.peek(), Some(b'e' | b'E')) {
            is_float = true;
            self.pos += 1;
            if matches!(self.peek(), Some(b'+' | b'-')) {
                self.pos += 1;
            }
            while let Some(b'0'..=b'9') = self.peek() {
                self.pos += 1;
            }
        }
        let slice = std::str::from_utf8(&self.bytes[start..self.pos]).ok()?;
        if !is_float && !slice.starts_with('-') {
            if let Ok(u) = slice.parse::<u64>() {
                return Some(JVal::Uint(u));
            }
        }
        slice.parse::<f64>().ok().map(JVal::Num)
    }
}

// ---------------------------------------------------------------------------
// Shared OS, process, validation, and secret-redaction helpers
// ---------------------------------------------------------------------------

pub(super) fn run_capture_clean(bin: &str, args: &[&str]) -> Option<String> {
    let (code, stdout, _) = crate::live_hw::run_cmd_capture_timeout(bin, args, 5_000).ok()?;
    if code != 0 {
        return None;
    }
    Some(stdout)
}

pub(super) fn run_clean_status_timeout(bin: &str, args: &[&str], timeout_ms: u64) -> Result<(), String> {
    let (code, _, stderr) = crate::live_hw::run_cmd_capture_timeout(bin, args, timeout_ms)
        .map_err(|e| format!("failed executing {bin}: {e}"))?;
    if code == 0 {
        Ok(())
    } else {
        let first = stderr.lines().next().unwrap_or("").trim();
        if first.is_empty() {
            Err(format!("{bin} exited with status {code}"))
        } else {
            Err(format!("{bin} failed: {first}"))
        }
    }
}

pub(super) fn run_clean_status(bin: &str, args: &[&str]) -> Result<(), String> {
    run_clean_status_timeout(bin, args, 15_000)
}

pub(super) fn run_nft_stdin(script: &str) -> Result<(), String> {
    let mut child = Command::new("nft")
        .args(["-f", "-"])
        .env_remove("LD_PRELOAD")
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| format!("failed spawning nft: {e}"))?;
    if let Some(mut stdin) = child.stdin.take() {
        stdin
            .write_all(script.as_bytes())
            .map_err(|e| format!("failed writing nft ruleset: {e}"))?;
    }
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        match child.try_wait() {
            Ok(Some(_)) => break,
            Ok(None) => {
                if Instant::now() >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    return Err("nft apply timed out after 10s".to_string());
                }
                thread::sleep(Duration::from_millis(15));
            }
            Err(e) => return Err(format!("failed waiting on nft: {e}")),
        }
    }
    let out = child
        .wait_with_output()
        .map_err(|e| format!("failed collecting nft output: {e}"))?;
    if out.status.success() {
        Ok(())
    } else {
        let stderr = String::from_utf8_lossy(&out.stderr);
        Err(format!("nft apply failed: {}", stderr.trim()))
    }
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
        l.starts_with("State:")
            && matches!(
                l["State:".len()..].trim_start().as_bytes().first(),
                Some(b'Z' | b'X' | b'x')
            )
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

pub(super) fn any_path_exists(sysroot: Option<&Path>, paths: &[&str]) -> bool {
    paths.iter().any(|p| resolve_path(sysroot, p).exists())
}

pub(super) fn first_existing_path(sysroot: Option<&Path>, paths: &[&str]) -> Option<String> {
    paths
        .iter()
        .find(|p| resolve_path(sysroot, p).exists())
        .map(|s| (*s).to_string())
}

pub(super) fn is_valid_host_or_ip(s: &str) -> bool {
    if s.is_empty() || s.len() > 128 || has_control_chars(s) || s.starts_with('-') {
        return false;
    }
    if s.parse::<IpAddr>().is_ok() {
        return true;
    }
    s.bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_'))
}

pub(super) fn is_valid_hostname(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 63
        && !s.starts_with('-')
        && !s.ends_with('-')
        && s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
}

pub(super) fn is_valid_cidr(s: &str) -> bool {
    let Some((ip_s, pfx_s)) = s.split_once('/') else {
        return false;
    };
    let Ok(ip) = ip_s.parse::<IpAddr>() else {
        return false;
    };
    let Ok(pfx) = pfx_s.parse::<u8>() else {
        return false;
    };
    match ip {
        IpAddr::V4(_) => pfx <= 32,
        IpAddr::V6(_) => pfx <= 128,
    }
}

pub(super) fn is_valid_zerotier_nwid(s: &str) -> bool {
    s.len() == 16 && s.bytes().all(|b| b.is_ascii_hexdigit())
}

pub(super) fn is_valid_proxy_name(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 64
        && !s.starts_with('-')
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

pub(super) fn is_valid_domain(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 253
        && !s.starts_with('-')
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'*'))
}

/// Redact configured secrets and sensitive CLI/KV patterns from a log line.
pub fn sanitize_app_log_line(line: &str, secrets: &[&str]) -> String {
    let mut s = line.to_string();
    for secret in secrets {
        if !secret.is_empty() {
            s = s.replace(secret, "[REDACTED]");
        }
    }
    let mut out_tokens: Vec<String> = Vec::new();
    let mut redact_next = false;
    for tok in s.split_ascii_whitespace() {
        if redact_next {
            out_tokens.push("[REDACTED]".to_string());
            redact_next = false;
            continue;
        }
        if matches!(tok, "--authkey" | "--token" | "--rpc-secret" | "-u") {
            out_tokens.push(tok.to_string());
            redact_next = true;
            continue;
        }
        if tok.starts_with("tskey-") {
            out_tokens.push("[REDACTED]".to_string());
            continue;
        }
        let lower = tok.to_ascii_lowercase();
        let mut redacted = None;
        for prefix in [
            "--authkey=",
            "authkey=",
            "auth_key=",
            "--token=",
            "token=",
            "rpc_secret=",
            "rpc-secret=",
            "password=",
            "feat_password=",
            "pass=",
            "secret=",
            "uuid=",
            "sub_url=",
        ] {
            if lower.starts_with(prefix) {
                redacted = Some(format!("{}[REDACTED]", &tok[..prefix.len()]));
                break;
            }
        }
        if redacted.is_none()
            && (lower.starts_with("http://") || lower.starts_with("https://"))
            && tok.contains('?')
            && [
                "token=",
                "secret=",
                "key=",
                "auth=",
                "password=",
                "uuid=",
                "sub=",
            ]
            .iter()
            .any(|k| lower.contains(k))
        {
            let preview = redact_sub_url(tok);
            if !preview.is_empty() {
                redacted = Some(preview);
            }
        }
        out_tokens.push(redacted.unwrap_or_else(|| tok.to_string()));
    }
    out_tokens.join(" ")
}

pub(super) fn collect_app_logs(
    sysroot: Option<&Path>,
    app: &str,
    keywords: &[&str],
    secrets: &[&str],
) -> Vec<String> {
    let sys_log = if let Some(root) = sysroot {
        fs::read_to_string(root.join(format!("var/log/{app}.log")))
            .or_else(|_| fs::read_to_string(root.join(format!("tmp/{app}.log"))))
            .unwrap_or_default()
    } else {
        run_capture_clean("logread", &[]).unwrap_or_default()
    };

    let mut matched: Vec<String> = sys_log
        .lines()
        .filter(|line| {
            if line.trim().is_empty() {
                return false;
            }
            let lower = line.to_ascii_lowercase();
            keywords.iter().any(|kw| lower.contains(kw))
        })
        .map(|l| sanitize_app_log_line(l, secrets))
        .collect();

    // Read dedicated proxy/plugin log directly WITHOUT keyword-filtering so stack traces,
    // config syntax errors, and multi-line diagnostics are ALWAYS preserved verbatim (sanitized).
    let dedicated_log = resolve_path(sysroot, &format!("/tmp/ferro-proxy-{app}.log"));
    if let Ok(ded_raw) = fs::read_to_string(&dedicated_log) {
        for line in ded_raw.lines() {
            if !line.trim().is_empty() {
                matched.push(sanitize_app_log_line(line, secrets));
            }
        }
    }

    let start = matched.len().saturating_sub(MAX_LOG_LINES);
    matched[start..].to_vec()
}

pub(super) fn canonical_app_id(raw: &str) -> Option<&'static str> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "tailscale" => Some("tailscale"),
        "zerotier" => Some("zerotier"),
        "frpc" => Some("frpc"),
        "aria2" => Some("aria2"),
        "sing-box" => Some("sing-box"),
        "xray-core" | "xray" => Some("xray-core"),
        "mihomo" => Some("mihomo"),
        "lucky" => Some("lucky"),
        "ddnsto" => Some("ddnsto"),
        "prplmesh" | "prplmesh-helper" => Some("prplmesh"),
        "ipsec-gw" | "ferro-ipsec-gw" => Some("ipsec-gw"),
        _ => None,
    }
}

fn pid_is_alive_non_zombie(pid: u32) -> bool {
    if pid <= 1 || pid > i32::MAX as u32 {
        return false;
    }
    let proc_dir = PathBuf::from(format!("/proc/{pid}"));
    if Path::new("/proc").is_dir() {
        return proc_dir.exists() && !proc_entry_is_zombie(&proc_dir);
    }
    unsafe { libc_kill(pid as i32, 0) == 0 }
}

pub(super) fn stop_by_pidfile_or_proc(pidfile: &str, proc_names: &[&str]) {
    let mut targets: BTreeSet<u32> = BTreeSet::new();
    if let Ok(raw) = fs::read_to_string(pidfile) {
        if let Ok(pid) = raw.trim().parse::<u32>() {
            if pid > 1 && pid <= i32::MAX as u32 {
                targets.insert(pid);
            }
        }
    }
    for pid in scan_all_proc_pids_for_names(Path::new("/proc"), proc_names) {
        if pid > 1 && pid <= i32::MAX as u32 {
            targets.insert(pid);
        }
    }

    if !targets.is_empty() {
        for &pid in &targets {
            unsafe {
                libc_kill(pid as i32, SIGTERM);
            }
        }
        // Wait up to 1.5s for clean exit so immediate restart never hits EADDRINUSE.
        let deadline = Instant::now() + Duration::from_millis(STOP_WAIT_MAX_MS);
        while Instant::now() < deadline {
            let any_target_alive = targets.iter().any(|&p| pid_is_alive_non_zombie(p));
            let any_named_alive = scan_proc_for_names(Path::new("/proc"), proc_names).is_some();
            if !any_target_alive && !any_named_alive {
                break;
            }
            thread::sleep(Duration::from_millis(50));
        }

        // Escalate to SIGKILL for stubborn processes that ignored SIGTERM.
        let mut stubborn: BTreeSet<u32> = targets
            .into_iter()
            .filter(|&p| pid_is_alive_non_zombie(p))
            .collect();
        for pid in scan_all_proc_pids_for_names(Path::new("/proc"), proc_names) {
            if pid > 1 && pid <= i32::MAX as u32 {
                stubborn.insert(pid);
            }
        }
        if !stubborn.is_empty() {
            for &pid in &stubborn {
                unsafe {
                    libc_kill(pid as i32, SIGKILL);
                }
            }
            let kill_deadline = Instant::now() + Duration::from_millis(300);
            while Instant::now() < kill_deadline {
                if !stubborn.iter().any(|&p| pid_is_alive_non_zombie(p))
                    && scan_proc_for_names(Path::new("/proc"), proc_names).is_none()
                {
                    break;
                }
                thread::sleep(Duration::from_millis(30));
            }
        }
    }
    let _ = fs::remove_file(pidfile);
}

pub(super) fn spawn_detached_logged(
    bin: &str,
    args: &[&str],
    log_path: &str,
    pid_path: &str,
) -> Result<u32, String> {
    if let Ok(meta) = fs::metadata(log_path) {
        if meta.len() > MAX_DEDICATED_LOG_BYTES {
            let _ = fs::write(log_path, "");
        }
    }
    let log_file = OpenOptions::new()
        .create(true)
        .append(true)
        .open(log_path)
        .map_err(|e| format!("failed opening log file {log_path}: {e}"))?;
    let log_err = log_file
        .try_clone()
        .map_err(|e| format!("failed cloning log handle: {e}"))?;
    let mut cmd = Command::new(bin);
    cmd.args(args)
        .env_remove("LD_PRELOAD")
        .stdin(Stdio::null())
        .stdout(Stdio::from(log_file))
        .stderr(Stdio::from(log_err));
    // Detach child into its own session so it survives terminal/signal groups cleanly.
    unsafe {
        cmd.pre_exec(|| {
            setsid_current();
            Ok(())
        });
    }
    let mut child = cmd
        .spawn()
        .map_err(|e| format!("failed launching {bin}: {e}"))?;
    let pid = child.id();
    let _ = write_atomic_0600(Path::new(pid_path), &format!("{pid}\n"));
    // Dedicated lightweight reaper thread prevents exited daemons from becoming `<defunct>` zombies.
    let _ = thread::Builder::new()
        .name("ferro-app-reap".to_string())
        .stack_size(128 * 1024)
        .spawn(move || {
            let _ = child.wait();
        });
    Ok(pid)
}


pub(super) fn split_url_scheme_authority(url: &str) -> Option<(&str, &str, &str)> {
    let (scheme, rest) = if url.len() >= 8 && url[..8].eq_ignore_ascii_case("https://") {
        ("https", &url[8..])
    } else if url.len() >= 7 && url[..7].eq_ignore_ascii_case("http://") {
        ("http", &url[7..])
    } else {
        return None;
    };
    let auth_end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let authority = &rest[..auth_end];
    let tail = &rest[auth_end..];
    if authority.is_empty() {
        return None;
    }
    Some((scheme, authority, tail))
}

pub(super) fn redact_sub_url(url: &str) -> String {
    let Some((scheme, authority, _)) = split_url_scheme_authority(url) else {
        return String::new();
    };
    let clean_auth = authority.rsplit('@').next().unwrap_or(authority);
    if clean_auth.is_empty() {
        return String::new();
    }
    format!("{scheme}://{clean_auth}/***")
}

#[cfg(test)]
pub(super) fn make_get(query: &str) -> crate::http::HttpRequest {
    crate::http::HttpRequest {
        method: "GET".to_string(),
        target: format!("/api/system/app-config?{query}"),
        path: "/api/system/app-config".to_string(),
        query: query.to_string(),
        headers: std::collections::BTreeMap::new(),
        body: Vec::new(),
    }
}

#[cfg(test)]
pub(super) fn make_post(body: &str) -> crate::http::HttpRequest {
    crate::http::HttpRequest {
        method: "POST".to_string(),
        target: "/api/system/app-config".to_string(),
        path: "/api/system/app-config".to_string(),
        query: String::new(),
        headers: std::collections::BTreeMap::new(),
        body: body.as_bytes().to_vec(),
    }
}

#[cfg(test)]
pub(super) fn make_sysroot(tag: &str) -> PathBuf {
    let dir = PathBuf::from(format!("/tmp/ferro_appstore_{}_{}", std::process::id(), tag));
    let _ = fs::remove_dir_all(&dir);
    for sub in [
        "usr/bin",
        "usr/sbin",
        "etc/config",
        "etc/frp",
        "etc/ferro",
        "etc/sing-box",
        "etc/xray",
        "etc/mihomo",
        "etc/ipsec-gw",
        "proc",
        "tmp",
        "var/log",
    ] {
        fs::create_dir_all(dir.join(sub)).unwrap();
    }
    dir
}
