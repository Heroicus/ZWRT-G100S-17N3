// SPDX-License-Identifier: GPL-2.0-only
//! Pure-Rust DDNSTO remote-control backend (`GET/POST /api/security/ddnsto`,
//! `GET /api/security/ddnsto/logs`).
//!
//! Security & architecture invariants:
//! - Strictly headless (talks directly to `/etc/config/ddnsto`, `/usr/sbin/ddnstod`,
//!   `/etc/init.d/ddnsto`, `/proc`, and `logread` — zero LuCI dependency).
//! - NEVER echoes plaintext `token` or `feat_password` in GET/POST responses or logs;
//!   sanitizes `logread` lines against both flag/KV patterns and configured secrets.
//! - Caches `/usr/sbin/ddnstod -x <index> -w` and `-v` for 30s to avoid hot-path forks.
//! - Strips `LD_PRELOAD` before spawning any OpenWrt init/CLI child process.
//! - Supports full `sysroot` isolation for deterministic offline unit tests.

use std::fs::{self, OpenOptions};
use std::io::Write;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::Mutex;
use std::thread;
use std::time::{Duration, Instant};

use zte_sys::json::JsonWriter;

use crate::crypto::random_hex_token;
use crate::http::{
    extract_json_bool, extract_json_string, extract_json_u64, HttpRequest, HttpResponse,
};
use crate::snapshot::BoardCapabilities;

const DEFAULT_FEAT_PORT: u16 = 3033;
const MAX_INDEX: u64 = 99;
const MAX_LOG_LINES: usize = 60;
const PROBE_CACHE_TTL_SECS: u64 = 30;

static DDNSTO_LOCK: Mutex<()> = Mutex::new(());

#[derive(Default)]
struct ProbeCache {
    index: u32,
    device_id: String,
    version: String,
    fetched_at: Option<Instant>,
}

static PROBE_CACHE: Mutex<ProbeCache> = Mutex::new(ProbeCache {
    index: 0,
    device_id: String::new(),
    version: String::new(),
    fetched_at: None,
});

#[derive(Clone, Debug)]
enum UciEntry {
    Option {
        key: String,
        val: String,
        raw: Option<String>,
    },
    Raw(String),
}

#[derive(Clone, Debug)]
struct UciSection {
    header_raw: String,
    stype: String,
    entries: Vec<UciEntry>,
}

#[derive(Clone, Debug, Default)]
struct UciDoc {
    preamble: Vec<String>,
    sections: Vec<UciSection>,
}

fn format_uci_value(val: &str) -> String {
    let mut out = String::with_capacity(val.len() + 2);
    out.push('\'');
    for ch in val.chars() {
        if ch == '\'' {
            out.push_str("'\\''");
        } else {
            out.push(ch);
        }
    }
    out.push('\'');
    out
}

fn parse_uci_token(input: &str) -> Option<(String, &str)> {
    let s = input.trim_start();
    if s.is_empty() || s.starts_with('#') {
        return None;
    }
    let bytes = s.as_bytes();
    let mut i = 0usize;
    let mut out = String::new();
    while i < bytes.len() {
        match bytes[i] {
            b'\'' => {
                i += 1;
                while i < bytes.len() && bytes[i] != b'\'' {
                    let ch = s[i..].chars().next().unwrap();
                    out.push(ch);
                    i += ch.len_utf8();
                }
                if i < bytes.len() && bytes[i] == b'\'' {
                    i += 1;
                }
            }
            b'"' => {
                i += 1;
                while i < bytes.len() && bytes[i] != b'"' {
                    if bytes[i] == b'\\' && i + 1 < bytes.len() {
                        i += 1;
                    }
                    let ch = s[i..].chars().next().unwrap();
                    out.push(ch);
                    i += ch.len_utf8();
                }
                if i < bytes.len() && bytes[i] == b'"' {
                    i += 1;
                }
            }
            b'\\' if i + 1 < bytes.len() => {
                i += 1;
                let ch = s[i..].chars().next().unwrap();
                out.push(ch);
                i += ch.len_utf8();
            }
            b' ' | b'\t' | b'\r' | b'\n' => break,
            _ => {
                let ch = s[i..].chars().next().unwrap();
                out.push(ch);
                i += ch.len_utf8();
            }
        }
    }
    Some((out, &s[i..]))
}

impl UciSection {
    fn get_option(&self, key: &str) -> Option<&str> {
        let mut found = None;
        for e in &self.entries {
            if let UciEntry::Option { key: k, val, .. } = e {
                if k == key {
                    found = Some(val.as_str());
                }
            }
        }
        found
    }

    fn set_option(&mut self, key: &str, val: &str) {
        for e in &mut self.entries {
            if let UciEntry::Option {
                key: k,
                val: v,
                raw,
            } = e
            {
                if k == key {
                    *v = val.to_string();
                    *raw = None;
                    return;
                }
            }
        }
        let insert_idx = self
            .entries
            .iter()
            .rposition(|e| !matches!(e, UciEntry::Raw(r) if r.trim().is_empty()))
            .map(|i| i + 1)
            .unwrap_or(self.entries.len());
        self.entries.insert(
            insert_idx,
            UciEntry::Option {
                key: key.to_string(),
                val: val.to_string(),
                raw: None,
            },
        );
    }

    fn delete_option(&mut self, key: &str) {
        self.entries
            .retain(|e| !matches!(e, UciEntry::Option { key: k, .. } if k == key));
    }
}

impl UciDoc {
    fn parse(text: &str) -> Self {
        let mut doc = Self::default();
        for raw_line in text.lines() {
            let line = raw_line.trim_end_matches('\r');
            let trimmed = line.trim();
            if let Some(rest) = trimmed
                .strip_prefix("config ")
                .or_else(|| trimmed.strip_prefix("config\t"))
            {
                if let Some((stype, _)) = parse_uci_token(rest) {
                    doc.sections.push(UciSection {
                        header_raw: line.to_string(),
                        stype,
                        entries: Vec::new(),
                    });
                    continue;
                }
            }
            if let Some(sec) = doc.sections.last_mut() {
                if let Some(rest) = trimmed
                    .strip_prefix("option ")
                    .or_else(|| trimmed.strip_prefix("option\t"))
                {
                    if let Some((key, after_key)) = parse_uci_token(rest) {
                        let val = parse_uci_token(after_key)
                            .map(|(v, _)| v)
                            .unwrap_or_default();
                        sec.entries.push(UciEntry::Option {
                            key,
                            val,
                            raw: Some(line.to_string()),
                        });
                        continue;
                    }
                }
                sec.entries.push(UciEntry::Raw(line.to_string()));
            } else {
                doc.preamble.push(line.to_string());
            }
        }
        doc
    }

    fn render(&self) -> String {
        let mut out = String::new();
        for line in &self.preamble {
            out.push_str(line);
            out.push('\n');
        }
        for (idx, sec) in self.sections.iter().enumerate() {
            if idx > 0 && !out.ends_with("\n\n") {
                out.push('\n');
            }
            out.push_str(&sec.header_raw);
            out.push('\n');
            for entry in &sec.entries {
                match entry {
                    UciEntry::Option {
                        raw: Some(r), ..
                    }
                    | UciEntry::Raw(r) => {
                        out.push_str(r);
                        out.push('\n');
                    }
                    UciEntry::Option {
                        key,
                        val,
                        raw: None,
                    } => {
                        out.push_str(&format!("\toption {key} {}\n", format_uci_value(val)));
                    }
                }
            }
        }
        out
    }

    fn first_ddnsto(&self) -> Option<&UciSection> {
        self.sections.iter().find(|s| s.stype == "ddnsto")
    }

    fn ensure_ddnsto_mut(&mut self) -> &mut UciSection {
        if let Some(idx) = self.sections.iter().position(|s| s.stype == "ddnsto") {
            return &mut self.sections[idx];
        }
        self.sections.push(UciSection {
            header_raw: "config ddnsto".to_string(),
            stype: "ddnsto".to_string(),
            entries: Vec::new(),
        });
        self.sections.last_mut().unwrap()
    }
}

fn resolve_path(sysroot: Option<&Path>, abs: &str) -> PathBuf {
    match sysroot {
        Some(root) => root.join(abs.trim_start_matches('/')),
        None => PathBuf::from(abs),
    }
}

fn is_truthy(v: Option<&str>) -> bool {
    matches!(v, Some("1" | "true" | "yes" | "on"))
}

fn has_control_chars(s: &str) -> bool {
    s.bytes().any(|b| matches!(b, 0 | b'\r' | b'\n'))
}

fn json_has_key(json: &str, key: &str) -> bool {
    let needle = format!("\"{key}\"");
    let mut pos = 0usize;
    while let Some(idx) = json[pos..].find(&needle) {
        let after = pos + idx + needle.len();
        if json[after..].trim_start().starts_with(':') {
            return true;
        }
        pos = after;
    }
    false
}

fn extract_bool_flexible(json: &str, key: &str) -> Option<bool> {
    if let Some(b) = extract_json_bool(json, key) {
        return Some(b);
    }
    if let Some(s) = extract_json_string(json, key) {
        return match s.trim().to_ascii_lowercase().as_str() {
            "1" | "true" | "yes" | "on" => Some(true),
            "0" | "false" | "no" | "off" => Some(false),
            _ => None,
        };
    }
    if let Some(n) = extract_json_u64(json, key) {
        return Some(n != 0);
    }
    None
}

/// Parse `/usr/sbin/ddnstod -x <index> -w` output (mirrors upstream `ddnsto.lua`:
/// returns the 2nd whitespace-delimited token if 2 tokens exist, else the trimmed string).
pub fn parse_ddnsto_device_id(raw: &str) -> String {
    let mut toks = raw.split_ascii_whitespace();
    let Some(first) = toks.next() else {
        return String::new();
    };
    if let Some(second) = toks.next() {
        second.to_string()
    } else {
        first.to_string()
    }
}

fn scan_proc_for_ddnstod(proc_root: &Path) -> Option<u32> {
    let Ok(rd) = fs::read_dir(proc_root) else {
        return None;
    };
    let mut best: Option<u32> = None;
    for entry in rd.flatten() {
        let name = entry.file_name();
        let Some(s) = name.to_str() else { continue };
        let Ok(pid) = s.parse::<u32>() else { continue };
        let pdir = entry.path();
        if let Ok(comm) = fs::read_to_string(pdir.join("comm")) {
            if comm.trim() == "ddnstod" {
                best = Some(best.map_or(pid, |b| b.min(pid)));
                continue;
            }
        }
        if let Ok(cmdline) = fs::read(pdir.join("cmdline")) {
            if let Some(first) = cmdline.split(|&b| b == 0).next() {
                let argv0 = String::from_utf8_lossy(first);
                if argv0 == "ddnstod" || argv0.ends_with("/ddnstod") {
                    best = Some(best.map_or(pid, |b| b.min(pid)));
                }
            }
        }
    }
    best
}

fn run_capture_clean(bin: &str, args: &[&str]) -> Option<String> {
    let out = Command::new(bin)
        .args(args)
        .env_remove("LD_PRELOAD")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    Some(String::from_utf8_lossy(&out.stdout).into_owned())
}

fn probe_device_id_and_version(
    sysroot: Option<&Path>,
    installed: bool,
    index: u32,
) -> (String, String) {
    if !installed {
        return (String::new(), String::new());
    }
    if let Some(root) = sysroot {
        let did = fs::read_to_string(root.join("tmp/ddnsto-device-id"))
            .map(|s| parse_ddnsto_device_id(&s))
            .unwrap_or_default();
        let ver = fs::read_to_string(root.join("tmp/ddnsto-version"))
            .map(|s| s.lines().next().unwrap_or("").trim().to_string())
            .unwrap_or_default();
        return (did, ver);
    }

    {
        let cache = PROBE_CACHE.lock().unwrap();
        if cache.index == index {
            if let Some(ts) = cache.fetched_at {
                if ts.elapsed() < Duration::from_secs(PROBE_CACHE_TTL_SECS) {
                    return (cache.device_id.clone(), cache.version.clone());
                }
            }
        }
    }

    let idx_s = index.to_string();
    let device_id = run_capture_clean("/usr/sbin/ddnstod", &["-x", &idx_s, "-w"])
        .map(|s| parse_ddnsto_device_id(&s))
        .unwrap_or_default();
    let version = run_capture_clean("/usr/sbin/ddnstod", &["-v"])
        .map(|s| s.lines().next().unwrap_or("").trim().to_string())
        .unwrap_or_default();

    let mut cache = PROBE_CACHE.lock().unwrap();
    cache.index = index;
    cache.device_id = device_id.clone();
    cache.version = version.clone();
    cache.fetched_at = Some(Instant::now());
    (device_id, version)
}

fn invalidate_probe_cache() {
    let mut cache = PROBE_CACHE.lock().unwrap();
    cache.fetched_at = None;
}

#[derive(Clone, Debug)]
struct DdnstoConfigState {
    enabled: bool,
    has_token: bool,
    raw_token: String,
    index: u32,
    logger: bool,
    feat_enabled: bool,
    feat_port: u16,
    feat_username: String,
    has_feat_password: bool,
    raw_feat_password: String,
    feat_disk_path_selected: String,
    router_id: String,
    identity_mode: String,
    address: String,
}

fn read_ddnsto_config(doc: &UciDoc) -> DdnstoConfigState {
    let sec = doc.first_ddnsto();
    let raw_token = sec
        .and_then(|s| s.get_option("token"))
        .unwrap_or("")
        .to_string();
    let raw_feat_password = sec
        .and_then(|s| s.get_option("feat_password"))
        .unwrap_or("")
        .to_string();
    let index = sec
        .and_then(|s| s.get_option("index"))
        .and_then(|v| v.parse::<u32>().ok())
        .filter(|&v| (v as u64) <= MAX_INDEX)
        .unwrap_or(0);
    let feat_port = sec
        .and_then(|s| s.get_option("feat_port"))
        .and_then(|v| v.parse::<u16>().ok())
        .filter(|&p| p >= 1)
        .unwrap_or(DEFAULT_FEAT_PORT);

    DdnstoConfigState {
        enabled: is_truthy(sec.and_then(|s| s.get_option("enabled"))),
        has_token: !raw_token.is_empty(),
        raw_token,
        index,
        logger: is_truthy(sec.and_then(|s| s.get_option("logger"))),
        feat_enabled: is_truthy(sec.and_then(|s| s.get_option("feat_enabled"))),
        feat_port,
        feat_username: sec
            .and_then(|s| s.get_option("feat_username"))
            .unwrap_or("")
            .to_string(),
        has_feat_password: !raw_feat_password.is_empty(),
        raw_feat_password,
        feat_disk_path_selected: sec
            .and_then(|s| s.get_option("feat_disk_path_selected"))
            .unwrap_or("")
            .to_string(),
        router_id: sec
            .and_then(|s| s.get_option("router_id"))
            .unwrap_or("")
            .to_string(),
        identity_mode: sec
            .and_then(|s| s.get_option("identity_mode"))
            .unwrap_or("")
            .to_string(),
        address: sec
            .and_then(|s| s.get_option("address"))
            .unwrap_or("")
            .to_string(),
    }
}

fn write_atomic_0600(path: &Path, content: &str) -> Result<(), String> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)
            .map_err(|e| format!("failed creating parent directory: {e}"))?;
    }
    let fname = path
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("ddnsto");
    let tmp = path.with_file_name(format!(
        ".{fname}.{}.{}.tmp",
        std::process::id(),
        &random_hex_token()[..8]
    ));
    let mut f = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&tmp)
        .map_err(|e| format!("failed creating temp ddnsto config: {e}"))?;
    let _ = f.set_permissions(fs::Permissions::from_mode(0o600));
    if let Err(e) = f.write_all(content.as_bytes()).and_then(|()| f.sync_all()) {
        drop(f);
        let _ = fs::remove_file(&tmp);
        return Err(format!("failed writing temp ddnsto config: {e}"));
    }
    drop(f);
    fs::rename(&tmp, path).map_err(|e| {
        let _ = fs::remove_file(&tmp);
        format!("failed replacing /etc/config/ddnsto atomically: {e}")
    })
}

fn ddnsto_service_action_cmds(action: &str) -> &'static [&'static str] {
    match action {
        "stop" => &["stop", "disable"],
        "start" => &["enable", "start"],
        "restart" => &["enable", "restart"],
        _ => &[],
    }
}

fn ddnsto_save_apply_cmds(enabled: bool, has_token: bool) -> &'static [&'static str] {
    if !enabled || !has_token {
        &["stop", "disable"]
    } else {
        &["enable", "restart"]
    }
}

fn run_clean_status(bin: &str, args: &[&str]) -> Result<(), String> {
    let out = Command::new(bin)
        .args(args)
        .env_remove("LD_PRELOAD")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .output()
        .map_err(|e| format!("failed executing {bin}: {e}"))?;
    if out.status.success() {
        Ok(())
    } else {
        Err(format!(
            "{bin} exited with status {}",
            out.status
                .code()
                .map(|c| c.to_string())
                .unwrap_or_else(|| "signal".to_string())
        ))
    }
}

fn render_status_json(
    board: &BoardCapabilities,
    cfg: &DdnstoConfigState,
    installed: bool,
    pid: Option<u32>,
    device_id: &str,
    version: &str,
    extra_action: Option<&str>,
    applied_live: Option<bool>,
    message: Option<&str>,
) -> String {
    let mut w = JsonWriter::with_capacity(640);
    w.begin_obj();
    w.kv_bool("ok", true);
    w.kv_str("board_id", &board.board_id);
    w.kv_str("compatible", &board.compatible);
    w.kv_bool("installed", installed);
    w.kv_bool("running", pid.is_some());
    w.kv_u64("pid", pid.unwrap_or(0) as u64);
    w.kv_str("device_id", device_id);
    w.kv_str("version", version);
    w.kv_bool("enabled", cfg.enabled);
    w.kv_bool("has_token", cfg.has_token);
    w.kv_u64("index", cfg.index as u64);
    w.kv_bool("logger", cfg.logger);
    w.kv_bool("feat_enabled", cfg.feat_enabled);
    w.kv_u64("feat_port", cfg.feat_port as u64);
    w.kv_str("feat_username", &cfg.feat_username);
    w.kv_bool("has_feat_password", cfg.has_feat_password);
    w.kv_str("feat_disk_path_selected", &cfg.feat_disk_path_selected);
    w.kv_str("router_id", &cfg.router_id);
    w.kv_str("identity_mode", &cfg.identity_mode);
    w.kv_str("address", &cfg.address);
    if let Some(act) = extra_action {
        w.kv_str("action", act);
    }
    if let Some(live) = applied_live {
        w.kv_bool("applied_live", live);
    }
    if let Some(msg) = message {
        w.kv_str("message", msg);
    }
    w.end_obj();
    w.into_string()
}

/// Redact configured secrets and CLI/KV token/password patterns from a single log line.
pub fn sanitize_ddnsto_log_line(line: &str, secrets: &[&str]) -> String {
    let mut s = line.to_string();
    for secret in secrets {
        if !secret.is_empty() {
            s = s.replace(secret, "[REDACTED]");
        }
    }
    // Redact `-u <token>` argument patterns if procd/shell ever logged the launch command.
    let mut out_tokens: Vec<String> = Vec::new();
    let mut redact_next = false;
    for tok in s.split_ascii_whitespace() {
        if redact_next {
            out_tokens.push("[REDACTED]".to_string());
            redact_next = false;
            continue;
        }
        if tok == "-u" || tok == "--token" {
            out_tokens.push(tok.to_string());
            redact_next = true;
            continue;
        }
        let lower = tok.to_ascii_lowercase();
        let mut redacted_kv = None;
        for prefix in ["token=", "password=", "feat_password=", "pass="] {
            if lower.starts_with(prefix) {
                redacted_kv = Some(format!("{}[REDACTED]", &tok[..prefix.len()]));
                break;
            }
        }
        if let Some(r) = redacted_kv {
            out_tokens.push(r);
        } else {
            out_tokens.push(tok.to_string());
        }
    }
    out_tokens.join(" ")
}

/// `GET /api/security/ddnsto` — inspect live `ddnstod` installation, process status,
/// cached `device_id`/`version`, and redacted `/etc/config/ddnsto` configuration.
pub fn handle_security_ddnsto_get(
    sysroot: Option<&Path>,
    board: &BoardCapabilities,
) -> HttpResponse {
    let bin_path = resolve_path(sysroot, "/usr/sbin/ddnstod");
    let installed = bin_path.exists();
    let proc_root = resolve_path(sysroot, "/proc");
    let pid = scan_proc_for_ddnstod(&proc_root);

    let cfg_path = resolve_path(sysroot, "/etc/config/ddnsto");
    let raw = fs::read_to_string(&cfg_path).unwrap_or_default();
    let doc = UciDoc::parse(&raw);
    let cfg = read_ddnsto_config(&doc);
    let (device_id, version) = probe_device_id_and_version(sysroot, installed, cfg.index);

    HttpResponse::json(
        200,
        render_status_json(
            board,
            &cfg,
            installed,
            pid,
            &device_id,
            &version,
            None,
            None,
            None,
        ),
    )
}

/// `POST /api/security/ddnsto` — control service (`start`/`stop`/`restart`) or save
/// whitelisted `/etc/config/ddnsto` options and apply live.
pub fn handle_security_ddnsto_post(
    req: &HttpRequest,
    sysroot: Option<&Path>,
    board: &BoardCapabilities,
    request_id: &str,
) -> HttpResponse {
    let body = String::from_utf8_lossy(&req.body);
    let action_opt = extract_json_string(&body, "action")
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty());

    let _guard = DDNSTO_LOCK.lock().unwrap();
    let bin_path = resolve_path(sysroot, "/usr/sbin/ddnstod");
    let installed = bin_path.exists();
    let cfg_path = resolve_path(sysroot, "/etc/config/ddnsto");
    let proc_root = resolve_path(sysroot, "/proc");

    // Branch 1: Service control action (`start` | `stop` | `restart`).
    if let Some(ref action) = action_opt {
        if matches!(action.as_str(), "start" | "stop" | "restart") {
            let raw = fs::read_to_string(&cfg_path).unwrap_or_default();
            let doc = UciDoc::parse(&raw);
            let cfg = read_ddnsto_config(&doc);

            if !installed && sysroot.is_none() {
                return HttpResponse::error_json(
                    409,
                    "NOT_INSTALLED",
                    "DDNSTO 组件 (/usr/sbin/ddnstod) 尚未安装",
                    request_id,
                );
            }
            if matches!(action.as_str(), "start" | "restart") && (!cfg.enabled || !cfg.has_token) {
                return HttpResponse::error_json(
                    400,
                    "VALIDATION_ERROR",
                    "请先开启服务开关并配置有效的 DDNSTO Token 后再启动",
                    request_id,
                );
            }

            let applied_live = if sysroot.is_none() {
                let init = Path::new("/etc/init.d/ddnsto");
                if !init.exists() {
                    return HttpResponse::error_json(
                        409,
                        "NOT_INSTALLED",
                        "未找到 /etc/init.d/ddnsto 服务脚本",
                        request_id,
                    );
                }
                for &cmd in ddnsto_service_action_cmds(action.as_str()) {
                    if matches!(cmd, "enable" | "disable") {
                        let _ = run_clean_status("/etc/init.d/ddnsto", &[cmd]);
                    } else if let Err(e) = run_clean_status("/etc/init.d/ddnsto", &[cmd]) {
                        return HttpResponse::error_json(
                            500,
                            "SERVICE_CONTROL_ERROR",
                            &e,
                            request_id,
                        );
                    }
                }
                thread::sleep(Duration::from_millis(200));
                true
            } else {
                false
            };

            let pid = scan_proc_for_ddnstod(&proc_root);
            let (device_id, version) = probe_device_id_and_version(sysroot, installed, cfg.index);
            let msg = match action.as_str() {
                "start" => "DDNSTO 服务已启动",
                "stop" => "DDNSTO 服务已停止",
                _ => "DDNSTO 服务已重启",
            };
            return HttpResponse::json(
                200,
                render_status_json(
                    board,
                    &cfg,
                    installed,
                    pid,
                    &device_id,
                    &version,
                    Some(action),
                    Some(applied_live),
                    Some(msg),
                ),
            );
        } else if action != "save" {
            return HttpResponse::error_json(
                400,
                "VALIDATION_ERROR",
                "action must be start, stop, restart, or save",
                request_id,
            );
        }
    }

    // Branch 2: Save whitelisted configuration fields into `/etc/config/ddnsto`.
    let raw = fs::read_to_string(&cfg_path).unwrap_or_default();
    let mut doc = UciDoc::parse(&raw);
    let prev_cfg = read_ddnsto_config(&doc);

    // Pre-validate every supplied field BEFORE mutating the document.
    let enabled_upd = if json_has_key(&body, "enabled") {
        match extract_bool_flexible(&body, "enabled") {
            Some(b) => Some(b),
            None => {
                return HttpResponse::error_json(
                    400,
                    "VALIDATION_ERROR",
                    "invalid enabled value",
                    request_id,
                );
            }
        }
    } else {
        None
    };

    let logger_upd = if json_has_key(&body, "logger") {
        match extract_bool_flexible(&body, "logger") {
            Some(b) => Some(b),
            None => {
                return HttpResponse::error_json(
                    400,
                    "VALIDATION_ERROR",
                    "invalid logger value",
                    request_id,
                );
            }
        }
    } else {
        None
    };

    let feat_enabled_upd = if json_has_key(&body, "feat_enabled") {
        match extract_bool_flexible(&body, "feat_enabled") {
            Some(b) => Some(b),
            None => {
                return HttpResponse::error_json(
                    400,
                    "VALIDATION_ERROR",
                    "invalid feat_enabled value",
                    request_id,
                );
            }
        }
    } else {
        None
    };

    let index_upd = if json_has_key(&body, "index") {
        match extract_json_u64(&body, "index") {
            Some(v) if v <= MAX_INDEX => Some(v as u32),
            _ => {
                return HttpResponse::error_json(
                    400,
                    "VALIDATION_ERROR",
                    "index must be an integer between 0 and 99",
                    request_id,
                );
            }
        }
    } else {
        None
    };

    let feat_port_upd = if json_has_key(&body, "feat_port") {
        match extract_json_u64(&body, "feat_port") {
            Some(p) if (1..=65535).contains(&p) => Some(p as u16),
            _ => {
                return HttpResponse::error_json(
                    400,
                    "VALIDATION_ERROR",
                    "feat_port must be between 1 and 65535",
                    request_id,
                );
            }
        }
    } else {
        None
    };

    let clear_token = extract_bool_flexible(&body, "clear_token").unwrap_or(false);
    let token_upd = extract_json_string(&body, "token");
    if let Some(ref t) = token_upd {
        if has_control_chars(t) || t.len() > 256 {
            return HttpResponse::error_json(
                400,
                "VALIDATION_ERROR",
                "invalid token format or length",
                request_id,
            );
        }
    }

    let clear_feat_password = extract_bool_flexible(&body, "clear_feat_password").unwrap_or(false);
    let feat_password_upd = extract_json_string(&body, "feat_password");
    if let Some(ref p) = feat_password_upd {
        if has_control_chars(p) || p.len() > 128 {
            return HttpResponse::error_json(
                400,
                "VALIDATION_ERROR",
                "invalid feat_password format or length",
                request_id,
            );
        }
    }

    let feat_username_upd = if json_has_key(&body, "feat_username") {
        let u = extract_json_string(&body, "feat_username").unwrap_or_default();
        if has_control_chars(&u) || u.len() > 128 {
            return HttpResponse::error_json(
                400,
                "VALIDATION_ERROR",
                "invalid feat_username format or length",
                request_id,
            );
        }
        Some(u)
    } else {
        None
    };

    let disk_path_upd = if json_has_key(&body, "feat_disk_path_selected") {
        let d = extract_json_string(&body, "feat_disk_path_selected").unwrap_or_default();
        let trimmed = d.trim().to_string();
        if has_control_chars(&trimmed) || trimmed.len() > 256 || trimmed.contains("..") {
            return HttpResponse::error_json(
                400,
                "VALIDATION_ERROR",
                "invalid feat_disk_path_selected path",
                request_id,
            );
        }
        Some(trimmed)
    } else {
        None
    };

    let address_upd = if json_has_key(&body, "address") {
        let a = extract_json_string(&body, "address").unwrap_or_default();
        let trimmed = a.trim().to_string();
        if has_control_chars(&trimmed) || trimmed.len() > 256 {
            return HttpResponse::error_json(
                400,
                "VALIDATION_ERROR",
                "invalid address format or length",
                request_id,
            );
        }
        Some(trimmed)
    } else {
        None
    };

    // Apply validated whitelisted updates to first `config ddnsto` section.
    {
        let sec = doc.ensure_ddnsto_mut();
        if let Some(b) = enabled_upd {
            sec.set_option("enabled", if b { "1" } else { "0" });
        }
        if clear_token {
            sec.delete_option("token");
        } else if let Some(ref t) = token_upd {
            let trimmed = t.trim();
            if !trimmed.is_empty() {
                sec.set_option("token", trimmed);
            }
        }
        if let Some(idx) = index_upd {
            sec.set_option("index", &idx.to_string());
        }
        if let Some(b) = logger_upd {
            sec.set_option("logger", if b { "1" } else { "0" });
        }
        if let Some(b) = feat_enabled_upd {
            sec.set_option("feat_enabled", if b { "1" } else { "0" });
        }
        if let Some(p) = feat_port_upd {
            sec.set_option("feat_port", &p.to_string());
        }
        if let Some(ref u) = feat_username_upd {
            let trimmed = u.trim();
            if trimmed.is_empty() {
                sec.delete_option("feat_username");
            } else {
                sec.set_option("feat_username", trimmed);
            }
        }
        if clear_feat_password {
            sec.delete_option("feat_password");
        } else if let Some(ref p) = feat_password_upd {
            if !p.is_empty() {
                sec.set_option("feat_password", p);
            }
        }
        if let Some(ref d) = disk_path_upd {
            if d.is_empty() {
                sec.delete_option("feat_disk_path_selected");
            } else {
                sec.set_option("feat_disk_path_selected", d);
            }
        }
        if let Some(ref a) = address_upd {
            if a.is_empty() {
                sec.delete_option("address");
            } else {
                sec.set_option("address", a);
            }
        }
    }

    let rendered = doc.render();
    if let Err(e) = write_atomic_0600(&cfg_path, &rendered) {
        return HttpResponse::error_json(500, "UCI_WRITE_ERROR", &e, request_id);
    }

    let new_cfg = read_ddnsto_config(&doc);
    if new_cfg.index != prev_cfg.index {
        invalidate_probe_cache();
    }

    let applied_live = if sysroot.is_none() {
        if let Err(e) = run_clean_status("uci", &["commit", "ddnsto"]) {
            return HttpResponse::error_json(500, "UCI_APPLY_ERROR", &e, request_id);
        }
        let init = Path::new("/etc/init.d/ddnsto");
        if init.exists() {
            let cmds = ddnsto_save_apply_cmds(new_cfg.enabled, new_cfg.has_token);
            for &cmd in cmds {
                if !new_cfg.enabled || !new_cfg.has_token || matches!(cmd, "enable" | "disable") {
                    let _ = run_clean_status("/etc/init.d/ddnsto", &[cmd]);
                } else if let Err(e) = run_clean_status("/etc/init.d/ddnsto", &[cmd]) {
                    return HttpResponse::error_json(500, "SERVICE_CONTROL_ERROR", &e, request_id);
                }
            }
            thread::sleep(Duration::from_millis(200));
        }
        true
    } else {
        false
    };

    let pid = scan_proc_for_ddnstod(&proc_root);
    let (device_id, version) = probe_device_id_and_version(sysroot, installed, new_cfg.index);
    let msg = if !new_cfg.enabled {
        "DDNSTO 配置已保存并停止服务"
    } else if !new_cfg.has_token {
        "DDNSTO 配置已保存（尚未填写 Token，服务未启动）"
    } else {
        "DDNSTO 配置已保存并应用生效"
    };

    HttpResponse::json(
        200,
        render_status_json(
            board,
            &new_cfg,
            installed,
            pid,
            &device_id,
            &version,
            Some("save"),
            Some(applied_live),
            Some(msg),
        ),
    )
}

/// `GET /api/security/ddnsto/logs` — return the last 60 `ddnsto`/`ddnstod` log lines
/// with strict secret redaction (never exposes configured token or password).
pub fn handle_security_ddnsto_logs(
    sysroot: Option<&Path>,
    board: &BoardCapabilities,
) -> HttpResponse {
    let cfg_path = resolve_path(sysroot, "/etc/config/ddnsto");
    let doc = UciDoc::parse(&fs::read_to_string(&cfg_path).unwrap_or_default());
    let cfg = read_ddnsto_config(&doc);
    let secrets = [cfg.raw_token.as_str(), cfg.raw_feat_password.as_str()];

    let raw_log = if let Some(root) = sysroot {
        fs::read_to_string(root.join("var/log/ddnsto.log"))
            .or_else(|_| fs::read_to_string(root.join("tmp/ddnsto.log")))
            .unwrap_or_default()
    } else {
        run_capture_clean("logread", &[]).unwrap_or_default()
    };

    let matched: Vec<String> = raw_log
        .lines()
        .filter(|line| {
            let lower = line.to_ascii_lowercase();
            lower.contains("ddnsto") || lower.contains("ddnstod")
        })
        .map(|line| sanitize_ddnsto_log_line(line, &secrets))
        .collect();

    let start = matched.len().saturating_sub(MAX_LOG_LINES);
    let tail = &matched[start..];
    let joined = tail.join("\n");

    let mut w = JsonWriter::with_capacity(joined.len() + 256);
    w.begin_obj();
    w.kv_bool("ok", true);
    w.kv_str("board_id", &board.board_id);
    w.kv_str("compatible", &board.compatible);
    w.kv_u64("count", tail.len() as u64);
    w.key("lines");
    w.begin_arr();
    for l in tail {
        w.val_str(l);
    }
    w.end_arr();
    w.kv_str("log", &joined);
    w.end_obj();
    HttpResponse::json(200, w.into_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;

    const STOCK_DDNSTO_UCI: &str = "\
config ddnsto
\toption update_enabled '0'
\toption enabled '0'
\toption index '0'
\toption logger '0'
\toption feat_enabled '0'
\toption feat_port '3033'
\toption router_id 'rtr-001'
\toption identity_mode 'mac'
";

    fn make_req(body: &str) -> HttpRequest {
        HttpRequest {
            method: "POST".to_string(),
            target: "/api/security/ddnsto".to_string(),
            path: "/api/security/ddnsto".to_string(),
            query: String::new(),
            headers: BTreeMap::new(),
            body: body.as_bytes().to_vec(),
        }
    }

    fn setup_sysroot(tag: &str) -> PathBuf {
        let dir = PathBuf::from(format!("/tmp/ferro_ddnsto_{}_{}", std::process::id(), tag));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(dir.join("etc/config")).unwrap();
        fs::create_dir_all(dir.join("usr/sbin")).unwrap();
        fs::create_dir_all(dir.join("proc/4321")).unwrap();
        fs::create_dir_all(dir.join("tmp")).unwrap();
        fs::create_dir_all(dir.join("var/log")).unwrap();
        fs::write(dir.join("etc/config/ddnsto"), STOCK_DDNSTO_UCI).unwrap();
        fs::write(dir.join("usr/sbin/ddnstod"), b"stub").unwrap();
        fs::write(dir.join("proc/4321/comm"), "ddnstod\n").unwrap();
        fs::write(dir.join("tmp/ddnsto-device-id"), "device_id 9f8e7d6c5b4a\n").unwrap();
        fs::write(dir.join("tmp/ddnsto-version"), "4.2.9\n").unwrap();
        dir
    }

    #[test]
    fn ddnsto_get_post_save_redaction_clear_and_service_actions() {
        let dir = setup_sysroot("roundtrip");
        let board = BoardCapabilities::g100s_17n3();

        assert_eq!(parse_ddnsto_device_id("device_id abc123def\n"), "abc123def");
        assert_eq!(parse_ddnsto_device_id("  onlyone  "), "onlyone");
        assert_eq!(parse_ddnsto_device_id("   "), "");
        assert_eq!(ddnsto_service_action_cmds("stop"), &["stop", "disable"]);
        assert_eq!(ddnsto_service_action_cmds("start"), &["enable", "start"]);
        assert_eq!(ddnsto_service_action_cmds("restart"), &["enable", "restart"]);
        assert_eq!(ddnsto_save_apply_cmds(false, true), &["stop", "disable"]);
        assert_eq!(ddnsto_save_apply_cmds(true, false), &["stop", "disable"]);
        assert_eq!(ddnsto_save_apply_cmds(true, true), &["enable", "restart"]);

        // 1. Initial GET reports installed, running PID 4321, device_id, version, default config.
        let g0 = handle_security_ddnsto_get(Some(&dir), &board);
        assert_eq!(g0.status, 200);
        let s0 = String::from_utf8_lossy(&g0.body);
        assert!(s0.contains("\"installed\":true"));
        assert!(s0.contains("\"running\":true"));
        assert!(s0.contains("\"pid\":4321"));
        assert!(s0.contains("\"device_id\":\"9f8e7d6c5b4a\""));
        assert!(s0.contains("\"version\":\"4.2.9\""));
        assert!(s0.contains("\"enabled\":false"));
        assert!(s0.contains("\"has_token\":false"));
        assert!(s0.contains("\"feat_port\":3033"));
        assert!(s0.contains("\"router_id\":\"rtr-001\""));
        assert!(s0.contains("\"identity_mode\":\"mac\""));

        // 2. Starting without enabled/token is rejected with 400.
        let bad_start = handle_security_ddnsto_post(
            &make_req("{\"action\":\"start\"}"),
            Some(&dir),
            &board,
            "r-bad-start",
        );
        assert_eq!(bad_start.status, 400);

        // 3. Validation guards: index > 99, port 0/70000, traversal disk path.
        assert_eq!(
            handle_security_ddnsto_post(&make_req("{\"index\":100}"), Some(&dir), &board, "r1")
                .status,
            400
        );
        assert_eq!(
            handle_security_ddnsto_post(&make_req("{\"feat_port\":0}"), Some(&dir), &board, "r2")
                .status,
            400
        );
        assert_eq!(
            handle_security_ddnsto_post(
                &make_req("{\"feat_disk_path_selected\":\"/mnt/../etc\"}"),
                Some(&dir),
                &board,
                "r3"
            )
            .status,
            400
        );

        // 4. Save full config including secret token & feat_password -> NEVER echoed in response!
        let save_body = "{\"enabled\":true,\"token\":\"tok-SUPERSECRET-99\",\"index\":2,\"logger\":true,\"feat_enabled\":true,\"feat_port\":3443,\"feat_username\":\"admin_dav\",\"feat_password\":\"DavPass!99\",\"feat_disk_path_selected\":\"/mnt/usb\",\"address\":\"https://home.kooldns.cn:443\"}";
        let p1 = handle_security_ddnsto_post(&make_req(save_body), Some(&dir), &board, "r-save");
        assert_eq!(p1.status, 200);
        let s1 = String::from_utf8_lossy(&p1.body);
        assert!(s1.contains("\"enabled\":true"));
        assert!(s1.contains("\"has_token\":true"));
        assert!(s1.contains("\"index\":2"));
        assert!(s1.contains("\"logger\":true"));
        assert!(s1.contains("\"feat_enabled\":true"));
        assert!(s1.contains("\"feat_port\":3443"));
        assert!(s1.contains("\"feat_username\":\"admin_dav\""));
        assert!(s1.contains("\"has_feat_password\":true"));
        assert!(s1.contains("\"feat_disk_path_selected\":\"/mnt/usb\""));
        assert!(s1.contains("\"address\":\"https://home.kooldns.cn:443\""));
        assert!(!s1.contains("SUPERSECRET"), "token must never leak in response");
        assert!(!s1.contains("DavPass"), "feat_password must never leak in response");

        // File permissions must be 0600 and untouched options (`update_enabled`, `router_id`) preserved.
        let mode = fs::metadata(dir.join("etc/config/ddnsto"))
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600);
        let uci_after = fs::read_to_string(dir.join("etc/config/ddnsto")).unwrap();
        assert!(uci_after.contains("option update_enabled '0'"));
        assert!(uci_after.contains("option router_id 'rtr-001'"));

        // 5. Service control `restart` succeeds once enabled + has_token.
        let p_restart = handle_security_ddnsto_post(
            &make_req("{\"action\":\"restart\"}"),
            Some(&dir),
            &board,
            "r-restart",
        );
        assert_eq!(p_restart.status, 200);
        assert!(String::from_utf8_lossy(&p_restart.body).contains("\"action\":\"restart\""));

        // 6. Explicit clear_token & clear_feat_password clear secrets cleanly.
        let p_clear = handle_security_ddnsto_post(
            &make_req("{\"clear_token\":true,\"clear_feat_password\":true}"),
            Some(&dir),
            &board,
            "r-clear",
        );
        assert_eq!(p_clear.status, 200);
        let sc = String::from_utf8_lossy(&p_clear.body);
        assert!(sc.contains("\"has_token\":false"));
        assert!(sc.contains("\"has_feat_password\":false"));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn ddnsto_logs_filter_cap_60_and_redact_secrets() {
        let dir = setup_sysroot("logs");
        let board = BoardCapabilities::g100s_17n3();
        fs::write(
            dir.join("etc/config/ddnsto"),
            "config ddnsto\n\toption enabled '1'\n\toption token 'my-live-token-xyz'\n\toption feat_password 'my-dav-secret'\n",
        )
        .unwrap();

        let mut lines = String::new();
        for i in 0..75 {
            lines.push_str(&format!(
                "Dec 21 00:10:{i:02} daemon.info ddnstod[4321]: heartbeat seq={i}\n"
            ));
        }
        lines.push_str("Dec 21 00:11:00 daemon.info hostapd: unrelated wifi line\n");
        lines.push_str(
            "Dec 21 00:11:01 daemon.info ddnsto: exec /usr/sbin/ddnstod -u my-live-token-xyz -x 0 -F token=anotherTok password=my-dav-secret\n",
        );
        fs::write(dir.join("var/log/ddnsto.log"), &lines).unwrap();

        let resp = handle_security_ddnsto_logs(Some(&dir), &board);
        assert_eq!(resp.status, 200);
        let body = String::from_utf8_lossy(&resp.body);
        assert!(body.contains("\"count\":60"));
        assert!(!body.contains("hostapd"));
        assert!(!body.contains("my-live-token-xyz"), "token leaked in logs");
        assert!(!body.contains("anotherTok"), "kv token leaked in logs");
        assert!(!body.contains("my-dav-secret"), "password leaked in logs");
        assert!(body.contains("[REDACTED]"));
        assert!(body.contains("heartbeat seq=74"));
        assert!(!body.contains("heartbeat seq=10"));

        let _ = fs::remove_dir_all(&dir);
    }
}
