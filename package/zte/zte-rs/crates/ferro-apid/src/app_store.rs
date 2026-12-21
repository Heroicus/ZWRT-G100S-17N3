// SPDX-License-Identifier: GPL-2.0-only
//! iStoreOS-style Native Zero-SSH Plugin Configuration & Global Transparent Proxy Engine Backend
//! (`GET/POST /api/system/app-config`).
//!
//! Supported 11 applications (`?app=all|<id>`):
//! - Native zero-SSH config & lifecycle:
//!   `tailscale`, `zerotier`, `frpc`, `aria2`, `sing-box`, `xray-core`, `mihomo`, `lucky`
//! - Built-in dedicated-route status bridges:
//!   `ddnsto` (`#security/ddnsto`), `prplmesh` (`#wireless/mesh`), `ipsec-gw` (`#security/proxy`)
//!
//! Security & architecture invariants:
//! - Zero external crates (pure `std` + `zte_sys` + internal `crate::crypto`/`http`/`snapshot`).
//! - NEVER echoes plaintext `auth_key`, `token`, or `rpc_secret` in GET/POST responses or logs
//!   (always uses `has_auth_key`, `has_token`, `has_secret` booleans and sanitizes log lines).
//! - Atomic `0600` writes for all UCI, TOML, JSON, and proxy engine configs (max 512 KiB).
//! - Strips `LD_PRELOAD` before spawning any external CLI or init script.
//! - Strict input validation against command, UCI, TOML, and nftables injection.
//! - Full `sysroot` isolation for deterministic offline unit tests.

use std::collections::BTreeSet;
use std::fs::{self, OpenOptions};
use std::io::{Read, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, ToSocketAddrs};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::{Mutex, MutexGuard};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use zte_sys::json::JsonWriter;
use zte_sys::libc_ffi::{kill as libc_kill, SIGTERM};

use crate::crypto::random_hex_token;
use crate::http::{HttpRequest, HttpResponse};
use crate::snapshot::BoardCapabilities;

const MAX_LOG_LINES: usize = 60;
const MAX_PROXY_CONFIG_BYTES: usize = 512 * 1024;
const MAX_SUB_URL_LEN: usize = 1024;
const MAX_SUB_CONFIG_BYTES: usize = 2 * 1024 * 1024;
const MIN_TMP_FREE_BYTES_MIHOMO: u64 = 24 * 1024 * 1024;
const MAX_MIHOMO_GZ_BYTES: usize = 25 * 1024 * 1024;
const MAX_MIHOMO_BIN_BYTES: usize = 64 * 1024 * 1024;
const MIHOMO_MIRROR_PREFIX: &str = "https://ota.heroicus.cn/";
const MIHOMO_RELEASE_BASE: &str = "https://github.com/MetaCubeX/mihomo/releases";
const MIHOMO_API_LATEST: &str = "https://api.github.com/repos/MetaCubeX/mihomo/releases/latest";
const MAX_DEDICATED_LOG_BYTES: u64 = 256 * 1024;
const MAX_FRPC_PROXIES: usize = 128;
const MAX_ZEROTIER_NETS: usize = 32;
const DEFAULT_LUCKY_PORT: u16 = 16601;
const SIGKILL: i32 = 9;
const STOP_WAIT_MAX_MS: u64 = 1500;
const TPROXY_SELF_MARK: &str = "0xff";
const TPROXY_OWNER_FILE: &str = "/var/run/ferro-tproxy-owner";
const PROXY_ENGINES: [&str; 3] = ["sing-box", "xray-core", "mihomo"];

extern "C" {
    fn setsid() -> std::os::raw::c_int;
}

/// Guards only brief local config file load/save sections — NEVER held across blocking CLI commands!
static APP_STORE_LOCK: Mutex<()> = Mutex::new(());
/// Serializes live transparent proxy start/stop/tproxy switching without blocking other apps or GETs.
static PROXY_CTL_LOCK: Mutex<()> = Mutex::new(());

fn lock_store() -> MutexGuard<'static, ()> {
    APP_STORE_LOCK.lock().unwrap_or_else(|e| e.into_inner())
}

fn lock_proxy_ctl() -> MutexGuard<'static, ()> {
    PROXY_CTL_LOCK.lock().unwrap_or_else(|e| e.into_inner())
}

// ---------------------------------------------------------------------------
// Minimal zero-dependency RFC 8259 JSON parser (bounded depth)
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, PartialEq)]
enum JVal {
    Null,
    Bool(bool),
    Num(f64),
    Uint(u64),
    Str(String),
    Arr(Vec<JVal>),
    Obj(Vec<(String, JVal)>),
}

impl JVal {
    fn get(&self, key: &str) -> Option<&JVal> {
        let JVal::Obj(entries) = self else {
            return None;
        };
        entries.iter().rev().find(|(k, _)| k == key).map(|(_, v)| v)
    }

    fn has_key(&self, key: &str) -> bool {
        self.get(key).is_some()
    }

    fn as_str(&self) -> Option<&str> {
        match self {
            JVal::Str(s) => Some(s.as_str()),
            _ => None,
        }
    }

    fn as_bool_flex(&self) -> Option<bool> {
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

    fn as_u64_flex(&self) -> Option<u64> {
        match self {
            JVal::Uint(n) => Some(*n),
            JVal::Num(f) if *f >= 0.0 && f.is_finite() => Some(*f as u64),
            JVal::Str(s) => s.trim().parse::<u64>().ok(),
            _ => None,
        }
    }

    fn as_arr(&self) -> Option<&[JVal]> {
        match self {
            JVal::Arr(v) => Some(v.as_slice()),
            _ => None,
        }
    }

    fn as_obj(&self) -> Option<&[(String, JVal)]> {
        match self {
            JVal::Obj(v) => Some(v.as_slice()),
            _ => None,
        }
    }
}

struct JsonParser<'a> {
    bytes: &'a [u8],
    pos: usize,
    depth: usize,
}

impl<'a> JsonParser<'a> {
    fn parse(input: &'a str) -> Option<JVal> {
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
// Lossless UCI parser/renderer supporting both `option` and `list`
// ---------------------------------------------------------------------------

#[derive(Clone, Debug)]
enum UciEntry {
    Option {
        key: String,
        val: String,
        raw: Option<String>,
    },
    List {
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

    fn get_list(&self, key: &str) -> Vec<String> {
        let mut out = Vec::new();
        for e in &self.entries {
            match e {
                UciEntry::List { key: k, val, .. } if k == key => out.push(val.clone()),
                UciEntry::Option { key: k, val, .. } if k == key => {
                    for tok in val.split(|c: char| c == ',' || c.is_ascii_whitespace()) {
                        let t = tok.trim();
                        if !t.is_empty() {
                            out.push(t.to_string());
                        }
                    }
                }
                _ => {}
            }
        }
        out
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

    fn set_list(&mut self, key: &str, values: &[String]) {
        let first_pos = self.entries.iter().position(|e| match e {
            UciEntry::List { key: k, .. } | UciEntry::Option { key: k, .. } => k == key,
            UciEntry::Raw(_) => false,
        });
        self.entries.retain(|e| match e {
            UciEntry::List { key: k, .. } | UciEntry::Option { key: k, .. } => k != key,
            UciEntry::Raw(_) => true,
        });
        let insert_at = first_pos.unwrap_or_else(|| {
            self.entries
                .iter()
                .rposition(|e| !matches!(e, UciEntry::Raw(r) if r.trim().is_empty()))
                .map(|i| i + 1)
                .unwrap_or(self.entries.len())
        });
        for (offset, val) in values.iter().enumerate() {
            self.entries.insert(
                insert_at + offset,
                UciEntry::List {
                    key: key.to_string(),
                    val: val.clone(),
                    raw: None,
                },
            );
        }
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
                if let Some(rest) = trimmed
                    .strip_prefix("list ")
                    .or_else(|| trimmed.strip_prefix("list\t"))
                {
                    if let Some((key, after_key)) = parse_uci_token(rest) {
                        let val = parse_uci_token(after_key)
                            .map(|(v, _)| v)
                            .unwrap_or_default();
                        sec.entries.push(UciEntry::List {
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
                    UciEntry::Option { raw: Some(r), .. }
                    | UciEntry::List { raw: Some(r), .. }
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
                    UciEntry::List {
                        key,
                        val,
                        raw: None,
                    } => {
                        out.push_str(&format!("\tlist {key} {}\n", format_uci_value(val)));
                    }
                }
            }
        }
        out
    }

    fn first_by_type(&self, stype: &str) -> Option<&UciSection> {
        self.sections.iter().find(|s| s.stype == stype)
    }

    fn ensure_by_type_mut(&mut self, stype: &str, default_name: &str) -> &mut UciSection {
        if let Some(idx) = self.sections.iter().position(|s| s.stype == stype) {
            return &mut self.sections[idx];
        }
        self.sections.push(UciSection {
            header_raw: format!("config {stype} {}", format_uci_value(default_name)),
            stype: stype.to_string(),
            entries: Vec::new(),
        });
        self.sections.last_mut().unwrap()
    }
}

// ---------------------------------------------------------------------------
// Shared OS, process, validation, and secret-redaction helpers
// ---------------------------------------------------------------------------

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
    s.bytes().any(|b| b < 0x20 || b == 0x7f)
}

fn write_atomic_0600(path: &Path, content: &str) -> Result<(), String> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)
            .map_err(|e| format!("failed creating parent directory: {e}"))?;
    }
    let fname = path
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("app_store");
    let tmp = path.with_file_name(format!(
        ".{fname}.{}.{}.tmp",
        std::process::id(),
        &random_hex_token()[..8]
    ));
    let mut f = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&tmp)
        .map_err(|e| format!("failed creating temp config file: {e}"))?;
    let _ = f.set_permissions(fs::Permissions::from_mode(0o600));
    if let Err(e) = f.write_all(content.as_bytes()).and_then(|()| f.sync_all()) {
        drop(f);
        let _ = fs::remove_file(&tmp);
        return Err(format!("failed writing temp config file: {e}"));
    }
    drop(f);
    fs::rename(&tmp, path).map_err(|e| {
        let _ = fs::remove_file(&tmp);
        format!("failed replacing config atomically: {e}")
    })
}

fn run_capture_clean(bin: &str, args: &[&str]) -> Option<String> {
    let (code, stdout, _) = crate::live_hw::run_cmd_capture_timeout(bin, args, 5_000).ok()?;
    if code != 0 {
        return None;
    }
    Some(stdout)
}

fn run_clean_status_timeout(bin: &str, args: &[&str], timeout_ms: u64) -> Result<(), String> {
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

fn run_clean_status(bin: &str, args: &[&str]) -> Result<(), String> {
    run_clean_status_timeout(bin, args, 15_000)
}

fn run_nft_stdin(script: &str) -> Result<(), String> {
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

fn proc_name_matches(comm: &str, names: &[&str]) -> bool {
    names
        .iter()
        .any(|&n| comm == n || (n.len() > 15 && comm == &n[..15]))
}

fn scan_all_proc_pids_for_names(proc_root: &Path, names: &[&str]) -> Vec<u32> {
    let Ok(rd) = fs::read_dir(proc_root) else {
        return Vec::new();
    };
    let mut pids: Vec<u32> = Vec::new();
    for entry in rd.flatten() {
        let fname = entry.file_name();
        let Some(s) = fname.to_str() else { continue };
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
            if let Some(first) = cmdline.split(|&b| b == 0).next() {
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

fn scan_proc_for_names(proc_root: &Path, names: &[&str]) -> Option<u32> {
    scan_all_proc_pids_for_names(proc_root, names)
        .into_iter()
        .next()
}

fn any_path_exists(sysroot: Option<&Path>, paths: &[&str]) -> bool {
    paths.iter().any(|p| resolve_path(sysroot, p).exists())
}

fn first_existing_path(sysroot: Option<&Path>, paths: &[&str]) -> Option<String> {
    paths
        .iter()
        .find(|p| resolve_path(sysroot, p).exists())
        .map(|s| (*s).to_string())
}

fn is_valid_host_or_ip(s: &str) -> bool {
    if s.is_empty() || s.len() > 128 || has_control_chars(s) || s.starts_with('-') {
        return false;
    }
    if s.parse::<IpAddr>().is_ok() {
        return true;
    }
    s.bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_'))
}

fn is_valid_hostname(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 63
        && !s.starts_with('-')
        && !s.ends_with('-')
        && s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
}

fn is_valid_cidr(s: &str) -> bool {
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

fn is_valid_zerotier_nwid(s: &str) -> bool {
    s.len() == 16 && s.bytes().all(|b| b.is_ascii_hexdigit())
}

fn is_valid_proxy_name(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 64
        && !s.starts_with('-')
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

fn is_valid_domain(s: &str) -> bool {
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
            "token=",
            "rpc_secret=",
            "rpc-secret=",
            "password=",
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

fn collect_app_logs(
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

fn canonical_app_id(raw: &str) -> Option<&'static str> {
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

fn stop_by_pidfile_or_proc(pidfile: &str, proc_names: &[&str]) {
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

fn spawn_detached_logged(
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
            let _ = setsid();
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

// ===========================================================================
// 1. Tailscale
// ===========================================================================

#[derive(Clone, Debug, Default)]
struct TailscalePref {
    hostname: String,
    advertise_routes: String,
    advertise_exit_node: bool,
    accept_routes: bool,
    has_auth_key: bool,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct TailscalePeer {
    pub hostname: String,
    pub dns_name: String,
    pub ip: String,
    pub os: String,
    pub online: bool,
    pub rx_bytes: u64,
    pub tx_bytes: u64,
    pub direct: bool,
    pub relay: String,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct TailscaleLiveStatus {
    pub backend_state: String,
    pub online: bool,
    pub hostname: String,
    pub tailscale_ip: String,
    pub tailscale_ips: Vec<String>,
    pub login_url: String,
    pub peers: Vec<TailscalePeer>,
}

/// Parse `tailscale status --json` output into structured live state and peers.
pub fn parse_tailscale_status_json(raw: &str) -> TailscaleLiveStatus {
    let mut st = TailscaleLiveStatus::default();
    let Some(root) = JsonParser::parse(raw) else {
        return st;
    };
    st.backend_state = root
        .get("BackendState")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();
    st.login_url = root
        .get("AuthURL")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();
    if let Some(self_obj) = root.get("Self") {
        st.online = self_obj
            .get("Online")
            .and_then(|v| v.as_bool_flex())
            .unwrap_or(st.backend_state == "Running");
        st.hostname = self_obj
            .get("HostName")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string();
        if let Some(ips) = self_obj.get("TailscaleIPs").and_then(|v| v.as_arr()) {
            for item in ips {
                if let Some(ip) = item.as_str() {
                    if !ip.is_empty() {
                        st.tailscale_ips.push(ip.to_string());
                    }
                }
            }
        }
    } else {
        st.online = st.backend_state == "Running";
    }
    st.tailscale_ip = st.tailscale_ips.first().cloned().unwrap_or_default();

    if let Some(peer_entries) = root.get("Peer").and_then(|v| v.as_obj()) {
        for (_, pval) in peer_entries {
            let hostname = pval
                .get("HostName")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string();
            let dns_name = pval
                .get("DNSName")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .trim_end_matches('.')
                .to_string();
            let ip = pval
                .get("TailscaleIPs")
                .and_then(|v| v.as_arr())
                .and_then(|a| a.first())
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string();
            let os = pval
                .get("OS")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string();
            let online = pval
                .get("Online")
                .and_then(|v| v.as_bool_flex())
                .unwrap_or(false);
            let rx_bytes = pval
                .get("RxBytes")
                .and_then(|v| v.as_u64_flex())
                .unwrap_or(0);
            let tx_bytes = pval
                .get("TxBytes")
                .and_then(|v| v.as_u64_flex())
                .unwrap_or(0);
            let direct = pval
                .get("CurAddr")
                .and_then(|v| v.as_str())
                .map(|s| !s.is_empty())
                .unwrap_or(false);
            let relay = pval
                .get("Relay")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string();
            st.peers.push(TailscalePeer {
                hostname,
                dns_name,
                ip,
                os,
                online,
                rx_bytes,
                tx_bytes,
                direct,
                relay,
            });
        }
        st.peers.sort_by(|a, b| {
            b.online
                .cmp(&a.online)
                .then_with(|| a.hostname.cmp(&b.hostname))
        });
    }
    st
}

fn load_tailscale_pref(sysroot: Option<&Path>) -> TailscalePref {
    let path = resolve_path(sysroot, "/etc/ferro/app-tailscale.json");
    let Ok(raw) = fs::read_to_string(&path) else {
        return TailscalePref::default();
    };
    let Some(root) = JsonParser::parse(&raw) else {
        return TailscalePref::default();
    };
    TailscalePref {
        hostname: root
            .get("hostname")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string(),
        advertise_routes: root
            .get("advertise_routes")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string(),
        advertise_exit_node: root
            .get("advertise_exit_node")
            .and_then(|v| v.as_bool_flex())
            .unwrap_or(false),
        accept_routes: root
            .get("accept_routes")
            .and_then(|v| v.as_bool_flex())
            .unwrap_or(false),
        has_auth_key: root
            .get("has_auth_key")
            .and_then(|v| v.as_bool_flex())
            .unwrap_or(false),
    }
}

fn save_tailscale_pref(sysroot: Option<&Path>, pref: &TailscalePref) -> Result<(), String> {
    let mut w = JsonWriter::with_capacity(256);
    w.begin_obj();
    w.kv_str("hostname", &pref.hostname);
    w.kv_str("advertise_routes", &pref.advertise_routes);
    w.kv_bool("advertise_exit_node", pref.advertise_exit_node);
    w.kv_bool("accept_routes", pref.accept_routes);
    w.kv_bool("has_auth_key", pref.has_auth_key);
    w.end_obj();
    write_atomic_0600(
        &resolve_path(sysroot, "/etc/ferro/app-tailscale.json"),
        &w.into_string(),
    )
}

fn build_tailscale_up_args(pref: &TailscalePref, auth_key: Option<&str>) -> Vec<String> {
    // Always bound `tailscale up` with `--timeout` (<= 8s) so interactive browser login
    // NEVER hangs the HTTP handler!
    let timeout_arg = if auth_key.is_some() {
        "--timeout=8s"
    } else {
        "--timeout=5s"
    };
    let mut args: Vec<String> = vec![
        "up".to_string(),
        timeout_arg.to_string(),
        format!(
            "--accept-routes={}",
            if pref.accept_routes { "true" } else { "false" }
        ),
        format!(
            "--advertise-exit-node={}",
            if pref.advertise_exit_node { "true" } else { "false" }
        ),
    ];
    if !pref.hostname.is_empty() {
        args.push(format!("--hostname={}", pref.hostname));
    }
    if !pref.advertise_routes.is_empty() {
        args.push(format!("--advertise-routes={}", pref.advertise_routes));
    }
    if let Some(ak) = auth_key {
        args.push(format!("--authkey={ak}"));
    }
    args
}

fn extract_tailscale_auth_url(text: &str) -> String {
    for tok in text.split_ascii_whitespace() {
        let cleaned = tok.trim_matches(|c: char| matches!(c, '"' | '\'' | '(' | ')' | ',' | ';'));
        if cleaned.starts_with("https://") && cleaned.len() > 12 {
            return cleaned.to_string();
        }
    }
    String::new()
}

fn probe_tailscale_live(sysroot: Option<&Path>, installed: bool) -> TailscaleLiveStatus {
    if !installed {
        return TailscaleLiveStatus::default();
    }
    let raw = if let Some(root) = sysroot {
        fs::read_to_string(root.join("tmp/tailscale-status.json")).unwrap_or_default()
    } else {
        let bin = first_existing_path(None, &["/usr/sbin/tailscale", "/usr/bin/tailscale"])
            .unwrap_or_else(|| "tailscale".to_string());
        run_capture_clean(&bin, &["status", "--json"]).unwrap_or_default()
    };
    parse_tailscale_status_json(&raw)
}

fn tailscale_summary(installed: bool, running: bool, live: &TailscaleLiveStatus) -> String {
    if !installed {
        return "未安装".to_string();
    }
    if !running {
        return "已安装未运行".to_string();
    }
    if live.online && !live.tailscale_ip.is_empty() {
        format!("已上线 · {} · {} 个节点", live.tailscale_ip, live.peers.len())
    } else if !live.login_url.is_empty() {
        "等待浏览器扫码登录授权".to_string()
    } else {
        format!(
            "运行中 · {}",
            if live.backend_state.is_empty() {
                "就绪"
            } else {
                &live.backend_state
            }
        )
    }
}

// ===========================================================================
// 2. ZeroTier
// ===========================================================================

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ZeroTierLiveNet {
    pub id: String,
    pub name: String,
    pub mac: String,
    pub status: String,
    pub net_type: String,
    pub dev: String,
    pub assigned_ips: String,
}

#[derive(Clone, Debug, Default)]
struct ZeroTierConfig {
    enabled: bool,
    networks: Vec<String>,
}

fn is_mac_token(tok: &str) -> bool {
    let b = tok.as_bytes();
    b.len() == 17
        && b[2] == b':'
        && b[5] == b':'
        && b[8] == b':'
        && b[11] == b':'
        && b[14] == b':'
        && b.iter()
            .enumerate()
            .all(|(i, &ch)| matches!(i, 2 | 5 | 8 | 11 | 14) || ch.is_ascii_hexdigit())
}

/// Parse `zerotier-cli listnetworks` lines into structured live network records,
/// anchoring on the MAC address column so network names containing spaces never shift fields.
pub fn parse_zerotier_listnetworks(raw: &str) -> Vec<ZeroTierLiveNet> {
    let mut out = Vec::new();
    for line in raw.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.contains("<nwid>") {
            continue;
        }
        let toks: Vec<&str> = trimmed.split_ascii_whitespace().collect();
        // Format: 200 listnetworks <nwid> <name (may have spaces)> <mac> <status> <type> <dev> <assigned_ips...>
        if toks.len() >= 8 && toks[1] == "listnetworks" && is_valid_zerotier_nwid(toks[2]) {
            if let Some(rel) = toks[3..].iter().position(|t| is_mac_token(t)) {
                let mac_idx = 3 + rel;
                if mac_idx + 3 < toks.len() {
                    out.push(ZeroTierLiveNet {
                        id: toks[2].to_ascii_lowercase(),
                        name: toks[3..mac_idx].join(" "),
                        mac: toks[mac_idx].to_string(),
                        status: toks[mac_idx + 1].to_string(),
                        net_type: toks[mac_idx + 2].to_string(),
                        dev: toks[mac_idx + 3].to_string(),
                        assigned_ips: if mac_idx + 4 < toks.len() {
                            toks[mac_idx + 4..].join(",")
                        } else {
                            String::new()
                        },
                    });
                    continue;
                }
            }
            out.push(ZeroTierLiveNet {
                id: toks[2].to_ascii_lowercase(),
                name: toks[3].to_string(),
                mac: toks[4].to_string(),
                status: toks[5].to_string(),
                net_type: toks[6].to_string(),
                dev: toks[7].to_string(),
                assigned_ips: if toks.len() > 8 {
                    toks[8..].join(",")
                } else {
                    String::new()
                },
            });
        }
    }
    out
}

fn load_zerotier_config(sysroot: Option<&Path>) -> ZeroTierConfig {
    let raw = fs::read_to_string(resolve_path(sysroot, "/etc/config/zerotier")).unwrap_or_default();
    let doc = UciDoc::parse(&raw);
    let sec = doc.first_by_type("zerotier");
    let enabled = is_truthy(sec.and_then(|s| s.get_option("enabled")));
    let mut seen = BTreeSet::new();
    let mut networks = Vec::new();
    if let Some(s) = sec {
        for raw_id in s.get_list("join") {
            let norm = raw_id.trim().to_ascii_lowercase();
            if is_valid_zerotier_nwid(&norm) && seen.insert(norm.clone()) {
                networks.push(norm);
            }
        }
    }
    ZeroTierConfig { enabled, networks }
}

fn probe_zerotier_live(sysroot: Option<&Path>, installed: bool) -> Vec<ZeroTierLiveNet> {
    if !installed {
        return Vec::new();
    }
    let raw = if let Some(root) = sysroot {
        fs::read_to_string(root.join("tmp/zerotier-listnetworks.txt")).unwrap_or_default()
    } else {
        let bin = first_existing_path(None, &["/usr/bin/zerotier-cli", "/usr/sbin/zerotier-cli"])
            .unwrap_or_else(|| "zerotier-cli".to_string());
        run_capture_clean(&bin, &["listnetworks"]).unwrap_or_default()
    };
    parse_zerotier_listnetworks(&raw)
}

// ===========================================================================
// 3. FRPC (`/etc/frp/frpc.toml`)
// ===========================================================================

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FrpcProxy {
    pub name: String,
    pub proxy_type: String,
    pub local_ip: String,
    pub local_port: u16,
    pub remote_port: u16,
    pub custom_domains: Vec<String>,
}

#[derive(Clone, Debug)]
pub struct FrpcConfig {
    pub enabled: bool,
    pub server_addr: String,
    pub server_port: u16,
    pub token: String,
    pub proxies: Vec<FrpcProxy>,
}

impl Default for FrpcConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            server_addr: String::new(),
            server_port: 7000,
            token: String::new(),
            proxies: Vec::new(),
        }
    }
}

fn unquote_toml_str(raw: &str) -> String {
    let s = raw.trim();
    if s.len() >= 2 && s.starts_with('"') && s.ends_with('"') {
        let inner = &s[1..s.len() - 1];
        let mut out = String::with_capacity(inner.len());
        let mut chars = inner.chars();
        while let Some(c) = chars.next() {
            if c == '\\' {
                match chars.next() {
                    Some('"') => out.push('"'),
                    Some('\\') => out.push('\\'),
                    Some('n') => out.push('\n'),
                    Some('t') => out.push('\t'),
                    Some(other) => out.push(other),
                    None => break,
                }
            } else {
                out.push(c);
            }
        }
        return out;
    }
    if s.len() >= 2 && s.starts_with('\'') && s.ends_with('\'') {
        return s[1..s.len() - 1].to_string();
    }
    s.to_string()
}

fn parse_toml_string_array(raw: &str) -> Vec<String> {
    let s = raw.trim();
    let inner = s
        .strip_prefix('[')
        .and_then(|t| t.strip_suffix(']'))
        .unwrap_or(s);
    inner
        .split(',')
        .map(unquote_toml_str)
        .map(|d| d.trim().to_string())
        .filter(|d| !d.is_empty())
        .collect()
}

fn escape_toml_str(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

/// Parse `/etc/frp/frpc.toml` into structured config (handles dotted keys, `[auth]`, `[[proxies]]`).
pub fn parse_frpc_toml(raw: &str) -> FrpcConfig {
    let mut cfg = FrpcConfig::default();
    #[derive(PartialEq, Eq)]
    enum Sec {
        Root,
        Auth,
        Proxy,
        Other,
    }
    let mut sec = Sec::Root;

    for raw_line in raw.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if line == "[[proxies]]" {
            sec = Sec::Proxy;
            cfg.proxies.push(FrpcProxy {
                name: String::new(),
                proxy_type: "tcp".to_string(),
                local_ip: "127.0.0.1".to_string(),
                local_port: 80,
                remote_port: 0,
                custom_domains: Vec::new(),
            });
            continue;
        }
        if line.starts_with('[') && line.ends_with(']') {
            let hdr = line.trim_matches(|c| c == '[' || c == ']').trim();
            sec = if hdr == "auth" { Sec::Auth } else { Sec::Other };
            continue;
        }
        let Some((k_raw, v_raw)) = line.split_once('=') else {
            continue;
        };
        let key = k_raw.trim();
        let val = v_raw.trim();
        match sec {
            Sec::Root => match key {
                "serverAddr" => cfg.server_addr = unquote_toml_str(val),
                "serverPort" => {
                    if let Ok(p) = val.parse::<u16>() {
                        if p > 0 {
                            cfg.server_port = p;
                        }
                    }
                }
                "auth.token" => cfg.token = unquote_toml_str(val),
                _ => {}
            },
            Sec::Auth => {
                if key == "token" {
                    cfg.token = unquote_toml_str(val);
                }
            }
            Sec::Proxy => {
                if let Some(p) = cfg.proxies.last_mut() {
                    match key {
                        "name" => p.name = unquote_toml_str(val),
                        "type" => p.proxy_type = unquote_toml_str(val),
                        "localIP" => p.local_ip = unquote_toml_str(val),
                        "localPort" => {
                            if let Ok(n) = val.parse::<u16>() {
                                p.local_port = n;
                            }
                        }
                        "remotePort" => {
                            if let Ok(n) = val.parse::<u16>() {
                                p.remote_port = n;
                            }
                        }
                        "customDomains" => p.custom_domains = parse_toml_string_array(val),
                        _ => {}
                    }
                }
            }
            Sec::Other => {}
        }
    }
    cfg.proxies.retain(|p| !p.name.is_empty());
    cfg
}

/// Render `/etc/frp/frpc.toml` cleanly from validated config.
pub fn render_frpc_toml(cfg: &FrpcConfig) -> String {
    let mut out = String::with_capacity(512);
    out.push_str("# Managed by FerroOS App Store\n");
    out.push_str(&format!("serverAddr = {}\n", escape_toml_str(&cfg.server_addr)));
    out.push_str(&format!("serverPort = {}\n", cfg.server_port));
    if !cfg.token.is_empty() {
        out.push_str("auth.method = \"token\"\n");
        out.push_str(&format!("auth.token = {}\n", escape_toml_str(&cfg.token)));
    }
    for p in &cfg.proxies {
        out.push_str("\n[[proxies]]\n");
        out.push_str(&format!("name = {}\n", escape_toml_str(&p.name)));
        out.push_str(&format!("type = {}\n", escape_toml_str(&p.proxy_type)));
        out.push_str(&format!("localIP = {}\n", escape_toml_str(&p.local_ip)));
        out.push_str(&format!("localPort = {}\n", p.local_port));
        if p.remote_port > 0 {
            out.push_str(&format!("remotePort = {}\n", p.remote_port));
        }
        if !p.custom_domains.is_empty() {
            let quoted: Vec<String> = p.custom_domains.iter().map(|d| escape_toml_str(d)).collect();
            out.push_str(&format!("customDomains = [{}]\n", quoted.join(", ")));
        }
    }
    out
}

fn load_frpc_config(sysroot: Option<&Path>) -> FrpcConfig {
    let raw = fs::read_to_string(resolve_path(sysroot, "/etc/frp/frpc.toml")).unwrap_or_default();
    let mut cfg = parse_frpc_toml(&raw);
    if let Ok(meta) = fs::read_to_string(resolve_path(sysroot, "/etc/ferro/app-frpc.json")) {
        if let Some(root) = JsonParser::parse(&meta) {
            if let Some(b) = root.get("enabled").and_then(|v| v.as_bool_flex()) {
                cfg.enabled = b;
            }
        }
    }
    cfg
}

fn save_frpc_meta(sysroot: Option<&Path>, enabled: bool) -> Result<(), String> {
    let mut w = JsonWriter::with_capacity(64);
    w.begin_obj();
    w.kv_bool("enabled", enabled);
    w.end_obj();
    write_atomic_0600(
        &resolve_path(sysroot, "/etc/ferro/app-frpc.json"),
        &w.into_string(),
    )
}

// ===========================================================================
// 4. Aria2 (`/etc/config/aria2`)
// ===========================================================================

#[derive(Clone, Debug)]
struct Aria2Config {
    enabled: bool,
    dir: String,
    rpc_listen_port: u16,
    rpc_secret: String,
    max_concurrent_downloads: u32,
}

impl Default for Aria2Config {
    fn default() -> Self {
        Self {
            enabled: false,
            dir: "/mnt/sda1/downloads".to_string(),
            rpc_listen_port: 6800,
            rpc_secret: String::new(),
            max_concurrent_downloads: 5,
        }
    }
}

fn load_aria2_config(sysroot: Option<&Path>) -> Aria2Config {
    let raw = fs::read_to_string(resolve_path(sysroot, "/etc/config/aria2")).unwrap_or_default();
    let doc = UciDoc::parse(&raw);
    let sec = doc.first_by_type("aria2");
    let mut cfg = Aria2Config::default();
    if let Some(s) = sec {
        cfg.enabled = is_truthy(s.get_option("enabled"));
        if let Some(d) = s.get_option("dir") {
            if !d.is_empty() {
                cfg.dir = d.to_string();
            }
        }
        if let Some(p) = s
            .get_option("rpc_listen_port")
            .and_then(|v| v.parse::<u16>().ok())
            .filter(|&p| p >= 1)
        {
            cfg.rpc_listen_port = p;
        }
        if let Some(sec_val) = s.get_option("rpc_secret") {
            cfg.rpc_secret = sec_val.to_string();
        }
        if let Some(m) = s
            .get_option("max_concurrent_downloads")
            .and_then(|v| v.parse::<u32>().ok())
            .filter(|&m| (1..=64).contains(&m))
        {
            cfg.max_concurrent_downloads = m;
        }
    }
    cfg
}

// ===========================================================================
// 5. Global Transparent Proxy Engines (`sing-box` / `xray-core` / `mihomo`)
// ===========================================================================

#[derive(Clone, Debug)]
struct ProxyEngineMeta {
    enabled: bool,
    mode: String,
    webui_port: u16,
    tproxy_port: u16,
    sub_url: String,
    sub_updated_at: u64,
}

fn unix_now_sec() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn is_forbidden_ipv4_inner(ip: Ipv4Addr, allow_fakeip: bool) -> bool {
    let o = ip.octets();
    o[0] == 0 // 0.0.0.0/8 unspecified
        || o[0] == 10 // 10.0.0.0/8 RFC1918
        || (o[0] == 100 && (o[1] & 0xc0) == 64) // 100.64.0.0/10 CGNAT / Tailscale
        || o[0] == 127 // 127.0.0.0/8 loopback
        || (o[0] == 169 && o[1] == 254) // 169.254.0.0/16 link-local / cloud metadata
        || (o[0] == 172 && (16..=31).contains(&o[1])) // 172.16.0.0/12 RFC1918
        || (o[0] == 192 && o[1] == 0 && o[2] == 0) // 192.0.0.0/24 IETF protocol assignments
        || (o[0] == 192 && o[1] == 168) // 192.168.0.0/16 RFC1918
        || (!allow_fakeip && o[0] == 198 && (18..=19).contains(&o[1])) // 198.18.0.0/15 fake-ip / benchmarking
        || o[0] >= 224 // multicast & reserved / broadcast
}

fn is_forbidden_ipv6_inner(ip: Ipv6Addr, allow_fakeip: bool) -> bool {
    if ip.is_unspecified() || ip.is_loopback() {
        return true;
    }
    if let Some(v4) = ip.to_ipv4_mapped() {
        return is_forbidden_ipv4_inner(v4, allow_fakeip);
    }
    let s = ip.segments();
    (s[0] & 0xfe00) == 0xfc00 // fc00::/7 ULA
        || (s[0] & 0xffc0) == 0xfe80 // fe80::/10 link-local
        || (s[0] & 0xff00) == 0xff00 // ff00::/8 multicast
}

fn is_forbidden_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_forbidden_ipv4_inner(v4, false),
        IpAddr::V6(v6) => is_forbidden_ipv6_inner(v6, false),
    }
}

fn is_forbidden_dns_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_forbidden_ipv4_inner(v4, true),
        IpAddr::V6(v6) => is_forbidden_ipv6_inner(v6, true),
    }
}

fn split_url_scheme_authority(url: &str) -> Option<(&str, &str, &str)> {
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

fn parse_authority_host_port(authority: &str) -> Result<(String, Option<u16>), String> {
    if authority.is_empty() || authority.contains('@') {
        return Err("订阅地址不支持包含认证信息 (@) 或空主机".to_string());
    }
    if let Some(after_open) = authority.strip_prefix('[') {
        let Some(close_idx) = after_open.find(']') else {
            return Err("订阅地址 IPv6 主机格式无效".to_string());
        };
        let host_raw = &after_open[..close_idx];
        let port_part = &after_open[close_idx + 1..];
        let port = if port_part.is_empty() {
            None
        } else if let Some(ps) = port_part.strip_prefix(':') {
            let p = ps
                .parse::<u16>()
                .ok()
                .filter(|&n| n >= 1)
                .ok_or_else(|| "订阅地址端口无效 (须为 1–65535)".to_string())?;
            Some(p)
        } else {
            return Err("订阅地址 IPv6 端口格式无效".to_string());
        };
        let ip = host_raw
            .parse::<Ipv6Addr>()
            .map_err(|_| "订阅地址 IPv6 格式无效".to_string())?;
        if is_forbidden_ip(IpAddr::V6(ip)) {
            return Err("订阅地址不允许指向回环、内网或链路本地地址".to_string());
        }
        return Ok((format!("[{host_raw}]"), port));
    }

    let (host_raw, port) = match authority.split_once(':') {
        Some((h, ps)) => {
            if ps.contains(':') {
                return Err("订阅地址主机/端口格式无效".to_string());
            }
            let p = ps
                .parse::<u16>()
                .ok()
                .filter(|&n| n >= 1)
                .ok_or_else(|| "订阅地址端口无效 (须为 1–65535)".to_string())?;
            (h, Some(p))
        }
        None => (authority, None),
    };
    let host_norm = host_raw.trim_end_matches('.').to_ascii_lowercase();
    if host_norm.is_empty() || host_norm.len() > 253 {
        return Err("订阅地址主机名无效".to_string());
    }
    if let Ok(v4) = host_norm.parse::<Ipv4Addr>() {
        if is_forbidden_ip(IpAddr::V4(v4)) {
            return Err("订阅地址不允许指向回环、内网或链路本地地址".to_string());
        }
        return Ok((host_norm, port));
    }
    // Reject non-canonical numeric/octal/hex IPv4 forms (e.g. 127.1, 0177.0.0.1, 0x7f000001, 2130706433).
    let labels: Vec<&str> = host_norm.split('.').collect();
    let all_numeric_like = labels.iter().all(|lbl| {
        !lbl.is_empty()
            && (lbl.bytes().all(|b| b.is_ascii_digit())
                || (lbl.len() > 2
                    && lbl.starts_with("0x")
                    && lbl[2..].bytes().all(|b| b.is_ascii_hexdigit())))
    });
    if all_numeric_like {
        return Err("订阅地址包含非法数字/八进制/十六进制 IP 写法".to_string());
    }
    if host_norm == "localhost"
        || host_norm.ends_with(".localhost")
        || host_norm.ends_with(".local")
        || host_norm.ends_with(".internal")
        || host_norm.ends_with(".lan")
        || host_norm.ends_with(".home.arpa")
        || !host_norm.contains('.')
    {
        return Err("订阅地址不允许指向本地或内网域名".to_string());
    }
    for lbl in &labels {
        if lbl.is_empty()
            || lbl.len() > 63
            || lbl.starts_with('-')
            || lbl.ends_with('-')
            || !lbl
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        {
            return Err("订阅地址域名包含非法字符".to_string());
        }
    }
    if labels
        .last()
        .is_some_and(|tld| tld.bytes().all(|b| b.is_ascii_digit()))
    {
        return Err("订阅地址顶级域名无效".to_string());
    }
    Ok((host_norm, port))
}

fn validate_sub_url(raw: &str) -> Result<String, String> {
    if raw.is_empty() || raw.len() > MAX_SUB_URL_LEN {
        return Err("订阅链接不能为空且长度不可超过 1024 字符".to_string());
    }
    if raw.bytes().any(|b| b <= 0x20 || b >= 0x7f) {
        return Err("订阅链接不可包含空格、换行、控制字符或非 ASCII 字符".to_string());
    }
    if raw.bytes().any(|b| {
        matches!(
            b,
            b'\'' | b'"' | b'`' | b'$' | b';' | b'|' | b'\\' | b'<' | b'>' | b'(' | b')' | b'{' | b'}' | b'*' | b'^' | b'!'
        )
    }) {
        return Err("订阅链接包含不允许的特殊字符".to_string());
    }
    let (_, authority, tail) = split_url_scheme_authority(raw)
        .ok_or_else(|| "订阅链接仅支持 http:// 或 https:// 协议".to_string())?;
    let _ = parse_authority_host_port(authority)?;
    if tail.bytes().any(|b| matches!(b, b'[' | b']')) {
        return Err("订阅链接路径包含非法括号字符".to_string());
    }
    Ok(raw.to_string())
}

fn extract_sub_url_host(url: &str) -> String {
    let Some((_, authority, _)) = split_url_scheme_authority(url) else {
        return String::new();
    };
    let host_part = authority.rsplit('@').next().unwrap_or(authority);
    if let Some(after_open) = host_part.strip_prefix('[') {
        if let Some(close_idx) = after_open.find(']') {
            return format!("[{}]", &after_open[..close_idx]);
        }
        return String::new();
    }
    host_part
        .split(':')
        .next()
        .unwrap_or("")
        .trim_end_matches('.')
        .to_ascii_lowercase()
}

fn redact_sub_url(url: &str) -> String {
    let Some((scheme, authority, _)) = split_url_scheme_authority(url) else {
        return String::new();
    };
    let clean_auth = authority.rsplit('@').next().unwrap_or(authority);
    if clean_auth.is_empty() {
        return String::new();
    }
    format!("{scheme}://{clean_auth}/***")
}

fn proxy_log_secrets(meta: &ProxyEngineMeta) -> Vec<String> {
    let mut out = Vec::new();
    if meta.sub_url.is_empty() {
        return out;
    }
    out.push(meta.sub_url.clone());
    if let Some((_, _, tail)) = split_url_scheme_authority(&meta.sub_url) {
        let without_frag = tail.split('#').next().unwrap_or(tail);
        if let Some((path_part, query_part)) = without_frag.split_once('?') {
            if query_part.len() >= 6 {
                out.push(query_part.to_string());
            }
            for pair in query_part.split('&') {
                if let Some((_, val)) = pair.split_once('=') {
                    if val.len() >= 6 {
                        out.push(val.to_string());
                    }
                }
            }
            for seg in path_part.split('/') {
                if seg.len() >= 12 {
                    out.push(seg.to_string());
                }
            }
        } else {
            for seg in without_frag.split('/') {
                if seg.len() >= 12 {
                    out.push(seg.to_string());
                }
            }
        }
    }
    out
}

fn validate_sub_payload(app: &str, payload: &str) -> Result<(), String> {
    if payload.len() > MAX_SUB_CONFIG_BYTES {
        return Err("订阅配置超过 2 MiB 上限".to_string());
    }
    if payload.bytes().any(|b| b == 0) {
        return Err("订阅返回包含非法二进制字节 (NUL)".to_string());
    }
    let trimmed = payload.trim();
    if trimmed.is_empty() {
        return Err("订阅返回内容为空".to_string());
    }
    if matches!(app, "sing-box" | "xray-core") {
        if !matches!(JsonParser::parse(trimmed), Some(JVal::Obj(_))) {
            return Err("订阅返回内容不是合法 JSON 对象（请确认订阅格式匹配该核心）".to_string());
        }
        return Ok(());
    }
    let head = trimmed.chars().take(256).collect::<String>().to_ascii_lowercase();
    if head.starts_with("<!doctype")
        || head.starts_with("<html")
        || head.contains("<head>")
        || head.contains("<body")
    {
        return Err(
            "订阅返回的是 HTML 页面而非 Clash YAML（请检查订阅链接是否有效或已过期）".to_string(),
        );
    }
    let has_yaml_kv = trimmed.lines().any(|line| {
        let l = line.trim();
        if l.is_empty() || l.starts_with('#') {
            return false;
        }
        let Some((k, _)) = l.split_once(':') else {
            return false;
        };
        let key = k.trim().trim_start_matches('-').trim();
        !key.is_empty()
            && !key.eq_ignore_ascii_case("http")
            && !key.eq_ignore_ascii_case("https")
            && !key.eq_ignore_ascii_case("vmess")
            && !key.eq_ignore_ascii_case("vless")
            && !key.eq_ignore_ascii_case("ss")
            && !key.eq_ignore_ascii_case("ssr")
            && !key.eq_ignore_ascii_case("trojan")
            && key
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'"' | b'\''))
    });
    if !has_yaml_kv {
        return Err(
            "订阅返回内容不是 Clash YAML 配置（疑似 Base64 节点列表，请复制 Clash/Mihomo 专用订阅链接）"
                .to_string(),
        );
    }
    Ok(())
}

fn verify_elf64_aarch64(bytes: &[u8]) -> Result<(), String> {
    if bytes.len() < 20 {
        return Err("二进制文件头过短，不是有效的 ELF 文件".to_string());
    }
    if &bytes[0..4] != b"\x7fELF" {
        return Err("校验失败：下载内容不是 ELF 可执行文件".to_string());
    }
    if bytes[4] != 2 || bytes[5] != 1 {
        return Err("校验失败：非 ELF64 小端格式二进制".to_string());
    }
    let e_machine = u16::from_le_bytes([bytes[18], bytes[19]]);
    if e_machine != 183 {
        return Err(format!(
            "校验失败：非 ARM64 (aarch64) 架构（e_machine={e_machine}，期望 183）"
        ));
    }
    Ok(())
}

fn is_valid_release_tag(tag: &str) -> bool {
    tag.starts_with('v')
        && tag.len() >= 2
        && tag.len() <= 32
        && !tag.contains("..")
        && tag
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_'))
}

fn parse_mihomo_release_json(json_str: &str) -> Option<(String, Vec<String>)> {
    let root = JsonParser::parse(json_str)?;
    let tag = root.get("tag_name").and_then(|v| v.as_str())?.trim();
    if !is_valid_release_tag(tag) {
        return None;
    }
    let assets = root.get("assets").and_then(|v| v.as_arr())?;
    let mut compat_url: Option<String> = None;
    let mut std_url: Option<String> = None;
    let mut fallback_url: Option<String> = None;
    for a in assets {
        let Some(name) = a.get("name").and_then(|v| v.as_str()) else {
            continue;
        };
        let Some(url) = a.get("browser_download_url").and_then(|v| v.as_str()) else {
            continue;
        };
        if !url.starts_with("https://github.com/MetaCubeX/mihomo/releases/download/")
            || validate_sub_url(url).is_err()
        {
            continue;
        }
        if !name.ends_with(".gz")
            || !name.starts_with("mihomo-linux-arm64")
            || name.contains("cgo")
            || name.contains("go120")
            || name.contains("go122")
        {
            continue;
        }
        if name.starts_with("mihomo-linux-arm64-compatible-v") && compat_url.is_none() {
            compat_url = Some(url.to_string());
        } else if name.starts_with("mihomo-linux-arm64-v") && std_url.is_none() {
            std_url = Some(url.to_string());
        } else if fallback_url.is_none() {
            fallback_url = Some(url.to_string());
        }
    }
    let mut urls = Vec::new();
    for u in [compat_url, std_url, fallback_url].into_iter().flatten() {
        if !urls.contains(&u) {
            urls.push(u);
        }
    }
    if urls.is_empty() {
        return None;
    }
    Some((tag.to_string(), urls))
}

struct TempPathGuard(PathBuf);

impl Drop for TempPathGuard {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.0);
    }
}

fn curl_bin() -> &'static str {
    if Path::new("/usr/bin/curl").exists() {
        "/usr/bin/curl"
    } else {
        "curl"
    }
}

fn run_curl_bounded_bytes(
    args: &[&str],
    max_bytes: usize,
    timeout_ms: u64,
    label: &str,
) -> Result<Vec<u8>, String> {
    let mut child = Command::new(curl_bin())
        .args(args)
        .env_remove("LD_PRELOAD")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|e| format!("无法启动 curl（{label}）: {e}"))?;

    let mut stdout_pipe = child
        .stdout
        .take()
        .ok_or_else(|| format!("无法读取 curl 输出（{label}）"))?;
    let cap = max_bytes.saturating_add(1);
    let reader = thread::spawn(move || -> Result<Vec<u8>, String> {
        let mut buf = Vec::with_capacity(8192);
        let mut chunk = [0u8; 8192];
        loop {
            match stdout_pipe.read(&mut chunk) {
                Ok(0) => break,
                Ok(n) => {
                    if buf.len().saturating_add(n) > cap {
                        return Err("超出允许的大小上限".to_string());
                    }
                    buf.extend_from_slice(&chunk[..n]);
                }
                Err(e) => return Err(format!("读取失败: {e}")),
            }
        }
        Ok(buf)
    });

    let deadline = Instant::now() + Duration::from_millis(timeout_ms);
    let mut timed_out = false;
    loop {
        match child.try_wait() {
            Ok(Some(_)) => break,
            Ok(None) => {
                if Instant::now() >= deadline {
                    timed_out = true;
                    let _ = child.kill();
                    let _ = child.wait();
                    break;
                }
                thread::sleep(Duration::from_millis(25));
            }
            Err(e) => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(format!("等待 curl 失败（{label}）: {e}"));
            }
        }
    }

    let status = child
        .wait()
        .map_err(|e| format!("回收 curl 进程失败（{label}）: {e}"))?;
    let data = reader
        .join()
        .map_err(|_| format!("读取 curl 输出线程异常（{label}）"))??;
    if timed_out {
        return Err(format!("下载超时（{label}），请检查网络或代理连通性"));
    }
    if data.len() > max_bytes {
        return Err(format!(
            "响应体超过 {} KiB 上限（{label}）",
            max_bytes / 1024
        ));
    }
    if !status.success() {
        let code = status.code().unwrap_or(-1);
        return Err(format!(
            "下载失败（curl 退出码 {code}，目标: {label}），请检查地址或外网连通性"
        ));
    }
    Ok(data)
}

fn run_curl_to_file_bounded(
    args: &[&str],
    dest: &Path,
    max_bytes: usize,
    timeout_ms: u64,
    label: &str,
) -> Result<usize, String> {
    let mut child = Command::new(curl_bin())
        .args(args)
        .env_remove("LD_PRELOAD")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|e| format!("无法启动 curl（{label}）: {e}"))?;

    let mut stdout_pipe = child
        .stdout
        .take()
        .ok_or_else(|| format!("无法读取 curl 输出（{label}）"))?;
    let dest_owned = dest.to_path_buf();
    let writer = thread::spawn(move || -> Result<usize, String> {
        let mut f = OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .open(&dest_owned)
            .map_err(|e| format!("创建临时下载文件失败: {e}"))?;
        let mut total: usize = 0;
        let mut chunk = [0u8; 16384];
        loop {
            match stdout_pipe.read(&mut chunk) {
                Ok(0) => break,
                Ok(n) => {
                    total = total.saturating_add(n);
                    if total > max_bytes {
                        return Err("下载文件超过大小上限".to_string());
                    }
                    f.write_all(&chunk[..n])
                        .map_err(|e| format!("写入临时下载文件失败: {e}"))?;
                }
                Err(e) => return Err(format!("读取下载流失败: {e}")),
            }
        }
        f.sync_all()
            .map_err(|e| format!("刷新临时下载文件失败: {e}"))?;
        Ok(total)
    });

    let deadline = Instant::now() + Duration::from_millis(timeout_ms);
    let mut timed_out = false;
    loop {
        match child.try_wait() {
            Ok(Some(_)) => break,
            Ok(None) => {
                if Instant::now() >= deadline {
                    timed_out = true;
                    let _ = child.kill();
                    let _ = child.wait();
                    break;
                }
                thread::sleep(Duration::from_millis(30));
            }
            Err(e) => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(format!("等待下载进程失败（{label}）: {e}"));
            }
        }
    }

    let status = child
        .wait()
        .map_err(|e| format!("回收 curl 失败（{label}）: {e}"))?;
    let total = writer
        .join()
        .map_err(|_| format!("写入下载流线程异常（{label}）"))??;
    if timed_out {
        return Err(format!("下载超时（{label}）"));
    }
    if !status.success() {
        let code = status.code().unwrap_or(-1);
        return Err(format!("下载失败（curl 退出码 {code}，目标: {label}）"));
    }
    Ok(total)
}

fn gunzip_file_bounded(
    src_gz: &Path,
    dst_bin: &Path,
    max_bytes: usize,
    timeout_ms: u64,
) -> Result<usize, String> {
    let mut child = Command::new("gzip")
        .arg("-dc")
        .arg(src_gz)
        .env_remove("LD_PRELOAD")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|e| format!("无法启动 gzip 解压: {e}"))?;

    let mut stdout_pipe = child
        .stdout
        .take()
        .ok_or_else(|| "无法读取 gzip 解压输出".to_string())?;
    let dst_owned = dst_bin.to_path_buf();
    let writer = thread::spawn(move || -> Result<usize, String> {
        let mut f = OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .open(&dst_owned)
            .map_err(|e| format!("创建解压文件失败: {e}"))?;
        let mut total: usize = 0;
        let mut chunk = [0u8; 16384];
        loop {
            match stdout_pipe.read(&mut chunk) {
                Ok(0) => break,
                Ok(n) => {
                    total = total.saturating_add(n);
                    if total > max_bytes {
                        return Err("解压后的二进制超过 64 MiB 安全上限".to_string());
                    }
                    f.write_all(&chunk[..n])
                        .map_err(|e| format!("写入解压文件失败: {e}"))?;
                }
                Err(e) => return Err(format!("读取解压流失败: {e}")),
            }
        }
        f.sync_all()
            .map_err(|e| format!("同步解压文件失败: {e}"))?;
        Ok(total)
    });

    let deadline = Instant::now() + Duration::from_millis(timeout_ms);
    let mut timed_out = false;
    loop {
        match child.try_wait() {
            Ok(Some(_)) => break,
            Ok(None) => {
                if Instant::now() >= deadline {
                    timed_out = true;
                    let _ = child.kill();
                    let _ = child.wait();
                    break;
                }
                thread::sleep(Duration::from_millis(25));
            }
            Err(e) => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(format!("等待 gzip 解压失败: {e}"));
            }
        }
    }

    let status = child
        .wait()
        .map_err(|e| format!("回收 gzip 进程失败: {e}"))?;
    let total = writer
        .join()
        .map_err(|_| "解压线程异常".to_string())??;
    if timed_out {
        return Err("gzip 解压超时".to_string());
    }
    if !status.success() {
        return Err("gzip 解压失败，下载包可能不完整或已损坏".to_string());
    }
    Ok(total)
}

fn fetch_sub_live(app: &str, url: &str) -> Result<String, String> {
    let (_, authority, _) = split_url_scheme_authority(url)
        .ok_or_else(|| "订阅链接协议无效".to_string())?;
    let (host, port_opt) = parse_authority_host_port(authority)?;
    let default_port = if url.len() >= 8 && url[..8].eq_ignore_ascii_case("https://") {
        443
    } else {
        80
    };
    let lookup_host = host.trim_start_matches('[').trim_end_matches(']');
    if let Ok(addrs) = (lookup_host, port_opt.unwrap_or(default_port)).to_socket_addrs() {
        for sa in addrs {
            if is_forbidden_dns_ip(sa.ip()) {
                return Err("订阅域名解析到回环或内网地址，已阻止拉取".to_string());
            }
        }
    }
    let preview = redact_sub_url(url);
    let bytes = run_curl_bounded_bytes(
        &[
            "--disable",
            "-fsSL",
            "--globoff",
            "--proto",
            "=http,https",
            "--proto-redir",
            "=http,https",
            "--max-redirs",
            "5",
            "--connect-timeout",
            "10",
            "--max-time",
            "30",
            "--max-filesize",
            "2097152",
            "-A",
            "clash-verge/v2.0.0",
            "--",
            url,
        ],
        MAX_SUB_CONFIG_BYTES,
        35_000,
        &preview,
    )?;
    let text = String::from_utf8(bytes)
        .map_err(|_| "订阅返回内容不是合法 UTF-8 文本".to_string())?;
    validate_sub_payload(app, &text)?;
    Ok(text)
}

fn install_mihomo_live(requested_tag: Option<&str>) -> Result<String, String> {
    let _ctl_guard = lock_proxy_ctl();
    if let Some(avail) = crate::live_hw::fs_avail_bytes(Path::new("/tmp")) {
        if avail < MIN_TMP_FREE_BYTES_MIHOMO {
            return Err(format!(
                "临时目录 /tmp 可用空间不足 24 MiB（当前仅剩 {} MiB），无法下载解压 Mihomo",
                avail / (1024 * 1024)
            ));
        }
    }

    let mut tag_resolved = String::new();
    let mut direct_asset_urls: Vec<String> = Vec::new();

    if let Some(req_tag) = requested_tag {
        tag_resolved = req_tag.to_string();
        direct_asset_urls.push(format!(
            "{MIHOMO_RELEASE_BASE}/download/{req_tag}/mihomo-linux-arm64-compatible-{req_tag}.gz"
        ));
        direct_asset_urls.push(format!(
            "{MIHOMO_RELEASE_BASE}/download/{req_tag}/mihomo-linux-arm64-{req_tag}.gz"
        ));
    } else {
        // 1. Fast path: fetch tiny `version.txt` via OTA mirror then direct GitHub (no API rate limit).
        let ver_direct = format!("{MIHOMO_RELEASE_BASE}/latest/download/version.txt");
        let ver_mirror = format!("{MIHOMO_MIRROR_PREFIX}{ver_direct}");
        for vurl in [ver_mirror.as_str(), ver_direct.as_str()] {
            if let Ok(bytes) = run_curl_bounded_bytes(
                &[
                    "--disable",
                    "-fsSL",
                    "--globoff",
                    "--proto",
                    "=https",
                    "--proto-redir",
                    "=https",
                    "--max-redirs",
                    "5",
                    "--connect-timeout",
                    "8",
                    "--max-time",
                    "15",
                    "--max-filesize",
                    "256",
                    "-A",
                    "FerroOS-AppStore/4.2",
                    "--",
                    vurl,
                ],
                256,
                18_000,
                "mihomo-version",
            ) {
                if let Ok(s) = std::str::from_utf8(&bytes) {
                    let cand = s.trim();
                    if is_valid_release_tag(cand) {
                        tag_resolved = cand.to_string();
                        direct_asset_urls.push(format!(
                            "{MIHOMO_RELEASE_BASE}/download/{cand}/mihomo-linux-arm64-compatible-{cand}.gz"
                        ));
                        direct_asset_urls.push(format!(
                            "{MIHOMO_RELEASE_BASE}/download/{cand}/mihomo-linux-arm64-{cand}.gz"
                        ));
                        break;
                    }
                }
            }
        }

        // 2. Fallback: GitHub Releases latest API JSON lookup.
        if direct_asset_urls.is_empty() {
            let api_mirror = format!("{MIHOMO_MIRROR_PREFIX}{MIHOMO_API_LATEST}");
            for aurl in [api_mirror.as_str(), MIHOMO_API_LATEST] {
                if let Ok(bytes) = run_curl_bounded_bytes(
                    &[
                        "--disable",
                        "-fsSL",
                        "--globoff",
                        "--proto",
                        "=https",
                        "--proto-redir",
                        "=https",
                        "--max-redirs",
                        "5",
                        "--connect-timeout",
                        "8",
                        "--max-time",
                        "20",
                        "--max-filesize",
                        "524288",
                        "-H",
                        "Accept: application/vnd.github+json",
                        "-A",
                        "FerroOS-AppStore/4.2",
                        "--",
                        aurl,
                    ],
                    524_288,
                    25_000,
                    "mihomo-release-api",
                ) {
                    if let Ok(s) = std::str::from_utf8(&bytes) {
                        if let Some((tag, urls)) = parse_mihomo_release_json(s) {
                            tag_resolved = tag;
                            direct_asset_urls = urls;
                            break;
                        }
                    }
                }
            }
        }
    }

    if direct_asset_urls.is_empty() {
        return Err("无法获取 Mihomo 最新版本信息，请检查路由器外网连通性或稍后重试".to_string());
    }

    // Build mirror-first then direct candidate download URLs.
    let mut download_urls: Vec<String> = Vec::with_capacity(direct_asset_urls.len() * 2);
    for u in &direct_asset_urls {
        download_urls.push(format!("{MIHOMO_MIRROR_PREFIX}{u}"));
    }
    for u in direct_asset_urls {
        download_urls.push(u);
    }

    let tmp_gz = PathBuf::from("/tmp/mihomo.new.gz");
    let tmp_bin = PathBuf::from("/tmp/mihomo.new");
    let _gz_guard = TempPathGuard(tmp_gz.clone());
    let _bin_guard = TempPathGuard(tmp_bin.clone());

    let mut downloaded = false;
    let mut last_err = String::from("下载 Mihomo 安装包失败");
    for url in &download_urls {
        let _ = fs::remove_file(&tmp_gz);
        let label = redact_sub_url(url);
        match run_curl_to_file_bounded(
            &[
                "--disable",
                "-fsSL",
                "--globoff",
                "--proto",
                "=https",
                "--proto-redir",
                "=https",
                "--max-redirs",
                "5",
                "--connect-timeout",
                "10",
                "--max-time",
                "45",
                "--max-filesize",
                "26214400",
                "-A",
                "FerroOS-AppStore/4.2",
                "--",
                url,
            ],
            &tmp_gz,
            MAX_MIHOMO_GZ_BYTES,
            50_000,
            &label,
        ) {
            Ok(sz) if sz >= 1024 => {
                let mut magic = [0u8; 2];
                if let Ok(mut f) = fs::File::open(&tmp_gz) {
                    if f.read_exact(&mut magic).is_ok() && magic == [0x1f, 0x8b] {
                        downloaded = true;
                        break;
                    }
                }
                last_err = "下载内容不是有效的 gzip 压缩包".to_string();
            }
            Ok(_) => {
                last_err = "下载的 Mihomo 压缩包体积异常偏小".to_string();
            }
            Err(e) => {
                last_err = e;
            }
        }
    }
    if !downloaded {
        return Err(last_err);
    }

    let bin_sz = gunzip_file_bounded(&tmp_gz, &tmp_bin, MAX_MIHOMO_BIN_BYTES, 30_000)?;
    let _ = fs::remove_file(&tmp_gz);
    if bin_sz < 100 * 1024 {
        return Err("解压后的 Mihomo 二进制体积异常偏小，已中止安装".to_string());
    }

    let mut hdr = [0u8; 64];
    {
        let mut f =
            fs::File::open(&tmp_bin).map_err(|e| format!("无法打开解压后的 Mihomo 文件: {e}"))?;
        f.read_exact(&mut hdr)
            .map_err(|e| format!("无法读取 Mihomo ELF 文件头: {e}"))?;
    }
    verify_elf64_aarch64(&hdr)?;

    // Stage inside /usr/bin on the same filesystem for atomic rename (avoids EXDEV across tmpfs->overlay).
    let stage_path = PathBuf::from(format!(
        "/usr/bin/.mihomo.new.{}.{}",
        std::process::id(),
        &random_hex_token()[..8]
    ));
    let _stage_guard = TempPathGuard(stage_path.clone());
    fs::copy(&tmp_bin, &stage_path).map_err(|e| {
        format!("写入 /usr/bin 失败（请检查 overlay 剩余闪存空间）: {e}")
    })?;
    fs::set_permissions(&stage_path, fs::Permissions::from_mode(0o755))
        .map_err(|e| format!("设置 Mihomo 可执行权限失败: {e}"))?;
    if let Ok(f) = fs::File::open(&stage_path) {
        let _ = f.sync_all();
    }
    fs::rename(&stage_path, Path::new("/usr/bin/mihomo"))
        .map_err(|e| format!("原子替换 /usr/bin/mihomo 失败: {e}"))?;
    let _ = fs::create_dir_all("/etc/mihomo");
    let _ = fs::remove_file(&tmp_bin);

    let probed_ver = run_capture_clean("/usr/bin/mihomo", &["-v"])
        .and_then(|out| {
            out.lines()
                .next()
                .map(|l| l.trim().to_string())
                .filter(|l| !l.is_empty())
        })
        .unwrap_or_else(|| tag_resolved.clone());
    Ok(probed_ver)
}

fn proxy_engine_defaults(app: &str) -> (&'static str, &'static [&'static str], &'static [&'static str], u16, u16) {
    match app {
        "sing-box" => (
            "/etc/sing-box/config.json",
            &["/usr/bin/sing-box", "/usr/sbin/sing-box"],
            &["sing-box"],
            9090,
            7895,
        ),
        "xray-core" => (
            "/etc/xray/config.json",
            &["/usr/bin/xray", "/usr/sbin/xray", "/usr/bin/xray-core"],
            &["xray", "xray-core"],
            0,
            12345,
        ),
        _ => (
            "/etc/mihomo/config.yaml",
            &["/usr/bin/mihomo", "/usr/sbin/mihomo"],
            &["mihomo"],
            9090,
            7893,
        ),
    }
}

fn load_proxy_meta(sysroot: Option<&Path>, app: &str) -> ProxyEngineMeta {
    let (_, _, _, def_webui, def_tproxy) = proxy_engine_defaults(app);
    let mut meta = ProxyEngineMeta {
        enabled: false,
        mode: "tproxy".to_string(),
        webui_port: def_webui,
        tproxy_port: def_tproxy,
        sub_url: String::new(),
        sub_updated_at: 0,
    };
    let path = resolve_path(sysroot, &format!("/etc/ferro/proxy-{app}.json"));
    let Ok(raw) = fs::read_to_string(&path) else {
        return meta;
    };
    let Some(root) = JsonParser::parse(&raw) else {
        return meta;
    };
    if let Some(b) = root.get("enabled").and_then(|v| v.as_bool_flex()) {
        meta.enabled = b;
    }
    if let Some(m) = root.get("mode").and_then(|v| v.as_str()) {
        if matches!(m, "tproxy" | "tun" | "mixed") {
            meta.mode = m.to_string();
        }
    }
    if let Some(p) = root.get("webui_port").and_then(|v| v.as_u64_flex()) {
        if p <= 65535 {
            meta.webui_port = p as u16;
        }
    }
    if let Some(p) = root.get("tproxy_port").and_then(|v| v.as_u64_flex()) {
        if (1..=65535).contains(&p) {
            meta.tproxy_port = p as u16;
        }
    }
    if let Some(u) = root.get("sub_url").and_then(|v| v.as_str()) {
        let trimmed = u.trim();
        if !trimmed.is_empty() && validate_sub_url(trimmed).is_ok() {
            meta.sub_url = trimmed.to_string();
        }
    }
    if let Some(ts) = root.get("sub_updated_at").and_then(|v| v.as_u64_flex()) {
        meta.sub_updated_at = ts;
    }
    meta
}

fn save_proxy_meta(sysroot: Option<&Path>, app: &str, meta: &ProxyEngineMeta) -> Result<(), String> {
    let mut w = JsonWriter::with_capacity(256 + meta.sub_url.len());
    w.begin_obj();
    w.kv_bool("enabled", meta.enabled);
    w.kv_str("mode", &meta.mode);
    w.kv_u64("webui_port", meta.webui_port as u64);
    w.kv_u64("tproxy_port", meta.tproxy_port as u64);
    if !meta.sub_url.is_empty() {
        w.kv_str("sub_url", &meta.sub_url);
    }
    if meta.sub_updated_at > 0 {
        w.kv_u64("sub_updated_at", meta.sub_updated_at);
    }
    w.end_obj();
    write_atomic_0600(
        &resolve_path(sysroot, &format!("/etc/ferro/proxy-{app}.json")),
        &w.into_string(),
    )
}

/// Render optional `table inet ferro_tproxy` nftables ruleset for transparent proxy engines
/// (`mode == "tproxy"`), bypassing reserved LAN/CGNAT subnets and `0xff` self-mark to prevent loops.
pub fn render_tproxy_nft(tproxy_port: u16, fwmark: u32) -> String {
    format!(
        "table inet ferro_tproxy\n\
delete table inet ferro_tproxy\n\
table inet ferro_tproxy {{\n\
    set reserved_v4 {{\n\
        type ipv4_addr\n\
        flags interval\n\
        elements = {{\n\
            0.0.0.0/8, 10.0.0.0/8, 100.64.0.0/10, 127.0.0.0/8,\n\
            169.254.0.0/16, 172.16.0.0/12, 192.168.0.0/16, 224.0.0.0/4, 240.0.0.0/4\n\
        }}\n\
    }}\n\
    set reserved_v6 {{\n\
        type ipv6_addr\n\
        flags interval\n\
        elements = {{ ::/128, ::1/128, fc00::/7, fe80::/10, ff00::/8 }}\n\
    }}\n\
    chain prerouting {{\n\
        type filter hook prerouting priority mangle; policy accept;\n\
        iifname != \"br-lan\" return\n\
        meta mark 0xff return\n\
        ip daddr @reserved_v4 return\n\
        ip6 daddr @reserved_v6 return\n\
        meta nfproto ipv4 meta l4proto {{ tcp, udp }} tproxy ip to :{tproxy_port} meta mark set 0x{fwmark:x} accept\n\
        meta nfproto ipv6 meta l4proto {{ tcp, udp }} tproxy ip6 to :{tproxy_port} meta mark set 0x{fwmark:x} accept\n\
    }}\n\
}}\n"
    )
}

fn ensure_proxy_config_nonempty(sysroot: Option<&Path>, app: &str) -> Result<(), String> {
    let (cfg_path, _, _, _, _) = proxy_engine_defaults(app);
    let full = resolve_path(sysroot, cfg_path);
    let content = fs::read_to_string(&full).map_err(|_| {
        format!("配置文件 {cfg_path} 不存在，请先填写有效配置再启动 {app}（已阻止透明代理黑洞）")
    })?;
    if content.trim().is_empty() {
        return Err(format!(
            "配置文件 {cfg_path} 为空，请先填写有效配置再启动 {app}（已阻止透明代理黑洞）"
        ));
    }
    if matches!(app, "sing-box" | "xray-core")
        && !matches!(JsonParser::parse(&content), Some(JVal::Obj(_)))
    {
        return Err(format!(
            "配置文件 {cfg_path} 不是合法 JSON 对象，已阻止启动 {app}"
        ));
    }
    Ok(())
}

/// Sync OpenWrt UCI `enabled` (and `conffile` for sing-box) so `/etc/init.d/sing-box start`
/// does not silently exit 0 without spawning the daemon!
fn ensure_proxy_uci_enabled(
    sysroot: Option<&Path>,
    app: &str,
    cfg_path: &str,
    enable: bool,
) -> Result<(), String> {
    let en_val = if enable { "1" } else { "0" };
    match app {
        "sing-box" => {
            let uci_path = resolve_path(sysroot, "/etc/config/sing-box");
            let raw = fs::read_to_string(&uci_path).unwrap_or_default();
            let mut doc = UciDoc::parse(&raw);
            let mut updated = false;
            for sec in &mut doc.sections {
                if sec.stype == "sing-box" {
                    sec.set_option("enabled", en_val);
                    sec.set_option("conffile", cfg_path);
                    updated = true;
                }
            }
            if !updated {
                let sec = doc.ensure_by_type_mut("sing-box", "main");
                sec.set_option("enabled", en_val);
                sec.set_option("conffile", cfg_path);
            }
            write_atomic_0600(&uci_path, &doc.render())?;
            if sysroot.is_none() {
                let _ = run_clean_status_timeout("uci", &["commit", "sing-box"], 3_000);
            }
        }
        "xray-core" => {
            for pkg in ["xray", "xray-core"] {
                let uci_path = resolve_path(sysroot, &format!("/etc/config/{pkg}"));
                if uci_path.exists() {
                    let raw = fs::read_to_string(&uci_path).unwrap_or_default();
                    let mut doc = UciDoc::parse(&raw);
                    if let Some(sec) = doc.sections.first_mut() {
                        sec.set_option("enabled", en_val);
                        let _ = write_atomic_0600(&uci_path, &doc.render());
                        if sysroot.is_none() {
                            let _ = run_clean_status_timeout("uci", &["commit", pkg], 3_000);
                        }
                    }
                }
            }
        }
        "mihomo" => {
            let uci_path = resolve_path(sysroot, "/etc/config/mihomo");
            if uci_path.exists() {
                let raw = fs::read_to_string(&uci_path).unwrap_or_default();
                let mut doc = UciDoc::parse(&raw);
                if let Some(sec) = doc.sections.first_mut() {
                    sec.set_option("enabled", en_val);
                    let _ = write_atomic_0600(&uci_path, &doc.render());
                    if sysroot.is_none() {
                        let _ = run_clean_status_timeout("uci", &["commit", "mihomo"], 3_000);
                    }
                }
            }
        }
        _ => {}
    }
    Ok(())
}

/// Return other proxy cores (`!= exclude_app`) that are currently alive AND configured in `tproxy` mode.
fn other_active_tproxy_cores(sysroot: Option<&Path>, exclude_app: &str) -> Vec<&'static str> {
    let proc_root = resolve_path(sysroot, "/proc");
    let mut active = Vec::new();
    for core in PROXY_ENGINES {
        if core == exclude_app {
            continue;
        }
        let (_, _, procs, _, _) = proxy_engine_defaults(core);
        let running = scan_proc_for_names(&proc_root, procs).is_some();
        if running && load_proxy_meta(sysroot, core).mode == "tproxy" {
            active.push(core);
        }
    }
    active
}

/// Tear down `inet ferro_tproxy` ONLY when no other proxy core is actively using `tproxy`.
fn should_teardown_tproxy(sysroot: Option<&Path>, exclude_app: &str) -> bool {
    other_active_tproxy_cores(sysroot, exclude_app).is_empty()
}

fn apply_tproxy_hooks_live(
    enable: bool,
    tproxy_port: u16,
    owner: Option<&str>,
) -> Result<(), String> {
    if !enable {
        let _ = run_clean_status_timeout(
            "nft",
            &["delete", "table", "inet", "ferro_tproxy"],
            5_000,
        );
        let _ = run_clean_status_timeout(
            "ip",
            &["rule", "del", "fwmark", "0x1", "lookup", "100"],
            5_000,
        );
        let _ = run_clean_status_timeout(
            "ip",
            &["-6", "rule", "del", "fwmark", "0x1", "lookup", "100"],
            5_000,
        );
        let _ = fs::remove_file(TPROXY_OWNER_FILE);
        return Ok(());
    }
    let _ = run_clean_status_timeout(
        "ip",
        &["rule", "del", "fwmark", "0x1", "lookup", "100"],
        5_000,
    );
    run_clean_status_timeout(
        "ip",
        &["rule", "add", "fwmark", "0x1", "lookup", "100"],
        5_000,
    )?;
    if let Err(e) = run_clean_status_timeout(
        "ip",
        &["route", "replace", "local", "0.0.0.0/0", "dev", "lo", "table", "100"],
        5_000,
    ) {
        let _ = apply_tproxy_hooks_live(false, tproxy_port, None);
        return Err(e);
    }
    let _ = run_clean_status_timeout(
        "ip",
        &["-6", "rule", "del", "fwmark", "0x1", "lookup", "100"],
        5_000,
    );
    let _ = run_clean_status_timeout(
        "ip",
        &["-6", "rule", "add", "fwmark", "0x1", "lookup", "100"],
        5_000,
    );
    let _ = run_clean_status_timeout(
        "ip",
        &["-6", "route", "replace", "local", "::/0", "dev", "lo", "table", "100"],
        5_000,
    );
    let script = render_tproxy_nft(tproxy_port, 1);
    if let Err(e) = run_nft_stdin(&script) {
        let _ = apply_tproxy_hooks_live(false, tproxy_port, None);
        return Err(e);
    }
    if let Some(own) = owner {
        let _ = write_atomic_0600(Path::new(TPROXY_OWNER_FILE), &format!("{own}\n"));
    }
    Ok(())
}

fn proxy_init_script(app: &str) -> Option<&'static str> {
    let init_candidates: &[&str] = match app {
        "sing-box" => &["/etc/init.d/sing-box"],
        "xray-core" => &["/etc/init.d/xray", "/etc/init.d/xray-core"],
        _ => &["/etc/init.d/mihomo"],
    };
    init_candidates.iter().find(|p| Path::new(p).exists()).copied()
}

fn stop_single_proxy_process_live(app: &str) {
    let (cfg_path, _, proc_names, _, _) = proxy_engine_defaults(app);
    let _ = ensure_proxy_uci_enabled(None, app, cfg_path, false);
    if let Some(init) = proxy_init_script(app) {
        let _ = run_clean_status_timeout(init, &["stop"], 8_000);
        let _ = run_clean_status_timeout(init, &["disable"], 5_000);
    }
    let pid_path = format!("/var/run/ferro-{app}.pid");
    stop_by_pidfile_or_proc(&pid_path, proc_names);
}

fn verify_proxy_started_and_stable(proc_names: &[&str]) -> bool {
    let deadline = Instant::now() + Duration::from_millis(1000);
    let mut saw_pid = false;
    while Instant::now() < deadline {
        if scan_proc_for_names(Path::new("/proc"), proc_names).is_some() {
            saw_pid = true;
            break;
        }
        thread::sleep(Duration::from_millis(100));
    }
    if !saw_pid {
        return false;
    }
    // Brief stability check to catch immediate crash on malformed config before mounting TPROXY.
    thread::sleep(Duration::from_millis(300));
    scan_proc_for_names(Path::new("/proc"), proc_names).is_some()
}

fn control_proxy_engine_live(
    app: &str,
    action: &str,
    meta: &ProxyEngineMeta,
) -> Result<(), String> {
    let _ctl_guard = lock_proxy_ctl();
    let (cfg_path, bins, proc_names, _, _) = proxy_engine_defaults(app);
    let init_opt = proxy_init_script(app);
    let pid_path = format!("/var/run/ferro-{app}.pid");
    let log_path = format!("/tmp/ferro-proxy-{app}.log");

    match action {
        "stop" => {
            stop_single_proxy_process_live(app);
            if should_teardown_tproxy(None, app) {
                let _ = apply_tproxy_hooks_live(false, meta.tproxy_port, None);
            }
            Ok(())
        }
        "start" | "restart" => {
            let Some(bin) = first_existing_path(None, bins) else {
                return Err(format!("未安装 {app} 核心程序"));
            };
            // Verify config exists & is non-empty BEFORE touching processes or mounting TPROXY!
            if let Err(e) = ensure_proxy_config_nonempty(None, app) {
                if should_teardown_tproxy(None, app) {
                    let _ = apply_tproxy_hooks_live(false, meta.tproxy_port, None);
                }
                return Err(e);
            }

            // Enforce single-active proxy core in tproxy mode: stop any other running tproxy core cleanly.
            if meta.mode == "tproxy" {
                for other in other_active_tproxy_cores(None, app) {
                    stop_single_proxy_process_live(other);
                    let _g = lock_store();
                    let mut other_meta = load_proxy_meta(None, other);
                    if other_meta.enabled {
                        other_meta.enabled = false;
                        let _ = save_proxy_meta(None, other, &other_meta);
                    }
                }
            }

            // Always cleanly stop any existing instance of `app` (and wait up to 1.5s) to prevent EADDRINUSE.
            if action == "restart" || scan_proc_for_names(Path::new("/proc"), proc_names).is_some() {
                stop_single_proxy_process_live(app);
            }

            // Ensure UCI enabled='1' (especially for OpenWrt `/etc/init.d/sing-box`).
            let _ = ensure_proxy_uci_enabled(None, app, cfg_path, true);

            let mut launched_alive = false;
            if let Some(init) = init_opt {
                let _ = run_clean_status_timeout(init, &["enable"], 5_000);
                if run_clean_status_timeout(init, &["start"], 10_000).is_ok() {
                    let init_deadline = Instant::now() + Duration::from_millis(800);
                    while Instant::now() < init_deadline {
                        if scan_proc_for_names(Path::new("/proc"), proc_names).is_some() {
                            launched_alive = true;
                            break;
                        }
                        thread::sleep(Duration::from_millis(100));
                    }
                }
            }

            // Fallback to direct detached launch if no init script OR init script exited 0 without spawning!
            if !launched_alive {
                let args: Vec<&str> = match app {
                    "sing-box" => vec!["run", "-c", cfg_path],
                    "xray-core" => vec!["run", "-c", cfg_path],
                    _ => vec!["-d", "/etc/mihomo", "-f", cfg_path],
                };
                if let Err(e) = spawn_detached_logged(&bin, &args, &log_path, &pid_path) {
                    if should_teardown_tproxy(None, app) {
                        let _ = apply_tproxy_hooks_live(false, meta.tproxy_port, None);
                    }
                    return Err(e);
                }
            }

            // Verify proxy process ACTUALLY started and stays alive BEFORE mounting `ferro_tproxy`!
            if !verify_proxy_started_and_stable(proc_names) {
                if should_teardown_tproxy(None, app) {
                    let _ = apply_tproxy_hooks_live(false, meta.tproxy_port, None);
                }
                let secret_hold = proxy_log_secrets(meta);
                let sec_refs: Vec<&str> = secret_hold.iter().map(|s| s.as_str()).collect();
                let recent_logs = collect_app_logs(None, app, proc_names, &sec_refs);
                let hint = recent_logs
                    .iter()
                    .rev()
                    .take(3)
                    .cloned()
                    .collect::<Vec<_>>()
                    .into_iter()
                    .rev()
                    .collect::<Vec<_>>()
                    .join(" | ");
                return Err(if hint.is_empty() {
                    format!("{app} 进程启动失败或立即退出，已撤回透明代理规则防止断网")
                } else {
                    format!("{app} 进程启动失败（已撤回透明代理防断网）：{hint}")
                });
            }

            if meta.mode == "tproxy" {
                apply_tproxy_hooks_live(true, meta.tproxy_port, Some(app))?;
            } else if should_teardown_tproxy(None, app) {
                let _ = apply_tproxy_hooks_live(false, meta.tproxy_port, None);
            }
            Ok(())
        }
        _ => Ok(()),
    }
}

// ===========================================================================
// App Catalog Overview (`?app=all`) & Per-App Detail Builders
// ===========================================================================

#[derive(Default)]
struct AppSummaryEntry {
    id: &'static str,
    zh_name: &'static str,
    category: &'static str,
    installed: bool,
    running: bool,
    has_native_config: bool,
    webui_port: u16,
    webui_path: &'static str,
    route_hint: &'static str,
    mode: String,
    summary: String,
    tproxy_port: u16,
    has_sub_url: bool,
    sub_url_host: String,
    sub_url_preview: String,
    sub_updated_at: u64,
}

fn collect_all_apps_summary(sysroot: Option<&Path>) -> Vec<AppSummaryEntry> {
    let proc_root = resolve_path(sysroot, "/proc");
    let mut list = Vec::with_capacity(11);

    // 1. tailscale
    {
        let installed = any_path_exists(
            sysroot,
            &["/usr/sbin/tailscale", "/usr/bin/tailscale", "/usr/sbin/tailscaled"],
        );
        let running = scan_proc_for_names(&proc_root, &["tailscaled"]).is_some();
        let live = probe_tailscale_live(sysroot, installed);
        list.push(AppSummaryEntry {
            id: "tailscale",
            zh_name: "Tailscale 异地组网",
            category: "mesh_remote",
            installed,
            running,
            has_native_config: true,
            webui_port: 0,
            webui_path: "",
            route_hint: "",
            mode: String::new(),
            summary: tailscale_summary(installed, running, &live),
            ..Default::default()
        });
    }

    // 2. zerotier
    {
        let installed = any_path_exists(
            sysroot,
            &[
                "/usr/bin/zerotier-one",
                "/usr/sbin/zerotier-one",
                "/usr/bin/zerotier-cli",
            ],
        );
        let running = scan_proc_for_names(&proc_root, &["zerotier-one"]).is_some();
        let cfg = load_zerotier_config(sysroot);
        let summary = if !installed {
            "未安装".to_string()
        } else if running {
            format!("运行中 · 已配置 {} 个网络", cfg.networks.len())
        } else {
            format!("已安装未运行 · {} 个网络", cfg.networks.len())
        };
        list.push(AppSummaryEntry {
            id: "zerotier",
            zh_name: "ZeroTier 虚拟局域网",
            category: "mesh_remote",
            installed,
            running,
            has_native_config: true,
            webui_port: 0,
            webui_path: "",
            route_hint: "",
            mode: String::new(),
            summary,
            ..Default::default()
        });
    }

    // 3. frpc
    {
        let installed = any_path_exists(sysroot, &["/usr/bin/frpc", "/usr/sbin/frpc"]);
        let running = scan_proc_for_names(&proc_root, &["frpc"]).is_some();
        let cfg = load_frpc_config(sysroot);
        let summary = if !installed {
            "未安装".to_string()
        } else if !cfg.server_addr.is_empty() {
            format!(
                "{}:{} · {} 条映射",
                cfg.server_addr,
                cfg.server_port,
                cfg.proxies.len()
            )
        } else if running {
            "运行中".to_string()
        } else {
            "已安装待配置".to_string()
        };
        list.push(AppSummaryEntry {
            id: "frpc",
            zh_name: "FRP 内网穿透客户端",
            category: "mesh_remote",
            installed,
            running,
            has_native_config: true,
            webui_port: 0,
            webui_path: "",
            route_hint: "",
            mode: String::new(),
            summary,
            ..Default::default()
        });
    }

    // 4. aria2
    {
        let installed = any_path_exists(sysroot, &["/usr/bin/aria2c", "/usr/sbin/aria2c"]);
        let running = scan_proc_for_names(&proc_root, &["aria2c"]).is_some();
        let cfg = load_aria2_config(sysroot);
        let summary = if !installed {
            "未安装".to_string()
        } else if running {
            format!("运行中 · RPC :{} · {}", cfg.rpc_listen_port, cfg.dir)
        } else {
            format!("已安装未运行 · RPC :{}", cfg.rpc_listen_port)
        };
        list.push(AppSummaryEntry {
            id: "aria2",
            zh_name: "Aria2 离线下载引擎",
            category: "storage_dl",
            installed,
            running,
            has_native_config: true,
            webui_port: 0,
            webui_path: "",
            route_hint: "",
            mode: String::new(),
            summary,
            ..Default::default()
        });
    }

    // 5-7. sing-box / xray-core / mihomo
    for (id, zh_name) in [
        ("sing-box", "Sing-box 透明代理核心"),
        ("xray-core", "Xray-core 代理引擎"),
        ("mihomo", "Mihomo (Clash Meta) 代理核心"),
    ] {
        let (_, bins, procs, _, _) = proxy_engine_defaults(id);
        let installed = any_path_exists(sysroot, bins);
        let running = scan_proc_for_names(&proc_root, procs).is_some();
        let meta = load_proxy_meta(sysroot, id);
        let webui_port = if installed { meta.webui_port } else { 0 };
        let webui_path = if webui_port > 0 { "/ui" } else { "" };
        let summary = if !installed {
            "未安装".to_string()
        } else if running {
            format!("运行中 · {} 模式", meta.mode.to_ascii_uppercase())
        } else {
            format!("已安装未启动 · {} 模式", meta.mode.to_ascii_uppercase())
        };
        list.push(AppSummaryEntry {
            id,
            zh_name,
            category: "proxy_sec",
            installed,
            running,
            has_native_config: true,
            webui_port,
            webui_path,
            route_hint: "#security/proxy",
            mode: meta.mode,
            summary,
            tproxy_port: meta.tproxy_port,
            has_sub_url: !meta.sub_url.is_empty(),
            sub_url_host: extract_sub_url_host(&meta.sub_url),
            sub_url_preview: redact_sub_url(&meta.sub_url),
            sub_updated_at: meta.sub_updated_at,
        });
    }

    // 8. lucky
    {
        let installed = any_path_exists(sysroot, &["/usr/bin/lucky", "/usr/sbin/lucky"]);
        let running = scan_proc_for_names(&proc_root, &["lucky"]).is_some();
        let summary = if !installed {
            "未安装".to_string()
        } else if running {
            format!("运行中 · WebUI :{DEFAULT_LUCKY_PORT}")
        } else {
            "已安装未运行".to_string()
        };
        list.push(AppSummaryEntry {
            id: "lucky",
            zh_name: "Lucky 反代与全能网络工具",
            category: "mesh_remote",
            installed,
            running,
            has_native_config: true,
            webui_port: if installed { DEFAULT_LUCKY_PORT } else { 0 },
            webui_path: if installed { "/" } else { "" },
            route_hint: "",
            mode: String::new(),
            summary,
            ..Default::default()
        });
    }

    // 9. ddnsto
    {
        let installed = any_path_exists(sysroot, &["/usr/sbin/ddnstod", "/usr/bin/ddnstod"]);
        let running = scan_proc_for_names(&proc_root, &["ddnstod"]).is_some();
        list.push(AppSummaryEntry {
            id: "ddnsto",
            zh_name: "DDNSTO 远程控制",
            category: "mesh_remote",
            installed,
            running,
            has_native_config: false,
            webui_port: 0,
            webui_path: "",
            route_hint: "#security/ddnsto",
            mode: String::new(),
            summary: if !installed {
                "未安装".to_string()
            } else if running {
                "运行中 · 远程穿透在线".to_string()
            } else {
                "已安装未运行".to_string()
            },
            ..Default::default()
        });
    }

    // 10. prplmesh
    {
        let installed = any_path_exists(
            sysroot,
            &[
                "/opt/prplmesh",
                "/usr/bin/prplmesh-helper",
                "/etc/init.d/prplmesh",
            ],
        );
        let running = scan_proc_for_names(
            &proc_root,
            &["beerocks_controller", "beerocks_agent", "prplmesh"],
        )
        .is_some();
        list.push(AppSummaryEntry {
            id: "prplmesh",
            zh_name: "EasyMesh 异品牌组网 (prplMesh)",
            category: "mesh_remote",
            installed,
            running,
            has_native_config: false,
            webui_port: 0,
            webui_path: "",
            route_hint: "#wireless/mesh",
            mode: String::new(),
            summary: if !installed {
                "未安装".to_string()
            } else if running {
                "运行中 · EasyMesh 协议栈活跃".to_string()
            } else {
                "已安装未运行".to_string()
            },
            ..Default::default()
        });
    }

    // 11. ipsec-gw
    {
        let installed = resolve_path(sysroot, "/usr/sbin/ipsec-gw-ctl").exists();
        let enabled = resolve_path(sysroot, "/etc/ipsec-gw/enabled").exists();
        let running = if sysroot.is_some() {
            enabled
        } else {
            enabled && scan_proc_for_names(&proc_root, &["charon", "charon-systemd"]).is_some()
        };
        list.push(AppSummaryEntry {
            id: "ipsec-gw",
            zh_name: "硬件加速 IPsec 代理网关",
            category: "proxy_sec",
            installed,
            running,
            has_native_config: false,
            webui_port: 0,
            webui_path: "",
            route_hint: "#security/proxy",
            mode: String::new(),
            summary: if !installed {
                "未安装".to_string()
            } else if running {
                "运行中 · BTTL SEC 硬件加密加速".to_string()
            } else if enabled {
                "已开启 · 隧道未运行".to_string()
            } else {
                "已内置 · 待开启".to_string()
            },
            ..Default::default()
        });
    }

    list
}

fn write_logs_array(w: &mut JsonWriter, logs: &[String]) {
    w.key_arr("logs");
    for l in logs {
        w.val_str(l);
    }
    w.end_arr();
}

fn render_app_detail_json(
    app: &str,
    sysroot: Option<&Path>,
    board: &BoardCapabilities,
    extra_action: Option<&str>,
    applied_live: Option<bool>,
    message: Option<&str>,
) -> String {
    render_app_detail_json_with_version(
        app,
        sysroot,
        board,
        extra_action,
        applied_live,
        message,
        None,
    )
}

fn render_app_detail_json_with_version(
    app: &str,
    sysroot: Option<&Path>,
    board: &BoardCapabilities,
    extra_action: Option<&str>,
    applied_live: Option<bool>,
    message: Option<&str>,
    version: Option<&str>,
) -> String {
    render_app_detail_json_ex(
        app,
        sysroot,
        board,
        extra_action,
        applied_live,
        message,
        None,
        version,
    )
}

#[allow(clippy::too_many_arguments)]
fn render_app_detail_json_ex(
    app: &str,
    sysroot: Option<&Path>,
    board: &BoardCapabilities,
    extra_action: Option<&str>,
    applied_live: Option<bool>,
    message: Option<&str>,
    tailscale_login_url_fallback: Option<&str>,
    version: Option<&str>,
) -> String {
    let proc_root = resolve_path(sysroot, "/proc");
    let mut w = JsonWriter::with_capacity(1024);
    w.begin_obj();
    w.kv_bool("ok", true);
    w.kv_str("board_id", &board.board_id);
    w.kv_str("compatible", &board.compatible);
    w.kv_str("app", app);

    match app {
        "tailscale" => {
            let installed = any_path_exists(
                sysroot,
                &["/usr/sbin/tailscale", "/usr/bin/tailscale", "/usr/sbin/tailscaled"],
            );
            let pid = scan_proc_for_names(&proc_root, &["tailscaled"]);
            let pref = load_tailscale_pref(sysroot);
            let mut live = probe_tailscale_live(sysroot, installed);
            if live.login_url.is_empty() {
                if let Some(fb) = tailscale_login_url_fallback {
                    if !fb.is_empty() {
                        live.login_url = fb.to_string();
                    }
                }
            }
            let logs = collect_app_logs(sysroot, "tailscale", &["tailscale", "tailscaled"], &[]);
            let hostname = if !pref.hostname.is_empty() {
                pref.hostname.clone()
            } else {
                live.hostname.clone()
            };
            w.kv_str("zh_name", "Tailscale 异地组网");
            w.kv_bool("installed", installed);
            w.kv_bool("running", pid.is_some());
            w.kv_u64("pid", pid.unwrap_or(0) as u64);
            w.kv_u64("webui_port", 0);
            w.kv_str("webui_path", "");
            w.kv_str("route_hint", "");
            w.kv_str("summary", &tailscale_summary(installed, pid.is_some(), &live));
            w.kv_bool("online", live.online);
            w.kv_str("backend_state", &live.backend_state);
            w.kv_str("tailscale_ip", &live.tailscale_ip);
            w.key_arr("tailscale_ips");
            for ip in &live.tailscale_ips {
                w.val_str(ip);
            }
            w.end_arr();
            w.kv_str("login_url", &live.login_url);
            w.kv_str("hostname", &hostname);
            w.kv_str("advertise_routes", &pref.advertise_routes);
            w.kv_bool("advertise_exit_node", pref.advertise_exit_node);
            w.kv_bool("accept_routes", pref.accept_routes);
            w.kv_bool("has_auth_key", pref.has_auth_key);
            w.key_arr("peers");
            for p in &live.peers {
                w.begin_obj();
                w.kv_str("hostname", &p.hostname);
                w.kv_str("dns_name", &p.dns_name);
                w.kv_str("ip", &p.ip);
                w.kv_str("os", &p.os);
                w.kv_bool("online", p.online);
                w.kv_u64("rx_bytes", p.rx_bytes);
                w.kv_u64("tx_bytes", p.tx_bytes);
                w.kv_bool("direct", p.direct);
                w.kv_str("relay", &p.relay);
                w.end_obj();
            }
            w.end_arr();
            write_logs_array(&mut w, &logs);
        }
        "zerotier" => {
            let installed = any_path_exists(
                sysroot,
                &[
                    "/usr/bin/zerotier-one",
                    "/usr/sbin/zerotier-one",
                    "/usr/bin/zerotier-cli",
                ],
            );
            let pid = scan_proc_for_names(&proc_root, &["zerotier-one"]);
            let cfg = load_zerotier_config(sysroot);
            let live_nets = probe_zerotier_live(sysroot, installed);
            let logs = collect_app_logs(sysroot, "zerotier", &["zerotier"], &[]);
            let summary = if !installed {
                "未安装".to_string()
            } else if pid.is_some() {
                format!("运行中 · {} 个配置网络 / {} 个活跃网络", cfg.networks.len(), live_nets.len())
            } else {
                "已安装未运行".to_string()
            };
            w.kv_str("zh_name", "ZeroTier 虚拟局域网");
            w.kv_bool("installed", installed);
            w.kv_bool("running", pid.is_some());
            w.kv_u64("pid", pid.unwrap_or(0) as u64);
            w.kv_u64("webui_port", 0);
            w.kv_str("webui_path", "");
            w.kv_str("route_hint", "");
            w.kv_str("summary", &summary);
            w.kv_bool("enabled", cfg.enabled);
            w.key_arr("networks");
            for n in &cfg.networks {
                w.val_str(n);
            }
            w.end_arr();
            w.key_arr("live_networks");
            for ln in &live_nets {
                w.begin_obj();
                w.kv_str("id", &ln.id);
                w.kv_str("name", &ln.name);
                w.kv_str("mac", &ln.mac);
                w.kv_str("status", &ln.status);
                w.kv_str("type", &ln.net_type);
                w.kv_str("dev", &ln.dev);
                w.kv_str("assigned_ips", &ln.assigned_ips);
                w.end_obj();
            }
            w.end_arr();
            write_logs_array(&mut w, &logs);
        }
        "frpc" => {
            let installed = any_path_exists(sysroot, &["/usr/bin/frpc", "/usr/sbin/frpc"]);
            let pid = scan_proc_for_names(&proc_root, &["frpc"]);
            let cfg = load_frpc_config(sysroot);
            let secrets = [cfg.token.as_str()];
            let logs = collect_app_logs(sysroot, "frpc", &["frpc"], &secrets);
            let summary = if !installed {
                "未安装".to_string()
            } else if !cfg.server_addr.is_empty() {
                format!("{}:{} · {} 条映射", cfg.server_addr, cfg.server_port, cfg.proxies.len())
            } else {
                "已安装待配置".to_string()
            };
            w.kv_str("zh_name", "FRP 内网穿透客户端");
            w.kv_bool("installed", installed);
            w.kv_bool("running", pid.is_some());
            w.kv_u64("pid", pid.unwrap_or(0) as u64);
            w.kv_u64("webui_port", 0);
            w.kv_str("webui_path", "");
            w.kv_str("route_hint", "");
            w.kv_str("summary", &summary);
            w.kv_bool("enabled", cfg.enabled);
            w.kv_str("server_addr", &cfg.server_addr);
            w.kv_u64("server_port", cfg.server_port as u64);
            w.kv_bool("has_token", !cfg.token.is_empty());
            w.key_arr("proxies");
            for p in &cfg.proxies {
                w.begin_obj();
                w.kv_str("name", &p.name);
                w.kv_str("type", &p.proxy_type);
                w.kv_str("local_ip", &p.local_ip);
                w.kv_u64("local_port", p.local_port as u64);
                w.kv_u64("remote_port", p.remote_port as u64);
                w.key_arr("custom_domains");
                for d in &p.custom_domains {
                    w.val_str(d);
                }
                w.end_arr();
                w.end_obj();
            }
            w.end_arr();
            write_logs_array(&mut w, &logs);
        }
        "aria2" => {
            let installed = any_path_exists(sysroot, &["/usr/bin/aria2c", "/usr/sbin/aria2c"]);
            let pid = scan_proc_for_names(&proc_root, &["aria2c"]);
            let cfg = load_aria2_config(sysroot);
            let secrets = [cfg.rpc_secret.as_str()];
            let logs = collect_app_logs(sysroot, "aria2", &["aria2"], &secrets);
            let summary = if !installed {
                "未安装".to_string()
            } else if pid.is_some() {
                format!("运行中 · RPC :{} · {}", cfg.rpc_listen_port, cfg.dir)
            } else {
                format!("已安装未运行 · RPC :{}", cfg.rpc_listen_port)
            };
            w.kv_str("zh_name", "Aria2 离线下载引擎");
            w.kv_bool("installed", installed);
            w.kv_bool("running", pid.is_some());
            w.kv_u64("pid", pid.unwrap_or(0) as u64);
            w.kv_u64("webui_port", 0);
            w.kv_str("webui_path", "");
            w.kv_str("route_hint", "");
            w.kv_str("summary", &summary);
            w.kv_bool("enabled", cfg.enabled);
            w.kv_str("dir", &cfg.dir);
            w.kv_u64("rpc_listen_port", cfg.rpc_listen_port as u64);
            w.kv_bool("has_secret", !cfg.rpc_secret.is_empty());
            w.kv_u64("max_concurrent_downloads", cfg.max_concurrent_downloads as u64);
            write_logs_array(&mut w, &logs);
        }
        "sing-box" | "xray-core" | "mihomo" => {
            let (cfg_path, bins, procs, _, _) = proxy_engine_defaults(app);
            let installed = any_path_exists(sysroot, bins);
            let pid = scan_proc_for_names(&proc_root, procs);
            let meta = load_proxy_meta(sysroot, app);
            let cfg_content =
                fs::read_to_string(resolve_path(sysroot, cfg_path)).unwrap_or_default();
            let secret_hold = proxy_log_secrets(&meta);
            let sec_refs: Vec<&str> = secret_hold.iter().map(|s| s.as_str()).collect();
            let logs = collect_app_logs(sysroot, app, procs, &sec_refs);
            let zh_name = match app {
                "sing-box" => "Sing-box 透明代理核心",
                "xray-core" => "Xray-core 代理引擎",
                _ => "Mihomo (Clash Meta) 代理核心",
            };
            let webui_path = if meta.webui_port > 0 { "/ui" } else { "" };
            let summary = if !installed {
                "未安装".to_string()
            } else if pid.is_some() {
                format!("运行中 · {} 模式", meta.mode.to_ascii_uppercase())
            } else {
                format!("已安装未启动 · {} 模式", meta.mode.to_ascii_uppercase())
            };
            w.kv_str("zh_name", zh_name);
            w.kv_bool("installed", installed);
            w.kv_bool("running", pid.is_some());
            w.kv_u64("pid", pid.unwrap_or(0) as u64);
            w.kv_u64("webui_port", meta.webui_port as u64);
            w.kv_str("webui_path", webui_path);
            w.kv_str("route_hint", "#security/proxy");
            w.kv_str("summary", &summary);
            w.kv_bool("enabled", meta.enabled);
            w.kv_str("mode", &meta.mode);
            w.kv_u64("tproxy_port", meta.tproxy_port as u64);
            w.kv_str("self_mark", TPROXY_SELF_MARK);
            w.kv_bool("has_sub_url", !meta.sub_url.is_empty());
            w.kv_str("sub_url_host", &extract_sub_url_host(&meta.sub_url));
            w.kv_str("sub_url_preview", &redact_sub_url(&meta.sub_url));
            w.kv_u64("sub_updated_at", meta.sub_updated_at);
            w.kv_str("config_path", cfg_path);
            w.kv_str("config_content", &cfg_content);
            w.kv_u64("config_bytes", cfg_content.len() as u64);
            write_logs_array(&mut w, &logs);
        }
        "lucky" => {
            let installed = any_path_exists(sysroot, &["/usr/bin/lucky", "/usr/sbin/lucky"]);
            let pid = scan_proc_for_names(&proc_root, &["lucky"]);
            let logs = collect_app_logs(sysroot, "lucky", &["lucky"], &[]);
            let summary = if !installed {
                "未安装".to_string()
            } else if pid.is_some() {
                format!("运行中 · WebUI :{DEFAULT_LUCKY_PORT}")
            } else {
                "已安装未运行".to_string()
            };
            w.kv_str("zh_name", "Lucky 反代与全能网络工具");
            w.kv_bool("installed", installed);
            w.kv_bool("running", pid.is_some());
            w.kv_u64("pid", pid.unwrap_or(0) as u64);
            w.kv_bool("enabled", pid.is_some());
            w.kv_u64("webui_port", DEFAULT_LUCKY_PORT as u64);
            w.kv_str("webui_path", "/");
            w.kv_str("route_hint", "");
            w.kv_str("summary", &summary);
            write_logs_array(&mut w, &logs);
        }
        "ddnsto" => {
            let installed = any_path_exists(sysroot, &["/usr/sbin/ddnstod", "/usr/bin/ddnstod"]);
            let pid = scan_proc_for_names(&proc_root, &["ddnstod"]);
            let logs = collect_app_logs(sysroot, "ddnsto", &["ddnsto", "ddnstod"], &[]);
            w.kv_str("zh_name", "DDNSTO 远程控制");
            w.kv_bool("installed", installed);
            w.kv_bool("running", pid.is_some());
            w.kv_u64("pid", pid.unwrap_or(0) as u64);
            w.kv_bool("has_native_config", false);
            w.kv_u64("webui_port", 0);
            w.kv_str("webui_path", "");
            w.kv_str("route_hint", "#security/ddnsto");
            w.kv_str(
                "summary",
                if pid.is_some() { "运行中" } else if installed { "已安装未运行" } else { "未安装" },
            );
            write_logs_array(&mut w, &logs);
        }
        "prplmesh" => {
            let installed = any_path_exists(
                sysroot,
                &["/opt/prplmesh", "/usr/bin/prplmesh-helper", "/etc/init.d/prplmesh"],
            );
            let pid = scan_proc_for_names(
                &proc_root,
                &["beerocks_controller", "beerocks_agent", "prplmesh"],
            );
            let logs = collect_app_logs(sysroot, "prplmesh", &["prplmesh", "beerocks"], &[]);
            w.kv_str("zh_name", "EasyMesh 异品牌组网 (prplMesh)");
            w.kv_bool("installed", installed);
            w.kv_bool("running", pid.is_some());
            w.kv_u64("pid", pid.unwrap_or(0) as u64);
            w.kv_bool("has_native_config", false);
            w.kv_u64("webui_port", 0);
            w.kv_str("webui_path", "");
            w.kv_str("route_hint", "#wireless/mesh");
            w.kv_str(
                "summary",
                if pid.is_some() { "运行中" } else if installed { "已安装未运行" } else { "未安装" },
            );
            write_logs_array(&mut w, &logs);
        }
        _ => {
            // ipsec-gw
            let installed = resolve_path(sysroot, "/usr/sbin/ipsec-gw-ctl").exists();
            let enabled = resolve_path(sysroot, "/etc/ipsec-gw/enabled").exists();
            let running = if sysroot.is_some() {
                enabled
            } else {
                enabled && scan_proc_for_names(&proc_root, &["charon", "charon-systemd"]).is_some()
            };
            let logs = collect_app_logs(sysroot, "ipsec-gw", &["ipsec-gw", "charon", "swanctl"], &[]);
            w.kv_str("zh_name", "硬件加速 IPsec 代理网关");
            w.kv_bool("installed", installed);
            w.kv_bool("running", running);
            w.kv_u64("pid", 0);
            w.kv_bool("has_native_config", false);
            w.kv_u64("webui_port", 0);
            w.kv_str("webui_path", "");
            w.kv_str("route_hint", "#security/proxy");
            w.kv_str(
                "summary",
                if running {
                    "运行中 · 硬件加密加速"
                } else if enabled {
                    "已开启 · 隧道未运行"
                } else if installed {
                    "已内置 · 待开启"
                } else {
                    "未安装"
                },
            );
            write_logs_array(&mut w, &logs);
        }
    }

    if let Some(act) = extra_action {
        w.kv_str("action", act);
    }
    if let Some(live) = applied_live {
        w.kv_bool("applied_live", live);
    }
    if let Some(ver) = version {
        w.kv_str("version", ver);
    }
    if let Some(msg) = message {
        w.kv_str("message", msg);
    }
    w.end_obj();
    w.into_string()
}

// ===========================================================================
// Public HTTP Handlers
// ===========================================================================

/// `GET /api/system/app-config?app=all|<id>` — inspect all 11 curated apps or detailed
/// redacted native configuration, live peers/networks, and last 60 redacted log lines.
pub fn handle_app_config_get(
    req: &HttpRequest,
    sysroot: Option<&Path>,
    board: &BoardCapabilities,
) -> HttpResponse {
    let req_id = req.request_id();
    let app_q = req
        .query_param_decoded("app")
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty());

    // Lock-free read: all config files are replaced atomically via `write_atomic_0600`, so GET
    // NEVER blocks behind slow external CLI commands (e.g. `tailscale up` or `init.d`).
    if app_q.is_none() || app_q.as_deref() == Some("all") {
        let apps = collect_all_apps_summary(sysroot);
        let mut w = JsonWriter::with_capacity(2048);
        w.begin_obj();
        w.kv_bool("ok", true);
        w.kv_str("board_id", &board.board_id);
        w.kv_str("compatible", &board.compatible);
        w.key_arr("apps");
        for a in &apps {
            w.begin_obj();
            w.kv_str("id", a.id);
            w.kv_str("zh_name", a.zh_name);
            w.kv_str("category", a.category);
            w.kv_bool("installed", a.installed);
            w.kv_bool("running", a.running);
            w.kv_bool("has_native_config", a.has_native_config);
            w.kv_u64("webui_port", a.webui_port as u64);
            w.kv_str("webui_path", a.webui_path);
            w.kv_str("route_hint", a.route_hint);
            w.kv_str("mode", &a.mode);
            w.kv_str("summary", &a.summary);
            if PROXY_ENGINES.contains(&a.id) {
                w.kv_u64("tproxy_port", a.tproxy_port as u64);
                w.kv_str("self_mark", TPROXY_SELF_MARK);
                w.kv_bool("has_sub_url", a.has_sub_url);
                w.kv_str("sub_url_host", &a.sub_url_host);
                w.kv_str("sub_url_preview", &a.sub_url_preview);
                w.kv_u64("sub_updated_at", a.sub_updated_at);
            }
            w.end_obj();
        }
        w.end_arr();
        w.end_obj();
        return HttpResponse::json(200, w.into_string());
    }

    let Some(app) = canonical_app_id(app_q.as_deref().unwrap_or("")) else {
        return HttpResponse::error_json(
            400,
            "VALIDATION_ERROR",
            "unsupported app id",
            &req_id,
        );
    };
    HttpResponse::json(
        200,
        render_app_detail_json(app, sysroot, board, None, None, None),
    )
}

/// `POST /api/system/app-config` — configure, start, stop, restart, logout, or fetch redacted
/// logs for native zero-SSH plugins (`tailscale`, `zerotier`, `frpc`, `aria2`, `sing-box`,
/// `xray-core`, `mihomo`, `lucky`).
pub fn handle_app_config_post(
    req: &HttpRequest,
    sysroot: Option<&Path>,
    board: &BoardCapabilities,
    req_id: &str,
) -> HttpResponse {
    let body = String::from_utf8_lossy(&req.body);
    let Some(root) = JsonParser::parse(&body) else {
        return HttpResponse::error_json(400, "VALIDATION_ERROR", "invalid JSON body", req_id);
    };
    let app_raw = root
        .get("app")
        .and_then(|v| v.as_str())
        .unwrap_or("");
    let Some(app) = canonical_app_id(app_raw) else {
        return HttpResponse::error_json(400, "VALIDATION_ERROR", "unsupported app id", req_id);
    };
    let action = root
        .get("action")
        .and_then(|v| v.as_str())
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "save".to_string());
    if !matches!(
        action.as_str(),
        "save" | "start" | "stop" | "restart" | "logout" | "logs" | "fetch_sub" | "install_mihomo"
    ) {
        return HttpResponse::error_json(
            400,
            "VALIDATION_ERROR",
            "action must be save, start, stop, restart, logout, logs, fetch_sub, or install_mihomo",
            req_id,
        );
    }
    if action == "install_mihomo" && app != "mihomo" {
        return HttpResponse::error_json(
            400,
            "VALIDATION_ERROR",
            "install_mihomo is only supported for mihomo",
            req_id,
        );
    }
    if action == "fetch_sub" && !PROXY_ENGINES.contains(&app) {
        return HttpResponse::error_json(
            400,
            "VALIDATION_ERROR",
            "fetch_sub is only supported for sing-box, xray-core, and mihomo",
            req_id,
        );
    }

    // NEVER hold `APP_STORE_LOCK` across blocking external commands; each handler acquires
    // `lock_store()` ONLY around brief local config file load/save sections.
    if action == "logs" {
        let (keywords, secret_hold): (&[&str], Vec<String>) = match app {
            "tailscale" => (&["tailscale", "tailscaled"], Vec::new()),
            "zerotier" => (&["zerotier"], Vec::new()),
            "frpc" => {
                let c = load_frpc_config(sysroot);
                (&["frpc"], vec![c.token])
            }
            "aria2" => {
                let c = load_aria2_config(sysroot);
                (&["aria2"], vec![c.rpc_secret])
            }
            "sing-box" => (&["sing-box"], proxy_log_secrets(&load_proxy_meta(sysroot, "sing-box"))),
            "xray-core" => (
                &["xray", "xray-core"],
                proxy_log_secrets(&load_proxy_meta(sysroot, "xray-core")),
            ),
            "mihomo" => (&["mihomo"], proxy_log_secrets(&load_proxy_meta(sysroot, "mihomo"))),
            "lucky" => (&["lucky"], Vec::new()),
            "ddnsto" => (&["ddnsto", "ddnstod"], Vec::new()),
            "prplmesh" => (&["prplmesh", "beerocks"], Vec::new()),
            _ => (&["ipsec-gw", "charon", "swanctl"], Vec::new()),
        };
        let sec_refs: Vec<&str> = secret_hold.iter().map(|s| s.as_str()).collect();
        let logs = collect_app_logs(sysroot, app, keywords, &sec_refs);
        let joined = logs.join("\n");
        let mut w = JsonWriter::with_capacity(joined.len() + 256);
        w.begin_obj();
        w.kv_bool("ok", true);
        w.kv_str("board_id", &board.board_id);
        w.kv_str("compatible", &board.compatible);
        w.kv_str("app", app);
        w.kv_str("action", "logs");
        w.kv_u64("count", logs.len() as u64);
        write_logs_array(&mut w, &logs);
        w.kv_str("log", &joined);
        w.end_obj();
        return HttpResponse::json(200, w.into_string());
    }

    match app {
        "tailscale" => handle_tailscale_post(&root, &action, sysroot, board, req_id),
        "zerotier" => handle_zerotier_post(&root, &action, sysroot, board, req_id),
        "frpc" => handle_frpc_post(&root, &action, sysroot, board, req_id),
        "aria2" => handle_aria2_post(&root, &action, sysroot, board, req_id),
        "sing-box" | "xray-core" | "mihomo" => {
            handle_proxy_engine_post(app, &root, &action, sysroot, board, req_id)
        }
        "lucky" => handle_lucky_post(&action, sysroot, board, req_id),
        _ => HttpResponse::error_json(
            400,
            "USE_DEDICATED_ROUTE",
            "该组件拥有独立管理页面，请使用其专用接口进行配置",
            req_id,
        ),
    }
}

fn handle_tailscale_post(
    root: &JVal,
    action: &str,
    sysroot: Option<&Path>,
    board: &BoardCapabilities,
    req_id: &str,
) -> HttpResponse {
    let mut auth_key_arg: Option<String> = None;
    let prev_has_auth_key: bool;
    let pref = {
        let _guard = lock_store();
        let mut pref = load_tailscale_pref(sysroot);
        prev_has_auth_key = pref.has_auth_key;

        if matches!(action, "save" | "start" | "restart") {
            if root.has_key("hostname") {
                let h = root
                    .get("hostname")
                    .and_then(|v| v.as_str())
                    .map(|s| s.trim())
                    .unwrap_or("");
                if !h.is_empty() && !is_valid_hostname(h) {
                    return HttpResponse::error_json(
                        400,
                        "VALIDATION_ERROR",
                        "invalid tailscale hostname",
                        req_id,
                    );
                }
                pref.hostname = h.to_string();
            }
            if root.has_key("advertise_routes") {
                let raw_routes = root
                    .get("advertise_routes")
                    .and_then(|v| v.as_str())
                    .map(|s| s.trim())
                    .unwrap_or("");
                let mut valid_routes = Vec::new();
                for part in raw_routes.split(',').map(|s| s.trim()).filter(|s| !s.is_empty()) {
                    if !is_valid_cidr(part) || valid_routes.len() >= 32 {
                        return HttpResponse::error_json(
                            400,
                            "VALIDATION_ERROR",
                            "advertise_routes must be comma-separated valid CIDRs",
                            req_id,
                        );
                    }
                    valid_routes.push(part.to_string());
                }
                pref.advertise_routes = valid_routes.join(",");
            }
            if root.has_key("advertise_exit_node") {
                if let Some(b) = root
                    .get("advertise_exit_node")
                    .and_then(|v| v.as_bool_flex())
                {
                    pref.advertise_exit_node = b;
                }
            }
            if root.has_key("accept_routes") {
                if let Some(b) = root.get("accept_routes").and_then(|v| v.as_bool_flex()) {
                    pref.accept_routes = b;
                }
            }
            let clear_auth_key = root
                .get("clear_auth_key")
                .and_then(|v| v.as_bool_flex())
                .unwrap_or(false);
            if clear_auth_key {
                pref.has_auth_key = false;
            } else if let Some(ak) = root.get("auth_key").and_then(|v| v.as_str()) {
                let trimmed = ak.trim();
                if !trimmed.is_empty() {
                    if trimmed.len() > 256
                        || trimmed.starts_with('-')
                        || has_control_chars(trimmed)
                        || trimmed.chars().any(|c| c.is_ascii_whitespace())
                    {
                        return HttpResponse::error_json(
                            400,
                            "VALIDATION_ERROR",
                            "invalid tailscale auth_key",
                            req_id,
                        );
                    }
                    pref.has_auth_key = true;
                    auth_key_arg = Some(trimmed.to_string());
                }
            }
        } else if action == "logout" {
            pref.has_auth_key = false;
        }

        if let Err(e) = save_tailscale_pref(sysroot, &pref) {
            return HttpResponse::error_json(500, "CONFIG_WRITE_ERROR", &e, req_id);
        }
        pref
        // `_guard` is DROPPED here BEFORE running any blocking `tailscale` CLI command!
    };

    let mut fallback_login_url = String::new();
    let mut needs_browser_auth = false;

    let applied_live = if sysroot.is_none() {
        let Some(bin) = first_existing_path(None, &["/usr/sbin/tailscale", "/usr/bin/tailscale"])
        else {
            return HttpResponse::error_json(
                409,
                "NOT_INSTALLED",
                "未安装 Tailscale (/usr/sbin/tailscale)",
                req_id,
            );
        };
        let init_exists = Path::new("/etc/init.d/tailscale").exists();
        match action {
            "stop" => {
                let _ = run_clean_status_timeout(&bin, &["down"], 6_000);
                if init_exists {
                    let _ = run_clean_status_timeout("/etc/init.d/tailscale", &["stop"], 8_000);
                }
            }
            "logout" => {
                if let Err(e) = run_clean_status_timeout(&bin, &["logout"], 8_000) {
                    return HttpResponse::error_json(500, "SERVICE_CONTROL_ERROR", &e, req_id);
                }
            }
            "save" | "start" | "restart" => {
                if init_exists {
                    let _ = run_clean_status_timeout("/etc/init.d/tailscale", &["enable"], 5_000);
                    let _ = run_clean_status_timeout(
                        "/etc/init.d/tailscale",
                        &[if action == "restart" { "restart" } else { "start" }],
                        8_000,
                    );
                }
                let args = build_tailscale_up_args(&pref, auth_key_arg.as_deref());
                let arg_refs: Vec<&str> = args.iter().map(|s| s.as_str()).collect();
                // Run `tailscale up` with bounded `--timeout<=8s` AND hard process timeout WITHOUT
                // holding `APP_STORE_LOCK`, then immediately inspect `tailscale status --json`
                // so interactive login URLs (`AuthURL`) are surfaced immediately without hanging!
                let up_res = crate::live_hw::run_cmd_capture_timeout(&bin, &arg_refs, 8_500);
                let live_after = probe_tailscale_live(None, true);

                match up_res {
                    Ok((0, stdout, stderr)) => {
                        if live_after.login_url.is_empty() {
                            let combined = format!("{stdout}\n{stderr}");
                            fallback_login_url = extract_tailscale_auth_url(&combined);
                        }
                        if !live_after.login_url.is_empty() || !fallback_login_url.is_empty() {
                            needs_browser_auth = true;
                        }
                    }
                    Ok((code, stdout, stderr)) => {
                        let combined = format!("{stdout}\n{stderr}");
                        if live_after.login_url.is_empty() {
                            fallback_login_url = extract_tailscale_auth_url(&combined);
                        }
                        let has_login = !live_after.login_url.is_empty()
                            || !fallback_login_url.is_empty()
                            || live_after.backend_state == "NeedsLogin";
                        if has_login {
                            needs_browser_auth = true;
                        } else if !live_after.online {
                            if auth_key_arg.is_some() {
                                let _g = lock_store();
                                let mut revert = load_tailscale_pref(None);
                                revert.has_auth_key = prev_has_auth_key;
                                let _ = save_tailscale_pref(None, &revert);
                            }
                            let raw_err = stderr
                                .lines()
                                .chain(stdout.lines())
                                .find(|l| !l.trim().is_empty())
                                .unwrap_or("tailscale up failed");
                            let secrets = [auth_key_arg.as_deref().unwrap_or("")];
                            let clean = sanitize_app_log_line(raw_err, &secrets);
                            return HttpResponse::error_json(
                                500,
                                "SERVICE_CONTROL_ERROR",
                                &format!("tailscale up exited ({code}): {clean}"),
                                req_id,
                            );
                        }
                    }
                    Err(timeout_err) => {
                        let has_login = !live_after.login_url.is_empty()
                            || live_after.backend_state == "NeedsLogin";
                        if has_login {
                            needs_browser_auth = true;
                        } else if !live_after.online {
                            if auth_key_arg.is_some() {
                                let _g = lock_store();
                                let mut revert = load_tailscale_pref(None);
                                revert.has_auth_key = prev_has_auth_key;
                                let _ = save_tailscale_pref(None, &revert);
                            }
                            let secrets = [auth_key_arg.as_deref().unwrap_or("")];
                            let clean = sanitize_app_log_line(&timeout_err, &secrets);
                            return HttpResponse::error_json(
                                500,
                                "SERVICE_CONTROL_ERROR",
                                &clean,
                                req_id,
                            );
                        }
                    }
                }
            }
            _ => {}
        }
        true
    } else {
        false
    };

    let msg = if needs_browser_auth {
        "已发起 Tailscale 浏览器授权，请点击下方登录链接完成登录"
    } else {
        match action {
            "stop" => "Tailscale 已下线停止",
            "logout" => "Tailscale 已退出当前账号登录",
            "restart" => "Tailscale 已重启并重新上线",
            _ => "Tailscale 配置已应用",
        }
    };
    HttpResponse::json(
        200,
        render_app_detail_json_ex(
            "tailscale",
            sysroot,
            board,
            Some(action),
            Some(applied_live),
            Some(msg),
            if fallback_login_url.is_empty() {
                None
            } else {
                Some(fallback_login_url.as_str())
            },
            None,
        ),
    )
}

fn handle_zerotier_post(
    root: &JVal,
    action: &str,
    sysroot: Option<&Path>,
    board: &BoardCapabilities,
    req_id: &str,
) -> HttpResponse {
    if action == "logout" {
        return HttpResponse::error_json(
            400,
            "VALIDATION_ERROR",
            "logout is not supported for zerotier",
            req_id,
        );
    }
    let cfg_path = resolve_path(sysroot, "/etc/config/zerotier");

    if action == "save" {
        let enabled_upd = if root.has_key("enabled") {
            match root.get("enabled").and_then(|v| v.as_bool_flex()) {
                Some(b) => Some(b),
                None => {
                    return HttpResponse::error_json(
                        400,
                        "VALIDATION_ERROR",
                        "invalid enabled value",
                        req_id,
                    );
                }
            }
        } else {
            None
        };

        let nets_upd: Option<Vec<String>> = if root.has_key("networks") {
            let mut parsed = Vec::new();
            let mut seen = BTreeSet::new();
            let push_one = |s: &str, parsed: &mut Vec<String>, seen: &mut BTreeSet<String>| -> Result<(), ()> {
                let norm = s.trim().to_ascii_lowercase();
                if norm.is_empty() {
                    return Ok(());
                }
                if !is_valid_zerotier_nwid(&norm) || parsed.len() >= MAX_ZEROTIER_NETS {
                    return Err(());
                }
                if seen.insert(norm.clone()) {
                    parsed.push(norm);
                }
                Ok(())
            };
            match root.get("networks") {
                Some(JVal::Arr(arr)) => {
                    for item in arr {
                        let Some(s) = item.as_str() else {
                            return HttpResponse::error_json(
                                400,
                                "VALIDATION_ERROR",
                                "zerotier network ID must be a 16-char hex string",
                                req_id,
                            );
                        };
                        if push_one(s, &mut parsed, &mut seen).is_err() {
                            return HttpResponse::error_json(
                                400,
                                "VALIDATION_ERROR",
                                "zerotier network ID must be exactly 16 hex characters",
                                req_id,
                            );
                        }
                    }
                }
                Some(JVal::Str(s)) => {
                    for tok in s.split(|c: char| matches!(c, ',' | '\n' | '\r' | ' ' | '\t')) {
                        if push_one(tok, &mut parsed, &mut seen).is_err() {
                            return HttpResponse::error_json(
                                400,
                                "VALIDATION_ERROR",
                                "zerotier network ID must be exactly 16 hex characters",
                                req_id,
                            );
                        }
                    }
                }
                _ => {
                    return HttpResponse::error_json(
                        400,
                        "VALIDATION_ERROR",
                        "networks must be an array or comma-separated string of 16-hex IDs",
                        req_id,
                    );
                }
            }
            Some(parsed)
        } else {
            None
        };

        {
            let _guard = lock_store();
            let raw = fs::read_to_string(&cfg_path).unwrap_or_default();
            let mut doc = UciDoc::parse(&raw);
            {
                let sec = doc.ensure_by_type_mut("zerotier", "sample_config");
                if let Some(b) = enabled_upd {
                    sec.set_option("enabled", if b { "1" } else { "0" });
                }
                if let Some(ref nets) = nets_upd {
                    sec.set_list("join", nets);
                }
            }
            if let Err(e) = write_atomic_0600(&cfg_path, &doc.render()) {
                return HttpResponse::error_json(500, "UCI_WRITE_ERROR", &e, req_id);
            }
        }
    } else if matches!(action, "start" | "stop") {
        let _guard = lock_store();
        let raw = fs::read_to_string(&cfg_path).unwrap_or_default();
        let mut doc = UciDoc::parse(&raw);
        let sec = doc.ensure_by_type_mut("zerotier", "sample_config");
        sec.set_option("enabled", if action == "start" { "1" } else { "0" });
        let _ = write_atomic_0600(&cfg_path, &doc.render());
    }

    let cfg_now = load_zerotier_config(sysroot);
    let applied_live = if sysroot.is_none() {
        if matches!(action, "save" | "start" | "stop") {
            let _ = run_clean_status("uci", &["commit", "zerotier"]);
        }
        let init = Path::new("/etc/init.d/zerotier");
        if !init.exists() {
            return HttpResponse::error_json(
                409,
                "NOT_INSTALLED",
                "未找到 /etc/init.d/zerotier 服务脚本",
                req_id,
            );
        }
        match action {
            "stop" => {
                let _ = run_clean_status("/etc/init.d/zerotier", &["stop"]);
                let _ = run_clean_status("/etc/init.d/zerotier", &["disable"]);
            }
            "start" | "restart" => {
                let _ = run_clean_status("/etc/init.d/zerotier", &["enable"]);
                if let Err(e) = run_clean_status("/etc/init.d/zerotier", &[action]) {
                    return HttpResponse::error_json(500, "SERVICE_CONTROL_ERROR", &e, req_id);
                }
            }
            "save" => {
                if cfg_now.enabled {
                    let _ = run_clean_status("/etc/init.d/zerotier", &["enable"]);
                    if let Err(e) = run_clean_status("/etc/init.d/zerotier", &["restart"]) {
                        return HttpResponse::error_json(500, "SERVICE_CONTROL_ERROR", &e, req_id);
                    }
                } else {
                    let _ = run_clean_status("/etc/init.d/zerotier", &["stop"]);
                    let _ = run_clean_status("/etc/init.d/zerotier", &["disable"]);
                }
            }
            _ => {}
        }
        true
    } else {
        false
    };

    let msg = match action {
        "stop" => "ZeroTier 服务已停止",
        "start" => "ZeroTier 服务已启动",
        "restart" => "ZeroTier 服务已重启",
        _ => "ZeroTier 配置已保存并同步",
    };
    HttpResponse::json(
        200,
        render_app_detail_json(
            "zerotier",
            sysroot,
            board,
            Some(action),
            Some(applied_live),
            Some(msg),
        ),
    )
}

fn handle_frpc_post(
    root: &JVal,
    action: &str,
    sysroot: Option<&Path>,
    board: &BoardCapabilities,
    req_id: &str,
) -> HttpResponse {
    if action == "logout" {
        return HttpResponse::error_json(
            400,
            "VALIDATION_ERROR",
            "logout is not supported for frpc",
            req_id,
        );
    }
    let mut cfg = load_frpc_config(sysroot);

    if action == "save" {
        if root.has_key("enabled") {
            match root.get("enabled").and_then(|v| v.as_bool_flex()) {
                Some(b) => cfg.enabled = b,
                None => {
                    return HttpResponse::error_json(
                        400,
                        "VALIDATION_ERROR",
                        "invalid enabled value",
                        req_id,
                    );
                }
            }
        }
        if let Some(addr_v) = root.get("server_addr").or_else(|| root.get("serverAddr")) {
            let addr = addr_v.as_str().map(|s| s.trim()).unwrap_or("");
            if !addr.is_empty() && !is_valid_host_or_ip(addr) {
                return HttpResponse::error_json(
                    400,
                    "VALIDATION_ERROR",
                    "invalid frpc server_addr",
                    req_id,
                );
            }
            cfg.server_addr = addr.to_string();
        }
        if let Some(port_v) = root.get("server_port").or_else(|| root.get("serverPort")) {
            match port_v.as_u64_flex() {
                Some(p) if (1..=65535).contains(&p) => cfg.server_port = p as u16,
                _ => {
                    return HttpResponse::error_json(
                        400,
                        "VALIDATION_ERROR",
                        "server_port must be 1..65535",
                        req_id,
                    );
                }
            }
        }
        let clear_token = root
            .get("clear_token")
            .and_then(|v| v.as_bool_flex())
            .unwrap_or(false);
        if clear_token {
            cfg.token.clear();
        } else if let Some(tok) = root
            .get("token")
            .or_else(|| root.get("auth_token"))
            .and_then(|v| v.as_str())
        {
            if !tok.is_empty() {
                if tok.len() > 256 || has_control_chars(tok) {
                    return HttpResponse::error_json(
                        400,
                        "VALIDATION_ERROR",
                        "invalid frpc token",
                        req_id,
                    );
                }
                cfg.token = tok.to_string();
            }
        }
        if let Some(proxies_v) = root.get("proxies") {
            let Some(arr) = proxies_v.as_arr() else {
                return HttpResponse::error_json(
                    400,
                    "VALIDATION_ERROR",
                    "proxies must be an array",
                    req_id,
                );
            };
            if arr.len() > MAX_FRPC_PROXIES {
                return HttpResponse::error_json(
                    400,
                    "VALIDATION_ERROR",
                    "too many frpc proxies (max 128)",
                    req_id,
                );
            }
            let mut next_proxies = Vec::with_capacity(arr.len());
            let mut seen_names = BTreeSet::new();
            for item in arr {
                let name = item
                    .get("name")
                    .and_then(|v| v.as_str())
                    .map(|s| s.trim())
                    .unwrap_or("");
                if !is_valid_proxy_name(name) || !seen_names.insert(name.to_string()) {
                    return HttpResponse::error_json(
                        400,
                        "VALIDATION_ERROR",
                        "invalid or duplicate proxy name",
                        req_id,
                    );
                }
                let ptype = item
                    .get("type")
                    .and_then(|v| v.as_str())
                    .map(|s| s.trim().to_ascii_lowercase())
                    .unwrap_or_else(|| "tcp".to_string());
                if !matches!(
                    ptype.as_str(),
                    "tcp" | "udp" | "http" | "https" | "stcp" | "xtcp"
                ) {
                    return HttpResponse::error_json(
                        400,
                        "VALIDATION_ERROR",
                        "proxy type must be tcp, udp, http, https, stcp, or xtcp",
                        req_id,
                    );
                }
                let local_ip = item
                    .get("local_ip")
                    .or_else(|| item.get("localIP"))
                    .and_then(|v| v.as_str())
                    .map(|s| s.trim())
                    .filter(|s| !s.is_empty())
                    .unwrap_or("127.0.0.1");
                if !is_valid_host_or_ip(local_ip) {
                    return HttpResponse::error_json(
                        400,
                        "VALIDATION_ERROR",
                        "invalid proxy local_ip",
                        req_id,
                    );
                }
                let Some(local_port) = item
                    .get("local_port")
                    .or_else(|| item.get("localPort"))
                    .and_then(|v| v.as_u64_flex())
                    .filter(|&p| (1..=65535).contains(&p))
                else {
                    return HttpResponse::error_json(
                        400,
                        "VALIDATION_ERROR",
                        "invalid proxy local_port",
                        req_id,
                    );
                };
                let remote_port = item
                    .get("remote_port")
                    .or_else(|| item.get("remotePort"))
                    .and_then(|v| v.as_u64_flex())
                    .unwrap_or(0);
                if remote_port > 65535
                    || (matches!(ptype.as_str(), "tcp" | "udp") && remote_port == 0)
                {
                    return HttpResponse::error_json(
                        400,
                        "VALIDATION_ERROR",
                        "invalid proxy remote_port",
                        req_id,
                    );
                }
                let mut domains = Vec::new();
                if let Some(dv) = item
                    .get("custom_domains")
                    .or_else(|| item.get("customDomains"))
                {
                    match dv {
                        JVal::Arr(darr) => {
                            for d in darr {
                                if let Some(ds) = d.as_str() {
                                    let t = ds.trim();
                                    if !t.is_empty() {
                                        if !is_valid_domain(t) {
                                            return HttpResponse::error_json(
                                                400,
                                                "VALIDATION_ERROR",
                                                "invalid custom_domain",
                                                req_id,
                                            );
                                        }
                                        domains.push(t.to_string());
                                    }
                                }
                            }
                        }
                        JVal::Str(ds) => {
                            for t in ds.split(',').map(|x| x.trim()).filter(|x| !x.is_empty()) {
                                if !is_valid_domain(t) {
                                    return HttpResponse::error_json(
                                        400,
                                        "VALIDATION_ERROR",
                                        "invalid custom_domain",
                                        req_id,
                                    );
                                }
                                domains.push(t.to_string());
                            }
                        }
                        _ => {}
                    }
                }
                next_proxies.push(FrpcProxy {
                    name: name.to_string(),
                    proxy_type: ptype,
                    local_ip: local_ip.to_string(),
                    local_port: local_port as u16,
                    remote_port: remote_port as u16,
                    custom_domains: domains,
                });
            }
            cfg.proxies = next_proxies;
        }

        let _guard = lock_store();
        if let Err(e) = write_atomic_0600(
            &resolve_path(sysroot, "/etc/frp/frpc.toml"),
            &render_frpc_toml(&cfg),
        ) {
            return HttpResponse::error_json(500, "CONFIG_WRITE_ERROR", &e, req_id);
        }
        if let Err(e) = save_frpc_meta(sysroot, cfg.enabled) {
            return HttpResponse::error_json(500, "CONFIG_WRITE_ERROR", &e, req_id);
        }
    } else if action == "start" {
        let _guard = lock_store();
        cfg.enabled = true;
        let _ = save_frpc_meta(sysroot, true);
    } else if action == "stop" {
        let _guard = lock_store();
        cfg.enabled = false;
        let _ = save_frpc_meta(sysroot, false);
    }

    let applied_live = if sysroot.is_none() {
        let init_exists = Path::new("/etc/init.d/frpc").exists();
        let bin_opt = first_existing_path(None, &["/usr/bin/frpc", "/usr/sbin/frpc"]);
        let want_run = match action {
            "stop" => false,
            "start" | "restart" => true,
            _ => cfg.enabled,
        };
        if !want_run {
            if init_exists {
                let _ = run_clean_status("/etc/init.d/frpc", &["stop"]);
                let _ = run_clean_status("/etc/init.d/frpc", &["disable"]);
            }
            stop_by_pidfile_or_proc("/var/run/ferro-frpc.pid", &["frpc"]);
        } else {
            let Some(bin) = bin_opt else {
                return HttpResponse::error_json(
                    409,
                    "NOT_INSTALLED",
                    "未安装 FRPC (/usr/bin/frpc)",
                    req_id,
                );
            };
            if init_exists {
                let _ = run_clean_status("/etc/init.d/frpc", &["enable"]);
                if let Err(e) = run_clean_status("/etc/init.d/frpc", &["restart"]) {
                    return HttpResponse::error_json(500, "SERVICE_CONTROL_ERROR", &e, req_id);
                }
            } else {
                stop_by_pidfile_or_proc("/var/run/ferro-frpc.pid", &["frpc"]);
                if let Err(e) = spawn_detached_logged(
                    &bin,
                    &["-c", "/etc/frp/frpc.toml"],
                    "/tmp/ferro-proxy-frpc.log",
                    "/var/run/ferro-frpc.pid",
                ) {
                    return HttpResponse::error_json(500, "SERVICE_CONTROL_ERROR", &e, req_id);
                }
            }
        }
        true
    } else {
        false
    };

    let msg = match action {
        "stop" => "FRPC 客户端已停止",
        "start" => "FRPC 客户端已启动",
        "restart" => "FRPC 客户端已重启",
        _ => "FRPC 配置 (/etc/frp/frpc.toml) 已保存",
    };
    HttpResponse::json(
        200,
        render_app_detail_json("frpc", sysroot, board, Some(action), Some(applied_live), Some(msg)),
    )
}

fn handle_aria2_post(
    root: &JVal,
    action: &str,
    sysroot: Option<&Path>,
    board: &BoardCapabilities,
    req_id: &str,
) -> HttpResponse {
    if action == "logout" {
        return HttpResponse::error_json(
            400,
            "VALIDATION_ERROR",
            "logout is not supported for aria2",
            req_id,
        );
    }
    let cfg_path = resolve_path(sysroot, "/etc/config/aria2");

    if action == "save" {
        let enabled_upd = if root.has_key("enabled") {
            match root.get("enabled").and_then(|v| v.as_bool_flex()) {
                Some(b) => Some(b),
                None => {
                    return HttpResponse::error_json(
                        400,
                        "VALIDATION_ERROR",
                        "invalid enabled value",
                        req_id,
                    );
                }
            }
        } else {
            None
        };
        let dir_upd = if root.has_key("dir") {
            let d = root
                .get("dir")
                .and_then(|v| v.as_str())
                .map(|s| s.trim())
                .unwrap_or("");
            if !d.starts_with('/') || d.len() > 256 || d.contains("..") || has_control_chars(d) {
                return HttpResponse::error_json(
                    400,
                    "VALIDATION_ERROR",
                    "dir must be a clean absolute path without '..'",
                    req_id,
                );
            }
            Some(d.to_string())
        } else {
            None
        };
        let port_upd = if root.has_key("rpc_listen_port") {
            match root.get("rpc_listen_port").and_then(|v| v.as_u64_flex()) {
                Some(p) if (1..=65535).contains(&p) => Some(p as u16),
                _ => {
                    return HttpResponse::error_json(
                        400,
                        "VALIDATION_ERROR",
                        "rpc_listen_port must be 1..65535",
                        req_id,
                    );
                }
            }
        } else {
            None
        };
        let max_conc_upd = if root.has_key("max_concurrent_downloads") {
            match root
                .get("max_concurrent_downloads")
                .and_then(|v| v.as_u64_flex())
            {
                Some(n) if (1..=64).contains(&n) => Some(n as u32),
                _ => {
                    return HttpResponse::error_json(
                        400,
                        "VALIDATION_ERROR",
                        "max_concurrent_downloads must be 1..64",
                        req_id,
                    );
                }
            }
        } else {
            None
        };
        let clear_secret = root
            .get("clear_secret")
            .and_then(|v| v.as_bool_flex())
            .unwrap_or(false);
        let secret_upd = root.get("rpc_secret").and_then(|v| v.as_str());
        if let Some(s) = secret_upd {
            if s.len() > 128 || has_control_chars(s) {
                return HttpResponse::error_json(
                    400,
                    "VALIDATION_ERROR",
                    "invalid rpc_secret",
                    req_id,
                );
            }
        }

        {
            let _guard = lock_store();
            let raw = fs::read_to_string(&cfg_path).unwrap_or_default();
            let mut doc = UciDoc::parse(&raw);
            {
                let sec = doc.ensure_by_type_mut("aria2", "main");
                if let Some(b) = enabled_upd {
                    sec.set_option("enabled", if b { "1" } else { "0" });
                }
                if let Some(ref d) = dir_upd {
                    sec.set_option("dir", d);
                }
                if let Some(p) = port_upd {
                    sec.set_option("rpc_listen_port", &p.to_string());
                }
                if let Some(m) = max_conc_upd {
                    sec.set_option("max_concurrent_downloads", &m.to_string());
                }
                if clear_secret {
                    sec.delete_option("rpc_secret");
                    sec.set_option("rpc_auth_method", "none");
                } else if let Some(s) = secret_upd {
                    if !s.is_empty() {
                        sec.set_option("rpc_secret", s);
                        sec.set_option("rpc_auth_method", "token");
                    }
                }
                sec.set_option("rpc_listen_all", "true");
            }
            if let Err(e) = write_atomic_0600(&cfg_path, &doc.render()) {
                return HttpResponse::error_json(500, "UCI_WRITE_ERROR", &e, req_id);
            }
        }
    } else if matches!(action, "start" | "stop") {
        let _guard = lock_store();
        let raw = fs::read_to_string(&cfg_path).unwrap_or_default();
        let mut doc = UciDoc::parse(&raw);
        let sec = doc.ensure_by_type_mut("aria2", "main");
        sec.set_option("enabled", if action == "start" { "1" } else { "0" });
        let _ = write_atomic_0600(&cfg_path, &doc.render());
    }

    let cfg_now = load_aria2_config(sysroot);
    let applied_live = if sysroot.is_none() {
        if matches!(action, "save" | "start" | "stop") {
            let _ = run_clean_status("uci", &["commit", "aria2"]);
        }
        let init = Path::new("/etc/init.d/aria2");
        if !init.exists() {
            return HttpResponse::error_json(
                409,
                "NOT_INSTALLED",
                "未找到 /etc/init.d/aria2 服务脚本",
                req_id,
            );
        }
        match action {
            "stop" => {
                let _ = run_clean_status("/etc/init.d/aria2", &["stop"]);
                let _ = run_clean_status("/etc/init.d/aria2", &["disable"]);
            }
            "start" | "restart" => {
                let _ = run_clean_status("/etc/init.d/aria2", &["enable"]);
                if let Err(e) = run_clean_status("/etc/init.d/aria2", &[action]) {
                    return HttpResponse::error_json(500, "SERVICE_CONTROL_ERROR", &e, req_id);
                }
            }
            "save" => {
                if cfg_now.enabled {
                    let _ = run_clean_status("/etc/init.d/aria2", &["enable"]);
                    if let Err(e) = run_clean_status("/etc/init.d/aria2", &["restart"]) {
                        return HttpResponse::error_json(500, "SERVICE_CONTROL_ERROR", &e, req_id);
                    }
                } else {
                    let _ = run_clean_status("/etc/init.d/aria2", &["stop"]);
                    let _ = run_clean_status("/etc/init.d/aria2", &["disable"]);
                }
            }
            _ => {}
        }
        true
    } else {
        false
    };

    let msg = match action {
        "stop" => "Aria2 下载服务已停止",
        "start" => "Aria2 下载服务已启动",
        "restart" => "Aria2 下载服务已重启",
        _ => "Aria2 配置已保存",
    };
    HttpResponse::json(
        200,
        render_app_detail_json("aria2", sysroot, board, Some(action), Some(applied_live), Some(msg)),
    )
}

fn handle_proxy_engine_post(
    app: &str,
    root: &JVal,
    action: &str,
    sysroot: Option<&Path>,
    board: &BoardCapabilities,
    req_id: &str,
) -> HttpResponse {
    if action == "logout" {
        return HttpResponse::error_json(
            400,
            "VALIDATION_ERROR",
            "logout is not supported for proxy engines",
            req_id,
        );
    }
    if action == "install_mihomo" {
        if app != "mihomo" {
            return HttpResponse::error_json(
                400,
                "VALIDATION_ERROR",
                "install_mihomo is only supported for mihomo",
                req_id,
            );
        }
        let requested_tag = match root.get("version").or_else(|| root.get("tag")) {
            Some(v) => {
                let s = v.as_str().map(|x| x.trim()).unwrap_or("");
                if s.is_empty() {
                    None
                } else if is_valid_release_tag(s) {
                    Some(s.to_string())
                } else {
                    return HttpResponse::error_json(
                        400,
                        "VALIDATION_ERROR",
                        "invalid mihomo version tag",
                        req_id,
                    );
                }
            }
            None => None,
        };
        if sysroot.is_some() {
            let ver = requested_tag.as_deref().unwrap_or("dry-run");
            return HttpResponse::json(
                200,
                render_app_detail_json_with_version(
                    "mihomo",
                    sysroot,
                    board,
                    Some("install_mihomo"),
                    Some(false),
                    Some("测试模式已校验 Mihomo 安装参数（未发起网络下载）"),
                    Some(ver),
                ),
            );
        }
        return match install_mihomo_live(requested_tag.as_deref()) {
            Ok(ver) => {
                let msg = format!("Mihomo ({ver}) 已安装至 /usr/bin/mihomo");
                HttpResponse::json(
                    200,
                    render_app_detail_json_with_version(
                        "mihomo",
                        None,
                        board,
                        Some("install_mihomo"),
                        Some(true),
                        Some(&msg),
                        Some(&ver),
                    ),
                )
            }
            Err(e) => HttpResponse::error_json(500, "INSTALL_ERROR", &e, req_id),
        };
    }

    let (cfg_path, _, procs, _, _) = proxy_engine_defaults(app);

    if action == "fetch_sub" {
        let existing_meta = load_proxy_meta(sysroot, app);
        let sub_url = match root.get("sub_url") {
            Some(v) => {
                let Some(raw_s) = v.as_str() else {
                    return HttpResponse::error_json(
                        400,
                        "VALIDATION_ERROR",
                        "sub_url must be a string",
                        req_id,
                    );
                };
                if raw_s.is_empty() {
                    if existing_meta.sub_url.is_empty() {
                        return HttpResponse::error_json(
                            400,
                            "VALIDATION_ERROR",
                            "请先填写机场订阅链接",
                            req_id,
                        );
                    }
                    existing_meta.sub_url.clone()
                } else {
                    match validate_sub_url(raw_s) {
                        Ok(u) => u,
                        Err(e) => {
                            return HttpResponse::error_json(400, "VALIDATION_ERROR", &e, req_id);
                        }
                    }
                }
            }
            None => {
                if existing_meta.sub_url.is_empty() {
                    return HttpResponse::error_json(
                        400,
                        "VALIDATION_ERROR",
                        "请先填写机场订阅链接",
                        req_id,
                    );
                }
                match validate_sub_url(&existing_meta.sub_url) {
                    Ok(u) => u,
                    Err(e) => {
                        return HttpResponse::error_json(400, "VALIDATION_ERROR", &e, req_id);
                    }
                }
            }
        };

        let preview = redact_sub_url(&sub_url);
        let now_ts = unix_now_sec();

        if sysroot.is_some() {
            {
                let _guard = lock_store();
                let mut meta = load_proxy_meta(sysroot, app);
                meta.sub_url = sub_url;
                meta.sub_updated_at = now_ts;
                if let Err(e) = save_proxy_meta(sysroot, app, &meta) {
                    return HttpResponse::error_json(500, "CONFIG_WRITE_ERROR", &e, req_id);
                }
            }
            let msg = format!("测试模式已校验并保存订阅地址（{preview}，未发起网络请求）");
            return HttpResponse::json(
                200,
                render_app_detail_json(
                    app,
                    sysroot,
                    board,
                    Some("fetch_sub"),
                    Some(false),
                    Some(&msg),
                ),
            );
        }

        let payload = match fetch_sub_live(app, &sub_url) {
            Ok(p) => p,
            Err(e) => return HttpResponse::error_json(502, "SUB_FETCH_ERROR", &e, req_id),
        };
        let kb = (payload.len() + 1023) / 1024;
        let updated_meta = {
            let _guard = lock_store();
            let full_cfg_path = resolve_path(None, cfg_path);
            if let Err(e) = write_atomic_0600(&full_cfg_path, &payload) {
                return HttpResponse::error_json(500, "CONFIG_WRITE_ERROR", &e, req_id);
            }
            let mut meta = load_proxy_meta(None, app);
            meta.sub_url = sub_url;
            meta.sub_updated_at = now_ts;
            if let Err(e) = save_proxy_meta(None, app, &meta) {
                return HttpResponse::error_json(500, "CONFIG_WRITE_ERROR", &e, req_id);
            }
            meta
        };

        let was_running = scan_proc_for_names(Path::new("/proc"), procs).is_some();
        if was_running {
            if let Err(e) = control_proxy_engine_live(app, "restart", &updated_meta) {
                return HttpResponse::error_json(500, "SERVICE_CONTROL_ERROR", &e, req_id);
            }
        }
        let msg = if was_running {
            format!("订阅已拉取（{kb} KB · {preview}），并已自动重载运行中的 {app}")
        } else {
            format!("订阅已拉取（{kb} KB · {preview}）并写入 {cfg_path}，点击「启动核心」生效")
        };
        return HttpResponse::json(
            200,
            render_app_detail_json(app, None, board, Some("fetch_sub"), Some(true), Some(&msg)),
        );
    }

    let explicit_restart = if root.has_key("restart") {
        root.get("restart").and_then(|v| v.as_bool_flex())
    } else {
        None
    };

    let (meta, prev_enabled) = {
        let _guard = lock_store();
        let mut meta = load_proxy_meta(sysroot, app);
        let prev_enabled = meta.enabled;

        if action == "save" {
            if root.has_key("enabled") {
                match root.get("enabled").and_then(|v| v.as_bool_flex()) {
                    Some(b) => meta.enabled = b,
                    None => {
                        return HttpResponse::error_json(
                            400,
                            "VALIDATION_ERROR",
                            "invalid enabled value",
                            req_id,
                        );
                    }
                }
            }
            if root.has_key("mode") {
                let mode = root
                    .get("mode")
                    .and_then(|v| v.as_str())
                    .map(|s| s.trim().to_ascii_lowercase())
                    .unwrap_or_default();
                if !matches!(mode.as_str(), "tproxy" | "tun" | "mixed") {
                    return HttpResponse::error_json(
                        400,
                        "VALIDATION_ERROR",
                        "mode must be tproxy, tun, or mixed",
                        req_id,
                    );
                }
                meta.mode = mode;
            }
            if root.has_key("webui_port") {
                match root.get("webui_port").and_then(|v| v.as_u64_flex()) {
                    Some(p) if p <= 65535 => meta.webui_port = p as u16,
                    _ => {
                        return HttpResponse::error_json(
                            400,
                            "VALIDATION_ERROR",
                            "webui_port must be 0..65535",
                            req_id,
                        );
                    }
                }
            }
            if root.has_key("tproxy_port") {
                match root.get("tproxy_port").and_then(|v| v.as_u64_flex()) {
                    Some(p) if (1..=65535).contains(&p) => meta.tproxy_port = p as u16,
                    _ => {
                        return HttpResponse::error_json(
                            400,
                            "VALIDATION_ERROR",
                            "tproxy_port must be 1..65535",
                            req_id,
                        );
                    }
                }
            }
            let clear_sub = root
                .get("clear_sub_url")
                .and_then(|v| v.as_bool_flex())
                .unwrap_or(false);
            if clear_sub {
                meta.sub_url.clear();
                meta.sub_updated_at = 0;
            } else if let Some(sub_v) = root.get("sub_url") {
                let Some(sub_s) = sub_v.as_str() else {
                    return HttpResponse::error_json(
                        400,
                        "VALIDATION_ERROR",
                        "sub_url must be a string",
                        req_id,
                    );
                };
                if !sub_s.is_empty() {
                    match validate_sub_url(sub_s) {
                        Ok(u) => meta.sub_url = u,
                        Err(e) => {
                            return HttpResponse::error_json(400, "VALIDATION_ERROR", &e, req_id);
                        }
                    }
                }
            }
            let cfg_text_opt = root
                .get("config_content")
                .or_else(|| root.get("config_text"))
                .or_else(|| root.get("config"))
                .and_then(|v| v.as_str());
            if let Some(cfg_text) = cfg_text_opt {
                if cfg_text.len() > MAX_PROXY_CONFIG_BYTES {
                    return HttpResponse::error_json(
                        413,
                        "PAYLOAD_TOO_LARGE",
                        "proxy configuration exceeds 512 KiB limit",
                        req_id,
                    );
                }
                if cfg_text.bytes().any(|b| b == 0) {
                    return HttpResponse::error_json(
                        400,
                        "VALIDATION_ERROR",
                        "proxy configuration contains NUL byte",
                        req_id,
                    );
                }
                let full_cfg_path = resolve_path(sysroot, cfg_path);
                let existing_nonempty = fs::read_to_string(&full_cfg_path)
                    .map(|s| !s.trim().is_empty())
                    .unwrap_or(false);
                if cfg_text.trim().is_empty() {
                    if existing_nonempty {
                        return HttpResponse::error_json(
                            400,
                            "VALIDATION_ERROR",
                            "配置内容不能为空，已阻止覆盖现有代理配置",
                            req_id,
                        );
                    }
                    if meta.enabled || explicit_restart == Some(true) {
                        return HttpResponse::error_json(
                            400,
                            "VALIDATION_ERROR",
                            "请先填写有效的代理配置后再启用或启动",
                            req_id,
                        );
                    }
                } else {
                    if matches!(app, "sing-box" | "xray-core")
                        && !matches!(JsonParser::parse(cfg_text), Some(JVal::Obj(_)))
                    {
                        return HttpResponse::error_json(
                            400,
                            "VALIDATION_ERROR",
                            "JSON configuration must be a valid JSON object",
                            req_id,
                        );
                    }
                    if let Err(e) = write_atomic_0600(&full_cfg_path, cfg_text) {
                        return HttpResponse::error_json(500, "CONFIG_WRITE_ERROR", &e, req_id);
                    }
                }
            }
            if let Err(e) = save_proxy_meta(sysroot, app, &meta) {
                return HttpResponse::error_json(500, "CONFIG_WRITE_ERROR", &e, req_id);
            }
        } else if action == "start" {
            meta.enabled = true;
            let _ = save_proxy_meta(sysroot, app, &meta);
        } else if action == "stop" {
            meta.enabled = false;
            let _ = save_proxy_meta(sysroot, app, &meta);
        }
        (meta, prev_enabled)
    };

    let applied_live = if sysroot.is_none() {
        let ctl_act_opt: Option<&str> = match action {
            "stop" => Some("stop"),
            "start" => Some("start"),
            "restart" => Some("restart"),
            _ => match explicit_restart {
                Some(true) => Some("restart"),
                // Explicit `restart: false` persists config/meta only without bouncing the engine.
                Some(false) => None,
                None => {
                    if meta.enabled {
                        Some("restart")
                    } else {
                        Some("stop")
                    }
                }
            },
        };
        if let Some(ctl_act) = ctl_act_opt {
            if let Err(e) = control_proxy_engine_live(app, ctl_act, &meta) {
                if action == "start" {
                    let _g = lock_store();
                    let mut reverted = meta.clone();
                    reverted.enabled = prev_enabled;
                    let _ = save_proxy_meta(None, app, &reverted);
                }
                return HttpResponse::error_json(500, "SERVICE_CONTROL_ERROR", &e, req_id);
            }
            true
        } else {
            false
        }
    } else {
        false
    };

    let msg = match action {
        "stop" => format!("{app} 代理核心已停止"),
        "start" => format!("{app} 代理核心已启动"),
        "restart" => format!("{app} 代理核心已重启"),
        _ => format!("{app} 配置已保存"),
    };
    HttpResponse::json(
        200,
        render_app_detail_json(app, sysroot, board, Some(action), Some(applied_live), Some(&msg)),
    )
}

fn handle_lucky_post(
    action: &str,
    sysroot: Option<&Path>,
    board: &BoardCapabilities,
    req_id: &str,
) -> HttpResponse {
    if !matches!(action, "start" | "stop" | "restart") {
        return HttpResponse::error_json(
            400,
            "VALIDATION_ERROR",
            "lucky supports start, stop, restart, or logs",
            req_id,
        );
    }
    let applied_live = if sysroot.is_none() {
        let init_exists = Path::new("/etc/init.d/lucky").exists();
        let bin_opt = first_existing_path(None, &["/usr/bin/lucky", "/usr/sbin/lucky"]);
        if action == "stop" {
            if init_exists {
                let _ = run_clean_status("/etc/init.d/lucky", &["stop"]);
                let _ = run_clean_status("/etc/init.d/lucky", &["disable"]);
            }
            stop_by_pidfile_or_proc("/var/run/ferro-lucky.pid", &["lucky"]);
        } else {
            let Some(bin) = bin_opt else {
                return HttpResponse::error_json(
                    409,
                    "NOT_INSTALLED",
                    "未安装 Lucky (/usr/bin/lucky)",
                    req_id,
                );
            };
            if init_exists {
                let _ = run_clean_status("/etc/init.d/lucky", &["enable"]);
                if let Err(e) = run_clean_status("/etc/init.d/lucky", &[action]) {
                    return HttpResponse::error_json(500, "SERVICE_CONTROL_ERROR", &e, req_id);
                }
            } else {
                stop_by_pidfile_or_proc("/var/run/ferro-lucky.pid", &["lucky"]);
                let _ = fs::create_dir_all("/etc/lucky");
                if let Err(e) = spawn_detached_logged(
                    &bin,
                    &["-cd", "/etc/lucky"],
                    "/tmp/ferro-proxy-lucky.log",
                    "/var/run/ferro-lucky.pid",
                ) {
                    return HttpResponse::error_json(500, "SERVICE_CONTROL_ERROR", &e, req_id);
                }
            }
        }
        true
    } else {
        false
    };

    let msg = match action {
        "stop" => "Lucky 服务已停止",
        "start" => "Lucky 服务已启动（WebUI :16601）",
        _ => "Lucky 服务已重启（WebUI :16601）",
    };
    HttpResponse::json(
        200,
        render_app_detail_json("lucky", sysroot, board, Some(action), Some(applied_live), Some(msg)),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;

    fn make_get(query: &str) -> HttpRequest {
        HttpRequest {
            method: "GET".to_string(),
            target: format!("/api/system/app-config?{query}"),
            path: "/api/system/app-config".to_string(),
            query: query.to_string(),
            headers: BTreeMap::new(),
            body: Vec::new(),
        }
    }

    fn make_post(body: &str) -> HttpRequest {
        HttpRequest {
            method: "POST".to_string(),
            target: "/api/system/app-config".to_string(),
            path: "/api/system/app-config".to_string(),
            query: String::new(),
            headers: BTreeMap::new(),
            body: body.as_bytes().to_vec(),
        }
    }

    fn make_sysroot(tag: &str) -> PathBuf {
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

    #[test]
    fn app_all_returns_11_apps_with_live_runtime_status() {
        let dir = make_sysroot("all");
        let board = BoardCapabilities::g100s_17n3();

        fs::write(dir.join("usr/sbin/tailscale"), b"stub").unwrap();
        fs::write(dir.join("usr/bin/lucky"), b"stub").unwrap();
        fs::write(dir.join("usr/sbin/ipsec-gw-ctl"), b"stub").unwrap();
        fs::write(dir.join("etc/ipsec-gw/enabled"), b"").unwrap();
        fs::create_dir_all(dir.join("proc/2100")).unwrap();
        fs::write(dir.join("proc/2100/comm"), "tailscaled\n").unwrap();
        fs::write(
            dir.join("tmp/tailscale-status.json"),
            r#"{"BackendState":"Running","AuthURL":"","Self":{"HostName":"ferro-gw","Online":true,"TailscaleIPs":["100.64.0.10"]},"Peer":{"k1":{"HostName":"nas","DNSName":"nas.ts.net.","TailscaleIPs":["100.64.0.20"],"OS":"linux","Online":true,"RxBytes":1024,"TxBytes":2048,"CurAddr":"1.2.3.4:41641"}}}"#,
        )
        .unwrap();

        let resp = handle_app_config_get(&make_get("app=all"), Some(&dir), &board);
        assert_eq!(resp.status, 200);
        let body = String::from_utf8_lossy(&resp.body);
        for app_id in [
            "tailscale",
            "zerotier",
            "frpc",
            "aria2",
            "sing-box",
            "xray-core",
            "mihomo",
            "lucky",
            "ddnsto",
            "prplmesh",
            "ipsec-gw",
        ] {
            assert!(body.contains(&format!("\"id\":\"{app_id}\"")), "missing {app_id}");
        }
        assert!(body.contains("100.64.0.10"));
        assert!(body.contains("\"webui_port\":16601"));
        assert!(body.contains("\"route_hint\":\"#security/ddnsto\""));
        assert!(body.contains("\"route_hint\":\"#wireless/mesh\""));
        assert!(body.contains("\"route_hint\":\"#security/proxy\""));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn tailscale_zerotier_frpc_aria2_crud_validation_and_secret_redaction() {
        let dir = make_sysroot("plugins");
        let board = BoardCapabilities::g100s_17n3();

        fs::write(dir.join("usr/sbin/tailscale"), b"stub").unwrap();
        fs::write(dir.join("usr/bin/zerotier-one"), b"stub").unwrap();
        fs::write(dir.join("usr/bin/frpc"), b"stub").unwrap();
        fs::write(dir.join("usr/bin/aria2c"), b"stub").unwrap();

        // 1. Tailscale: save with auth_key -> NEVER echoed; rejects bad CIDR & bad hostname.
        assert_eq!(
            handle_app_config_post(
                &make_post(r#"{"app":"tailscale","action":"save","advertise_routes":"not-a-cidr"}"#),
                Some(&dir),
                &board,
                "t0"
            )
            .status,
            400
        );
        let ts = handle_app_config_post(
            &make_post(
                r#"{"app":"tailscale","action":"save","auth_key":"tskey-auth-SECRET123","hostname":"ferro-home","advertise_routes":"192.168.100.0/24","advertise_exit_node":true,"accept_routes":true}"#,
            ),
            Some(&dir),
            &board,
            "t1",
        );
        assert_eq!(ts.status, 200);
        let ts_s = String::from_utf8_lossy(&ts.body);
        assert!(ts_s.contains("\"has_auth_key\":true"));
        assert!(ts_s.contains("\"hostname\":\"ferro-home\""));
        assert!(!ts_s.contains("SECRET123"), "tailscale auth_key leaked!");

        // 2. ZeroTier: strictly validates 16-hex network IDs & parses listnetworks.
        assert_eq!(
            handle_app_config_post(
                &make_post(r#"{"app":"zerotier","action":"save","enabled":true,"networks":["invalid-id"]}"#),
                Some(&dir),
                &board,
                "z0"
            )
            .status,
            400
        );
        fs::write(
            dir.join("tmp/zerotier-listnetworks.txt"),
            "200 listnetworks <nwid> <name> <mac> <status> <type> <dev> <ZT assigned ips>\n\
             200 listnetworks 8056c2e21c000001 earth.zt 12:34:56:78:9a:bc OK PUBLIC zt0 10.147.20.5/24\n",
        )
        .unwrap();
        let zt = handle_app_config_post(
            &make_post(
                r#"{"app":"zerotier","action":"save","enabled":true,"networks":["8056C2E21C000001"]}"#,
            ),
            Some(&dir),
            &board,
            "z1",
        );
        assert_eq!(zt.status, 200);
        let zt_s = String::from_utf8_lossy(&zt.body);
        assert!(zt_s.contains("\"8056c2e21c000001\""));
        assert!(zt_s.contains("\"assigned_ips\":\"10.147.20.5/24\""));
        let zt_uci = fs::read_to_string(dir.join("etc/config/zerotier")).unwrap();
        assert!(zt_uci.contains("list join '8056c2e21c000001'"));

        // 3. FRPC: writes 0600 TOML with [[proxies]], NEVER echoes token, redacts logs.
        let frp = handle_app_config_post(
            &make_post(
                r#"{"app":"frpc","action":"save","enabled":true,"server_addr":"frp.example.com","server_port":7000,"token":"FrpTopSecret#88","proxies":[{"name":"ssh","type":"tcp","local_ip":"127.0.0.1","local_port":22,"remote_port":6022},{"name":"web","type":"http","local_ip":"192.168.100.1","local_port":80,"custom_domains":["rtr.example.com"]}]}"#,
            ),
            Some(&dir),
            &board,
            "f1",
        );
        assert_eq!(frp.status, 200);
        let frp_s = String::from_utf8_lossy(&frp.body);
        assert!(frp_s.contains("\"has_token\":true"));
        assert!(frp_s.contains("\"server_addr\":\"frp.example.com\""));
        assert!(frp_s.contains("\"name\":\"ssh\""));
        assert!(frp_s.contains("\"rtr.example.com\""));
        assert!(!frp_s.contains("FrpTopSecret"), "frpc token leaked!");

        let toml = fs::read_to_string(dir.join("etc/frp/frpc.toml")).unwrap();
        assert!(toml.contains("serverAddr = \"frp.example.com\""));
        assert!(toml.contains("[[proxies]]"));
        let frp_mode = fs::metadata(dir.join("etc/frp/frpc.toml"))
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(frp_mode, 0o600);

        // Log redaction test for frpc.
        fs::write(
            dir.join("tmp/ferro-proxy-frpc.log"),
            "frpc: connected token=FrpTopSecret#88 ok\n",
        )
        .unwrap();
        let frp_logs = handle_app_config_post(
            &make_post(r#"{"app":"frpc","action":"logs"}"#),
            Some(&dir),
            &board,
            "f2",
        );
        assert_eq!(frp_logs.status, 200);
        let fl_s = String::from_utf8_lossy(&frp_logs.body);
        assert!(!fl_s.contains("FrpTopSecret"));
        assert!(fl_s.contains("[REDACTED]"));

        // 4. Aria2: writes 0600 UCI, validates dir traversal, NEVER echoes rpc_secret.
        assert_eq!(
            handle_app_config_post(
                &make_post(r#"{"app":"aria2","action":"save","dir":"/mnt/../etc"}"#),
                Some(&dir),
                &board,
                "a0"
            )
            .status,
            400
        );
        let a2 = handle_app_config_post(
            &make_post(
                r#"{"app":"aria2","action":"save","enabled":true,"dir":"/mnt/sda1/dl","rpc_listen_port":6800,"rpc_secret":"AriaSecret!77","max_concurrent_downloads":8}"#,
            ),
            Some(&dir),
            &board,
            "a1",
        );
        assert_eq!(a2.status, 200);
        let a2_s = String::from_utf8_lossy(&a2.body);
        assert!(a2_s.contains("\"has_secret\":true"));
        assert!(a2_s.contains("\"max_concurrent_downloads\":8"));
        assert!(!a2_s.contains("AriaSecret"), "aria2 rpc_secret leaked!");

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn proxy_engines_save_size_cap_json_validation_and_tproxy_nft() {
        let dir = make_sysroot("proxy");
        let board = BoardCapabilities::g100s_17n3();

        fs::write(dir.join("usr/bin/sing-box"), b"stub").unwrap();
        fs::write(dir.join("usr/bin/mihomo"), b"stub").unwrap();

        // Reject invalid JSON for sing-box.
        assert_eq!(
            handle_app_config_post(
                &make_post(r#"{"app":"sing-box","action":"save","config_content":"{bad json"}"#),
                Some(&dir),
                &board,
                "px0"
            )
            .status,
            400
        );

        // Save valid sing-box config & metadata.
        let sb = handle_app_config_post(
            &make_post(
                r#"{"app":"sing-box","action":"save","enabled":true,"mode":"tproxy","webui_port":9090,"tproxy_port":7895,"config_content":"{\"log\":{\"level\":\"info\"}}"}"#,
            ),
            Some(&dir),
            &board,
            "px1",
        );
        assert_eq!(sb.status, 200);
        let sb_s = String::from_utf8_lossy(&sb.body);
        assert!(sb_s.contains("\"mode\":\"tproxy\""));
        assert!(sb_s.contains("\"webui_port\":9090"));
        assert!(sb_s.contains("\"config_path\":\"/etc/sing-box/config.json\""));

        let sb_mode = fs::metadata(dir.join("etc/sing-box/config.json"))
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(sb_mode, 0o600);

        // Save valid mihomo YAML config.
        let mh = handle_app_config_post(
            &make_post(
                r#"{"app":"mihomo","action":"save","enabled":true,"mode":"tun","webui_port":9090,"config_content":"mixed-port: 7890\nmode: rule\n"}"#,
            ),
            Some(&dir),
            &board,
            "px2",
        );
        assert_eq!(mh.status, 200);
        assert!(String::from_utf8_lossy(&mh.body).contains("\"mode\":\"tun\""));
        assert!(fs::read_to_string(dir.join("etc/mihomo/config.yaml"))
            .unwrap()
            .contains("mixed-port: 7890"));

        // Verify tproxy nft ruleset generation.
        let nft = render_tproxy_nft(7895, 1);
        assert!(nft.contains("table inet ferro_tproxy {"));
        assert!(nft.contains("meta mark 0xff return"));
        assert!(nft.contains("tproxy ip to :7895 meta mark set 0x1 accept"));
        assert!(nft.contains("tproxy ip6 to :7895 meta mark set 0x1 accept"));

        // Verify >512 KiB config rejection.
        let oversized = format!(
            "{{\"app\":\"mihomo\",\"action\":\"save\",\"config_content\":\"{}\"}}",
            "a".repeat(MAX_PROXY_CONFIG_BYTES + 1)
        );
        assert_eq!(
            handle_app_config_post(&make_post(&oversized), Some(&dir), &board, "px3").status,
            413
        );

        // Verify xray-core save + lucky GET/POST + built-in detail views.
        fs::write(dir.join("usr/bin/xray"), b"stub").unwrap();
        fs::write(dir.join("usr/bin/lucky"), b"stub").unwrap();
        let xr = handle_app_config_post(
            &make_post(
                r#"{"app":"xray-core","action":"save","enabled":true,"mode":"mixed","config_text":"{\"inbounds\":[]}"}"#,
            ),
            Some(&dir),
            &board,
            "px4",
        );
        assert_eq!(xr.status, 200);
        assert!(String::from_utf8_lossy(&xr.body).contains("\"mode\":\"mixed\""));
        assert!(fs::read_to_string(dir.join("etc/xray/config.json"))
            .unwrap()
            .contains("inbounds"));

        let lk = handle_app_config_get(&make_get("app=lucky"), Some(&dir), &board);
        assert_eq!(lk.status, 200);
        assert!(String::from_utf8_lossy(&lk.body).contains("\"webui_port\":16601"));
        let lk_p = handle_app_config_post(
            &make_post(r#"{"app":"lucky","action":"restart"}"#),
            Some(&dir),
            &board,
            "px5",
        );
        assert_eq!(lk_p.status, 200);

        for builtin in ["ddnsto", "prplmesh", "ipsec-gw"] {
            let g = handle_app_config_get(&make_get(&format!("app={builtin}")), Some(&dir), &board);
            assert_eq!(g.status, 200);
            assert!(String::from_utf8_lossy(&g.body).contains("\"has_native_config\":false"));
        }

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn v420_p0_category_zombie_logs_tproxy_mutex_and_tailscale_timeout() {
        let dir = make_sysroot("v420_p0");
        let board = BoardCapabilities::g100s_17n3();

        // 1. Category alignment: ZERO "proxy_security", ALL proxy apps + ipsec-gw use "proxy_sec"!
        let all_resp = handle_app_config_get(&make_get("app=all"), Some(&dir), &board);
        assert_eq!(all_resp.status, 200);
        let all_body = String::from_utf8_lossy(&all_resp.body);
        assert!(
            !all_body.contains("proxy_security"),
            "legacy proxy_security category must be eliminated: {all_body}"
        );
        for id in ["sing-box", "xray-core", "mihomo", "ipsec-gw"] {
            assert!(
                all_body.contains(&format!("\"id\":\"{id}\"")),
                "missing {id} in app=all"
            );
        }
        assert!(all_body.contains("\"category\":\"proxy_sec\""));

        // 2. Tailscale: bounded --timeout<=8s args + AuthURL extraction + Relay parsing + clear_auth_key.
        let ts_pref = TailscalePref {
            hostname: "ferro-g100".to_string(),
            advertise_routes: "192.168.10.0/24".to_string(),
            advertise_exit_node: false,
            accept_routes: true,
            has_auth_key: false,
        };
        let args_interactive = build_tailscale_up_args(&ts_pref, None);
        assert!(args_interactive.iter().any(|a| a == "--timeout=5s"), "{args_interactive:?}");
        let args_with_key = build_tailscale_up_args(&ts_pref, Some("tskey-auth-abc"));
        assert!(args_with_key.iter().any(|a| a == "--timeout=8s"), "{args_with_key:?}");
        assert_eq!(
            extract_tailscale_auth_url(
                "To authenticate, visit:\n\n\thttps://login.tailscale.com/a/1234abcd\n"
            ),
            "https://login.tailscale.com/a/1234abcd"
        );
        let ts_parsed = parse_tailscale_status_json(
            r#"{"BackendState":"NeedsLogin","AuthURL":"https://login.tailscale.com/a/xyz","Self":{"HostName":"ferro","Online":false},"Peer":{"p1":{"HostName":"mac","DNSName":"mac.ts.net.","TailscaleIPs":["100.64.0.9"],"OS":"macOS","Online":true,"RxBytes":10,"TxBytes":20,"CurAddr":"","Relay":"hkg"}}}"#,
        );
        assert_eq!(ts_parsed.login_url, "https://login.tailscale.com/a/xyz");
        assert_eq!(ts_parsed.peers.len(), 1);
        assert_eq!(ts_parsed.peers[0].relay, "hkg");

        // 3. Zombie process filtering in scan_proc_for_names (both `/proc/<pid>/stat` & `status`).
        fs::create_dir_all(dir.join("proc/3001")).unwrap();
        fs::write(dir.join("proc/3001/comm"), "sing-box\n").unwrap();
        fs::write(dir.join("proc/3001/stat"), "3001 (sing-box) Z 1 3001 3001 0 -1\n").unwrap();
        fs::create_dir_all(dir.join("proc/3002")).unwrap();
        fs::write(dir.join("proc/3002/comm"), "mihomo\n").unwrap();
        fs::write(dir.join("proc/3002/status"), "Name:\tmihomo\nState:\tZ (zombie)\n").unwrap();
        assert_eq!(
            scan_proc_for_names(&dir.join("proc"), &["sing-box"]),
            None,
            "zombie sing-box from stat must NOT report running"
        );
        assert_eq!(
            scan_proc_for_names(&dir.join("proc"), &["mihomo"]),
            None,
            "zombie mihomo from status must NOT report running"
        );
        // Live sleeping process IS detected while zombie sibling is ignored.
        fs::create_dir_all(dir.join("proc/3003")).unwrap();
        fs::write(dir.join("proc/3003/comm"), "sing-box\n").unwrap();
        fs::write(dir.join("proc/3003/stat"), "3003 (sing-box) S 1 3003 3003 0 -1\n").unwrap();
        assert_eq!(
            scan_proc_for_names(&dir.join("proc"), &["sing-box"]),
            Some(3003)
        );

        // 4. Dedicated log preserves stack-trace lines WITHOUT process-name keyword even when sys_log is non-empty!
        fs::write(
            dir.join("var/log/sing-box.log"),
            "daemon.info syslogd: unrelated router event\ndaemon.info sing-box: started\n",
        )
        .unwrap();
        fs::write(
            dir.join("tmp/ferro-proxy-sing-box.log"),
            "FATAL[0000] decode config: unknown field \"bad_key\"\ngoroutine 1 [running]:\nmain.start(token=TopSecret99)\n",
        )
        .unwrap();
        let logs = collect_app_logs(Some(&dir), "sing-box", &["sing-box"], &["TopSecret99"]);
        let joined = logs.join("\n");
        assert!(joined.contains("decode config: unknown field"), "{joined}");
        assert!(joined.contains("goroutine 1 [running]:"), "{joined}");
        assert!(!joined.contains("unrelated router event"), "{joined}");
        assert!(!joined.contains("TopSecret99"), "secret leaked in log: {joined}");
        assert!(joined.contains("[REDACTED]"), "{joined}");

        // 5. Proxy engine GET exposes `tproxy_port` + `self_mark: "0xff"`, POST updates `tproxy_port`,
        //    non-empty config guard blocks empty wipeout, UCI sync enables sing-box, and TPROXY
        //    mutual exclusion checks other active tproxy cores!
        fs::write(dir.join("usr/bin/sing-box"), b"stub").unwrap();
        fs::write(dir.join("usr/bin/xray"), b"stub").unwrap();
        let sb_save = handle_app_config_post(
            &make_post(
                r#"{"app":"sing-box","action":"save","enabled":true,"mode":"tproxy","tproxy_port":7896,"config_content":"{\"inbounds\":[]}"}"#,
            ),
            Some(&dir),
            &board,
            "v1",
        );
        assert_eq!(sb_save.status, 200);
        let sb_get = handle_app_config_get(&make_get("app=sing-box"), Some(&dir), &board);
        assert_eq!(sb_get.status, 200);
        let sb_body = String::from_utf8_lossy(&sb_get.body);
        assert!(sb_body.contains("\"tproxy_port\":7896"), "{sb_body}");
        assert!(sb_body.contains("\"self_mark\":\"0xff\""), "{sb_body}");

        // Blocking empty wipeout of existing non-empty proxy config.
        let wipe = handle_app_config_post(
            &make_post(r#"{"app":"sing-box","action":"save","enabled":true,"config_content":""}"#),
            Some(&dir),
            &board,
            "v2",
        );
        assert_eq!(wipe.status, 400);
        assert!(ensure_proxy_config_nonempty(Some(&dir), "sing-box").is_ok());
        assert!(ensure_proxy_config_nonempty(Some(&dir), "xray-core").is_err());

        // UCI sync for sing-box writes `enabled '1'` and `conffile '/etc/sing-box/config.json'`.
        ensure_proxy_uci_enabled(Some(&dir), "sing-box", "/etc/sing-box/config.json", true).unwrap();
        let sb_uci = fs::read_to_string(dir.join("etc/config/sing-box")).unwrap();
        assert!(sb_uci.contains("option enabled '1'"), "{sb_uci}");
        assert!(sb_uci.contains("option conffile '/etc/sing-box/config.json'"), "{sb_uci}");

        // TPROXY mutual exclusion: sing-box (pid 3003) is running in tproxy mode, so stopping xray-core
        // MUST NOT tear down `ferro_tproxy`, while stopping sing-box (when xray is not running) DOES!
        assert_eq!(
            other_active_tproxy_cores(Some(&dir), "xray-core"),
            vec!["sing-box"]
        );
        assert!(!should_teardown_tproxy(Some(&dir), "xray-core"));
        assert!(should_teardown_tproxy(Some(&dir), "sing-box"));

        // 6. ZeroTier listnetworks with spaces in network name parses cleanly without column shift!
        let zt_nets = parse_zerotier_listnetworks(
            "200 listnetworks 8056c2e21c000001 Home Office LAN 12:34:56:78:9a:bc OK PRIVATE zt0 10.147.20.8/24\n",
        );
        assert_eq!(zt_nets.len(), 1);
        assert_eq!(zt_nets[0].name, "Home Office LAN");
        assert_eq!(zt_nets[0].mac, "12:34:56:78:9a:bc");
        assert_eq!(zt_nets[0].status, "OK");
        assert_eq!(zt_nets[0].net_type, "PRIVATE");
        assert_eq!(zt_nets[0].dev, "zt0");
        assert_eq!(zt_nets[0].assigned_ips, "10.147.20.8/24");

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn proxy_sub_url_validation_ssrf_and_payload_checks() {
        // Valid Clash / Sing-box subscription URLs
        for ok in [
            "https://sub.example.com/api/v1/client/subscribe?token=abc123XYZ&flag=clash",
            "http://airport.example.org:8443/link/MyLongToken987654?clash=1&emoji=true",
            "https://1.1.1.1/sub?token=publicip",
            "https://[2606:4700:4700::1111]/sub",
        ] {
            assert!(validate_sub_url(ok).is_ok(), "should accept valid URL: {ok}");
        }

        // Invalid schemes, SSRF targets, control/whitespace, shell metacharacters, oversized
        let too_long = format!("https://sub.example.com/{}", "a".repeat(MAX_SUB_URL_LEN));
        for bad in [
            "",
            "file:///etc/passwd",
            "ftp://example.com/sub.yaml",
            "gopher://example.com/1",
            "https://127.0.0.1/sub",
            "http://127.0.0.2:8080/sub",
            "https://127.1/sub",
            "https://0177.0.0.1/sub",
            "https://0x7f000001/sub",
            "https://2130706433/sub",
            "https://localhost/sub",
            "https://api.localhost/sub",
            "https://router.local/sub",
            "https://nas.lan/sub",
            "https://metadata.internal/sub",
            "https://singlelabel/sub",
            "http://10.0.0.1/sub",
            "http://172.16.0.5/sub",
            "http://192.168.10.1/sub",
            "http://169.254.169.254/latest/meta-data",
            "http://100.64.0.1/sub",
            "http://0.0.0.0/sub",
            "https://[::1]/sub",
            "https://[::ffff:127.0.0.1]/sub",
            "https://[fe80::1]/sub",
            "https://[fc00::1]/sub",
            "https://good.example.com@127.0.0.1/sub",
            "https://sub.example.com/sub with space",
            "https://sub.example.com/sub\nline2",
            "https://sub.example.com/sub\r\nHost: evil",
            "https://sub.example.com/sub;id",
            "https://sub.example.com/sub|cat",
            "https://sub.example.com/sub`id`",
            "https://sub.example.com/sub$(whoami)",
            "https://sub.example.com/sub'quote",
            "https://sub.example.com/sub\"quote",
            too_long.as_str(),
        ] {
            assert!(validate_sub_url(bad).is_err(), "MUST reject URL: {bad}");
        }

        // Redaction previews NEVER expose path, query, or token
        let secret_url = "https://sub.airport.example:8443/api/v1/subscribe/PathSecret998877?token=TopSecretToken42&flag=clash";
        assert_eq!(extract_sub_url_host(secret_url), "sub.airport.example");
        let preview = redact_sub_url(secret_url);
        assert_eq!(preview, "https://sub.airport.example:8443/***");
        assert!(!preview.contains("PathSecret998877"));
        assert!(!preview.contains("TopSecretToken42"));

        // Payload validation for mihomo (YAML) vs sing-box / xray-core (JSON object)
        assert!(validate_sub_payload("mihomo", "mixed-port: 7890\nmode: rule\nproxies:\n  - name: HK\n").is_ok());
        assert!(validate_sub_payload("mihomo", "<!DOCTYPE html><html><body>403</body></html>").is_err());
        assert!(validate_sub_payload("mihomo", "dm1lc3M6Ly9leGFtcGxlCg==").is_err());
        assert!(validate_sub_payload("sing-box", r#"{"inbounds":[],"outbounds":[]}"#).is_ok());
        assert!(validate_sub_payload("sing-box", "mixed-port: 7890\n").is_err());
        assert!(validate_sub_payload("xray-core", "[1,2,3]").is_err());

        // ELF64 aarch64 binary header verification
        let mut good_elf = [0u8; 24];
        good_elf[0..4].copy_from_slice(b"\x7fELF");
        good_elf[4] = 2; // ELFCLASS64
        good_elf[5] = 1; // ELFDATA2LSB
        good_elf[18..20].copy_from_slice(&183u16.to_le_bytes()); // EM_AARCH64
        assert!(verify_elf64_aarch64(&good_elf).is_ok());

        let mut x86_elf = good_elf;
        x86_elf[18..20].copy_from_slice(&62u16.to_le_bytes()); // EM_X86_64
        assert!(verify_elf64_aarch64(&x86_elf).is_err());
        assert!(verify_elf64_aarch64(b"#!/bin/sh\necho hi").is_err());
        assert!(verify_elf64_aarch64(&good_elf[..10]).is_err());

        // Mihomo release JSON parser prefers `-compatible` and falls back to standard arm64 `.gz`
        let rel_json = r#"{"tag_name":"v1.19.15","assets":[
            {"name":"mihomo-linux-amd64-v1.19.15.gz","browser_download_url":"https://github.com/MetaCubeX/mihomo/releases/download/v1.19.15/mihomo-linux-amd64-v1.19.15.gz"},
            {"name":"mihomo-linux-arm64-v1.19.15.gz","browser_download_url":"https://github.com/MetaCubeX/mihomo/releases/download/v1.19.15/mihomo-linux-arm64-v1.19.15.gz"},
            {"name":"mihomo-linux-arm64-compatible-v1.19.15.gz","browser_download_url":"https://github.com/MetaCubeX/mihomo/releases/download/v1.19.15/mihomo-linux-arm64-compatible-v1.19.15.gz"}
        ]}"#;
        let (tag, urls) = parse_mihomo_release_json(rel_json).expect("parse release json");
        assert_eq!(tag, "v1.19.15");
        assert!(urls[0].ends_with("mihomo-linux-arm64-compatible-v1.19.15.gz"));
        assert!(urls[1].ends_with("mihomo-linux-arm64-v1.19.15.gz"));
    }

    #[test]
    fn proxy_install_mihomo_fetch_sub_and_zero_token_leak_in_sysroot() {
        let dir = make_sysroot("mihomo_sub");
        let board = BoardCapabilities::g100s_17n3();

        // 1. install_mihomo in sysroot mode validates safely without network, rejects non-mihomo & bad tag
        let bad_app = handle_app_config_post(
            &make_post(r#"{"app":"sing-box","action":"install_mihomo"}"#),
            Some(&dir),
            &board,
            "im0",
        );
        assert_eq!(bad_app.status, 400);

        let bad_tag = handle_app_config_post(
            &make_post(r#"{"app":"mihomo","action":"install_mihomo","version":"../evil"}"#),
            Some(&dir),
            &board,
            "im1",
        );
        assert_eq!(bad_tag.status, 400);

        let ok_inst = handle_app_config_post(
            &make_post(r#"{"app":"mihomo","action":"install_mihomo"}"#),
            Some(&dir),
            &board,
            "im2",
        );
        assert_eq!(ok_inst.status, 200);
        let ok_inst_s = String::from_utf8_lossy(&ok_inst.body);
        assert!(ok_inst_s.contains("\"ok\":true"), "{ok_inst_s}");
        assert!(ok_inst_s.contains("\"action\":\"install_mihomo\""), "{ok_inst_s}");
        assert!(ok_inst_s.contains("\"applied_live\":false"), "{ok_inst_s}");
        assert!(ok_inst_s.contains("\"version\":\"dry-run\""), "{ok_inst_s}");

        // 2. fetch_sub rejects non-proxy app, empty missing URL, and SSRF URL
        assert_eq!(
            handle_app_config_post(
                &make_post(r#"{"app":"frpc","action":"fetch_sub","sub_url":"https://sub.example.com/a"}"#),
                Some(&dir),
                &board,
                "fs0"
            )
            .status,
            400
        );
        assert_eq!(
            handle_app_config_post(
                &make_post(r#"{"app":"mihomo","action":"fetch_sub"}"#),
                Some(&dir),
                &board,
                "fs1"
            )
            .status,
            400
        );
        assert_eq!(
            handle_app_config_post(
                &make_post(r#"{"app":"mihomo","action":"fetch_sub","sub_url":"http://127.0.0.1:8080/sub"}"#),
                Some(&dir),
                &board,
                "fs2"
            )
            .status,
            400
        );

        // 3. fetch_sub with valid URL saves 0600 meta and NEVER leaks token in POST, GET detail, app=all, or logs!
        let sub_secret = "SubSecretTokenXYZ789";
        let sub_url = format!(
            "https://sub.airport.example/api/v1/subscribe?token={sub_secret}&flag=clash"
        );
        let fs_ok = handle_app_config_post(
            &make_post(&format!(
                r#"{{"app":"mihomo","action":"fetch_sub","sub_url":"{sub_url}"}}"#
            )),
            Some(&dir),
            &board,
            "fs3",
        );
        assert_eq!(fs_ok.status, 200);
        let fs_s = String::from_utf8_lossy(&fs_ok.body);
        assert!(fs_s.contains("\"has_sub_url\":true"), "{fs_s}");
        assert!(fs_s.contains("\"sub_url_host\":\"sub.airport.example\""), "{fs_s}");
        assert!(
            fs_s.contains("\"sub_url_preview\":\"https://sub.airport.example/***\""),
            "{fs_s}"
        );
        assert!(!fs_s.contains(sub_secret), "subscription token leaked in POST response: {fs_s}");

        // Meta file on disk is 0600
        let meta_mode = fs::metadata(dir.join("etc/ferro/proxy-mihomo.json"))
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(meta_mode, 0o600);

        // Second fetch_sub omitting `sub_url` reuses saved URL cleanly
        let fs_reuse = handle_app_config_post(
            &make_post(r#"{"app":"mihomo","action":"fetch_sub"}"#),
            Some(&dir),
            &board,
            "fs4",
        );
        assert_eq!(fs_reuse.status, 200);
        let fs_reuse_s = String::from_utf8_lossy(&fs_reuse.body);
        assert!(fs_reuse_s.contains("\"has_sub_url\":true"), "{fs_reuse_s}");
        assert!(!fs_reuse_s.contains(sub_secret), "token leaked on reuse: {fs_reuse_s}");

        // GET detail & GET app=all NEVER leak subscription token
        let g_det = handle_app_config_get(&make_get("app=mihomo"), Some(&dir), &board);
        assert_eq!(g_det.status, 200);
        let g_det_s = String::from_utf8_lossy(&g_det.body);
        assert!(g_det_s.contains("\"has_sub_url\":true"), "{g_det_s}");
        assert!(g_det_s.contains("\"sub_url_preview\":\"https://sub.airport.example/***\""), "{g_det_s}");
        assert!(!g_det_s.contains(sub_secret), "token leaked in GET detail: {g_det_s}");

        let g_all = handle_app_config_get(&make_get("app=all"), Some(&dir), &board);
        assert_eq!(g_all.status, 200);
        let g_all_s = String::from_utf8_lossy(&g_all.body);
        assert!(g_all_s.contains("\"has_sub_url\":true"), "{g_all_s}");
        assert!(!g_all_s.contains(sub_secret), "token leaked in GET app=all: {g_all_s}");

        // Logs redaction: even if mihomo logs the full URL or token, logs redact it!
        fs::write(
            dir.join("tmp/ferro-proxy-mihomo.log"),
            format!("mihomo: fetching {sub_url}\nmihomo: failed token={sub_secret}\n"),
        )
        .unwrap();
        let logs_resp = handle_app_config_post(
            &make_post(r#"{"app":"mihomo","action":"logs"}"#),
            Some(&dir),
            &board,
            "fs5",
        );
        assert_eq!(logs_resp.status, 200);
        let logs_s = String::from_utf8_lossy(&logs_resp.body);
        assert!(!logs_s.contains(sub_secret), "token leaked in logs: {logs_s}");
        assert!(logs_s.contains("[REDACTED]"), "{logs_s}");

        // Clearing saved sub_url via save + clear_sub_url works
        let clr = handle_app_config_post(
            &make_post(r#"{"app":"mihomo","action":"save","clear_sub_url":true}"#),
            Some(&dir),
            &board,
            "fs6",
        );
        assert_eq!(clr.status, 200);
        let clr_s = String::from_utf8_lossy(&clr.body);
        assert!(clr_s.contains("\"has_sub_url\":false"), "{clr_s}");
        assert!(clr_s.contains("\"sub_url_preview\":\"\""), "{clr_s}");

        let _ = fs::remove_dir_all(&dir);
    }
}
