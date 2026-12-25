// SPDX-License-Identifier: GPL-2.0-only
//! Optional iKuai-style Gateway Services — Default OFF, Zero Resident RAM:
//! 1. **Web Portal Captive Portal** (`GET/POST /api/security/portal`,
//!    `GET /portal`, `POST /api/portal/auth`)
//! 2. **PPPoE Local Dial-In Server** (`GET/POST /api/security/pppoe-server`)
//!
//! Security & architecture invariants:
//! - Zero external crates (pure `std` + `zte_sys` + internal `crate::crypto`/`http`/`snapshot`).
//! - Atomic `0600` persistence under `/etc/ferro/portal.json` and `/etc/ferro/pppoe-server.json`.
//! - Portal password is stored ONLY as salted SHA-256 (`crate::crypto::hash_password_salted`),
//!   NEVER plaintext; neither portal nor PPPoE API responses ever echo secrets/passwords.
//! - `/etc/ppp/chap-secrets` updates touch ONLY the managed
//!   `# BEGIN FERRO-PPPOE-SERVER` .. `# END FERRO-PPPOE-SERVER` block (`0600`), strictly
//!   preserving any existing non-managed lines (such as WAN PPPoE dial credentials).
//! - Strips `LD_PRELOAD` before spawning any external command (`nft`, `ip`, `pppoe-server`, `sysctl`).
//! - Full `sysroot` isolation for deterministic offline unit tests.

use std::collections::BTreeSet;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::Mutex;

use ferro_common::tx::ReloadHook;
use zte_sys::json::JsonWriter;
use zte_sys::libc_ffi::{kill as libc_kill, realtime_sec, SIGTERM};

use crate::crypto::{hash_password_salted, random_hex_token, verify_password_salted};
use crate::http::{HttpRequest, HttpResponse};
use crate::infra::tx::{
    apply_sync_bundle, commit_timed_tx, rollback_tx, TxBundle, TxCommitResult, TxError,
    TxFileChange,
};
use crate::infra::tx_schema::validate_firewall_uci;
use crate::infra::uci::{UciDoc, UciDocSection};
use crate::snapshot::BoardCapabilities;

const PORTAL_CFG_PATH: &str = "/etc/ferro/portal.json";
const PPPOE_CFG_PATH: &str = "/etc/ferro/pppoe-server.json";
const PPPOE_OPTIONS_PATH: &str = "/etc/ppp/pppoe-server-options";
const CHAP_SECRETS_PATH: &str = "/etc/ppp/chap-secrets";
const CHAP_BEGIN_MARKER: &str = "# BEGIN FERRO-PPPOE-SERVER";
const CHAP_END_MARKER: &str = "# END FERRO-PPPOE-SERVER";
const FIREWALL_CFG_PATH: &str = "/etc/config/firewall";
const PPPOE_FW_ZONE: &str = "ferro_pppoe_zone";
const PPPOE_FW_ZONE_NAME: &str = "ferro_pppoe";
const PPPOE_FW_FWD_WAN: &str = "ferro_pppoe_fwd_wan";
const PPPOE_FW_FWD_LAN: &str = "ferro_pppoe_fwd_lan";

const MAX_VOUCHERS: usize = 512;
const MAX_WHITELIST_MACS: usize = 256;
const MAX_PORTAL_SESSIONS: usize = 1024;
const MAX_PPPOE_ACCOUNTS: usize = 512;
const MAX_SESSION_TTL_MIN: u32 = 43_200; // 30 days
const PORTAL_AUTH_RATE_WINDOW_SEC: u64 = 60;
const PORTAL_AUTH_RATE_MAX_ATTEMPTS: u32 = 10;
const PORTAL_AUTH_RATE_MAX_ENTRIES: usize = 256;

static PORTAL_LOCK: Mutex<()> = Mutex::new(());
static PORTAL_AUTH_RATE: Mutex<Vec<(String, u64, u32)>> = Mutex::new(Vec::new());
static PPPOE_LOCK: Mutex<()> = Mutex::new(());

// ---------------------------------------------------------------------------
// Minimal zero-dependency RFC 8259 JSON parser (bounded depth, deterministic)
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
        let b = self.peek()?;
        match b {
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
// Shared filesystem, command, and validation helpers
// ---------------------------------------------------------------------------

fn resolve_path(sysroot: Option<&Path>, abs: &str) -> PathBuf {
    match sysroot {
        Some(root) => root.join(abs.trim_start_matches('/')),
        None => PathBuf::from(abs),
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
        .unwrap_or("gateway_opt");
    let tmp = path.with_file_name(format!(
        ".{fname}.{}.{}.tmp",
        std::process::id(),
        &random_hex_token()[..8]
    ));
    let mut f = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&tmp)
        .map_err(|e| format!("failed creating temp file: {e}"))?;
    let _ = f.set_permissions(fs::Permissions::from_mode(0o600));
    if let Err(e) = f.write_all(content.as_bytes()).and_then(|()| f.sync_all()) {
        drop(f);
        let _ = fs::remove_file(&tmp);
        return Err(format!("failed writing temp file: {e}"));
    }
    drop(f);
    fs::rename(&tmp, path).map_err(|e| {
        let _ = fs::remove_file(&tmp);
        format!("failed atomically replacing target file: {e}")
    })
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
        let stderr = String::from_utf8_lossy(&out.stderr);
        let first = stderr.lines().next().unwrap_or("").trim();
        if first.is_empty() {
            Err(format!(
                "{bin} exited with status {}",
                out.status
                    .code()
                    .map(|c| c.to_string())
                    .unwrap_or_else(|| "signal".to_string())
            ))
        } else {
            Err(format!("{bin} failed: {first}"))
        }
    }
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
            .map_err(|e| format!("failed piping ruleset to nft: {e}"))?;
    }
    let out = child
        .wait_with_output()
        .map_err(|e| format!("failed waiting on nft: {e}"))?;
    if out.status.success() {
        Ok(())
    } else {
        let err = String::from_utf8_lossy(&out.stderr);
        Err(format!("nft apply failed: {}", err.trim()))
    }
}

fn has_control_chars(s: &str) -> bool {
    s.bytes().any(|b| b < 0x20 || b == 0x7f)
}

fn is_valid_ifname(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 15
        && !name.starts_with('-')
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'))
}

fn is_valid_ipv4(s: &str) -> bool {
    s.parse::<Ipv4Addr>().is_ok()
}

fn is_valid_ipv4_cidr(s: &str) -> bool {
    let Some((ip_s, pfx_s)) = s.split_once('/') else {
        return false;
    };
    if ip_s.parse::<Ipv4Addr>().is_err() {
        return false;
    }
    matches!(pfx_s.parse::<u8>(), Ok(0..=32))
}

fn ipv4_in_cidr(ip_s: &str, cidr: &str) -> bool {
    let Ok(ip) = ip_s.parse::<Ipv4Addr>() else {
        return false;
    };
    let Some((net_s, pfx_s)) = cidr.split_once('/') else {
        return false;
    };
    let (Ok(net), Ok(pfx)) = (net_s.parse::<Ipv4Addr>(), pfx_s.parse::<u8>()) else {
        return false;
    };
    if pfx > 32 {
        return false;
    }
    let mask = if pfx == 0 {
        0u32
    } else {
        !0u32 << (32 - pfx)
    };
    (u32::from(ip) & mask) == (u32::from(net) & mask)
}

fn is_native_ipv6_peer(raw: &str) -> bool {
    let s = raw.trim();
    if s.is_empty() || s.to_ascii_lowercase().starts_with("::ffff:") {
        return false;
    }
    let host = if let Some(rest) = s.strip_prefix('[') {
        rest.split(']').next().unwrap_or("")
    } else {
        s
    };
    host.parse::<Ipv6Addr>().is_ok()
}

fn check_portal_auth_rate_limit(key: &str, now_sec: u64) -> bool {
    let mut table = PORTAL_AUTH_RATE.lock().unwrap_or_else(|e| e.into_inner());
    table.retain(|(_, ts, _)| now_sec.saturating_sub(*ts) < PORTAL_AUTH_RATE_WINDOW_SEC);
    if let Some((_, ts, count)) = table.iter_mut().find(|(k, _, _)| k == key) {
        if *count >= PORTAL_AUTH_RATE_MAX_ATTEMPTS {
            return false;
        }
        *ts = now_sec;
        *count = count.saturating_add(1);
        return true;
    }
    if table.len() >= PORTAL_AUTH_RATE_MAX_ENTRIES {
        table.remove(0);
    }
    table.push((key.to_string(), now_sec, 1));
    true
}

fn normalize_mac(raw: &str) -> Option<String> {
    let trimmed = raw.trim().replace('-', ":");
    let parts: Vec<&str> = trimmed.split(':').collect();
    if parts.len() != 6 {
        return None;
    }
    let mut out = String::with_capacity(17);
    let mut all_zero = true;
    for (idx, p) in parts.iter().enumerate() {
        if p.len() != 2 || !p.bytes().all(|b| b.is_ascii_hexdigit()) {
            return None;
        }
        let val = u8::from_str_radix(p, 16).ok()?;
        if val != 0 {
            all_zero = false;
        }
        if idx > 0 {
            out.push(':');
        }
        out.push_str(&format!("{val:02x}"));
    }
    if all_zero {
        return None;
    }
    Some(out)
}

fn is_valid_redirect_url(s: &str) -> bool {
    if s.is_empty() {
        return true;
    }
    if s.len() > 512 || has_control_chars(s) || s.chars().any(|c| c.is_ascii_whitespace()) {
        return false;
    }
    if s.contains('"') || s.contains('\'') || s.contains('<') || s.contains('>') {
        return false;
    }
    s.starts_with("http://") || s.starts_with("https://")
}

fn is_valid_voucher_code(code: &str) -> bool {
    (3..=32).contains(&code.len())
        && code
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
}

fn is_valid_pppoe_user(user: &str) -> bool {
    !user.is_empty()
        && user.len() <= 64
        && !user.starts_with('-')
        && user
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-' | b'@'))
}

fn is_valid_chap_secret(secret: &str) -> bool {
    !secret.is_empty()
        && secret.len() <= 128
        && !has_control_chars(secret)
        && !secret.contains('"')
        && !secret.contains('\\')
}

fn is_valid_expire_date(s: &str) -> bool {
    if s.is_empty() {
        return true;
    }
    let b = s.as_bytes();
    if b.len() != 10 || b[4] != b'-' || b[7] != b'-' {
        return false;
    }
    let Ok(year) = s[0..4].parse::<u32>() else {
        return false;
    };
    let Ok(month) = s[5..7].parse::<u32>() else {
        return false;
    };
    let Ok(day) = s[8..10].parse::<u32>() else {
        return false;
    };
    (2000..=2199).contains(&year) && (1..=12).contains(&month) && (1..=31).contains(&day)
}

fn today_ymd_utc(now_sec: u64) -> String {
    // Howard Hinnant civil_from_days algorithm (zero external crates).
    let z = (now_sec / 86_400) as i64 + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = y + if m <= 2 { 1 } else { 0 };
    format!("{year:04}-{m:02}-{d:02}")
}

fn escape_html(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 16);
    for ch in s.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            _ => out.push(ch),
        }
    }
    out
}

fn normalize_peer_ipv4(raw: &str) -> Option<String> {
    let mut s = raw.trim();
    if let Some(stripped) = s.strip_prefix("::ffff:") {
        s = stripped;
    }
    if let Some((host, _port)) = s.rsplit_once(':') {
        if host.parse::<Ipv4Addr>().is_ok() {
            s = host;
        }
    }
    s.parse::<Ipv4Addr>().ok().map(|ip| ip.to_string())
}

// ===========================================================================
// PART A: Web Portal Captive Portal
// ===========================================================================

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PortalVoucher {
    pub code: String,
    pub note: String,
    pub ttl_min: u32,
    pub max_uses: u32,
    pub used_count: u32,
    pub enabled: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PortalSession {
    pub mac: String,
    pub ip: String,
    pub auth_type: String,
    pub granted_at: u64,
    pub expires_at: u64,
}

#[derive(Clone, Debug)]
pub struct PortalConfig {
    pub enabled: bool,
    pub interface: String,
    pub subnet: String,
    pub auth_mode: String,
    pub title: String,
    pub welcome_msg: String,
    pub password_hash: String,
    pub session_ttl_min: u32,
    pub redirect_url: String,
    pub whitelist_macs: Vec<String>,
    pub vouchers: Vec<PortalVoucher>,
    pub active_sessions: Vec<PortalSession>,
}

impl Default for PortalConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            interface: "br-lan".to_string(),
            subnet: "192.168.10.0/24".to_string(),
            auth_mode: "click_accept".to_string(),
            title: "欢迎接入访客网络".to_string(),
            welcome_msg: "点击下方按钮完成认证，即可安全接入互联网。".to_string(),
            password_hash: String::new(),
            session_ttl_min: 120,
            redirect_url: String::new(),
            whitelist_macs: Vec::new(),
            vouchers: Vec::new(),
            active_sessions: Vec::new(),
        }
    }
}

impl PortalConfig {
    fn from_json(text: &str) -> Self {
        let mut cfg = Self::default();
        let Some(root) = JsonParser::parse(text) else {
            return cfg;
        };
        if let Some(b) = root.get("enabled").and_then(|v| v.as_bool_flex()) {
            cfg.enabled = b;
        }
        if let Some(s) = root.get("interface").and_then(|v| v.as_str()) {
            if is_valid_ifname(s) {
                cfg.interface = s.to_string();
            }
        }
        if let Some(s) = root.get("subnet").and_then(|v| v.as_str()) {
            if is_valid_ipv4_cidr(s) {
                cfg.subnet = s.to_string();
            }
        }
        if let Some(s) = root.get("auth_mode").and_then(|v| v.as_str()) {
            if matches!(s, "click_accept" | "password" | "voucher") {
                cfg.auth_mode = s.to_string();
            }
        }
        if let Some(s) = root.get("title").and_then(|v| v.as_str()) {
            if !s.is_empty() && s.len() <= 128 {
                cfg.title = s.to_string();
            }
        }
        if let Some(s) = root.get("welcome_msg").and_then(|v| v.as_str()) {
            if s.len() <= 512 {
                cfg.welcome_msg = s.to_string();
            }
        }
        if let Some(s) = root.get("password_hash").and_then(|v| v.as_str()) {
            if s.is_empty() || s.starts_with("$sha256$") {
                cfg.password_hash = s.to_string();
            }
        }
        if let Some(n) = root.get("session_ttl_min").and_then(|v| v.as_u64_flex()) {
            if (1..=MAX_SESSION_TTL_MIN as u64).contains(&n) {
                cfg.session_ttl_min = n as u32;
            }
        }
        if let Some(s) = root.get("redirect_url").and_then(|v| v.as_str()) {
            if is_valid_redirect_url(s) {
                cfg.redirect_url = s.to_string();
            }
        }
        if let Some(arr) = root.get("whitelist_macs").and_then(|v| v.as_arr()) {
            let mut seen = BTreeSet::new();
            for item in arr {
                if let Some(raw) = item.as_str() {
                    if let Some(mac) = normalize_mac(raw) {
                        if seen.insert(mac.clone()) && cfg.whitelist_macs.len() < MAX_WHITELIST_MACS {
                            cfg.whitelist_macs.push(mac);
                        }
                    }
                }
            }
        }
        if let Some(arr) = root.get("vouchers").and_then(|v| v.as_arr()) {
            for item in arr {
                if cfg.vouchers.len() >= MAX_VOUCHERS {
                    break;
                }
                let Some(code) = item.get("code").and_then(|v| v.as_str()) else {
                    continue;
                };
                if !is_valid_voucher_code(code) {
                    continue;
                }
                let note = item
                    .get("note")
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .to_string();
                let ttl_min = item
                    .get("ttl_min")
                    .and_then(|v| v.as_u64_flex())
                    .filter(|&n| (1..=MAX_SESSION_TTL_MIN as u64).contains(&n))
                    .unwrap_or(cfg.session_ttl_min as u64) as u32;
                let max_uses = item
                    .get("max_uses")
                    .and_then(|v| v.as_u64_flex())
                    .filter(|&n| (1..=10_000).contains(&n))
                    .unwrap_or(1) as u32;
                let used_count = item
                    .get("used_count")
                    .and_then(|v| v.as_u64_flex())
                    .unwrap_or(0)
                    .min(u32::MAX as u64) as u32;
                let enabled = item
                    .get("enabled")
                    .and_then(|v| v.as_bool_flex())
                    .unwrap_or(true);
                cfg.vouchers.push(PortalVoucher {
                    code: code.to_string(),
                    note,
                    ttl_min,
                    max_uses,
                    used_count,
                    enabled,
                });
            }
        }
        if let Some(arr) = root.get("active_sessions").and_then(|v| v.as_arr()) {
            for item in arr {
                if cfg.active_sessions.len() >= MAX_PORTAL_SESSIONS {
                    break;
                }
                let Some(mac) = item
                    .get("mac")
                    .and_then(|v| v.as_str())
                    .and_then(normalize_mac)
                else {
                    continue;
                };
                let ip = item
                    .get("ip")
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .to_string();
                let auth_type = item
                    .get("auth_type")
                    .and_then(|v| v.as_str())
                    .unwrap_or("click_accept")
                    .to_string();
                let granted_at = item
                    .get("granted_at")
                    .and_then(|v| v.as_u64_flex())
                    .unwrap_or(0);
                let expires_at = item
                    .get("expires_at")
                    .and_then(|v| v.as_u64_flex())
                    .unwrap_or(0);
                cfg.active_sessions.push(PortalSession {
                    mac,
                    ip,
                    auth_type,
                    granted_at,
                    expires_at,
                });
            }
        }
        cfg
    }

    fn to_persist_json(&self) -> String {
        let mut w = JsonWriter::with_capacity(1024);
        w.begin_obj();
        w.kv_bool("enabled", self.enabled);
        w.kv_str("interface", &self.interface);
        w.kv_str("subnet", &self.subnet);
        w.kv_str("auth_mode", &self.auth_mode);
        w.kv_str("title", &self.title);
        w.kv_str("welcome_msg", &self.welcome_msg);
        w.kv_str("password_hash", &self.password_hash);
        w.kv_u64("session_ttl_min", self.session_ttl_min as u64);
        w.kv_str("redirect_url", &self.redirect_url);
        w.key_arr("whitelist_macs");
        for mac in &self.whitelist_macs {
            w.val_str(mac);
        }
        w.end_arr();
        w.key_arr("vouchers");
        for v in &self.vouchers {
            w.begin_obj();
            w.kv_str("code", &v.code);
            w.kv_str("note", &v.note);
            w.kv_u64("ttl_min", v.ttl_min as u64);
            w.kv_u64("max_uses", v.max_uses as u64);
            w.kv_u64("used_count", v.used_count as u64);
            w.kv_bool("enabled", v.enabled);
            w.end_obj();
        }
        w.end_arr();
        w.key_arr("active_sessions");
        for s in &self.active_sessions {
            w.begin_obj();
            w.kv_str("mac", &s.mac);
            w.kv_str("ip", &s.ip);
            w.kv_str("auth_type", &s.auth_type);
            w.kv_u64("granted_at", s.granted_at);
            w.kv_u64("expires_at", s.expires_at);
            w.end_obj();
        }
        w.end_arr();
        w.end_obj();
        w.into_string()
    }

    fn prune_expired(&mut self, now_sec: u64) {
        self.active_sessions.retain(|s| s.expires_at > now_sec);
    }
}

fn load_portal_config(sysroot: Option<&Path>) -> PortalConfig {
    let path = resolve_path(sysroot, PORTAL_CFG_PATH);
    match fs::read_to_string(&path) {
        Ok(raw) => PortalConfig::from_json(&raw),
        Err(_) => PortalConfig::default(),
    }
}

fn save_portal_config(sysroot: Option<&Path>, cfg: &PortalConfig) -> Result<(), String> {
    let path = resolve_path(sysroot, PORTAL_CFG_PATH);
    write_atomic_0600(&path, &cfg.to_persist_json())
}

fn detect_interface_ipv4(iface: &str, fallback_subnet: &str) -> String {
    if let Some(out) = run_capture_clean("ip", &["-4", "-o", "addr", "show", "dev", iface]) {
        for line in out.lines() {
            let toks: Vec<&str> = line.split_ascii_whitespace().collect();
            for w in toks.windows(2) {
                if w[0] == "inet" {
                    let ip_str = w[1].split('/').next().unwrap_or("");
                    if ip_str.parse::<Ipv4Addr>().is_ok() {
                        return ip_str.to_string();
                    }
                }
            }
        }
    }
    if let Some((net_s, _)) = fallback_subnet.split_once('/') {
        if let Ok(ip) = net_s.parse::<Ipv4Addr>() {
            let mut o = ip.octets();
            if o[3] == 0 {
                o[3] = 1;
            }
            return Ipv4Addr::from(o).to_string();
        }
    }
    "192.168.100.1".to_string()
}

/// Render the verified `table inet ferro_portal` nftables ruleset for deterministic
/// live enforcement and unit-test verification.
pub fn render_portal_nft(cfg: &PortalConfig, router_lan_ip: &str, now_sec: u64) -> String {
    let mut elements: Vec<String> = Vec::new();
    let mut wl_set: BTreeSet<&str> = BTreeSet::new();
    for mac in &cfg.whitelist_macs {
        if normalize_mac(mac).is_some() {
            wl_set.insert(mac.as_str());
            elements.push(mac.clone());
        }
    }
    for sess in &cfg.active_sessions {
        if sess.expires_at > now_sec
            && !wl_set.contains(sess.mac.as_str())
            && normalize_mac(&sess.mac).is_some()
        {
            let rem = sess.expires_at.saturating_sub(now_sec).max(1);
            elements.push(format!("{} timeout {}s", sess.mac, rem));
        }
    }

    let iface = if is_valid_ifname(&cfg.interface) {
        cfg.interface.as_str()
    } else {
        "br-lan"
    };
    let subnet = if is_valid_ipv4_cidr(&cfg.subnet) {
        cfg.subnet.as_str()
    } else {
        "192.168.10.0/24"
    };
    let lan_ip = if is_valid_ipv4(router_lan_ip) {
        router_lan_ip
    } else {
        "192.168.10.1"
    };

    let mut out = String::with_capacity(896);
    out.push_str("table inet ferro_portal\n");
    out.push_str("delete table inet ferro_portal\n");
    out.push_str("table inet ferro_portal {\n");
    out.push_str("    set portal_allow {\n");
    out.push_str("        type ether_addr\n");
    out.push_str("        flags timeout\n");
    if !elements.is_empty() {
        out.push_str("        elements = { ");
        out.push_str(&elements.join(", "));
        out.push_str(" }\n");
    }
    out.push_str("    }\n");
    out.push_str("    chain prerouting {\n");
    out.push_str("        type nat hook prerouting priority dstnat - 10; policy accept;\n");
    out.push_str(&format!(
        "        iifname \"{iface}\" ip saddr {subnet} ip daddr != {lan_ip} ether saddr != @portal_allow tcp dport 80 redirect to :80\n"
    ));
    out.push_str("    }\n");
    out.push_str("    chain forward {\n");
    out.push_str("        type filter hook forward priority filter - 5; policy accept;\n");
    out.push_str(&format!(
        "        iifname \"{iface}\" oifname != \"{iface}\" ether saddr @portal_allow accept\n\
         \x20       iifname \"{iface}\" ip saddr {subnet} oifname != \"{iface}\" udp dport {{ 53, 67, 68 }} accept\n\
         \x20       iifname \"{iface}\" ip saddr {subnet} oifname != \"{iface}\" tcp dport {{ 53, 80 }} accept\n\
         \x20       iifname \"{iface}\" ip saddr {subnet} oifname != \"{iface}\" drop\n"
    ));
    if iface == "br-lan" {
        out.push_str("        # IPv6 drop skipped on shared br-lan to prevent isolating admin/out-of-subnet IPv6; bind portal to a dedicated guest interface (e.g. br-guest) for IPv6 isolation\n");
    } else {
        out.push_str(&format!(
            "        iifname \"{iface}\" meta nfproto ipv6 ether saddr != @portal_allow oifname != \"{iface}\" drop\n"
        ));
    }
    out.push_str("    }\n");
    out.push_str("}\n");
    out
}

fn apply_portal_nft(cfg: &PortalConfig, sysroot: Option<&Path>) -> Result<bool, String> {
    if sysroot.is_some() {
        return Ok(false);
    }
    if !cfg.enabled {
        let _ = run_clean_status("nft", &["delete", "table", "inet", "ferro_portal"]);
        return Ok(true);
    }
    let now = realtime_sec();
    let lan_ip = detect_interface_ipv4(&cfg.interface, &cfg.subnet);
    let script = render_portal_nft(cfg, &lan_ip, now);
    run_nft_stdin(&script)?;
    Ok(true)
}

/// Resolve client MAC address from `/proc/net/arp` text by IPv4 address.
pub fn parse_arp_mac_for_ip(arp_text: &str, client_ip: &str) -> Option<String> {
    let target_ip = normalize_peer_ipv4(client_ip)?;
    for (idx, line) in arp_text.lines().enumerate() {
        if idx == 0 && line.starts_with("IP address") {
            continue;
        }
        let cols: Vec<&str> = line.split_ascii_whitespace().collect();
        if cols.len() >= 4 && cols[0] == target_ip {
            if let Some(mac) = normalize_mac(cols[3]) {
                return Some(mac);
            }
        }
    }
    None
}

fn write_portal_tx_json_fields(w: &mut JsonWriter, tx: &TxCommitResult) {
    // Emit all backward-compatible flat transaction fields EXCEPT top-level `redirect_url`
    // (which in Portal responses carries the post-login guest `cfg.redirect_url`), plus the
    // canonical nested `"tx"` object (whose `tx.redirect_url` is `null` for Portal).
    w.kv_str("tx_kind", &tx.tx_kind);
    w.kv_str("tx_id", &tx.tx_id);
    w.kv_str("net_tx_id", &tx.tx_id);
    w.kv_bool("confirm_required", true);
    w.kv_bool("confirmation_required", true);
    w.kv_bool("pending", true);
    w.kv_str("state", "pending_confirm");
    w.kv_str("phase", "pending_confirm");
    w.kv_u64("deadline_sec", tx.deadline_sec);
    w.kv_u64("deadline_remaining_s", tx.deadline_remaining_s);
    w.kv_u64("rollback_timeout_s", tx.rollback_timeout_s);
    w.key_arr("domains");
    for d in &tx.domains {
        w.val_str(d);
    }
    w.end_arr();
    if let Some(ref err) = tx.reload_error {
        w.kv_str("detail", err);
    }
    tx.write_nested_tx_json(w);
}

fn tx_err_to_http(err: TxError, req_id: &str) -> HttpResponse {
    HttpResponse::error_json(err.status, err.code, &err.message, req_id)
}

fn render_portal_status_json(
    board: &BoardCapabilities,
    cfg: &PortalConfig,
    active_nft: bool,
    now_sec: u64,
    action: Option<&str>,
    applied_live: Option<bool>,
    message: Option<&str>,
    tx_commit: Option<&TxCommitResult>,
) -> String {
    let valid_vouchers = cfg
        .vouchers
        .iter()
        .filter(|v| v.enabled && v.used_count < v.max_uses)
        .count();

    let mut w = JsonWriter::with_capacity(1024);
    w.begin_obj();
    w.kv_bool("ok", true);
    w.kv_str("board_id", &board.board_id);
    w.kv_str("compatible", &board.compatible);
    w.kv_bool("enabled", cfg.enabled);
    w.kv_bool("active", active_nft);
    w.kv_str("interface", &cfg.interface);
    w.kv_str("subnet", &cfg.subnet);
    w.kv_str("auth_mode", &cfg.auth_mode);
    w.kv_str("title", &cfg.title);
    w.kv_str("welcome_msg", &cfg.welcome_msg);
    w.kv_bool("has_password", !cfg.password_hash.is_empty());
    w.kv_u64("session_ttl_min", cfg.session_ttl_min as u64);
    w.kv_str("redirect_url", &cfg.redirect_url);
    w.kv_u64("active_session_count", cfg.active_sessions.len() as u64);
    w.kv_u64("valid_voucher_count", valid_vouchers as u64);

    w.key_arr("whitelist_macs");
    for mac in &cfg.whitelist_macs {
        w.val_str(mac);
    }
    w.end_arr();

    w.key_arr("vouchers");
    for v in &cfg.vouchers {
        w.begin_obj();
        w.kv_str("code", &v.code);
        w.kv_str("note", &v.note);
        w.kv_u64("ttl_min", v.ttl_min as u64);
        w.kv_u64("max_uses", v.max_uses as u64);
        w.kv_u64("used_count", v.used_count as u64);
        w.kv_bool("enabled", v.enabled);
        w.end_obj();
    }
    w.end_arr();

    w.key_arr("active_sessions");
    for s in &cfg.active_sessions {
        w.begin_obj();
        w.kv_str("mac", &s.mac);
        w.kv_str("ip", &s.ip);
        w.kv_str("auth_type", &s.auth_type);
        w.kv_u64("granted_at", s.granted_at);
        w.kv_u64("expires_at", s.expires_at);
        w.kv_u64("remaining_sec", s.expires_at.saturating_sub(now_sec));
        w.end_obj();
    }
    w.end_arr();

    if let Some(act) = action {
        w.kv_str("action", act);
    }
    if let Some(live) = applied_live {
        w.kv_bool("applied_live", live);
    }
    if let Some(msg) = message {
        w.kv_str("message", msg);
    }
    if let Some(tx) = tx_commit {
        write_portal_tx_json_fields(&mut w, tx);
    }
    w.end_obj();
    w.into_string()
}

/// One-shot boot restore for optional gateway services (default OFF -> zero-op).
pub fn restore_on_boot(sysroot: Option<&Path>) {
    if sysroot.is_some() {
        return;
    }
    {
        let _g = PORTAL_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let cfg = load_portal_config(None);
        if cfg.enabled {
            let _ = apply_portal_nft(&cfg, None);
        }
    }
    {
        let _g = PPPOE_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let cfg = load_pppoe_config(None);
        if cfg.enabled {
            if let Some(bin) = detect_pppoe_server_bin(None) {
                let _ = sync_pppoe_runtime_files(None, &cfg);
                let _ = start_pppoe_server_live(None, &bin, &cfg);
            }
        }
    }
}

/// `GET /api/security/portal` — inspect Web Portal configuration, vouchers, whitelist, and active sessions.
pub fn handle_portal_admin_get(
    sysroot: Option<&Path>,
    board: &BoardCapabilities,
) -> HttpResponse {
    let _guard = PORTAL_LOCK.lock().unwrap();
    let now = realtime_sec();
    let mut cfg = load_portal_config(sysroot);
    cfg.prune_expired(now);
    let active_nft = if sysroot.is_none() {
        run_capture_clean("nft", &["list", "table", "inet", "ferro_portal"]).is_some()
    } else {
        cfg.enabled
    };
    HttpResponse::json(
        200,
        render_portal_status_json(board, &cfg, active_nft, now, None, None, None, None),
    )
}

fn resolve_router_lan_ip(cfg: &PortalConfig, sysroot: Option<&Path>) -> String {
    if sysroot.is_none() {
        return detect_interface_ipv4(&cfg.interface, &cfg.subnet);
    }
    let net_path = resolve_path(sysroot, "/etc/config/network");
    let net_secs = crate::domains_net::parse_uci_file(&net_path);
    if let Some(ip) = net_secs
        .iter()
        .find(|s| s.stype == "interface" && s.name == "lan")
        .and_then(|s| s.opt("ipaddr"))
        .filter(|ip| is_valid_ipv4(ip))
    {
        return ip.to_string();
    }
    if let Some((net_s, _)) = cfg.subnet.split_once('/') {
        if let Ok(ip) = net_s.parse::<Ipv4Addr>() {
            let mut o = ip.octets();
            if o[3] == 0 {
                o[3] = 1;
            }
            return Ipv4Addr::from(o).to_string();
        }
    }
    "192.168.10.1".to_string()
}

fn strip_host_port(raw_host: &str) -> String {
    let trimmed = raw_host.trim().to_ascii_lowercase();
    if let Some(rest) = trimmed.strip_prefix('[') {
        rest.split(']').next().unwrap_or("").to_string()
    } else if let Some((h, _p)) = trimmed.split_once(':') {
        h.to_string()
    } else {
        trimmed
    }
}

fn collect_local_router_ipv4s(cfg: &PortalConfig, sysroot: Option<&Path>) -> BTreeSet<String> {
    let mut ips = BTreeSet::new();
    ips.insert(resolve_router_lan_ip(cfg, sysroot));
    if sysroot.is_none() {
        if let Some(out) = run_capture_clean("ip", &["-4", "-o", "addr", "show"]) {
            for line in out.lines() {
                let toks: Vec<&str> = line.split_ascii_whitespace().collect();
                for w in toks.windows(2) {
                    if w[0] == "inet" {
                        let ip_s = w[1].split('/').next().unwrap_or("");
                        if is_valid_ipv4(ip_s) {
                            ips.insert(ip_s.to_string());
                        }
                    }
                }
            }
        }
    }
    let net_path = resolve_path(sysroot, "/etc/config/network");
    let net_secs = crate::domains_net::parse_uci_file(&net_path);
    for sec in net_secs.iter().filter(|s| s.stype == "interface") {
        if let Some(raw_ip) = sec.opt("ipaddr") {
            let ip_s = raw_ip.split('/').next().unwrap_or("").trim();
            if is_valid_ipv4(ip_s) {
                ips.insert(ip_s.to_string());
            }
        }
        if let Some(list) = sec.lists.get("ipaddr") {
            for raw_ip in list {
                let ip_s = raw_ip.split('/').next().unwrap_or("").trim();
                if is_valid_ipv4(ip_s) {
                    ips.insert(ip_s.to_string());
                }
            }
        }
    }
    ips
}

/// If Captive Portal is enabled and a plain HTTP request arrives with a foreign `Host`
/// header (not router LAN IP / hostname / localhost / 127.0.0.1) for a path other than
/// `/portal` or `/api/portal/auth`, returns `Some("http://<lan_ip>/portal")` so phone/laptop
/// Captive Network Assistant (CNA) pops up cleanly.
pub fn portal_captive_redirect_target(
    req: &HttpRequest,
    sysroot: Option<&Path>,
) -> Option<String> {
    portal_captive_redirect_target_with_peer(req, None, sysroot)
}

/// Peer-aware variant of [`portal_captive_redirect_target`] that additionally skips:
/// - any `/api/*` endpoint
/// - native IPv6 admin requests (by peer IP or literal IPv6 `Host`)
/// - clients whose IPv4 `peer_ip` lies outside `cfg.subnet`
/// - clients whose MAC is whitelisted or has a live portal session
/// - requests targeting any local router interface IPv4 address
pub fn portal_captive_redirect_target_with_peer(
    req: &HttpRequest,
    peer_ip: Option<&str>,
    sysroot: Option<&Path>,
) -> Option<String> {
    if req.method != "GET" && req.method != "HEAD" {
        return None;
    }
    if req.path == "/portal"
        || req.path == "/portal/"
        || req.path == "/api"
        || req.path.starts_with("/api/")
    {
        return None;
    }
    if let Some(peer) = peer_ip {
        if is_native_ipv6_peer(peer) {
            return None;
        }
    }
    let cfg_path = resolve_path(sysroot, PORTAL_CFG_PATH);
    if !cfg_path.exists() {
        return None;
    }
    let cfg = {
        let _guard = PORTAL_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        load_portal_config(sysroot)
    };
    if !cfg.enabled {
        return None;
    }
    let raw_host = req.header("host")?;
    let host = strip_host_port(raw_host);
    if host.is_empty() || host.parse::<Ipv6Addr>().is_ok() {
        return None;
    }
    if matches!(host.as_str(), "localhost" | "127.0.0.1" | "::1") {
        return None;
    }
    if let Some(peer_v4) = peer_ip.and_then(normalize_peer_ipv4) {
        if !ipv4_in_cidr(&peer_v4, &cfg.subnet) {
            return None;
        }
        let now = realtime_sec();
        let arp_text =
            fs::read_to_string(resolve_path(sysroot, "/proc/net/arp")).unwrap_or_default();
        if let Some(mac) = parse_arp_mac_for_ip(&arp_text, &peer_v4) {
            if cfg.whitelist_macs.iter().any(|m| m == &mac)
                || cfg
                    .active_sessions
                    .iter()
                    .any(|s| s.mac == mac && s.expires_at > now)
            {
                return None;
            }
        } else if cfg
            .active_sessions
            .iter()
            .any(|s| s.ip == peer_v4 && s.expires_at > now)
        {
            return None;
        }
    }
    let local_ips = collect_local_router_ipv4s(&cfg, sysroot);
    if local_ips.contains(&host) {
        return None;
    }
    let lan_ip = resolve_router_lan_ip(&cfg, sysroot);
    let sys_path = resolve_path(sysroot, "/etc/config/system");
    let sys_secs = crate::domains_net::parse_uci_file(&sys_path);
    if let Some(hn) = sys_secs
        .iter()
        .find(|s| s.stype == "system")
        .and_then(|s| s.opt("hostname"))
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty())
    {
        if host == hn || host == format!("{hn}.lan") {
            return None;
        }
    }
    if matches!(host.as_str(), "ferroos" | "ferroos.lan" | "openwrt" | "openwrt.lan") {
        return None;
    }
    Some(format!("http://{lan_ip}/portal"))
}

/// `POST /api/security/portal` — save portal settings, manage vouchers/whitelist, or kick sessions.
pub fn handle_portal_admin_post(
    req: &HttpRequest,
    sysroot: Option<&Path>,
    board: &BoardCapabilities,
    req_id: &str,
) -> HttpResponse {
    handle_portal_admin_post_with_peer(req, None, sysroot, board, req_id)
}

/// `POST /api/security/portal` with optional peer IP so enabling Captive Portal automatically
/// whitelists the requesting admin client's MAC from `/proc/net/arp` (preventing self-lockout).
pub fn handle_portal_admin_post_with_peer(
    req: &HttpRequest,
    peer_ip: Option<&str>,
    sysroot: Option<&Path>,
    board: &BoardCapabilities,
    req_id: &str,
) -> HttpResponse {
    let body = String::from_utf8_lossy(&req.body);
    let Some(root) = JsonParser::parse(&body) else {
        return HttpResponse::error_json(400, "VALIDATION_ERROR", "invalid JSON body", req_id);
    };
    let action = root
        .get("action")
        .and_then(|v| v.as_str())
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "save".to_string());

    let _guard = PORTAL_LOCK.lock().unwrap();
    let now = realtime_sec();
    let mut cfg = load_portal_config(sysroot);
    cfg.prune_expired(now);

    let msg: String = match action.as_str() {
        "save" => {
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
            if root.has_key("interface") {
                let iface = root
                    .get("interface")
                    .and_then(|v| v.as_str())
                    .map(|s| s.trim())
                    .unwrap_or("");
                if !is_valid_ifname(iface) {
                    return HttpResponse::error_json(
                        400,
                        "VALIDATION_ERROR",
                        "invalid interface name",
                        req_id,
                    );
                }
                cfg.interface = iface.to_string();
            }
            if root.has_key("subnet") {
                let subnet = root
                    .get("subnet")
                    .and_then(|v| v.as_str())
                    .map(|s| s.trim())
                    .unwrap_or("");
                if !is_valid_ipv4_cidr(subnet) {
                    return HttpResponse::error_json(
                        400,
                        "VALIDATION_ERROR",
                        "subnet must be valid IPv4 CIDR (e.g. 192.168.10.0/24)",
                        req_id,
                    );
                }
                cfg.subnet = subnet.to_string();
            }
            if root.has_key("auth_mode") {
                let mode = root
                    .get("auth_mode")
                    .and_then(|v| v.as_str())
                    .map(|s| s.trim())
                    .unwrap_or("");
                if !matches!(mode, "click_accept" | "password" | "voucher") {
                    return HttpResponse::error_json(
                        400,
                        "VALIDATION_ERROR",
                        "auth_mode must be click_accept, password, or voucher",
                        req_id,
                    );
                }
                cfg.auth_mode = mode.to_string();
            }
            if root.has_key("title") {
                let title = root
                    .get("title")
                    .and_then(|v| v.as_str())
                    .map(|s| s.trim())
                    .unwrap_or("");
                if title.is_empty() || title.len() > 128 || has_control_chars(title) {
                    return HttpResponse::error_json(
                        400,
                        "VALIDATION_ERROR",
                        "invalid portal title",
                        req_id,
                    );
                }
                cfg.title = title.to_string();
            }
            if root.has_key("welcome_msg") {
                let wm = root
                    .get("welcome_msg")
                    .and_then(|v| v.as_str())
                    .unwrap_or("");
                if wm.len() > 512 || wm.bytes().any(|b| b == 0) {
                    return HttpResponse::error_json(
                        400,
                        "VALIDATION_ERROR",
                        "invalid welcome_msg",
                        req_id,
                    );
                }
                cfg.welcome_msg = wm.to_string();
            }
            if root.has_key("session_ttl_min") {
                match root.get("session_ttl_min").and_then(|v| v.as_u64_flex()) {
                    Some(n) if (1..=MAX_SESSION_TTL_MIN as u64).contains(&n) => {
                        cfg.session_ttl_min = n as u32;
                    }
                    _ => {
                        return HttpResponse::error_json(
                            400,
                            "VALIDATION_ERROR",
                            "session_ttl_min must be between 1 and 43200",
                            req_id,
                        );
                    }
                }
            }
            if root.has_key("redirect_url") {
                let url = root
                    .get("redirect_url")
                    .and_then(|v| v.as_str())
                    .map(|s| s.trim())
                    .unwrap_or("");
                if !is_valid_redirect_url(url) {
                    return HttpResponse::error_json(
                        400,
                        "VALIDATION_ERROR",
                        "redirect_url must be empty or a valid http(s):// URL",
                        req_id,
                    );
                }
                cfg.redirect_url = url.to_string();
            }
            let clear_pw = root
                .get("clear_password")
                .and_then(|v| v.as_bool_flex())
                .unwrap_or(false);
            if clear_pw {
                cfg.password_hash.clear();
            } else if let Some(pw) = root.get("password").and_then(|v| v.as_str()) {
                if !pw.is_empty() {
                    if pw.len() > 128 || has_control_chars(pw) {
                        return HttpResponse::error_json(
                            400,
                            "VALIDATION_ERROR",
                            "invalid portal password format or length",
                            req_id,
                        );
                    }
                    let salt = &random_hex_token()[..16];
                    cfg.password_hash = hash_password_salted(pw, salt);
                }
            }
            if cfg.enabled && cfg.auth_mode == "password" && cfg.password_hash.is_empty() {
                return HttpResponse::error_json(
                    400,
                    "VALIDATION_ERROR",
                    "密码认证模式必须先设置访问密码后才能启用门户",
                    req_id,
                );
            }
            if cfg.enabled {
                let admin_ip = peer_ip
                    .and_then(normalize_peer_ipv4)
                    .filter(|ip| ip != "127.0.0.1")
                    .or_else(|| req.header("x-real-ip").and_then(normalize_peer_ipv4))
                    .or_else(|| {
                        req.header("x-forwarded-for")
                            .and_then(|v| v.split(',').next())
                            .and_then(normalize_peer_ipv4)
                    });
                if let Some(ip) = admin_ip {
                    let arp_text =
                        fs::read_to_string(resolve_path(sysroot, "/proc/net/arp")).unwrap_or_default();
                    if let Some(admin_mac) = parse_arp_mac_for_ip(&arp_text, &ip) {
                        if !cfg.whitelist_macs.iter().any(|m| m == &admin_mac)
                            && cfg.whitelist_macs.len() < MAX_WHITELIST_MACS
                        {
                            cfg.whitelist_macs.push(admin_mac);
                        }
                    }
                }
            }
            if cfg.enabled {
                if cfg.interface == "br-lan" {
                    "访客认证门户配置已保存并应用生效（提示：绑定共享 br-lan 时已跳过 IPv6 拦截以避免误断管理流量；如需完整 IPv6 隔离请绑定独立访客接口如 br-guest）".to_string()
                } else {
                    "访客认证门户配置已保存并应用生效".to_string()
                }
            } else {
                "访客认证门户配置已保存并关闭拦截规则".to_string()
            }
        }
        "add_voucher" => {
            if cfg.vouchers.len() >= MAX_VOUCHERS {
                return HttpResponse::error_json(
                    409,
                    "LIMIT_EXCEEDED",
                    "授权码数量已达上限 (512)",
                    req_id,
                );
            }
            let raw_code = root
                .get("code")
                .and_then(|v| v.as_str())
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| {
                    let tok = random_hex_token();
                    format!("GUEST-{}", tok[..6].to_ascii_uppercase())
                });
            if !is_valid_voucher_code(&raw_code) {
                return HttpResponse::error_json(
                    400,
                    "VALIDATION_ERROR",
                    "code must be 3-32 chars of [A-Za-z0-9_-]",
                    req_id,
                );
            }
            if cfg
                .vouchers
                .iter()
                .any(|v| v.code.eq_ignore_ascii_case(&raw_code))
            {
                return HttpResponse::error_json(
                    409,
                    "DUPLICATE_VOUCHER",
                    "该授权码已存在",
                    req_id,
                );
            }
            let note = root
                .get("note")
                .and_then(|v| v.as_str())
                .map(|s| s.trim())
                .unwrap_or("");
            if note.len() > 128 || has_control_chars(note) {
                return HttpResponse::error_json(
                    400,
                    "VALIDATION_ERROR",
                    "invalid voucher note",
                    req_id,
                );
            }
            let ttl_min = match root.get("ttl_min") {
                Some(v) => match v.as_u64_flex() {
                    Some(n) if (1..=MAX_SESSION_TTL_MIN as u64).contains(&n) => n as u32,
                    _ => {
                        return HttpResponse::error_json(
                            400,
                            "VALIDATION_ERROR",
                            "ttl_min must be between 1 and 43200",
                            req_id,
                        );
                    }
                },
                None => cfg.session_ttl_min,
            };
            let max_uses = match root.get("max_uses") {
                Some(v) => match v.as_u64_flex() {
                    Some(n) if (1..=10_000).contains(&n) => n as u32,
                    _ => {
                        return HttpResponse::error_json(
                            400,
                            "VALIDATION_ERROR",
                            "max_uses must be between 1 and 10000",
                            req_id,
                        );
                    }
                },
                None => 1,
            };
            let enabled = root
                .get("enabled")
                .and_then(|v| v.as_bool_flex())
                .unwrap_or(true);
            cfg.vouchers.push(PortalVoucher {
                code: raw_code.clone(),
                note: note.to_string(),
                ttl_min,
                max_uses,
                used_count: 0,
                enabled,
            });
            format!("已创建访客授权码 {raw_code}")
        }
        "delete_voucher" => {
            let code = root
                .get("code")
                .and_then(|v| v.as_str())
                .map(|s| s.trim())
                .unwrap_or("");
            if code.is_empty() {
                return HttpResponse::error_json(
                    400,
                    "VALIDATION_ERROR",
                    "missing voucher code",
                    req_id,
                );
            }
            let before = cfg.vouchers.len();
            cfg.vouchers.retain(|v| !v.code.eq_ignore_ascii_case(code));
            if cfg.vouchers.len() == before {
                return HttpResponse::error_json(
                    404,
                    "NOT_FOUND",
                    "未找到指定授权码",
                    req_id,
                );
            }
            format!("已删除授权码 {code}")
        }
        "kick_session" => {
            let Some(mac) = root
                .get("mac")
                .and_then(|v| v.as_str())
                .and_then(normalize_mac)
            else {
                return HttpResponse::error_json(
                    400,
                    "VALIDATION_ERROR",
                    "invalid MAC address",
                    req_id,
                );
            };
            cfg.active_sessions.retain(|s| s.mac != mac);
            format!("已将访客终端 {mac} 踢出认证会话")
        }
        "whitelist_add" => {
            let Some(mac) = root
                .get("mac")
                .and_then(|v| v.as_str())
                .and_then(normalize_mac)
            else {
                return HttpResponse::error_json(
                    400,
                    "VALIDATION_ERROR",
                    "invalid MAC address",
                    req_id,
                );
            };
            if !cfg.whitelist_macs.iter().any(|m| m == &mac) {
                if cfg.whitelist_macs.len() >= MAX_WHITELIST_MACS {
                    return HttpResponse::error_json(
                        409,
                        "LIMIT_EXCEEDED",
                        "免认证白名单 MAC 数量已达上限 (256)",
                        req_id,
                    );
                }
                cfg.whitelist_macs.push(mac.clone());
            }
            format!("已将 {mac} 加入免认证白名单")
        }
        "whitelist_del" => {
            let Some(mac) = root
                .get("mac")
                .and_then(|v| v.as_str())
                .and_then(normalize_mac)
            else {
                return HttpResponse::error_json(
                    400,
                    "VALIDATION_ERROR",
                    "invalid MAC address",
                    req_id,
                );
            };
            cfg.whitelist_macs.retain(|m| m != &mac);
            format!("已从白名单移除 {mac}")
        }
        _ => {
            return HttpResponse::error_json(
                400,
                "VALIDATION_ERROR",
                "action must be save, add_voucher, delete_voucher, kick_session, whitelist_add, or whitelist_del",
                req_id,
            );
        }
    };

    let portal_json = cfg.to_persist_json();
    let is_class_a = action == "save" && cfg.enabled;
    let bundle = TxBundle::new("portal")
        .with_file(TxFileChange::file(
            PORTAL_CFG_PATH,
            portal_json.into_bytes(),
            0o600,
        ))
        .with_hook(ReloadHook::Portal);

    let mut applied_live = false;
    let tx_commit = if is_class_a {
        let tx = match commit_timed_tx(
            sysroot,
            &bundle,
            |_| {
                if cfg.auth_mode == "password" && cfg.password_hash.is_empty() {
                    return Err(TxError::validation(
                        "密码认证模式必须先设置访问密码后才能启用门户",
                    ));
                }
                Ok(())
            },
            || {
                applied_live = apply_portal_nft(&cfg, sysroot)?;
                Ok(())
            },
        ) {
            Ok(tx) => tx,
            Err(err) => return tx_err_to_http(err, req_id),
        };
        if let Some(ref reload_err) = tx.reload_error {
            drop(_guard);
            let _ = rollback_tx(sysroot, Some(&tx.tx_id), None);
            return HttpResponse::error_json(
                500,
                "NFT_APPLY_ERROR",
                &format!("访客门户 nft 规则应用失败，已自动回滚: {reload_err}"),
                req_id,
            );
        }
        Some(tx)
    } else {
        if let Err(err) = apply_sync_bundle(
            sysroot,
            &bundle,
            |_| Ok(()),
            || {
                applied_live = apply_portal_nft(&cfg, sysroot)?;
                Ok(())
            },
        ) {
            return tx_err_to_http(err, req_id);
        }
        None
    };

    HttpResponse::json(
        200,
        render_portal_status_json(
            board,
            &cfg,
            cfg.enabled,
            now,
            Some(&action),
            Some(applied_live),
            Some(&msg),
            tx_commit.as_ref(),
        ),
    )
}

/// `GET /portal` — serve self-contained, mobile-responsive captive portal HTML page (zero external URLs).
pub fn handle_portal_public_page(sysroot: Option<&Path>) -> HttpResponse {
    let _guard = PORTAL_LOCK.lock().unwrap();
    let cfg = load_portal_config(sysroot);
    let title_esc = escape_html(&cfg.title);
    let msg_esc = escape_html(&cfg.welcome_msg);
    let mode = cfg.auth_mode.as_str();

    let form_fields = match mode {
        "password" => {
            "<label class=\"lbl\" for=\"pw\">访问密码</label>\
             <input id=\"pw\" class=\"inp\" type=\"password\" autocomplete=\"off\" placeholder=\"请输入访客 Wi-Fi 认证密码\" required>\
             <button id=\"btn\" class=\"btn\" type=\"submit\">验证并接入网络</button>"
        }
        "voucher" => {
            "<label class=\"lbl\" for=\"code\">限时授权码</label>\
             <input id=\"code\" class=\"inp\" type=\"text\" autocomplete=\"off\" placeholder=\"请输入管理员提供的授权码\" required>\
             <button id=\"btn\" class=\"btn\" type=\"submit\">激活授权码并上网</button>"
        }
        _ => {
            "<button id=\"btn\" class=\"btn\" type=\"submit\">同意接入条款并立即上网</button>"
        }
    };

    let html = format!(
        "<!doctype html>\n\
<html lang=\"zh-CN\">\n\
<head>\n\
<meta charset=\"utf-8\">\n\
<meta name=\"viewport\" content=\"width=device-width,initial-scale=1\">\n\
<title>{title_esc}</title>\n\
<style>\n\
*{{box-sizing:border-box;margin:0;padding:0}}\n\
body{{min-height:100vh;display:flex;align-items:center;justify-content:center;padding:20px;\
font-family:-apple-system,BlinkMacSystemFont,'PingFang SC','Segoe UI',sans-serif;\
background:linear-gradient(145deg,#0f172a 0%,#1e293b 55%,#0b1324 100%);color:#f8fafc}}\n\
.card{{width:100%;max-width:420px;background:rgba(30,41,59,.88);border:1px solid rgba(148,163,184,.2);\
border-radius:18px;padding:30px 26px;box-shadow:0 24px 60px rgba(0,0,0,.45)}}\n\
.badge{{display:inline-block;font-size:12px;letter-spacing:.4px;padding:4px 10px;border-radius:999px;\
background:rgba(56,189,248,.16);color:#38bdf8;margin-bottom:14px}}\n\
h1{{font-size:22px;font-weight:700;margin-bottom:10px;line-height:1.35}}\n\
.desc{{font-size:14px;color:#cbd5e1;line-height:1.65;margin-bottom:22px;white-space:pre-line}}\n\
.lbl{{display:block;font-size:13px;color:#94a3b8;margin-bottom:8px}}\n\
.inp{{width:100%;padding:12px 14px;border-radius:11px;border:1px solid rgba(148,163,184,.3);\
background:rgba(15,23,42,.75);color:#f8fafc;font-size:15px;margin-bottom:16px;outline:none}}\n\
.inp:focus{{border-color:#38bdf8}}\n\
.btn{{width:100%;padding:13px 16px;border:none;border-radius:11px;font-size:15px;font-weight:600;\
color:#0f172a;background:linear-gradient(135deg,#38bdf8,#22d3ee);cursor:pointer;transition:opacity .15s}}\n\
.btn:disabled{{opacity:.55;cursor:not-allowed}}\n\
.st{{margin-top:14px;font-size:13px;min-height:20px;text-align:center}}\n\
.ok{{color:#4ade80}}.err{{color:#fb7185}}\n\
.ft{{margin-top:20px;padding-top:14px;border-top:1px solid rgba(148,163,184,.14);font-size:12px;color:#64748b;text-align:center}}\n\
</style>\n\
</head>\n\
<body>\n\
<main class=\"card\">\n\
<div class=\"badge\">FerroOS 访客网络认证</div>\n\
<h1>{title_esc}</h1>\n\
<p class=\"desc\">{msg_esc}</p>\n\
<form id=\"f\">{form_fields}</form>\n\
<div id=\"st\" class=\"st\"></div>\n\
<div class=\"ft\">认证有效时长：{ttl} 分钟 · 安全隔离通道</div>\n\
</main>\n\
<script>\n\
(function(){{\n\
var mode='{mode}';\n\
var f=document.getElementById('f'),st=document.getElementById('st'),btn=document.getElementById('btn');\n\
f.addEventListener('submit',function(e){{\n\
e.preventDefault();btn.disabled=true;st.className='st';st.textContent='正在验证，请稍候...';\n\
var p={{auth_mode:mode,accept:true}};\n\
if(mode==='password'){{p.password=(document.getElementById('pw')||{{}}).value||'';}}\n\
if(mode==='voucher'){{p.code=((document.getElementById('code')||{{}}).value||'').trim();}}\n\
fetch('/api/portal/auth',{{method:'POST',headers:{{'Content-Type':'application/json'}},body:JSON.stringify(p)}})\n\
.then(function(r){{return r.json().then(function(d){{return{{s:r.status,d:d}};}});}})\n\
.then(function(res){{\n\
if(res.s===200&&res.d&&res.d.ok){{\n\
st.className='st ok';st.textContent='认证通过！已为您放行上网权限。';\n\
if(res.d.redirect_url){{setTimeout(function(){{location.href=res.d.redirect_url;}},900);}}\n\
}}else{{\n\
btn.disabled=false;st.className='st err';st.textContent=(res.d&&res.d.message)||'认证失败，请重试';\n\
}}\n\
}}).catch(function(){{btn.disabled=false;st.className='st err';st.textContent='网络通信异常，请重新连接 Wi-Fi 后再试';}});\n\
}});\n\
}})();\n\
</script>\n\
</body>\n\
</html>\n",
        ttl = cfg.session_ttl_min
    );

    HttpResponse::binary_with_type(200, "text/html; charset=utf-8", html.into_bytes())
}

/// `POST /api/portal/auth` — verify captive portal credentials, resolve client MAC from ARP,
/// record active session, and add MAC with timeout to `inet ferro_portal portal_allow`.
pub fn handle_portal_public_auth(
    req: &HttpRequest,
    peer_ip: Option<&str>,
    sysroot: Option<&Path>,
) -> HttpResponse {
    let req_id = req.request_id();
    let body = String::from_utf8_lossy(&req.body);
    let root = JsonParser::parse(&body).unwrap_or(JVal::Obj(Vec::new()));

    let _guard = PORTAL_LOCK.lock().unwrap();
    let now = realtime_sec();
    let mut cfg = load_portal_config(sysroot);
    cfg.prune_expired(now);

    if !cfg.enabled {
        return HttpResponse::error_json(
            403,
            "PORTAL_DISABLED",
            "访客认证门户未开启",
            &req_id,
        );
    }

    // Resolve client IP: prefer explicit peer_ip, fallback to proxy headers (live) or client_ip (sysroot test).
    let client_ip = peer_ip
        .and_then(normalize_peer_ipv4)
        .filter(|ip| !(sysroot.is_some() && (ip == "127.0.0.1")))
        .or_else(|| {
            if sysroot.is_some() {
                root.get("client_ip")
                    .and_then(|v| v.as_str())
                    .and_then(normalize_peer_ipv4)
            } else {
                None
            }
        })
        .or_else(|| req.header("x-real-ip").and_then(normalize_peer_ipv4))
        .or_else(|| {
            req.header("x-forwarded-for")
                .and_then(|v| v.split(',').next())
                .and_then(normalize_peer_ipv4)
        });

    let Some(client_ip) = client_ip else {
        return HttpResponse::error_json(
            400,
            "CLIENT_IP_UNKNOWN",
            "无法识别客户端 IPv4 地址",
            &req_id,
        );
    };

    let rate_key = match sysroot {
        Some(root) => format!("{}:{client_ip}", root.display()),
        None => client_ip.clone(),
    };
    if !check_portal_auth_rate_limit(&rate_key, now) {
        return HttpResponse::error_json(
            429,
            "RATE_LIMITED",
            "认证尝试过于频繁，请 60 秒后重试",
            &req_id,
        );
    }

    let arp_text = fs::read_to_string(resolve_path(sysroot, "/proc/net/arp")).unwrap_or_default();
    let Some(mac) = parse_arp_mac_for_ip(&arp_text, &client_ip) else {
        return HttpResponse::error_json(
            400,
            "CLIENT_NOT_FOUND",
            "ARP 表中未找到当前终端 MAC 地址，请确认已连接到访客网络",
            &req_id,
        );
    };

    let mut voucher_idx: Option<usize> = None;
    let ttl_min: u32 = match cfg.auth_mode.as_str() {
        "click_accept" => {
            if root.get("accept").and_then(|v| v.as_bool_flex()) == Some(false) {
                return HttpResponse::error_json(
                    400,
                    "AUTH_REJECTED",
                    "请同意接入条款后再继续",
                    &req_id,
                );
            }
            cfg.session_ttl_min
        }
        "password" => {
            let pw = root.get("password").and_then(|v| v.as_str()).unwrap_or("");
            if cfg.password_hash.is_empty() || !verify_password_salted(pw, &cfg.password_hash) {
                return HttpResponse::error_json(
                    401,
                    "AUTH_FAILED",
                    "访问密码错误，请重新输入",
                    &req_id,
                );
            }
            cfg.session_ttl_min
        }
        "voucher" => {
            let code = root
                .get("code")
                .or_else(|| root.get("voucher"))
                .and_then(|v| v.as_str())
                .map(|s| s.trim())
                .unwrap_or("");
            if code.is_empty() {
                return HttpResponse::error_json(
                    401,
                    "INVALID_VOUCHER",
                    "请输入有效的访客授权码",
                    &req_id,
                );
            }
            let Some((idx, v)) = cfg
                .vouchers
                .iter()
                .enumerate()
                .find(|(_, v)| v.enabled && v.code.eq_ignore_ascii_case(code))
            else {
                return HttpResponse::error_json(
                    401,
                    "INVALID_VOUCHER",
                    "授权码不存在或已停用",
                    &req_id,
                );
            };
            if v.used_count >= v.max_uses {
                return HttpResponse::error_json(
                    401,
                    "VOUCHER_EXHAUSTED",
                    "该授权码已达到最大使用次数",
                    &req_id,
                );
            }
            voucher_idx = Some(idx);
            v.ttl_min.max(1)
        }
        _ => cfg.session_ttl_min,
    };

    let ttl_sec = (ttl_min as u64).saturating_mul(60).max(60);
    let expires_at = now.saturating_add(ttl_sec);
    let new_sess = PortalSession {
        mac: mac.clone(),
        ip: client_ip.clone(),
        auth_type: cfg.auth_mode.clone(),
        granted_at: now,
        expires_at,
    };

    // Enforce firewall rule BEFORE deducting voucher usage or persisting/returning 200.
    if sysroot.is_none() {
        let elem = format!("{{ {mac} timeout {ttl_sec}s }}");
        if let Err(elem_err) = run_clean_status(
            "nft",
            &["add", "element", "inet", "ferro_portal", "portal_allow", &elem],
        ) {
            let mut staged = cfg.clone();
            staged.active_sessions.retain(|s| s.mac != mac);
            if staged.active_sessions.len() >= MAX_PORTAL_SESSIONS {
                staged.active_sessions.remove(0);
            }
            staged.active_sessions.push(new_sess.clone());
            if let Err(tbl_err) = apply_portal_nft(&staged, None) {
                return HttpResponse::error_json(
                    500,
                    "NFT_APPLY_ERROR",
                    &format!("门户放行规则下发失败：{elem_err}; {tbl_err}"),
                    &req_id,
                );
            }
        }
    }

    if let Some(idx) = voucher_idx {
        cfg.vouchers[idx].used_count = cfg.vouchers[idx].used_count.saturating_add(1);
    }
    cfg.active_sessions.retain(|s| s.mac != mac);
    if cfg.active_sessions.len() >= MAX_PORTAL_SESSIONS {
        cfg.active_sessions.remove(0);
    }
    cfg.active_sessions.push(new_sess);

    if let Err(e) = save_portal_config(sysroot, &cfg) {
        return HttpResponse::error_json(500, "CONFIG_WRITE_ERROR", &e, &req_id);
    }

    let mut w = JsonWriter::with_capacity(256);
    w.begin_obj();
    w.kv_bool("ok", true);
    w.kv_str("mac", &mac);
    w.kv_str("ip", &client_ip);
    w.kv_str("auth_type", &cfg.auth_mode);
    w.kv_u64("granted_at", now);
    w.kv_u64("expires_at", expires_at);
    w.kv_u64("ttl_sec", ttl_sec);
    w.kv_str("redirect_url", &cfg.redirect_url);
    w.end_obj();
    HttpResponse::json(200, w.into_string())
}

// ===========================================================================
// PART B: PPPoE Server
// ===========================================================================

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PppoeAccount {
    pub user: String,
    pub password: String,
    pub static_ip: String,
    pub up_kbps: u32,
    pub down_kbps: u32,
    pub expire_date: String,
    pub enabled: bool,
}

#[derive(Clone, Debug)]
pub struct PppoeServerConfig {
    pub enabled: bool,
    pub interface: String,
    pub local_ip: String,
    pub pool_start: String,
    pub pool_count: u32,
    pub dns1: String,
    pub dns2: String,
    pub mtu: u32,
    pub accounts: Vec<PppoeAccount>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PppoeSessionInfo {
    pub iface: String,
    pub user: String,
    pub ip: String,
    pub pid: u32,
    pub uptime_sec: u64,
}

impl Default for PppoeServerConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            interface: "br-lan".to_string(),
            local_ip: "10.66.0.1".to_string(),
            pool_start: "10.66.0.10".to_string(),
            pool_count: 50,
            dns1: "223.5.5.5".to_string(),
            dns2: "119.29.29.29".to_string(),
            mtu: 1480,
            accounts: Vec::new(),
        }
    }
}

impl PppoeServerConfig {
    fn pool_end(&self) -> String {
        let Ok(start) = self.pool_start.parse::<Ipv4Addr>() else {
            return self.pool_start.clone();
        };
        let end_u32 = u32::from(start).saturating_add(self.pool_count.saturating_sub(1));
        Ipv4Addr::from(end_u32).to_string()
    }

    fn from_json(text: &str) -> Self {
        let mut cfg = Self::default();
        let Some(root) = JsonParser::parse(text) else {
            return cfg;
        };
        if let Some(b) = root.get("enabled").and_then(|v| v.as_bool_flex()) {
            cfg.enabled = b;
        }
        if let Some(s) = root.get("interface").and_then(|v| v.as_str()) {
            if is_valid_ifname(s) {
                cfg.interface = s.to_string();
            }
        }
        if let Some(s) = root.get("local_ip").and_then(|v| v.as_str()) {
            if is_valid_ipv4(s) {
                cfg.local_ip = s.to_string();
            }
        }
        if let Some(s) = root.get("pool_start").and_then(|v| v.as_str()) {
            if is_valid_ipv4(s) {
                cfg.pool_start = s.to_string();
            }
        }
        if let Some(n) = root.get("pool_count").and_then(|v| v.as_u64_flex()) {
            if (1..=254).contains(&n) {
                cfg.pool_count = n as u32;
            }
        }
        if let Some(s) = root.get("dns1").and_then(|v| v.as_str()) {
            if s.is_empty() || is_valid_ipv4(s) {
                cfg.dns1 = s.to_string();
            }
        }
        if let Some(s) = root.get("dns2").and_then(|v| v.as_str()) {
            if s.is_empty() || is_valid_ipv4(s) {
                cfg.dns2 = s.to_string();
            }
        }
        if let Some(n) = root.get("mtu").and_then(|v| v.as_u64_flex()) {
            if (576..=1492).contains(&n) {
                cfg.mtu = n as u32;
            }
        }
        if let Some(arr) = root.get("accounts").and_then(|v| v.as_arr()) {
            for item in arr {
                if cfg.accounts.len() >= MAX_PPPOE_ACCOUNTS {
                    break;
                }
                let Some(user) = item.get("user").and_then(|v| v.as_str()) else {
                    continue;
                };
                if !is_valid_pppoe_user(user) {
                    continue;
                }
                let password = item
                    .get("password")
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .to_string();
                let static_ip = item
                    .get("static_ip")
                    .and_then(|v| v.as_str())
                    .filter(|ip| ip.is_empty() || is_valid_ipv4(ip))
                    .unwrap_or("")
                    .to_string();
                let up_kbps = item
                    .get("up_kbps")
                    .and_then(|v| v.as_u64_flex())
                    .unwrap_or(0)
                    .min(10_000_000) as u32;
                let down_kbps = item
                    .get("down_kbps")
                    .and_then(|v| v.as_u64_flex())
                    .unwrap_or(0)
                    .min(10_000_000) as u32;
                let expire_date = item
                    .get("expire_date")
                    .and_then(|v| v.as_str())
                    .filter(|d| is_valid_expire_date(d))
                    .unwrap_or("")
                    .to_string();
                let enabled = item
                    .get("enabled")
                    .and_then(|v| v.as_bool_flex())
                    .unwrap_or(true);
                cfg.accounts.push(PppoeAccount {
                    user: user.to_string(),
                    password,
                    static_ip,
                    up_kbps,
                    down_kbps,
                    expire_date,
                    enabled,
                });
            }
        }
        cfg
    }

    fn to_persist_json(&self) -> String {
        let mut w = JsonWriter::with_capacity(1024);
        w.begin_obj();
        w.kv_bool("enabled", self.enabled);
        w.kv_str("interface", &self.interface);
        w.kv_str("local_ip", &self.local_ip);
        w.kv_str("pool_start", &self.pool_start);
        w.kv_u64("pool_count", self.pool_count as u64);
        w.kv_str("dns1", &self.dns1);
        w.kv_str("dns2", &self.dns2);
        w.kv_u64("mtu", self.mtu as u64);
        w.key_arr("accounts");
        for a in &self.accounts {
            w.begin_obj();
            w.kv_str("user", &a.user);
            w.kv_str("password", &a.password);
            w.kv_str("static_ip", &a.static_ip);
            w.kv_u64("up_kbps", a.up_kbps as u64);
            w.kv_u64("down_kbps", a.down_kbps as u64);
            w.kv_str("expire_date", &a.expire_date);
            w.kv_bool("enabled", a.enabled);
            w.end_obj();
        }
        w.end_arr();
        w.end_obj();
        w.into_string()
    }
}

fn load_pppoe_config(sysroot: Option<&Path>) -> PppoeServerConfig {
    let path = resolve_path(sysroot, PPPOE_CFG_PATH);
    match fs::read_to_string(&path) {
        Ok(raw) => PppoeServerConfig::from_json(&raw),
        Err(_) => PppoeServerConfig::default(),
    }
}

fn detect_pppoe_server_bin(sysroot: Option<&Path>) -> Option<String> {
    for p in ["/usr/sbin/pppoe-server", "/usr/bin/pppoe-server"] {
        if resolve_path(sysroot, p).exists() {
            return Some(p.to_string());
        }
    }
    None
}

/// Render `/etc/ppp/pppoe-server-options` cleanly from validated config.
pub fn render_pppoe_server_options(cfg: &PppoeServerConfig) -> String {
    let mut out = String::with_capacity(256);
    out.push_str("# Managed by FerroOS PPPoE Server\n");
    out.push_str("require-chap\n");
    out.push_str("lcp-echo-interval 10\n");
    out.push_str("lcp-echo-failure 3\n");
    out.push_str(&format!("mtu {}\n", cfg.mtu));
    out.push_str(&format!("mru {}\n", cfg.mtu));
    if !cfg.dns1.is_empty() && is_valid_ipv4(&cfg.dns1) {
        out.push_str(&format!("ms-dns {}\n", cfg.dns1));
    }
    if !cfg.dns2.is_empty() && is_valid_ipv4(&cfg.dns2) {
        out.push_str(&format!("ms-dns {}\n", cfg.dns2));
    }
    out.push_str("noipdefault\n");
    out.push_str("default-asyncmap\n");
    out
}

/// Update ONLY the `# BEGIN FERRO-PPPOE-SERVER` .. `# END FERRO-PPPOE-SERVER` block
/// in `/etc/ppp/chap-secrets`, preserving all existing unmanaged lines verbatim.
pub fn update_chap_secrets_block(
    existing: &str,
    accounts: &[PppoeAccount],
    today_ymd: &str,
) -> String {
    let mut preserved: Vec<&str> = Vec::new();
    let mut in_managed = false;
    for raw_line in existing.lines() {
        let trimmed = raw_line.trim();
        if trimmed == CHAP_BEGIN_MARKER {
            in_managed = true;
            continue;
        }
        if trimmed == CHAP_END_MARKER {
            in_managed = false;
            continue;
        }
        if !in_managed {
            preserved.push(raw_line);
        }
    }

    let mut out = String::with_capacity(existing.len() + 256);
    for line in &preserved {
        out.push_str(line);
        out.push('\n');
    }
    if !out.is_empty() && !out.ends_with("\n\n") {
        out.push('\n');
    }
    out.push_str(CHAP_BEGIN_MARKER);
    out.push('\n');
    for acc in accounts {
        if !acc.enabled || acc.password.is_empty() {
            continue;
        }
        if !acc.expire_date.is_empty() && acc.expire_date.as_str() < today_ymd {
            continue;
        }
        if !is_valid_pppoe_user(&acc.user) || !is_valid_chap_secret(&acc.password) {
            continue;
        }
        let ip_col = if !acc.static_ip.is_empty() && is_valid_ipv4(&acc.static_ip) {
            acc.static_ip.as_str()
        } else {
            "*"
        };
        out.push_str(&format!(
            "\"{}\" * \"{}\" {}\n",
            acc.user, acc.password, ip_col
        ));
    }
    out.push_str(CHAP_END_MARKER);
    out.push('\n');
    out
}

fn sync_pppoe_runtime_files(sysroot: Option<&Path>, cfg: &PppoeServerConfig) -> Result<(), String> {
    let opts_path = resolve_path(sysroot, PPPOE_OPTIONS_PATH);
    write_atomic_0600(&opts_path, &render_pppoe_server_options(cfg))?;

    let chap_path = resolve_path(sysroot, CHAP_SECRETS_PATH);
    let existing = fs::read_to_string(&chap_path).unwrap_or_default();
    let today = today_ymd_utc(realtime_sec());
    let updated = update_chap_secrets_block(&existing, &cfg.accounts, &today);
    write_atomic_0600(&chap_path, &updated)?;
    Ok(())
}

fn scan_proc_for_pppoe_server(proc_root: &Path) -> Vec<u32> {
    let Ok(rd) = fs::read_dir(proc_root) else {
        return Vec::new();
    };
    let mut pids = Vec::new();
    for entry in rd.flatten() {
        let name = entry.file_name();
        let Some(s) = name.to_str() else { continue };
        let Ok(pid) = s.parse::<u32>() else { continue };
        let pdir = entry.path();
        if let Ok(comm) = fs::read_to_string(pdir.join("comm")) {
            if comm.trim() == "pppoe-server" {
                pids.push(pid);
                continue;
            }
        }
        if let Ok(cmdline) = fs::read(pdir.join("cmdline")) {
            if let Some(first) = cmdline.split(|&b| b == 0).next() {
                let argv0 = String::from_utf8_lossy(first);
                if argv0 == "pppoe-server" || argv0.ends_with("/pppoe-server") {
                    pids.push(pid);
                }
            }
        }
    }
    pids.sort_unstable();
    pids
}

fn parse_proc_environ_kv(bytes: &[u8], key: &str) -> Option<String> {
    let prefix = format!("{key}=");
    for part in bytes.split(|&b| b == 0) {
        if let Ok(s) = std::str::from_utf8(part) {
            if let Some(val) = s.strip_prefix(&prefix) {
                if !val.is_empty() {
                    return Some(val.to_string());
                }
            }
        }
    }
    None
}

fn collect_wan_ppp_exclusions(sysroot: Option<&Path>) -> (BTreeSet<String>, BTreeSet<u32>) {
    let mut ifaces = BTreeSet::new();
    let mut pids = BTreeSet::new();

    // 1. Inspect UCI /etc/config/network for WAN/IPTV/PPPoE client devices.
    let net_path = resolve_path(sysroot, "/etc/config/network");
    if let Ok(raw) = fs::read_to_string(&net_path) {
        let doc = UciDoc::parse(&raw);
        for sec in &doc.sections {
            if sec.stype != "interface" {
                continue;
            }
            let sname = sec.name.as_deref().unwrap_or("");
            let proto = sec.get_option("proto").unwrap_or("");
            if proto == "pppoe" || sname.starts_with("wan") || sname.starts_with("iptv") {
                if !sname.is_empty() {
                    ifaces.insert(format!("pppoe-{sname}"));
                    ifaces.insert(format!("ppp-{sname}"));
                }
                for key in ["device", "ifname"] {
                    if let Some(v) = sec.get_option(key) {
                        if v.starts_with("ppp") {
                            ifaces.insert(v.to_string());
                        }
                    }
                }
            }
        }
    }

    // 2. On live router, query ubus network.interface dump for active WAN `l3_device`.
    if sysroot.is_none() {
        if let Some(dump) = run_capture_clean("ubus", &["call", "network.interface", "dump"]) {
            let mut cur_is_wan = false;
            for line in dump.lines() {
                let t = line.trim();
                if let Some(rest) = t.strip_prefix("\"interface\":") {
                    let v = rest.trim().trim_end_matches(',').trim_matches('"');
                    cur_is_wan = v.starts_with("wan") || v.starts_with("iptv");
                } else if let Some(rest) = t.strip_prefix("\"proto\":") {
                    let v = rest.trim().trim_end_matches(',').trim_matches('"');
                    if v == "pppoe" {
                        cur_is_wan = true;
                    }
                } else if cur_is_wan {
                    if let Some(rest) = t.strip_prefix("\"l3_device\":") {
                        let v = rest.trim().trim_end_matches(',').trim_matches('"');
                        if v.starts_with("ppp") {
                            ifaces.insert(v.to_string());
                        }
                    }
                }
            }
        }
    }

    // 3. Collect PIDs/names from `/var/run/ppp-wan*.pid` and `/run/ppp-wan*.pid`.
    for run_dir in ["/var/run", "/run"] {
        let dir_path = resolve_path(sysroot, run_dir);
        if let Ok(rd) = fs::read_dir(&dir_path) {
            for entry in rd.flatten() {
                let fname = entry.file_name();
                let Some(name_str) = fname.to_str() else {
                    continue;
                };
                if !name_str.ends_with(".pid") {
                    continue;
                }
                let stem = name_str.trim_end_matches(".pid");
                if stem.starts_with("ppp-wan")
                    || stem.starts_with("ppp-iptv")
                    || stem.starts_with("pppoe-")
                {
                    ifaces.insert(stem.to_string());
                    if let Some(rest) = stem.strip_prefix("ppp-") {
                        ifaces.insert(format!("ppp{rest}"));
                        ifaces.insert(format!("pppoe-{rest}"));
                    }
                    if let Ok(raw) = fs::read_to_string(entry.path()) {
                        if let Ok(pid) = raw.lines().next().unwrap_or("").trim().parse::<u32>() {
                            if pid > 1 {
                                pids.insert(pid);
                            }
                        }
                    }
                }
            }
        }
    }

    (ifaces, pids)
}

fn scan_pppoe_sessions(sysroot: Option<&Path>) -> Vec<PppoeSessionInfo> {
    let proc_root = resolve_path(sysroot, "/proc");
    let (wan_ppp_ifaces, wan_ppp_pids) = collect_wan_ppp_exclusions(sysroot);
    let mut pid_to_iface: Vec<(u32, String)> = Vec::new();

    // 1. Inspect `/var/run/ppp*.pid` and `/run/ppp*.pid`.
    for run_dir in ["/var/run", "/run"] {
        let dir_path = resolve_path(sysroot, run_dir);
        if let Ok(rd) = fs::read_dir(&dir_path) {
            for entry in rd.flatten() {
                let fname = entry.file_name();
                let Some(name_str) = fname.to_str() else {
                    continue;
                };
                if !name_str.starts_with("ppp") || !name_str.ends_with(".pid") {
                    continue;
                }
                if name_str.starts_with("pppoe-")
                    || name_str.contains("pppoe-")
                    || name_str.starts_with("ppp-wan")
                    || name_str.starts_with("ppp-iptv")
                {
                    continue;
                }
                let Ok(raw) = fs::read_to_string(entry.path()) else {
                    continue;
                };
                let Ok(pid) = raw.lines().next().unwrap_or("").trim().parse::<u32>() else {
                    continue;
                };
                if pid <= 1 {
                    continue;
                }
                let iface = name_str
                    .trim_end_matches(".pid")
                    .strip_prefix("ppp-")
                    .map(|s| format!("ppp{s}"))
                    .unwrap_or_else(|| name_str.trim_end_matches(".pid").to_string());
                if !pid_to_iface.iter().any(|(p, _)| *p == pid) {
                    pid_to_iface.push((pid, iface));
                }
            }
        }
    }

    // 2. Scan `/proc/<pid>/cmdline` for `pppd` server sessions (`pppoe-server-options` or pidfile match).
    let mut sessions: Vec<PppoeSessionInfo> = Vec::new();
    let mut seen_pids: BTreeSet<u32> = BTreeSet::new();

    if let Ok(rd) = fs::read_dir(&proc_root) {
        for entry in rd.flatten() {
            let name = entry.file_name();
            let Some(s) = name.to_str() else { continue };
            let Ok(pid) = s.parse::<u32>() else { continue };
            let pdir = entry.path();
            let cmd_bytes = fs::read(pdir.join("cmdline")).unwrap_or_default();
            let args: Vec<String> = cmd_bytes
                .split(|&b| b == 0)
                .filter(|p| !p.is_empty())
                .map(|p| String::from_utf8_lossy(p).into_owned())
                .collect();
            let is_pppd = args
                .first()
                .map(|a| a == "pppd" || a.ends_with("/pppd"))
                .unwrap_or(false)
                || fs::read_to_string(pdir.join("comm"))
                    .map(|c| c.trim() == "pppd")
                    .unwrap_or(false);
            if !is_pppd {
                continue;
            }
            let pidfile_iface = pid_to_iface
                .iter()
                .find(|(p, _)| *p == pid)
                .map(|(_, i)| i.clone());
            let is_server_session = args.iter().any(|a| a.contains("pppoe-server-options"))
                || pidfile_iface.is_some();
            if !is_server_session {
                continue;
            }

            let env_bytes = fs::read(pdir.join("environ")).unwrap_or_default();
            let mut iface = pidfile_iface.unwrap_or_default();
            let mut user = parse_proc_environ_kv(&env_bytes, "PEERNAME").unwrap_or_default();
            let mut ip = parse_proc_environ_kv(&env_bytes, "IPREMOTE").unwrap_or_default();

            let mut cmd_ifname = String::new();
            let mut cmd_linkname = String::new();
            for w in args.windows(2) {
                if w[0] == "ifname" {
                    cmd_ifname = w[1].clone();
                    if iface.is_empty() {
                        iface = w[1].clone();
                    }
                } else if w[0] == "linkname" {
                    cmd_linkname = w[1].clone();
                } else if (w[0] == "user" || w[0] == "remotename") && user.is_empty() {
                    user = w[1].clone();
                }
            }
            let env_ifname = parse_proc_environ_kv(&env_bytes, "IFNAME").unwrap_or_default();
            if iface.is_empty() && !env_ifname.is_empty() {
                iface = env_ifname.clone();
            }
            // Exclude any multi-WAN PPPoE client interface (pppoe-wan, pppoe-wan2, pppoe-iptv, etc.).
            let is_wan_pppoe_client = cmd_ifname.starts_with("pppoe-")
                || env_ifname.starts_with("pppoe-")
                || iface.starts_with("pppoe-")
                || cmd_linkname.starts_with("pppoe-")
                || (!args.iter().any(|a| a.contains("pppoe-server-options"))
                    && !cmd_linkname.is_empty()
                    && (cmd_linkname.starts_with("wan") || cmd_linkname.starts_with("iptv")));
            if is_wan_pppoe_client {
                continue;
            }
            if ip.is_empty() && !iface.is_empty() && sysroot.is_none() {
                if let Some(addr_out) =
                    run_capture_clean("ip", &["-4", "-o", "addr", "show", "dev", &iface])
                {
                    for tok in addr_out.split_ascii_whitespace().collect::<Vec<_>>().windows(2) {
                        if tok[0] == "peer" {
                            ip = tok[1].split('/').next().unwrap_or("").to_string();
                            break;
                        }
                    }
                }
            }
            let uptime_sec = fs::metadata(pdir.join("cmdline"))
                .and_then(|m| m.modified())
                .ok()
                .and_then(|t| t.elapsed().ok())
                .map(|d| d.as_secs())
                .unwrap_or(0);

            if iface.is_empty() {
                iface = format!("ppp-pid-{pid}");
            }
            if user.is_empty() {
                user = "unknown".to_string();
            }
            seen_pids.insert(pid);
            sessions.push(PppoeSessionInfo {
                iface,
                user,
                ip,
                pid,
                uptime_sec,
            });
        }
    }

    // 3. Also inspect `/sys/class/net/ppp*` for any server PPP interface not yet matched.
    let net_dir = resolve_path(sysroot, "/sys/class/net");
    if let Ok(rd) = fs::read_dir(&net_dir) {
        for entry in rd.flatten() {
            let fname = entry.file_name();
            let Some(ifname) = fname.to_str() else {
                continue;
            };
            if !ifname.starts_with("ppp")
                || ifname.starts_with("pppoe-")
                || wan_ppp_ifaces.contains(ifname)
            {
                continue;
            }
            if sessions.iter().any(|s| s.iface == ifname) {
                continue;
            }
            let pid = pid_to_iface
                .iter()
                .find(|(_, i)| i == ifname)
                .map(|(p, _)| *p)
                .unwrap_or(0);
            if pid != 0 && (seen_pids.contains(&pid) || wan_ppp_pids.contains(&pid)) {
                continue;
            }
            sessions.push(PppoeSessionInfo {
                iface: ifname.to_string(),
                user: "pppoe-client".to_string(),
                ip: String::new(),
                pid,
                uptime_sec: 0,
            });
        }
    }

    sessions.sort_by(|a, b| a.iface.cmp(&b.iface).then(a.pid.cmp(&b.pid)));
    sessions
}

/// Render `table inet ferro_pppoe_nat` masquerading ALL PPPoE server client traffic
/// (`iifname "ppp*"`, excluding WAN `pppoe-*`) so both pool IPs AND static IPs (e.g. `10.66.0.88`)
/// are properly NATed.
pub fn render_pppoe_nat_nft(cfg: &PppoeServerConfig) -> String {
    let iface = if is_valid_ifname(&cfg.interface) {
        cfg.interface.as_str()
    } else {
        "br-lan"
    };
    format!(
        "table inet ferro_pppoe_nat\n\
delete table inet ferro_pppoe_nat\n\
table inet ferro_pppoe_nat {{\n\
    chain postrouting {{\n\
        type nat hook postrouting priority srcnat; policy accept;\n\
        iifname \"pppoe-*\" return\n\
        iifname \"ppp*\" oifname != \"{iface}\" masquerade\n\
    }}\n\
    chain forward {{\n\
        type filter hook forward priority filter - 5; policy accept;\n\
        iifname \"ppp*\" accept\n\
        oifname \"ppp*\" ct state established,related accept\n\
    }}\n\
}}\n"
    )
}

fn has_pppd_pppoe_plugin(sysroot: Option<&Path>) -> bool {
    let pppd_lib = resolve_path(sysroot, "/usr/lib/pppd");
    let Ok(rd) = fs::read_dir(&pppd_lib) else {
        return false;
    };
    for ent in rd.flatten() {
        if ent.path().join("pppoe.so").exists() {
            return true;
        }
    }
    false
}

fn pppoe_server_args(cfg: &PppoeServerConfig, use_kernel_pppoe: bool) -> Vec<String> {
    let mut args = vec![
        "-I".to_string(),
        cfg.interface.clone(),
        "-L".to_string(),
        cfg.local_ip.clone(),
        "-R".to_string(),
        cfg.pool_start.clone(),
        "-N".to_string(),
        cfg.pool_count.to_string(),
        "-O".to_string(),
        PPPOE_OPTIONS_PATH.to_string(),
    ];
    if use_kernel_pppoe {
        args.push("-k".to_string());
    }
    args
}

fn stage_pppoe_firewall(
    sysroot: Option<&Path>,
    enable: bool,
) -> Result<Option<(String, bool, u32)>, String> {
    let fw_path = resolve_path(sysroot, FIREWALL_CFG_PATH);
    if !fw_path.exists() && !enable {
        return Ok(None);
    }
    let mode = fs::metadata(&fw_path)
        .ok()
        .map(|m| m.permissions().mode() & 0o777)
        .filter(|&m| m != 0)
        .unwrap_or(0o644);
    let existing = if fw_path.exists() {
        fs::read_to_string(&fw_path)
            .map_err(|e| format!("failed to read {}: {e}", fw_path.display()))?
    } else if sysroot.is_none() {
        return Err(format!("refusing to overwrite missing {}", fw_path.display()));
    } else {
        String::new()
    };
    let mut doc = UciDoc::parse(&existing);
    let has_lan_zone = doc
        .sections
        .iter()
        .any(|s| s.stype == "zone" && s.get_option("name") == Some("lan"));
    doc.sections.retain(|s| {
        !matches!(
            s.name.as_deref(),
            Some(PPPOE_FW_ZONE | PPPOE_FW_FWD_WAN | PPPOE_FW_FWD_LAN)
        )
    });
    if enable {
        let mut zone = UciDocSection::new_named("zone", PPPOE_FW_ZONE);
        zone.set_option("name", PPPOE_FW_ZONE_NAME);
        zone.set_list("device", &["ppp+".to_string()]);
        zone.set_option("input", "ACCEPT");
        zone.set_option("output", "ACCEPT");
        zone.set_option("forward", "ACCEPT");
        zone.set_option("masq", "0");
        doc.sections.push(zone);

        let mut fwd_wan = UciDocSection::new_named("forwarding", PPPOE_FW_FWD_WAN);
        fwd_wan.set_option("src", PPPOE_FW_ZONE_NAME);
        fwd_wan.set_option("dest", "wan");
        doc.sections.push(fwd_wan);

        let mut fwd_lan = UciDocSection::new_named("forwarding", PPPOE_FW_FWD_LAN);
        fwd_lan.set_option("src", PPPOE_FW_ZONE_NAME);
        fwd_lan.set_option("dest", "lan");
        doc.sections.push(fwd_lan);
    }
    let rendered = doc.render();
    if rendered != existing {
        Ok(Some((rendered, has_lan_zone, mode)))
    } else {
        Ok(None)
    }
}

fn reload_firewall_live_for_pppoe() -> Result<(), String> {
    if Path::new("/etc/init.d/firewall").exists() {
        run_clean_status("/etc/init.d/firewall", &["reload"])?;
        crate::live_hw::invalidate_live_caches_for_pkg("firewall");
    } else if Path::new("/sbin/fw4").exists() {
        run_clean_status("/sbin/fw4", &["reload"])?;
        crate::live_hw::invalidate_live_caches_for_pkg("firewall");
    }
    Ok(())
}

fn sync_pppoe_firewall(sysroot: Option<&Path>, enable: bool) -> Result<(), String> {
    if let Some((rendered, _, _)) = stage_pppoe_firewall(sysroot, enable)? {
        let fw_path = resolve_path(sysroot, FIREWALL_CFG_PATH);
        write_atomic_0600(&fw_path, &rendered)?;
    }
    if sysroot.is_none() {
        reload_firewall_live_for_pppoe()?;
    }
    Ok(())
}

fn stop_pppoe_daemons_and_nft(reload_fw: bool) -> Result<(), String> {
    let pids = scan_proc_for_pppoe_server(Path::new("/proc"));
    for pid in &pids {
        if *pid > 1 {
            unsafe {
                libc_kill(*pid as i32, SIGTERM);
            }
        }
    }
    if !pids.is_empty() {
        for _ in 0..10 {
            if scan_proc_for_pppoe_server(Path::new("/proc")).is_empty() {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(30));
        }
    }
    let nft_res = apply_pppoe_nat_nft(&PppoeServerConfig::default(), false);
    let fw_res = if reload_fw {
        reload_firewall_live_for_pppoe()
    } else {
        Ok(())
    };
    nft_res.and(fw_res)
}

fn start_pppoe_daemons_and_nft(
    sysroot: Option<&Path>,
    bin: &str,
    cfg: &PppoeServerConfig,
    reload_fw: bool,
) -> Result<(), String> {
    let _ = stop_pppoe_daemons_and_nft(false);
    apply_pppoe_nat_nft(cfg, true)?;
    if reload_fw {
        if let Err(e) = reload_firewall_live_for_pppoe() {
            let _ = apply_pppoe_nat_nft(cfg, false);
            return Err(e);
        }
    }
    let args = pppoe_server_args(cfg, has_pppd_pppoe_plugin(sysroot));
    let arg_refs: Vec<&str> = args.iter().map(|s| s.as_str()).collect();
    let out = Command::new(bin)
        .args(&arg_refs)
        .env_remove("LD_PRELOAD")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .output()
        .map_err(|e| {
            let _ = apply_pppoe_nat_nft(cfg, false);
            format!("failed launching {bin}: {e}")
        })?;
    if out.status.success() {
        Ok(())
    } else {
        let _ = apply_pppoe_nat_nft(cfg, false);
        let stderr = String::from_utf8_lossy(&out.stderr);
        Err(format!("pppoe-server failed: {}", stderr.trim()))
    }
}

fn build_pppoe_sync_bundle(
    sysroot: Option<&Path>,
    cfg: &PppoeServerConfig,
    include_runtime: bool,
    fw_enable_opt: Option<bool>,
) -> Result<(TxBundle, bool, bool), String> {
    let mut bundle = TxBundle::new("pppoe_server").with_file(TxFileChange::file(
        PPPOE_CFG_PATH,
        cfg.to_persist_json().into_bytes(),
        0o600,
    ));
    if include_runtime {
        let chap_path = resolve_path(sysroot, CHAP_SECRETS_PATH);
        let existing = fs::read_to_string(&chap_path).unwrap_or_default();
        let today = today_ymd_utc(realtime_sec());
        let updated_chap = update_chap_secrets_block(&existing, &cfg.accounts, &today);
        bundle = bundle
            .with_file(TxFileChange::file(
                PPPOE_OPTIONS_PATH,
                render_pppoe_server_options(cfg).into_bytes(),
                0o600,
            ))
            .with_file(TxFileChange::file(
                CHAP_SECRETS_PATH,
                updated_chap.into_bytes(),
                0o600,
            ));
    }
    let mut fw_changed = false;
    let mut check_fw_schema = false;
    if let Some(fw_en) = fw_enable_opt {
        if let Some((fw_rendered, has_lan_zone, fw_mode)) = stage_pppoe_firewall(sysroot, fw_en)? {
            fw_changed = true;
            check_fw_schema = sysroot.is_none() || has_lan_zone;
            bundle = bundle
                .with_file(TxFileChange::uci(
                    "firewall",
                    FIREWALL_CFG_PATH,
                    fw_rendered,
                    fw_mode,
                ))
                .with_hook(ReloadHook::Firewall);
        }
    }
    Ok((bundle, fw_changed, check_fw_schema))
}

fn apply_pppoe_nat_nft(cfg: &PppoeServerConfig, enable: bool) -> Result<(), String> {
    if !enable {
        if let Err(e) = run_clean_status("nft", &["delete", "table", "inet", "ferro_pppoe_nat"]) {
            let lower = e.to_ascii_lowercase();
            if lower.contains("no such file") || lower.contains("does not exist") {
                return Ok(());
            }
            return Err(e);
        }
        return Ok(());
    }
    run_clean_status("sysctl", &["-w", "net.ipv4.ip_forward=1"])?;
    let script = render_pppoe_nat_nft(cfg);
    run_nft_stdin(&script)?;
    Ok(())
}

fn kick_pppoe_sessions_for_user(user: &str, sysroot: Option<&Path>) -> usize {
    let active = scan_pppoe_sessions(sysroot);
    let mut kicked = 0usize;
    for s in active {
        if s.user != user || s.pid <= 1 {
            continue;
        }
        if sysroot.is_none() {
            unsafe {
                libc_kill(s.pid as i32, SIGTERM);
            }
        } else {
            let _ = fs::remove_dir_all(resolve_path(sysroot, &format!("/proc/{}", s.pid)));
            for run_dir in ["/var/run", "/run"] {
                if let Ok(rd) = fs::read_dir(resolve_path(sysroot, run_dir)) {
                    for e in rd.flatten() {
                        if let Ok(raw) = fs::read_to_string(e.path()) {
                            if raw.trim() == s.pid.to_string() {
                                let _ = fs::remove_file(e.path());
                            }
                        }
                    }
                }
            }
        }
        kicked += 1;
    }
    kicked
}

fn stop_pppoe_server_live(sysroot: Option<&Path>) -> Result<(), String> {
    let pids = scan_proc_for_pppoe_server(Path::new("/proc"));
    for pid in &pids {
        if *pid > 1 {
            unsafe {
                libc_kill(*pid as i32, SIGTERM);
            }
        }
    }
    if !pids.is_empty() {
        for _ in 0..10 {
            if scan_proc_for_pppoe_server(Path::new("/proc")).is_empty() {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(30));
        }
    }
    let nft_res = apply_pppoe_nat_nft(&PppoeServerConfig::default(), false);
    let fw_res = sync_pppoe_firewall(sysroot, false);
    nft_res.and(fw_res)
}

fn start_pppoe_server_live(
    sysroot: Option<&Path>,
    bin: &str,
    cfg: &PppoeServerConfig,
) -> Result<(), String> {
    let _ = stop_pppoe_server_live(sysroot);
    apply_pppoe_nat_nft(cfg, true)?;
    if let Err(e) = sync_pppoe_firewall(sysroot, true) {
        let _ = apply_pppoe_nat_nft(cfg, false);
        return Err(e);
    }
    let args = pppoe_server_args(cfg, has_pppd_pppoe_plugin(sysroot));
    let arg_refs: Vec<&str> = args.iter().map(|s| s.as_str()).collect();
    let out = Command::new(bin)
        .args(&arg_refs)
        .env_remove("LD_PRELOAD")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .output()
        .map_err(|e| {
            let _ = apply_pppoe_nat_nft(cfg, false);
            let _ = sync_pppoe_firewall(sysroot, false);
            format!("failed launching {bin}: {e}")
        })?;
    if out.status.success() {
        Ok(())
    } else {
        let _ = apply_pppoe_nat_nft(cfg, false);
        let _ = sync_pppoe_firewall(sysroot, false);
        let stderr = String::from_utf8_lossy(&out.stderr);
        Err(format!("pppoe-server failed: {}", stderr.trim()))
    }
}

fn render_pppoe_status_json(
    board: &BoardCapabilities,
    cfg: &PppoeServerConfig,
    installed: bool,
    pid: Option<u32>,
    sessions: &[PppoeSessionInfo],
    action: Option<&str>,
    applied_live: Option<bool>,
    message: Option<&str>,
) -> String {
    let mut w = JsonWriter::with_capacity(1024);
    w.begin_obj();
    w.kv_bool("ok", true);
    w.kv_str("board_id", &board.board_id);
    w.kv_str("compatible", &board.compatible);
    w.kv_bool("installed", installed);
    w.kv_bool("running", pid.is_some());
    w.kv_u64("pid", pid.unwrap_or(0) as u64);
    w.kv_bool("enabled", cfg.enabled);
    w.kv_str("interface", &cfg.interface);
    w.kv_str("local_ip", &cfg.local_ip);
    w.kv_str("pool_start", &cfg.pool_start);
    w.kv_u64("pool_count", cfg.pool_count as u64);
    w.kv_str("pool_end", &cfg.pool_end());
    w.kv_str("dns1", &cfg.dns1);
    w.kv_str("dns2", &cfg.dns2);
    w.kv_u64("mtu", cfg.mtu as u64);
    w.kv_u64("active_session_count", sessions.len() as u64);

    w.key_arr("accounts");
    for a in &cfg.accounts {
        w.begin_obj();
        w.kv_str("user", &a.user);
        w.kv_bool("has_password", !a.password.is_empty());
        w.kv_str("static_ip", &a.static_ip);
        w.kv_u64("up_kbps", a.up_kbps as u64);
        w.kv_u64("down_kbps", a.down_kbps as u64);
        w.kv_str("expire_date", &a.expire_date);
        w.kv_bool("enabled", a.enabled);
        w.end_obj();
    }
    w.end_arr();

    w.key_arr("sessions");
    for s in sessions {
        w.begin_obj();
        w.kv_str("iface", &s.iface);
        w.kv_str("user", &s.user);
        w.kv_str("ip", &s.ip);
        w.kv_u64("pid", s.pid as u64);
        w.kv_u64("uptime_sec", s.uptime_sec);
        w.end_obj();
    }
    w.end_arr();

    if let Some(act) = action {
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

/// `GET /api/security/pppoe-server` — inspect PPPoE Server install/runtime status, redacted accounts, and active sessions.
pub fn handle_pppoe_server_get(
    sysroot: Option<&Path>,
    board: &BoardCapabilities,
) -> HttpResponse {
    let _guard = PPPOE_LOCK.lock().unwrap();
    let cfg = load_pppoe_config(sysroot);
    let installed = detect_pppoe_server_bin(sysroot).is_some();
    let pid = scan_proc_for_pppoe_server(&resolve_path(sysroot, "/proc"))
        .into_iter()
        .next();
    let sessions = scan_pppoe_sessions(sysroot);
    HttpResponse::json(
        200,
        render_pppoe_status_json(board, &cfg, installed, pid, &sessions, None, None, None),
    )
}

/// `POST /api/security/pppoe-server` — save config, start/stop daemon, CRUD accounts, or kick PPPoE session.
pub fn handle_pppoe_server_post(
    req: &HttpRequest,
    sysroot: Option<&Path>,
    board: &BoardCapabilities,
    req_id: &str,
) -> HttpResponse {
    let body = String::from_utf8_lossy(&req.body);
    let Some(root) = JsonParser::parse(&body) else {
        return HttpResponse::error_json(400, "VALIDATION_ERROR", "invalid JSON body", req_id);
    };
    let action = root
        .get("action")
        .and_then(|v| v.as_str())
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "save".to_string());

    let _guard = PPPOE_LOCK.lock().unwrap();
    let mut cfg = load_pppoe_config(sysroot);
    let bin_opt = detect_pppoe_server_bin(sysroot);
    let installed = bin_opt.is_some();

    let mut applied_live = false;
    let msg: String = match action.as_str() {
        "save" => {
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
            if root.has_key("interface") {
                let iface = root
                    .get("interface")
                    .and_then(|v| v.as_str())
                    .map(|s| s.trim())
                    .unwrap_or("");
                if !is_valid_ifname(iface) {
                    return HttpResponse::error_json(
                        400,
                        "VALIDATION_ERROR",
                        "invalid interface name",
                        req_id,
                    );
                }
                cfg.interface = iface.to_string();
            }
            if root.has_key("local_ip") {
                let ip = root
                    .get("local_ip")
                    .and_then(|v| v.as_str())
                    .map(|s| s.trim())
                    .unwrap_or("");
                if !is_valid_ipv4(ip) {
                    return HttpResponse::error_json(
                        400,
                        "VALIDATION_ERROR",
                        "invalid local_ip",
                        req_id,
                    );
                }
                cfg.local_ip = ip.to_string();
            }
            if root.has_key("pool_start") {
                let ip = root
                    .get("pool_start")
                    .and_then(|v| v.as_str())
                    .map(|s| s.trim())
                    .unwrap_or("");
                if !is_valid_ipv4(ip) {
                    return HttpResponse::error_json(
                        400,
                        "VALIDATION_ERROR",
                        "invalid pool_start",
                        req_id,
                    );
                }
                cfg.pool_start = ip.to_string();
            }
            if root.has_key("pool_count") {
                match root.get("pool_count").and_then(|v| v.as_u64_flex()) {
                    Some(n) if (1..=254).contains(&n) => cfg.pool_count = n as u32,
                    _ => {
                        return HttpResponse::error_json(
                            400,
                            "VALIDATION_ERROR",
                            "pool_count must be between 1 and 254",
                            req_id,
                        );
                    }
                }
            }
            if root.has_key("dns1") {
                let dns = root
                    .get("dns1")
                    .and_then(|v| v.as_str())
                    .map(|s| s.trim())
                    .unwrap_or("");
                if !dns.is_empty() && !is_valid_ipv4(dns) {
                    return HttpResponse::error_json(400, "VALIDATION_ERROR", "invalid dns1", req_id);
                }
                cfg.dns1 = dns.to_string();
            }
            if root.has_key("dns2") {
                let dns = root
                    .get("dns2")
                    .and_then(|v| v.as_str())
                    .map(|s| s.trim())
                    .unwrap_or("");
                if !dns.is_empty() && !is_valid_ipv4(dns) {
                    return HttpResponse::error_json(400, "VALIDATION_ERROR", "invalid dns2", req_id);
                }
                cfg.dns2 = dns.to_string();
            }
            if root.has_key("mtu") {
                match root.get("mtu").and_then(|v| v.as_u64_flex()) {
                    Some(n) if (576..=1492).contains(&n) => cfg.mtu = n as u32,
                    _ => {
                        return HttpResponse::error_json(
                            400,
                            "VALIDATION_ERROR",
                            "mtu must be between 576 and 1492",
                            req_id,
                        );
                    }
                }
            }
            if sysroot.is_none() && cfg.enabled && bin_opt.is_none() {
                return HttpResponse::error_json(
                    409,
                    "NOT_INSTALLED",
                    "未安装 rp-pppoe-server (/usr/sbin/pppoe-server)",
                    req_id,
                );
            }
            let (bundle, fw_changed, check_fw_schema) =
                match build_pppoe_sync_bundle(sysroot, &cfg, true, Some(cfg.enabled)) {
                    Ok(v) => v,
                    Err(e) => return HttpResponse::error_json(500, "CONFIG_WRITE_ERROR", &e, req_id),
                };
            if let Err(err) = apply_sync_bundle(
                sysroot,
                &bundle,
                |files| {
                    if check_fw_schema {
                        validate_firewall_uci(files, sysroot)?;
                    }
                    Ok(())
                },
                || {
                    if sysroot.is_none() {
                        if cfg.enabled {
                            let bin = bin_opt.as_deref().ok_or_else(|| {
                                "未安装 rp-pppoe-server (/usr/sbin/pppoe-server)".to_string()
                            })?;
                            start_pppoe_daemons_and_nft(sysroot, bin, &cfg, fw_changed)?;
                        } else {
                            stop_pppoe_daemons_and_nft(fw_changed)?;
                        }
                        applied_live = true;
                    }
                    Ok(())
                },
            ) {
                return tx_err_to_http(err, req_id);
            }
            if cfg.enabled {
                "PPPoE 拨号服务器配置已保存并启动".to_string()
            } else {
                "PPPoE 拨号服务器配置已保存并停止服务".to_string()
            }
        }
        "start" => {
            if !installed && sysroot.is_none() {
                return HttpResponse::error_json(
                    409,
                    "NOT_INSTALLED",
                    "未安装 rp-pppoe-server，请先通过应用商店安装",
                    req_id,
                );
            }
            cfg.enabled = true;
            let (bundle, fw_changed, check_fw_schema) =
                match build_pppoe_sync_bundle(sysroot, &cfg, true, Some(true)) {
                    Ok(v) => v,
                    Err(e) => return HttpResponse::error_json(500, "CONFIG_WRITE_ERROR", &e, req_id),
                };
            if let Err(err) = apply_sync_bundle(
                sysroot,
                &bundle,
                |files| {
                    if check_fw_schema {
                        validate_firewall_uci(files, sysroot)?;
                    }
                    Ok(())
                },
                || {
                    if sysroot.is_none() {
                        if let Some(ref bin) = bin_opt {
                            start_pppoe_daemons_and_nft(sysroot, bin, &cfg, fw_changed)?;
                            applied_live = true;
                        }
                    }
                    Ok(())
                },
            ) {
                return tx_err_to_http(err, req_id);
            }
            "PPPoE 拨号服务器已启动".to_string()
        }
        "stop" => {
            cfg.enabled = false;
            let (bundle, fw_changed, check_fw_schema) =
                match build_pppoe_sync_bundle(sysroot, &cfg, false, Some(false)) {
                    Ok(v) => v,
                    Err(e) => return HttpResponse::error_json(500, "CONFIG_WRITE_ERROR", &e, req_id),
                };
            if let Err(err) = apply_sync_bundle(
                sysroot,
                &bundle,
                |files| {
                    if check_fw_schema {
                        validate_firewall_uci(files, sysroot)?;
                    }
                    Ok(())
                },
                || {
                    if sysroot.is_none() {
                        stop_pppoe_daemons_and_nft(fw_changed)?;
                        applied_live = true;
                    }
                    Ok(())
                },
            ) {
                return tx_err_to_http(err, req_id);
            }
            "PPPoE 拨号服务器已停止".to_string()
        }
        "save_account" => {
            let user = root
                .get("user")
                .and_then(|v| v.as_str())
                .map(|s| s.trim())
                .unwrap_or("");
            if !is_valid_pppoe_user(user) {
                return HttpResponse::error_json(
                    400,
                    "VALIDATION_ERROR",
                    "user must be 1-64 chars of [a-zA-Z0-9._@-]",
                    req_id,
                );
            }
            let existing_idx = cfg.accounts.iter().position(|a| a.user == user);
            let password_in = root
                .get("password")
                .and_then(|v| v.as_str())
                .unwrap_or("");
            let password = if !password_in.is_empty() {
                if !is_valid_chap_secret(password_in) {
                    return HttpResponse::error_json(
                        400,
                        "VALIDATION_ERROR",
                        "invalid password (cannot contain quotes, backslashes, or control characters)",
                        req_id,
                    );
                }
                password_in.to_string()
            } else if let Some(idx) = existing_idx {
                cfg.accounts[idx].password.clone()
            } else {
                return HttpResponse::error_json(
                    400,
                    "VALIDATION_ERROR",
                    "新建 PPPoE 账号必须提供密码",
                    req_id,
                );
            };
            let static_ip = root
                .get("static_ip")
                .and_then(|v| v.as_str())
                .map(|s| s.trim())
                .unwrap_or("");
            if !static_ip.is_empty() && !is_valid_ipv4(static_ip) {
                return HttpResponse::error_json(
                    400,
                    "VALIDATION_ERROR",
                    "static_ip must be empty or a valid IPv4 address",
                    req_id,
                );
            }
            let up_kbps = root
                .get("up_kbps")
                .and_then(|v| v.as_u64_flex())
                .unwrap_or(0)
                .min(10_000_000) as u32;
            let down_kbps = root
                .get("down_kbps")
                .and_then(|v| v.as_u64_flex())
                .unwrap_or(0)
                .min(10_000_000) as u32;
            let expire_date = root
                .get("expire_date")
                .and_then(|v| v.as_str())
                .map(|s| s.trim())
                .unwrap_or("");
            if !is_valid_expire_date(expire_date) {
                return HttpResponse::error_json(
                    400,
                    "VALIDATION_ERROR",
                    "expire_date must be empty or YYYY-MM-DD",
                    req_id,
                );
            }
            let enabled = root
                .get("enabled")
                .and_then(|v| v.as_bool_flex())
                .unwrap_or(true);

            let acc = PppoeAccount {
                user: user.to_string(),
                password,
                static_ip: static_ip.to_string(),
                up_kbps,
                down_kbps,
                expire_date: expire_date.to_string(),
                enabled,
            };
            if let Some(idx) = existing_idx {
                cfg.accounts[idx] = acc;
            } else {
                if cfg.accounts.len() >= MAX_PPPOE_ACCOUNTS {
                    return HttpResponse::error_json(
                        409,
                        "LIMIT_EXCEEDED",
                        "PPPoE 账号数量已达上限 (512)",
                        req_id,
                    );
                }
                cfg.accounts.push(acc);
            }
            let (bundle, _, _) = match build_pppoe_sync_bundle(sysroot, &cfg, true, None) {
                Ok(v) => v,
                Err(e) => return HttpResponse::error_json(500, "CONFIG_WRITE_ERROR", &e, req_id),
            };
            if let Err(err) = apply_sync_bundle(sysroot, &bundle, |_| Ok(()), || Ok(())) {
                return tx_err_to_http(err, req_id);
            }
            let today = today_ymd_utc(realtime_sec());
            let expired_now = !expire_date.is_empty() && expire_date < today.as_str();
            let kicked = if !enabled || expired_now {
                kick_pppoe_sessions_for_user(user, sysroot)
            } else {
                0
            };
            applied_live = sysroot.is_none();
            if kicked > 0 {
                format!("已保存 PPPoE 账号 {user} 并断开 {kicked} 个活跃会话")
            } else {
                format!("已保存 PPPoE 账号 {user} 并同步 chap-secrets")
            }
        }
        "delete_account" => {
            let user = root
                .get("user")
                .and_then(|v| v.as_str())
                .map(|s| s.trim())
                .unwrap_or("");
            if user.is_empty() {
                return HttpResponse::error_json(400, "VALIDATION_ERROR", "missing user", req_id);
            }
            let before = cfg.accounts.len();
            cfg.accounts.retain(|a| a.user != user);
            if cfg.accounts.len() == before {
                return HttpResponse::error_json(404, "NOT_FOUND", "未找到指定账号", req_id);
            }
            let (bundle, _, _) = match build_pppoe_sync_bundle(sysroot, &cfg, true, None) {
                Ok(v) => v,
                Err(e) => return HttpResponse::error_json(500, "CONFIG_WRITE_ERROR", &e, req_id),
            };
            if let Err(err) = apply_sync_bundle(sysroot, &bundle, |_| Ok(()), || Ok(())) {
                return tx_err_to_http(err, req_id);
            }
            let kicked = kick_pppoe_sessions_for_user(user, sysroot);
            applied_live = sysroot.is_none();
            if kicked > 0 {
                format!("已删除 PPPoE 账号 {user} 并强制断开 {kicked} 个活跃会话")
            } else {
                format!("已删除 PPPoE 账号 {user}")
            }
        }
        "kick_session" => {
            let Some(pid_u64) = root.get("pid").and_then(|v| v.as_u64_flex()) else {
                return HttpResponse::error_json(400, "VALIDATION_ERROR", "missing pid", req_id);
            };
            if pid_u64 <= 1 || pid_u64 > i32::MAX as u64 {
                return HttpResponse::error_json(400, "VALIDATION_ERROR", "invalid pid", req_id);
            }
            let target_pid = pid_u64 as u32;
            let active = scan_pppoe_sessions(sysroot);
            if !active.iter().any(|s| s.pid == target_pid) {
                return HttpResponse::error_json(
                    404,
                    "SESSION_NOT_FOUND",
                    "未找到对应的在线 PPPoE 会话 PID（拒绝终止非 PPPoE 进程）",
                    req_id,
                );
            }
            if sysroot.is_none() {
                unsafe {
                    libc_kill(target_pid as i32, SIGTERM);
                }
                applied_live = true;
            } else {
                // Offline sysroot test simulation: remove synthetic proc dir & pidfile.
                let _ = fs::remove_dir_all(resolve_path(sysroot, &format!("/proc/{target_pid}")));
                for run_dir in ["/var/run", "/run"] {
                    if let Ok(rd) = fs::read_dir(resolve_path(sysroot, run_dir)) {
                        for e in rd.flatten() {
                            if let Ok(raw) = fs::read_to_string(e.path()) {
                                if raw.trim() == target_pid.to_string() {
                                    let _ = fs::remove_file(e.path());
                                }
                            }
                        }
                    }
                }
            }
            format!("已强制下线 PPPoE 会话 (PID {target_pid})")
        }
        _ => {
            return HttpResponse::error_json(
                400,
                "VALIDATION_ERROR",
                "action must be save, start, stop, save_account, delete_account, or kick_session",
                req_id,
            );
        }
    };

    let pid = scan_proc_for_pppoe_server(&resolve_path(sysroot, "/proc"))
        .into_iter()
        .next();
    let sessions = scan_pppoe_sessions(sysroot);
    HttpResponse::json(
        200,
        render_pppoe_status_json(
            board,
            &cfg,
            installed,
            pid,
            &sessions,
            Some(&action),
            Some(applied_live),
            Some(&msg),
        ),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;

    fn make_req(path: &str, body: &str) -> HttpRequest {
        HttpRequest {
            method: "POST".to_string(),
            target: path.to_string(),
            path: path.to_string(),
            query: String::new(),
            headers: BTreeMap::new(),
            body: body.as_bytes().to_vec(),
        }
    }

    fn make_sysroot(tag: &str) -> PathBuf {
        let dir = PathBuf::from(format!("/tmp/ferro_gw_opt_{}_{}", std::process::id(), tag));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(dir.join("etc/ferro")).unwrap();
        fs::create_dir_all(dir.join("etc/ppp")).unwrap();
        fs::create_dir_all(dir.join("proc/net")).unwrap();
        fs::create_dir_all(dir.join("usr/sbin")).unwrap();
        fs::create_dir_all(dir.join("var/run")).unwrap();
        fs::create_dir_all(dir.join("sys/class/net")).unwrap();
        dir
    }

    #[test]
    fn portal_admin_crud_salted_password_nft_render_and_public_auth() {
        let dir = make_sysroot("portal");
        let board = BoardCapabilities::g100s_17n3();

        // 1. Default OFF state.
        let g0 = handle_portal_admin_get(Some(&dir), &board);
        assert_eq!(g0.status, 200);
        let s0 = String::from_utf8_lossy(&g0.body);
        assert!(s0.contains("\"enabled\":false"));
        assert!(s0.contains("\"auth_mode\":\"click_accept\""));
        assert!(s0.contains("\"has_password\":false"));

        // 2. Save portal with password mode -> stores salted hash, never plaintext, never echoes password.
        let save_resp = handle_portal_admin_post(
            &make_req(
                "/api/security/portal",
                r#"{"action":"save","enabled":true,"interface":"br-lan","subnet":"192.168.10.0/24","auth_mode":"password","title":"Guest <WiFi> & Lab","welcome_msg":"Welcome!","password":"GuestPass#2026","session_ttl_min":60,"redirect_url":"https://example.com/ok"}"#,
            ),
            Some(&dir),
            &board,
            "p1",
        );
        assert_eq!(save_resp.status, 200);
        let ss = String::from_utf8_lossy(&save_resp.body);
        assert!(ss.contains("\"enabled\":true"));
        assert!(ss.contains("\"auth_mode\":\"password\""));
        assert!(ss.contains("\"has_password\":true"));
        assert!(!ss.contains("GuestPass#2026"), "password must never leak in response");
        assert!(!ss.contains("$sha256$"), "password_hash must never leak in response");

        let disk = fs::read_to_string(dir.join("etc/ferro/portal.json")).unwrap();
        assert!(!disk.contains("GuestPass#2026"), "plaintext password must never touch disk");
        assert!(disk.contains("$sha256$"));
        let mode = fs::metadata(dir.join("etc/ferro/portal.json"))
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600);

        // 3. Public HTML page renders escaped title and zero external URLs.
        let page = handle_portal_public_page(Some(&dir));
        assert_eq!(page.status, 200);
        assert_eq!(page.content_type, "text/html; charset=utf-8");
        let html = String::from_utf8_lossy(&page.body);
        assert!(html.contains("Guest &lt;WiFi&gt; &amp; Lab"));
        assert!(!html.contains("<WiFi>"));
        assert!(html.contains("/api/portal/auth"));
        assert!(!html.contains("https://cdn"));

        // 4. Add MAC whitelist + voucher + test nft ruleset generation.
        let wl = handle_portal_admin_post(
            &make_req(
                "/api/security/portal",
                r#"{"action":"whitelist_add","mac":"AA-BB-CC-DD-EE-01"}"#,
            ),
            Some(&dir),
            &board,
            "p2",
        );
        assert_eq!(wl.status, 200);
        assert!(String::from_utf8_lossy(&wl.body).contains("aa:bb:cc:dd:ee:01"));

        let v_add = handle_portal_admin_post(
            &make_req(
                "/api/security/portal",
                r#"{"action":"add_voucher","code":"VIP2026","note":"Lobby","ttl_min":30,"max_uses":1}"#,
            ),
            Some(&dir),
            &board,
            "p3",
        );
        assert_eq!(v_add.status, 200);
        assert!(String::from_utf8_lossy(&v_add.body).contains("\"code\":\"VIP2026\""));

        // 5. Public auth via ARP resolution + password verification.
        fs::write(
            dir.join("proc/net/arp"),
            "IP address       HW type     Flags       HW address            Mask     Device\n\
             192.168.10.55    0x1         0x2         12:34:56:78:9a:bc     *        br-lan\n",
        )
        .unwrap();

        let bad_pw = handle_portal_public_auth(
            &make_req("/api/portal/auth", r#"{"password":"wrong"}"#),
            Some("192.168.10.55"),
            Some(&dir),
        );
        assert_eq!(bad_pw.status, 401);

        let ok_pw = handle_portal_public_auth(
            &make_req("/api/portal/auth", r#"{"password":"GuestPass#2026"}"#),
            Some("::ffff:192.168.10.55"),
            Some(&dir),
        );
        assert_eq!(ok_pw.status, 200);
        let ok_s = String::from_utf8_lossy(&ok_pw.body);
        assert!(ok_s.contains("\"ok\":true"));
        assert!(ok_s.contains("\"mac\":\"12:34:56:78:9a:bc\""));
        assert!(ok_s.contains("\"redirect_url\":\"https://example.com/ok\""));

        // 6. Verify nft ruleset syntax includes whitelist + timed active session.
        let cfg_now = load_portal_config(Some(&dir));
        let nft = render_portal_nft(&cfg_now, "192.168.10.1", realtime_sec());
        assert!(nft.contains("table inet ferro_portal {"));
        assert!(nft.contains("set portal_allow {"));
        assert!(nft.contains("type ether_addr"));
        assert!(nft.contains("flags timeout"));
        assert!(nft.contains("aa:bb:cc:dd:ee:01"));
        assert!(nft.contains("12:34:56:78:9a:bc timeout "));
        assert!(nft.contains("tcp dport 80 redirect to :80"));
        assert!(nft.contains("ether saddr @portal_allow accept"));
        assert!(nft.contains("udp dport { 53, 67, 68 } accept"));
        assert!(nft.contains("tcp dport { 53, 80 } accept"));
        assert!(nft.contains("oifname != \"br-lan\" drop"));

        // 7. Switch to voucher mode: 1st use succeeds and increments used_count; 2nd use fails (401).
        let _ = handle_portal_admin_post(
            &make_req(
                "/api/security/portal",
                r#"{"action":"save","auth_mode":"voucher"}"#,
            ),
            Some(&dir),
            &board,
            "p4",
        );
        let v_ok = handle_portal_public_auth(
            &make_req(
                "/api/portal/auth",
                r#"{"code":"vip2026","client_ip":"192.168.10.55"}"#,
            ),
            None,
            Some(&dir),
        );
        assert_eq!(v_ok.status, 200);
        let v_exhausted = handle_portal_public_auth(
            &make_req(
                "/api/portal/auth",
                r#"{"code":"VIP2026","client_ip":"192.168.10.55"}"#,
            ),
            None,
            Some(&dir),
        );
        assert_eq!(v_exhausted.status, 401);

        // 8. Kick session removes it cleanly; delete_voucher, whitelist_del, click_accept, clear_password work.
        let kick = handle_portal_admin_post(
            &make_req(
                "/api/security/portal",
                r#"{"action":"kick_session","mac":"12:34:56:78:9a:bc"}"#,
            ),
            Some(&dir),
            &board,
            "p5",
        );
        assert_eq!(kick.status, 200);
        assert!(String::from_utf8_lossy(&kick.body).contains("\"active_session_count\":0"));

        let v_del = handle_portal_admin_post(
            &make_req("/api/security/portal", r#"{"action":"delete_voucher","code":"VIP2026"}"#),
            Some(&dir),
            &board,
            "p6",
        );
        assert_eq!(v_del.status, 200);
        assert!(String::from_utf8_lossy(&v_del.body).contains("\"vouchers\":[]"));

        let wl_del = handle_portal_admin_post(
            &make_req(
                "/api/security/portal",
                r#"{"action":"whitelist_del","mac":"aa:bb:cc:dd:ee:01"}"#,
            ),
            Some(&dir),
            &board,
            "p7",
        );
        assert_eq!(wl_del.status, 200);
        assert!(String::from_utf8_lossy(&wl_del.body).contains("\"whitelist_macs\":[]"));

        let click_cfg = handle_portal_admin_post(
            &make_req(
                "/api/security/portal",
                r#"{"action":"save","auth_mode":"click_accept","clear_password":true}"#,
            ),
            Some(&dir),
            &board,
            "p8",
        );
        assert_eq!(click_cfg.status, 200);
        assert!(String::from_utf8_lossy(&click_cfg.body).contains("\"has_password\":false"));

        let click_ok = handle_portal_public_auth(
            &make_req("/api/portal/auth", r#"{"accept":true}"#),
            Some("192.168.10.55"),
            Some(&dir),
        );
        assert_eq!(click_ok.status, 200);
        assert!(String::from_utf8_lossy(&click_ok.body).contains("\"auth_type\":\"click_accept\""));

        let _ = crate::infra::tx::rollback_tx(Some(&dir), None, None);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn pppoe_server_crud_preserves_unmanaged_chap_secrets_and_scans_sessions() {
        let dir = make_sysroot("pppoe");
        let board = BoardCapabilities::g100s_17n3();

        fs::write(dir.join("usr/sbin/pppoe-server"), b"stub").unwrap();
        fs::write(
            dir.join("etc/ppp/chap-secrets"),
            "# Existing WAN dialer credential\n\"wan-isp-user\" * \"wan-isp-pass\" *\n",
        )
        .unwrap();

        // Synthetic active PPPoE server session + daemon.
        fs::create_dir_all(dir.join("proc/5100")).unwrap();
        fs::write(dir.join("proc/5100/comm"), "pppoe-server\n").unwrap();
        fs::create_dir_all(dir.join("proc/5200")).unwrap();
        fs::write(dir.join("proc/5200/comm"), "pppd\n").unwrap();
        fs::write(
            dir.join("proc/5200/cmdline"),
            b"/usr/sbin/pppd\0file\0/etc/ppp/pppoe-server-options\0ifname\0ppp0\0",
        )
        .unwrap();
        fs::write(
            dir.join("proc/5200/environ"),
            b"PEERNAME=alice\0IPREMOTE=10.66.0.12\0IFNAME=ppp0\0",
        )
        .unwrap();
        fs::write(dir.join("var/run/ppp0.pid"), "5200\n").unwrap();

        // 1. GET detects installed, running, and active session.
        let g0 = handle_pppoe_server_get(Some(&dir), &board);
        assert_eq!(g0.status, 200);
        let s0 = String::from_utf8_lossy(&g0.body);
        assert!(s0.contains("\"installed\":true"));
        assert!(s0.contains("\"running\":true"));
        assert!(s0.contains("\"pid\":5100"));
        assert!(s0.contains("\"iface\":\"ppp0\""));
        assert!(s0.contains("\"user\":\"alice\""));
        assert!(s0.contains("\"ip\":\"10.66.0.12\""));

        // 2. Save server config + account -> preserves WAN chap-secrets line, writes 0600, never echoes password.
        let p_save = handle_pppoe_server_post(
            &make_req(
                "/api/security/pppoe-server",
                r#"{"action":"save","enabled":true,"interface":"br-lan","local_ip":"10.66.0.1","pool_start":"10.66.0.10","pool_count":30,"dns1":"223.5.5.5","dns2":"119.29.29.29","mtu":1480}"#,
            ),
            Some(&dir),
            &board,
            "pp1",
        );
        assert_eq!(p_save.status, 200);
        assert!(String::from_utf8_lossy(&p_save.body).contains("\"pool_end\":\"10.66.0.39\""));

        let p_acc = handle_pppoe_server_post(
            &make_req(
                "/api/security/pppoe-server",
                r#"{"action":"save_account","user":"alice","password":"AliceSecret99","static_ip":"10.66.0.12","up_kbps":50000,"down_kbps":100000,"expire_date":"2099-12-31","enabled":true}"#,
            ),
            Some(&dir),
            &board,
            "pp2",
        );
        assert_eq!(p_acc.status, 200);
        let sa = String::from_utf8_lossy(&p_acc.body);
        assert!(sa.contains("\"user\":\"alice\""));
        assert!(sa.contains("\"has_password\":true"));
        assert!(!sa.contains("AliceSecret99"), "PPPoE password must never leak in response");

        let chap = fs::read_to_string(dir.join("etc/ppp/chap-secrets")).unwrap();
        assert!(chap.contains("\"wan-isp-user\" * \"wan-isp-pass\" *"));
        assert!(chap.contains(CHAP_BEGIN_MARKER));
        assert!(chap.contains("\"alice\" * \"AliceSecret99\" 10.66.0.12"));
        assert!(chap.contains(CHAP_END_MARKER));
        let chap_mode = fs::metadata(dir.join("etc/ppp/chap-secrets"))
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(chap_mode, 0o600);

        let opts = fs::read_to_string(dir.join("etc/ppp/pppoe-server-options")).unwrap();
        assert!(opts.contains("require-chap"));
        assert!(opts.contains("mtu 1480"));
        assert!(opts.contains("ms-dns 223.5.5.5"));

        // 3. Kick session rejects arbitrary non-PPPoE PID and succeeds for valid PPPoE session PID 5200.
        assert_eq!(
            handle_pppoe_server_post(
                &make_req("/api/security/pppoe-server", r#"{"action":"kick_session","pid":1}"#),
                Some(&dir),
                &board,
                "pp3"
            )
            .status,
            400
        );
        assert_eq!(
            handle_pppoe_server_post(
                &make_req("/api/security/pppoe-server", r#"{"action":"kick_session","pid":9999}"#),
                Some(&dir),
                &board,
                "pp4"
            )
            .status,
            404
        );
        let kick = handle_pppoe_server_post(
            &make_req("/api/security/pppoe-server", r#"{"action":"kick_session","pid":5200}"#),
            Some(&dir),
            &board,
            "pp5",
        );
        assert_eq!(kick.status, 200);
        assert!(String::from_utf8_lossy(&kick.body).contains("\"active_session_count\":0"));

        // 4. Delete account removes it from chap-secrets while keeping WAN line intact.
        let del = handle_pppoe_server_post(
            &make_req("/api/security/pppoe-server", r#"{"action":"delete_account","user":"alice"}"#),
            Some(&dir),
            &board,
            "pp6",
        );
        assert_eq!(del.status, 200);
        let chap_after = fs::read_to_string(dir.join("etc/ppp/chap-secrets")).unwrap();
        assert!(chap_after.contains("\"wan-isp-user\" * \"wan-isp-pass\" *"));
        assert!(!chap_after.contains("\"alice\""));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn v420_portal_safety_cna_redirect_and_pppoe_nat_auto_kick() {
        let dir = make_sysroot("v420_gw");
        let board = BoardCapabilities::detect(Some(&dir));
        fs::create_dir_all(dir.join("etc/config")).unwrap();
        fs::write(
            dir.join("etc/config/network"),
            "config interface 'lan'\n\toption ipaddr '192.168.10.1'\n\toption netmask '255.255.255.0'\n",
        )
        .unwrap();
        fs::write(
            dir.join("etc/config/system"),
            "config system\n\toption hostname 'FerroG100'\n",
        )
        .unwrap();
        fs::write(
            dir.join("proc/net/arp"),
            "IP address       HW type     Flags       HW address            Mask     Device\n\
             192.168.10.99    0x1         0x2         aa:bb:cc:dd:ee:99     *        br-lan\n",
        )
        .unwrap();

        // 1. Portal rejects enabling `password` mode when password is empty.
        let bad_pw = handle_portal_admin_post_with_peer(
            &make_req(
                "/api/security/portal",
                r#"{"action":"save","enabled":true,"auth_mode":"password","subnet":"192.168.10.0/24"}"#,
            ),
            Some("192.168.10.99"),
            Some(&dir),
            &board,
            "v420-p1",
        );
        assert_eq!(bad_pw.status, 400);

        // 2. Enabling portal auto-whitelists admin MAC from `/proc/net/arp`.
        let ok_en = handle_portal_admin_post_with_peer(
            &make_req(
                "/api/security/portal",
                r#"{"action":"save","enabled":true,"auth_mode":"click_accept","subnet":"192.168.10.0/24"}"#,
            ),
            Some("192.168.10.99"),
            Some(&dir),
            &board,
            "v420-p2",
        );
        assert_eq!(ok_en.status, 200);
        let ok_body = String::from_utf8_lossy(&ok_en.body);
        assert!(ok_body.contains("aa:bb:cc:dd:ee:99"), "{ok_body}");

        // 3. `render_portal_nft` scopes by `cfg.subnet`, omits blanket IPv6 drop on shared `br-lan`,
        // and enforces IPv6 drop on dedicated guest interfaces (`br-guest`).
        let cfg = load_portal_config(Some(&dir));
        let nft = render_portal_nft(&cfg, "192.168.10.1", 0);
        assert!(nft.contains("ip saddr 192.168.10.0/24"), "{nft}");
        assert!(
            !nft.contains("meta nfproto ipv6 ether saddr != @portal_allow oifname != \"br-lan\" drop"),
            "shared br-lan must not drop all IPv6: {nft}"
        );
        let mut guest_cfg = cfg.clone();
        guest_cfg.interface = "br-guest".to_string();
        guest_cfg.subnet = "192.168.20.0/24".to_string();
        let guest_nft = render_portal_nft(&guest_cfg, "192.168.20.1", 0);
        assert!(
            guest_nft.contains("iifname \"br-guest\" meta nfproto ipv6 ether saddr != @portal_allow oifname != \"br-guest\" drop"),
            "{guest_nft}"
        );

        // 4. Captive Portal CNA redirect helper: foreign Host -> 302 target, router/local/API/IPv6/out-of-subnet/whitelisted -> None.
        let make_get = |path: &str, host: &str| {
            let mut headers = BTreeMap::new();
            headers.insert("host".to_string(), host.to_string());
            HttpRequest {
                method: "GET".to_string(),
                target: path.to_string(),
                path: path.to_string(),
                query: String::new(),
                headers,
                body: Vec::new(),
            }
        };
        assert_eq!(
            portal_captive_redirect_target(&make_get("/hotspot-detect.html", "captive.apple.com"), Some(&dir)),
            Some("http://192.168.10.1/portal".to_string())
        );
        assert_eq!(
            portal_captive_redirect_target_with_peer(
                &make_get("/hotspot-detect.html", "captive.apple.com"),
                Some("192.168.100.50"),
                Some(&dir),
            ),
            None
        );
        assert_eq!(
            portal_captive_redirect_target_with_peer(
                &make_get("/hotspot-detect.html", "captive.apple.com"),
                Some("192.168.10.99"),
                Some(&dir),
            ),
            None
        );
        assert_eq!(
            portal_captive_redirect_target_with_peer(
                &make_get("/api/system/status", "captive.apple.com"),
                Some("192.168.10.55"),
                Some(&dir),
            ),
            None
        );
        assert_eq!(
            portal_captive_redirect_target_with_peer(
                &make_get("/hotspot-detect.html", "captive.apple.com"),
                Some("fe80::1234"),
                Some(&dir),
            ),
            None
        );
        assert_eq!(
            portal_captive_redirect_target_with_peer(
                &make_get("/hotspot-detect.html", "[fd00::1]"),
                Some("192.168.10.55"),
                Some(&dir),
            ),
            None
        );
        assert_eq!(
            portal_captive_redirect_target(&make_get("/portal", "captive.apple.com"), Some(&dir)),
            None
        );
        assert_eq!(
            portal_captive_redirect_target(&make_get("/ferro/", "192.168.10.1"), Some(&dir)),
            None
        );
        assert_eq!(
            portal_captive_redirect_target(&make_get("/ferro/", "FerroG100.lan"), Some(&dir)),
            None
        );
        assert_eq!(
            portal_captive_redirect_target(&make_get("/ferro/", "127.0.0.1:8080"), Some(&dir)),
            None
        );
        // Multiple router interface IPs are also exempt from redirect.
        fs::write(
            dir.join("etc/config/network"),
            "config interface 'lan'\n\toption ipaddr '192.168.10.1'\n\toption netmask '255.255.255.0'\nconfig interface 'guest'\n\toption ipaddr '192.168.20.1'\n\toption netmask '255.255.255.0'\n",
        )
        .unwrap();
        assert_eq!(
            portal_captive_redirect_target(&make_get("/ferro/", "192.168.20.1"), Some(&dir)),
            None
        );

        // 5. PPPoE NAT nft covers both pool IPs and static IPs via `iifname "ppp*"` while protecting `pppoe-*`.
        let pppoe_cfg = PppoeServerConfig::default();
        let pppoe_nft = render_pppoe_nat_nft(&pppoe_cfg);
        assert!(pppoe_nft.contains("iifname \"pppoe-*\" return"), "{pppoe_nft}");
        assert!(
            pppoe_nft.contains("iifname \"ppp*\" oifname != \"br-lan\" masquerade"),
            "{pppoe_nft}"
        );

        // 6. Disabling or deleting a PPPoE account immediately kicks its active session.
        let seed_session = |pid: u32, user: &str| {
            fs::create_dir_all(dir.join(format!("proc/{pid}"))).unwrap();
            fs::write(dir.join(format!("proc/{pid}/comm")), "pppd\n").unwrap();
            fs::write(
                dir.join(format!("proc/{pid}/cmdline")),
                format!("pppd\0plugin\0rp-pppoe.so\0user\0{user}\0"),
            )
            .unwrap();
            fs::write(dir.join("var/run/ppp0.pid"), format!("{pid}\n")).unwrap();
        };
        assert_eq!(
            handle_pppoe_server_post(
                &make_req(
                    "/api/security/pppoe-server",
                    r#"{"action":"save_account","user":"bob","password":"BobSecret1","static_ip":"10.66.0.88","enabled":true}"#,
                ),
                Some(&dir),
                &board,
                "v420-pp1",
            )
            .status,
            200
        );
        seed_session(6100, "bob");
        assert_eq!(scan_pppoe_sessions(Some(&dir)).len(), 1);
        // Disable bob -> session kicked!
        let dis = handle_pppoe_server_post(
            &make_req(
                "/api/security/pppoe-server",
                r#"{"action":"save_account","user":"bob","enabled":false}"#,
            ),
            Some(&dir),
            &board,
            "v420-pp2",
        );
        assert_eq!(dis.status, 200);
        assert_eq!(scan_pppoe_sessions(Some(&dir)).len(), 0);

        // Re-seed session & delete bob -> session kicked!
        seed_session(6101, "bob");
        assert_eq!(scan_pppoe_sessions(Some(&dir)).len(), 1);
        let del = handle_pppoe_server_post(
            &make_req(
                "/api/security/pppoe-server",
                r#"{"action":"delete_account","user":"bob"}"#,
            ),
            Some(&dir),
            &board,
            "v420-pp3",
        );
        assert_eq!(del.status, 200);
        assert_eq!(scan_pppoe_sessions(Some(&dir)).len(), 0);

        // 7. Firewall zone wiring on start/stop, `-k` flag detection, and multi-WAN pppoe-* exclusion.
        fs::write(
            dir.join("etc/config/firewall"),
            "config zone\n\toption name 'lan'\n\toption input 'ACCEPT'\nconfig zone\n\toption name 'wan'\n\toption input 'REJECT'\n",
        )
        .unwrap();
        fs::create_dir_all(dir.join("usr/lib/pppd/2.5.1")).unwrap();
        fs::write(dir.join("usr/lib/pppd/2.5.1/pppoe.so"), b"stub").unwrap();
        assert!(has_pppd_pppoe_plugin(Some(&dir)));
        assert!(pppoe_server_args(&pppoe_cfg, true).iter().any(|a| a == "-k"));
        assert!(!pppoe_server_args(&pppoe_cfg, false).iter().any(|a| a == "-k"));
        assert_eq!(
            handle_pppoe_server_post(
                &make_req("/api/security/pppoe-server", r#"{"action":"start"}"#),
                Some(&dir),
                &board,
                "v420-fw1",
            )
            .status,
            200
        );
        let fw_on = fs::read_to_string(dir.join("etc/config/firewall")).unwrap();
        assert!(fw_on.contains(PPPOE_FW_ZONE), "{fw_on}");
        assert!(fw_on.contains("ppp+"), "{fw_on}");
        assert!(fw_on.contains(PPPOE_FW_FWD_WAN), "{fw_on}");
        assert!(fw_on.contains(PPPOE_FW_FWD_LAN), "{fw_on}");
        assert_eq!(
            handle_pppoe_server_post(
                &make_req("/api/security/pppoe-server", r#"{"action":"stop"}"#),
                Some(&dir),
                &board,
                "v420-fw2",
            )
            .status,
            200
        );
        let fw_off = fs::read_to_string(dir.join("etc/config/firewall")).unwrap();
        assert!(!fw_off.contains(PPPOE_FW_ZONE), "{fw_off}");
        assert!(!fw_off.contains(PPPOE_FW_FWD_WAN), "{fw_off}");

        // Multi-WAN pppoe-wan2 / pppoe-iptv must NEVER show up as PPPoE Server sessions.
        fs::create_dir_all(dir.join("proc/7100")).unwrap();
        fs::write(dir.join("proc/7100/comm"), "pppd\n").unwrap();
        fs::write(
            dir.join("proc/7100/cmdline"),
            b"/usr/sbin/pppd\0ifname\0pppoe-wan2\0linkname\0wan2\0",
        )
        .unwrap();
        fs::write(dir.join("var/run/pppoe-wan2.pid"), "7100\n").unwrap();
        fs::create_dir_all(dir.join("proc/7101")).unwrap();
        fs::write(dir.join("proc/7101/comm"), "pppd\n").unwrap();
        fs::write(
            dir.join("proc/7101/cmdline"),
            b"/usr/sbin/pppd\0ifname\0pppoe-iptv\0linkname\0iptv\0",
        )
        .unwrap();
        fs::write(dir.join("var/run/pppoe-iptv.pid"), "7101\n").unwrap();
        assert!(scan_pppoe_sessions(Some(&dir)).is_empty());

        let _ = crate::infra::tx::rollback_tx(Some(&dir), None, None);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn wave3_portal_class_a_enable_vs_class_b_disable_and_pppoe_class_b() {
        let dir = make_sysroot("w3_portal_pppoe");
        let board = BoardCapabilities::g100s_17n3();
        let tx_manifest = dir.join("tmp/ferro-net-tx/manifest.json");

        // 1. Captive Portal enabled=true -> Class A (domain "portal", tx_id + nested tx, no duplicate redirect_url)
        let r_en = handle_portal_admin_post(
            &make_req(
                "/api/security/portal",
                r#"{"action":"save","enabled":true,"auth_mode":"click_accept","subnet":"192.168.10.0/24","redirect_url":"https://example.com/welcome"}"#,
            ),
            Some(&dir),
            &board,
            "w3-port-en",
        );
        assert_eq!(r_en.status, 200, "{}", String::from_utf8_lossy(&r_en.body));
        let en_body = String::from_utf8_lossy(&r_en.body);
        assert!(en_body.contains(r#""tx_id":"tx-"#), "{en_body}");
        assert!(en_body.contains(r#""tx":{"#), "{en_body}");
        assert!(en_body.contains(r#""portal""#), "{en_body}");
        assert!(
            en_body.contains(r#""redirect_url":"https://example.com/welcome""#),
            "{en_body}"
        );
        assert!(tx_manifest.exists());
        crate::infra::tx::rollback_tx(Some(&dir), None, None).unwrap();

        // 2. Captive Portal enabled=false & whitelist_add -> Class B (zero /tmp/ferro-net-tx)
        let r_dis = handle_portal_admin_post(
            &make_req("/api/security/portal", r#"{"action":"save","enabled":false}"#),
            Some(&dir),
            &board,
            "w3-port-dis",
        );
        assert_eq!(r_dis.status, 200);
        assert!(!String::from_utf8_lossy(&r_dis.body).contains(r#""tx_id""#));
        assert!(!tx_manifest.exists());

        let r_wl = handle_portal_admin_post(
            &make_req(
                "/api/security/portal",
                r#"{"action":"whitelist_add","mac":"11:22:33:44:55:66"}"#,
            ),
            Some(&dir),
            &board,
            "w3-port-wl",
        );
        assert_eq!(r_wl.status, 200);
        assert!(!tx_manifest.exists());

        // 3. PPPoE Server save/start/stop/account CRUD -> Class B (zero /tmp/ferro-net-tx)
        fs::create_dir_all(dir.join("etc/config")).unwrap();
        fs::write(
            dir.join("etc/config/firewall"),
            "config zone 'lan'\n\toption name 'lan'\n\toption input 'ACCEPT'\nconfig zone 'wan'\n\toption name 'wan'\n\toption input 'REJECT'\n",
        )
        .unwrap();
        let r_pp = handle_pppoe_server_post(
            &make_req(
                "/api/security/pppoe-server",
                r#"{"action":"save","enabled":true,"interface":"br-lan","local_ip":"10.66.0.1","pool_start":"10.66.0.10","pool_count":10}"#,
            ),
            Some(&dir),
            &board,
            "w3-pp-save",
        );
        assert_eq!(r_pp.status, 200, "{}", String::from_utf8_lossy(&r_pp.body));
        assert!(!String::from_utf8_lossy(&r_pp.body).contains(r#""tx_id""#));
        assert!(!tx_manifest.exists());

        let _ = fs::remove_dir_all(&dir);
    }
}
