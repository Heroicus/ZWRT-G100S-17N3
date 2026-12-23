// SPDX-License-Identifier: GPL-2.0-only
//! Session authentication, `HttpOnly; SameSite=Strict; Secure` cookie issuance,
//! exact-scheme Origin/Host same-origin verification, and per-session CSRF enforcement.
//!
//! Security invariants:
//! - Strictly forbids passing credentials via URL query tokens (including SSE).
//! - Zero hardcoded plaintext passwords in production defaults: `AuthConfig::default()`
//!   authenticates against `/etc/shadow`, failing closed if missing or locked (`!`/`*`),
//!   while permitting empty-password login ONLY for OpenWrt fresh-flash `root::...` shadow
//!   entries (when `password` is also empty) so new users can log in and immediately set a
//!   password via `set_password()`.
//! - Same-Origin validation enforces exact `(scheme, host, port)` equality so HTTPS
//!   deployments reject `http://` downgrade origins (`Origin: http://router` or `:443`
//!   under `http://`).

use std::collections::BTreeMap;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::Mutex;

use crate::crypto::{ct_eq, hash_password_salted, random_hex_token, verify_password_salted};

pub const SESSION_COOKIE_NAME: &str = "ferro_session";
pub const CSRF_HEADER_NAME: &str = "x-ferro-csrf";
pub const DEFAULT_SESSION_TTL_SECS: u64 = 12 * 3600;
pub const DEFAULT_SHADOW_PATH: &str = "/etc/shadow";
const MAX_ACTIVE_SESSIONS: usize = 64;
const LOGIN_RATE_MAX_FAILURES: u32 = 5;
const LOGIN_RATE_COOLDOWN_SECS: u64 = 30;
const MAX_TRACKED_LOGIN_IPS: usize = 256;

#[derive(Clone, Debug, Default)]
struct LoginFailureState {
    count: u32,
    blocked_until_sec: u64,
    last_seen_sec: u64,
}

/// Authoritative credential verification backend (zero hardcoded production passwords).
#[derive(Clone, Debug)]
pub enum CredentialSource {
    /// Production default: verify against Linux `/etc/shadow` (or sysroot-prefixed path).
    /// Supports `$sha256$<salt>$<hex>` on all platforms and standard POSIX `crypt_r(3)`
    /// (`$1$`, `$5$`, `$6$`, `$2b$`) on Linux musl targets. Fails closed on missing or
    /// locked (`!`/`*`) shadow hashes; allows empty-password login ONLY when the shadow
    /// hash field is literally empty (`root::...`, OpenWrt fresh flash without keep-config).
    SystemShadow { shadow_path: PathBuf },
    /// External hash file (e.g. `/etc/ferro/admin.hash`) containing a single line
    /// `$sha256$<salt>$<hex>` or `username:$sha256$<salt>$<hex>`.
    HashFile { path: PathBuf },
    /// Pre-hashed `$sha256$<salt>$<hex>` credential provisioned by caller.
    SaltedHash(String),
    /// Explicitly unconfigured fail-closed mode: rejects all logins.
    Unconfigured,
}

#[derive(Clone, Debug)]
pub struct AuthConfig {
    pub require_auth: bool,
    pub username: String,
    pub credential_source: CredentialSource,
    pub session_ttl_secs: u64,
    /// When true, always emit `Secure` on `Set-Cookie` and require `https://` Origin.
    /// Even when false (e.g. local HTTP dev/test), `X-Forwarded-Proto: https` automatically
    /// enforces `Secure` cookies and `https://` Origin matching.
    pub secure_cookie: bool,
}

impl AuthConfig {
    /// Production constructor reading credentials from `/etc/shadow` (or custom shadow path).
    pub fn from_shadow(username: &str, shadow_path: PathBuf) -> Self {
        Self {
            require_auth: true,
            username: username.to_string(),
            credential_source: CredentialSource::SystemShadow { shadow_path },
            session_ttl_secs: DEFAULT_SESSION_TTL_SECS,
            secure_cookie: true,
        }
    }

    /// Production constructor reading a salted hash from an external file.
    pub fn from_hash_file(username: &str, path: PathBuf) -> Self {
        Self {
            require_auth: true,
            username: username.to_string(),
            credential_source: CredentialSource::HashFile { path },
            session_ttl_secs: DEFAULT_SESSION_TTL_SECS,
            secure_cookie: true,
        }
    }

    /// Production constructor accepting an already-salted `$sha256$<salt>$<hex>` hash.
    pub fn from_salted_hash(username: &str, salted_hash: String) -> Self {
        Self {
            require_auth: true,
            username: username.to_string(),
            credential_source: CredentialSource::SaltedHash(salted_hash),
            session_ttl_secs: DEFAULT_SESSION_TTL_SECS,
            secure_cookie: true,
        }
    }

    /// Test-only helper hashing a plaintext password into a random-salted in-memory hash.
    /// NEVER call this with hardcoded credentials in production code paths.
    pub fn for_test_only(username: &str, plaintext_password: &str) -> Self {
        let salt = &random_hex_token()[..16];
        Self::from_salted_hash(username, hash_password_salted(plaintext_password, salt))
    }
}

impl Default for AuthConfig {
    /// Safe production default: authenticates `root` against `/etc/shadow` with fail-closed
    /// semantics (zero hardcoded passwords).
    fn default() -> Self {
        Self::from_shadow("root", PathBuf::from(DEFAULT_SHADOW_PATH))
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SessionRecord {
    pub session_id: String,
    pub username: String,
    pub csrf_token: String,
    pub created_at_sec: u64,
    pub expires_at_sec: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AuthError {
    InvalidCredentials,
    MissingSession,
    InvalidOrExpiredSession,
    QueryTokenForbidden,
    OriginMismatch,
    CsrfInvalid,
    ReplayModeReadOnly,
    TooManyRequests,
}

impl AuthError {
    pub const fn status_code(self) -> u16 {
        match self {
            Self::InvalidCredentials
            | Self::MissingSession
            | Self::InvalidOrExpiredSession
            | Self::QueryTokenForbidden => 401,
            Self::OriginMismatch | Self::CsrfInvalid => 403,
            Self::ReplayModeReadOnly => 409,
            Self::TooManyRequests => 429,
        }
    }

    /// Canonical UPPER_SNAKE_CASE `openapi.yaml#ApiError.code` enum value.
    pub const fn code_str(self) -> &'static str {
        match self {
            Self::InvalidCredentials
            | Self::MissingSession
            | Self::InvalidOrExpiredSession => "UNAUTHORIZED",
            Self::QueryTokenForbidden => "QUERY_TOKEN_FORBIDDEN",
            Self::OriginMismatch => "ORIGIN_MISMATCH",
            Self::CsrfInvalid => "CSRF_VALIDATION_FAILED",
            Self::ReplayModeReadOnly => "REPLAY_READ_ONLY",
            Self::TooManyRequests => "RATE_LIMITED",
        }
    }

    /// Fine-grained machine-readable detail reason carried in `ApiError.details.reason`.
    pub const fn reason_str(self) -> &'static str {
        match self {
            Self::InvalidCredentials => "invalid_credentials",
            Self::MissingSession => "missing_session",
            Self::InvalidOrExpiredSession => "invalid_or_expired_session",
            Self::QueryTokenForbidden => "query_token_forbidden",
            Self::OriginMismatch => "origin_mismatch",
            Self::CsrfInvalid => "csrf_validation_failed",
            Self::ReplayModeReadOnly => "replay_read_only",
            Self::TooManyRequests => "too_many_attempts",
        }
    }
}

/// Checks if a request target URL tries to pass an auth token in the query string.
/// FerroOS 4.0 strictly forbids `?token=...` on `/api/v2/stream` and all endpoints.
pub fn has_forbidden_query_token(target: &str) -> bool {
    let Some((_, query)) = target.split_once('?') else {
        return false;
    };
    for pair in query.split('&') {
        let key = pair.split('=').next().unwrap_or("");
        if key.eq_ignore_ascii_case("token")
            || key.eq_ignore_ascii_case("access_token")
            || key.eq_ignore_ascii_case("auth")
            || key.eq_ignore_ascii_case("session")
        {
            return true;
        }
    }
    false
}

/// Extract a named cookie value from an HTTP `Cookie` header.
pub fn extract_cookie<'a>(cookie_header: &'a str, name: &str) -> Option<&'a str> {
    for part in cookie_header.split(';') {
        let trimmed = part.trim();
        if let Some((k, v)) = trimmed.split_once('=') {
            if k.trim() == name {
                let val = v.trim();
                if !val.is_empty() {
                    return Some(val);
                }
            }
        }
    }
    None
}

/// Split an HTTP host/authority (`host`, `host:port`, `[::1]`, `[::1]:8443`) into
/// normalized lowercase `(host, effective_port)` using `default_port`.
fn parse_host_port(raw: &str, default_port: u16) -> Option<(String, u16)> {
    let s = raw.trim();
    if s.is_empty() || s.contains('@') || s.contains('/') || s.contains(' ') {
        return None;
    }
    if let Some(after_open) = s.strip_prefix('[') {
        let close = after_open.find(']')?;
        let host = after_open[..close].to_ascii_lowercase();
        if host.is_empty() {
            return None;
        }
        let rest = &after_open[close + 1..];
        let port = if rest.is_empty() {
            default_port
        } else if let Some(p_str) = rest.strip_prefix(':') {
            let p = p_str.parse::<u16>().ok()?;
            if p == 0 {
                return None;
            }
            p
        } else {
            return None;
        };
        return Some((format!("[{host}]"), port));
    }

    if let Some((h, p_str)) = s.rsplit_once(':') {
        if h.contains(':') || h.is_empty() {
            return None;
        }
        let p = p_str.parse::<u16>().ok()?;
        if p == 0 {
            return None;
        }
        Some((h.to_ascii_lowercase(), p))
    } else {
        Some((s.to_ascii_lowercase(), default_port))
    }
}

/// Parse `(scheme, normalized_host, effective_port)` from an `Origin` or `Referer` URL.
/// Only strips `:443` for `https://` and `:80` for `http://` via explicit scheme defaults.
pub fn parse_url_origin(url: &str) -> Option<(&'static str, String, u16)> {
    let (scheme, default_port, rest) = if let Some(r) = url.strip_prefix("https://") {
        ("https", 443u16, r)
    } else if let Some(r) = url.strip_prefix("http://") {
        ("http", 80u16, r)
    } else {
        return None;
    };
    let authority = rest.split(['/', '?', '#']).next()?;
    let (host, port) = parse_host_port(authority, default_port)?;
    Some((scheme, host, port))
}

/// Check whether a raw `Host` / `X-Forwarded-Host` authority string carries an explicit `:port`.
fn has_explicit_port(raw: &str) -> bool {
    let s = raw.trim();
    if let Some(after_open) = s.strip_prefix('[') {
        after_open
            .find(']')
            .map(|close| after_open[close + 1..].starts_with(':'))
            .unwrap_or(false)
    } else {
        s.rsplit_once(':')
            .is_some_and(|(h, p)| !h.is_empty() && !h.contains(':') && !p.is_empty())
    }
}

fn first_forwarded_host(raw: &str) -> Option<&str> {
    raw.split(',')
        .next()
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
}

fn host_matches_origin(
    host_raw: &str,
    expected_https: bool,
    src_scheme: &str,
    src_host: &str,
    src_port: u16,
) -> bool {
    if expected_https {
        if src_scheme != "https" {
            return false;
        }
        return parse_host_port(host_raw, 443)
            .is_some_and(|(h, p)| src_host == h && src_port == p);
    }

    match src_scheme {
        "http" => parse_host_port(host_raw, 80)
            .is_some_and(|(h, p)| src_host == h && src_port == p),
        // TLS-terminating reverse proxy (Nginx / Caddy / Lucky / Cloudflare / FRP / DDNSTO)
        // forwarding an HTTPS browser origin to FerroOS HTTP :80:
        // require identical host, and accept matching HTTPS port OR port-stripped Host OR :80.
        "https" => parse_host_port(host_raw, 443).is_some_and(|(h, p)| {
            src_host == h && (src_port == p || !has_explicit_port(host_raw) || p == 80)
        }),
        _ => false,
    }
}

/// Validate `Origin` (or `Referer` fallback) against expected `(scheme, host, port)` with
/// strict anti-downgrade, TLS-terminating reverse-proxy support, and W3C `Sec-Fetch-Site`
/// defense against CSRF when a trusted local/LAN proxy rewrites `Host` (e.g. DDNSTO / Nginx).
///
/// Security invariants:
/// 1. **No scheme downgrade**: when `expected_https == true`, `src_scheme` MUST be `"https"`;
///    any `http://` origin is unconditionally rejected even if `Sec-Fetch-Site: same-origin`.
/// 2. **Exact HTTP port match / TLS-termination match**: when `expected_https == false`,
///    `http://` origins require exact `(host, port)` match, while `https://` origins match
///    `effective_host` (or trusted `forwarded_host`) on identical host with matching port or
///    port-stripped `Host`.
/// 3. **Trusted proxy Host-rewrite fallback**: only when `allow_proxy_host == true`, the
///    browser sends W3C Forbidden Header `Sec-Fetch-Site: same-origin`, and (if `Referer` is
///    present alongside `Origin`) `Referer` has the exact same origin as `Origin`.
///    `cross-site` / `same-site` / `none` / absent `Sec-Fetch-Site` NEVER trigger this fallback.
#[allow(clippy::too_many_arguments)]
pub fn validate_same_origin_with_proxy(
    effective_host: Option<&str>,
    forwarded_host: Option<&str>,
    expected_https: bool,
    origin: Option<&str>,
    referer: Option<&str>,
    sec_fetch_site: Option<&str>,
    allow_proxy_host: bool,
    require_origin_header: bool,
) -> Result<(), AuthError> {
    let source = origin.or(referer);
    let Some(src_url) = source else {
        return if require_origin_header {
            Err(AuthError::OriginMismatch)
        } else {
            Ok(())
        };
    };

    let Some((src_scheme, src_host, src_port)) = parse_url_origin(src_url) else {
        return Err(AuthError::OriginMismatch);
    };

    // Iron Rule 1: unconditional anti-downgrade guard when HTTPS is required
    if expected_https && src_scheme != "https" {
        return Err(AuthError::OriginMismatch);
    }

    // Iron Rule 2: match against Host (and trusted X-Forwarded-Host when allowed)
    if let Some(host_raw) = effective_host.filter(|h| !h.trim().is_empty()) {
        if host_matches_origin(host_raw, expected_https, src_scheme, &src_host, src_port) {
            return Ok(());
        }
    }
    if allow_proxy_host {
        if let Some(fh) = forwarded_host.and_then(first_forwarded_host) {
            if host_matches_origin(fh, expected_https, src_scheme, &src_host, src_port) {
                return Ok(());
            }
        }

        // Iron Rule 3: trusted local/LAN reverse proxy that rewrote Host (e.g. to 127.0.0.1)
        // without X-Forwarded-Host, verified via browser-enforced `Sec-Fetch-Site: same-origin`
        // plus strict Origin/Referer consistency when both are present.
        let is_same_origin_fetch = sec_fetch_site
            .map(|v| v.trim().eq_ignore_ascii_case("same-origin"))
            .unwrap_or(false);
        if is_same_origin_fetch {
            let referer_consistent = match (origin, referer) {
                (Some(_), Some(ref_url)) => parse_url_origin(ref_url).is_some_and(|(rs, rh, rp)| {
                    rs == src_scheme && rh == src_host && rp == src_port
                }),
                _ => true,
            };
            if referer_consistent {
                return Ok(());
            }
        }
    }

    Err(AuthError::OriginMismatch)
}

/// Validate `Origin` (or `Referer` fallback) against expected `(scheme, host, port)`.
///
/// - When `expected_https` is `true`, ONLY `https://` origins match; `http://` downgrade
///   attempts (including `http://host:443`) are strictly rejected with `OriginMismatch`.
/// - Only default port `:443` is normalized under `https://` and `:80` under `http://`.
/// - Whenever `Origin` or `Referer` IS present, it MUST strictly match; missing both is
///   permitted only when `require_origin_header == false` (non-browser direct UDS CLI calls).
pub fn validate_same_origin(
    effective_host: Option<&str>,
    expected_https: bool,
    origin: Option<&str>,
    referer: Option<&str>,
    require_origin_header: bool,
) -> Result<(), AuthError> {
    validate_same_origin_with_proxy(
        effective_host,
        None,
        expected_https,
        origin,
        referer,
        None,
        false,
        require_origin_header,
    )
}

/// Look up a user's password hash field in a POSIX `/etc/shadow` file.
pub fn lookup_shadow_hash(shadow_path: &std::path::Path, username: &str) -> Option<String> {
    let content = fs::read_to_string(shadow_path).ok()?;
    for line in content.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let mut fields = trimmed.split(':');
        let user = fields.next()?;
        let hash = fields.next()?;
        if user == username {
            return Some(hash.to_string());
        }
    }
    None
}

/// Verify a plaintext password against a stored shadow/salted hash.
/// Fails closed on empty hashes, locked accounts (`!`, `*`), or unsupported formats.
pub fn verify_stored_hash(password: &str, stored_hash: &str) -> bool {
    let h = stored_hash.trim();
    if h.is_empty() || h.starts_with('!') || h.starts_with('*') || h == "x" {
        return false;
    }
    if h.starts_with("$sha256$") {
        return verify_password_salted(password, h);
    }
    verify_unix_crypt(password, h)
}

#[cfg(all(target_os = "linux", target_env = "musl"))]
fn verify_unix_crypt(password: &str, stored_hash: &str) -> bool {
    use std::ffi::{CStr, CString};
    use std::os::raw::{c_char, c_int};

    #[repr(C, align(8))]
    struct MuslCryptData {
        initialized: c_int,
        buf: [u8; 512],
    }

    extern "C" {
        fn crypt_r(
            key: *const c_char,
            salt: *const c_char,
            data: *mut MuslCryptData,
        ) -> *const c_char;
    }

    let Ok(c_pass) = CString::new(password) else {
        return false;
    };
    let Ok(c_salt) = CString::new(stored_hash) else {
        return false;
    };
    let mut data = MuslCryptData {
        initialized: 0,
        buf: [0u8; 512],
    };
    let res = unsafe { crypt_r(c_pass.as_ptr(), c_salt.as_ptr(), &mut data) };
    if res.is_null() {
        return false;
    }
    let out = unsafe { CStr::from_ptr(res) }.to_bytes();
    // musl returns "*" on invalid salt/failure
    if out.is_empty() || out[0] == b'*' {
        return false;
    }
    ct_eq(out, stored_hash.as_bytes())
}

#[cfg(not(all(target_os = "linux", target_env = "musl")))]
fn verify_unix_crypt(_password: &str, _stored_hash: &str) -> bool {
    // On non-musl development hosts (e.g. macOS), avoid linking external libcrypt;
    // fail closed for non-$sha256$ hashes. Production OpenWrt aarch64-musl uses crypt_r above.
    false
}

const MIN_PASSWORD_CHARS: usize = 4;
const MAX_PASSWORD_BYTES: usize = 128;

fn validate_new_password(new_password: &str) -> Result<(), String> {
    if new_password.is_empty() || new_password.chars().count() < MIN_PASSWORD_CHARS {
        return Err(format!(
            "password must be at least {MIN_PASSWORD_CHARS} characters"
        ));
    }
    if new_password.len() > MAX_PASSWORD_BYTES {
        return Err(format!(
            "password must not exceed {MAX_PASSWORD_BYTES} bytes"
        ));
    }
    if new_password.bytes().any(|b| matches!(b, 0 | b'\r' | b'\n')) {
        return Err("password contains forbidden control characters".to_string());
    }
    Ok(())
}

fn validate_system_username(username: &str) -> Result<(), String> {
    if username.is_empty()
        || username.starts_with('-')
        || username
            .bytes()
            .any(|b| matches!(b, 0 | b':' | b'\r' | b'\n' | b' ' | b'\t'))
    {
        return Err("invalid system username".to_string());
    }
    Ok(())
}

fn run_stdin_password_cmd(bin: &str, args: &[&str], mut stdin_payload: Vec<u8>) -> Result<(), String> {
    let mut child = Command::new(bin)
        .args(args)
        .env_remove("LD_PRELOAD")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| {
            stdin_payload.fill(0);
            format!("failed to spawn {bin}: {e}")
        })?;

    let write_res = if let Some(mut stdin) = child.stdin.take() {
        let r = stdin.write_all(&stdin_payload).and_then(|()| stdin.flush());
        drop(stdin);
        r
    } else {
        Err(std::io::Error::new(
            std::io::ErrorKind::BrokenPipe,
            "missing stdin pipe",
        ))
    };
    stdin_payload.fill(0);

    let output = child
        .wait_with_output()
        .map_err(|e| format!("failed waiting for {bin}: {e}"))?;
    if let Err(e) = write_res {
        return Err(format!("failed piping password to {bin}: {e}"));
    }
    if output.status.success() {
        Ok(())
    } else {
        Err(format!(
            "{bin} exited with status {}",
            output
                .status
                .code()
                .map(|c| c.to_string())
                .unwrap_or_else(|| "signal".to_string())
        ))
    }
}

fn is_busybox_binary(path: &Path) -> bool {
    if let Ok(target) = fs::read_link(path) {
        if target
            .file_name()
            .and_then(|s| s.to_str())
            .is_some_and(|n| n.eq_ignore_ascii_case("busybox"))
        {
            return true;
        }
    }
    if let Ok(canon) = fs::canonicalize(path) {
        if canon
            .file_name()
            .and_then(|s| s.to_str())
            .is_some_and(|n| n.eq_ignore_ascii_case("busybox"))
        {
            return true;
        }
    }
    false
}

/// Update the live Linux `/etc/shadow` password safely over stdin pipes (never argv, never logged).
///
/// Order of preference (verified on OpenWrt/FerroOS G100S/G100P with `shadow-utils`):
/// 1. `/usr/sbin/chpasswd -c SHA512` (bypasses `login.defs` interactive obscure checks so valid
///    4-char passwords succeed, writes `$6$` SHA-512 hash compatible with musl `crypt_r` & Dropbear);
/// 2. `/usr/sbin/chpasswd` (fallback for BusyBox `chpasswd` without `-c`);
/// 3. `/usr/bin/passwd -s <username>` (`shadow-utils --stdin`, single line on stdin, no `/dev/tty`);
/// 4. BusyBox `/usr/bin/passwd <username>` (ONLY if `/usr/bin/passwd` resolves to `busybox`, 2 lines).
fn set_system_shadow_password(username: &str, new_password: &str) -> Result<(), String> {
    validate_system_username(username)?;
    let mut last_err = "no supported password utility found".to_string();

    let chpasswd = Path::new("/usr/sbin/chpasswd");
    if chpasswd.exists() {
        let mut line = Vec::with_capacity(username.len() + 1 + new_password.len() + 1);
        line.extend_from_slice(username.as_bytes());
        line.push(b':');
        line.extend_from_slice(new_password.as_bytes());
        line.push(b'\n');
        if run_stdin_password_cmd("/usr/sbin/chpasswd", &["-c", "SHA512"], line.clone()).is_ok() {
            line.fill(0);
            return Ok(());
        }
        match run_stdin_password_cmd("/usr/sbin/chpasswd", &[], line) {
            Ok(()) => return Ok(()),
            Err(e) => last_err = e,
        }
    }

    let passwd = Path::new("/usr/bin/passwd");
    if passwd.exists() {
        if is_busybox_binary(passwd) {
            let mut two_lines = Vec::with_capacity(new_password.len() * 2 + 2);
            two_lines.extend_from_slice(new_password.as_bytes());
            two_lines.push(b'\n');
            two_lines.extend_from_slice(new_password.as_bytes());
            two_lines.push(b'\n');
            match run_stdin_password_cmd("/usr/bin/passwd", &[username], two_lines) {
                Ok(()) => return Ok(()),
                Err(e) => last_err = e,
            }
        } else {
            let mut one_line = Vec::with_capacity(new_password.len() + 1);
            one_line.extend_from_slice(new_password.as_bytes());
            one_line.push(b'\n');
            match run_stdin_password_cmd("/usr/bin/passwd", &["-s", username], one_line) {
                Ok(()) => return Ok(()),
                Err(e) => last_err = e,
            }
        }
    }

    Err(format!("failed to update system password: {last_err}"))
}

fn write_file_atomic_0600(path: &Path, content: &str) -> Result<(), String> {
    let parent = path
        .parent()
        .ok_or_else(|| "target path has no parent directory".to_string())?;
    let fname = path
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("shadow");
    let tmp = parent.join(format!(".{fname}.{}.{}.tmp", std::process::id(), &random_hex_token()[..8]));
    let mut f = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&tmp)
        .map_err(|e| format!("failed creating temp credential file: {e}"))?;
    let _ = f.set_permissions(fs::Permissions::from_mode(0o600));
    if let Err(e) = f.write_all(content.as_bytes()).and_then(|()| f.sync_all()) {
        drop(f);
        let _ = fs::remove_file(&tmp);
        return Err(format!("failed writing temp credential file: {e}"));
    }
    drop(f);
    fs::rename(&tmp, path).map_err(|e| {
        let _ = fs::remove_file(&tmp);
        format!("failed replacing credential file atomically: {e}")
    })
}

/// Atomically replace `username`'s hash field in a non-production/test shadow file.
fn replace_shadow_file_hash(
    shadow_path: &Path,
    username: &str,
    new_hash: &str,
) -> Result<(), String> {
    let existing = fs::read_to_string(shadow_path)
        .map_err(|e| format!("failed reading shadow file: {e}"))?;
    let mut out = String::with_capacity(existing.len() + new_hash.len() + 16);
    let mut replaced = false;

    for line in existing.lines() {
        let trimmed = line.trim();
        if !replaced && !trimmed.is_empty() && !trimmed.starts_with('#') {
            if let Some((user, after_user)) = line.split_once(':') {
                if user == username {
                    if let Some((_old_hash, rest)) = after_user.split_once(':') {
                        out.push_str(user);
                        out.push(':');
                        out.push_str(new_hash);
                        out.push(':');
                        out.push_str(rest);
                        out.push('\n');
                        replaced = true;
                        continue;
                    }
                }
            }
        }
        out.push_str(line);
        out.push('\n');
    }

    if !replaced {
        return Err("target user not found in shadow file".to_string());
    }
    write_file_atomic_0600(shadow_path, &out)
}

/// Thread-safe server-side session and CSRF manager.
pub struct AuthEngine {
    cfg: AuthConfig,
    sessions: Mutex<BTreeMap<String, SessionRecord>>,
    password_lock: Mutex<()>,
    salted_hash_override: Mutex<Option<String>>,
    login_failures: Mutex<BTreeMap<String, LoginFailureState>>,
}

impl AuthEngine {
    pub fn new(cfg: AuthConfig) -> Self {
        Self {
            cfg,
            sessions: Mutex::new(BTreeMap::new()),
            password_lock: Mutex::new(()),
            salted_hash_override: Mutex::new(None),
            login_failures: Mutex::new(BTreeMap::new()),
        }
    }

    pub fn config(&self) -> &AuthConfig {
        &self.cfg
    }

    /// Returns `true` ONLY when `SystemShadow` is configured AND the configured user has a
    /// literally empty shadow password field (`root::...`, OpenWrt fresh flash without
    /// keep-config). Missing files, missing users, locked (`!`/`*`) entries, and non-shadow
    /// credential backends strictly return `false`.
    pub fn is_password_empty(&self) -> bool {
        match &self.cfg.credential_source {
            CredentialSource::SystemShadow { shadow_path } => {
                matches!(
                    lookup_shadow_hash(shadow_path, &self.cfg.username).as_deref(),
                    Some("")
                )
            }
            CredentialSource::HashFile { .. }
            | CredentialSource::SaltedHash(_)
            | CredentialSource::Unconfigured => false,
        }
    }

    /// Verify `username` and `password` against the configured credential source without
    /// minting a session. Used by `login()` and password-change verification.
    pub fn verify_credentials(&self, username: &str, password: &str) -> bool {
        if !ct_eq(username.as_bytes(), self.cfg.username.as_bytes()) {
            return false;
        }
        match &self.cfg.credential_source {
            CredentialSource::SystemShadow { shadow_path } => {
                match lookup_shadow_hash(shadow_path, username) {
                    // OpenWrt fresh flash (`root::...`): allow login ONLY with empty password.
                    Some(ref hash) if hash.is_empty() => password.is_empty(),
                    Some(hash) => verify_stored_hash(password, &hash),
                    None => false,
                }
            }
            CredentialSource::HashFile { path } => {
                let Ok(raw) = fs::read_to_string(path) else {
                    return false;
                };
                let line = raw
                    .lines()
                    .map(str::trim)
                    .find(|l| !l.is_empty() && !l.starts_with('#'));
                let Some(entry) = line else {
                    return false;
                };
                if let Some((u, h)) = entry.split_once(':') {
                    ct_eq(u.as_bytes(), username.as_bytes()) && verify_stored_hash(password, h)
                } else {
                    verify_stored_hash(password, entry)
                }
            }
            CredentialSource::SaltedHash(initial_hash) => {
                let guard = self.salted_hash_override.lock().unwrap();
                let active_hash = guard.as_deref().unwrap_or(initial_hash.as_str());
                verify_stored_hash(password, active_hash)
            }
            CredentialSource::Unconfigured => false,
        }
    }

    /// Update the configured administrator's password safely (never echoes plaintext in argv
    /// or error messages).
    ///
    /// - Production `/etc/shadow`: pipes password to `chpasswd`/`passwd` via stdin and verifies
    ///   `/etc/shadow` now holds a non-empty hash.
    /// - Custom/test `shadow_path`: atomically replaces the user's shadow hash field using
    ///   `hash_password_salted()` (`0o600`).
    pub fn set_password(&self, new_password: &str) -> Result<(), String> {
        validate_new_password(new_password)?;
        let _guard = self.password_lock.lock().unwrap();

        match &self.cfg.credential_source {
            CredentialSource::SystemShadow { shadow_path } => {
                if shadow_path == Path::new(DEFAULT_SHADOW_PATH) {
                    set_system_shadow_password(&self.cfg.username, new_password)?;
                    match lookup_shadow_hash(shadow_path, &self.cfg.username) {
                        Some(ref h) if !h.is_empty() => {
                            #[cfg(all(target_os = "linux", target_env = "musl"))]
                            if !verify_stored_hash(new_password, h) {
                                return Err(
                                    "updated shadow hash failed post-write verification"
                                        .to_string(),
                                );
                            }
                            Ok(())
                        }
                        _ => Err("system password update did not populate shadow hash".to_string()),
                    }
                } else {
                    let salt = &random_hex_token()[..16];
                    let new_hash = hash_password_salted(new_password, salt);
                    replace_shadow_file_hash(shadow_path, &self.cfg.username, &new_hash)
                }
            }
            CredentialSource::HashFile { path } => {
                let salt = &random_hex_token()[..16];
                let new_hash = hash_password_salted(new_password, salt);
                write_file_atomic_0600(path, &format!("{}:{}\n", self.cfg.username, new_hash))
            }
            CredentialSource::SaltedHash(_) => {
                let salt = &random_hex_token()[..16];
                let new_hash = hash_password_salted(new_password, salt);
                *self.salted_hash_override.lock().unwrap() = Some(new_hash);
                Ok(())
            }
            CredentialSource::Unconfigured => {
                Err("authentication backend is unconfigured".to_string())
            }
        }
    }

    /// Update the administrator password and revoke every active session except `keep_session_id`.
    /// Returns the revoked session IDs so callers can also disconnect their SSE streams.
    pub fn set_password_keeping_session(
        &self,
        new_password: &str,
        keep_session_id: Option<&str>,
    ) -> Result<Vec<String>, String> {
        self.set_password(new_password)?;
        Ok(self.revoke_other_sessions(keep_session_id))
    }

    /// Reject login attempts from `client_ip` during its active cooldown window.
    pub fn check_login_rate_limit(&self, client_ip: &str, now_sec: u64) -> Result<(), AuthError> {
        let key = if client_ip.trim().is_empty() {
            "unknown"
        } else {
            client_ip.trim()
        };
        let mut map = self.login_failures.lock().unwrap();
        if let Some(st) = map.get(key) {
            if st.blocked_until_sec > now_sec {
                return Err(AuthError::TooManyRequests);
            }
            if st.blocked_until_sec != 0 {
                map.remove(key);
            }
        }
        Ok(())
    }

    /// Record a failed login attempt for `client_ip`, activating a 30s cooldown after 5 failures.
    pub fn record_login_failure(&self, client_ip: &str, now_sec: u64) {
        let key = if client_ip.trim().is_empty() {
            "unknown"
        } else {
            client_ip.trim()
        };
        let mut map = self.login_failures.lock().unwrap();
        map.retain(|_, st| {
            st.blocked_until_sec > now_sec
                || (st.blocked_until_sec == 0
                    && now_sec.saturating_sub(st.last_seen_sec) < LOGIN_RATE_COOLDOWN_SECS)
        });
        if map.len() >= MAX_TRACKED_LOGIN_IPS && !map.contains_key(key) {
            if let Some(oldest_key) = map
                .iter()
                .min_by_key(|(_, st)| st.last_seen_sec)
                .map(|(k, _)| k.clone())
            {
                map.remove(&oldest_key);
            }
        }
        let st = map.entry(key.to_string()).or_default();
        st.last_seen_sec = now_sec;
        st.count = st.count.saturating_add(1);
        if st.count >= LOGIN_RATE_MAX_FAILURES {
            st.blocked_until_sec = now_sec.saturating_add(LOGIN_RATE_COOLDOWN_SECS);
            st.count = 0;
        }
    }

    /// Clear failed-login tracking for `client_ip` after a successful login.
    pub fn clear_login_failures(&self, client_ip: &str) {
        let key = if client_ip.trim().is_empty() {
            "unknown"
        } else {
            client_ip.trim()
        };
        self.login_failures.lock().unwrap().remove(key);
    }

    /// Authenticate with per-IP failed-login rate limiting (5 failures -> 30s cooldown).
    pub fn login_with_ip(
        &self,
        username: &str,
        password: &str,
        client_ip: &str,
        now_sec: u64,
    ) -> Result<SessionRecord, AuthError> {
        self.check_login_rate_limit(client_ip, now_sec)?;
        match self.login(username, password, now_sec) {
            Ok(session) => {
                self.clear_login_failures(client_ip);
                Ok(session)
            }
            Err(AuthError::InvalidCredentials) => {
                self.record_login_failure(client_ip, now_sec);
                Err(AuthError::InvalidCredentials)
            }
            Err(e) => Err(e),
        }
    }

    /// Authenticate username/password and mint a new server-side session + CSRF token.
    pub fn login(
        &self,
        username: &str,
        password: &str,
        now_sec: u64,
    ) -> Result<SessionRecord, AuthError> {
        if !self.verify_credentials(username, password) {
            return Err(AuthError::InvalidCredentials);
        }

        let record = SessionRecord {
            session_id: random_hex_token(),
            username: username.to_string(),
            csrf_token: random_hex_token(),
            created_at_sec: now_sec,
            expires_at_sec: now_sec.saturating_add(self.cfg.session_ttl_secs),
        };

        let mut map = self.sessions.lock().unwrap();
        // Prune expired sessions first
        map.retain(|_, s| s.expires_at_sec > now_sec);
        if map.len() >= MAX_ACTIVE_SESSIONS {
            if let Some(oldest_key) = map
                .iter()
                .min_by_key(|(_, s)| s.created_at_sec)
                .map(|(k, _)| k.clone())
            {
                map.remove(&oldest_key);
            }
        }
        map.insert(record.session_id.clone(), record.clone());
        Ok(record)
    }

    /// Validate a session cookie against active server-side sessions.
    pub fn validate_cookie(
        &self,
        cookie_header: Option<&str>,
        now_sec: u64,
    ) -> Result<SessionRecord, AuthError> {
        let Some(hdr) = cookie_header else {
            return Err(AuthError::MissingSession);
        };
        let Some(sid) = extract_cookie(hdr, SESSION_COOKIE_NAME) else {
            return Err(AuthError::MissingSession);
        };

        let mut map = self.sessions.lock().unwrap();
        let Some(rec) = map.get(sid).cloned() else {
            return Err(AuthError::InvalidOrExpiredSession);
        };
        if rec.expires_at_sec <= now_sec {
            map.remove(sid);
            return Err(AuthError::InvalidOrExpiredSession);
        }
        Ok(rec)
    }

    /// Revoke an active session by ID. Returns true if an active session existed.
    pub fn revoke_session(&self, session_id: &str) -> bool {
        let mut map = self.sessions.lock().unwrap();
        map.remove(session_id).is_some()
    }

    /// Revoke all active sessions except `keep_session_id` and return the revoked IDs.
    pub fn revoke_other_sessions(&self, keep_session_id: Option<&str>) -> Vec<String> {
        let mut map = self.sessions.lock().unwrap();
        let revoked: Vec<String> = map
            .keys()
            .filter(|sid| Some(sid.as_str()) != keep_session_id)
            .cloned()
            .collect();
        for sid in &revoked {
            map.remove(sid);
        }
        revoked
    }

    /// Validate CSRF token, exact-scheme same-origin, and replay-mode read-only guard.
    #[allow(clippy::too_many_arguments)]
    pub fn validate_write_guard(
        &self,
        session: &SessionRecord,
        effective_host: Option<&str>,
        expected_https: bool,
        origin: Option<&str>,
        referer: Option<&str>,
        csrf_header: Option<&str>,
        view_mode: Option<&str>,
    ) -> Result<(), AuthError> {
        self.validate_write_guard_with_proxy(
            session,
            effective_host,
            None,
            expected_https,
            origin,
            referer,
            None,
            false,
            csrf_header,
            view_mode,
        )
    }

    /// Validate CSRF token, reverse-proxy-aware same-origin, and replay-mode read-only guard.
    #[allow(clippy::too_many_arguments)]
    pub fn validate_write_guard_with_proxy(
        &self,
        session: &SessionRecord,
        effective_host: Option<&str>,
        forwarded_host: Option<&str>,
        expected_https: bool,
        origin: Option<&str>,
        referer: Option<&str>,
        sec_fetch_site: Option<&str>,
        allow_proxy_host: bool,
        csrf_header: Option<&str>,
        view_mode: Option<&str>,
    ) -> Result<(), AuthError> {
        if let Some(mode) = view_mode {
            if mode.eq_ignore_ascii_case("replay") {
                return Err(AuthError::ReplayModeReadOnly);
            }
        }
        validate_same_origin_with_proxy(
            effective_host,
            forwarded_host,
            expected_https,
            origin,
            referer,
            sec_fetch_site,
            allow_proxy_host,
            false,
        )?;
        let Some(tok) = csrf_header else {
            return Err(AuthError::CsrfInvalid);
        };
        if !ct_eq(tok.as_bytes(), session.csrf_token.as_bytes()) {
            return Err(AuthError::CsrfInvalid);
        }
        Ok(())
    }

    /// Build `Set-Cookie` header with mandatory `HttpOnly; SameSite=Strict` and `Secure`.
    pub fn format_set_cookie(&self, session: &SessionRecord, forwarded_https: bool) -> String {
        let secure = if self.cfg.secure_cookie || forwarded_https {
            "; Secure"
        } else {
            ""
        };
        format!(
            "{}={}; Path=/; Max-Age={}; HttpOnly; SameSite=Strict{}",
            SESSION_COOKIE_NAME, session.session_id, self.cfg.session_ttl_secs, secure
        )
    }

    /// Build cookie-clearing `Set-Cookie` header for logout.
    pub fn format_clear_cookie(&self, forwarded_https: bool) -> String {
        let secure = if self.cfg.secure_cookie || forwarded_https {
            "; Secure"
        } else {
            ""
        };
        format!(
            "{}=; Path=/; Max-Age=0; HttpOnly; SameSite=Strict{}",
            SESSION_COOKIE_NAME, secure
        )
    }

    /// Build `Secure` cookie-clearing `Set-Cookie` header for HTTPS -> HTTP downgrade
    /// so browsers drop the previously issued `Secure` session cookie cleanly.
    pub fn format_clear_secure_cookie_downgrade() -> String {
        format!(
            "{}=; Path=/; Max-Age=0; Secure; HttpOnly; SameSite=Lax",
            SESSION_COOKIE_NAME
        )
    }

    pub fn active_session_count(&self) -> usize {
        self.sessions.lock().unwrap().len()
    }

    /// Return all non-expired active sessions (pruning stale entries).
    pub fn list_sessions(&self, now_sec: u64) -> Vec<SessionRecord> {
        let mut map = self.sessions.lock().unwrap();
        map.retain(|_, s| s.expires_at_sec > now_sec);
        let mut out: Vec<SessionRecord> = map.values().cloned().collect();
        out.sort_by_key(|s| s.created_at_sec);
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn password_change_revokes_other_sessions_and_keeps_caller() {
        let auth = AuthEngine::new(AuthConfig::for_test_only("root", "OldPass#1"));
        let keep = auth.login("root", "OldPass#1", 100).unwrap();
        let other1 = auth.login("root", "OldPass#1", 101).unwrap();
        let other2 = auth.login("root", "OldPass#1", 102).unwrap();
        assert_eq!(auth.active_session_count(), 3);

        let revoked = auth
            .set_password_keeping_session("NewPass#2", Some(&keep.session_id))
            .unwrap();
        assert_eq!(revoked.len(), 2);
        assert!(revoked.contains(&other1.session_id));
        assert!(revoked.contains(&other2.session_id));
        assert_eq!(auth.active_session_count(), 1);
        assert_eq!(auth.list_sessions(103)[0].session_id, keep.session_id);
        assert_eq!(auth.login("root", "OldPass#1", 103), Err(AuthError::InvalidCredentials));
        assert!(auth.login("root", "NewPass#2", 103).is_ok());
    }

    #[test]
    fn login_rate_limit_blocks_after_five_failures_per_ip() {
        let auth = AuthEngine::new(AuthConfig::for_test_only("root", "Secret#9"));
        for i in 0..5u64 {
            assert_eq!(
                auth.login_with_ip("root", "bad", "192.168.10.2", 1000 + i),
                Err(AuthError::InvalidCredentials)
            );
        }
        // 6th attempt within 30s cooldown returns 429 TooManyRequests even with correct password.
        let blocked = auth.login_with_ip("root", "Secret#9", "192.168.10.2", 1010);
        assert_eq!(blocked, Err(AuthError::TooManyRequests));
        assert_eq!(AuthError::TooManyRequests.status_code(), 429);
        assert_eq!(AuthError::TooManyRequests.code_str(), "RATE_LIMITED");

        // Different IP is unaffected.
        assert!(auth
            .login_with_ip("root", "Secret#9", "192.168.10.3", 1010)
            .is_ok());

        // Cooldown expires after 30s (1004 + 30 = 1034).
        assert!(auth
            .login_with_ip("root", "Secret#9", "192.168.10.2", 1034)
            .is_ok());
    }
}
