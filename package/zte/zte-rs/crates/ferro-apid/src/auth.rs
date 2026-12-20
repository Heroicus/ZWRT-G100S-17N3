// SPDX-License-Identifier: GPL-2.0-only
//! Session authentication, `HttpOnly; SameSite=Strict; Secure` cookie issuance,
//! exact-scheme Origin/Host same-origin verification, and per-session CSRF enforcement.
//!
//! Security invariants:
//! - Strictly forbids passing credentials via URL query tokens (including SSE).
//! - Zero hardcoded plaintext passwords in production defaults: `AuthConfig::default()`
//!   authenticates against `/etc/shadow` and fails closed if missing, locked (`!`/`*`),
//!   or empty.
//! - Same-Origin validation enforces exact `(scheme, host, port)` equality so HTTPS
//!   deployments reject `http://` downgrade origins (`Origin: http://router` or `:443`
//!   under `http://`).

use std::collections::BTreeMap;
use std::fs;
use std::path::PathBuf;
use std::sync::Mutex;

use crate::crypto::{ct_eq, hash_password_salted, random_hex_token, verify_password_salted};

pub const SESSION_COOKIE_NAME: &str = "ferro_session";
pub const CSRF_HEADER_NAME: &str = "x-ferro-csrf";
pub const DEFAULT_SESSION_TTL_SECS: u64 = 12 * 3600;
pub const DEFAULT_SHADOW_PATH: &str = "/etc/shadow";
const MAX_ACTIVE_SESSIONS: usize = 64;

/// Authoritative credential verification backend (zero hardcoded production passwords).
#[derive(Clone, Debug)]
pub enum CredentialSource {
    /// Production default: verify against Linux `/etc/shadow` (or sysroot-prefixed path).
    /// Supports `$sha256$<salt>$<hex>` on all platforms and standard POSIX `crypt_r(3)`
    /// (`$1$`, `$5$`, `$6$`, `$2b$`) on Linux musl targets. Fails closed on missing,
    /// empty, or locked (`!`/`*`) shadow hashes.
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
    let source = origin.or(referer);
    let Some(src_url) = source else {
        return if require_origin_header {
            Err(AuthError::OriginMismatch)
        } else {
            Ok(())
        };
    };
    let Some(host_raw) = effective_host.filter(|h| !h.trim().is_empty()) else {
        return Err(AuthError::OriginMismatch);
    };
    let expected_scheme = if expected_https { "https" } else { "http" };
    let expected_default_port = if expected_https { 443 } else { 80 };

    let Some((src_scheme, src_host, src_port)) = parse_url_origin(src_url) else {
        return Err(AuthError::OriginMismatch);
    };
    let Some((exp_host, exp_port)) = parse_host_port(host_raw, expected_default_port) else {
        return Err(AuthError::OriginMismatch);
    };

    if src_scheme == expected_scheme && src_host == exp_host && src_port == exp_port {
        Ok(())
    } else {
        Err(AuthError::OriginMismatch)
    }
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

/// Thread-safe server-side session and CSRF manager.
pub struct AuthEngine {
    cfg: AuthConfig,
    sessions: Mutex<BTreeMap<String, SessionRecord>>,
}

impl AuthEngine {
    pub fn new(cfg: AuthConfig) -> Self {
        Self {
            cfg,
            sessions: Mutex::new(BTreeMap::new()),
        }
    }

    pub fn config(&self) -> &AuthConfig {
        &self.cfg
    }

    fn verify_credentials(&self, username: &str, password: &str) -> bool {
        if !ct_eq(username.as_bytes(), self.cfg.username.as_bytes()) {
            return false;
        }
        match &self.cfg.credential_source {
            CredentialSource::SystemShadow { shadow_path } => {
                match lookup_shadow_hash(shadow_path, username) {
                    Some(hash) => verify_stored_hash(password, &hash),
                    None => false,
                }
            }
            CredentialSource::HashFile { path } => {
                let Ok(raw) = fs::read_to_string(path) else {
                    return false;
                };
                let line = raw.lines().map(str::trim).find(|l| !l.is_empty() && !l.starts_with('#'));
                let Some(entry) = line else {
                    return false;
                };
                if let Some((u, h)) = entry.split_once(':') {
                    ct_eq(u.as_bytes(), username.as_bytes()) && verify_stored_hash(password, h)
                } else {
                    verify_stored_hash(password, entry)
                }
            }
            CredentialSource::SaltedHash(hash) => verify_stored_hash(password, hash),
            CredentialSource::Unconfigured => false,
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
        if let Some(mode) = view_mode {
            if mode.eq_ignore_ascii_case("replay") {
                return Err(AuthError::ReplayModeReadOnly);
            }
        }
        validate_same_origin(effective_host, expected_https, origin, referer, false)?;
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
