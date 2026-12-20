// SPDX-License-Identifier: GPL-2.0-only
//! Session authentication, `HttpOnly; SameSite=Strict; Secure` cookie issuance,
//! Origin/Host same-origin verification, and per-session CSRF enforcement.
//!
//! Strictly forbids passing credentials via URL query tokens (including SSE).

use std::collections::BTreeMap;
use std::sync::Mutex;

use crate::crypto::{ct_eq, hash_password_salted, random_hex_token, verify_password_salted};

pub const SESSION_COOKIE_NAME: &str = "ferro_session";
pub const CSRF_HEADER_NAME: &str = "x-ferro-csrf";
pub const DEFAULT_SESSION_TTL_SECS: u64 = 12 * 3600;
const MAX_ACTIVE_SESSIONS: usize = 64;

#[derive(Clone, Debug)]
pub struct AuthConfig {
    pub require_auth: bool,
    pub username: String,
    pub password_hash: String,
    pub session_ttl_secs: u64,
    /// When true, always emit `Secure` on `Set-Cookie`. Even when false (e.g.
    /// plain local test), `X-Forwarded-Proto: https` automatically enables `Secure`.
    pub secure_cookie: bool,
}

impl AuthConfig {
    pub fn with_password(username: &str, plaintext_password: &str) -> Self {
        let salt = &random_hex_token()[..16];
        Self {
            require_auth: true,
            username: username.to_string(),
            password_hash: hash_password_salted(plaintext_password, salt),
            session_ttl_secs: DEFAULT_SESSION_TTL_SECS,
            secure_cookie: true,
        }
    }
}

impl Default for AuthConfig {
    fn default() -> Self {
        Self::with_password("root", "ferro-initial-change-me")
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

    pub const fn code_str(self) -> &'static str {
        match self {
            Self::InvalidCredentials => "invalid_credentials",
            Self::MissingSession => "missing_session",
            Self::InvalidOrExpiredSession => "invalid_or_expired_session",
            Self::QueryTokenForbidden => "query_token_forbidden",
            Self::OriginMismatch => "origin_mismatch",
            Self::CsrfInvalid => "csrf_invalid",
            Self::ReplayModeReadOnly => "replay_mode_read_only",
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

/// Extract the `host[:port]` authority portion from an `Origin` or `Referer` URL.
pub fn extract_url_authority(url: &str) -> Option<&str> {
    let rest = url
        .strip_prefix("https://")
        .or_else(|| url.strip_prefix("http://"))?;
    let authority = rest.split('/').next()?;
    if authority.is_empty() {
        None
    } else {
        Some(authority)
    }
}

/// Strip default port (`:80` / `:443`) for clean same-origin comparison.
fn normalize_host(raw: &str) -> String {
    let s = raw.trim().to_ascii_lowercase();
    if let Some(stripped) = s.strip_suffix(":443") {
        stripped.to_string()
    } else if let Some(stripped) = s.strip_suffix(":80") {
        stripped.to_string()
    } else {
        s
    }
}

/// Validate `Origin` (or `Referer` fallback) against expected `Host` / `X-Forwarded-Host`.
/// Missing both `Origin` and `Referer` is permitted ONLY for non-browser direct UDS CLI
/// calls that carry an explicit Host or none; whenever `Origin` or `Referer` IS present,
/// it MUST strictly match the effective Host.
pub fn validate_same_origin(
    effective_host: Option<&str>,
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
    let Some(host) = effective_host.filter(|h| !h.trim().is_empty()) else {
        return Err(AuthError::OriginMismatch);
    };
    let Some(src_auth) = extract_url_authority(src_url) else {
        return Err(AuthError::OriginMismatch);
    };
    if normalize_host(src_auth) == normalize_host(host) {
        Ok(())
    } else {
        Err(AuthError::OriginMismatch)
    }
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

    /// Authenticate username/password and mint a new server-side session + CSRF token.
    pub fn login(
        &self,
        username: &str,
        password: &str,
        now_sec: u64,
    ) -> Result<SessionRecord, AuthError> {
        if !ct_eq(username.as_bytes(), self.cfg.username.as_bytes())
            || !verify_password_salted(password, &self.cfg.password_hash)
        {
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

    /// Validate CSRF token and same-origin headers for a state-changing request.
    pub fn validate_write_guard(
        &self,
        session: &SessionRecord,
        effective_host: Option<&str>,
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
        validate_same_origin(effective_host, origin, referer, false)?;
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
}
