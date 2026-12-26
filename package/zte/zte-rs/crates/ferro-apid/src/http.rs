// SPDX-License-Identifier: GPL-2.0-only
//! Zero-dependency HTTP/1.1 parser and canonical `openapi.yaml` response/error formatter
//! for HTTP-over-UDS.
//!
//! Hardened against HTTP request smuggling:
//! - Rejects `Transfer-Encoding` headers with `501 Not Implemented`.
//! - Rejects duplicate or malformed `Content-Length` headers with `400 Bad Request`.
//! - Enforces strict `MAX_HEADER_BYTES` (16 KiB) and `MAX_BODY_BYTES` (1 MiB) limits.

use std::collections::BTreeMap;
use std::io::{self, Read, Write};
use std::sync::atomic::{AtomicU64, Ordering};

use zte_sys::json::JsonWriter;

pub const MAX_HEADER_BYTES: usize = 16 * 1024;
pub const MAX_BODY_BYTES: usize = 1024 * 1024;
/// Maximum raw binary chunk size accepted exclusively on `POST /api/system/ota/upload`.
pub const MAX_OTA_UPLOAD_CHUNK_BYTES: usize = 2 * 1024 * 1024;
/// Maximum `.tar.gz` config archive size accepted exclusively on `POST /api/system/backup/restore`.
pub const MAX_BACKUP_RESTORE_BYTES: usize = 8 * 1024 * 1024;
/// Maximum raw file size accepted exclusively on `POST /api/services/filetransfer`.
pub const MAX_FILETRANSFER_BYTES: usize = 16 * 1024 * 1024;
/// Maximum `.apk` package archive size accepted exclusively on `POST /api/system/packages/upload`.
pub const MAX_PKG_UPLOAD_BYTES: usize = 64 * 1024 * 1024;

/// Normalize legacy `/api/v2/...` paths transparently to canonical `/api/...`.
pub fn normalize_api_path(path: &str) -> String {
    if path == "/api/v2" {
        "/api".to_string()
    } else if let Some(rest) = path.strip_prefix("/api/v2/") {
        format!("/api/{rest}")
    } else {
        path.to_string()
    }
}

static REQUEST_SEQ: AtomicU64 = AtomicU64::new(1);

/// Generate a monotonic request ID for `ApiError` envelopes and audit correlation.
pub fn next_request_id() -> String {
    let seq = REQUEST_SEQ.fetch_add(1, Ordering::Relaxed);
    format!("req-{seq:08x}")
}

/// Sanitize an optional client-supplied `X-Request-Id` header or allocate a fresh one.
pub fn resolve_request_id(header_val: Option<&str>) -> String {
    if let Some(raw) = header_val {
        let trimmed = raw.trim();
        if !trimmed.is_empty()
            && trimmed.len() <= 64
            && trimmed
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
        {
            return trimmed.to_string();
        }
    }
    next_request_id()
}

#[derive(Clone, Debug)]
pub struct HttpRequest {
    pub method: String,
    pub target: String,
    pub path: String,
    pub query: String,
    pub headers: BTreeMap<String, String>,
    pub body: Vec<u8>,
}

impl HttpRequest {
    pub fn header(&self, lower_name: &str) -> Option<&str> {
        self.headers.get(lower_name).map(|s| s.as_str())
    }

    pub fn effective_host(&self) -> Option<&str> {
        self.header("x-forwarded-host").or_else(|| self.header("host"))
    }

    pub fn is_forwarded_https(&self) -> bool {
        self.header("x-forwarded-proto")
            .map(|p| p.eq_ignore_ascii_case("https"))
            .unwrap_or(false)
    }

    pub fn request_id(&self) -> String {
        resolve_request_id(self.header("x-request-id"))
    }

    pub fn query_param(&self, key: &str) -> Option<&str> {
        if self.query.is_empty() {
            return None;
        }
        for pair in self.query.split('&') {
            if let Some((k, v)) = pair.split_once('=') {
                if k == key {
                    return Some(v);
                }
            }
        }
        None
    }

    pub fn query_param_decoded(&self, key: &str) -> Option<String> {
        self.query_param(key).map(percent_decode)
    }
}

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

/// Full RFC 3986 percent-decoding (rejects NUL `%00`, preserves invalid sequences verbatim).
pub fn percent_decode(s: &str) -> String {
    if !s.contains('%') {
        return s.to_string();
    }
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let (Some(hi), Some(lo)) = (hex_val(bytes[i + 1]), hex_val(bytes[i + 2])) {
                let decoded = (hi << 4) | lo;
                if decoded != 0 {
                    out.push(decoded);
                    i += 3;
                    continue;
                }
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8(out).unwrap_or_else(|_| s.to_string())
}

/// Decode percent-encoded URL path characters safely without unescaping path-traversal
/// or delimiter characters (`%00`, `%2F`, `%5C`, `%2E`). Fixes `encodeURIComponent(mac)` (`%3A` -> `:`).
fn percent_decode_path_safe(s: &str) -> String {
    if !s.contains('%') {
        return s.to_string();
    }
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let (Some(hi), Some(lo)) = (hex_val(bytes[i + 1]), hex_val(bytes[i + 2])) {
                let decoded = (hi << 4) | lo;
                if decoded != 0 && !matches!(decoded, b'/' | b'\\' | b'.') {
                    out.push(decoded);
                    i += 3;
                    continue;
                }
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8(out).unwrap_or_else(|_| s.to_string())
}

/// Decode safe non-delimiter escapes in query strings (notably `%3A` -> `:` for MACs)
/// while preserving `%26` (`&`) and `%3D` (`=`) so query splitting remains exact.
fn percent_decode_query_safe(s: &str) -> String {
    if !s.contains('%') {
        return s.to_string();
    }
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let (Some(hi), Some(lo)) = (hex_val(bytes[i + 1]), hex_val(bytes[i + 2])) {
                let decoded = (hi << 4) | lo;
                if decoded != 0 && !matches!(decoded, b'&' | b'=' | b'#' | b'?') {
                    out.push(decoded);
                    i += 3;
                    continue;
                }
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8(out).unwrap_or_else(|_| s.to_string())
}

#[derive(Clone, Debug)]
pub struct HttpResponse {
    pub status: u16,
    pub reason: &'static str,
    pub content_type: &'static str,
    pub extra_headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

impl HttpResponse {
    pub fn json(status: u16, body: String) -> Self {
        Self {
            status,
            reason: status_reason(status),
            content_type: "application/json; charset=utf-8",
            extra_headers: Vec::new(),
            body: body.into_bytes(),
        }
    }

    /// Canonical `openapi.yaml#ApiError` response: `{code, message, request_id, details}`.
    pub fn error_json(status: u16, code: &str, message: &str, request_id: &str) -> Self {
        let mut w = JsonWriter::with_capacity(256);
        w.begin_obj();
        w.kv_str("code", code);
        w.kv_str("message", message);
        w.kv_str("request_id", request_id);
        w.key_obj("details");
        w.end_obj();
        w.end_obj();
        Self::json(status, w.into_string()).with_header("X-Request-Id", request_id)
    }

    /// Canonical `openapi.yaml#ApiError` response with structured `details` JSON object.
    pub fn error_json_with_details(
        status: u16,
        code: &str,
        message: &str,
        request_id: &str,
        details_json: &str,
    ) -> Self {
        let mut w = JsonWriter::with_capacity(256 + details_json.len());
        w.begin_obj();
        w.kv_str("code", code);
        w.kv_str("message", message);
        w.kv_str("request_id", request_id);
        w.kv_raw("details", details_json);
        w.end_obj();
        Self::json(status, w.into_string()).with_header("X-Request-Id", request_id)
    }

    /// Canonical `openapi.yaml#ApiError` response carrying a single string reason in `details`.
    pub fn error_json_reason(
        status: u16,
        code: &str,
        message: &str,
        request_id: &str,
        reason: &str,
    ) -> Self {
        let mut d = JsonWriter::with_capacity(96);
        d.begin_obj();
        d.kv_str("reason", reason);
        d.end_obj();
        Self::error_json_with_details(status, code, message, request_id, &d.into_string())
    }

    pub fn binary(status: u16, body: Vec<u8>) -> Self {
        Self::binary_with_type(status, "application/octet-stream", body)
    }

    pub fn binary_with_type(status: u16, content_type: &'static str, body: Vec<u8>) -> Self {
        Self {
            status,
            reason: status_reason(status),
            content_type,
            extra_headers: Vec::new(),
            body,
        }
    }

    pub fn redirect(status: u16, location: &str) -> Self {
        Self {
            status,
            reason: status_reason(status),
            content_type: "text/plain; charset=utf-8",
            extra_headers: vec![("Location".to_string(), location.to_string())],
            body: Vec::new(),
        }
    }

    pub fn with_header(mut self, name: impl Into<String>, value: impl Into<String>) -> Self {
        self.extra_headers.push((name.into(), value.into()));
        self
    }

    pub fn write_to<W: Write>(&self, out: &mut W) -> io::Result<()> {
        self.write_with_body_mode(out, true)
    }

    pub fn write_head_to<W: Write>(&self, out: &mut W) -> io::Result<()> {
        self.write_with_body_mode(out, false)
    }

    fn write_with_body_mode<W: Write>(&self, out: &mut W, include_body: bool) -> io::Result<()> {
        let has_cache_ctrl = self
            .extra_headers
            .iter()
            .any(|(k, _)| k.eq_ignore_ascii_case("cache-control"));
        write!(
            out,
            "HTTP/1.1 {} {}\r\nContent-Type: {}\r\nContent-Length: {}\r\n",
            self.status,
            self.reason,
            self.content_type,
            self.body.len()
        )?;
        if !has_cache_ctrl {
            out.write_all(b"Cache-Control: no-store\r\n")?;
        }
        out.write_all(b"Connection: close\r\n")?;
        for (k, v) in &self.extra_headers {
            write!(out, "{k}: {v}\r\n")?;
        }
        out.write_all(b"\r\n")?;
        if include_body && !self.body.is_empty() {
            out.write_all(&self.body)?;
        }
        out.flush()
    }
}

pub const fn status_reason(code: u16) -> &'static str {
    match code {
        200 => "OK",
        201 => "Created",
        202 => "Accepted",
        204 => "No Content",
        302 => "Found",
        304 => "Not Modified",
        400 => "Bad Request",
        401 => "Unauthorized",
        403 => "Forbidden",
        404 => "Not Found",
        405 => "Method Not Allowed",
        409 => "Conflict",
        413 => "Payload Too Large",
        422 => "Unprocessable Content",
        429 => "Too Many Requests",
        431 => "Request Header Fields Too Large",
        500 => "Internal Server Error",
        501 => "Not Implemented",
        502 => "Bad Gateway",
        503 => "Service Unavailable",
        507 => "Insufficient Storage",
        _ => "Error",
    }
}

#[derive(Debug)]
pub enum ReadHttpError {
    Io(io::Error),
    Http(u16, &'static str, &'static str),
}

/// Read one complete HTTP/1.1 request from `stream` with strict header, body, and smuggling guards.
pub fn read_http_request<R: Read>(stream: &mut R) -> Result<HttpRequest, ReadHttpError> {
    let mut raw = Vec::with_capacity(1024);
    let mut chunk = [0u8; 1024];

    let header_end = loop {
        if let Some(pos) = find_crlf_crlf(&raw) {
            break pos;
        }
        if raw.len() > MAX_HEADER_BYTES {
            return Err(ReadHttpError::Http(
                431,
                "VALIDATION_ERROR",
                "request headers exceed 16 KiB",
            ));
        }
        let n = stream.read(&mut chunk).map_err(ReadHttpError::Io)?;
        if n == 0 {
            return Err(ReadHttpError::Http(
                400,
                "VALIDATION_ERROR",
                "unexpected EOF before headers",
            ));
        }
        raw.extend_from_slice(&chunk[..n]);
    };

    if header_end > MAX_HEADER_BYTES {
        return Err(ReadHttpError::Http(
            431,
            "VALIDATION_ERROR",
            "request headers exceed 16 KiB",
        ));
    }

    let head_str = std::str::from_utf8(&raw[..header_end - 4]).map_err(|_| {
        ReadHttpError::Http(400, "VALIDATION_ERROR", "invalid UTF-8 in headers")
    })?;
    let mut lines = head_str.split("\r\n");
    let req_line = lines.next().ok_or(ReadHttpError::Http(
        400,
        "VALIDATION_ERROR",
        "empty request line",
    ))?;
    let mut parts = req_line.split_ascii_whitespace();
    let method = parts
        .next()
        .ok_or(ReadHttpError::Http(
            400,
            "VALIDATION_ERROR",
            "missing HTTP method",
        ))?
        .to_string();
    let target = parts
        .next()
        .ok_or(ReadHttpError::Http(
            400,
            "VALIDATION_ERROR",
            "missing HTTP target",
        ))?
        .to_string();
    let version = parts.next().ok_or(ReadHttpError::Http(
        400,
        "VALIDATION_ERROR",
        "missing HTTP version",
    ))?;
    if !version.starts_with("HTTP/1.") {
        return Err(ReadHttpError::Http(
            400,
            "VALIDATION_ERROR",
            "unsupported HTTP version",
        ));
    }

    let (path, query) = match target.split_once('?') {
        Some((p, q)) => (percent_decode_path_safe(p), percent_decode_query_safe(q)),
        None => (percent_decode_path_safe(&target), String::new()),
    };

    let mut headers = BTreeMap::new();
    let mut content_length: usize = 0;
    let mut seen_content_length = false;
    let norm_path = normalize_api_path(&path);
    let is_ota_upload = method == "POST" && norm_path == "/api/system/ota/upload";
    let is_backup_restore = method == "POST" && norm_path == "/api/system/backup/restore";
    let is_filetransfer = method == "POST" && norm_path == "/api/services/filetransfer";
    let is_pkg_upload = method == "POST" && norm_path == "/api/system/packages/upload";
    let max_body_bytes = if is_pkg_upload {
        MAX_PKG_UPLOAD_BYTES
    } else if is_filetransfer {
        MAX_FILETRANSFER_BYTES
    } else if is_backup_restore {
        MAX_BACKUP_RESTORE_BYTES
    } else if is_ota_upload {
        MAX_OTA_UPLOAD_CHUNK_BYTES
    } else {
        MAX_BODY_BYTES
    };

    for line in lines {
        if line.is_empty() {
            continue;
        }
        let Some((k, v)) = line.split_once(':') else {
            return Err(ReadHttpError::Http(
                400,
                "VALIDATION_ERROR",
                "malformed HTTP header",
            ));
        };
        let key = k.trim().to_ascii_lowercase();
        let val = v.trim().to_string();

        // Smuggling defense (RFC 9112 §6.3):
        // 1. Transfer-Encoding (chunked or otherwise) is explicitly unsupported on the UDS control plane.
        if key == "transfer-encoding" {
            return Err(ReadHttpError::Http(
                501,
                "VALIDATION_ERROR",
                "Transfer-Encoding is not supported; send explicit Content-Length",
            ));
        }

        // 2. Reject duplicate, comma-separated, or non-numeric Content-Length headers.
        if key == "content-length" {
            if seen_content_length {
                return Err(ReadHttpError::Http(
                    400,
                    "VALIDATION_ERROR",
                    "duplicate Content-Length header rejected",
                ));
            }
            if val.is_empty() || !val.bytes().all(|b| b.is_ascii_digit()) {
                return Err(ReadHttpError::Http(
                    400,
                    "VALIDATION_ERROR",
                    "invalid Content-Length value",
                ));
            }
            content_length = val.parse::<usize>().map_err(|_| {
                ReadHttpError::Http(400, "VALIDATION_ERROR", "invalid Content-Length")
            })?;
            if content_length > max_body_bytes {
                return Err(ReadHttpError::Http(
                    413,
                    "VALIDATION_ERROR",
                    if is_pkg_upload {
                        "package archive exceeds 64 MiB"
                    } else if is_filetransfer {
                        "file upload exceeds 16 MiB"
                    } else if is_backup_restore {
                        "backup archive exceeds 8 MiB"
                    } else if is_ota_upload {
                        "firmware upload chunk exceeds 2 MiB"
                    } else {
                        "request body exceeds 1 MiB"
                    },
                ));
            }
            seen_content_length = true;
        }

        if key == "cookie" {
            headers
                .entry(key)
                .and_modify(|existing: &mut String| {
                    existing.push_str("; ");
                    existing.push_str(&val);
                })
                .or_insert(val);
        } else {
            headers.insert(key, val);
        }
    }

    let mut body = Vec::with_capacity(content_length.min(1024 * 1024));
    let extra = &raw[header_end..];
    if !extra.is_empty() {
        let take = extra.len().min(content_length);
        body.extend_from_slice(&extra[..take]);
    }
    let mut body_buf = [0u8; 16 * 1024];
    while body.len() < content_length {
        let want = (content_length - body.len()).min(body_buf.len());
        let n = stream.read(&mut body_buf[..want]).map_err(ReadHttpError::Io)?;
        if n == 0 {
            return Err(ReadHttpError::Http(
                400,
                "VALIDATION_ERROR",
                "unexpected EOF in request body",
            ));
        }
        body.extend_from_slice(&body_buf[..n]);
    }

    Ok(HttpRequest {
        method,
        target,
        path,
        query,
        headers,
        body,
    })
}

fn find_crlf_crlf(buf: &[u8]) -> Option<usize> {
    if buf.len() < 4 {
        return None;
    }
    for i in 3..buf.len() {
        if buf[i - 3] == b'\r' && buf[i - 2] == b'\n' && buf[i - 1] == b'\r' && buf[i] == b'\n' {
            return Some(i + 1);
        }
    }
    None
}

/// Find the JSON value slice immediately following `"key" :` (skipping whitespace).
fn find_json_value_start<'a>(json: &'a str, key: &str) -> Option<&'a str> {
    let needle = format!("\"{key}\"");
    let mut rest = json;
    while let Some(pos) = rest.find(&needle) {
        let after_key = rest[pos + needle.len()..].trim_start();
        let Some(after_colon) = after_key.strip_prefix(':') else {
            rest = &rest[pos + needle.len()..];
            continue;
        };
        return Some(after_colon.trim_start());
    }
    None
}

/// Extract a flat string value `"key": "value"` from a JSON object payload.
pub fn extract_json_string(json: &str, key: &str) -> Option<String> {
    let after_colon = find_json_value_start(json, key)?;
    let mut chars = after_colon.strip_prefix('"')?.chars();
    let mut out = String::new();
    while let Some(ch) = chars.next() {
        match ch {
            '"' => return Some(out),
            '\\' => match chars.next()? {
                '"' => out.push('"'),
                '\\' => out.push('\\'),
                '/' => out.push('/'),
                'n' => out.push('\n'),
                'r' => out.push('\r'),
                't' => out.push('\t'),
                other => out.push(other),
            },
            c => out.push(c),
        }
    }
    None
}

/// Extract a flat unsigned integer `"key": 12345` (or quoted `"12345"`) from a JSON object payload.
pub fn extract_json_u64(json: &str, key: &str) -> Option<u64> {
    let after_colon = find_json_value_start(json, key)?;
    if let Some(quoted) = after_colon.strip_prefix('"') {
        let end = quoted.bytes().take_while(|b| b.is_ascii_digit()).count();
        if end > 0 && quoted.as_bytes().get(end) == Some(&b'"') {
            return quoted[..end].parse::<u64>().ok();
        }
        return None;
    }
    let end = after_colon
        .bytes()
        .take_while(|b| b.is_ascii_digit())
        .count();
    if end == 0 {
        return None;
    }
    after_colon[..end].parse::<u64>().ok()
}

/// Extract a flat boolean `"key": true|false` from a JSON object payload.
pub fn extract_json_bool(json: &str, key: &str) -> Option<bool> {
    let after_colon = find_json_value_start(json, key)?;
    if after_colon.starts_with("true") {
        Some(true)
    } else if after_colon.starts_with("false") {
        Some(false)
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn percent_decode_handles_mac_in_path_and_query_safely() {
        assert_eq!(
            percent_decode_path_safe("/api/clients/aa%3Abb%3Acc%3Add%3Aee%3Aff/action"),
            "/api/clients/aa:bb:cc:dd:ee:ff/action"
        );
        // Traversal bytes stay encoded
        assert_eq!(percent_decode_path_safe("/api/%2e%2e%2fetc"), "/api/%2e%2e%2fetc");
        // Query decodes %3A without breaking & or =
        assert_eq!(
            percent_decode_query_safe("mac=AA%3ABB%3ACC%3ADD%3AEE%3AFF&note=a%26b%3Dc"),
            "mac=AA:BB:CC:DD:EE:FF&note=a%26b%3Dc"
        );
        assert_eq!(percent_decode("a%26b%3Dc"), "a&b=c");
        assert_eq!(normalize_api_path("/api/v2/overview"), "/api/overview");
        assert_eq!(normalize_api_path("/api/overview"), "/api/overview");
    }

    #[test]
    fn extract_json_u64_accepts_number_and_quoted_digits() {
        assert_eq!(extract_json_u64(r#"{"cachesize":8000}"#, "cachesize"), Some(8000));
        assert_eq!(extract_json_u64(r#"{"cachesize":"8000"}"#, "cachesize"), Some(8000));
        assert_eq!(extract_json_u64(r#"{"cachesize":"8000ms"}"#, "cachesize"), None);
    }

    #[test]
    fn mihomo_upload_keeps_one_mib_body_limit_even_on_v2() {
        for prefix in ["/api", "/api/v2"] {
            let raw = format!(
                "POST {prefix}/system/app-config/mihomo-upload?offset=0 HTTP/1.1\r\nHost: localhost\r\nContent-Length: {}\r\n\r\n",
                MAX_BODY_BYTES + 1
            );
            assert!(matches!(read_http_request(&mut raw.as_bytes()), Err(ReadHttpError::Http(413, _, _))));
        }
    }

    #[test]
    fn ota_upload_route_allows_2mib_chunk_while_other_routes_enforce_1mib() {
        let ok_len = 1_572_864usize; // 1.5 MiB
        let mut raw_ok = format!(
            "POST /api/system/ota/upload?offset=0&total={ok_len}&filename=fw.bin&final=1 HTTP/1.1\r\nHost: localhost\r\nContent-Length: {ok_len}\r\n\r\n"
        )
        .into_bytes();
        raw_ok.extend(std::iter::repeat_n(0x5Au8, ok_len));
        let mut cur = std::io::Cursor::new(raw_ok);
        let parsed = read_http_request(&mut cur).expect("1.5 MiB OTA upload chunk must succeed");
        assert_eq!(parsed.body.len(), ok_len);

        // > 2 MiB on OTA upload MUST be rejected with 413
        let over_2m = MAX_OTA_UPLOAD_CHUNK_BYTES + 1;
        let raw_over = format!(
            "POST /api/system/ota/upload?offset=0&total={over_2m}&filename=fw.bin&final=0 HTTP/1.1\r\nHost: localhost\r\nContent-Length: {over_2m}\r\n\r\n"
        );
        let mut cur2 = std::io::Cursor::new(raw_over.into_bytes());
        match read_http_request(&mut cur2) {
            Err(ReadHttpError::Http(413, _, _)) => {}
            other => panic!("expected 413 for >2MiB OTA chunk, got {other:?}"),
        }

        // > 1 MiB on non-upload route MUST still be rejected with 413
        let over_1m = MAX_BODY_BYTES + 1;
        let raw_other = format!(
            "POST /api/system/general HTTP/1.1\r\nHost: localhost\r\nContent-Length: {over_1m}\r\n\r\n"
        );
        let mut cur3 = std::io::Cursor::new(raw_other.into_bytes());
        match read_http_request(&mut cur3) {
            Err(ReadHttpError::Http(413, _, msg)) => assert_eq!(msg, "request body exceeds 1 MiB"),
            other => panic!("expected 413 for >1MiB regular route, got {other:?}"),
        }

        // POST /api/system/backup/restore allows up to 8 MiB and rejects > 8 MiB with 413
        let ok_bak = 2_621_440usize; // 2.5 MiB
        let mut raw_bak = format!(
            "POST /api/system/backup/restore HTTP/1.1\r\nHost: localhost\r\nContent-Length: {ok_bak}\r\n\r\n"
        )
        .into_bytes();
        raw_bak.extend(std::iter::repeat_n(0x1Fu8, ok_bak));
        let mut cur4 = std::io::Cursor::new(raw_bak);
        let parsed_bak =
            read_http_request(&mut cur4).expect("2.5 MiB backup archive restore must succeed");
        assert_eq!(parsed_bak.body.len(), ok_bak);

        let over_8m = MAX_BACKUP_RESTORE_BYTES + 1;
        let raw_bak_over = format!(
            "POST /api/system/backup/restore HTTP/1.1\r\nHost: localhost\r\nContent-Length: {over_8m}\r\n\r\n"
        );
        let mut cur5 = std::io::Cursor::new(raw_bak_over.into_bytes());
        match read_http_request(&mut cur5) {
            Err(ReadHttpError::Http(413, _, msg)) => assert_eq!(msg, "backup archive exceeds 8 MiB"),
            other => panic!("expected 413 for >8MiB backup restore, got {other:?}"),
        }

        // POST /api/services/filetransfer (and legacy /api/v2/services/filetransfer) allows up to 16 MiB
        let ok_ft = 9 * 1024 * 1024usize;
        let mut raw_ft = format!(
            "POST /api/services/filetransfer?filename=pkg.apk HTTP/1.1\r\nHost: localhost\r\nContent-Length: {ok_ft}\r\n\r\n"
        )
        .into_bytes();
        raw_ft.extend(std::iter::repeat_n(0x41u8, ok_ft));
        let mut cur6 = std::io::Cursor::new(raw_ft);
        let parsed_ft =
            read_http_request(&mut cur6).expect("9 MiB filetransfer upload must succeed");
        assert_eq!(parsed_ft.body.len(), ok_ft);

        let over_16m = MAX_FILETRANSFER_BYTES + 1;
        let raw_ft_over = format!(
            "POST /api/v2/services/filetransfer?filename=big.bin HTTP/1.1\r\nHost: localhost\r\nContent-Length: {over_16m}\r\n\r\n"
        );
        let mut cur7 = std::io::Cursor::new(raw_ft_over.into_bytes());
        match read_http_request(&mut cur7) {
            Err(ReadHttpError::Http(413, _, msg)) => assert_eq!(msg, "file upload exceeds 16 MiB"),
            other => panic!("expected 413 for >16MiB filetransfer, got {other:?}"),
        }
    }
}
