// SPDX-License-Identifier: GPL-2.0-only
//! Zero-dependency HTTP/1.1 parser and response formatter for HTTP-over-UDS.

use std::collections::BTreeMap;
use std::io::{self, Read, Write};

pub const MAX_HEADER_BYTES: usize = 16 * 1024;
pub const MAX_BODY_BYTES: usize = 1024 * 1024;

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

    pub fn error_json(status: u16, code: &str, message: &str) -> Self {
        let mut w = zte_sys::json::JsonWriter::with_capacity(128);
        w.begin_obj();
        w.kv_str("error", code);
        w.kv_str("message", message);
        w.end_obj();
        Self::json(status, w.into_string())
    }

    pub fn binary(status: u16, body: Vec<u8>) -> Self {
        Self {
            status,
            reason: status_reason(status),
            content_type: "application/octet-stream",
            extra_headers: Vec::new(),
            body,
        }
    }

    pub fn with_header(mut self, name: impl Into<String>, value: impl Into<String>) -> Self {
        self.extra_headers.push((name.into(), value.into()));
        self
    }

    pub fn write_to<W: Write>(&self, out: &mut W) -> io::Result<()> {
        write!(
            out,
            "HTTP/1.1 {} {}\r\nContent-Type: {}\r\nContent-Length: {}\r\nCache-Control: no-store\r\nConnection: close\r\n",
            self.status,
            self.reason,
            self.content_type,
            self.body.len()
        )?;
        for (k, v) in &self.extra_headers {
            write!(out, "{k}: {v}\r\n")?;
        }
        out.write_all(b"\r\n")?;
        if !self.body.is_empty() {
            out.write_all(&self.body)?;
        }
        out.flush()
    }
}

pub const fn status_reason(code: u16) -> &'static str {
    match code {
        200 => "OK",
        201 => "Created",
        204 => "No Content",
        400 => "Bad Request",
        401 => "Unauthorized",
        403 => "Forbidden",
        404 => "Not Found",
        405 => "Method Not Allowed",
        409 => "Conflict",
        413 => "Payload Too Large",
        429 => "Too Many Requests",
        431 => "Request Header Fields Too Large",
        500 => "Internal Server Error",
        503 => "Service Unavailable",
        _ => "Error",
    }
}

#[derive(Debug)]
pub enum ReadHttpError {
    Io(io::Error),
    Http(u16, &'static str),
}

/// Read one complete HTTP/1.1 request from `stream` with strict header & body bounds.
pub fn read_http_request<R: Read>(stream: &mut R) -> Result<HttpRequest, ReadHttpError> {
    let mut raw = Vec::with_capacity(1024);
    let mut chunk = [0u8; 1024];

    let header_end = loop {
        if let Some(pos) = find_crlf_crlf(&raw) {
            break pos;
        }
        if raw.len() > MAX_HEADER_BYTES {
            return Err(ReadHttpError::Http(431, "request headers exceed 16 KiB"));
        }
        let n = stream.read(&mut chunk).map_err(ReadHttpError::Io)?;
        if n == 0 {
            return Err(ReadHttpError::Http(400, "unexpected EOF before headers"));
        }
        raw.extend_from_slice(&chunk[..n]);
    };

    if header_end > MAX_HEADER_BYTES {
        return Err(ReadHttpError::Http(431, "request headers exceed 16 KiB"));
    }

    let head_str = std::str::from_utf8(&raw[..header_end - 4])
        .map_err(|_| ReadHttpError::Http(400, "invalid UTF-8 in headers"))?;
    let mut lines = head_str.split("\r\n");
    let req_line = lines
        .next()
        .ok_or(ReadHttpError::Http(400, "empty request line"))?;
    let mut parts = req_line.split_ascii_whitespace();
    let method = parts
        .next()
        .ok_or(ReadHttpError::Http(400, "missing HTTP method"))?
        .to_string();
    let target = parts
        .next()
        .ok_or(ReadHttpError::Http(400, "missing HTTP target"))?
        .to_string();
    let _version = parts
        .next()
        .ok_or(ReadHttpError::Http(400, "missing HTTP version"))?;

    let (path, query) = match target.split_once('?') {
        Some((p, q)) => (p.to_string(), q.to_string()),
        None => (target.clone(), String::new()),
    };

    let mut headers = BTreeMap::new();
    let mut content_length: usize = 0;

    for line in lines {
        if line.is_empty() {
            continue;
        }
        let Some((k, v)) = line.split_once(':') else {
            return Err(ReadHttpError::Http(400, "malformed header"));
        };
        let key = k.trim().to_ascii_lowercase();
        let val = v.trim().to_string();
        if key == "content-length" {
            content_length = val
                .parse::<usize>()
                .map_err(|_| ReadHttpError::Http(400, "invalid Content-Length"))?;
            if content_length > MAX_BODY_BYTES {
                return Err(ReadHttpError::Http(413, "request body exceeds 1 MiB"));
            }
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

    let mut body = Vec::with_capacity(content_length);
    let extra = &raw[header_end..];
    if !extra.is_empty() {
        let take = extra.len().min(content_length);
        body.extend_from_slice(&extra[..take]);
    }
    while body.len() < content_length {
        let want = (content_length - body.len()).min(chunk.len());
        let n = stream.read(&mut chunk[..want]).map_err(ReadHttpError::Io)?;
        if n == 0 {
            return Err(ReadHttpError::Http(400, "unexpected EOF in request body"));
        }
        body.extend_from_slice(&chunk[..n]);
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

/// Extract a flat string value `"key": "value"` from a JSON object payload.
pub fn extract_json_string(json: &str, key: &str) -> Option<String> {
    let needle = format!("\"{key}\"");
    let mut rest = json;
    while let Some(pos) = rest.find(&needle) {
        let after_key = rest[pos + needle.len()..].trim_start();
        let Some(after_colon) = after_key.strip_prefix(':') else {
            rest = &rest[pos + needle.len()..];
            continue;
        };
        let after_colon = after_colon.trim_start();
        let Some(mut chars) = after_colon.strip_prefix('"').map(|s| s.chars()) else {
            return None;
        };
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
        return None;
    }
    None
}
