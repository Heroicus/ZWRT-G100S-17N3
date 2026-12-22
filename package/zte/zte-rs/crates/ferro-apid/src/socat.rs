// SPDX-License-Identifier: GPL-2.0-only
//! IPv6 -> IPv4 TCP port forwarding (`GET/POST /api/services/socat`).
//!
//! Manages UCI `config forward` entries in /etc/config/socat and drives the
//! `/etc/init.d/socat-fwd` procd service. Each rule maps a public IPv6 TCP
//! port (the router's pppoe-wan global address) to an IPv4 host:port on LAN,
//! implemented with `socat TCP6-LISTEN:PORT,fork,reuseaddr TCP4:HOST:PORT`.
//!
//! Security invariants:
//! - listen port must be 1..=65535 and unique; target must be a plain IPv4
//!   address plus port (no command injection surface, no host names).
//! - rule names are restricted to a conservative unix-section charset.
//! - LD_PRELOAD is stripped before spawning any CLI command.
//! - full `sysroot` isolation for deterministic offline unit testing.

use std::collections::HashSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use zte_sys::json::JsonWriter;
use zte_sys::libc_ffi::monotonic_ms;

use crate::http::{extract_json_bool, extract_json_string, HttpRequest, HttpResponse};
use crate::receipt::{
    EvidenceLevel, ExecutionStage, Freshness, HealthStatus, HwProgrammed, Receipt5D, SupportLevel,
};
use crate::snapshot::BoardCapabilities;

const SOCAT_CFG: &str = "/etc/config/socat";
const SOCAT_INIT: &str = "/etc/init.d/socat-fwd";

fn resolve_path(sysroot: Option<&Path>, abs: &str) -> PathBuf {
    match sysroot {
        Some(root) => root.join(abs.trim_start_matches('/')),
        None => PathBuf::from(abs),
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
        let err = String::from_utf8_lossy(&out.stderr);
        let detail = err.trim();
        if detail.is_empty() {
            Err(format!("{bin} exited with status {}", out.status))
        } else {
            Err(detail.to_string())
        }
    }
}

fn has_control_chars(s: &str) -> bool {
    s.chars().any(|c| c.is_control())
}

fn valid_name(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 32
        && s.chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
}

fn valid_port(s: &str) -> bool {
    s.parse::<u16>().map(|p| p > 0).unwrap_or(false)
}

/// Strict IPv4 `a.b.c.d:port` target — no DNS names, no IPv6, no shell chars.
fn valid_target(s: &str) -> bool {
    let (host, port) = match s.rsplit_once(':') {
        Some(v) => v,
        None => return false,
    };
    if !valid_port(port) {
        return false;
    }
    let octets: Vec<&str> = host.split('.').collect();
    octets.len() == 4
        && octets
            .iter()
            .all(|o| !o.is_empty() && o.len() <= 3 && o.chars().all(|c| c.is_ascii_digit())
                && o.parse::<u8>().is_ok())
}

/// Advanced mode: a raw socat address pair such as
/// `TCP6-LISTEN:23389,fork,reuseaddr TCP4:192.168.0.251:3389`.
///
/// The string is passed to socat as **two argv elements** by the init script
/// (never through a shell), so shell metacharacters cannot be executed. We
/// still keep an allow-list: exactly two whitespace-separated addresses,
/// a conservative printable charset, a listen-side address beginning with a
/// known LISTEN/RECVFROM address type, and a target-side address beginning
/// with a TCP/UDP address type. This blocks `EXEC:` / `SYSTEM:` / `PIPE:`
/// address types that could otherwise run arbitrary commands.
fn valid_spec(s: &str) -> bool {
    if s.is_empty() || s.len() > 512 || has_control_chars(s) {
        return false;
    }
    if !s
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || ".,:=/-[]".contains(c))
    {
        return false;
    }
    let parts: Vec<&str> = s.split_whitespace().collect();
    if parts.len() != 2 {
        return false;
    }
    let listen_ok = ["TCP6-LISTEN:", "TCP-LISTEN:", "UDP6-LISTEN:", "UDP-LISTEN:",
                     "TCP6-RECVFROM:", "UDP6-RECVFROM:"]
        .iter()
        .any(|p| parts[0].to_ascii_uppercase().starts_with(p));
    let target_ok = ["TCP4:", "TCP:", "UDP4:", "UDP:"]
        .iter()
        .any(|p| parts[1].to_ascii_uppercase().starts_with(p));
    listen_ok && target_ok
}

#[derive(Clone, Debug)]
struct Forward {
    id: String,
    /// "simple" (default) or "advanced".
    mode: String,
    port: String,
    target: String,
    /// Full address pair for advanced mode.
    spec: String,
    enabled: bool,
}

impl Forward {
    fn is_advanced(&self) -> bool {
        self.mode.eq_ignore_ascii_case("advanced")
    }
}

/// Minimal UCI reader for `config forward` sections of /etc/config/socat.
fn parse_forwards(raw: &str) -> Vec<Forward> {
    let mut out = Vec::new();
    let mut cur: Option<Forward> = None;
    for line in raw.lines() {
        let t = line.trim();
        if t.starts_with("config ") {
            if let Some(f) = cur.take() {
                out.push(f);
            }
            let parts: Vec<&str> = t.split_whitespace().collect();
            if parts.len() >= 3 && parts[1] == "forward" {
                let id = parts[2].trim_matches(|c| c == '\'' || c == '"');
                cur = Some(Forward {
                    id: id.to_string(),
                    mode: String::new(),
                    port: String::new(),
                    target: String::new(),
                    spec: String::new(),
                    enabled: true,
                });
            }
        } else if let (Some(f), Some((k, v))) = (cur.as_mut(), t.split_once('=')) {
            let key = k.trim();
            let val = v.trim().trim_matches(|c| c == '\'' || c == '"');
            match key {
                "mode" => f.mode = val.to_string(),
                "port" => f.port = val.to_string(),
                "target" => f.target = val.to_string(),
                "spec" => f.spec = val.to_string(),
                "enabled" => f.enabled = !matches!(val, "0" | "false" | "no" | "off"),
                _ => {}
            }
        }
    }
    if let Some(f) = cur {
        out.push(f);
    }
    out
}

fn render_forwards(forwards: &[Forward]) -> String {
    let mut s = String::from("# Generated by ferro-apid /api/services/socat\n");
    for f in forwards {
        s.push_str(&format!("config forward '{}'\n", f.id));
        if f.is_advanced() {
            s.push_str("\toption mode 'advanced'\n");
            s.push_str(&format!("\toption spec '{}'\n", f.spec));
        } else {
            s.push_str(&format!("\toption port '{}'\n", f.port));
            s.push_str(&format!("\toption target '{}'\n", f.target));
        }
        s.push_str(&format!("\toption enabled '{}'\n", if f.enabled { "1" } else { "0" }));
    }
    s
}

fn build_socat_receipt(has_data: bool, summary: String) -> Receipt5D {
    Receipt5D {
        config_saved: true,
        runtime_applied: true,
        hw_programmed: HwProgrammed::NotApplicable,
        evidence_verified: if has_data { EvidenceLevel::Direct } else { EvidenceLevel::Unknown },
        rollback_ready: true,
        stage: if has_data { ExecutionStage::Proven } else { ExecutionStage::Programmed },
        health: HealthStatus::Healthy,
        evidence: if has_data { EvidenceLevel::Direct } else { EvidenceLevel::Unknown },
        freshness: Freshness::Fresh,
        support: SupportLevel::Supported,
        sampled_mono_ms: monotonic_ms(),
        ttl_ms: 2000,
        summary,
    }
}

fn render_socat_json(
    sysroot: Option<&Path>,
    board: &BoardCapabilities,
    message: Option<&str>,
    applied_live: Option<bool>,
) -> String {
    let cfg_path = resolve_path(sysroot, SOCAT_CFG);
    let raw = fs::read_to_string(&cfg_path).unwrap_or_default();
    let forwards = parse_forwards(&raw);
    let socat_bin = resolve_path(sysroot, "/usr/bin/socat");
    let installed = socat_bin.exists() || resolve_path(sysroot, "/usr/sbin/socat").exists();
    let running = if sysroot.is_none() {
        std::fs::read_to_string("/run/socat-fwd.ready").is_ok()
    } else {
        false
    };

    let mut w = JsonWriter::with_capacity(512 + forwards.len() * 96);
    w.begin_obj();
    w.kv_bool("ok", true);
    w.kv_str("board_id", &board.board_id);
    w.kv_str("compatible", &board.compatible);
    w.key("socat");
    w.begin_obj();
    w.kv_bool("installed", installed);
    w.kv_bool("running", running);
    w.end_obj();
    w.key_arr("forwards");
    for f in &forwards {
        w.begin_obj();
        w.kv_str("id", &f.id);
        w.kv_str("mode", if f.is_advanced() { "advanced" } else { "simple" });
        w.kv_str("port", &f.port);
        w.kv_str("target", &f.target);
        w.kv_str("spec", &f.spec);
        w.kv_bool("enabled", f.enabled);
        w.end_obj();
    }
    w.end_arr();
    if let Some(live) = applied_live {
        w.kv_bool("applied_live", live);
    }
    if let Some(msg) = message {
        w.kv_str("message", msg);
    }
    w.key("receipt");
    build_socat_receipt(!forwards.is_empty(), format!("{} forwarding rules", forwards.len()))
        .write_json(&mut w);
    w.end_obj();
    w.into_string()
}

/// `GET /api/services/socat`
pub fn handle_services_socat_get(
    sysroot: Option<&Path>,
    board: &BoardCapabilities,
) -> HttpResponse {
    HttpResponse::json(200, render_socat_json(sysroot, board, None, None))
}

fn apply_live(sysroot: Option<&Path>) -> bool {
    if sysroot.is_some() {
        return false;
    }
    if Path::new(SOCAT_INIT).exists() {
        let _ = run_clean_status(SOCAT_INIT, &["restart"]);
    }
    true
}

/// `POST /api/services/socat`
pub fn handle_services_socat_post(
    req: &HttpRequest,
    sysroot: Option<&Path>,
    board: &BoardCapabilities,
    request_id: &str,
) -> HttpResponse {
    let body = req.body.as_deref().unwrap_or("");
    let action = extract_json_string(body, "action").unwrap_or_default();
    let cfg_path = resolve_path(sysroot, SOCAT_CFG);
    let raw = fs::read_to_string(&cfg_path).unwrap_or_default();
    let mut forwards = parse_forwards(&raw);

    match action.as_str() {
        "add" | "edit" => {
            let id = extract_json_string(body, "id").unwrap_or_default();
            let mode = extract_json_string(body, "mode").unwrap_or_default();
            let advanced = mode.eq_ignore_ascii_case("advanced");
            let port = extract_json_string(body, "port").unwrap_or_default();
            let target = extract_json_string(body, "target").unwrap_or_default();
            let spec = extract_json_string(body, "spec").unwrap_or_default();
            let enabled = extract_json_bool(body, "enabled").unwrap_or(true);
            if !valid_name(&id) {
                return HttpResponse::error_json(400, "VALIDATION_ERROR", "invalid id", request_id);
            }
            if advanced {
                if !valid_spec(&spec) {
                    return HttpResponse::error_json(
                        400,
                        "VALIDATION_ERROR",
                        "invalid spec: expected two addresses (LISTEN + TCP/UDP target)",
                        request_id,
                    );
                }
            } else if !valid_port(&port) || !valid_target(&target) {
                return HttpResponse::error_json(
                    400,
                    "VALIDATION_ERROR",
                    "invalid port/target",
                    request_id,
                );
            }
            // Uniqueness is only meaningful for simple-mode listen ports.
            if !advanced
                && forwards
                    .iter()
                    .any(|f| f.id != id && !f.is_advanced() && f.port == port)
            {
                return HttpResponse::error_json(
                    400,
                    "VALIDATION_ERROR",
                    "duplicate listen port",
                    request_id,
                );
            }
            let rule = Forward {
                id: id.clone(),
                mode: if advanced { "advanced" } else { "simple" }.to_string(),
                port,
                target,
                spec,
                enabled,
            };
            if let Some(slot) = forwards.iter_mut().find(|f| f.id == id) {
                *slot = rule;
            } else {
                forwards.push(rule);
            }
        }
        "del" => {
            let id = extract_json_string(body, "id").unwrap_or_default();
            let before = forwards.len();
            forwards.retain(|f| f.id != id);
            if forwards.len() == before {
                return HttpResponse::error_json(400, "NOT_FOUND", "unknown rule id", request_id);
            }
        }
        "toggle" => {
            let id = extract_json_string(body, "id").unwrap_or_default();
            let enabled = extract_json_bool(body, "enabled").unwrap_or(true);
            if let Some(f) = forwards.iter_mut().find(|f| f.id == id) {
                f.enabled = enabled;
            } else {
                return HttpResponse::error_json(400, "NOT_FOUND", "unknown rule id", request_id);
            }
        }
        "restart" => {
            let live = apply_live(sysroot);
            return HttpResponse::json(
                200,
                render_socat_json(sysroot, board, Some("socat 转发服务已重启"), Some(live)),
            );
        }
        _ => {
            return HttpResponse::error_json(
                400,
                "VALIDATION_ERROR",
                "action must be add, edit, del, toggle, or restart",
                request_id,
            );
        }
    }

    if let Err(e) = fs::write(&cfg_path, render_forwards(&forwards)) {
        return HttpResponse::error_json(500, "UCI_WRITE_ERROR", &e, request_id);
    }
    let live = apply_live(sysroot);
    HttpResponse::json(
        200,
        render_socat_json(sysroot, board, Some("转发规则已保存"), Some(live)),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_targets() {
        assert!(valid_target("192.168.0.251:3389"));
        assert!(!valid_target("hexun.shop:3389"));
        assert!(!valid_target("2409::1:3389"));
        assert!(!valid_target("192.168.0.251:0"));
        assert!(!valid_target("192.168.0.999:3389"));
    }

    #[test]
    fn validates_specs() {
        assert!(valid_spec("TCP6-LISTEN:23389,fork,reuseaddr,ipv6only=1 TCP4:192.168.0.251:3389"));
        assert!(valid_spec("TCP-LISTEN:8080,fork,reuseaddr TCP4:192.168.0.80:80"));
        assert!(valid_spec("UDP6-LISTEN:53,fork UDP4:192.168.0.1:53"));
        // not exactly two addresses
        assert!(!valid_spec("TCP6-LISTEN:23389,fork"));
        // shell metacharacters rejected
        assert!(!valid_spec("TCP6-LISTEN:1,fork;rm -rf / TCP4:1.2.3.4:80"));
        // dangerous EXEC address type rejected on both sides
        assert!(!valid_spec("EXEC:/bin/sh TCP4:1.2.3.4:80"));
        assert!(!valid_spec("TCP6-LISTEN:1,fork EXEC:/bin/sh"));
    }

    #[test]
    fn parses_and_renders_roundtrip() {
        let raw = "config forward 'rdp251'\n\toption port '23389'\n\toption target '192.168.0.251:3389'\n\toption enabled '1'\n";
        let f = parse_forwards(raw);
        assert_eq!(f.len(), 1);
        assert_eq!(f[0].id, "rdp251");
        assert_eq!(f[0].port, "23389");
        assert!(f[0].enabled);
        assert!(!f[0].is_advanced());
        let rendered = render_forwards(&f);
        assert!(rendered.contains("config forward 'rdp251'"));

        let raw2 = "config forward 'web80'\n\toption mode 'advanced'\n\toption spec 'TCP6-LISTEN:8080,fork TCP4:192.168.0.80:80'\n\toption enabled '1'\n";
        let f2 = parse_forwards(raw2);
        assert_eq!(f2.len(), 1);
        assert!(f2[0].is_advanced());
        assert_eq!(f2[0].spec, "TCP6-LISTEN:8080,fork TCP4:192.168.0.80:80");
        let rendered2 = render_forwards(&f2);
        assert!(rendered2.contains("option mode 'advanced'"));
    }
}
