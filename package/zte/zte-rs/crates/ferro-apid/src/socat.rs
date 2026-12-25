// SPDX-License-Identifier: GPL-2.0-only
//! Structured IPv4/IPv6 TCP/UDP port forwarding via `socat` (`GET/POST /api/services/socat`).
//!
//! Security & Wave 3 architecture invariants:
//! - Strictly structured rule schema (`proto`, `listen_addr`, `listen_port`, `dest_addr`,
//!   `dest_port`, `open_wan`) — NEVER passes raw user-supplied socat address specs, completely
//!   eliminating socat `,exec:` / `,system:` / `,lockfile=` RCE and file-write vectors.
//! - Every field is validated in Rust BEFORE touching `/etc/config/socat`, AND defensively
//!   re-validated in `/etc/init.d/socat-fwd` against hand-edited UCI files.
//! - All mutations execute atomically through Wave 3 Class B [`apply_sync_bundle`], optionally
//!   bundling `/etc/config/firewall` (`ferro_socat_<id>` WAN-input ACCEPT rules) validated by
//!   [`validate_firewall_uci`].
//! - Full `sysroot` isolation for deterministic offline unit testing; strips `LD_PRELOAD` on
//!   every live command invocation.

use std::fs;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::process::{Command, Stdio};
use std::sync::Mutex;

use ferro_common::tx::ReloadHook;
use zte_sys::json::JsonWriter;
use zte_sys::libc_ffi::monotonic_ms;

use crate::crypto::random_hex_token;
use crate::http::{
    extract_json_bool, extract_json_string, extract_json_u64, HttpRequest, HttpResponse,
};
use crate::infra::sys::{has_control_chars, scan_all_proc_pids_for_names};
use crate::infra::tx::{apply_sync_bundle, TxBundle, TxError, TxFileChange};
use crate::infra::tx_schema::validate_firewall_uci;
use crate::infra::uci::{is_uci_truthy, UciDoc, UciDocSection as UciSection};
use crate::receipt::{
    EvidenceLevel, ExecutionStage, Freshness, HealthStatus, HwProgrammed, Receipt5D, SupportLevel,
};
use crate::snapshot::{resolve_in_sysroot, BoardCapabilities};

const SOCAT_CFG: &str = "/etc/config/socat";
const SOCAT_BIN: &str = "/usr/bin/socat";
const SOCAT_INIT: &str = "/etc/init.d/socat-fwd";
const FIREWALL_CFG: &str = "/etc/config/firewall";
const FW_RULE_PREFIX: &str = "ferro_socat_";
const MAX_SOCAT_RULES: usize = 64;

static SOCAT_LOCK: Mutex<()> = Mutex::new(());

#[derive(Clone, Debug, PartialEq, Eq)]
struct SocatRule {
    id: String,
    name: String,
    enabled: bool,
    proto: String,
    listen_addr: String,
    listen_port: u16,
    dest_addr: String,
    dest_port: u16,
    open_wan: bool,
}

impl SocatRule {
    fn is_udp(&self) -> bool {
        self.proto.starts_with("udp")
    }

    fn transport(&self) -> &'static str {
        if self.is_udp() {
            "udp"
        } else {
            "tcp"
        }
    }

    fn effective_v4(&self) -> bool {
        match self.proto.as_str() {
            "tcp4" | "udp4" => true,
            "tcp6" | "udp6" => false,
            _ => {
                if self.listen_addr.is_empty() || self.listen_addr == "::" {
                    true
                } else {
                    self.listen_addr.parse::<Ipv4Addr>().is_ok()
                }
            }
        }
    }

    fn effective_v6(&self) -> bool {
        match self.proto.as_str() {
            "tcp6" | "udp6" => true,
            "tcp4" | "udp4" => false,
            _ => {
                if self.listen_addr.is_empty() || self.listen_addr == "::" {
                    true
                } else {
                    self.listen_addr.parse::<Ipv6Addr>().is_ok()
                }
            }
        }
    }

    fn firewall_family(&self) -> &'static str {
        match (self.effective_v4(), self.effective_v6()) {
            (true, false) => "ipv4",
            (false, true) => "ipv6",
            _ => "any",
        }
    }

    fn is_wildcard_listen(&self) -> bool {
        matches!(self.listen_addr.as_str(), "" | "0.0.0.0" | "::")
    }
}

fn rules_listen_conflict(a: &SocatRule, b: &SocatRule) -> bool {
    if !a.enabled || !b.enabled || a.id == b.id {
        return false;
    }
    if a.is_udp() != b.is_udp() || a.listen_port != b.listen_port {
        return false;
    }
    let family_overlap =
        (a.effective_v4() && b.effective_v4()) || (a.effective_v6() && b.effective_v6());
    if !family_overlap {
        return false;
    }
    a.is_wildcard_listen() || b.is_wildcard_listen() || a.listen_addr == b.listen_addr
}

/// Strictly validate a UCI section ID for `/etc/config/socat` (`^[A-Za-z0-9_]{1,32}$`,
/// reserving `"global"`). Hyphens are rejected because OpenWrt `libuci` named sections only
/// allow `[A-Za-z0-9_]`.
pub fn is_valid_socat_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 32
        && !id.eq_ignore_ascii_case("global")
        && id.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
}

/// Strictly validate a display rule name (1..=64 bytes, no control chars, no UCI/shell quotes
/// or command metacharacters).
pub fn is_valid_socat_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 64
        && !has_control_chars(name)
        && !name.bytes().any(|b| {
            matches!(
                b,
                b'\'' | b'"' | b'\\' | b'`' | b'$' | b';' | b'|' | b'&' | b'<' | b'>'
            )
        })
}

/// Strict protocol allowlist (`tcp`, `tcp4`, `tcp6`, `udp`, `udp4`, `udp6`).
pub fn is_valid_socat_proto(proto: &str) -> bool {
    matches!(proto, "tcp" | "tcp4" | "tcp6" | "udp" | "udp4" | "udp6")
}

/// Strict RFC 1123 hostname validator (rejects numeric-only TLDs such as `999.999.999.999`,
/// underscores, commas, slashes, colons, whitespace, and control chars).
pub fn is_valid_rfc1123_hostname(host: &str) -> bool {
    if host.is_empty()
        || host.len() > 253
        || host.starts_with('.')
        || host.ends_with('.')
        || host.contains("..")
    {
        return false;
    }
    if !host
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-')
    {
        return false;
    }
    let mut last_label = "";
    for label in host.split('.') {
        if label.is_empty() || label.len() > 63 {
            return false;
        }
        let bytes = label.as_bytes();
        if !bytes[0].is_ascii_alphanumeric() || !bytes[bytes.len() - 1].is_ascii_alphanumeric() {
            return false;
        }
        last_label = label;
    }
    // RFC 3696 §2: top-level label must not be all-numeric (prevents accepting invalid IPv4).
    last_label.bytes().any(|b| b.is_ascii_alphabetic())
}

/// Strictly validate `dest_addr` as a canonical IPv4, IPv6, or RFC 1123 hostname.
/// Blocks every socat option/command injection character (`,`, `/`, `;`, `$`, backticks, quotes,
/// whitespace, `=`, etc.) at the parser boundary.
pub fn validate_socat_dest_addr(addr: &str) -> Result<String, &'static str> {
    if addr.is_empty() || addr.len() > 253 || has_control_chars(addr) {
        return Err("dest_addr must be a valid IPv4, IPv6, or RFC 1123 hostname");
    }
    if !addr
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b':' | b'-'))
    {
        return Err("dest_addr contains forbidden characters");
    }
    if let Ok(v4) = addr.parse::<Ipv4Addr>() {
        return Ok(v4.to_string());
    }
    if let Ok(v6) = addr.parse::<Ipv6Addr>() {
        return Ok(v6.to_string());
    }
    if is_valid_rfc1123_hostname(addr) {
        return Ok(addr.to_ascii_lowercase());
    }
    Err("dest_addr must be a valid IPv4, IPv6, or RFC 1123 hostname")
}

/// Strictly validate `listen_addr` (`""`, `"0.0.0.0"`, `"::"`, or a valid IPv4/IPv6 matching `proto`).
pub fn validate_socat_listen_addr(addr: &str, proto: &str) -> Result<String, &'static str> {
    if addr.is_empty() {
        return Ok(String::new());
    }
    if addr.len() > 45
        || has_control_chars(addr)
        || !addr
            .bytes()
            .all(|b| b.is_ascii_hexdigit() || b == b'.' || b == b':')
    {
        return Err("listen_addr must be empty, 0.0.0.0, ::, or a valid IP address");
    }
    if let Ok(v4) = addr.parse::<Ipv4Addr>() {
        if matches!(proto, "tcp6" | "udp6") {
            return Err("IPv4 listen_addr is incompatible with tcp6/udp6");
        }
        return Ok(v4.to_string());
    }
    if let Ok(v6) = addr.parse::<Ipv6Addr>() {
        if matches!(proto, "tcp4" | "udp4") {
            return Err("IPv6 listen_addr is incompatible with tcp4/udp4");
        }
        return Ok(v6.to_string());
    }
    Err("listen_addr must be empty, 0.0.0.0, ::, or a valid IP address")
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
    extract_json_u64(json, key).map(|n| n != 0)
}

fn extract_port_flexible(json: &str, key: &str) -> Option<u16> {
    if let Some(n) = extract_json_u64(json, key) {
        return (1..=65535).contains(&n).then_some(n as u16);
    }
    if let Some(s) = extract_json_string(json, key) {
        let trimmed = s.trim();
        if !trimmed.is_empty() && trimmed.bytes().all(|b| b.is_ascii_digit()) {
            if let Ok(n) = trimmed.parse::<u16>() {
                if n >= 1 {
                    return Some(n);
                }
            }
        }
    }
    None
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
            Err(format!(
                "{bin} exited with status {}",
                out.status
                    .code()
                    .map(|c| c.to_string())
                    .unwrap_or_else(|| "signal".to_string())
            ))
        } else {
            Err(format!("{bin} failed: {detail}"))
        }
    }
}

fn existing_file_mode(path: &Path, default_mode: u32) -> u32 {
    fs::metadata(path)
        .ok()
        .map(|m| m.permissions().mode() & 0o777)
        .filter(|&m| m != 0)
        .unwrap_or(default_mode)
}

fn parse_socat_config(raw: &str) -> (bool, Vec<SocatRule>) {
    let doc = UciDoc::parse(raw);
    let global_enabled = doc
        .first_by_type("global")
        .and_then(|s| s.get_option("enabled"))
        .map(|v| is_uci_truthy(Some(v)))
        .unwrap_or(true);

    let mut rules = Vec::new();
    for (idx, sec) in doc
        .sections
        .iter()
        .filter(|s| s.stype == "forward")
        .enumerate()
    {
        let id = sec
            .name
            .clone()
            .filter(|s| is_valid_socat_id(s))
            .unwrap_or_else(|| format!("fwd_{idx}"));
        let name = sec
            .get_option("name")
            .filter(|s| !s.is_empty())
            .unwrap_or(&id)
            .to_string();
        let proto = sec
            .get_option("proto")
            .unwrap_or("tcp6")
            .trim()
            .to_ascii_lowercase();
        let listen_addr = sec
            .get_option("listen_addr")
            .unwrap_or("")
            .trim()
            .to_string();
        let listen_port = sec
            .get_option("listen_port")
            .and_then(|v| v.trim().parse::<u16>().ok())
            .unwrap_or(0);
        let dest_addr = sec
            .get_option("dest_addr")
            .unwrap_or("")
            .trim()
            .to_string();
        let dest_port = sec
            .get_option("dest_port")
            .and_then(|v| v.trim().parse::<u16>().ok())
            .unwrap_or(0);
        let enabled = sec
            .get_option("enabled")
            .map(|v| is_uci_truthy(Some(v)))
            .unwrap_or(true);
        let open_wan = is_uci_truthy(sec.get_option("open_wan"));

        if !is_valid_socat_proto(&proto) || listen_port == 0 || dest_port == 0 || dest_addr.is_empty()
        {
            continue;
        }
        rules.push(SocatRule {
            id,
            name,
            enabled,
            proto,
            listen_addr,
            listen_port,
            dest_addr,
            dest_port,
            open_wan,
        });
    }
    (global_enabled, rules)
}

fn render_socat_uci(global_enabled: bool, rules: &[SocatRule]) -> String {
    let mut doc = UciDoc::parse(
        "# FerroOS Socat IPv4/IPv6 Port Forward configuration\n\
         # Managed by ferro-apid (/api/services/socat)\n",
    );
    let g = doc.ensure_by_type_mut("global", "global");
    g.set_option("enabled", if global_enabled { "1" } else { "0" });

    for r in rules {
        let mut sec = UciSection::new_named("forward", &r.id);
        sec.set_option("name", &r.name);
        sec.set_option("enabled", if r.enabled { "1" } else { "0" });
        sec.set_option("proto", &r.proto);
        if !r.listen_addr.is_empty() {
            sec.set_option("listen_addr", &r.listen_addr);
        }
        sec.set_option("listen_port", &r.listen_port.to_string());
        sec.set_option("dest_addr", &r.dest_addr);
        sec.set_option("dest_port", &r.dest_port.to_string());
        sec.set_option("open_wan", if r.open_wan { "1" } else { "0" });
        doc.sections.push(sec);
    }
    doc.render()
}

/// Pre-commit in-memory schema validator for `/etc/config/socat` (invoked by `apply_sync_bundle`).
fn validate_socat_uci(files: &[TxFileChange]) -> Result<(), TxError> {
    let change = files
        .iter()
        .find(|f| f.path == Path::new(SOCAT_CFG) || f.path.to_string_lossy().ends_with(SOCAT_CFG))
        .ok_or_else(|| TxError::validation("socat bundle missing /etc/config/socat"))?;
    let bytes = change
        .content
        .as_deref()
        .ok_or_else(|| TxError::validation("socat UCI staged content missing"))?;
    let raw = std::str::from_utf8(bytes)
        .map_err(|_| TxError::validation("socat UCI is not valid UTF-8"))?;
    let doc = UciDoc::parse(raw);

    let mut parsed = Vec::new();
    for sec in doc.sections.iter().filter(|s| s.stype == "forward") {
        let Some(id) = sec.name.as_deref() else {
            return Err(TxError::validation("socat forward section must be named"));
        };
        if !is_valid_socat_id(id) {
            return Err(TxError::validation(format!("invalid socat rule id '{id}'")));
        }
        let name = sec.get_option("name").unwrap_or(id);
        if !is_valid_socat_name(name) {
            return Err(TxError::validation(format!(
                "invalid socat rule name for '{id}'"
            )));
        }
        let proto = sec.get_option("proto").unwrap_or("");
        if !is_valid_socat_proto(proto) {
            return Err(TxError::validation(format!(
                "invalid socat proto '{proto}' for '{id}'"
            )));
        }
        let listen_addr = sec.get_option("listen_addr").unwrap_or("");
        let norm_listen = validate_socat_listen_addr(listen_addr, proto)
            .map_err(TxError::validation)?;
        let listen_port = sec
            .get_option("listen_port")
            .and_then(|v| v.parse::<u16>().ok())
            .filter(|&p| p >= 1)
            .ok_or_else(|| TxError::validation(format!("invalid listen_port for '{id}'")))?;
        let dest_addr = sec.get_option("dest_addr").unwrap_or("");
        let norm_dest = validate_socat_dest_addr(dest_addr).map_err(TxError::validation)?;
        let dest_port = sec
            .get_option("dest_port")
            .and_then(|v| v.parse::<u16>().ok())
            .filter(|&p| p >= 1)
            .ok_or_else(|| TxError::validation(format!("invalid dest_port for '{id}'")))?;
        let enabled = sec
            .get_option("enabled")
            .map(|v| is_uci_truthy(Some(v)))
            .unwrap_or(true);
        let open_wan = is_uci_truthy(sec.get_option("open_wan"));
        parsed.push(SocatRule {
            id: id.to_string(),
            name: name.to_string(),
            enabled,
            proto: proto.to_string(),
            listen_addr: norm_listen,
            listen_port,
            dest_addr: norm_dest,
            dest_port,
            open_wan,
        });
    }
    for i in 0..parsed.len() {
        for j in (i + 1)..parsed.len() {
            if parsed[i].id == parsed[j].id {
                return Err(TxError::validation(format!(
                    "duplicate socat rule id '{}'",
                    parsed[i].id
                )));
            }
            if rules_listen_conflict(&parsed[i], &parsed[j]) {
                return Err(TxError::conflict(
                    "CONFLICT",
                    format!(
                        "监听端口 {} ({}) 与规则「{}」冲突",
                        parsed[j].listen_port, parsed[j].proto, parsed[i].name
                    ),
                ));
            }
        }
    }
    Ok(())
}

fn doc_has_lan_zone(doc: &UciDoc) -> bool {
    doc.sections
        .iter()
        .any(|s| s.stype == "zone" && s.get_option("name").or(s.name.as_deref()) == Some("lan"))
}

/// Reconcile managed `ferro_socat_<id>` WAN-input firewall rules in `/etc/config/firewall`.
/// Returns `(Some(rendered_firewall), has_lan_zone, mode)` ONLY when `/etc/config/firewall`
/// actually needs to change.
fn stage_socat_firewall(
    sysroot: Option<&Path>,
    global_enabled: bool,
    rules: &[SocatRule],
) -> (Option<String>, bool, u32) {
    let fw_path = resolve_in_sysroot(sysroot, FIREWALL_CFG);
    let fw_exists = fw_path.exists();
    let any_wanted = global_enabled && rules.iter().any(|r| r.enabled && r.open_wan);
    if !fw_exists && !any_wanted {
        return (None, false, 0o644);
    }

    let mode = existing_file_mode(&fw_path, 0o644);
    let raw = fs::read_to_string(&fw_path).unwrap_or_default();
    let mut doc = UciDoc::parse(&raw);
    let has_lan = doc_has_lan_zone(&doc);
    let before = doc.render();

    // Remove stale managed rules first.
    doc.sections.retain(|s| {
        if s.stype != "rule" {
            return true;
        }
        let Some(sec_name) = s.name.as_deref() else {
            return true;
        };
        let Some(rule_id) = sec_name.strip_prefix(FW_RULE_PREFIX) else {
            return true;
        };
        global_enabled
            && rules
                .iter()
                .any(|r| r.id == rule_id && r.enabled && r.open_wan)
    });

    if global_enabled {
        for r in rules.iter().filter(|r| r.enabled && r.open_wan) {
            let fw_id = format!("{FW_RULE_PREFIX}{}", r.id);
            let fw_name = format!("Ferro-Socat-{}", r.id);
            let port_str = r.listen_port.to_string();
            let proto_str = r.transport();
            let family_str = r.firewall_family();

            let sec = if doc.find_named("rule", &fw_id).is_some() {
                doc.find_named_mut("rule", &fw_id).unwrap()
            } else {
                doc.sections.push(UciSection::new_named("rule", &fw_id));
                doc.sections.last_mut().unwrap()
            };
            sec.set_option("name", &fw_name);
            sec.set_option("src", "wan");
            sec.set_option("proto", proto_str);
            sec.set_option("dest_port", &port_str);
            sec.set_option("family", family_str);
            sec.set_option("target", "ACCEPT");
            sec.set_option("enabled", "1");
        }
    }

    let after = doc.render();
    if after == before {
        (None, has_lan, mode)
    } else {
        (Some(after), has_lan, mode)
    }
}

fn build_socat_receipt(has_data: bool, summary: String) -> Receipt5D {
    Receipt5D {
        config_saved: true,
        runtime_applied: true,
        hw_programmed: HwProgrammed::NotApplicable,
        evidence_verified: if has_data {
            EvidenceLevel::Direct
        } else {
            EvidenceLevel::Unknown
        },
        rollback_ready: true,
        stage: if has_data {
            ExecutionStage::Proven
        } else {
            ExecutionStage::Programmed
        },
        health: HealthStatus::Healthy,
        evidence: if has_data {
            EvidenceLevel::Direct
        } else {
            EvidenceLevel::Unknown
        },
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
    extra_action: Option<&str>,
    applied_live: Option<bool>,
    message: Option<&str>,
) -> String {
    let cfg_path = resolve_in_sysroot(sysroot, SOCAT_CFG);
    let raw = fs::read_to_string(&cfg_path).unwrap_or_default();
    let (global_enabled, rules) = parse_socat_config(&raw);
    let installed = resolve_in_sysroot(sysroot, SOCAT_BIN).is_file();
    let pids = scan_all_proc_pids_for_names(&resolve_in_sysroot(sysroot, "/proc"), &["socat"]);
    let active_instances = pids.len() as u64;
    let running = !pids.is_empty();

    let mut w = JsonWriter::with_capacity(512 + rules.len() * 144);
    w.begin_obj();
    w.kv_bool("ok", true);
    w.kv_str("board_id", &board.board_id);
    w.kv_str("compatible", &board.compatible);
    w.kv_bool("installed", installed);
    w.kv_bool("enabled", global_enabled);
    w.kv_bool("running", running);
    w.kv_u64("active_instances", active_instances);

    w.key_obj("socat");
    w.kv_bool("installed", installed);
    w.kv_bool("enabled", global_enabled);
    w.kv_bool("running", running);
    w.kv_u64("active_instances", active_instances);
    w.kv_str("install_pkg", "socat");
    w.end_obj();

    w.key_arr("rules");
    for r in &rules {
        w.begin_obj();
        w.kv_str("id", &r.id);
        w.kv_str("name", &r.name);
        w.kv_bool("enabled", r.enabled);
        w.kv_str("proto", &r.proto);
        w.kv_str("listen_addr", &r.listen_addr);
        w.kv_u64("listen_port", r.listen_port as u64);
        w.kv_str("dest_addr", &r.dest_addr);
        w.kv_u64("dest_port", r.dest_port as u64);
        w.kv_bool("open_wan", r.open_wan);
        w.end_obj();
    }
    w.end_arr();

    if let Some(act) = extra_action {
        w.kv_str("action", act);
    }
    if let Some(live) = applied_live {
        w.kv_bool("applied_live", live);
    }
    if let Some(msg) = message {
        w.kv_str("message", msg);
    }
    w.key("receipt");
    build_socat_receipt(
        installed || !rules.is_empty() || cfg_path.exists(),
        format!(
            "{} forwarding rule(s), socat {}",
            rules.len(),
            if !installed {
                "not installed"
            } else if running {
                "running"
            } else {
                "stopped"
            }
        ),
    )
    .write_json(&mut w);
    w.end_obj();
    w.into_string()
}

fn commit_socat_bundle(
    sysroot: Option<&Path>,
    global_enabled: bool,
    rules: &[SocatRule],
) -> Result<bool, TxError> {
    let socat_rendered = render_socat_uci(global_enabled, rules);
    let (fw_opt, fw_has_lan, fw_mode) = stage_socat_firewall(sysroot, global_enabled, rules);
    let fw_changed = fw_opt.is_some();
    let check_fw_schema = fw_changed && (sysroot.is_none() || fw_has_lan);

    let mut bundle = TxBundle::new("services_socat").with_file(TxFileChange::uci(
        "socat",
        SOCAT_CFG,
        socat_rendered,
        0o600,
    ));
    if let Some(fw_rendered) = fw_opt {
        bundle = bundle
            .with_file(TxFileChange::uci(
                "firewall",
                FIREWALL_CFG,
                fw_rendered,
                fw_mode,
            ))
            .with_hook(ReloadHook::Firewall);
    }

    let should_run = global_enabled && rules.iter().any(|r| r.enabled);
    apply_sync_bundle(
        sysroot,
        &bundle,
        |files| {
            validate_socat_uci(files)?;
            if check_fw_schema {
                validate_firewall_uci(files, sysroot)?;
            }
            Ok(())
        },
        || {
            if sysroot.is_none() {
                if fw_changed && Path::new("/etc/init.d/firewall").exists() {
                    run_clean_status("/etc/init.d/firewall", &["reload"])?;
                }
                if Path::new(SOCAT_INIT).exists() {
                    if should_run && Path::new(SOCAT_BIN).is_file() {
                        let _ = run_clean_status(SOCAT_INIT, &["enable"]);
                        run_clean_status(SOCAT_INIT, &["restart"])?;
                    } else {
                        let _ = run_clean_status(SOCAT_INIT, &["stop"]);
                    }
                }
            }
            Ok(())
        },
    )?;

    Ok(sysroot.is_none())
}

/// `GET /api/services/socat` — list `socat` installation/runtime status and forwarding rules.
pub fn handle_services_socat_get(
    sysroot: Option<&Path>,
    board: &BoardCapabilities,
) -> HttpResponse {
    HttpResponse::json(200, render_socat_json(sysroot, board, None, None, None))
}

/// `POST /api/services/socat` — manage structured IPv4/IPv6 port forwarding rules via Wave 3
/// Class B [`apply_sync_bundle`].
pub fn handle_services_socat_post(
    req: &HttpRequest,
    sysroot: Option<&Path>,
    board: &BoardCapabilities,
    request_id: &str,
) -> HttpResponse {
    let body = String::from_utf8_lossy(&req.body);
    let action = extract_json_string(&body, "action")
        .unwrap_or_default()
        .trim()
        .to_ascii_lowercase();

    let _guard = SOCAT_LOCK.lock().unwrap();
    let cfg_path = resolve_in_sysroot(sysroot, SOCAT_CFG);
    let raw = fs::read_to_string(&cfg_path).unwrap_or_default();
    let (mut global_enabled, mut rules) = parse_socat_config(&raw);
    let installed = resolve_in_sysroot(sysroot, SOCAT_BIN).is_file();

    match action.as_str() {
        "set_global" => {
            let Some(enabled) = extract_bool_flexible(&body, "enabled") else {
                return HttpResponse::error_json(
                    400,
                    "VALIDATION_ERROR",
                    "set_global requires boolean enabled",
                    request_id,
                );
            };
            global_enabled = enabled;
            let applied_live = match commit_socat_bundle(sysroot, global_enabled, &rules) {
                Ok(live) => live,
                Err(e) => return e.to_http_response(request_id),
            };
            let msg = if global_enabled {
                if installed {
                    "Socat 端口转发服务已启用"
                } else {
                    "配置已启用；尚未安装 socat，请先在软件商店一键安装"
                }
            } else {
                "Socat 端口转发服务已停用"
            };
            HttpResponse::json(
                200,
                render_socat_json(sysroot, board, Some("set_global"), Some(applied_live), Some(msg)),
            )
        }
        "add" | "edit" | "save" => {
            let req_id_raw = extract_json_string(&body, "id")
                .map(|s| s.trim().to_string())
                .unwrap_or_default();
            let id = if req_id_raw.is_empty() {
                if action == "edit" {
                    return HttpResponse::error_json(
                        400,
                        "VALIDATION_ERROR",
                        "edit requires rule id",
                        request_id,
                    );
                }
                format!("fwd_{}", &random_hex_token()[..8])
            } else {
                if !is_valid_socat_id(&req_id_raw) {
                    return HttpResponse::error_json(
                        400,
                        "VALIDATION_ERROR",
                        "rule id must match ^[A-Za-z0-9_]{1,32}$ (cannot be 'global')",
                        request_id,
                    );
                }
                req_id_raw
            };

            let existing_pos = rules.iter().position(|r| r.id == id);
            if action == "add" && existing_pos.is_some() {
                return HttpResponse::error_json(
                    409,
                    "CONFLICT",
                    "转发规则 ID 已存在",
                    request_id,
                );
            }
            if action == "edit" && existing_pos.is_none() {
                return HttpResponse::error_json(
                    404,
                    "NOT_FOUND",
                    "未找到指定的转发规则",
                    request_id,
                );
            }
            if existing_pos.is_none() && rules.len() >= MAX_SOCAT_RULES {
                return HttpResponse::error_json(
                    400,
                    "VALIDATION_ERROR",
                    "转发规则数量已达上限 (64)",
                    request_id,
                );
            }

            let name_raw = extract_json_string(&body, "name")
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| id.clone());
            if !is_valid_socat_name(&name_raw) {
                return HttpResponse::error_json(
                    400,
                    "VALIDATION_ERROR",
                    "规则名称包含非法控制或引号字符（最多 64 字节）",
                    request_id,
                );
            }

            let proto = extract_json_string(&body, "proto")
                .map(|s| s.trim().to_ascii_lowercase())
                .unwrap_or_default();
            if !is_valid_socat_proto(&proto) {
                return HttpResponse::error_json(
                    400,
                    "VALIDATION_ERROR",
                    "proto must be one of tcp, tcp4, tcp6, udp, udp4, udp6",
                    request_id,
                );
            }

            let listen_addr_raw = extract_json_string(&body, "listen_addr")
                .map(|s| s.trim().to_string())
                .unwrap_or_default();
            let listen_addr = match validate_socat_listen_addr(&listen_addr_raw, &proto) {
                Ok(v) => v,
                Err(msg) => {
                    return HttpResponse::error_json(400, "VALIDATION_ERROR", msg, request_id);
                }
            };

            let Some(listen_port) = extract_port_flexible(&body, "listen_port") else {
                return HttpResponse::error_json(
                    400,
                    "VALIDATION_ERROR",
                    "listen_port must be an integer between 1 and 65535",
                    request_id,
                );
            };

            let dest_addr_raw = extract_json_string(&body, "dest_addr")
                .map(|s| s.trim().to_string())
                .unwrap_or_default();
            let dest_addr = match validate_socat_dest_addr(&dest_addr_raw) {
                Ok(v) => v,
                Err(msg) => {
                    return HttpResponse::error_json(400, "VALIDATION_ERROR", msg, request_id);
                }
            };

            let Some(dest_port) = extract_port_flexible(&body, "dest_port") else {
                return HttpResponse::error_json(
                    400,
                    "VALIDATION_ERROR",
                    "dest_port must be an integer between 1 and 65535",
                    request_id,
                );
            };

            let enabled = extract_bool_flexible(&body, "enabled").unwrap_or(true);
            let open_wan = extract_bool_flexible(&body, "open_wan").unwrap_or(false);

            let rule = SocatRule {
                id: id.clone(),
                name: name_raw.clone(),
                enabled,
                proto,
                listen_addr,
                listen_port,
                dest_addr,
                dest_port,
                open_wan,
            };

            if let Some(conflict) = rules.iter().find(|r| rules_listen_conflict(r, &rule)) {
                return HttpResponse::error_json(
                    409,
                    "CONFLICT",
                    &format!(
                        "监听端口 {} ({}) 与规则「{}」冲突",
                        rule.listen_port, rule.proto, conflict.name
                    ),
                    request_id,
                );
            }

            if let Some(idx) = existing_pos {
                rules[idx] = rule;
            } else {
                rules.push(rule);
            }

            let applied_live = match commit_socat_bundle(sysroot, global_enabled, &rules) {
                Ok(live) => live,
                Err(e) => return e.to_http_response(request_id),
            };
            let msg = if installed {
                format!("转发规则「{name_raw}」已保存")
            } else {
                format!("转发规则「{name_raw}」已保存（尚未安装 socat，请先前往软件商店安装）")
            };
            HttpResponse::json(
                200,
                render_socat_json(
                    sysroot,
                    board,
                    Some(&action),
                    Some(applied_live),
                    Some(&msg),
                ),
            )
        }
        "toggle" => {
            let id = extract_json_string(&body, "id")
                .map(|s| s.trim().to_string())
                .unwrap_or_default();
            if !is_valid_socat_id(&id) {
                return HttpResponse::error_json(
                    400,
                    "VALIDATION_ERROR",
                    "invalid rule id",
                    request_id,
                );
            }
            let Some(idx) = rules.iter().position(|r| r.id == id) else {
                return HttpResponse::error_json(
                    404,
                    "NOT_FOUND",
                    "未找到指定的转发规则",
                    request_id,
                );
            };
            let enabled = extract_bool_flexible(&body, "enabled").unwrap_or(!rules[idx].enabled);
            let mut candidate = rules[idx].clone();
            candidate.enabled = enabled;
            if let Some(conflict) = rules.iter().find(|r| rules_listen_conflict(r, &candidate)) {
                return HttpResponse::error_json(
                    409,
                    "CONFLICT",
                    &format!(
                        "启用失败：监听端口 {} ({}) 与规则「{}」冲突",
                        candidate.listen_port, candidate.proto, conflict.name
                    ),
                    request_id,
                );
            }
            rules[idx].enabled = enabled;

            let applied_live = match commit_socat_bundle(sysroot, global_enabled, &rules) {
                Ok(live) => live,
                Err(e) => return e.to_http_response(request_id),
            };
            let msg = if enabled {
                "转发规则已启用"
            } else {
                "转发规则已停用"
            };
            HttpResponse::json(
                200,
                render_socat_json(
                    sysroot,
                    board,
                    Some("toggle"),
                    Some(applied_live),
                    Some(msg),
                ),
            )
        }
        "del" | "delete" => {
            let id = extract_json_string(&body, "id")
                .map(|s| s.trim().to_string())
                .unwrap_or_default();
            if !is_valid_socat_id(&id) {
                return HttpResponse::error_json(
                    400,
                    "VALIDATION_ERROR",
                    "invalid rule id",
                    request_id,
                );
            }
            let before = rules.len();
            rules.retain(|r| r.id != id);
            if rules.len() == before {
                return HttpResponse::error_json(
                    404,
                    "NOT_FOUND",
                    "未找到指定的转发规则",
                    request_id,
                );
            }
            let applied_live = match commit_socat_bundle(sysroot, global_enabled, &rules) {
                Ok(live) => live,
                Err(e) => return e.to_http_response(request_id),
            };
            HttpResponse::json(
                200,
                render_socat_json(
                    sysroot,
                    board,
                    Some("delete"),
                    Some(applied_live),
                    Some("转发规则已删除"),
                ),
            )
        }
        "restart" => {
            if sysroot.is_none() {
                if !installed {
                    return HttpResponse::error_json(
                        409,
                        "NOT_INSTALLED",
                        "未安装 /usr/bin/socat，请先前往软件商店一键安装",
                        request_id,
                    );
                }
                if !Path::new(SOCAT_INIT).exists() {
                    return HttpResponse::error_json(
                        409,
                        "NOT_INSTALLED",
                        "未找到 /etc/init.d/socat-fwd 服务脚本",
                        request_id,
                    );
                }
                if let Err(e) = run_clean_status(SOCAT_INIT, &["restart"]) {
                    return HttpResponse::error_json(500, "SERVICE_CONTROL_ERROR", &e, request_id);
                }
            }
            HttpResponse::json(
                200,
                render_socat_json(
                    sysroot,
                    board,
                    Some("restart"),
                    Some(sysroot.is_none()),
                    Some("Socat 端口转发服务已重启"),
                ),
            )
        }
        _ => HttpResponse::error_json(
            400,
            "VALIDATION_ERROR",
            "action must be set_global, add, edit, save, toggle, delete, or restart",
            request_id,
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;
    use std::path::PathBuf;

    fn make_req(body: &str) -> HttpRequest {
        HttpRequest {
            method: "POST".to_string(),
            target: "/api/services/socat".to_string(),
            path: "/api/services/socat".to_string(),
            query: String::new(),
            headers: BTreeMap::new(),
            body: body.as_bytes().to_vec(),
        }
    }

    fn base_firewall_uci() -> &'static str {
        "config defaults\n\
         \toption input 'REJECT'\n\
         \toption output 'ACCEPT'\n\
         \toption forward 'REJECT'\n\n\
         config zone\n\
         \toption name 'lan'\n\
         \tlist network 'lan'\n\
         \toption input 'ACCEPT'\n\
         \toption output 'ACCEPT'\n\
         \toption forward 'ACCEPT'\n\n\
         config zone\n\
         \toption name 'wan'\n\
         \tlist network 'wan'\n\
         \toption input 'REJECT'\n\
         \toption output 'ACCEPT'\n\
         \toption forward 'REJECT'\n"
    }

    #[test]
    fn socat_negative_rce_and_option_injection_vectors_are_blocked() {
        // Classic socat option / command execution injection vectors on dest_addr
        for rce_dest in [
            "127.0.0.1,exec:/bin/sh",
            "127.0.0.1,system:/bin/sh",
            "127.0.0.1,lockfile=/etc/shadow",
            "127.0.0.1:80,fork",
            "exec:/bin/sh",
            "system:id",
            "192.168.1.1;id",
            "192.168.1.1$(id)",
            "192.168.1.1`id`",
            "192.168.1.1' OR '1'='1",
            "192.168.1.1\"foo",
            "192.168.1.1 /bin/sh",
            "192.168.1.1\noption foo 'bar'",
            "192.168.1.1\0",
            "999.999.999.999",
            "192.168.1.999",
            "-badhost.lan",
            "badhost-.lan",
            "bad..host.lan",
            "bad_host.lan",
            "fe80::1%eth0",
            "[2409::1]",
        ] {
            assert!(
                validate_socat_dest_addr(rce_dest).is_err(),
                "RCE/invalid dest_addr MUST be rejected: {rce_dest:?}"
            );
        }

        // Valid dest_addr values (IPv4, IPv6, RFC 1123 hostnames)
        assert_eq!(validate_socat_dest_addr("192.168.10.251").unwrap(), "192.168.10.251");
        assert_eq!(validate_socat_dest_addr("2409:8a1e::251").unwrap(), "2409:8a1e::251");
        assert_eq!(validate_socat_dest_addr("NAS-01.home.arpa").unwrap(), "nas-01.home.arpa");
        assert_eq!(validate_socat_dest_addr("server1").unwrap(), "server1");

        // Proto allowlist blocks socat address types / RCE primitives
        for bad_proto in [
            "system",
            "exec",
            "pipe",
            "openssl",
            "unix",
            "tcp4,fork",
            "tcp6-listen",
            "",
        ] {
            assert!(
                !is_valid_socat_proto(bad_proto),
                "bad proto MUST be rejected: {bad_proto:?}"
            );
        }
        for ok_proto in ["tcp", "tcp4", "tcp6", "udp", "udp4", "udp6"] {
            assert!(is_valid_socat_proto(ok_proto));
        }

        // Listen address validation & family compatibility
        assert_eq!(validate_socat_listen_addr("", "tcp6").unwrap(), "");
        assert_eq!(validate_socat_listen_addr("::", "tcp6").unwrap(), "::");
        assert_eq!(validate_socat_listen_addr("0.0.0.0", "tcp4").unwrap(), "0.0.0.0");
        assert!(validate_socat_listen_addr("0.0.0.0", "tcp6").is_err());
        assert!(validate_socat_listen_addr("::", "udp4").is_err());
        assert!(validate_socat_listen_addr("::,exec:/bin/sh", "tcp6").is_err());
        assert!(validate_socat_listen_addr("0.0.0.0;id", "tcp4").is_err());

        // Rule ID & name injection guards
        assert!(!is_valid_socat_id("global"));
        assert!(!is_valid_socat_id("bad-hyphen"));
        assert!(!is_valid_socat_id("bad;id"));
        assert!(is_valid_socat_id("rdp_251"));
        assert!(!is_valid_socat_name("bad'uci"));
        assert!(!is_valid_socat_name("bad\ninject"));
        assert!(!is_valid_socat_name("bad$(id)"));
        assert!(is_valid_socat_name("内网 RDP (251)"));
    }

    #[test]
    fn socat_crud_open_wan_firewall_bundle_and_rce_api_rejection() {
        let dir = PathBuf::from(format!("/tmp/ferro_socat_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(dir.join("etc/config")).unwrap();
        fs::create_dir_all(dir.join("usr/bin")).unwrap();
        fs::create_dir_all(dir.join("proc/4321")).unwrap();
        fs::write(dir.join("etc/config/firewall"), base_firewall_uci()).unwrap();

        let board = BoardCapabilities::g100s_17n3();

        // 1. Before socat binary exists: GET reports installed=false, running=false.
        let g0 = handle_services_socat_get(Some(&dir), &board);
        assert_eq!(g0.status, 200);
        let s0 = String::from_utf8_lossy(&g0.body);
        assert!(s0.contains("\"installed\":false"), "{s0}");
        assert!(s0.contains("\"running\":false"), "{s0}");
        assert!(s0.contains("\"install_pkg\":\"socat\""), "{s0}");

        // 2. API rejects RCE attempts with 400 VALIDATION_ERROR and writes zero files.
        for bad_payload in [
            r#"{"action":"add","id":"rce1","name":"RCE","proto":"tcp6","listen_port":23389,"dest_addr":"127.0.0.1,exec:/bin/sh","dest_port":3389}"#,
            r#"{"action":"add","id":"rce2","name":"RCE","proto":"system","listen_port":23389,"dest_addr":"127.0.0.1","dest_port":3389}"#,
            r#"{"action":"add","id":"rce3","name":"RCE","proto":"tcp6","listen_addr":"::,system:id","listen_port":23389,"dest_addr":"127.0.0.1","dest_port":3389}"#,
            r#"{"action":"add","id":"rce4","name":"bad'quote","proto":"tcp6","listen_port":23389,"dest_addr":"127.0.0.1","dest_port":3389}"#,
            r#"{"action":"add","id":"rce5","name":"ZeroPort","proto":"tcp6","listen_port":0,"dest_addr":"127.0.0.1","dest_port":3389}"#,
            r#"{"action":"add","id":"rce6","name":"HighPort","proto":"tcp6","listen_port":70000,"dest_addr":"127.0.0.1","dest_port":3389}"#,
        ] {
            let r = handle_services_socat_post(&make_req(bad_payload), Some(&dir), &board, "rce");
            assert_eq!(r.status, 400, "must reject {bad_payload}");
        }
        assert!(!dir.join("etc/config/socat").exists(), "0 disk writes on validation error");

        // 3. Install mock /usr/bin/socat + live socat process in /proc.
        fs::write(dir.join("usr/bin/socat"), b"stub").unwrap();
        fs::write(dir.join("proc/4321/comm"), "socat\n").unwrap();

        // 4. Add IPv6->IPv4 rule with open_wan=true -> bundles /etc/config/{socat,firewall}
        //    via apply_sync_bundle + validate_firewall_uci!
        let p_add = handle_services_socat_post(
            &make_req(
                r#"{"action":"add","id":"rdp_251","name":"RDP 桌面","proto":"tcp6","listen_addr":"::","listen_port":23389,"dest_addr":"192.168.10.251","dest_port":3389,"enabled":true,"open_wan":true}"#,
            ),
            Some(&dir),
            &board,
            "s1",
        );
        assert_eq!(p_add.status, 200, "{}", String::from_utf8_lossy(&p_add.body));
        let s_add = String::from_utf8_lossy(&p_add.body);
        assert!(s_add.contains("\"installed\":true"), "{s_add}");
        assert!(s_add.contains("\"running\":true"), "{s_add}");
        assert!(s_add.contains("\"active_instances\":1"), "{s_add}");
        assert!(s_add.contains("\"id\":\"rdp_251\""), "{s_add}");
        assert!(s_add.contains("\"open_wan\":true"), "{s_add}");
        assert!(s_add.contains("\"receipt\":{"), "{s_add}");

        // Verify /etc/config/socat mode is 0600 and /etc/config/firewall has ferro_socat_rdp_251
        let socat_cfg_path = dir.join("etc/config/socat");
        assert_eq!(fs::metadata(&socat_cfg_path).unwrap().permissions().mode() & 0o777, 0o600);
        let fw_after_add = fs::read_to_string(dir.join("etc/config/firewall")).unwrap();
        assert!(fw_after_add.contains("config rule 'ferro_socat_rdp_251'"), "{fw_after_add}");
        assert!(fw_after_add.contains("option dest_port '23389'"), "{fw_after_add}");
        assert!(fw_after_add.contains("option family 'ipv6'"), "{fw_after_add}");

        // 5. Duplicate overlapping port/proto rejected with 409 CONFLICT, while same port on UDP succeeds.
        let p_dup = handle_services_socat_post(
            &make_req(
                r#"{"action":"add","id":"rdp_dup","name":"Dup","proto":"tcp","listen_port":23389,"dest_addr":"192.168.10.252","dest_port":3389}"#,
            ),
            Some(&dir),
            &board,
            "s2",
        );
        assert_eq!(p_dup.status, 409);

        let p_udp = handle_services_socat_post(
            &make_req(
                r#"{"action":"add","id":"udp_dns","name":"DNS UDP","proto":"udp6","listen_port":23389,"dest_addr":"dns.home.arpa","dest_port":53,"open_wan":false}"#,
            ),
            Some(&dir),
            &board,
            "s3",
        );
        assert_eq!(p_udp.status, 200);

        // 6. Toggle rdp_251 off removes its managed firewall rule atomically.
        let p_tog = handle_services_socat_post(
            &make_req(r#"{"action":"toggle","id":"rdp_251","enabled":false}"#),
            Some(&dir),
            &board,
            "s4",
        );
        assert_eq!(p_tog.status, 200);
        let fw_after_tog = fs::read_to_string(dir.join("etc/config/firewall")).unwrap();
        assert!(!fw_after_tog.contains("ferro_socat_rdp_251"), "{fw_after_tog}");

        // 7. Edit rdp_251 to dual-stack TCP + IPv6 target + open_wan=true, re-enabled.
        let p_edit = handle_services_socat_post(
            &make_req(
                r#"{"action":"edit","id":"rdp_251","name":"RDP v6","proto":"tcp","listen_port":24489,"dest_addr":"2409:8a1e::251","dest_port":3389,"enabled":true,"open_wan":true}"#,
            ),
            Some(&dir),
            &board,
            "s5",
        );
        assert_eq!(p_edit.status, 200);
        let fw_after_edit = fs::read_to_string(dir.join("etc/config/firewall")).unwrap();
        assert!(fw_after_edit.contains("option dest_port '24489'"), "{fw_after_edit}");
        assert!(fw_after_edit.contains("option family 'any'"), "{fw_after_edit}");

        // 8. Auto-generated rule ID on add + set_global disables/re-enables managed firewall rules.
        let p_auto = handle_services_socat_post(
            &make_req(
                r#"{"action":"add","name":"Auto Rule","proto":"tcp4","listen_port":18080,"dest_addr":"192.168.10.10","dest_port":80,"open_wan":true}"#,
            ),
            Some(&dir),
            &board,
            "s5b",
        );
        assert_eq!(p_auto.status, 200);
        let s_auto = String::from_utf8_lossy(&p_auto.body);
        assert!(s_auto.contains("\"id\":\"fwd_"), "{s_auto}");

        let p_glob_off = handle_services_socat_post(
            &make_req(r#"{"action":"set_global","enabled":false}"#),
            Some(&dir),
            &board,
            "s5c",
        );
        assert_eq!(p_glob_off.status, 200);
        assert!(!fs::read_to_string(dir.join("etc/config/firewall"))
            .unwrap()
            .contains("ferro_socat_"));

        let p_glob_on = handle_services_socat_post(
            &make_req(r#"{"action":"set_global","enabled":true}"#),
            Some(&dir),
            &board,
            "s5d",
        );
        assert_eq!(p_glob_on.status, 200);
        assert!(fs::read_to_string(dir.join("etc/config/firewall"))
            .unwrap()
            .contains("config rule 'ferro_socat_rdp_251'"));

        let p_rst = handle_services_socat_post(
            &make_req(r#"{"action":"restart"}"#),
            Some(&dir),
            &board,
            "s5e",
        );
        assert_eq!(p_rst.status, 200);

        // 9. Delete rules cleanly -> /etc/config/socat remains valid UCI with global section
        //    and firewall rules are cleaned up.
        assert_eq!(
            handle_services_socat_post(&make_req(r#"{"action":"delete","id":"rdp_251"}"#), Some(&dir), &board, "s6").status,
            200
        );
        assert_eq!(
            handle_services_socat_post(&make_req(r#"{"action":"delete","id":"udp_dns"}"#), Some(&dir), &board, "s7").status,
            200
        );
        let fw_after_del = fs::read_to_string(dir.join("etc/config/firewall")).unwrap();
        assert!(!fw_after_del.contains("ferro_socat_rdp_251"), "{fw_after_del}");
        let socat_final = fs::read_to_string(&socat_cfg_path).unwrap();
        assert!(socat_final.contains("config global 'global'"), "{socat_final}");

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn socat_fwd_init_script_passes_sh_syntax_check_and_has_defensive_guards() {
        let script_path = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../../zte-core/files/etc/init.d/socat-fwd");
        assert!(
            script_path.is_file(),
            "missing socat-fwd init script at {}",
            script_path.display()
        );
        let mode = fs::metadata(&script_path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode & 0o111, 0o111, "socat-fwd must be executable (0755)");

        let content = fs::read_to_string(&script_path).unwrap();
        assert!(content.contains("USE_PROCD=1"));
        assert!(content.contains("/usr/bin/socat"));
        assert!(!content.contains("set -- $spec"), "unsafe unquoted word splitting forbidden");
        assert!(!content.contains("eval "), "eval forbidden");

        let out = Command::new("sh")
            .args(["-n", &script_path.to_string_lossy()])
            .output()
            .expect("invoke sh -n");
        assert!(
            out.status.success(),
            "sh -n failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );

        // Behavioral harness: verify hand-edited RCE rules are dropped while valid rules render exact argv.
        let harness = format!(
            r#"
eval "$(sed -e '1d' '{}')"
PROCD_LOG=""
procd_open_instance() {{ PROCD_LOG="${{PROCD_LOG}}OPEN:$1|"; }}
procd_set_param() {{
	if [ "$1" = "command" ]; then
		shift
		PROCD_LOG="${{PROCD_LOG}}CMD:$*|"
	fi
}}
procd_close_instance() {{ PROCD_LOG="${{PROCD_LOG}}CLOSE
"; }}
config_get_bool() {{ local var="$1" sec="$2" opt="$3" def="$4"; eval "$var=\${{UCI_${{sec}}_${{opt}}:-\$def}}"; }}
config_get() {{ local var="$1" sec="$2" opt="$3" def="$4"; eval "$var=\${{UCI_${{sec}}_${{opt}}:-\$def}}"; }}

UCI_ok1_enabled=1 UCI_ok1_proto=tcp6 UCI_ok1_listen_addr="::" UCI_ok1_listen_port=23389 UCI_ok1_dest_addr="192.168.10.251" UCI_ok1_dest_port=3389
apply_rule ok1
UCI_ok_udp_enabled=1 UCI_ok_udp_proto=udp6 UCI_ok_udp_listen_addr="::" UCI_ok_udp_listen_port=23389 UCI_ok_udp_dest_addr="dns.home.arpa" UCI_ok_udp_dest_port=53
apply_rule ok_udp
UCI_ok_udp4_enabled=1 UCI_ok_udp4_proto=udp4 UCI_ok_udp4_listen_addr="0.0.0.0" UCI_ok_udp4_listen_port=5353 UCI_ok_udp4_dest_addr="192.168.10.2" UCI_ok_udp4_dest_port=53
apply_rule ok_udp4
UCI_bad1_enabled=1 UCI_bad1_proto=tcp6 UCI_bad1_listen_port=9001 UCI_bad1_dest_addr="127.0.0.1,exec:/bin/sh" UCI_bad1_dest_port=80
apply_rule bad1
UCI_bad2_enabled=1 UCI_bad2_proto=system UCI_bad2_listen_port=9002 UCI_bad2_dest_addr="127.0.0.1" UCI_bad2_dest_port=80
apply_rule bad2
printf "%s" "$PROCD_LOG"
"#,
            script_path.to_string_lossy()
        );
        let run = Command::new("sh")
            .args(["-eu", "-c", &harness])
            .output()
            .expect("run socat-fwd behavioral harness");
        assert!(
            run.status.success(),
            "harness failed: {}",
            String::from_utf8_lossy(&run.stderr)
        );
        let log = String::from_utf8_lossy(&run.stdout);
        assert!(
            log.contains("OPEN:fwd_ok1|CMD:/usr/bin/socat TCP6-LISTEN:23389,reuseaddr,fork,ipv6only=1,max-children=128 TCP4:192.168.10.251:3389|CLOSE"),
            "unexpected TCP procd command: {log}"
        );
        assert!(
            log.contains("OPEN:fwd_ok_udp|CMD:/usr/bin/socat -T 60 UDP6-LISTEN:23389,reuseaddr,fork,ipv6only=1,max-children=128 UDP:dns.home.arpa:53|CLOSE"),
            "unexpected UDP6 procd command (must include -T 60 and max-children=128): {log}"
        );
        assert!(
            log.contains("OPEN:fwd_ok_udp4|CMD:/usr/bin/socat -T 60 UDP4-LISTEN:5353,reuseaddr,fork,max-children=128 UDP4:192.168.10.2:53|CLOSE"),
            "unexpected UDP4 procd command (must include -T 60 and max-children=128): {log}"
        );
        assert!(!log.contains("bad1"), "RCE dest_addr must be dropped: {log}");
        assert!(!log.contains("bad2"), "RCE proto must be dropped: {log}");
    }

    #[test]
    fn doc_has_lan_zone_accepts_section_named_lan_and_triggers_fw_validation() {
        let named_only = UciDoc::parse(
            "config zone 'lan'\n\
             \tlist network 'lan'\n\
             \toption input 'ACCEPT'\n\
             \toption output 'ACCEPT'\n\
             \toption forward 'ACCEPT'\n",
        );
        assert!(doc_has_lan_zone(&named_only));

        let option_only = UciDoc::parse(
            "config zone\n\
             \toption name 'lan'\n\
             \toption input 'ACCEPT'\n",
        );
        assert!(doc_has_lan_zone(&option_only));

        let wan_only = UciDoc::parse(
            "config zone 'wan'\n\
             \toption input 'REJECT'\n",
        );
        assert!(!doc_has_lan_zone(&wan_only));

        // End-to-end sysroot check: section-named `config zone 'lan'` (without `option name 'lan'`)
        // must enable `validate_firewall_uci` during `commit_socat_bundle` so invalid firewall policy
        // is caught rather than silently bypassed.
        let dir = PathBuf::from(format!("/tmp/ferro_socat_lan_zone_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(dir.join("etc/config")).unwrap();
        let board = BoardCapabilities::g100s_17n3();

        fs::write(
            dir.join("etc/config/firewall"),
            "config zone 'lan'\n\
             \tlist network 'lan'\n\
             \toption input 'INVALID_POLICY'\n\
             \toption output 'ACCEPT'\n\
             \toption forward 'ACCEPT'\n",
        )
        .unwrap();
        let bad = handle_services_socat_post(
            &make_req(
                r#"{"action":"add","id":"lan_named_chk","name":"NamedLAN","proto":"tcp6","listen_port":23389,"dest_addr":"192.168.10.251","dest_port":3389,"open_wan":true}"#,
            ),
            Some(&dir),
            &board,
            "lz-bad",
        );
        assert_eq!(
            bad.status,
            400,
            "section-named `config zone 'lan'` must invoke validate_firewall_uci: {}",
            String::from_utf8_lossy(&bad.body)
        );

        fs::write(
            dir.join("etc/config/firewall"),
            "config zone 'lan'\n\
             \tlist network 'lan'\n\
             \toption input 'ACCEPT'\n\
             \toption output 'ACCEPT'\n\
             \toption forward 'ACCEPT'\n",
        )
        .unwrap();
        let ok = handle_services_socat_post(
            &make_req(
                r#"{"action":"add","id":"lan_named_ok","name":"NamedLAN","proto":"tcp6","listen_port":23389,"dest_addr":"192.168.10.251","dest_port":3389,"open_wan":true}"#,
            ),
            Some(&dir),
            &board,
            "lz-ok",
        );
        assert_eq!(ok.status, 200, "{}", String::from_utf8_lossy(&ok.body));

        let _ = fs::remove_dir_all(&dir);
    }
}
