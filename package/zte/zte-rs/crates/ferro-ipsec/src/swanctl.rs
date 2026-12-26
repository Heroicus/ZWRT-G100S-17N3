// SPDX-License-Identifier: GPL-2.0-only
//! Structured `swanctl.conf` parser, atomic `0600` managed config writer (`psk` & `pubkey`),
//! and safe per-connection IPv6 `local_addrs` alignment (never truncates custom `vps.conf`).

use std::fs;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::path::{Path, PathBuf};

use ferro_common::atomic_io;

use crate::config::{is_valid_id_token, validate_config, IpsecGwConfig};
use crate::sys::resolve_root;

pub const SWANCTL_CONF_DIR: &str = "/etc/swanctl/conf.d";
pub const MANAGED_SWANCTL_CONF: &str = "ferro-ipsec-gw.conf";
pub const RUNTIME_STRONGSWAN_CONF: &str = "/var/ipsec/strongswan.conf";
pub const OPTIONAL_CHARON_PLUGINS: &[&str] = &["constraints", "drbg", "openssl", "resolve"];
pub const MANAGED_SWANCTL_HEADER: &str =
    "# Managed by FerroOS ferro-ipsec-gw (do not edit if configuring via Web UI).";

/// Structured connection entry parsed from a `swanctl.conf` file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SwanctlConn {
    pub name: String,
    pub remote_addrs: Vec<String>,
    pub local_addrs: Vec<String>,
    pub children: Vec<String>,
}

impl SwanctlConn {
    /// Returns `true` when this connection's `remote_addrs` contains at least one IPv6 address
    /// and zero IPv4 addresses.
    pub fn is_ipv6_only(&self) -> bool {
        let mut has_v6 = false;
        let mut has_v4 = false;
        for addr in &self.remote_addrs {
            let core = addr.split('/').next().unwrap_or(addr);
            if core.parse::<Ipv6Addr>().is_ok() {
                has_v6 = true;
            } else if core.parse::<Ipv4Addr>().is_ok() {
                has_v4 = true;
            }
        }
        has_v6 && !has_v4
    }
}

/// List non-hidden user custom `*.conf` filenames inside `/etc/swanctl/conf.d`
/// (excluding managed `ferro-ipsec-gw.conf`), sorted deterministically.
pub fn list_custom_swanctl_files(root: &Path) -> Vec<String> {
    let dir = resolve_root(root, SWANCTL_CONF_DIR);
    let Ok(rd) = fs::read_dir(&dir) else {
        return Vec::new();
    };
    let mut out: Vec<String> = rd
        .flatten()
        .filter_map(|e| {
            let name = e.file_name();
            let s = name.to_string_lossy();
            if !s.starts_with('.')
                && s.ends_with(".conf")
                && s != MANAGED_SWANCTL_CONF
                && e.path().is_file()
            {
                Some(s.into_owned())
            } else {
                None
            }
        })
        .collect();
    out.sort();
    out
}

/// Return paths to active `swanctl` configuration files: all custom `.conf` files if any exist,
/// otherwise `[ferro-ipsec-gw.conf]` if present.
pub fn active_swanctl_confs(root: &Path) -> Vec<PathBuf> {
    let dir = resolve_root(root, SWANCTL_CONF_DIR);
    let custom = list_custom_swanctl_files(root);
    if !custom.is_empty() {
        return custom.into_iter().map(|f| dir.join(f)).collect();
    }
    let managed = dir.join(MANAGED_SWANCTL_CONF);
    if managed.is_file() {
        vec![managed]
    } else {
        Vec::new()
    }
}

pub fn remove_managed_swanctl_if_exists(root: &Path) -> Result<bool, String> {
    let managed = resolve_root(root, SWANCTL_CONF_DIR).join(MANAGED_SWANCTL_CONF);
    if managed.exists() {
        fs::remove_file(&managed)
            .map_err(|e| format!("failed removing stale {}: {e}", managed.display()))?;
        return Ok(true);
    }
    Ok(false)
}

fn escape_swanctl_secret(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            _ => out.push(ch),
        }
    }
    out
}

/// Generate/sync managed `/etc/swanctl/conf.d/ferro-ipsec-gw.conf` (`0600` atomic).
///
/// - Never touches or overwrites custom user `*.conf` files (returns `Ok(false)`).
/// - Supports both `auth_mode = "psk"` and `auth_mode = "pubkey"`.
/// - Unconditionally deletes stale managed conf if server or PSK (for `psk` mode) is cleared.
pub fn sync_managed_swanctl(root: &Path, cfg: &IpsecGwConfig) -> Result<bool, String> {
    if !list_custom_swanctl_files(root).is_empty() {
        return Ok(false);
    }
    validate_config(cfg)?;

    let mut remotes: Vec<&str> = Vec::new();
    if let Some(v6) = cfg.server_v6.as_deref().filter(|s| !s.is_empty()) {
        remotes.push(v6);
    }
    if let Some(v4) = cfg.server_v4.as_deref().filter(|s| !s.is_empty()) {
        remotes.push(v4);
    }
    let missing_psk = cfg.auth_mode == "psk" && cfg.psk.is_empty();
    if remotes.is_empty() || missing_psk {
        let _ = remove_managed_swanctl_if_exists(root);
        return Err(
            "no swanctl profile configured (set remote endpoint and credentials or install custom /etc/swanctl/conf.d/*.conf)"
                .to_string(),
        );
    }

    let remotes_str = remotes.join(",");
    let lid = if cfg.local_id.is_empty() {
        "ferro-router"
    } else {
        cfg.local_id.as_str()
    };
    if !is_valid_id_token(lid) {
        return Err(format!("invalid local_id '{lid}'"));
    }

    let rid = if !cfg.remote_id.is_empty() {
        if !is_valid_id_token(&cfg.remote_id) {
            return Err(format!("invalid remote_id '{}'", cfg.remote_id));
        }
        Some(cfg.remote_id.as_str())
    } else if remotes.len() == 1 {
        Some(remotes[0])
    } else {
        None
    };

    let mut rendered = String::with_capacity(1024);
    rendered.push_str(MANAGED_SWANCTL_HEADER);
    rendered.push('\n');
    rendered.push_str("connections {\n");
    rendered.push_str("    ferro_gw {\n");
    rendered.push_str("        version = 2\n");
    rendered.push_str("        local_addrs = %any\n");
    rendered.push_str(&format!("        remote_addrs = {remotes_str}\n"));
    rendered.push_str(&format!(
        "        encap = {}\n",
        if cfg.encap { "yes" } else { "no" }
    ));
    rendered.push_str("        unique = replace\n");
    rendered.push_str("        dpd_delay = 30s\n");
    rendered.push_str(
        "        proposals = aes128gcm16-prfsha256-x25519,aes256gcm16-prfsha384-x25519\n",
    );
    rendered.push_str("        local {\n");
    rendered.push_str(&format!("            auth = {}\n", cfg.auth_mode));
    rendered.push_str(&format!("            id = {lid}\n"));
    rendered.push_str("        }\n");
    rendered.push_str("        remote {\n");
    rendered.push_str(&format!("            auth = {}\n", cfg.auth_mode));
    if let Some(r) = rid {
        rendered.push_str(&format!("            id = {r}\n"));
    }
    rendered.push_str("        }\n");
    rendered.push_str("        children {\n");
    rendered.push_str("            xfrm0 {\n");
    rendered.push_str("                local_ts = 0.0.0.0/0,::/0\n");
    rendered.push_str("                remote_ts = 0.0.0.0/0,::/0\n");
    rendered.push_str(&format!("                if_id_in = {}\n", cfg.if_id));
    rendered.push_str(&format!("                if_id_out = {}\n", cfg.if_id));
    rendered.push_str(
        "                esp_proposals = aes128gcm16-x25519,aes256gcm16-x25519,aes128gcm16\n",
    );
    rendered.push_str("                dpd_action = restart\n");
    rendered.push_str("                start_action = start\n");
    rendered.push_str("                replay_window = 1024\n");
    rendered.push_str("            }\n");
    rendered.push_str("        }\n");
    rendered.push_str("    }\n");
    rendered.push_str("}\n");

    if cfg.auth_mode == "psk" {
        let psk_esc = escape_swanctl_secret(&cfg.psk);
        rendered.push_str("secrets {\n");
        rendered.push_str("    ike-ferro-gw {\n");
        rendered.push_str(&format!("        id-local = {lid}\n"));
        if let Some(r) = rid {
            rendered.push_str(&format!("        id-remote = {r}\n"));
        }
        rendered.push_str(&format!("        secret = \"{psk_esc}\"\n"));
        rendered.push_str("    }\n");
        rendered.push_str("}\n");
    }

    let managed_path = resolve_root(root, SWANCTL_CONF_DIR).join(MANAGED_SWANCTL_CONF);
    atomic_io::write_atomic_str(&managed_path, &rendered, 0o600)
        .map_err(|e| format!("failed writing {}: {e}", managed_path.display()))?;
    Ok(true)
}

/// Strip `#` comment outside quotes from a single swanctl line.
fn strip_comment_unquoted(line: &str) -> &str {
    let bytes = line.as_bytes();
    let mut in_quote: Option<u8> = None;
    let mut escaped = false;
    for (i, &b) in bytes.iter().enumerate() {
        if let Some(q) = in_quote {
            if escaped {
                escaped = false;
            } else if b == b'\\' {
                escaped = true;
            } else if b == q {
                in_quote = None;
            }
            continue;
        }
        if b == b'#' {
            return &line[..i];
        }
        if b == b'"' || b == b'\'' {
            in_quote = Some(b);
        }
    }
    line
}

fn parse_csv_tokens(rhs: &str) -> Vec<String> {
    rhs.split(',')
        .map(|s| s.trim().trim_matches(|c| matches!(c, '"' | '\'' | '\r')))
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .collect()
}

/// Parse all `connections { <conn> { ... children { <child> { ... } } } }` blocks from `text`.
pub fn parse_swanctl_connections(text: &str) -> Vec<SwanctlConn> {
    let mut conns: Vec<SwanctlConn> = Vec::new();
    let mut stack: Vec<String> = Vec::new();
    let mut cur_conn_idx: Option<usize> = None;

    for raw_line in text.lines() {
        let cleaned = strip_comment_unquoted(raw_line).trim();
        if cleaned.is_empty() {
            continue;
        }

        // Handle simple `key = value` inside a connection block (depth == 2: ["connections", <conn>])
        if stack.len() == 2 && stack[0] == "connections" && !cleaned.contains('{') && !cleaned.contains('}') {
            if let Some((k, v)) = cleaned.split_once('=') {
                let key = k.trim();
                let vals = parse_csv_tokens(v);
                if let Some(idx) = cur_conn_idx {
                    if key == "remote_addrs" {
                        conns[idx].remote_addrs.extend(vals);
                    } else if key == "local_addrs" {
                        conns[idx].local_addrs.extend(vals);
                    }
                }
            }
            continue;
        }

        // Scan braces and section headers on this line
        let mut rest = cleaned;
        while !rest.is_empty() {
            let next_open = rest.find('{');
            let next_close = rest.find('}');
            match (next_open, next_close) {
                (Some(o), Some(c)) if o < c => {
                    let before = rest[..o].trim();
                    extract_inline_conn_kv(&stack, &mut conns, cur_conn_idx, before);
                    push_section(&mut stack, &mut conns, &mut cur_conn_idx, before.to_string());
                    rest = rest[o + 1..].trim();
                }
                (Some(o), None) => {
                    let before = rest[..o].trim();
                    extract_inline_conn_kv(&stack, &mut conns, cur_conn_idx, before);
                    push_section(&mut stack, &mut conns, &mut cur_conn_idx, before.to_string());
                    rest = rest[o + 1..].trim();
                }
                (_, Some(c)) => {
                    // Check if there was a key=val before '}' on the same line
                    let before = rest[..c].trim();
                    if stack.len() == 2 && stack[0] == "connections" {
                        if let Some((k, v)) = before.split_once('=') {
                            if let Some(idx) = cur_conn_idx {
                                let key = k.trim();
                                let vals = parse_csv_tokens(v);
                                if key == "remote_addrs" {
                                    conns[idx].remote_addrs.extend(vals);
                                } else if key == "local_addrs" {
                                    conns[idx].local_addrs.extend(vals);
                                }
                            }
                        }
                    }
                    stack.pop();
                    if stack.len() < 2 {
                        cur_conn_idx = None;
                    }
                    rest = rest[c + 1..].trim();
                }
                (None, None) => break,
            }
        }
    }

    conns
}

fn extract_inline_conn_kv(
    stack: &[String],
    conns: &mut [SwanctlConn],
    cur_conn_idx: Option<usize>,
    before_brace: &str,
) {
    if stack.len() != 2 || stack[0] != "connections" {
        return;
    }
    let Some(idx) = cur_conn_idx else {
        return;
    };
    let Some((k, v_and_section)) = before_brace.split_once('=') else {
        return;
    };
    let key = k.trim();
    if key != "remote_addrs" && key != "local_addrs" {
        return;
    }
    // Strip the trailing section name token (e.g. `198.51.100.42 children` -> `198.51.100.42`)
    let v_trimmed = v_and_section.trim();
    let val_part = match v_trimmed.rfind(|c: char| c.is_ascii_whitespace()) {
        Some(pos) => v_trimmed[..pos].trim(),
        None => "",
    };
    let vals = parse_csv_tokens(val_part);
    if key == "remote_addrs" {
        conns[idx].remote_addrs.extend(vals);
    } else {
        conns[idx].local_addrs.extend(vals);
    }
}

fn push_section(
    stack: &mut Vec<String>,
    conns: &mut Vec<SwanctlConn>,
    cur_conn_idx: &mut Option<usize>,
    header: String,
) {
    let name = header
        .split_ascii_whitespace()
        .last()
        .unwrap_or("")
        .to_string();
    if stack.len() == 1 && stack[0] == "connections" && !name.is_empty() {
        conns.push(SwanctlConn {
            name: name.clone(),
            remote_addrs: Vec::new(),
            local_addrs: Vec::new(),
            children: Vec::new(),
        });
        *cur_conn_idx = Some(conns.len() - 1);
    } else if stack.len() == 3
        && stack[0] == "connections"
        && stack[2] == "children"
        && !name.is_empty()
    {
        if let Some(idx) = *cur_conn_idx {
            if !conns[idx].children.contains(&name) {
                conns[idx].children.push(name.clone());
            }
        }
    }
    stack.push(name);
}

/// Discover all connections, child SAs, and remote IPv4/IPv6 addresses from all active conf files
/// combined with UCI config endpoints.
pub fn discover_profile_endpoints(
    root: &Path,
    cfg: &IpsecGwConfig,
) -> (Vec<SwanctlConn>, Vec<Ipv4Addr>, Vec<Ipv6Addr>) {
    let mut all_conns = Vec::new();
    let mut v4s: Vec<Ipv4Addr> = Vec::new();
    let mut v6s: Vec<Ipv6Addr> = Vec::new();

    if let Some(ref s4) = cfg.server_v4 {
        if let Ok(ip) = s4.parse::<Ipv4Addr>() {
            if !v4s.contains(&ip) {
                v4s.push(ip);
            }
        }
    }
    if let Some(ref s6) = cfg.server_v6 {
        if let Ok(ip) = s6.parse::<Ipv6Addr>() {
            if !v6s.contains(&ip) {
                v6s.push(ip);
            }
        }
    }

    for conf_path in active_swanctl_confs(root) {
        if let Ok(text) = fs::read_to_string(&conf_path) {
            let conns = parse_swanctl_connections(&text);
            for c in &conns {
                for raw in &c.remote_addrs {
                    let core = raw.split('/').next().unwrap_or(raw);
                    if let Ok(ip4) = core.parse::<Ipv4Addr>() {
                        if !v4s.contains(&ip4) {
                            v4s.push(ip4);
                        }
                    } else if let Ok(ip6) = core.parse::<Ipv6Addr>() {
                        if !v6s.contains(&ip6) {
                            v6s.push(ip6);
                        }
                    }
                }
            }
            all_conns.extend(conns);
        }
    }

    (all_conns, v4s, v6s)
}

/// Align `local_addrs` per-connection inside a single `swanctl` `.conf` text.
///
/// - For IPv6-only connections (per connection block, NOT file-wide!), pins `local_addrs` to `wan_v6`.
/// - For dual-stack / IPv4 connections, preserves `%any` and IPv4 tokens while pruning only stale
///   literal IPv6 addresses not in `live_v6s`.
/// - Returns `Some(updated_text)` iff any line actually changed.
pub fn compute_aligned_local_addrs(
    text: &str,
    wan_v6: Option<Ipv6Addr>,
    live_v6s: &[Ipv6Addr],
) -> Option<String> {
    if wan_v6.is_none() && live_v6s.is_empty() {
        return None;
    }
    let conns = parse_swanctl_connections(text);
    if conns.is_empty() {
        return None;
    }

    let mut stack: Vec<String> = Vec::new();
    let mut cur_conn_name: Option<String> = None;
    let mut out_lines: Vec<String> = Vec::new();
    let mut changed = false;

    for raw_line in text.lines() {
        let line_no_cr = raw_line.strip_suffix('\r').unwrap_or(raw_line);
        let cleaned = strip_comment_unquoted(line_no_cr).trim();

        let in_conn_body = stack.len() == 2 && stack[0] == "connections";
        if in_conn_body && !cleaned.contains('{') && !cleaned.contains('}') {
            if let Some(eq_pos) = line_no_cr.find('=') {
                let lhs = &line_no_cr[..eq_pos];
                if lhs.trim() == "local_addrs" {
                    let is_v6_only = cur_conn_name
                        .as_deref()
                        .and_then(|n| conns.iter().find(|c| c.name == n))
                        .is_some_and(SwanctlConn::is_ipv6_only);

                    let rhs_full = &line_no_cr[eq_pos + 1..];
                    let rhs_no_comment = strip_comment_unquoted(rhs_full);
                    let lhs_trimmed_end = lhs.trim_end();

                    if is_v6_only {
                        if let Some(wv6) = wan_v6 {
                            let cur = rhs_no_comment
                                .trim()
                                .trim_matches(|c| matches!(c, '"' | '\''));
                            let cur_matches = cur
                                .parse::<Ipv6Addr>()
                                .map(|a| a == wv6)
                                .unwrap_or(false);
                            if !cur_matches {
                                out_lines.push(format!("{lhs_trimmed_end} = {wv6}"));
                                changed = true;
                                continue;
                            }
                        }
                    } else {
                        let toks = parse_csv_tokens(rhs_no_comment);
                        let has_any = toks.iter().any(|t| {
                            let l = t.to_ascii_lowercase();
                            l == "%any" || l == "%any4" || l == "%any6"
                        });
                        if !has_any {
                            let mut kept: Vec<String> = Vec::new();
                            let mut removed = false;
                            for tok in &toks {
                                let drop_tok = if let Some((addr_s, pfx)) = tok.split_once('/') {
                                    if pfx == "128" {
                                        addr_s
                                            .parse::<Ipv6Addr>()
                                            .map(|a| !live_v6s.contains(&a))
                                            .unwrap_or(false)
                                    } else {
                                        false
                                    }
                                } else {
                                    tok.parse::<Ipv6Addr>()
                                        .map(|a| !live_v6s.contains(&a))
                                        .unwrap_or(false)
                                };
                                if drop_tok {
                                    removed = true;
                                } else {
                                    kept.push(tok.clone());
                                }
                            }
                            if removed {
                                let replacement = if !kept.is_empty() {
                                    kept.join(", ")
                                } else if let Some(wv6) = wan_v6 {
                                    wv6.to_string()
                                } else {
                                    "%any".to_string()
                                };
                                out_lines.push(format!("{lhs_trimmed_end} = {replacement}"));
                                changed = true;
                                continue;
                            }
                        }
                    }
                }
            }
        }

        // Update brace stack for lines with braces
        let mut rest = cleaned;
        while !rest.is_empty() {
            let next_open = rest.find('{');
            let next_close = rest.find('}');
            match (next_open, next_close) {
                (Some(o), Some(c)) if o < c => {
                    let name = rest[..o]
                        .trim()
                        .split_ascii_whitespace()
                        .last()
                        .unwrap_or("")
                        .to_string();
                    if stack.len() == 1 && stack[0] == "connections" && !name.is_empty() {
                        cur_conn_name = Some(name.clone());
                    }
                    stack.push(name);
                    rest = rest[o + 1..].trim();
                }
                (Some(o), None) => {
                    let name = rest[..o]
                        .trim()
                        .split_ascii_whitespace()
                        .last()
                        .unwrap_or("")
                        .to_string();
                    if stack.len() == 1 && stack[0] == "connections" && !name.is_empty() {
                        cur_conn_name = Some(name.clone());
                    }
                    stack.push(name);
                    rest = rest[o + 1..].trim();
                }
                (_, Some(c)) => {
                    stack.pop();
                    if stack.len() < 2 {
                        cur_conn_name = None;
                    }
                    rest = rest[c + 1..].trim();
                }
                (None, None) => break,
            }
        }

        out_lines.push(line_no_cr.to_string());
    }

    if !changed {
        return None;
    }
    let mut rendered = out_lines.join("\n");
    rendered.push('\n');
    Some(rendered)
}

/// Atomically (`0600` + `fsync`) align `local_addrs` across all `*.conf` files in `/etc/swanctl/conf.d`.
/// Never truncates files in-place; returns the list of modified file paths.
pub fn align_all_swanctl_confs(
    root: &Path,
    wan_v6: Option<Ipv6Addr>,
    live_v6s: &[Ipv6Addr],
) -> Result<Vec<PathBuf>, String> {
    let dir = resolve_root(root, SWANCTL_CONF_DIR);
    let Ok(rd) = fs::read_dir(&dir) else {
        return Ok(Vec::new());
    };
    let mut files: Vec<PathBuf> = rd
        .flatten()
        .map(|e| e.path())
        .filter(|p| {
            p.is_file()
                && p.file_name()
                    .and_then(|s| s.to_str())
                    .is_some_and(|n| !n.starts_with('.') && n.ends_with(".conf"))
        })
        .collect();
    files.sort();

    let mut modified = Vec::new();
    for path in files {
        let Ok(text) = fs::read_to_string(&path) else {
            continue;
        };
        if let Some(updated) = compute_aligned_local_addrs(&text, wan_v6, live_v6s) {
            atomic_io::write_atomic_str(&path, &updated, 0o600)
                .map_err(|e| format!("failed updating {}: {e}", path.display()))?;
            modified.push(path);
        }
    }
    Ok(modified)
}

/// Generate/sync `/var/ipsec/strongswan.conf` (included by `/etc/strongswan.conf`):
/// - Caps `charon { threads = 6 }` (trimming 10 idle worker threads -> saves `~340 KB` RAM).
/// - Suppresses `load = no` for optional plugins (`constraints`, `drbg`, `openssl`, `resolve`)
///   whose `/usr/lib/ipsec/plugins/libstrongswan-<p>.so` is absent in the trimmed ROM.
/// - Strictly idempotent: zero disk write when `/var/ipsec/strongswan.conf` already matches.
pub fn sync_runtime_strongswan_conf(root: &Path) -> Result<bool, String> {
    let mut missing: Vec<&str> = Vec::new();
    for &plug in OPTIONAL_CHARON_PLUGINS {
        let so_rel = format!("/usr/lib/ipsec/plugins/libstrongswan-{plug}.so");
        if !resolve_root(root, &so_rel).exists() {
            missing.push(plug);
        }
    }

    let mut rendered = String::with_capacity(384);
    rendered.push_str("# Managed by FerroOS ferro-ipsec (runtime charon tuning).\n");
    rendered.push_str("charon {\n");
    rendered.push_str("    threads = 6\n");
    if !missing.is_empty() {
        rendered.push_str("    plugins {\n");
        for plug in missing {
            rendered.push_str(&format!("        {plug} {{\n            load = no\n        }}\n"));
        }
        rendered.push_str("    }\n");
    }
    rendered.push_str("}\n");

    let out_path = resolve_root(root, RUNTIME_STRONGSWAN_CONF);
    if fs::read_to_string(&out_path).ok().as_deref() == Some(rendered.as_str()) {
        return Ok(false);
    }
    atomic_io::write_atomic_str(&out_path, &rendered, 0o644)
        .map_err(|e| format!("failed writing {}: {e}", out_path.display()))?;
    Ok(true)
}
