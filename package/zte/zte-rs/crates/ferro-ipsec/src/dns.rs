// SPDX-License-Identifier: GPL-2.0-only
//! Commit-last DNS configuration, atomic `0600` `/etc/ipsec-gw/dns.pre.json` pre-state
//! capturing all 9 dnsmasq UCI keys + `applied_overseas_dns`, pure-Rust read-only legacy
//! `dns.pre.state` parser (zero shell execution!), single-upstream drop-in expansion,
//! and anti-lockout `noresolv` protection.

use std::collections::{BTreeMap, HashSet};
use std::fs;
use std::net::IpAddr;
use std::path::{Path, PathBuf};

use ferro_common::atomic_io;
use ferro_common::json::JsonValue;
use ferro_common::uci::UciPackage;

use crate::config::IpsecGwConfig;
use crate::sys::{resolve_root, CmdRunner};

pub const DNS_PRE_JSON: &str = "/etc/ipsec-gw/dns.pre.json";
pub const DNS_PRE_LEGACY: &str = "/etc/ipsec-gw/dns.pre.state";
pub const DHCP_PRE_BAK: &str = "/etc/ipsec-gw/dhcp.pre.bak";
pub const DNSMASQ_CONFDIR: &str = "/etc/ipsec-gw/dnsmasq.d";
pub const CN_DOMAINS_CONF: &str = "/etc/ipsec-gw/dnsmasq.d/10-cn-domains.conf";

const DNSMASQ_RESTART_TIMEOUT_MS: u64 = 10_000;

/// Snapshot of all 9 dnsmasq UCI options mutated by IPsec-GW + the overseas DNS list actually applied.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DnsPreState {
    pub noresolv: Option<String>,
    pub servers: Vec<String>,
    pub confdir: Option<String>,
    pub dns_redirect: Option<String>,
    pub cachesize: Option<String>,
    pub min_cache_ttl: Option<String>,
    pub use_stale_cache: Option<String>,
    pub nonegcache: Option<String>,
    pub allservers: Option<String>,
    pub applied_overseas_dns: Vec<String>,
}

impl DnsPreState {
    pub fn to_json(&self) -> JsonValue {
        let opt_str = |v: &Option<String>| match v {
            Some(s) => JsonValue::Str(s.clone()),
            None => JsonValue::Null,
        };
        JsonValue::Object(vec![
            ("noresolv".to_string(), opt_str(&self.noresolv)),
            (
                "servers".to_string(),
                JsonValue::Array(
                    self.servers
                        .iter()
                        .map(|s| JsonValue::Str(s.clone()))
                        .collect(),
                ),
            ),
            ("confdir".to_string(), opt_str(&self.confdir)),
            ("dns_redirect".to_string(), opt_str(&self.dns_redirect)),
            ("cachesize".to_string(), opt_str(&self.cachesize)),
            ("min_cache_ttl".to_string(), opt_str(&self.min_cache_ttl)),
            (
                "use_stale_cache".to_string(),
                opt_str(&self.use_stale_cache),
            ),
            ("nonegcache".to_string(), opt_str(&self.nonegcache)),
            ("allservers".to_string(), opt_str(&self.allservers)),
            (
                "applied_overseas_dns".to_string(),
                JsonValue::Array(
                    self.applied_overseas_dns
                        .iter()
                        .map(|s| JsonValue::Str(s.clone()))
                        .collect(),
                ),
            ),
        ])
    }

    pub fn from_json(val: &JsonValue) -> Result<Self, String> {
        if val.as_obj().is_none() {
            return Err("dns.pre.json root must be a JSON object".to_string());
        }
        let get_opt = |k: &str| val.get_str(k).map(str::to_string);
        let get_vec = |k: &str| -> Vec<String> {
            val.get_array(k)
                .map(|arr| {
                    arr.iter()
                        .filter_map(|v| v.as_str().map(str::to_string))
                        .collect()
                })
                .unwrap_or_default()
        };
        Ok(Self {
            noresolv: get_opt("noresolv"),
            servers: get_vec("servers"),
            confdir: get_opt("confdir"),
            dns_redirect: get_opt("dns_redirect"),
            cachesize: get_opt("cachesize"),
            min_cache_ttl: get_opt("min_cache_ttl"),
            use_stale_cache: get_opt("use_stale_cache"),
            nonegcache: get_opt("nonegcache"),
            allservers: get_opt("allservers"),
            applied_overseas_dns: get_vec("applied_overseas_dns"),
        })
    }
}

fn unquote_shell_single(raw: &str) -> Option<String> {
    let s = raw.trim();
    if s.is_empty() {
        return Some(String::new());
    }
    if let Some(inner) = s.strip_prefix('\'').and_then(|t| t.strip_suffix('\'')) {
        // Legacy format escaped `'` as `'\''`. Reject any other unescaped quotes/shell constructs.
        let unescaped = inner.replace("'\\''", "'");
        if unescaped.contains('\'') {
            return None;
        }
        return Some(unescaped);
    }
    if let Some(inner) = s.strip_prefix('"').and_then(|t| t.strip_suffix('"')) {
        return Some(inner.to_string());
    }
    // Unquoted value: only accept simple safe tokens without shell metacharacters.
    if s.bytes().any(|b| {
        b < 0x20
            || b == 0x7f
            || matches!(b, b';' | b'|' | b'&' | b'$' | b'`' | b'(' | b')' | b'<' | b'>')
    }) {
        return None;
    }
    Some(s.to_string())
}

fn is_safe_uci_value(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 256
        && !s.bytes().any(|b| b < 0x20 || b == 0x7f)
        && !s.contains("$(")
        && !s.contains('`')
}

fn is_valid_legacy_server_token(tok: &str) -> bool {
    if !is_safe_uci_value(tok)
        || tok.bytes().any(|b| {
            matches!(
                b,
                b';' | b'|' | b'&' | b'$' | b'`' | b'(' | b')' | b'<' | b'>' | b'"' | b'\'' | b'\\'
            )
        })
    {
        return false;
    }
    // Plain IP or IP#port
    let ip_part = tok.split('#').next().unwrap_or(tok);
    if ip_part.parse::<std::net::IpAddr>().is_ok() {
        return true;
    }
    // Domain-scoped dnsmasq rule `/domain/ip` or `/domain/`
    if let Some(rest) = tok.strip_prefix('/') {
        let parts: Vec<&str> = rest.split('/').collect();
        if parts.len() == 2 {
            let domain = parts[0];
            let target = parts[1];
            let domain_ok = !domain.is_empty()
                && domain
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_'));
            let target_ip = target.split('#').next().unwrap_or(target);
            let target_ok =
                target.is_empty() || target_ip.parse::<std::net::IpAddr>().is_ok();
            return domain_ok && target_ok;
        }
    }
    false
}

/// Pure-Rust read-only parser for legacy `/etc/ipsec-gw/dns.pre.state` (NEVER executes shell!).
/// Parses only the 4 known keys (`prev_noresolv`, `prev_servers`, `prev_dns_redirect`, `prev_confdir`).
pub fn parse_legacy_dns_pre_state(text: &str) -> DnsPreState {
    let mut state = DnsPreState::default();
    for raw_line in text.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let Some((key, val_raw)) = line.split_once('=') else {
            continue;
        };
        let key = key.trim();
        let Some(val) = unquote_shell_single(val_raw) else {
            continue;
        };
        match key {
            "prev_noresolv" => {
                if matches!(val.as_str(), "0" | "1") {
                    state.noresolv = Some(val);
                }
            }
            "prev_dns_redirect" => {
                if matches!(val.as_str(), "0" | "1") {
                    state.dns_redirect = Some(val);
                }
            }
            "prev_confdir" => {
                if is_safe_uci_value(&val) && val.starts_with('/') {
                    state.confdir = Some(val);
                }
            }
            "prev_servers" => {
                for tok in val.split_whitespace() {
                    if is_valid_legacy_server_token(tok) {
                        if !state.servers.iter().any(|s| s == tok) {
                            state.servers.push(tok.to_string());
                        }
                    }
                }
            }
            _ => {}
        }
    }
    state
}

/// Load existing `DnsPreState` from `dns.pre.json`, falling back to read-only `dns.pre.state`.
pub fn load_dns_pre_state(root: &Path) -> Option<DnsPreState> {
    let json_path = resolve_root(root, DNS_PRE_JSON);
    if let Ok(raw) = fs::read_to_string(&json_path) {
        if let Ok(val) = JsonValue::parse(&raw) {
            if let Ok(st) = DnsPreState::from_json(&val) {
                return Some(st);
            }
        }
    }
    let legacy_path = resolve_root(root, DNS_PRE_LEGACY);
    if let Ok(raw) = fs::read_to_string(&legacy_path) {
        return Some(parse_legacy_dns_pre_state(&raw));
    }
    None
}

pub fn save_dns_pre_state(root: &Path, state: &DnsPreState) -> Result<(), String> {
    let path = resolve_root(root, DNS_PRE_JSON);
    let body = format!("{}\n", state.to_json().to_json_pretty());
    atomic_io::write_atomic_str(&path, &body, 0o600)
        .map_err(|e| format!("failed saving {}: {e}", path.display()))
}

fn read_dnsmasq_servers(pkg: &UciPackage, spec: &str) -> Vec<String> {
    let mut out = Vec::new();
    if let Some(scalar) = pkg.get(spec, "server") {
        for tok in scalar.split_whitespace() {
            if !out.iter().any(|s| s == tok) {
                out.push(tok.to_string());
            }
        }
    }
    for item in pkg.get_list(spec, "server") {
        if !out.iter().any(|s| s == item) {
            out.push(item.to_string());
        }
    }
    out
}

fn read_dnsmasq_confdir(pkg: &UciPackage, spec: &str) -> Option<String> {
    if let Some(v) = pkg.get(spec, "confdir").filter(|s| !s.is_empty()) {
        return Some(v.to_string());
    }
    pkg.get_list(spec, "confdir")
        .into_iter()
        .find(|s| !s.is_empty() && *s != DNSMASQ_CONFDIR)
        .map(str::to_string)
}

fn snapshot_current_dnsmasq(pkg: &UciPackage, spec: &str) -> DnsPreState {
    DnsPreState {
        noresolv: pkg.get(spec, "noresolv").map(str::to_string),
        servers: read_dnsmasq_servers(pkg, spec),
        confdir: read_dnsmasq_confdir(pkg, spec),
        dns_redirect: pkg.get(spec, "dns_redirect").map(str::to_string),
        cachesize: pkg.get(spec, "cachesize").map(str::to_string),
        min_cache_ttl: pkg.get(spec, "min_cache_ttl").map(str::to_string),
        use_stale_cache: pkg.get(spec, "use_stale_cache").map(str::to_string),
        nonegcache: pkg.get(spec, "nonegcache").map(str::to_string),
        allservers: pkg.get(spec, "allservers").map(str::to_string),
        applied_overseas_dns: Vec::new(),
    }
}

/// Remove managed `10-cn-domains.conf` in `global` mode so domestic CN DNS never loops into `xfrm0`.
/// Returns `true` if the file existed and was removed.
pub fn remove_cn_domains_for_global_mode(root: &Path) -> bool {
    let path = resolve_root(root, CN_DOMAINS_CONF);
    if path.exists() {
        fs::remove_file(&path).is_ok()
    } else {
        false
    }
}

/// Compute the effective dnsmasq upstream `server` list for `cfg`
/// (filtering out IPv6 upstreams when `cfg.force_overseas_ipv4` is enabled).
pub fn effective_overseas_dns_servers(cfg: &IpsecGwConfig) -> Vec<String> {
    if cfg.force_overseas_ipv4 {
        let v4_only: Vec<String> = cfg
            .overseas_dns
            .iter()
            .filter(|ns| {
                let ip_part = ns.split('#').next().unwrap_or(ns.as_str()).trim();
                !matches!(
                    ip_part.parse::<std::net::IpAddr>(),
                    Ok(std::net::IpAddr::V6(_))
                )
            })
            .cloned()
            .collect();
        if v4_only.is_empty() {
            cfg.overseas_dns.clone()
        } else {
            v4_only
        }
    } else {
        cfg.overseas_dns.clone()
    }
}

fn parse_dropin_server_line(line: &str) -> Option<(String, String)> {
    let trimmed = line.trim();
    let rest = trimmed.strip_prefix("server=/")?;
    let (domain, target) = rest.split_once('/')?;
    if domain.is_empty() || target.is_empty() || target.contains('/') {
        return None;
    }
    let ip_part = target.split('#').next().unwrap_or(target).trim();
    if ip_part.parse::<IpAddr>().is_err() {
        return None;
    }
    Some((domain.to_ascii_lowercase(), target.trim().to_string()))
}

/// Idempotently expand single-upstream pinned `server=/<domain>/<ip>` entries inside legacy
/// `/etc/ipsec-gw/dnsmasq.d/00-*.conf` drop-ins to race all effective overseas upstreams when
/// `upstreams.len() >= 2` (eliminating single-upstream DNS timeouts under lossy links).
///
/// - Only upgrades domains pinned to a single IP that belongs to `upstreams` (leaves custom
///   internal/LAN resolvers and already multi-upstream domains untouched).
/// - Skips hidden dotfiles and symlinks; performs zero writes when already converged.
pub fn repair_single_upstream_dropins(
    root: &Path,
    upstreams: &[String],
) -> Result<bool, String> {
    if upstreams.len() < 2 {
        return Ok(false);
    }
    let dir = resolve_root(root, DNSMASQ_CONFDIR);
    let Ok(rd) = fs::read_dir(&dir) else {
        return Ok(false);
    };

    let upstream_set: HashSet<&str> = upstreams.iter().map(String::as_str).collect();
    let mut files: Vec<PathBuf> = rd
        .flatten()
        .map(|e| e.path())
        .filter(|p| {
            let meta = match fs::symlink_metadata(p) {
                Ok(m) => m,
                Err(_) => return false,
            };
            meta.file_type().is_file()
                && p.file_name()
                    .and_then(|s| s.to_str())
                    .is_some_and(|n| n.starts_with("00-") && n.ends_with(".conf"))
        })
        .collect();
    files.sort();

    let mut any_changed = false;
    for path in files {
        let Ok(text) = fs::read_to_string(&path) else {
            continue;
        };

        let mut domain_targets: BTreeMap<String, Vec<String>> = BTreeMap::new();
        for raw in text.lines() {
            if let Some((dom, tgt)) = parse_dropin_server_line(raw) {
                let entry = domain_targets.entry(dom).or_default();
                if !entry.iter().any(|x| x == &tgt) {
                    entry.push(tgt);
                }
            }
        }

        let mut expanded: HashSet<String> = HashSet::new();
        let mut out_lines: Vec<String> = Vec::new();
        let mut dirty = false;

        for raw in text.lines() {
            let line = raw.strip_suffix('\r').unwrap_or(raw);
            out_lines.push(line.to_string());

            if let Some((dom, tgt)) = parse_dropin_server_line(line) {
                if upstream_set.contains(tgt.as_str())
                    && domain_targets.get(&dom).is_some_and(|targets| {
                        targets.len() < upstreams.len()
                            && targets.iter().all(|t| upstream_set.contains(t.as_str()))
                    })
                    && expanded.insert(dom.clone())
                {
                    let existing_targets = &domain_targets[&dom];
                    let orig_domain = line
                        .trim()
                        .strip_prefix("server=/")
                        .and_then(|r| r.split_once('/').map(|(d, _)| d))
                        .unwrap_or(dom.as_str());
                    for ns in upstreams {
                        if !existing_targets.iter().any(|t| t == ns) {
                            out_lines.push(format!("server=/{orig_domain}/{ns}"));
                            dirty = true;
                        }
                    }
                }
            }
        }

        if dirty {
            let mut rendered = out_lines.join("\n");
            rendered.push('\n');
            atomic_io::write_atomic_str(&path, &rendered, 0o644)
                .map_err(|e| format!("failed updating {}: {e}", path.display()))?;
            any_changed = true;
        }
    }

    Ok(any_changed)
}

/// Idempotently verify `/etc/config/dhcp` and legacy `00-*.conf` drop-ins match `cfg` on
/// `ferro-ipsec` boot/watch startup:
/// - Cleans stale IPv6 upstreams (e.g. `2606:4700:4700::1111`) left by pre-v6.0.2 configs.
/// - Ensures `nonegcache='0'`, `allservers='1'` (when >=2 effective upstreams), and multi-upstream
///   `00-*.conf` drop-ins so negative replies cache locally and DNS races concurrently.
/// - Performs **zero disk writes and zero `dnsmasq` restarts** when already converged!
pub fn ensure_dhcp_dns_converged(
    root: &Path,
    cfg: &IpsecGwConfig,
    runner: &dyn CmdRunner,
) -> Result<bool, String> {
    let dhcp_path = resolve_root(root, "/etc/config/dhcp");
    if !dhcp_path.exists() {
        return Ok(false);
    }
    let pkg = UciPackage::load(root, "dhcp")
        .map_err(|e| format!("failed loading /etc/config/dhcp: {e}"))?;
    let spec = "@dnsmasq[0]";
    let desired = effective_overseas_dns_servers(cfg);
    let global_cn_clean =
        cfg.route_mode != "global" || !resolve_root(root, CN_DOMAINS_CONF).exists();
    let nonegcache_ok = pkg.get(spec, "nonegcache") == Some("0");
    let allservers_ok = desired.len() < 2 || pkg.get(spec, "allservers") == Some("1");

    let dropins_repaired = repair_single_upstream_dropins(root, &desired)?;

    if !dropins_repaired
        && pkg.resolve_section(spec).is_some()
        && pkg.get(spec, "noresolv") == Some("1")
        && pkg.get(spec, "confdir") == Some(DNSMASQ_CONFDIR)
        && pkg.get(spec, "dns_redirect") == Some("1")
        && nonegcache_ok
        && allservers_ok
        && read_dnsmasq_servers(&pkg, spec) == desired
        && global_cn_clean
    {
        return Ok(false);
    }

    apply_dhcp_dns_state(root, cfg, runner)?;
    Ok(true)
}

/// Commit-last DNS mutation: snapshots all 9 keys + `applied_overseas_dns` into `0600` `dns.pre.json`,
/// updates `<root>/etc/config/dhcp` atomically via `UciPackage`, repairs single-upstream `00-*.conf`
/// drop-ins, and restarts `dnsmasq`.
pub fn apply_dhcp_dns_state(
    root: &Path,
    cfg: &IpsecGwConfig,
    runner: &dyn CmdRunner,
) -> Result<(), String> {
    let mut pkg = UciPackage::load_or_empty(root, "dhcp")
        .map_err(|e| format!("failed loading /etc/config/dhcp: {e}"))?;
    if pkg.resolve_section("@dnsmasq[0]").is_none() {
        pkg.add_unnamed_section("dnsmasq");
    }
    let spec = "@dnsmasq[0]";

    let effective_overseas_dns = effective_overseas_dns_servers(cfg);

    let mut pre = match load_dns_pre_state(root) {
        Some(existing) => existing,
        None => snapshot_current_dnsmasq(&pkg, spec),
    };
    for ns in &effective_overseas_dns {
        if !pre.applied_overseas_dns.iter().any(|x| x == ns) {
            pre.applied_overseas_dns.push(ns.clone());
        }
    }
    save_dns_pre_state(root, &pre)?;

    pkg.set(spec, "noresolv", "1");
    let ns_refs: Vec<&str> = effective_overseas_dns.iter().map(|s| s.as_str()).collect();
    pkg.set_list(spec, "server", &ns_refs);

    if cfg.route_mode == "global" {
        remove_cn_domains_for_global_mode(root);
        // Keep confdir pointed to dnsmasq.d for user drop-ins (e.g. 00-*.conf),
        // without 10-cn-domains.conf so CN DNS is never sent into xfrm0.
        let _ = fs::create_dir_all(resolve_root(root, DNSMASQ_CONFDIR));
        pkg.set(spec, "confdir", DNSMASQ_CONFDIR);
    } else {
        let _ = fs::create_dir_all(resolve_root(root, DNSMASQ_CONFDIR));
        pkg.set(spec, "confdir", DNSMASQ_CONFDIR);
    }

    pkg.set(spec, "dns_redirect", "1");
    pkg.set(spec, "cachesize", "2000");
    pkg.set(spec, "min_cache_ttl", "60");
    pkg.set(spec, "use_stale_cache", "300");
    pkg.set(spec, "nonegcache", "0");
    if effective_overseas_dns.len() >= 2 {
        pkg.set(spec, "allservers", "1");
    } else {
        restore_opt(&mut pkg, spec, "allservers", pre.allservers.as_deref());
    }

    let _ = repair_single_upstream_dropins(root, &effective_overseas_dns)?;

    pkg.save_if_dirty()
        .map_err(|e| format!("failed saving /etc/config/dhcp: {e}"))?;

    let _ = runner.run(
        "/etc/init.d/dnsmasq",
        &["restart"],
        DNSMASQ_RESTART_TIMEOUT_MS,
    );
    Ok(())
}

/// Returns `true` when `servers` contains at least one global (non-domain-scoped) upstream server.
/// Domain-scoped dnsmasq rules start with `'/'` (e.g. `server=/example.com/1.2.3.4`).
pub fn has_global_upstream_server(servers: &[String]) -> bool {
    servers.iter().any(|s| {
        let t = s.trim();
        !t.is_empty() && !t.starts_with('/')
    })
}

/// Surgically restore all 7 dnsmasq UCI keys from `dns.pre.json` (or legacy `dns.pre.state`),
/// removing all previously applied overseas DNS servers and preventing permanent `noresolv=1` lockout.
///
/// NEVER overwrites `/etc/config/dhcp` from `dhcp.pre.bak` and NEVER touches `/etc/rc.local`.
pub fn restore_dhcp_dns_state(
    root: &Path,
    cfg: &IpsecGwConfig,
    runner: &dyn CmdRunner,
) -> Result<(), String> {
    let dhcp_path = resolve_root(root, "/etc/config/dhcp");
    let pre = load_dns_pre_state(root);

    if !dhcp_path.exists() {
        let _ = fs::remove_file(resolve_root(root, DNS_PRE_JSON));
        let _ = fs::remove_file(resolve_root(root, DNS_PRE_LEGACY));
        let _ = fs::remove_file(resolve_root(root, DHCP_PRE_BAK));
        return Ok(());
    }

    let mut pkg = UciPackage::load(root, "dhcp")
        .map_err(|e| format!("failed loading /etc/config/dhcp: {e}"))?;
    let spec = "@dnsmasq[0]";
    if pkg.resolve_section(spec).is_none() {
        let _ = fs::remove_file(resolve_root(root, DNS_PRE_JSON));
        let _ = fs::remove_file(resolve_root(root, DNS_PRE_LEGACY));
        let _ = fs::remove_file(resolve_root(root, DHCP_PRE_BAK));
        return Ok(());
    }

    // 1. Remove managed confdir entry (whether stored as scalar option or list).
    if pkg.get(spec, "confdir") == Some(DNSMASQ_CONFDIR) {
        pkg.delete_option(spec, "confdir");
    } else {
        let confdirs = pkg.get_list(spec, "confdir");
        if confdirs.contains(&DNSMASQ_CONFDIR) {
            let kept: Vec<String> = confdirs
                .into_iter()
                .filter(|c| *c != DNSMASQ_CONFDIR)
                .map(str::to_string)
                .collect();
            if kept.is_empty() {
                pkg.delete_option(spec, "confdir");
            } else {
                let refs: Vec<&str> = kept.iter().map(String::as_str).collect();
                pkg.set_list(spec, "confdir", &refs);
            }
        }
    }

    // 2. Remove both the actually-applied overseas DNS AND current configured overseas DNS.
    let mut to_remove: Vec<String> = cfg.overseas_dns.clone();
    if let Some(ref st) = pre {
        for ns in &st.applied_overseas_dns {
            if !to_remove.iter().any(|x| x == ns) {
                to_remove.push(ns.clone());
            }
        }
    }

    let current_servers = read_dnsmasq_servers(&pkg, spec);
    let mut kept_servers: Vec<String> = current_servers
        .into_iter()
        .filter(|s| !to_remove.iter().any(|r| r == s))
        .collect();

    // 3. Restore all 7 keys if pre-state exists, otherwise apply anti-lockout noresolv guard.
    if let Some(ref st) = pre {
        for prev_ns in &st.servers {
            if !kept_servers.iter().any(|s| s == prev_ns) {
                kept_servers.push(prev_ns.clone());
            }
        }
        if kept_servers.is_empty() {
            pkg.delete_option(spec, "server");
        } else {
            let refs: Vec<&str> = kept_servers.iter().map(String::as_str).collect();
            pkg.set_list(spec, "server", &refs);
        }

        if let Some(ref c) = st.confdir {
            if c != DNSMASQ_CONFDIR {
                pkg.set(spec, "confdir", c);
            }
        }
        restore_opt(&mut pkg, spec, "noresolv", st.noresolv.as_deref());
        restore_opt(&mut pkg, spec, "dns_redirect", st.dns_redirect.as_deref());
        restore_opt(&mut pkg, spec, "cachesize", st.cachesize.as_deref());
        restore_opt(&mut pkg, spec, "min_cache_ttl", st.min_cache_ttl.as_deref());
        restore_opt(
            &mut pkg,
            spec,
            "use_stale_cache",
            st.use_stale_cache.as_deref(),
        );
        restore_opt(&mut pkg, spec, "nonegcache", st.nonegcache.as_deref());
        restore_opt(&mut pkg, spec, "allservers", st.allservers.as_deref());
    } else {
        if kept_servers.is_empty() {
            pkg.delete_option(spec, "server");
        } else {
            let refs: Vec<&str> = kept_servers.iter().map(String::as_str).collect();
            pkg.set_list(spec, "server", &refs);
        }
        // Anti-lockout: if zero global upstream servers remain (even if domain-scoped
        // `server=/foo/1.2.3.4` rules exist), clear `noresolv` so ISP DNS resumes working!
        if !has_global_upstream_server(&kept_servers) {
            pkg.delete_option(spec, "noresolv");
        }
    }

    let dirty = pkg
        .save_if_dirty()
        .map_err(|e| format!("failed saving /etc/config/dhcp: {e}"))?;

    let _ = fs::remove_file(resolve_root(root, DNS_PRE_JSON));
    let _ = fs::remove_file(resolve_root(root, DNS_PRE_LEGACY));
    let _ = fs::remove_file(resolve_root(root, DHCP_PRE_BAK));

    if dirty {
        let _ = runner.run(
            "/etc/init.d/dnsmasq",
            &["restart"],
            DNSMASQ_RESTART_TIMEOUT_MS,
        );
    }
    Ok(())
}

fn restore_opt(pkg: &mut UciPackage, spec: &str, key: &str, prev: Option<&str>) {
    match prev.filter(|s| !s.is_empty()) {
        Some(v) => {
            pkg.set(spec, key, v);
        }
        None => {
            pkg.delete_option(spec, key);
        }
    }
}
