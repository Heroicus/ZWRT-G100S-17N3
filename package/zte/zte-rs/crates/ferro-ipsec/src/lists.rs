// SPDX-License-Identifier: GPL-2.0-only
//! Pure-Rust GeoIP & China domain list updater (replaces 145L `ipsec-gw-update`).
//!
//! Security guarantees:
//! - Strictly parses `cn_dns` via `IpAddr` (zero `awk -v` backslash RCE!).
//! - Strict RFC-1035 domain validation & strict IPv4/IPv6 CIDR validation (zero `nft`/`dnsmasq` injection!).
//! - Minimum sanity floors (`>=1000` v4, `>=100` v6, `>=1000` full / `>=50` compact domains).
//! - Mandatory `nft -c -f` dry-run validation before atomic replace of live files.
//! - Serialized under `FERRO_IPSEC_LOCK`; persists `/etc/ipsec-gw/dns_applied.json`.

use std::collections::HashSet;
use std::fs;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::Path;

use ferro_common::atomic_io;
use ferro_common::json::JsonValue;

use crate::config::{load_config, parse_single_ip, validate_config, IpsecGwConfig};
use crate::dataplane::{TempFileGuard, GEOIP_V4_NFT_FILE, GEOIP_V6_NFT_FILE, STATE_DIR};
use crate::dns::{CN_DOMAINS_CONF, DNSMASQ_CONFDIR};
use crate::lock::acquire_ipsec_lock;
use crate::sys::{resolve_root, CmdRunner};

pub const COMPACT_DOMAINS_LIST: &str = "/usr/share/ferro-ipsec-gw/cn-domains-compact.list";
pub const DNS_APPLIED_JSON: &str = "/etc/ipsec-gw/dns_applied.json";

pub const FULL_DOMAINS_URL: &str =
    "https://raw.githubusercontent.com/felixonmars/dnsmasq-china-list/master/accelerated-domains.china.conf";
pub const GEOIP_V4_URL: &str =
    "https://raw.githubusercontent.com/17mon/china_ip_list/master/china_ip_list.txt";
pub const GEOIP_V6_APNIC_URL: &str =
    "https://ftp.apnic.net/apnic/stats/apnic/delegated-apnic-latest";

pub const MIN_GEOIP_V4_COUNT: usize = 1000;
pub const MIN_GEOIP_V6_COUNT: usize = 100;
pub const MIN_DOMAINS_FULL_COUNT: usize = 1000;
pub const MIN_DOMAINS_COMPACT_COUNT: usize = 50;

const FETCH_TIMEOUT_MS: u64 = 60_000;
const NFT_CHECK_TIMEOUT_MS: u64 = 10_000;
const DNSMASQ_RESTART_TIMEOUT_MS: u64 = 10_000;

/// Strict RFC-1035 domain validation (lowercase ASCII, multi-label, 1..=253 bytes).
pub fn is_valid_rfc1035_domain(d: &str) -> bool {
    if d.is_empty() || d.len() > 253 || !d.contains('.') {
        return false;
    }
    if d.starts_with('.') || d.ends_with('.') {
        return false;
    }
    for label in d.split('.') {
        if label.is_empty() || label.len() > 63 {
            return false;
        }
        let bytes = label.as_bytes();
        if bytes[0] == b'-' || bytes[bytes.len() - 1] == b'-' {
            return false;
        }
        if !bytes
            .iter()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'-')
        {
            return false;
        }
    }
    true
}

/// Build `10-cn-domains.conf` from the built-in compact list using strictly parsed `IpAddr`.
pub fn build_compact_cn_domains(
    compact_list_text: &str,
    cn_dns: IpAddr,
    min_domains: usize,
) -> Result<(String, usize), String> {
    let mut out = String::with_capacity(compact_list_text.len() + 256);
    out.push_str(&format!(
        "# China domains (compact mode) -> domestic DNS {cn_dns}\n"
    ));
    out.push_str(
        "# Managed by FerroOS ferro-ipsec (dns_mode=compact; set ipsec_gw.main.dns_mode='full' for upstream full list)\n",
    );
    out.push_str(&format!("server=/cn/{cn_dns}\n"));

    let mut seen: HashSet<String> = HashSet::new();
    let mut count = 0usize;

    for raw in compact_list_text.lines() {
        let trimmed = raw.strip_suffix('\r').unwrap_or(raw).trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let d = trimmed.to_ascii_lowercase();
        if d == "cn" || d.ends_with(".cn") {
            continue;
        }
        if !is_valid_rfc1035_domain(&d) {
            return Err(format!("invalid domain '{trimmed}' in compact domain list"));
        }
        if seen.insert(d.clone()) {
            out.push_str(&format!("server=/{d}/{cn_dns}\n"));
            count += 1;
        }
    }

    if count < min_domains {
        return Err(format!(
            "compact domain list below minimum floor ({count} < {min_domains})"
        ));
    }
    Ok((out, count))
}

/// Build `10-cn-domains.conf` from upstream `accelerated-domains.china.conf` with strict validation.
pub fn build_full_cn_domains(
    raw_text: &str,
    cn_dns: IpAddr,
    min_domains: usize,
) -> Result<(String, usize), String> {
    let mut out = String::with_capacity(raw_text.len().min(4 * 1024 * 1024) + 256);
    out.push_str(&format!(
        "# China domains (full mode) -> domestic DNS {cn_dns}\n"
    ));
    out.push_str("# Source: felixonmars/dnsmasq-china-list accelerated-domains.china.conf\n");

    let mut seen: HashSet<String> = HashSet::new();
    let mut count = 0usize;

    for raw in raw_text.lines() {
        let trimmed = raw.strip_suffix('\r').unwrap_or(raw).trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let Some(rest) = trimmed.strip_prefix("server=/") else {
            return Err(format!(
                "unexpected non-server directive in full domain feed: '{trimmed}'"
            ));
        };
        let parts: Vec<&str> = rest.split('/').collect();
        if parts.len() != 2 {
            return Err(format!(
                "malformed server=/domain/ip line in full domain feed: '{trimmed}'"
            ));
        }
        let domain = parts[0].trim().to_ascii_lowercase();
        if domain != "cn" && !is_valid_rfc1035_domain(&domain) {
            return Err(format!(
                "invalid domain '{domain}' in full domain feed"
            ));
        }
        if parts[1].trim().parse::<IpAddr>().is_err() {
            return Err(format!(
                "invalid upstream IP '{}' in full domain feed",
                parts[1]
            ));
        }
        if seen.insert(domain.clone()) {
            out.push_str(&format!("server=/{domain}/{cn_dns}\n"));
            count += 1;
        }
    }

    if count < min_domains {
        return Err(format!(
            "full domain feed below minimum floor ({count} < {min_domains})"
        ));
    }
    Ok((out, count))
}

/// Build `geoip_cn.nft` from IPv4 CIDR feed with strict parsing and minimum sanity floor.
/// Rejects any non-comment line that is not a strict `<Ipv4Addr>/<1..=32>` CIDR (zero `nft` injection!).
pub fn build_geoip_v4_nft(raw_text: &str, min_entries: usize) -> Result<(String, usize), String> {
    let mut cidrs: Vec<String> = Vec::new();
    let mut seen: HashSet<(Ipv4Addr, u8)> = HashSet::new();

    for raw in raw_text.lines() {
        let trimmed = raw.strip_suffix('\r').unwrap_or(raw).trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let (addr_s, plen_s) = trimmed.split_once('/').ok_or_else(|| {
            format!("invalid IPv4 CIDR line in GeoIP feed: '{trimmed}'")
        })?;
        let ip = addr_s.parse::<Ipv4Addr>().map_err(|_| {
            format!("invalid IPv4 address in GeoIP feed: '{trimmed}'")
        })?;
        let plen = plen_s.parse::<u8>().map_err(|_| {
            format!("invalid IPv4 prefix length in GeoIP feed: '{trimmed}'")
        })?;
        if !(1..=32).contains(&plen) {
            return Err(format!(
                "IPv4 prefix length out of range in GeoIP feed: '{trimmed}'"
            ));
        }
        if seen.insert((ip, plen)) {
            cidrs.push(format!("{ip}/{plen}"));
        }
    }

    if cidrs.len() < min_entries {
        return Err(format!(
            "GeoIP IPv4 feed below minimum floor ({} < {min_entries})",
            cidrs.len()
        ));
    }

    let mut out = String::with_capacity(cidrs.len() * 28 + 256);
    out.push_str("#!/usr/sbin/nft -f\n");
    out.push_str("table inet ipsec_gw {\n");
    out.push_str("    set china_ip {\n");
    out.push_str("        type ipv4_addr\n");
    out.push_str("        flags interval\n");
    out.push_str("        auto-merge\n");
    out.push_str("        elements = {\n");
    for c in &cidrs {
        out.push_str("            ");
        out.push_str(c);
        out.push_str(",\n");
    }
    out.push_str("        }\n");
    out.push_str("    }\n");
    out.push_str("}\n");
    Ok((out, cidrs.len()))
}

/// Build `geoip6_cn.nft` from APNIC delegated stats with strict IPv6 CIDR parsing and minimum floor.
pub fn build_geoip_v6_nft(apnic_raw: &str, min_entries: usize) -> Result<(String, usize), String> {
    let mut cidrs: Vec<String> = Vec::new();
    let mut seen: HashSet<(Ipv6Addr, u8)> = HashSet::new();

    for raw in apnic_raw.lines() {
        let trimmed = raw.strip_suffix('\r').unwrap_or(raw).trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let fields: Vec<&str> = trimmed.split('|').collect();
        if fields.len() < 5 {
            continue;
        }
        if fields[0] != "apnic" || fields[1] != "CN" || fields[2] != "ipv6" {
            continue;
        }
        if trimmed
            .bytes()
            .any(|b| matches!(b, b'{' | b'}' | b';' | b'"' | b'\'' | b'\\'))
        {
            return Err(format!(
                "disallowed syntax characters in APNIC IPv6 row: '{trimmed}'"
            ));
        }
        let ip = fields[3].parse::<Ipv6Addr>().map_err(|_| {
            format!("invalid IPv6 address in APNIC feed: '{}'", fields[3])
        })?;
        let plen = fields[4].parse::<u8>().map_err(|_| {
            format!("invalid IPv6 prefix length in APNIC feed: '{}'", fields[4])
        })?;
        if !(1..=128).contains(&plen) {
            return Err(format!(
                "IPv6 prefix length out of range in APNIC feed: {plen}"
            ));
        }
        if seen.insert((ip, plen)) {
            cidrs.push(format!("{ip}/{plen}"));
        }
    }

    if cidrs.len() < min_entries {
        return Err(format!(
            "GeoIP IPv6 feed below minimum floor ({} < {min_entries})",
            cidrs.len()
        ));
    }

    let mut out = String::with_capacity(cidrs.len() * 36 + 256);
    out.push_str("#!/usr/sbin/nft -f\n");
    out.push_str("table inet ipsec_gw {\n");
    out.push_str("    set china_ip6 {\n");
    out.push_str("        type ipv6_addr\n");
    out.push_str("        flags interval\n");
    out.push_str("        auto-merge\n");
    out.push_str("        elements = {\n");
    for c in &cidrs {
        out.push_str("            ");
        out.push_str(c);
        out.push_str(",\n");
    }
    out.push_str("        }\n");
    out.push_str("    }\n");
    out.push_str("}\n");
    Ok((out, cidrs.len()))
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DnsAppliedMeta {
    pub cn_dns: String,
    pub dns_mode: String,
}

pub fn load_dns_applied_meta(root: &Path) -> Option<DnsAppliedMeta> {
    let raw = fs::read_to_string(resolve_root(root, DNS_APPLIED_JSON)).ok()?;
    let val = JsonValue::parse(&raw).ok()?;
    Some(DnsAppliedMeta {
        cn_dns: val.get_str("cn_dns")?.to_string(),
        dns_mode: val.get_str("dns_mode")?.to_string(),
    })
}

pub fn save_dns_applied_meta(root: &Path, cfg: &IpsecGwConfig) -> Result<(), String> {
    let obj = JsonValue::Object(vec![
        ("cn_dns".to_string(), JsonValue::Str(cfg.cn_dns.clone())),
        ("dns_mode".to_string(), JsonValue::Str(cfg.dns_mode.clone())),
    ]);
    let path = resolve_root(root, DNS_APPLIED_JSON);
    atomic_io::write_atomic_str(&path, &(obj.to_json_string() + "\n"), 0o600)
        .map_err(|e| format!("failed saving {}: {e}", path.display()))
}

/// Download URL to `dest` with bounded timeouts (`uclient-fetch` -> `curl` -> `wget`).
fn fetch_url(url: &str, dest: &Path, runner: &dyn CmdRunner) -> Result<String, String> {
    let dest_s = dest.to_string_lossy().into_owned();
    let attempts: [(&str, Vec<&str>); 3] = [
        ("uclient-fetch", vec!["-q", "-T", "60", "-O", &dest_s, url]),
        ("curl", vec!["-fsSL", "--max-time", "60", "-o", &dest_s, url]),
        ("wget", vec!["-q", "-T", "60", "-O", &dest_s, url]),
    ];

    let mut last_err = String::new();
    for (bin, args) in &attempts {
        match runner.run(bin, args, FETCH_TIMEOUT_MS) {
            Ok(out) if out.code == 0 => {
                if let Ok(text) = fs::read_to_string(dest) {
                    if !text.trim().is_empty() {
                        return Ok(text);
                    }
                }
                last_err = format!("{bin} succeeded but produced empty file for {url}");
            }
            Ok(out) => {
                last_err = format!("{bin} failed (code {}): {}", out.code, out.stderr.trim());
            }
            Err(e) => {
                last_err = e;
            }
        }
    }
    Err(format!("failed fetching {url}: {last_err}"))
}

/// Ensure `10-cn-domains.conf` is generated and up-to-date for `(cfg.cn_dns, cfg.dns_mode)`
/// (caller must hold `FERRO_IPSEC_LOCK`).
pub fn ensure_cn_domains_up_to_date_locked(
    root: &Path,
    cfg: &IpsecGwConfig,
    runner: &dyn CmdRunner,
) -> Result<bool, String> {
    let target = resolve_root(root, CN_DOMAINS_CONF);
    let applied = load_dns_applied_meta(root);
    let already_current = target.is_file()
        && fs::metadata(&target).map(|m| m.len() > 0).unwrap_or(false)
        && applied
            .as_ref()
            .is_some_and(|m| m.cn_dns == cfg.cn_dns && m.dns_mode == cfg.dns_mode);
    if already_current {
        return Ok(false);
    }

    let cn_dns = parse_single_ip(&cfg.cn_dns, "cn_dns")?;
    let (rendered, _count) = build_domains_for_config(root, cfg, cn_dns, runner)?;
    let _ = fs::create_dir_all(resolve_root(root, DNSMASQ_CONFDIR));
    atomic_io::write_atomic_str(&target, &rendered, 0o644)
        .map_err(|e| format!("failed writing {}: {e}", target.display()))?;
    save_dns_applied_meta(root, cfg)?;
    Ok(true)
}

fn build_domains_for_config(
    root: &Path,
    cfg: &IpsecGwConfig,
    cn_dns: IpAddr,
    runner: &dyn CmdRunner,
) -> Result<(String, usize), String> {
    if cfg.dns_mode == "full" {
        let stage_dir = resolve_root(root, STATE_DIR);
        let tmp = TempFileGuard::create(&stage_dir, "domains.raw", "", 0o600)?;
        let raw = fetch_url(FULL_DOMAINS_URL, tmp.path(), runner)?;
        build_full_cn_domains(&raw, cn_dns, MIN_DOMAINS_FULL_COUNT)
    } else {
        let compact_path = std::env::var_os("IPSEC_GW_COMPACT_LIST")
            .map(std::path::PathBuf::from)
            .unwrap_or_else(|| resolve_root(root, COMPACT_DOMAINS_LIST));
        let text = fs::read_to_string(&compact_path).map_err(|e| {
            format!(
                "compact domain list not found ({}): {e}",
                compact_path.display()
            )
        })?;
        build_compact_cn_domains(&text, cn_dns, MIN_DOMAINS_COMPACT_COUNT)
    }
}

/// Update split-DNS and (unless `dns_only`) GeoIP v4/v6 nftables sets under `FERRO_IPSEC_LOCK`.
///
/// Dry-runs both GeoIP `.nft` files via `nft -c -f` before atomically replacing live files.
pub fn update_lists_with(
    root: &Path,
    dns_only: bool,
    no_restart: bool,
    if_enabled: bool,
    runner: &dyn CmdRunner,
) -> Result<String, String> {
    let _lock = acquire_ipsec_lock(root)?;
    update_lists_locked_with(root, dns_only, no_restart, if_enabled, runner)
}

/// Update split-DNS / GeoIP lists assuming caller already holds `FERRO_IPSEC_LOCK`.
pub fn update_lists_locked_with(
    root: &Path,
    dns_only: bool,
    no_restart: bool,
    if_enabled: bool,
    runner: &dyn CmdRunner,
) -> Result<String, String> {
    let enabled_flag = resolve_root(root, "/etc/ipsec-gw/enabled");
    if if_enabled && !enabled_flag.exists() {
        return Ok("ipsec-gw disabled; skipped update".to_string());
    }

    let cfg = load_config(root)?;
    validate_config(&cfg)?;
    let cn_dns = parse_single_ip(&cfg.cn_dns, "cn_dns")?;

    let (domains_rendered, domain_count) = build_domains_for_config(root, &cfg, cn_dns, runner)?;

    let stage_dir = resolve_root(root, STATE_DIR);
    let _ = fs::create_dir_all(resolve_root(root, DNSMASQ_CONFDIR));

    if dns_only {
        atomic_io::write_atomic_str(&resolve_root(root, CN_DOMAINS_CONF), &domains_rendered, 0o644)
            .map_err(|e| format!("failed updating 10-cn-domains.conf: {e}"))?;
        save_dns_applied_meta(root, &cfg)?;
        if !no_restart && enabled_flag.exists() {
            let _ = runner.run(
                "/etc/init.d/dnsmasq",
                &["restart"],
                DNSMASQ_RESTART_TIMEOUT_MS,
            );
        }
        return Ok(format!(
            "split DNS refreshed (mode={}, dns={}, domains={domain_count})",
            cfg.dns_mode, cfg.cn_dns
        ));
    }

    // Fetch & strictly validate both IPv4 and IPv6 GeoIP feeds BEFORE touching live files.
    let v4_tmp_raw = TempFileGuard::create(&stage_dir, "geoip4.raw", "", 0o600)?;
    let v4_raw = fetch_url(GEOIP_V4_URL, v4_tmp_raw.path(), runner)?;
    let (v4_nft, v4_count) = build_geoip_v4_nft(&v4_raw, MIN_GEOIP_V4_COUNT)?;

    let v6_tmp_raw = TempFileGuard::create(&stage_dir, "apnic.raw", "", 0o600)?;
    let v6_raw = fetch_url(GEOIP_V6_APNIC_URL, v6_tmp_raw.path(), runner)?;
    let (v6_nft, v6_count) = build_geoip_v6_nft(&v6_raw, MIN_GEOIP_V6_COUNT)?;

    // Dry-run validate BOTH generated nft sets with `nft -c -f` before atomic replace!
    let v4_stage = TempFileGuard::create(&stage_dir, "geoip_cn.nft", &v4_nft, 0o644)?;
    let v4_stage_s = v4_stage.path().to_string_lossy().into_owned();
    let chk4 = runner.run("nft", &["-c", "-f", &v4_stage_s], NFT_CHECK_TIMEOUT_MS)?;
    if chk4.code != 0 {
        return Err(format!(
            "geoip_cn.nft failed nft -c -f validation: {}",
            chk4.stderr.trim()
        ));
    }

    let v6_stage = TempFileGuard::create(&stage_dir, "geoip6_cn.nft", &v6_nft, 0o644)?;
    let v6_stage_s = v6_stage.path().to_string_lossy().into_owned();
    let chk6 = runner.run("nft", &["-c", "-f", &v6_stage_s], NFT_CHECK_TIMEOUT_MS)?;
    if chk6.code != 0 {
        return Err(format!(
            "geoip6_cn.nft failed nft -c -f validation: {}",
            chk6.stderr.trim()
        ));
    }

    // All feeds validated & dry-run succeeded: atomically persist all 3 files + applied metadata.
    atomic_io::write_atomic_str(&resolve_root(root, CN_DOMAINS_CONF), &domains_rendered, 0o644)
        .map_err(|e| format!("failed updating 10-cn-domains.conf: {e}"))?;
    atomic_io::write_atomic_str(&resolve_root(root, GEOIP_V4_NFT_FILE), &v4_nft, 0o644)
        .map_err(|e| format!("failed updating geoip_cn.nft: {e}"))?;
    atomic_io::write_atomic_str(&resolve_root(root, GEOIP_V6_NFT_FILE), &v6_nft, 0o644)
        .map_err(|e| format!("failed updating geoip6_cn.nft: {e}"))?;
    save_dns_applied_meta(root, &cfg)?;

    if !no_restart && enabled_flag.exists() {
        crate::reload_nft_locked(root, runner)?;
        let _ = runner.run(
            "/etc/init.d/dnsmasq",
            &["restart"],
            DNSMASQ_RESTART_TIMEOUT_MS,
        );
    }

    Ok(format!(
        "split lists refreshed (mode={}, domains={domain_count}, geoip_v4={v4_count}, geoip_v6={v6_count})",
        cfg.dns_mode
    ))
}
