// SPDX-License-Identifier: GPL-2.0-only
//! Hardware-accelerated IPsec split-routing gateway backend
//! (`GET/POST /api/security/ipsec-gw`).
//!
//! Security & privacy invariants:
//! - ZERO hardcoded private VPS IPs, domains, PSKs, or certificates.
//! - Direct zero-fork read of `/sys/kernel/debug/zx279133-ipsec/stats` for real ZX279133
//!   BTTL SEC `rfc4106(gcm(aes))` hardware crypto telemetry (`hw_packets`, `hw_bytes`,
//!   `hw_errors`, `hw_fallbacks`).
//! - Masks all public/CGNAT IPv4 & global IPv6 addresses in `sa_summary` while keeping
//!   private tunnel endpoints (`xfrm0` RFC1918/ULA) readable.
//! - Generic `/etc/config/ipsec_gw` save writes atomically (`0600`) and NEVER overwrites
//!   or deletes existing hand-tuned `/etc/swanctl/conf.d/*.conf` files.
//! - Strips `LD_PRELOAD` before spawning any OpenWrt CLI child process.

use std::fs;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::path::Path;
use std::process::{Command, Stdio};
use std::sync::Mutex;

use zte_sys::json::JsonWriter;

use crate::http::{extract_json_bool, extract_json_string, extract_json_u64, HttpRequest, HttpResponse};
use crate::infra::sys::write_atomic_0600;
use crate::infra::uci::{is_uci_truthy, UciDoc, UciDocSection as UciSection};
use crate::snapshot::{resolve_in_sysroot, BoardCapabilities};

const DEFAULT_TUNNEL_V4: &str = "10.250.0.2/30";
const DEFAULT_TUNNEL_V6: &str = "fd25::2/126";
const DEFAULT_IF_ID: &str = "42";
const DEFAULT_CN_DNS: &str = "223.5.5.5";
const DEFAULT_OVERSEAS_DNS: &str = "8.8.8.8";
const DEFAULT_ROUTE_MODE: &str = "split";

static IPSEC_GW_LOCK: Mutex<()> = Mutex::new(());

/// Execute `f` while holding `IPSEC_GW_LOCK`.
/// Callers that also touch transparent-proxy offload must preserve strict lock order:
/// `IPSEC_GW_LOCK -> PROXY_CTL_LOCK`.
pub(crate) fn with_ipsec_gw_lock<T>(f: impl FnOnce() -> T) -> T {
    let _guard = IPSEC_GW_LOCK.lock().unwrap();
    f()
}

fn first_ipsec_gw(doc: &UciDoc) -> Option<&UciSection> {
    doc.sections
        .iter()
        .find(|s| s.stype == "ipsec_gw" || s.stype == "global")
}

fn ensure_ipsec_gw_mut(doc: &mut UciDoc) -> &mut UciSection {
    if let Some(idx) = doc
        .sections
        .iter()
        .position(|s| s.stype == "ipsec_gw" || s.stype == "global")
    {
        return &mut doc.sections[idx];
    }
    doc.sections.push(UciSection::new_named("ipsec_gw", "main"));
    doc.sections.last_mut().unwrap()
}

// Narrower than infra::sys::has_control_chars (only NUL/CR/LF); kept to preserve behavior.
fn has_control_chars(s: &str) -> bool {
    s.bytes().any(|b| matches!(b, 0 | b'\r' | b'\n'))
}

fn json_has_key(json: &str, key: &str) -> bool {
    let needle = format!("\"{key}\"");
    let mut pos = 0usize;
    while let Some(idx) = json[pos..].find(&needle) {
        let after = pos + idx + needle.len();
        if json[after..].trim_start().starts_with(':') {
            return true;
        }
        pos = after;
    }
    false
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
    if let Some(n) = extract_json_u64(json, key) {
        return Some(n != 0);
    }
    None
}

fn run_capture_clean(bin: &str, args: &[&str]) -> Option<String> {
    let out = Command::new(bin)
        .args(args)
        .env_remove("LD_PRELOAD")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    Some(String::from_utf8_lossy(&out.stdout).into_owned())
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
        Err(format!(
            "{bin} exited with status {}",
            out.status
                .code()
                .map(|c| c.to_string())
                .unwrap_or_else(|| "signal".to_string())
        ))
    }
}

/// Hardware AES-GCM statistics parsed directly from `/sys/kernel/debug/zx279133-ipsec/stats`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct HwIpsecStats {
    pub hw_enabled: bool,
    pub hw_packets: u64,
    pub hw_bytes: u64,
    pub hw_errors: u64,
    pub hw_fallbacks: u64,
}

/// Parse `/sys/kernel/debug/zx279133-ipsec/stats` for `aes_gcm_hw` and `rfc4106(gcm(aes))`.
pub fn parse_zx279133_ipsec_stats(text: &str) -> HwIpsecStats {
    let mut st = HwIpsecStats::default();
    for raw in text.lines() {
        let line = raw.trim();
        if line.starts_with("aes_gcm_hw") && line.contains("ENABLED") {
            st.hw_enabled = true;
            continue;
        }
        if line.starts_with("rfc4106(gcm(aes))") {
            let parts: Vec<&str> = line.split_ascii_whitespace().collect();
            // Columns: Algorithm Enqueued Completed Bytes Errors Fallbacks
            if parts.len() >= 6 {
                st.hw_packets = parts[2].parse::<u64>().unwrap_or(0);
                st.hw_bytes = parts[3].parse::<u64>().unwrap_or(0);
                st.hw_errors = parts[4].parse::<u64>().unwrap_or(0);
                st.hw_fallbacks = parts[5].parse::<u64>().unwrap_or(0);
            }
        }
    }
    st
}

/// Parse `nft list table inet ipsec_gw` split-routing mark counters (`meta mark set ... counter packets P bytes B`).
pub fn parse_nft_ipsec_gw_counters(text: &str) -> (u64, u64) {
    let mut total_pkts = 0u64;
    let mut total_bytes = 0u64;
    for raw in text.lines() {
        let line = raw.trim();
        if !line.contains("meta mark set") || !line.contains("counter packets") {
            continue;
        }
        let toks: Vec<&str> = line.split_ascii_whitespace().collect();
        let mut i = 0usize;
        while i + 3 < toks.len() {
            if toks[i] == "packets" && toks[i + 2] == "bytes" {
                let p = toks[i + 1].parse::<u64>().unwrap_or(0);
                let b = toks[i + 3].parse::<u64>().unwrap_or(0);
                total_pkts = total_pkts.saturating_add(p);
                total_bytes = total_bytes.saturating_add(b);
                break;
            }
            i += 1;
        }
    }
    (total_pkts, total_bytes)
}

/// Parse `ip -o addr show dev xfrm0` into `(xfrm0_v4, xfrm0_v6)` skipping `fe80:` link-local.
pub fn parse_xfrm0_addrs(text: &str) -> (String, String) {
    let mut v4 = String::new();
    let mut v6 = String::new();
    for line in text.lines() {
        let toks: Vec<&str> = line.split_ascii_whitespace().collect();
        for w in toks.windows(2) {
            if w[0] == "inet" && v4.is_empty() {
                v4 = w[1].to_string();
            } else if w[0] == "inet6" && v6.is_empty() {
                let lower = w[1].to_ascii_lowercase();
                if !lower.starts_with("fe80:") {
                    v6 = w[1].to_string();
                }
            }
        }
    }
    (v4, v6)
}

fn is_private_or_zero_v4(ip: Ipv4Addr) -> bool {
    let o = ip.octets();
    ip.is_unspecified()
        || ip.is_loopback()
        || o[0] == 10
        || (o[0] == 172 && (16..=31).contains(&o[1]))
        || (o[0] == 192 && o[1] == 168)
}

fn is_private_or_zero_v6(ip: Ipv6Addr) -> bool {
    let segs = ip.segments();
    ip.is_unspecified()
        || ip.is_loopback()
        || (segs[0] & 0xfe00) == 0xfc00 // fc00::/7 ULA
        || (segs[0] & 0xffc0) == 0xfe80 // fe80::/10 link-local
}

/// Redact public/CGNAT IPv4 and global unicast IPv6 tokens while preserving `[port]` suffixes
/// and non-sensitive private tunnel CIDRs (`10.x`, `fd25::`, `0.0.0.0/0`, `::/0`).
pub fn redact_public_ips_in_line(line: &str) -> String {
    let mut out = Vec::new();
    for tok in line.split_ascii_whitespace() {
        // Split optional trailing `[4500]` or `,`
        let (core, trail) = if let Some(bpos) = tok.find('[') {
            (&tok[..bpos], &tok[bpos..])
        } else if let Some(stripped) = tok.strip_suffix(',') {
            (stripped, ",")
        } else {
            (tok, "")
        };

        let (addr_part, cidr_part) = match core.split_once('/') {
            Some((a, c)) => (a, Some(c)),
            None => (core, None),
        };

        if let Ok(v4) = addr_part.parse::<Ipv4Addr>() {
            if is_private_or_zero_v4(v4) {
                out.push(tok.to_string());
            } else {
                let o = v4.octets();
                let mut masked = format!("{}.{}.*.*", o[0], o[1]);
                if let Some(c) = cidr_part {
                    masked.push('/');
                    masked.push_str(c);
                }
                masked.push_str(trail);
                out.push(masked);
            }
            continue;
        }

        if addr_part.contains(':') {
            if let Ok(v6) = addr_part.parse::<Ipv6Addr>() {
                if is_private_or_zero_v6(v6) {
                    out.push(tok.to_string());
                } else {
                    let segs = v6.segments();
                    let mut masked = format!("{:x}:****", segs[0]);
                    if let Some(c) = cidr_part {
                        masked.push('/');
                        masked.push_str(c);
                    }
                    masked.push_str(trail);
                    out.push(masked);
                }
                continue;
            }
        }

        out.push(tok.to_string());
    }
    out.join(" ")
}

/// Parse `swanctl --list-sas` into `(tunnel_up, redacted_sa_summary)`.
pub fn parse_swanctl_sas(text: &str) -> (bool, String) {
    let mut ike_established = false;
    let mut child_installed = false;
    let mut parts: Vec<String> = Vec::new();

    for raw in text.lines() {
        let line = raw.trim();
        if line.is_empty() {
            continue;
        }
        if line.contains("ESTABLISHED") && line.contains("IKEv2") {
            ike_established = true;
            parts.push(redact_public_ips_in_line(line));
        } else if line.contains("INSTALLED") && (line.contains("ESP:") || line.contains("TUNNEL")) {
            child_installed = true;
            parts.push(redact_public_ips_in_line(line));
        } else if line.starts_with("established ")
            || line.starts_with("remote ")
            || line.starts_with("in ")
            || line.starts_with("out ")
        {
            if parts.len() < 6 {
                parts.push(redact_public_ips_in_line(line));
            }
        }
    }

    let tunnel_up = ike_established && child_installed;
    let summary = parts.join(" | ");
    (tunnel_up, summary)
}

const MANAGED_SWANCTL_CONF: &str = "ferro-ipsec-gw.conf";

fn list_custom_swanctl_files(dir: &Path) -> Vec<String> {
    let Ok(rd) = fs::read_dir(dir) else {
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

fn rule_file_status(path: &Path) -> (bool, u64) {
    match fs::metadata(path) {
        Ok(m) if m.is_file() && m.len() > 0 => (true, m.len()),
        _ => (false, 0),
    }
}

#[derive(Clone, Debug)]
struct IpsecGwConfig {
    uci_enabled: bool,
    server_v4: String,
    server_v6: String,
    remote_id: String,
    local_id: String,
    auth_mode: String,
    has_psk: bool,
    tunnel_v4: String,
    tunnel_v6: String,
    if_id: String,
    cn_dns: String,
    overseas_dns: String,
    block_dot: bool,
    route_mode: String,
}

fn read_ipsec_gw_config(doc: &UciDoc) -> IpsecGwConfig {
    let sec = first_ipsec_gw(doc);
    let raw_psk = sec.and_then(|s| s.get_option("psk")).unwrap_or("");
    let auth_mode = sec
        .and_then(|s| s.get_option("auth_mode"))
        .filter(|m| matches!(*m, "psk" | "pubkey"))
        .unwrap_or("psk")
        .to_string();
    let block_dot = match sec.and_then(|s| s.get_option("block_dot")) {
        Some(v) => is_uci_truthy(Some(v)),
        None => true,
    };
    let route_mode = sec
        .and_then(|s| s.get_option("route_mode"))
        .filter(|m| matches!(*m, "split" | "global"))
        .unwrap_or(DEFAULT_ROUTE_MODE)
        .to_string();

    IpsecGwConfig {
        uci_enabled: is_uci_truthy(sec.and_then(|s| s.get_option("enabled"))),
        server_v4: sec
            .and_then(|s| s.get_option("server_v4"))
            .unwrap_or("")
            .to_string(),
        server_v6: sec
            .and_then(|s| s.get_option("server_v6"))
            .unwrap_or("")
            .to_string(),
        remote_id: sec
            .and_then(|s| s.get_option("remote_id"))
            .unwrap_or("")
            .to_string(),
        local_id: sec
            .and_then(|s| s.get_option("local_id"))
            .unwrap_or("")
            .to_string(),
        auth_mode,
        has_psk: !raw_psk.is_empty(),
        tunnel_v4: sec
            .and_then(|s| s.get_option("tunnel_v4"))
            .filter(|v| !v.is_empty())
            .unwrap_or(DEFAULT_TUNNEL_V4)
            .to_string(),
        tunnel_v6: sec
            .and_then(|s| s.get_option("tunnel_v6"))
            .filter(|v| !v.is_empty())
            .unwrap_or(DEFAULT_TUNNEL_V6)
            .to_string(),
        if_id: sec
            .and_then(|s| s.get_option("if_id"))
            .filter(|v| !v.is_empty())
            .unwrap_or(DEFAULT_IF_ID)
            .to_string(),
        cn_dns: sec
            .and_then(|s| s.get_option("cn_dns"))
            .filter(|v| !v.is_empty())
            .unwrap_or(DEFAULT_CN_DNS)
            .to_string(),
        overseas_dns: sec
            .and_then(|s| s.get_option("overseas_dns"))
            .filter(|v| !v.is_empty())
            .unwrap_or(DEFAULT_OVERSEAS_DNS)
            .to_string(),
        block_dot,
        route_mode,
    }
}

fn collect_ipsec_gw_json(
    sysroot: Option<&Path>,
    board: &BoardCapabilities,
    extra_action: Option<&str>,
    applied_live: Option<bool>,
    message: Option<&str>,
) -> String {
    let ctl_path = resolve_in_sysroot(sysroot, "/usr/sbin/ipsec-gw-ctl");
    let installed = ctl_path.exists();
    let enabled_flag = resolve_in_sysroot(sysroot, "/etc/ipsec-gw/enabled");
    let enabled = enabled_flag.exists();

    let stats_text =
        fs::read_to_string(resolve_in_sysroot(sysroot, "/sys/kernel/debug/zx279133-ipsec/stats"))
            .unwrap_or_default();
    let hw = parse_zx279133_ipsec_stats(&stats_text);

    let (sas_text, nft_text, xfrm_text) = if let Some(root) = sysroot {
        (
            fs::read_to_string(root.join("tmp/ipsec-gw-sas.txt")).unwrap_or_default(),
            fs::read_to_string(root.join("tmp/ipsec-gw-nft.txt")).unwrap_or_default(),
            fs::read_to_string(root.join("tmp/ipsec-gw-xfrm0.txt")).unwrap_or_default(),
        )
    } else {
        (
            run_capture_clean("swanctl", &["--list-sas"]).unwrap_or_default(),
            run_capture_clean("nft", &["list", "table", "inet", "ipsec_gw"]).unwrap_or_default(),
            run_capture_clean("ip", &["-o", "addr", "show", "dev", "xfrm0"]).unwrap_or_default(),
        )
    };

    let (tunnel_up, sa_summary) = parse_swanctl_sas(&sas_text);
    let (routed_packets, routed_bytes) = parse_nft_ipsec_gw_counters(&nft_text);
    let (xfrm0_v4, xfrm0_v6) = parse_xfrm0_addrs(&xfrm_text);

    let (geoip_v4_ok, geoip_v4_bytes) =
        rule_file_status(&resolve_in_sysroot(sysroot, "/etc/ipsec-gw/geoip_cn.nft"));
    let (geoip_v6_ok, geoip_v6_bytes) =
        rule_file_status(&resolve_in_sysroot(sysroot, "/etc/ipsec-gw/geoip6_cn.nft"));
    let (cn_domains_ok, cn_domains_bytes) = rule_file_status(&resolve_in_sysroot(
        sysroot,
        "/etc/ipsec-gw/dnsmasq.d/10-cn-domains.conf",
    ));

    let custom_files = list_custom_swanctl_files(&resolve_in_sysroot(sysroot, "/etc/swanctl/conf.d"));
    let custom_swanctl = !custom_files.is_empty();

    let cfg_raw =
        fs::read_to_string(resolve_in_sysroot(sysroot, "/etc/config/ipsec_gw")).unwrap_or_default();
    let cfg = read_ipsec_gw_config(&UciDoc::parse(&cfg_raw));

    let mut w = JsonWriter::with_capacity(1024);
    w.begin_obj();
    w.kv_bool("ok", true);
    w.kv_str("board_id", &board.board_id);
    w.kv_str("compatible", &board.compatible);
    w.kv_bool("installed", installed);
    w.kv_bool("enabled", enabled);
    w.kv_bool("tunnel_up", tunnel_up);
    w.kv_str("sa_summary", &sa_summary);
    w.kv_str("xfrm0_v4", &xfrm0_v4);
    w.kv_str("xfrm0_v6", &xfrm0_v6);
    w.kv_bool("hw_enabled", hw.hw_enabled);
    w.kv_u64("hw_packets", hw.hw_packets);
    w.kv_u64("hw_bytes", hw.hw_bytes);
    w.kv_u64("hw_errors", hw.hw_errors);
    w.kv_u64("hw_fallbacks", hw.hw_fallbacks);
    w.kv_u64("routed_packets", routed_packets);
    w.kv_u64("routed_bytes", routed_bytes);
    w.kv_bool("geoip_v4_ok", geoip_v4_ok);
    w.kv_u64("geoip_v4_bytes", geoip_v4_bytes);
    w.kv_bool("geoip_v6_ok", geoip_v6_ok);
    w.kv_u64("geoip_v6_bytes", geoip_v6_bytes);
    w.kv_bool("cn_domains_ok", cn_domains_ok);
    w.kv_u64("cn_domains_bytes", cn_domains_bytes);
    w.kv_bool("custom_swanctl", custom_swanctl);
    w.key("custom_swanctl_files");
    w.begin_arr();
    for f in &custom_files {
        w.val_str(f);
    }
    w.end_arr();
    w.kv_bool("uci_enabled", cfg.uci_enabled);
    w.kv_str("server_v4", &cfg.server_v4);
    w.kv_str("server_v6", &cfg.server_v6);
    w.kv_str("remote_v4", &cfg.server_v4);
    w.kv_str("remote_v6", &cfg.server_v6);
    w.kv_str("remote_id", &cfg.remote_id);
    w.kv_str("local_id", &cfg.local_id);
    w.kv_str("auth_mode", &cfg.auth_mode);
    w.kv_bool("has_psk", cfg.has_psk);
    w.kv_str("tunnel_v4", &cfg.tunnel_v4);
    w.kv_str("tunnel_v6", &cfg.tunnel_v6);
    w.kv_str("local_v4", &cfg.tunnel_v4);
    w.kv_str("local_v6", &cfg.tunnel_v6);
    w.kv_str("if_id", &cfg.if_id);
    w.kv_str("cn_dns", &cfg.cn_dns);
    w.kv_str("overseas_dns", &cfg.overseas_dns);
    w.kv_bool("block_dot", cfg.block_dot);
    w.kv_str("route_mode", &cfg.route_mode);
    if let Some(act) = extra_action {
        w.kv_str("action", act);
    }
    if let Some(live) = applied_live {
        w.kv_bool("applied_live", live);
    }
    if let Some(msg) = message {
        w.kv_str("message", msg);
    }
    w.end_obj();
    w.into_string()
}

/// `GET /api/security/ipsec-gw` — inspect live hardware IPsec gateway state & telemetry.
pub fn handle_security_ipsec_gw_get(
    sysroot: Option<&Path>,
    board: &BoardCapabilities,
) -> HttpResponse {
    HttpResponse::json(200, collect_ipsec_gw_json(sysroot, board, None, None, None))
}

/// `POST /api/security/ipsec-gw` — control tunnel (`up`/`down`/`restart`/`update_rules`)
/// or save generic `/etc/config/ipsec_gw` parameters without touching existing `swanctl` files.
pub fn handle_security_ipsec_gw_post(
    req: &HttpRequest,
    sysroot: Option<&Path>,
    board: &BoardCapabilities,
    request_id: &str,
) -> HttpResponse {
    let body = String::from_utf8_lossy(&req.body);
    let action_opt = extract_json_string(&body, "action")
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty());

    let _guard = IPSEC_GW_LOCK.lock().unwrap();
    let ctl_path = resolve_in_sysroot(sysroot, "/usr/sbin/ipsec-gw-ctl");
    let update_path = resolve_in_sysroot(sysroot, "/usr/sbin/ipsec-gw-update");
    let cfg_path = resolve_in_sysroot(sysroot, "/etc/config/ipsec_gw");

    if let Some(ref action) = action_opt {
        if matches!(action.as_str(), "up" | "down" | "restart" | "update_rules") {
            let mut msg_override: Option<String> = None;
            let applied_live = if sysroot.is_none() {
                if action == "update_rules" {
                    if !update_path.exists() {
                        return HttpResponse::error_json(
                            409,
                            "NOT_INSTALLED",
                            "未找到 /usr/sbin/ipsec-gw-update 规则更新脚本",
                            request_id,
                        );
                    }
                    // Run slow geoip/dns update with bounded timeout OUTSIDE PROXY_CTL_LOCK
                    // so proxy control stays responsive during downloads/reloads.
                    match crate::live_hw::run_cmd_capture_timeout(
                        "/usr/sbin/ipsec-gw-update",
                        &[],
                        120_000,
                    ) {
                        Ok((0, _, _)) => {}
                        Ok((code, stdout, stderr)) => {
                            let detail = if !stderr.trim().is_empty() {
                                stderr.trim()
                            } else if !stdout.trim().is_empty() {
                                stdout.trim()
                            } else {
                                ""
                            };
                            let msg = if detail.is_empty() {
                                format!("/usr/sbin/ipsec-gw-update exited with status {code}")
                            } else {
                                format!("/usr/sbin/ipsec-gw-update exited with status {code}: {detail}")
                            };
                            return HttpResponse::error_json(
                                500,
                                "RULE_UPDATE_ERROR",
                                &msg,
                                request_id,
                            );
                        }
                        Err(e) => {
                            return HttpResponse::error_json(
                                500,
                                "RULE_UPDATE_ERROR",
                                &format!("failed executing /usr/sbin/ipsec-gw-update: {e}"),
                                request_id,
                            );
                        }
                    }
                    // Strict lock order: IPSEC_GW_LOCK -> PROXY_CTL_LOCK.
                    let res = crate::app_store::with_proxy_ctl_lock(|| {
                        if let Err(e) = crate::app_store::refresh_proxy_npu_cn_ranges_locked() {
                            return Err(HttpResponse::error_json(
                                500,
                                "NPU_REFRESH_ERROR",
                                &e,
                                request_id,
                            ));
                        }
                        Ok(())
                    });
                    if let Err(resp) = res {
                        return resp;
                    }
                } else {
                    if !ctl_path.exists() {
                        return HttpResponse::error_json(
                            409,
                            "NOT_INSTALLED",
                            "未找到 /usr/sbin/ipsec-gw-ctl 控制脚本",
                            request_id,
                        );
                    }
                    // Strict lock order: IPSEC_GW_LOCK -> PROXY_CTL_LOCK.
                    let res = crate::app_store::with_proxy_ctl_lock(|| match action.as_str() {
                        "up" => {
                            if let Err(e) = crate::app_store::disarm_active_proxy_npu_locked() {
                                return Err(HttpResponse::error_json(
                                    500,
                                    "NPU_DISARM_ERROR",
                                    &format!("无法撤销现有 NPU TUN 卸载，已阻止启动 IPsec 网关：{e}"),
                                    request_id,
                                ));
                            }
                            if let Err(e) = run_clean_status("/usr/sbin/ipsec-gw-ctl", &["up"]) {
                                let reconcile_note =
                                    crate::app_store::reconcile_proxy_npu_offload_locked()
                                        .err()
                                        .map(|re| format!("（代理 NPU 卸载恢复失败：{re}）"))
                                        .unwrap_or_default();
                                return Err(HttpResponse::error_json(
                                    500,
                                    "SERVICE_CONTROL_ERROR",
                                    &format!("{e}{reconcile_note}"),
                                    request_id,
                                ));
                            }
                            crate::app_store::apply_sec_tuning(None, false);
                            Ok(None)
                        }
                        "down" => {
                            if let Err(e) = run_clean_status("/usr/sbin/ipsec-gw-ctl", &["down"]) {
                                return Err(HttpResponse::error_json(
                                    500,
                                    "SERVICE_CONTROL_ERROR",
                                    &e,
                                    request_id,
                                ));
                            }
                            if let Err(e) = crate::app_store::reconcile_proxy_npu_offload_locked() {
                                return Ok(Some(format!(
                                    "硬件加速 IPsec 分流网关已关闭（代理 NPU 卸载恢复失败，保持软件转发：{e}）"
                                )));
                            }
                            Ok(None)
                        }
                        "restart" => {
                            if let Err(e) = run_clean_status("/usr/sbin/ipsec-gw-ctl", &["down"]) {
                                return Err(HttpResponse::error_json(
                                    500,
                                    "SERVICE_CONTROL_ERROR",
                                    &e,
                                    request_id,
                                ));
                            }
                            if let Err(e) = crate::app_store::disarm_active_proxy_npu_locked() {
                                return Err(HttpResponse::error_json(
                                    500,
                                    "NPU_DISARM_ERROR",
                                    &format!("无法撤销现有 NPU TUN 卸载，已中止 IPsec 网关重启：{e}"),
                                    request_id,
                                ));
                            }
                            if let Err(e) = run_clean_status("/usr/sbin/ipsec-gw-ctl", &["up"]) {
                                let reconcile_note =
                                    crate::app_store::reconcile_proxy_npu_offload_locked()
                                        .err()
                                        .map(|re| format!("（代理 NPU 卸载恢复失败：{re}）"))
                                        .unwrap_or_default();
                                return Err(HttpResponse::error_json(
                                    500,
                                    "SERVICE_CONTROL_ERROR",
                                    &format!("{e}{reconcile_note}"),
                                    request_id,
                                ));
                            }
                            crate::app_store::apply_sec_tuning(None, false);
                            Ok(None)
                        }
                        _ => Ok(None),
                    });
                    match res {
                        Ok(note) => msg_override = note,
                        Err(resp) => return resp,
                    }
                }
                true
            } else {
                // Offline sysroot test simulation: toggle `/etc/ipsec-gw/enabled` marker.
                let flag = resolve_in_sysroot(sysroot, "/etc/ipsec-gw/enabled");
                match action.as_str() {
                    "up" | "restart" => {
                        if let Some(p) = flag.parent() {
                            let _ = fs::create_dir_all(p);
                        }
                        let _ = fs::write(&flag, "");
                    }
                    "down" => {
                        let _ = fs::remove_file(&flag);
                    }
                    _ => {}
                }
                false
            };

            let default_msg = match action.as_str() {
                "up" => "硬件加速 IPsec 分流网关已开启",
                "down" => "硬件加速 IPsec 分流网关已关闭",
                "restart" => "IPsec 隧道已重连",
                _ => "GeoIP 与国内域名分流规则已更新",
            };
            let msg = msg_override.as_deref().unwrap_or(default_msg);
            return HttpResponse::json(
                200,
                collect_ipsec_gw_json(sysroot, board, Some(action), Some(applied_live), Some(msg)),
            );
        } else if action == "set_mode" {
            let mode = extract_json_string(&body, "route_mode")
                .map(|s| s.trim().to_ascii_lowercase())
                .unwrap_or_default();
            if !matches!(mode.as_str(), "split" | "global") {
                return HttpResponse::error_json(
                    400,
                    "VALIDATION_ERROR",
                    "route_mode must be 'split' or 'global'",
                    request_id,
                );
            }
            let raw = fs::read_to_string(&cfg_path).unwrap_or_default();
            let mut doc = UciDoc::parse(&raw);
            {
                let sec = ensure_ipsec_gw_mut(&mut doc);
                sec.set_option("route_mode", &mode);
            }
            let rendered = doc.render();
            if let Err(e) = write_atomic_0600(&cfg_path, &rendered) {
                return HttpResponse::error_json(500, "UCI_WRITE_ERROR", &e, request_id);
            }
            let enabled_live = resolve_in_sysroot(sysroot, "/etc/ipsec-gw/enabled").exists();
            let applied_live = if sysroot.is_none() {
                if let Err(e) = run_clean_status("uci", &["commit", "ipsec_gw"]) {
                    return HttpResponse::error_json(500, "UCI_APPLY_ERROR", &e, request_id);
                }
                if enabled_live && ctl_path.exists() {
                    if let Err(e) = run_clean_status("/usr/sbin/ipsec-gw-ctl", &["reload-nft"]) {
                        return HttpResponse::error_json(
                            500,
                            "NFT_RELOAD_ERROR",
                            &e,
                            request_id,
                        );
                    }
                }
                true
            } else {
                false
            };
            let msg = match (mode.as_str(), enabled_live) {
                ("global", true) => "已切换为全局代理模式并热重载 nftables 路由规则",
                ("global", false) => "已保存全局代理模式（开启隧道后生效）",
                (_, true) => "已切换为智能大陆分流模式并热重载 nftables 路由规则",
                (_, false) => "已保存智能大陆分流模式（开启隧道后生效）",
            };
            return HttpResponse::json(
                200,
                collect_ipsec_gw_json(
                    sysroot,
                    board,
                    Some("set_mode"),
                    Some(applied_live),
                    Some(msg),
                ),
            );
        } else if action != "save" {
            return HttpResponse::error_json(
                400,
                "VALIDATION_ERROR",
                "action must be up, down, restart, update_rules, set_mode, or save",
                request_id,
            );
        }
    }

    // Generic `/etc/config/ipsec_gw` save (strictly never touches `/etc/swanctl/conf.d/*.conf`!).
    let validate_str = |key: &str, max_len: usize| -> Result<Option<String>, HttpResponse> {
        if !json_has_key(&body, key) {
            return Ok(None);
        }
        let val = extract_json_string(&body, key).unwrap_or_default();
        let trimmed = val.trim().to_string();
        if has_control_chars(&trimmed) || trimmed.len() > max_len {
            return Err(HttpResponse::error_json(
                400,
                "VALIDATION_ERROR",
                &format!("invalid {key} value"),
                request_id,
            ));
        }
        Ok(Some(trimmed))
    };

    let validate_str_alias =
        |primary: &str, alias: &str, max_len: usize| -> Result<Option<String>, HttpResponse> {
            let key = if json_has_key(&body, primary) {
                primary
            } else if json_has_key(&body, alias) {
                alias
            } else {
                return Ok(None);
            };
            let val = extract_json_string(&body, key).unwrap_or_default();
            let trimmed = val.trim().to_string();
            if has_control_chars(&trimmed) || trimmed.len() > max_len {
                return Err(HttpResponse::error_json(
                    400,
                    "VALIDATION_ERROR",
                    &format!("invalid {key} value"),
                    request_id,
                ));
            }
            Ok(Some(trimmed))
        };

    let server_v4 = match validate_str_alias("server_v4", "remote_v4", 128) {
        Ok(v) => v,
        Err(r) => return r,
    };
    let server_v6 = match validate_str_alias("server_v6", "remote_v6", 128) {
        Ok(v) => v,
        Err(r) => return r,
    };
    let remote_id = match validate_str("remote_id", 128) {
        Ok(v) => v,
        Err(r) => return r,
    };
    let local_id = match validate_str("local_id", 128) {
        Ok(v) => v,
        Err(r) => return r,
    };
    let auth_mode = match validate_str("auth_mode", 16) {
        Ok(Some(m)) if !m.is_empty() && !matches!(m.as_str(), "psk" | "pubkey") => {
            return HttpResponse::error_json(
                400,
                "VALIDATION_ERROR",
                "auth_mode must be 'psk' or 'pubkey'",
                request_id,
            );
        }
        Ok(v) => v,
        Err(r) => return r,
    };
    let tunnel_v4 = match validate_str_alias("tunnel_v4", "local_v4", 32) {
        Ok(v) => v,
        Err(r) => return r,
    };
    let tunnel_v6 = match validate_str_alias("tunnel_v6", "local_v6", 64) {
        Ok(v) => v,
        Err(r) => return r,
    };
    let cn_dns = match validate_str("cn_dns", 64) {
        Ok(v) => v,
        Err(r) => return r,
    };
    let overseas_dns = match validate_str("overseas_dns", 64) {
        Ok(v) => v,
        Err(r) => return r,
    };
    let if_id = if json_has_key(&body, "if_id") {
        if let Some(n) = extract_json_u64(&body, "if_id") {
            if n == 0 || n > u32::MAX as u64 {
                return HttpResponse::error_json(
                    400,
                    "VALIDATION_ERROR",
                    "if_id out of range",
                    request_id,
                );
            }
            Some(n.to_string())
        } else if let Some(s) = extract_json_string(&body, "if_id") {
            let t = s.trim().to_string();
            if has_control_chars(&t) || t.len() > 16 {
                return HttpResponse::error_json(
                    400,
                    "VALIDATION_ERROR",
                    "invalid if_id",
                    request_id,
                );
            }
            Some(t)
        } else {
            return HttpResponse::error_json(400, "VALIDATION_ERROR", "invalid if_id", request_id);
        }
    } else {
        None
    };

    let clear_psk = extract_bool_flexible(&body, "clear_psk").unwrap_or(false);
    let psk = extract_json_string(&body, "psk");
    if let Some(ref p) = psk {
        if has_control_chars(p) || p.len() > 256 {
            return HttpResponse::error_json(
                400,
                "VALIDATION_ERROR",
                "invalid psk format or length",
                request_id,
            );
        }
    }

    let enabled_upd = if json_has_key(&body, "enabled") {
        extract_bool_flexible(&body, "enabled")
    } else {
        None
    };
    let block_dot_upd = if json_has_key(&body, "block_dot") {
        extract_bool_flexible(&body, "block_dot")
    } else {
        None
    };
    let route_mode_upd = if json_has_key(&body, "route_mode") {
        let mode = extract_json_string(&body, "route_mode")
            .map(|s| s.trim().to_ascii_lowercase())
            .unwrap_or_default();
        if !matches!(mode.as_str(), "split" | "global") {
            return HttpResponse::error_json(
                400,
                "VALIDATION_ERROR",
                "route_mode must be 'split' or 'global'",
                request_id,
            );
        }
        Some(mode)
    } else {
        None
    };

    let raw = fs::read_to_string(&cfg_path).unwrap_or_default();
    let mut doc = UciDoc::parse(&raw);
    let prev_cfg = read_ipsec_gw_config(&doc);
    let prev_route_mode = prev_cfg.route_mode;
    let prev_cn_dns = prev_cfg.cn_dns;
    let cn_dns_changed = cn_dns
        .as_deref()
        .map(|d| {
            let eff = if d.is_empty() { DEFAULT_CN_DNS } else { d };
            eff != prev_cn_dns
        })
        .unwrap_or(false);
    {
        let sec = ensure_ipsec_gw_mut(&mut doc);
        if let Some(b) = enabled_upd {
            sec.set_option("enabled", if b { "1" } else { "0" });
        }
        for (k, v_opt) in [
            ("server_v4", server_v4),
            ("server_v6", server_v6),
            ("remote_id", remote_id),
            ("local_id", local_id),
            ("auth_mode", auth_mode),
            ("tunnel_v4", tunnel_v4),
            ("tunnel_v6", tunnel_v6),
            ("if_id", if_id),
            ("cn_dns", cn_dns),
            ("overseas_dns", overseas_dns),
        ] {
            if let Some(v) = v_opt {
                if v.is_empty() {
                    sec.delete_option(k);
                } else {
                    sec.set_option(k, &v);
                }
            }
        }
        if clear_psk {
            sec.delete_option("psk");
        } else if let Some(ref p) = psk {
            if !p.is_empty() {
                sec.set_option("psk", p);
            }
        }
        if let Some(b) = block_dot_upd {
            sec.set_option("block_dot", if b { "1" } else { "0" });
        }
        if let Some(ref rm) = route_mode_upd {
            sec.set_option("route_mode", rm);
        }
    }

    let rendered = doc.render();
    if let Err(e) = write_atomic_0600(&cfg_path, &rendered) {
        return HttpResponse::error_json(500, "UCI_WRITE_ERROR", &e, request_id);
    }

    if clear_psk
        && list_custom_swanctl_files(&resolve_in_sysroot(sysroot, "/etc/swanctl/conf.d")).is_empty()
    {
        let _ = fs::remove_file(resolve_in_sysroot(
            sysroot,
            &format!("/etc/swanctl/conf.d/{MANAGED_SWANCTL_CONF}"),
        ));
    }

    let mode_changed = route_mode_upd
        .as_deref()
        .map(|m| m != prev_route_mode)
        .unwrap_or(false);
    let applied_live = if sysroot.is_none() {
        if let Err(e) = run_clean_status("uci", &["commit", "ipsec_gw"]) {
            return HttpResponse::error_json(500, "UCI_APPLY_ERROR", &e, request_id);
        }
        let enabled_live = resolve_in_sysroot(sysroot, "/etc/ipsec-gw/enabled").exists();
        if enabled_live && cn_dns_changed && update_path.exists() {
            if let Err(e) = run_clean_status("/usr/sbin/ipsec-gw-update", &["--dns-only"]) {
                return HttpResponse::error_json(500, "RULE_UPDATE_ERROR", &e, request_id);
            }
        }
        if mode_changed && enabled_live && ctl_path.exists() {
            if let Err(e) = run_clean_status("/usr/sbin/ipsec-gw-ctl", &["reload-nft"]) {
                return HttpResponse::error_json(500, "NFT_RELOAD_ERROR", &e, request_id);
            }
        }
        true
    } else {
        false
    };

    HttpResponse::json(
        200,
        collect_ipsec_gw_json(
            sysroot,
            board,
            Some("save"),
            Some(applied_live),
            Some("IPsec 分流网关通用参数已保存（保留现有 swanctl 配置未改动）"),
        ),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;
    use std::os::unix::fs::PermissionsExt;
    use std::path::PathBuf;

    const SAMPLE_DEBUGFS_STATS: &str = "\
ZTE ZX279133/ZX279132 BTTL SEC Adaptive Multi-Queue + TRNG Accelerator
  aes_gcm_hw     : ENABLED (128/192/256-bit + rfc4106 + kTLS SG ZC)
Algorithm                            Enqueued  Completed          Bytes   Errors Fallbacks
gcm(aes)                                81920      81920       79953920        0         0
rfc4106(gcm(aes))                     3238167    3238167     2957199244        0         0
";

    const SAMPLE_SWANCTL_SAS: &str = "\
vps: #2, ESTABLISHED, IKEv2, 2b5241f494d53c7c_i* bd5ac7e6f871542e_r
  local  'g100s-ipsec' @ 240e:390:1234:5678::1[4500]
  remote 'vps-ipsec' @ 203.0.113.88[4500]
  AES_GCM_16-128/PRF_HMAC_SHA2_256/CURVE_25519
  established 7297s ago
  xfrm0: #6, reqid 1, INSTALLED, TUNNEL-in-UDP, ESP:AES_GCM_16-128
    in  ce2f01fd (-|0x0000002a), 19955435 bytes, 141219 packets, 0s ago
    out c09a7e97 (-|0x0000002a), 396900879 bytes, 330873 packets, 0s ago
";

    const SAMPLE_NFT_TABLE: &str = "\
table inet ipsec_gw {
\tchain prerouting {
\t\tmeta l4proto { tcp, udp } th dport 853 counter packets 100 bytes 7400 reject
\t\tmeta mark set 0x00000042 counter packets 810048 bytes 2564418299
\t}
\tchain output {
\t\tmeta mark set 0x00000042 counter packets 6446 bytes 607689
\t}
}
";

    const SAMPLE_XFRM0_ADDRS: &str = "\
23: xfrm0    inet 10.250.0.2/30 scope global xfrm0
23: xfrm0    inet6 fd25::2/126 scope global
23: xfrm0    inet6 fe80::454b:69dc:9ecc:a632/64 scope link
";

    fn make_req(body: &str) -> HttpRequest {
        HttpRequest {
            method: "POST".to_string(),
            target: "/api/security/ipsec-gw".to_string(),
            path: "/api/security/ipsec-gw".to_string(),
            query: String::new(),
            headers: BTreeMap::new(),
            body: body.as_bytes().to_vec(),
        }
    }

    fn setup_sysroot(tag: &str) -> PathBuf {
        let dir = PathBuf::from(format!("/tmp/ferro_ipsec_gw_{}_{}", std::process::id(), tag));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(dir.join("usr/sbin")).unwrap();
        fs::create_dir_all(dir.join("etc/ipsec-gw/dnsmasq.d")).unwrap();
        fs::create_dir_all(dir.join("etc/swanctl/conf.d")).unwrap();
        fs::create_dir_all(dir.join("etc/config")).unwrap();
        fs::create_dir_all(dir.join("sys/kernel/debug/zx279133-ipsec")).unwrap();
        fs::create_dir_all(dir.join("tmp")).unwrap();

        fs::write(dir.join("usr/sbin/ipsec-gw-ctl"), "#!/bin/sh\n").unwrap();
        fs::write(dir.join("etc/ipsec-gw/enabled"), "").unwrap();
        fs::write(dir.join("etc/ipsec-gw/geoip_cn.nft"), "define cn = { 1.0.1.0/24 }\n").unwrap();
        fs::write(dir.join("etc/ipsec-gw/geoip6_cn.nft"), "define cn6 = { 2400::/12 }\n").unwrap();
        fs::write(
            dir.join("etc/ipsec-gw/dnsmasq.d/10-cn-domains.conf"),
            "server=/cn/223.5.5.5\n",
        )
        .unwrap();
        fs::write(dir.join("etc/swanctl/conf.d/vps.conf"), "# hand-tuned vps conf\n").unwrap();
        fs::write(
            dir.join("sys/kernel/debug/zx279133-ipsec/stats"),
            SAMPLE_DEBUGFS_STATS,
        )
        .unwrap();
        fs::write(dir.join("tmp/ipsec-gw-sas.txt"), SAMPLE_SWANCTL_SAS).unwrap();
        fs::write(dir.join("tmp/ipsec-gw-nft.txt"), SAMPLE_NFT_TABLE).unwrap();
        fs::write(dir.join("tmp/ipsec-gw-xfrm0.txt"), SAMPLE_XFRM0_ADDRS).unwrap();
        dir
    }

    #[test]
    fn ipsec_gw_parsers_extract_hw_stats_nft_xfrm_and_redact_public_ips() {
        let hw = parse_zx279133_ipsec_stats(SAMPLE_DEBUGFS_STATS);
        assert!(hw.hw_enabled);
        assert_eq!(hw.hw_packets, 3_238_167);
        assert_eq!(hw.hw_bytes, 2_957_199_244);
        assert_eq!(hw.hw_errors, 0);
        assert_eq!(hw.hw_fallbacks, 0);

        let (pkts, bytes) = parse_nft_ipsec_gw_counters(SAMPLE_NFT_TABLE);
        assert_eq!(pkts, 810_048 + 6_446);
        assert_eq!(bytes, 2_564_418_299 + 607_689);

        let (v4, v6) = parse_xfrm0_addrs(SAMPLE_XFRM0_ADDRS);
        assert_eq!(v4, "10.250.0.2/30");
        assert_eq!(v6, "fd25::2/126");

        let (up, summary) = parse_swanctl_sas(SAMPLE_SWANCTL_SAS);
        assert!(up);
        assert!(summary.contains("ESTABLISHED"));
        assert!(summary.contains("ESP:AES_GCM_16-128"));
        assert!(summary.contains("203.0.*.*[4500]"));
        assert!(!summary.contains("203.0.113.88"), "public IPv4 leaked");
        assert!(!summary.contains("1234:5678"), "public IPv6 leaked");

        let masked_v6 = redact_public_ips_in_line("remote 'vps' @ 240e:390:1234:5678::1[4500]");
        assert_eq!(masked_v6, "remote 'vps' @ 240e:****[4500]");
        assert_eq!(
            redact_public_ips_in_line("tunnel 10.250.0.2/30 fd25::2/126"),
            "tunnel 10.250.0.2/30 fd25::2/126"
        );
    }

    #[test]
    fn ipsec_gw_get_post_actions_config_save_preserves_custom_vps_conf_and_redacts_psk() {
        let dir = setup_sysroot("e2e");
        let board = BoardCapabilities::g100s_17n3();

        // 1. GET reports live HW telemetry, nft counters, rules, xfrm0, custom_swanctl=true, redacted SA.
        let g0 = handle_security_ipsec_gw_get(Some(&dir), &board);
        assert_eq!(g0.status, 200);
        let s0 = String::from_utf8_lossy(&g0.body);
        assert!(s0.contains("\"installed\":true"));
        assert!(s0.contains("\"enabled\":true"));
        assert!(s0.contains("\"tunnel_up\":true"));
        assert!(s0.contains("\"hw_enabled\":true"));
        assert!(s0.contains("\"hw_packets\":3238167"));
        assert!(s0.contains("\"hw_bytes\":2957199244"));
        assert!(s0.contains("\"hw_fallbacks\":0"));
        assert!(s0.contains("\"routed_packets\":816494"));
        assert!(s0.contains("\"xfrm0_v4\":\"10.250.0.2/30\""));
        assert!(s0.contains("\"xfrm0_v6\":\"fd25::2/126\""));
        assert!(s0.contains("\"geoip_v4_ok\":true"));
        assert!(s0.contains("\"geoip_v6_ok\":true"));
        assert!(s0.contains("\"cn_domains_ok\":true"));
        assert!(s0.contains("\"custom_swanctl\":true"));
        assert!(!s0.contains("203.0.113.88"));

        // 2. Action down -> removes enabled marker; action up -> restores it; invalid action -> 400.
        assert_eq!(
            handle_security_ipsec_gw_post(&make_req("{\"action\":\"bogus\"}"), Some(&dir), &board, "r0")
                .status,
            400
        );
        let p_down = handle_security_ipsec_gw_post(
            &make_req("{\"action\":\"down\"}"),
            Some(&dir),
            &board,
            "r1",
        );
        assert_eq!(p_down.status, 200);
        assert!(String::from_utf8_lossy(&p_down.body).contains("\"enabled\":false"));
        assert!(!dir.join("etc/ipsec-gw/enabled").exists());

        let p_up = handle_security_ipsec_gw_post(
            &make_req("{\"action\":\"up\"}"),
            Some(&dir),
            &board,
            "r2",
        );
        assert_eq!(p_up.status, 200);
        assert!(String::from_utf8_lossy(&p_up.body).contains("\"enabled\":true"));

        // 3. Generic config save writes /etc/config/ipsec_gw (0600), accepts remote_v4/local_v4 aliases,
        //    NEVER echoes psk, and NEVER alters existing hand-tuned vps.conf!
        let save = handle_security_ipsec_gw_post(
            &make_req(
                "{\"action\":\"save\",\"remote_v4\":\"198.51.100.10\",\"local_v4\":\"10.250.0.2/30\",\"remote_id\":\"gw-peer\",\"local_id\":\"ferro-gw\",\"auth_mode\":\"psk\",\"psk\":\"TopSecretPSK#99\",\"cn_dns\":\"223.6.6.6\",\"block_dot\":true}",
            ),
            Some(&dir),
            &board,
            "r3",
        );
        assert_eq!(save.status, 200);
        let ss = String::from_utf8_lossy(&save.body);
        assert!(ss.contains("\"server_v4\":\"198.51.100.10\""));
        assert!(ss.contains("\"remote_v4\":\"198.51.100.10\""));
        assert!(ss.contains("\"local_v4\":\"10.250.0.2/30\""));
        assert!(ss.contains("\"has_psk\":true"));
        assert!(ss.contains("\"cn_dns\":\"223.6.6.6\""));
        assert!(!ss.contains("TopSecretPSK"), "psk must never leak in response");

        let mode = fs::metadata(dir.join("etc/config/ipsec_gw"))
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600);
        assert_eq!(
            fs::read_to_string(dir.join("etc/swanctl/conf.d/vps.conf")).unwrap(),
            "# hand-tuned vps conf\n",
            "existing swanctl vps.conf must never be overwritten"
        );

        // 4. route_mode defaults to "split", supports set_mode/save to "global" and back, rejects invalid.
        assert!(s0.contains("\"route_mode\":\"split\""));
        assert_eq!(
            handle_security_ipsec_gw_post(
                &make_req("{\"action\":\"set_mode\",\"route_mode\":\"bogus\"}"),
                Some(&dir),
                &board,
                "r4"
            )
            .status,
            400
        );
        let p_global = handle_security_ipsec_gw_post(
            &make_req("{\"action\":\"set_mode\",\"route_mode\":\"global\"}"),
            Some(&dir),
            &board,
            "r5",
        );
        assert_eq!(p_global.status, 200);
        let sg = String::from_utf8_lossy(&p_global.body);
        assert!(sg.contains("\"route_mode\":\"global\""));
        assert!(sg.contains("\"action\":\"set_mode\""));
        assert!(fs::read_to_string(dir.join("etc/config/ipsec_gw"))
            .unwrap()
            .contains("option route_mode 'global'"));

        let p_split = handle_security_ipsec_gw_post(
            &make_req("{\"action\":\"save\",\"route_mode\":\"split\"}"),
            Some(&dir),
            &board,
            "r6",
        );
        assert_eq!(p_split.status, 200);
        assert!(String::from_utf8_lossy(&p_split.body).contains("\"route_mode\":\"split\""));
        assert_eq!(
            fs::read_to_string(dir.join("etc/swanctl/conf.d/vps.conf")).unwrap(),
            "# hand-tuned vps conf\n",
            "set_mode/save must never alter custom swanctl files"
        );

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn managed_ferro_ipsec_gw_conf_is_excluded_from_custom_swanctl_detection() {
        let dir = setup_sysroot("managed_excl");
        let conf_dir = dir.join("etc/swanctl/conf.d");
        let _ = fs::remove_file(conf_dir.join("vps.conf"));
        fs::write(conf_dir.join("ferro-ipsec-gw.conf"), "# managed by FerroOS\n").unwrap();

        let board = BoardCapabilities::g100s_17n3();
        let g_only_managed = handle_security_ipsec_gw_get(Some(&dir), &board);
        assert_eq!(g_only_managed.status, 200);
        let s1 = String::from_utf8_lossy(&g_only_managed.body);
        assert!(s1.contains("\"custom_swanctl\":false"), "{s1}");
        assert!(s1.contains("\"custom_swanctl_files\":[]"), "{s1}");

        // Adding a genuine user custom file must be detected while still excluding managed file
        fs::write(conf_dir.join("custom-peer.conf"), "# custom user conf\n").unwrap();
        let g_with_custom = handle_security_ipsec_gw_get(Some(&dir), &board);
        let s2 = String::from_utf8_lossy(&g_with_custom.body);
        assert!(s2.contains("\"custom_swanctl\":true"), "{s2}");
        assert!(s2.contains("\"custom_swanctl_files\":[\"custom-peer.conf\"]"), "{s2}");
        assert!(!s2.contains("ferro-ipsec-gw.conf"), "{s2}");

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn clear_psk_removes_managed_conf_only_and_preserves_custom_conf() {
        let dir = setup_sysroot("clear_psk");
        let conf_dir = dir.join("etc/swanctl/conf.d");
        let managed = conf_dir.join(MANAGED_SWANCTL_CONF);
        let custom = conf_dir.join("vps.conf");
        let board = BoardCapabilities::g100s_17n3();

        // With custom vps.conf present, clear_psk must NOT touch custom file.
        fs::write(&managed, "secret = \"old\"\n").unwrap();
        let r1 = handle_security_ipsec_gw_post(
            &make_req("{\"action\":\"save\",\"clear_psk\":true}"),
            Some(&dir),
            &board,
            "cp1",
        );
        assert_eq!(r1.status, 200);
        assert!(custom.exists());
        assert!(managed.exists());

        // Without custom conf files, clear_psk removes managed conf holding the old PSK.
        let _ = fs::remove_file(&custom);
        let r2 = handle_security_ipsec_gw_post(
            &make_req("{\"action\":\"save\",\"clear_psk\":true}"),
            Some(&dir),
            &board,
            "cp2",
        );
        assert_eq!(r2.status, 200);
        assert!(!managed.exists());

        let _ = fs::remove_dir_all(&dir);
    }
}
