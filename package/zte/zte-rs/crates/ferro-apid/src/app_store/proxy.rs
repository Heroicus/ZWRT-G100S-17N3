// SPDX-License-Identifier: GPL-2.0-only
//! Global transparent proxy engines (`sing-box`, `xray-core`, `mihomo`):
//! SSRF/subscription checks, Mihomo installation, TPROXY nftables hooks, and action handler.

mod mihomo;
mod subscription;

pub(crate) use mihomo::{expire_mihomo_upload, handle_mihomo_upload};

use std::fs::{self, OpenOptions};
use std::io::{Read, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, ToSocketAddrs};
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use zte_ota::config::{join_mirror_prefix, validate_url, OtaConfig, BUILTIN_MIRROR_PREFIXES};
use zte_ota::sha256::{is_valid_sha256_hex, sha256_file, sha256_hex_eq};
use zte_sys::json::JsonWriter;
use zte_sys::uapi_npu::ZteNpuIp6Range;

use crate::crypto::random_hex_token;
use crate::http::HttpResponse;
use crate::infra::sys::{setsid_current, write_atomic_mode};
use crate::infra::tx::{
    apply_sync_bundle, commit_timed_tx, rollback_tx, ReloadHook, TxBundle, TxCommitResult,
    TxFileChange,
};
use crate::infra::tx_schema::validate_proxy_bundle;

use super::npu_tun;
use super::shared::{
    collect_app_logs, first_existing_path, lock_proxy_ctl, lock_store, redact_sub_url,
    resolve_path, run_capture_clean, run_clean_status_timeout, run_nft_stdin,
    scan_proc_for_names, split_url_scheme_authority, stop_by_pidfile_or_proc,
    write_atomic_0600, AppDetailReply, JVal, JsonParser, UciDoc, PROXY_ENGINES,
};

pub(super) const MAX_PROXY_CONFIG_BYTES: usize = 512 * 1024;
const MAX_SUB_URL_LEN: usize = 1024;
const MAX_SUB_CONFIG_BYTES: usize = 2 * 1024 * 1024;
const MAX_MIHOMO_GZ_BYTES: usize = 25 * 1024 * 1024;
const MAX_MIHOMO_BIN_BYTES: usize = 80 * 1024 * 1024;
// `mihomo::install_file` streams gunzip straight to `/usr/bin/` on `/overlay`;
// `/tmp` only stages the compressed `.gz` (<= 25 MiB) + 8 MiB safety cushion = 33 MiB.
const MIN_TMP_FREE_BYTES_MIHOMO: u64 = (MAX_MIHOMO_GZ_BYTES as u64) + 8 * 1024 * 1024;
const MIN_OVERLAY_FREE_BYTES_MIHOMO: u64 = 48 * 1024 * 1024;
const MIHOMO_RELEASE_BASE: &str = "https://github.com/MetaCubeX/mihomo/releases";
const MIHOMO_API_LATEST: &str = "https://api.github.com/repos/MetaCubeX/mihomo/releases/latest";
const MIHOMO_API_TAGS: &str = "https://api.github.com/repos/MetaCubeX/mihomo/releases/tags";
const MIHOMO_INIT_SCRIPT: &str = "/etc/init.d/mihomo";
const TPROXY_OWNER_FILE: &str = "/var/run/ferro-tproxy-owner";
/// Mihomo/sing-box Fake-IP default; protected ahead of DIRECT so a custom
/// DIRECT CIDR can never divert a Fake-IP destination before the proxy sees it.
const TPROXY_DEFAULT_FAKEIP4: &str = "198.18.0.0/15";
/// Upper bound for user-supplied DIRECT CIDRs in one metadata file (each family).
const TPROXY_DIRECT_MAX_CUSTOM_CIDRS: usize = 4096;
/// Hard bound for the generated `direct_v4` / `direct_v6` nft sets (CN + custom).
const TPROXY_DIRECT_MAX_TOTAL_ELEMENTS: usize = 32768;
pub(super) const APP_RECONCILE_TRIGGER_PATH: &str = "/run/ferro/reconcile-apps.trigger";
/// Adaptive cold-boot TUN discovery wait schedule totaling 8,000 ms (`250ms -> 500ms -> 1s`).
const TUN_POLL_BACKOFF_MS: &[u64] = &[250, 250, 500, 500, 500, 1000, 1000, 1000, 1000, 1000, 1000];
const PROCD_START_WAIT_MS: u64 = 3_000;

static MIHOMO_BOOT_RECOVERY_STARTED: AtomicBool = AtomicBool::new(false);
static RECONCILE_IN_FLIGHT: AtomicBool = AtomicBool::new(false);
static LAST_SEEN_RECONCILE_GEN: AtomicU64 = AtomicU64::new(0);

// ===========================================================================
// 5. Global Transparent Proxy Engines (`sing-box` / `xray-core` / `mihomo`)
// ===========================================================================

#[derive(Clone, Debug)]
pub(super) struct ProxyEngineMeta {
    pub(super) enabled: bool,
    pub(super) mode: String,
    pub(super) webui_port: u16,
    pub(super) tproxy_port: u16,
    pub(super) sub_url: String,
    pub(super) sub_updated_at: u64,
    pub(super) npu_offload: bool,
    /// Opt-in L1-A: mark DIRECT CIDR traffic `0x0200` before TPROXY and let the
    /// existing fw4 `flow offload @ft` path hand established flows to ZCAM.
    pub(super) direct_offload: bool,
    /// Extra DIRECT CIDRs (in addition to `/etc/ipsec-gw/geoip*_cn.nft`) used by
    /// the opt-in `direct_offload` path. Entries are validated CIDR strings.
    pub(super) direct_cidrs_v4: Vec<String>,
    pub(super) direct_cidrs_v6: Vec<String>,
    pub(super) fakeip4: Option<String>,
    pub(super) fakeip6: Option<String>,
}

fn unix_now_sec() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn is_forbidden_ipv4_inner(ip: Ipv4Addr, allow_fakeip: bool) -> bool {
    let o = ip.octets();
    o[0] == 0 // 0.0.0.0/8 unspecified
        || o[0] == 10 // 10.0.0.0/8 RFC1918
        || (o[0] == 100 && (o[1] & 0xc0) == 64) // 100.64.0.0/10 CGNAT / Tailscale
        || o[0] == 127 // 127.0.0.0/8 loopback
        || (o[0] == 169 && o[1] == 254) // 169.254.0.0/16 link-local / cloud metadata
        || (o[0] == 172 && (16..=31).contains(&o[1])) // 172.16.0.0/12 RFC1918
        || (o[0] == 192 && o[1] == 0 && o[2] == 0) // 192.0.0.0/24 IETF protocol assignments
        || (o[0] == 192 && o[1] == 168) // 192.168.0.0/16 RFC1918
        || (!allow_fakeip && o[0] == 198 && (18..=19).contains(&o[1])) // 198.18.0.0/15 fake-ip / benchmarking
        || o[0] >= 224 // multicast & reserved / broadcast
}

fn is_forbidden_ipv6_inner(ip: Ipv6Addr, allow_fakeip: bool) -> bool {
    if ip.is_unspecified() || ip.is_loopback() {
        return true;
    }
    if let Some(v4) = ip.to_ipv4_mapped() {
        return is_forbidden_ipv4_inner(v4, allow_fakeip);
    }
    let s = ip.segments();
    (s[0] & 0xfe00) == 0xfc00 // fc00::/7 ULA
        || (s[0] & 0xffc0) == 0xfe80 // fe80::/10 link-local
        || (s[0] & 0xff00) == 0xff00 // ff00::/8 multicast
}

fn is_forbidden_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_forbidden_ipv4_inner(v4, false),
        IpAddr::V6(v6) => is_forbidden_ipv6_inner(v6, false),
    }
}

fn is_forbidden_dns_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_forbidden_ipv4_inner(v4, true),
        IpAddr::V6(v6) => is_forbidden_ipv6_inner(v6, true),
    }
}

fn parse_authority_host_port(authority: &str) -> Result<(String, Option<u16>), String> {
    if authority.is_empty() || authority.contains('@') {
        return Err("订阅地址不支持包含认证信息 (@) 或空主机".to_string());
    }
    if let Some(after_open) = authority.strip_prefix('[') {
        let Some(close_idx) = after_open.find(']') else {
            return Err("订阅地址 IPv6 主机格式无效".to_string());
        };
        let host_raw = &after_open[..close_idx];
        let port_part = &after_open[close_idx + 1..];
        let port = if port_part.is_empty() {
            None
        } else if let Some(ps) = port_part.strip_prefix(':') {
            let p = ps
                .parse::<u16>()
                .ok()
                .filter(|&n| n >= 1)
                .ok_or_else(|| "订阅地址端口无效 (须为 1–65535)".to_string())?;
            Some(p)
        } else {
            return Err("订阅地址 IPv6 端口格式无效".to_string());
        };
        let ip = host_raw
            .parse::<Ipv6Addr>()
            .map_err(|_| "订阅地址 IPv6 格式无效".to_string())?;
        if is_forbidden_ip(IpAddr::V6(ip)) {
            return Err("订阅地址不允许指向回环、内网或链路本地地址".to_string());
        }
        return Ok((format!("[{host_raw}]"), port));
    }

    let (host_raw, port) = match authority.split_once(':') {
        Some((h, ps)) => {
            if ps.contains(':') {
                return Err("订阅地址主机/端口格式无效".to_string());
            }
            let p = ps
                .parse::<u16>()
                .ok()
                .filter(|&n| n >= 1)
                .ok_or_else(|| "订阅地址端口无效 (须为 1–65535)".to_string())?;
            (h, Some(p))
        }
        None => (authority, None),
    };
    let host_norm = host_raw.trim_end_matches('.').to_ascii_lowercase();
    if host_norm.is_empty() || host_norm.len() > 253 {
        return Err("订阅地址主机名无效".to_string());
    }
    if let Ok(v4) = host_norm.parse::<Ipv4Addr>() {
        if is_forbidden_ip(IpAddr::V4(v4)) {
            return Err("订阅地址不允许指向回环、内网或链路本地地址".to_string());
        }
        return Ok((host_norm, port));
    }
    // Reject non-canonical numeric/octal/hex IPv4 forms (e.g. 127.1, 0177.0.0.1, 0x7f000001, 2130706433).
    let labels: Vec<&str> = host_norm.split('.').collect();
    let all_numeric_like = labels.iter().all(|lbl| {
        !lbl.is_empty()
            && (lbl.bytes().all(|b| b.is_ascii_digit())
                || (lbl.len() > 2
                    && lbl.starts_with("0x")
                    && lbl[2..].bytes().all(|b| b.is_ascii_hexdigit())))
    });
    if all_numeric_like {
        return Err("订阅地址包含非法数字/八进制/十六进制 IP 写法".to_string());
    }
    if host_norm == "localhost"
        || host_norm.ends_with(".localhost")
        || host_norm.ends_with(".local")
        || host_norm.ends_with(".internal")
        || host_norm.ends_with(".lan")
        || host_norm.ends_with(".home.arpa")
        || !host_norm.contains('.')
    {
        return Err("订阅地址不允许指向本地或内网域名".to_string());
    }
    for lbl in &labels {
        if lbl.is_empty()
            || lbl.len() > 63
            || lbl.starts_with('-')
            || lbl.ends_with('-')
            || !lbl
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        {
            return Err("订阅地址域名包含非法字符".to_string());
        }
    }
    if labels
        .last()
        .is_some_and(|tld| tld.bytes().all(|b| b.is_ascii_digit()))
    {
        return Err("订阅地址顶级域名无效".to_string());
    }
    Ok((host_norm, port))
}

fn validate_sub_url(raw: &str) -> Result<String, String> {
    if raw.is_empty() || raw.len() > MAX_SUB_URL_LEN {
        return Err("订阅链接不能为空且长度不可超过 1024 字符".to_string());
    }
    if raw.bytes().any(|b| b <= 0x20 || b >= 0x7f) {
        return Err("订阅链接不可包含空格、换行、控制字符或非 ASCII 字符".to_string());
    }
    if raw.bytes().any(|b| {
        matches!(
            b,
            b'\'' | b'"' | b'`' | b'$' | b';' | b'|' | b'\\' | b'<' | b'>' | b'(' | b')' | b'{' | b'}' | b'*' | b'^' | b'!'
        )
    }) {
        return Err("订阅链接包含不允许的特殊字符".to_string());
    }
    let (_, authority, tail) = split_url_scheme_authority(raw)
        .ok_or_else(|| "订阅链接仅支持 http:// 或 https:// 协议".to_string())?;
    let _ = parse_authority_host_port(authority)?;
    if tail.bytes().any(|b| matches!(b, b'[' | b']')) {
        return Err("订阅链接路径包含非法括号字符".to_string());
    }
    Ok(raw.to_string())
}

pub(super) fn extract_sub_url_host(url: &str) -> String {
    let Some((_, authority, _)) = split_url_scheme_authority(url) else {
        return String::new();
    };
    let host_part = authority.rsplit('@').next().unwrap_or(authority);
    if let Some(after_open) = host_part.strip_prefix('[') {
        if let Some(close_idx) = after_open.find(']') {
            return format!("[{}]", &after_open[..close_idx]);
        }
        return String::new();
    }
    host_part
        .split(':')
        .next()
        .unwrap_or("")
        .trim_end_matches('.')
        .to_ascii_lowercase()
}

pub(super) fn proxy_log_secrets(meta: &ProxyEngineMeta) -> Vec<String> {
    let mut out = Vec::new();
    if meta.sub_url.is_empty() {
        return out;
    }
    out.push(meta.sub_url.clone());
    if let Some((_, _, tail)) = split_url_scheme_authority(&meta.sub_url) {
        let without_frag = tail.split('#').next().unwrap_or(tail);
        if let Some((path_part, query_part)) = without_frag.split_once('?') {
            if query_part.len() >= 6 {
                out.push(query_part.to_string());
            }
            for pair in query_part.split('&') {
                if let Some((_, val)) = pair.split_once('=') {
                    if val.len() >= 6 {
                        out.push(val.to_string());
                    }
                }
            }
            for seg in path_part.split('/') {
                if seg.len() >= 12 {
                    out.push(seg.to_string());
                }
            }
        } else {
            for seg in without_frag.split('/') {
                if seg.len() >= 12 {
                    out.push(seg.to_string());
                }
            }
        }
    }
    out
}

fn validate_sub_payload(app: &str, payload: &str) -> Result<(), String> {
    if payload.len() > MAX_SUB_CONFIG_BYTES {
        return Err("订阅配置超过 2 MiB 上限".to_string());
    }
    if payload.bytes().any(|b| b == 0) {
        return Err("订阅返回包含非法二进制字节 (NUL)".to_string());
    }
    let trimmed = payload.trim();
    if trimmed.is_empty() {
        return Err("订阅返回内容为空".to_string());
    }
    if matches!(app, "sing-box" | "xray-core") {
        if !matches!(JsonParser::parse(trimmed), Some(JVal::Obj(_))) {
            return Err("订阅返回内容不是合法 JSON 对象（请确认订阅格式匹配该核心）".to_string());
        }
        return Ok(());
    }
    let head = trimmed.chars().take(256).collect::<String>().to_ascii_lowercase();
    if head.starts_with("<!doctype")
        || head.starts_with("<html")
        || head.contains("<head>")
        || head.contains("<body")
    {
        return Err(
            "订阅返回的是 HTML 页面而非 Clash YAML（请检查订阅链接是否有效或已过期）".to_string(),
        );
    }
    let has_yaml_kv = trimmed.lines().any(|line| {
        let l = line.trim();
        if l.is_empty() || l.starts_with('#') {
            return false;
        }
        let Some((k, _)) = l.split_once(':') else {
            return false;
        };
        let key = k.trim().trim_start_matches('-').trim();
        !key.is_empty()
            && !key.eq_ignore_ascii_case("http")
            && !key.eq_ignore_ascii_case("https")
            && !key.eq_ignore_ascii_case("vmess")
            && !key.eq_ignore_ascii_case("vless")
            && !key.eq_ignore_ascii_case("ss")
            && !key.eq_ignore_ascii_case("ssr")
            && !key.eq_ignore_ascii_case("trojan")
            && key
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'"' | b'\''))
    });
    if !has_yaml_kv {
        return Err(
            "订阅返回内容不是 Clash YAML 配置（疑似 Base64 节点列表，请复制 Clash/Mihomo 专用订阅链接）"
                .to_string(),
        );
    }
    Ok(())
}

fn verify_elf64_aarch64(bytes: &[u8]) -> Result<(), String> {
    if bytes.len() < 20 {
        return Err("二进制文件头过短，不是有效的 ELF 文件".to_string());
    }
    if &bytes[0..4] != b"\x7fELF" {
        return Err("校验失败：下载内容不是 ELF 可执行文件".to_string());
    }
    if bytes[4] != 2 || bytes[5] != 1 {
        return Err("校验失败：非 ELF64 小端格式二进制".to_string());
    }
    let e_machine = u16::from_le_bytes([bytes[18], bytes[19]]);
    if e_machine != 183 {
        return Err(format!(
            "校验失败：非 ARM64 (aarch64) 架构（e_machine={e_machine}，期望 183）"
        ));
    }
    Ok(())
}

fn is_valid_release_tag(tag: &str) -> bool {
    tag.starts_with('v')
        && tag.len() >= 2
        && tag.len() <= 32
        && !tag.contains("..")
        && tag
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_'))
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct MihomoAsset {
    name: String,
    url: String,
    sha256: Option<String>,
}

fn parse_sha256_digest_field(raw: &str) -> Option<String> {
    let hex = raw
        .trim()
        .strip_prefix("sha256:")
        .or_else(|| raw.trim().strip_prefix("SHA256:"))
        .unwrap_or_else(|| raw.trim());
    is_valid_sha256_hex(hex).then(|| hex.to_ascii_lowercase())
}

fn parse_sha256_checksums(text: &str, filename: &str) -> Option<String> {
    for raw in text.lines() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let mut parts = line.split_ascii_whitespace();
        let Some(hash) = parts.next() else {
            continue;
        };
        let Some(target) = parts.next() else {
            continue;
        };
        let clean_name = target
            .trim_start_matches('*')
            .trim_start_matches("./");
        let base = clean_name.rsplit('/').next().unwrap_or(clean_name);
        if base == filename && is_valid_sha256_hex(hash) {
            return Some(hash.to_ascii_lowercase());
        }
    }
    None
}

fn parse_mihomo_release_json_assets(json_str: &str) -> Option<MihomoRelease> {
    let root = JsonParser::parse(json_str)?;
    let tag = root.get("tag_name").and_then(|v| v.as_str())?.trim();
    if !is_valid_release_tag(tag) {
        return None;
    }
    let assets = root.get("assets").and_then(|v| v.as_arr())?;
    let mut compat: Option<MihomoAsset> = None;
    let mut std_a: Option<MihomoAsset> = None;
    let mut fallback: Option<MihomoAsset> = None;
    let mut checksum_urls: Vec<String> = Vec::new();
    for a in assets {
        let Some(name) = a.get("name").and_then(|v| v.as_str()) else {
            continue;
        };
        let Some(url) = a.get("browser_download_url").and_then(|v| v.as_str()) else {
            continue;
        };
        if !name.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_'))
            || url != format!("{MIHOMO_RELEASE_BASE}/download/{tag}/{name}")
            || validate_sub_url(url).is_err()
        {
            continue;
        }
        let lower = name.to_ascii_lowercase();
        if matches!(
            lower.as_str(),
            "checksums.txt" | "sha256sum.txt" | "sha256sums.txt"
        ) {
            if !checksum_urls.iter().any(|u| u == url) {
                checksum_urls.push(url.to_string());
            }
            continue;
        }
        if !name.ends_with(".gz")
            || !name.starts_with("mihomo-linux-arm64-")
            || lower.contains("gvisor")
            || name.contains("cgo")
            || name.contains("go120")
            || name.contains("go122")
        {
            continue;
        }
        let sha256 = a
            .get("digest")
            .and_then(|v| v.as_str())
            .and_then(parse_sha256_digest_field);
        let item = MihomoAsset {
            name: name.to_string(),
            url: url.to_string(),
            sha256,
        };
        if name == format!("mihomo-linux-arm64-compatible-{tag}.gz") {
            compat = Some(item);
        } else if name == format!("mihomo-linux-arm64-{tag}.gz") {
            std_a = Some(item);
        } else if fallback.is_none() {
            fallback = Some(item);
        }
    }
    let mut out = Vec::new();
    for item in [std_a, compat, fallback].into_iter().flatten() {
        if !out.iter().any(|x: &MihomoAsset| x.url == item.url) {
            out.push(item);
        }
    }
    if out.is_empty() {
        return None;
    }
    Some((tag.to_string(), out, checksum_urls))
}

#[cfg(test)]
fn parse_mihomo_release_json(json_str: &str) -> Option<(String, Vec<String>)> {
    let (tag, assets, _) = parse_mihomo_release_json_assets(json_str)?;
    Some((tag, assets.into_iter().map(|a| a.url).collect()))
}

fn compute_go_mem_limit_mib(meminfo: &str) -> u64 {
    let mem_kb = meminfo.lines().find_map(|line| {
        let rest = line.strip_prefix("MemTotal:")?.trim();
        rest.split_ascii_whitespace().next()?.parse::<u64>().ok()
    });
    let Some(kb) = mem_kb else {
        return 96;
    };
    let mem_mb = kb / 1024;
    (mem_mb / 4).clamp(96, 256)
}

fn render_mihomo_init_script() -> String {
    "#!/bin/sh /etc/rc.common\n\
# Managed by FerroOS ferro-apid\n\
START=99\n\
STOP=10\n\
USE_PROCD=1\n\
\n\
start_service() {\n\
\t[ -s /etc/mihomo/config.yaml ] || return 0\n\
\tlocal bin=\"\"\n\
\tif [ -x /usr/bin/mihomo ]; then\n\
\t\tbin=/usr/bin/mihomo\n\
\telif [ -x /usr/sbin/mihomo ]; then\n\
\t\tbin=/usr/sbin/mihomo\n\
\telse\n\
\t\treturn 0\n\
\tfi\n\
\tlocal mem_kb mem_mb limit_mb\n\
\tmem_kb=\"$(awk '/^MemTotal:/{print $2; exit}' /proc/meminfo 2>/dev/null)\"\n\
\tmem_mb=$(( ${mem_kb:-393216} / 1024 ))\n\
\tlimit_mb=$(( mem_mb / 4 ))\n\
\t[ \"$limit_mb\" -lt 96 ] && limit_mb=96\n\
\t[ \"$limit_mb\" -gt 256 ] && limit_mb=256\n\
\tprocd_open_instance\n\
\tprocd_set_param env QUIC_GO_DISABLE_GSO=1 \"GOMEMLIMIT=${limit_mb}MiB\"\n\
\tprocd_set_param command \"$bin\" -d /etc/mihomo -f /etc/mihomo/config.yaml\n\
\tprocd_set_param respawn 3600 5 5\n\
\tprocd_set_param stdout 0\n\
\tprocd_set_param stderr 1\n\
\tprocd_close_instance\n\
}\n"
    .to_string()
}

fn ensure_mihomo_init_script(sysroot: Option<&Path>) -> Result<(), String> {
    let path = resolve_path(sysroot, MIHOMO_INIT_SCRIPT);
    let needs_write = if !path.exists() {
        true
    } else if let Ok(existing) = fs::read_to_string(&path) {
        // Refresh older FerroOS-managed init scripts that hardcoded `/usr/bin/mihomo`
        // so upgraded installations with `/usr/sbin/mihomo` work out of the box.
        existing.contains("# Managed by FerroOS ferro-apid")
            && !existing.contains("/usr/sbin/mihomo")
    } else {
        false
    };
    if needs_write {
        write_atomic_mode(&path, render_mihomo_init_script().as_bytes(), 0o755)?;
    }
    if !path.is_file() || !path.metadata().is_ok_and(|m| m.permissions().mode() & 0o111 != 0) {
        return Err("Mihomo 启动脚本不可执行，请检查 /etc/init.d/mihomo".into());
    }
    Ok(())
}

fn check_overlay_space_mihomo() -> Result<(), String> {
    let avail_opt = crate::live_hw::fs_avail_bytes(Path::new("/overlay"))
        .or_else(|| crate::live_hw::fs_avail_bytes(Path::new("/usr/bin")));
    if let Some(avail) = avail_opt {
        if avail < MIN_OVERLAY_FREE_BYTES_MIHOMO {
            return Err(format!(
                "/overlay 可用空间不足 48 MiB（当前仅剩 {} MiB），已中止安装 Mihomo",
                avail / (1024 * 1024)
            ));
        }
    }
    Ok(())
}

struct TempPathGuard(PathBuf);

impl Drop for TempPathGuard {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.0);
    }
}

fn curl_bin() -> &'static str {
    if Path::new("/usr/bin/curl").exists() {
        "/usr/bin/curl"
    } else {
        "curl"
    }
}

fn run_curl_bounded_bytes(
    args: &[&str],
    max_bytes: usize,
    timeout_ms: u64,
    label: &str,
) -> Result<Vec<u8>, String> {
    let mut child = Command::new(curl_bin())
        .args(args)
        .env_remove("LD_PRELOAD")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|e| format!("无法启动 curl（{label}）: {e}"))?;

    let mut stdout_pipe = child
        .stdout
        .take()
        .ok_or_else(|| format!("无法读取 curl 输出（{label}）"))?;
    let cap = max_bytes.saturating_add(1);
    let reader = thread::spawn(move || -> Result<Vec<u8>, String> {
        let mut buf = Vec::with_capacity(8192);
        let mut chunk = [0u8; 8192];
        loop {
            match stdout_pipe.read(&mut chunk) {
                Ok(0) => break,
                Ok(n) => {
                    if buf.len().saturating_add(n) > cap {
                        return Err("超出允许的大小上限".to_string());
                    }
                    buf.extend_from_slice(&chunk[..n]);
                }
                Err(e) => return Err(format!("读取失败: {e}")),
            }
        }
        Ok(buf)
    });

    let deadline = Instant::now() + Duration::from_millis(timeout_ms);
    let mut timed_out = false;
    loop {
        match child.try_wait() {
            Ok(Some(_)) => break,
            Ok(None) => {
                if Instant::now() >= deadline {
                    timed_out = true;
                    let _ = child.kill();
                    let _ = child.wait();
                    break;
                }
                thread::sleep(Duration::from_millis(25));
            }
            Err(e) => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(format!("等待 curl 失败（{label}）: {e}"));
            }
        }
    }

    let status = child
        .wait()
        .map_err(|e| format!("回收 curl 进程失败（{label}）: {e}"))?;
    let data = reader
        .join()
        .map_err(|_| format!("读取 curl 输出线程异常（{label}）"))??;
    if timed_out {
        return Err(format!("下载超时（{label}），请检查网络或代理连通性"));
    }
    if data.len() > max_bytes {
        return Err(format!(
            "响应体超过 {} KiB 上限（{label}）",
            max_bytes / 1024
        ));
    }
    if !status.success() {
        let code = status.code().unwrap_or(-1);
        return Err(format!(
            "下载失败（curl 退出码 {code}，目标: {label}），请检查地址或外网连通性"
        ));
    }
    Ok(data)
}

fn run_curl_to_file_bounded(
    args: &[&str],
    dest: &Path,
    max_bytes: usize,
    timeout_ms: u64,
    label: &str,
) -> Result<usize, String> {
    let mut child = Command::new(curl_bin())
        .args(args)
        .env_remove("LD_PRELOAD")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|e| format!("无法启动 curl（{label}）: {e}"))?;

    let mut stdout_pipe = child
        .stdout
        .take()
        .ok_or_else(|| format!("无法读取 curl 输出（{label}）"))?;
    let dest_owned = dest.to_path_buf();
    let writer = thread::spawn(move || -> Result<usize, String> {
        let mut f = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&dest_owned)
            .map_err(|e| format!("创建临时下载文件失败: {e}"))?;
        let mut total: usize = 0;
        let mut chunk = [0u8; 16384];
        loop {
            match stdout_pipe.read(&mut chunk) {
                Ok(0) => break,
                Ok(n) => {
                    total = total.saturating_add(n);
                    if total > max_bytes {
                        return Err("下载文件超过大小上限".to_string());
                    }
                    f.write_all(&chunk[..n])
                        .map_err(|e| format!("写入临时下载文件失败: {e}"))?;
                }
                Err(e) => return Err(format!("读取下载流失败: {e}")),
            }
        }
        f.sync_all()
            .map_err(|e| format!("刷新临时下载文件失败: {e}"))?;
        Ok(total)
    });

    let deadline = Instant::now() + Duration::from_millis(timeout_ms);
    let mut timed_out = false;
    loop {
        match child.try_wait() {
            Ok(Some(_)) => break,
            Ok(None) => {
                if Instant::now() >= deadline {
                    timed_out = true;
                    let _ = child.kill();
                    let _ = child.wait();
                    break;
                }
                thread::sleep(Duration::from_millis(30));
            }
            Err(e) => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(format!("等待下载进程失败（{label}）: {e}"));
            }
        }
    }

    let status = child
        .wait()
        .map_err(|e| format!("回收 curl 失败（{label}）: {e}"))?;
    let total = writer
        .join()
        .map_err(|_| format!("写入下载流线程异常（{label}）"))??;
    if timed_out {
        return Err(format!("下载超时（{label}）"));
    }
    if !status.success() {
        let code = status.code().unwrap_or(-1);
        return Err(format!("下载失败（curl 退出码 {code}，目标: {label}）"));
    }
    Ok(total)
}

fn gunzip_file_bounded(
    src_gz: &Path,
    dst_bin: &Path,
    max_bytes: usize,
    timeout_ms: u64,
) -> Result<usize, String> {
    let mut child = Command::new("gzip")
        .arg("-dc")
        .env_remove("LD_PRELOAD")
        .stdin(fs::File::open(src_gz).map_err(|e| format!("打开压缩包失败: {e}"))?)
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|e| format!("无法启动 gzip 解压: {e}"))?;

    let mut stdout_pipe = child
        .stdout
        .take()
        .ok_or_else(|| "无法读取 gzip 解压输出".to_string())?;
    let dst_owned = dst_bin.to_path_buf();
    let writer = thread::spawn(move || -> Result<usize, String> {
        let mut f = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&dst_owned)
            .map_err(|e| format!("创建解压文件失败: {e}"))?;
        let mut total: usize = 0;
        let mut chunk = [0u8; 16384];
        loop {
            match stdout_pipe.read(&mut chunk) {
                Ok(0) => break,
                Ok(n) => {
                    total = total.saturating_add(n);
                    if total > max_bytes {
                        return Err("解压后超过 80 MiB 上限或可用闪存空间不足".to_string());
                    }
                    f.write_all(&chunk[..n])
                        .map_err(|e| format!("写入解压文件失败: {e}"))?;
                }
                Err(e) => return Err(format!("读取解压流失败: {e}")),
            }
        }
        f.sync_all()
            .map_err(|e| format!("同步解压文件失败: {e}"))?;
        Ok(total)
    });

    let deadline = Instant::now() + Duration::from_millis(timeout_ms);
    let mut timed_out = false;
    loop {
        match child.try_wait() {
            Ok(Some(_)) => break,
            Ok(None) => {
                if Instant::now() >= deadline {
                    timed_out = true;
                    let _ = child.kill();
                    let _ = child.wait();
                    break;
                }
                thread::sleep(Duration::from_millis(25));
            }
            Err(e) => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(format!("等待 gzip 解压失败: {e}"));
            }
        }
    }

    let status = child
        .wait()
        .map_err(|e| format!("回收 gzip 进程失败: {e}"))?;
    let total = writer
        .join()
        .map_err(|_| "解压线程异常".to_string())??;
    if timed_out {
        return Err("gzip 解压超时".to_string());
    }
    if !status.success() {
        return Err("gzip 解压失败，下载包可能不完整或已损坏".to_string());
    }
    Ok(total)
}

fn fetch_sub_live(app: &str, url: &str) -> Result<String, String> {
    let (_, authority, _) = split_url_scheme_authority(url)
        .ok_or_else(|| "订阅链接协议无效".to_string())?;
    let (host, port_opt) = parse_authority_host_port(authority)?;
    let default_port = if url.len() >= 8 && url[..8].eq_ignore_ascii_case("https://") {
        443
    } else {
        80
    };
    let lookup_host = host.trim_start_matches('[').trim_end_matches(']');
    if let Ok(addrs) = (lookup_host, port_opt.unwrap_or(default_port)).to_socket_addrs() {
        for sa in addrs {
            if is_forbidden_dns_ip(sa.ip()) {
                return Err("订阅域名解析到回环或内网地址，已阻止拉取".to_string());
            }
        }
    }
    let preview = redact_sub_url(url);
    let bytes = run_curl_bounded_bytes(
        &[
            "--disable",
            "-fsSL",
            "--globoff",
            "--proto",
            "=http,https",
            "--proto-redir",
            "=http,https",
            "--max-redirs",
            "5",
            "--connect-timeout",
            "10",
            "--max-time",
            "30",
            "--max-filesize",
            "2097152",
            "-A",
            "clash-verge/v2.0.0",
            "--",
            url,
        ],
        MAX_SUB_CONFIG_BYTES,
        35_000,
        &preview,
    )?;
    let text = String::from_utf8(bytes)
        .map_err(|_| "订阅返回内容不是合法 UTF-8 文本".to_string())?;
    validate_sub_payload(app, &text)?;
    Ok(text)
}

// OTA's artifact_candidates deliberately does not proxy api.github.com. Use its
// prefix list and URL joiner for both origins, but only for this repository.
// A custom manifest is NOT a mirror. Explicit direct mode remains direct-only.
fn mihomo_candidates(cfg: &OtaConfig, direct: &str) -> Vec<String> {
    if !(direct == MIHOMO_API_LATEST
        || direct.strip_prefix(MIHOMO_API_TAGS)
            .and_then(|s| s.strip_prefix('/')).is_some_and(is_valid_release_tag)
        || direct.starts_with("https://github.com/MetaCubeX/mihomo/releases/"))
        || direct.contains("..") || validate_url(direct, false).is_err()
    {
        return Vec::new();
    }
    let mut urls = Vec::new();
    if cfg.mirror_mode != "direct" {
        for prefix in std::iter::once(cfg.mirror_prefix.as_str())
            .chain(BUILTIN_MIRROR_PREFIXES.iter().copied())
        {
            if validate_url(prefix, false).is_err() || validate_sub_url(prefix).is_err()
                || prefix.contains(['#', '%']) || prefix.split('/').any(|part| part == "..")
            {
                continue;
            }
            let url = join_mirror_prefix(prefix, direct);
            if !urls.contains(&url) {
                urls.push(url);
            }
        }
    }
    urls.push(direct.to_string());
    urls
}

struct MihomoSources {
    ota: OtaConfig,
    deadline: Instant,
    request: fn(&[&str], usize, u64, &str) -> Result<Vec<u8>, String>,
}

impl MihomoSources {
    // One budget for the entire chain, not a fresh multi-minute allowance per mirror.
    // Leave the balance of the Web client's 180s for decompression, probing and startup.
    fn remaining_ms(&self, cap: u64) -> Option<u64> {
        let left = self.deadline.saturating_duration_since(Instant::now()).as_millis() as u64;
        (left > 0).then_some(left.min(cap))
    }

    fn text<T>(
        &self,
        direct: &str,
        limit: usize,
        label: &str,
        parse: impl Fn(&str) -> Option<T>,
    ) -> Option<T> {
        for url in mihomo_candidates(&self.ota, direct) {
            let timeout = self.remaining_ms(12_000)?;
            let accept = if direct.starts_with("https://api.github.com/") {
                "Accept: application/vnd.github+json"
            } else {
                "Accept: */*"
            };
            let Ok(bytes) = (self.request)(
                &[
                    "--disable", "-fsSL", "--globoff", "--proto", "=https",
                    "--proto-redir", "=https", "--max-redirs", "5",
                    "--connect-timeout", "5", "--max-time", "10",
                    "--max-filesize", &limit.to_string(), "-H", accept,
                    "-A", "FerroOS-AppStore", "--", &url,
                ],
                limit,
                timeout,
                label,
            ) else {
                continue;
            };
            // Reject HTML/error pages returned with status 200 and keep trying.
            if let Some(parsed) = std::str::from_utf8(&bytes).ok().and_then(&parse) {
                return Some(parsed);
            }
        }
        None
    }
}

type MihomoRelease = (String, Vec<MihomoAsset>, Vec<String>);

fn fetch_mihomo_release_api(sources: &MihomoSources, direct: &str) -> Option<MihomoRelease> {
    sources.text(direct, 2 * 1024 * 1024, "mihomo-release-api", |json| {
        let parsed = parse_mihomo_release_json_assets(json)?;
        (direct == MIHOMO_API_LATEST || direct == format!("{MIHOMO_API_TAGS}/{}", parsed.0))
            .then_some(parsed)
    })
}

fn fetch_checksum_text(
    sources: &MihomoSources,
    direct_urls: &[String],
    assets: &[MihomoAsset],
) -> Option<String> {
    direct_urls.iter().find_map(|url| {
        sources.text(url, 65_536, "mihomo-checksums", |text| {
            assets.iter()
                .any(|a| a.sha256.is_none() && parse_sha256_checksums(text, &a.name).is_some())
                .then(|| text.to_string())
        })
    })
}

fn resolve_mihomo_release(
    sources: &MihomoSources,
    requested_tag: Option<&str>,
) -> Result<MihomoRelease, String> {
    let tag = if let Some(tag) = requested_tag {
        if !is_valid_release_tag(tag) {
            return Err("Mihomo 版本号无效".into());
        }
        tag.to_string()
    } else {
        if let Some(latest) = fetch_mihomo_release_api(sources, MIHOMO_API_LATEST) {
            return Ok(latest);
        }
        let version = format!("{MIHOMO_RELEASE_BASE}/latest/download/version.txt");
        sources.text(&version, 256, "mihomo-version", |s| {
            is_valid_release_tag(s.trim()).then(|| s.trim().to_string())
        }).ok_or_else(|| "无法获取 Mihomo 版本，请检查 OTA 镜像或使用离线恢复".to_string())?
    };
    if let Some(release) = fetch_mihomo_release_api(sources, &format!("{MIHOMO_API_TAGS}/{tag}")) {
        return Ok(release);
    }
    // A mirror may carry release files but not the API. These candidates still
    // require a matching SHA-256 entry before a download can be installed.
    let assets = [
        format!("mihomo-linux-arm64-{tag}.gz"),
        format!("mihomo-linux-arm64-compatible-{tag}.gz"),
    ].into_iter().map(|name| MihomoAsset {
        url: format!("{MIHOMO_RELEASE_BASE}/download/{tag}/{name}"),
        name,
        sha256: None,
    }).collect();
    Ok((tag, assets, Vec::new()))
}

fn install_mihomo_live(requested_tag: Option<&str>) -> Result<String, String> {
    install_mihomo_live_inner(requested_tag, false)
}

fn install_mihomo_live_inner(
    requested_tag: Option<&str>,
    skip_if_present: bool,
) -> Result<String, String> {
    // Never hold the global proxy-control lock across DNS, TLS or mirror retries.
    // Offline recovery and stop/start must still work during a network outage.
    static DOWNLOAD: std::sync::Mutex<()> = std::sync::Mutex::new(());
    let _download = DOWNLOAD.try_lock()
        .map_err(|_| "Mihomo 已在后台下载，可稍后刷新或直接选择离线恢复".to_string())?;
    let (_, bins, _, _, _) = proxy_engine_defaults("mihomo");
    let initially_missing = first_existing_path(None, bins).is_none();
    if skip_if_present && !initially_missing {
        return Ok("已安装".into());
    }
    let sources = MihomoSources {
        ota: OtaConfig::load(None),
        request: run_curl_bounded_bytes,
        deadline: Instant::now() + Duration::from_secs(120),
    };
    if let Some(avail) = crate::live_hw::fs_avail_bytes(Path::new("/tmp")) {
        if avail < MIN_TMP_FREE_BYTES_MIHOMO {
            let min_mib = MIN_TMP_FREE_BYTES_MIHOMO / (1024 * 1024);
            return Err(format!(
                "临时目录 /tmp 可用空间不足 {min_mib} MiB（当前仅剩 {} MiB），无法下载 Mihomo",
                avail / (1024 * 1024)
            ));
        }
    }
    check_overlay_space_mihomo()?;

    let (tag_resolved, mut assets, mut checksum_urls) =
        resolve_mihomo_release(&sources, requested_tag)?;

    // Fill missing SHA-256 digests from official checksum file assets (fail closed if unavailable).
    if assets.first().is_some_and(|a| a.sha256.is_none()) {
        for cname in ["checksums.txt", "sha256sum.txt", "sha256sums.txt"] {
            let cu = format!("{MIHOMO_RELEASE_BASE}/download/{tag_resolved}/{cname}");
            if !checksum_urls.iter().any(|u| u == &cu) {
                checksum_urls.push(cu);
            }
        }
        if let Some(cs_text) = fetch_checksum_text(&sources, &checksum_urls, &assets) {
            for a in &mut assets {
                if a.sha256.is_none() {
                    a.sha256 = parse_sha256_checksums(&cs_text, &a.name);
                }
            }
        }
    }

    let verified_assets: Vec<(&MihomoAsset, &str)> = assets
        .iter()
        .filter_map(|a| a.sha256.as_deref().map(|h| (a, h)))
        .collect();
    if verified_assets.is_empty() {
        return Err(
            "无法获取 Mihomo 官方 SHA-256 校验值，已拒绝安装未校验二进制".to_string(),
        );
    }

    let tmp_gz = PathBuf::from(format!("/tmp/.mihomo-{}.gz", random_hex_token()));
    let _gz_guard = TempPathGuard(tmp_gz.clone());

    let mut downloaded = false;
    let mut last_err = String::from("下载 Mihomo 安装包失败");
    'outer: for (asset, expected_sha) in verified_assets {
        for url in mihomo_candidates(&sources.ota, &asset.url) {
            let timeout = sources.remaining_ms(50_000)
                .ok_or_else(|| "下载 Mihomo 超时，可选择本地文件离线恢复".to_string())?;
            let _ = fs::remove_file(&tmp_gz);
            match run_curl_to_file_bounded(
                &[
                    "--disable",
                    "-fsSL",
                    "--globoff",
                    "--proto",
                    "=https",
                    "--proto-redir",
                    "=https",
                    "--max-redirs",
                    "5",
                    "--connect-timeout",
                    "10",
                    "--max-time",
                    "45",
                    "--max-filesize",
                    &MAX_MIHOMO_GZ_BYTES.to_string(),
                    "-A",
                    "FerroOS-AppStore",
                    "--",
                    &url,
                ],
                &tmp_gz,
                MAX_MIHOMO_GZ_BYTES,
                timeout,
                "mihomo-release",
            ) {
                Ok(sz) if sz >= 1024 => {
                    let mut magic = [0u8; 2];
                    let is_gz = fs::File::open(&tmp_gz)
                        .and_then(|mut f| f.read_exact(&mut magic))
                        .is_ok()
                        && magic == [0x1f, 0x8b];
                    if !is_gz {
                        last_err = "下载内容不是有效的 gzip 压缩包".to_string();
                        continue;
                    }
                    let (actual_sha, _) = sha256_file(&tmp_gz)
                        .map_err(|e| format!("计算 Mihomo 校验和失败: {e}"))?;
                    if !sha256_hex_eq(&actual_sha, expected_sha) {
                        let _ = fs::remove_file(&tmp_gz);
                        last_err = format!(
                            "SHA-256 校验不匹配（{}），已拒绝安装未通过校验的二进制",
                            asset.name
                        );
                        continue;
                    }
                    downloaded = true;
                    break 'outer;
                }
                Ok(_) => {
                    last_err = "下载的 Mihomo 压缩包体积异常偏小".to_string();
                }
                Err(e) => {
                    last_err = e;
                }
            }
        }
    }
    if !downloaded {
        return Err(last_err);
    }

    let _ctl_guard = lock_proxy_ctl();
    if initially_missing && first_existing_path(None, bins).is_some() {
        // Another path (notably an offline upload) won while we were downloading.
        return Ok("已安装".into());
    }
    mihomo::install_file(&tmp_gz, None, mihomo::probe_version)
}

pub(super) fn proxy_engine_defaults(app: &str) -> (&'static str, &'static [&'static str], &'static [&'static str], u16, u16) {
    match app {
        "sing-box" => (
            "/etc/sing-box/config.json",
            &["/usr/bin/sing-box", "/usr/sbin/sing-box"],
            &["sing-box"],
            9090,
            7895,
        ),
        "xray-core" => (
            "/etc/xray/config.json",
            &["/usr/bin/xray", "/usr/sbin/xray", "/usr/bin/xray-core"],
            &["xray", "xray-core"],
            0,
            12345,
        ),
        _ => (
            "/etc/mihomo/config.yaml",
            &["/usr/bin/mihomo", "/usr/sbin/mihomo"],
            &["mihomo"],
            9090,
            7893,
        ),
    }
}

pub(super) fn load_proxy_meta(sysroot: Option<&Path>, app: &str) -> ProxyEngineMeta {
    let (_, _, _, def_webui, def_tproxy) = proxy_engine_defaults(app);
    let mut meta = ProxyEngineMeta {
        enabled: false,
        mode: "tproxy".to_string(),
        webui_port: def_webui,
        tproxy_port: def_tproxy,
        sub_url: String::new(),
        sub_updated_at: 0,
        npu_offload: true,
        direct_offload: false,
        direct_cidrs_v4: Vec::new(),
        direct_cidrs_v6: Vec::new(),
        fakeip4: None,
        fakeip6: None,
    };
    let path = resolve_path(sysroot, &format!("/etc/ferro/proxy-{app}.json"));
    let Ok(raw) = fs::read_to_string(&path) else {
        return meta;
    };
    let Some(root) = JsonParser::parse(&raw) else {
        return meta;
    };
    if let Some(b) = root.get("enabled").and_then(|v| v.as_bool_flex()) {
        meta.enabled = b;
    }
    if let Some(m) = root.get("mode").and_then(|v| v.as_str()) {
        if matches!(m, "tproxy" | "tun" | "mixed") {
            meta.mode = m.to_string();
        }
    }
    if let Some(p) = root.get("webui_port").and_then(|v| v.as_u64_flex()) {
        if p <= 65535 {
            meta.webui_port = p as u16;
        }
    }
    if let Some(p) = root.get("tproxy_port").and_then(|v| v.as_u64_flex()) {
        if (1..=65535).contains(&p) {
            meta.tproxy_port = p as u16;
        }
    }
    if let Some(u) = root.get("sub_url").and_then(|v| v.as_str()) {
        let trimmed = u.trim();
        if !trimmed.is_empty() && validate_sub_url(trimmed).is_ok() {
            meta.sub_url = trimmed.to_string();
        }
    }
    if let Some(ts) = root.get("sub_updated_at").and_then(|v| v.as_u64_flex()) {
        meta.sub_updated_at = ts;
    }
    if let Some(b) = root.get("npu_offload").and_then(|v| v.as_bool_flex()) {
        meta.npu_offload = b;
    }
    if let Some(b) = root.get("direct_offload").and_then(|v| v.as_bool_flex()) {
        meta.direct_offload = b;
    }
    if let Some(arr) = root.get("direct_cidrs_v4").and_then(|v| v.as_arr()) {
        meta.direct_cidrs_v4 = arr
            .iter()
            .filter_map(|v| v.as_str())
            .map(str::trim)
            .filter(|s| npu_tun::parse_cidr4(s).is_some_and(|x| x.3 >= 1))
            .map(str::to_string)
            .collect();
    }
    if let Some(arr) = root.get("direct_cidrs_v6").and_then(|v| v.as_arr()) {
        meta.direct_cidrs_v6 = arr
            .iter()
            .filter_map(|v| v.as_str())
            .map(str::trim)
            .filter(|s| npu_tun::parse_cidr6(s).is_some_and(|x| x.4 >= 1))
            .map(str::to_string)
            .collect();
    }
    if let Some(s) = root.get("fakeip4").and_then(|v| v.as_str()) {
        let t = s.trim();
        if npu_tun::parse_cidr4(t).is_some_and(|x| x.3 >= 1) {
            meta.fakeip4 = Some(t.to_string());
        }
    }
    if let Some(s) = root.get("fakeip6").and_then(|v| v.as_str()) {
        let t = s.trim();
        if npu_tun::parse_cidr6(t).is_some_and(|x| x.4 >= 1) {
            meta.fakeip6 = Some(t.to_string());
        }
    }
    meta
}

fn render_proxy_meta_json(meta: &ProxyEngineMeta) -> String {
    let mut w = JsonWriter::with_capacity(256 + meta.sub_url.len());
    w.begin_obj();
    w.kv_bool("enabled", meta.enabled);
    w.kv_str("mode", &meta.mode);
    w.kv_u64("webui_port", meta.webui_port as u64);
    w.kv_u64("tproxy_port", meta.tproxy_port as u64);
    w.kv_bool("npu_offload", meta.npu_offload);
    if meta.direct_offload || !meta.direct_cidrs_v4.is_empty() || !meta.direct_cidrs_v6.is_empty() {
        w.kv_bool("direct_offload", meta.direct_offload);
        if !meta.direct_cidrs_v4.is_empty() {
            w.key_arr("direct_cidrs_v4");
            for c in &meta.direct_cidrs_v4 {
                w.val_str(c);
            }
            w.end_arr();
        }
        if !meta.direct_cidrs_v6.is_empty() {
            w.key_arr("direct_cidrs_v6");
            for c in &meta.direct_cidrs_v6 {
                w.val_str(c);
            }
            w.end_arr();
        }
    }
    if let Some(ref f4) = meta.fakeip4 {
        w.kv_str("fakeip4", f4);
    }
    if let Some(ref f6) = meta.fakeip6 {
        w.kv_str("fakeip6", f6);
    }
    if !meta.sub_url.is_empty() {
        w.kv_str("sub_url", &meta.sub_url);
    }
    if meta.sub_updated_at > 0 {
        w.kv_u64("sub_updated_at", meta.sub_updated_at);
    }
    w.end_obj();
    w.into_string()
}

fn save_proxy_meta(sysroot: Option<&Path>, app: &str, meta: &ProxyEngineMeta) -> Result<(), String> {
    write_atomic_0600(
        &resolve_path(sysroot, &format!("/etc/ferro/proxy-{app}.json")),
        &render_proxy_meta_json(meta),
    )
}

/// Stage OpenWrt `/etc/config/<app>` UCI updates in-memory for atomic bundling inside `infra::tx`.
fn stage_proxy_uci_changes(
    sysroot: Option<&Path>,
    app: &str,
    cfg_path: &str,
    enable: bool,
) -> Vec<TxFileChange> {
    let en_val = if enable { "1" } else { "0" };
    let mut out = Vec::new();
    match app {
        "sing-box" => {
            let uci_path = resolve_path(sysroot, "/etc/config/sing-box");
            if enable || uci_path.exists() {
                let raw = fs::read_to_string(&uci_path).unwrap_or_default();
                let mut doc = UciDoc::parse(&raw);
                let mut updated = false;
                for sec in &mut doc.sections {
                    if sec.stype == "sing-box" {
                        sec.set_option("enabled", en_val);
                        sec.set_option("conffile", cfg_path);
                        updated = true;
                    }
                }
                if !updated {
                    let sec = doc.ensure_by_type_mut("sing-box", "main");
                    sec.set_option("enabled", en_val);
                    sec.set_option("conffile", cfg_path);
                }
                out.push(TxFileChange::uci(
                    "sing-box",
                    "/etc/config/sing-box",
                    doc.render(),
                    0o600,
                ));
            }
        }
        "xray-core" => {
            for pkg in ["xray", "xray-core"] {
                let abs = format!("/etc/config/{pkg}");
                let uci_path = resolve_path(sysroot, &abs);
                if uci_path.exists() {
                    let raw = fs::read_to_string(&uci_path).unwrap_or_default();
                    let mut doc = UciDoc::parse(&raw);
                    if let Some(sec) = doc.sections.first_mut() {
                        sec.set_option("enabled", en_val);
                        out.push(TxFileChange::uci(pkg, abs, doc.render(), 0o600));
                    }
                }
            }
        }
        "mihomo" => {
            let uci_path = resolve_path(sysroot, "/etc/config/mihomo");
            if uci_path.exists() {
                let raw = fs::read_to_string(&uci_path).unwrap_or_default();
                let mut doc = UciDoc::parse(&raw);
                if let Some(sec) = doc.sections.first_mut() {
                    sec.set_option("enabled", en_val);
                    out.push(TxFileChange::uci(
                        "mihomo",
                        "/etc/config/mihomo",
                        doc.render(),
                        0o600,
                    ));
                }
            }
        }
        _ => {}
    }
    out
}

#[derive(Clone, Debug, Default)]
struct TproxyDirectSet {
    /// Inclusive host-order IPv4 ranges.
    v4: Vec<(u32, u32)>,
    /// Inclusive IPv6 numeric ranges.
    v6: Vec<(u128, u128)>,
}

fn ipv6_range_bounds(r: &ZteNpuIp6Range) -> (u128, u128) {
    let start = ((u64::from_be(r.start_hi) as u128) << 64) | u64::from_be(r.start_lo) as u128;
    let end = ((u64::from_be(r.end_hi) as u128) << 64) | u64::from_be(r.end_lo) as u128;
    if start <= end {
        (start, end)
    } else {
        (end, start)
    }
}

fn ipv4_nft_range((start, end): (u32, u32)) -> String {
    let a = Ipv4Addr::from(start);
    let b = Ipv4Addr::from(end);
    if a == b {
        a.to_string()
    } else {
        format!("{a}-{b}")
    }
}

fn ipv6_nft_range((start, end): (u128, u128)) -> String {
    let a = Ipv6Addr::from(start);
    let b = Ipv6Addr::from(end);
    if a == b {
        a.to_string()
    } else {
        format!("{a}-{b}")
    }
}

fn merge_host_ranges_u32(mut ranges: Vec<(u32, u32)>) -> Vec<(u32, u32)> {
    for (start, end) in &mut ranges {
        if start > end {
            std::mem::swap(start, end);
        }
    }
    ranges.sort_unstable();
    let mut merged: Vec<(u32, u32)> = Vec::with_capacity(ranges.len());
    for (start, end) in ranges {
        if let Some(last) = merged.last_mut() {
            if start <= last.1.saturating_add(1) {
                last.1 = last.1.max(end);
                continue;
            }
        }
        merged.push((start, end));
    }
    merged
}

fn merge_host_ranges_u128(mut ranges: Vec<(u128, u128)>) -> Vec<(u128, u128)> {
    for (start, end) in &mut ranges {
        if start > end {
            std::mem::swap(start, end);
        }
    }
    ranges.sort_unstable();
    let mut merged: Vec<(u128, u128)> = Vec::with_capacity(ranges.len());
    for (start, end) in ranges {
        if let Some(last) = merged.last_mut() {
            if start <= last.1.saturating_add(1) {
                last.1 = last.1.max(end);
                continue;
            }
        }
        merged.push((start, end));
    }
    merged
}

impl TproxyDirectSet {
    fn from_meta(meta: &ProxyEngineMeta) -> Result<Self, String> {
        let (cn4_text, cn6_text) = npu_tun::read_cn_geoip_nft_texts()?;
        Self::from_sources(meta, &cn4_text, &cn6_text)
    }

    fn from_sources(
        meta: &ProxyEngineMeta,
        cn4_text: &str,
        cn6_text: &str,
    ) -> Result<Self, String> {
        let mut set = TproxyDirectSet::default();
        for r in npu_tun::parse_cn_v4_text(cn4_text) {
            set.v4.push((r.start_host, r.end_host));
        }
        for r in npu_tun::parse_cn_v6_text(cn6_text) {
            set.v6.push(ipv6_range_bounds(&r));
        }
        for raw in &meta.direct_cidrs_v4 {
            let (start, end, _, _) = npu_tun::parse_cidr4(raw)
                .filter(|x| x.3 >= 1)
                .ok_or_else(|| format!("invalid direct_cidrs_v4 entry: {raw}"))?;
            set.v4.push((start, end));
        }
        for raw in &meta.direct_cidrs_v6 {
            let (start, end, _, _, _) = npu_tun::parse_cidr6(raw)
                .filter(|x| x.4 >= 1)
                .ok_or_else(|| format!("invalid direct_cidrs_v6 entry: {raw}"))?;
            set.v6.push((start, end));
        }
        set.v4 = merge_host_ranges_u32(set.v4);
        set.v6 = merge_host_ranges_u128(set.v6);
        if set.v4.len() > TPROXY_DIRECT_MAX_TOTAL_ELEMENTS
            || set.v6.len() > TPROXY_DIRECT_MAX_TOTAL_ELEMENTS
        {
            return Err(format!(
                "tproxy direct set exceeds {TPROXY_DIRECT_MAX_TOTAL_ELEMENTS} elements"
            ));
        }
        Ok(set)
    }

    fn render_sets_and_rules(&self) -> (String, String) {
        let v4_elements = if self.v4.is_empty() {
            String::new()
        } else {
            let elems: Vec<String> = self.v4.iter().map(|r| ipv4_nft_range(*r)).collect();
            format!("        elements = {{\n            {}\n        }}\n", elems.join(",\n            "))
        };
        let v6_elements = if self.v6.is_empty() {
            String::new()
        } else {
            let elems: Vec<String> = self.v6.iter().map(|r| ipv6_nft_range(*r)).collect();
            format!("        elements = {{\n            {}\n        }}\n", elems.join(",\n            "))
        };
        let sets = format!(
            "    set direct_v4 {{\n\
        type ipv4_addr\n\
        flags interval\n\
        auto-merge\n\
{v4_elements}\
    }}\n\
    set direct_v6 {{\n\
        type ipv6_addr\n\
        flags interval\n\
        auto-merge\n\
{v6_elements}\
    }}\n"
        );
        // ProxyBypass plane [15:8] = 0x0200 (DIRECT); clear only that byte so
        // Multi-WAN low bits and VPN/flowtable bits are preserved.
        let rules = "        ip daddr @direct_v4 meta l4proto { tcp, udp } meta mark set meta mark & 0xffff00ff | 0x00000200 counter accept comment \"ferro:tproxy-direct-v4\"\n\
        ip6 daddr @direct_v6 meta l4proto { tcp, udp } meta mark set meta mark & 0xffff00ff | 0x00000200 counter accept comment \"ferro:tproxy-direct-v6\"\n"
            .to_string();
        (sets, rules)
    }
}

/// Render optional `table inet ferro_tproxy` nftables ruleset for transparent proxy engines
/// (`mode == "tproxy"`), matching IPv6 Fake-IP before `reserved_v6` bypass and skipping IPv6
/// TPROXY redirect when `enable_v6` is false. `direct` adds the opt-in L1-A DIRECT bypass
/// sets/rules before the TPROXY redirect.
fn render_tproxy_nft_with_direct(
    tproxy_port: u16,
    fwmark: u32,
    fakeip4: Option<&str>,
    fakeip6: Option<&str>,
    enable_v6: bool,
    direct: Option<&TproxyDirectSet>,
) -> String {
    let f4 = fakeip4
        .filter(|s| npu_tun::parse_cidr4(s).is_some_and(|x| x.3 >= 1))
        .unwrap_or(TPROXY_DEFAULT_FAKEIP4);
    let f6 = fakeip6
        .filter(|s| npu_tun::parse_cidr6(s).is_some_and(|x| x.4 >= 1))
        .unwrap_or("fc00::/18");
    let mark_byte = fwmark & 0xff;
    let mark_rmw = format!("meta mark set meta mark & 0xffffff00 | 0x{mark_byte:x}");
    let v4_fakeip_rule = if direct.is_some() {
        format!(
            "        ip daddr {f4} meta l4proto {{ tcp, udp }} tproxy ip to :{tproxy_port} {mark_rmw} accept\n"
        )
    } else {
        String::new()
    };
    let v6_fakeip_rule = if enable_v6 {
        format!(
            "        ip6 daddr {f6} meta l4proto {{ tcp, udp }} tproxy ip6 to :{tproxy_port} {mark_rmw} accept\n"
        )
    } else {
        String::new()
    };
    let v6_tproxy_rule = if enable_v6 {
        format!(
            "        meta nfproto ipv6 meta l4proto {{ tcp, udp }} tproxy ip6 to :{tproxy_port} {mark_rmw} accept\n"
        )
    } else {
        String::new()
    };
    let (direct_sets, direct_rules) = match direct {
        Some(set) => set.render_sets_and_rules(),
        None => (String::new(), String::new()),
    };
    format!(
        "table inet ferro_tproxy\n\
delete table inet ferro_tproxy\n\
table inet ferro_tproxy {{\n\
    set reserved_v4 {{\n\
        type ipv4_addr\n\
        flags interval\n\
        elements = {{\n\
            0.0.0.0/8, 10.0.0.0/8, 100.64.0.0/10, 127.0.0.0/8,\n\
            169.254.0.0/16, 172.16.0.0/12, 192.168.0.0/16, 224.0.0.0/4, 240.0.0.0/4\n\
        }}\n\
    }}\n\
    set reserved_v6 {{\n\
        type ipv6_addr\n\
        flags interval\n\
        elements = {{ ::/128, ::1/128, fc00::/7, fe80::/10, ff00::/8 }}\n\
    }}\n\
{direct_sets}\
    chain prerouting {{\n\
        type filter hook prerouting priority mangle; policy accept;\n\
        iifname != \"br-lan\" return\n\
        meta mark 0xff return\n\
        ip daddr @reserved_v4 return\n\
{v4_fakeip_rule}\
{v6_fakeip_rule}\
        ip6 daddr @reserved_v6 return\n\
{direct_rules}\
        meta nfproto ipv4 meta l4proto {{ tcp, udp }} tproxy ip to :{tproxy_port} {mark_rmw} accept\n\
{v6_tproxy_rule}\
    }}\n\
}}\n"
    )
}

/// Backwards-compatible renderer used by existing tests/boot paths (no DIRECT bypass).
fn render_tproxy_nft_ex(
    tproxy_port: u16,
    fwmark: u32,
    fakeip6: Option<&str>,
    enable_v6: bool,
) -> String {
    render_tproxy_nft_with_direct(tproxy_port, fwmark, None, fakeip6, enable_v6, None)
}

fn parse_direct_cidr_array(
    root: &JVal,
    key: &str,
    ipv6: bool,
) -> Result<Vec<String>, String> {
    let Some(arr) = root.get(key).and_then(|v| v.as_arr()) else {
        return Err(format!("{key} must be an array of CIDR strings"));
    };
    if arr.len() > TPROXY_DIRECT_MAX_CUSTOM_CIDRS {
        return Err(format!(
            "{key} has too many entries (max {TPROXY_DIRECT_MAX_CUSTOM_CIDRS})"
        ));
    }
    let mut out = Vec::with_capacity(arr.len());
    for (idx, item) in arr.iter().enumerate() {
        let Some(raw) = item.as_str() else {
            return Err(format!("{key}[{idx}] must be a CIDR string"));
        };
        let text = raw.trim();
        if text.is_empty() {
            continue;
        }
        let valid = if ipv6 {
            npu_tun::parse_cidr6(text).is_some_and(|x| x.4 >= 1)
        } else {
            npu_tun::parse_cidr4(text).is_some_and(|x| x.3 >= 1)
        };
        if !valid {
            return Err(format!(
                "{key}[{idx}] must be an {} CIDR with prefix length >= 1",
                if ipv6 { "IPv6" } else { "IPv4" }
            ));
        }
        out.push(text.to_string());
    }
    Ok(out)
}

/// Render optional `table inet ferro_tproxy` nftables ruleset for transparent proxy engines
/// (`mode == "tproxy"`), bypassing reserved LAN/CGNAT subnets and `0xff` self-mark to prevent loops.
pub fn render_tproxy_nft(tproxy_port: u16, fwmark: u32) -> String {
    render_tproxy_nft_ex(tproxy_port, fwmark, None, true)
}

pub(super) fn ensure_proxy_config_nonempty(sysroot: Option<&Path>, app: &str) -> Result<(), String> {
    let (cfg_path, _, _, _, _) = proxy_engine_defaults(app);
    let full = resolve_path(sysroot, cfg_path);
    let content = fs::read_to_string(&full).map_err(|_| {
        format!("配置文件 {cfg_path} 不存在，请先填写有效配置再启动 {app}（已阻止透明代理黑洞）")
    })?;
    if content.trim().is_empty() {
        return Err(format!(
            "配置文件 {cfg_path} 为空，请先填写有效配置再启动 {app}（已阻止透明代理黑洞）"
        ));
    }
    if matches!(app, "sing-box" | "xray-core")
        && !matches!(JsonParser::parse(&content), Some(JVal::Obj(_)))
    {
        return Err(format!(
            "配置文件 {cfg_path} 不是合法 JSON 对象，已阻止启动 {app}"
        ));
    }
    Ok(())
}

/// Sync OpenWrt UCI `enabled` (and `conffile` for sing-box) so `/etc/init.d/sing-box start`
/// does not silently exit 0 without spawning the daemon!
pub(super) fn ensure_proxy_uci_enabled(
    sysroot: Option<&Path>,
    app: &str,
    cfg_path: &str,
    enable: bool,
) -> Result<(), String> {
    let en_val = if enable { "1" } else { "0" };
    match app {
        "sing-box" => {
            let uci_path = resolve_path(sysroot, "/etc/config/sing-box");
            let raw = fs::read_to_string(&uci_path).unwrap_or_default();
            let mut doc = UciDoc::parse(&raw);
            let mut updated = false;
            for sec in &mut doc.sections {
                if sec.stype == "sing-box" {
                    sec.set_option("enabled", en_val);
                    sec.set_option("conffile", cfg_path);
                    updated = true;
                }
            }
            if !updated {
                let sec = doc.ensure_by_type_mut("sing-box", "main");
                sec.set_option("enabled", en_val);
                sec.set_option("conffile", cfg_path);
            }
            write_atomic_0600(&uci_path, &doc.render())?;
            if sysroot.is_none() {
                let _ = run_clean_status_timeout("uci", &["commit", "sing-box"], 3_000);
            }
        }
        "xray-core" => {
            for pkg in ["xray", "xray-core"] {
                let uci_path = resolve_path(sysroot, &format!("/etc/config/{pkg}"));
                if uci_path.exists() {
                    let raw = fs::read_to_string(&uci_path).unwrap_or_default();
                    let mut doc = UciDoc::parse(&raw);
                    if let Some(sec) = doc.sections.first_mut() {
                        sec.set_option("enabled", en_val);
                        let _ = write_atomic_0600(&uci_path, &doc.render());
                        if sysroot.is_none() {
                            let _ = run_clean_status_timeout("uci", &["commit", pkg], 3_000);
                        }
                    }
                }
            }
        }
        "mihomo" => {
            let uci_path = resolve_path(sysroot, "/etc/config/mihomo");
            if uci_path.exists() {
                let raw = fs::read_to_string(&uci_path).unwrap_or_default();
                let mut doc = UciDoc::parse(&raw);
                if let Some(sec) = doc.sections.first_mut() {
                    sec.set_option("enabled", en_val);
                    let _ = write_atomic_0600(&uci_path, &doc.render());
                    if sysroot.is_none() {
                        let _ = run_clean_status_timeout("uci", &["commit", "mihomo"], 3_000);
                    }
                }
            }
        }
        _ => {}
    }
    Ok(())
}

/// Return other proxy cores (`!= exclude_app`) that are currently alive AND configured in `tproxy` mode.
pub(super) fn other_active_tproxy_cores(sysroot: Option<&Path>, exclude_app: &str) -> Vec<&'static str> {
    let proc_root = resolve_path(sysroot, "/proc");
    let mut active = Vec::new();
    for core in PROXY_ENGINES {
        if core == exclude_app {
            continue;
        }
        let (_, _, procs, _, _) = proxy_engine_defaults(core);
        let running = scan_proc_for_names(&proc_root, procs).is_some();
        if running && load_proxy_meta(sysroot, core).mode == "tproxy" {
            active.push(core);
        }
    }
    active
}

/// Tear down `inet ferro_tproxy` ONLY when no other proxy core is actively using `tproxy`.
pub(super) fn should_teardown_tproxy(sysroot: Option<&Path>, exclude_app: &str) -> bool {
    other_active_tproxy_cores(sysroot, exclude_app).is_empty()
}

fn apply_tproxy_hooks_live(
    enable: bool,
    tproxy_port: u16,
    fakeip6: Option<&str>,
    owner: Option<&str>,
    direct_meta: Option<&ProxyEngineMeta>,
) -> Result<(), String> {
    if !enable {
        let _ = run_clean_status_timeout(
            "nft",
            &["delete", "table", "inet", "ferro_tproxy"],
            5_000,
        );
        for mark_spec in ["0x1/0xff", "0x1"] {
            let _ = run_clean_status_timeout(
                "ip",
                &["rule", "del", "fwmark", mark_spec, "lookup", "100"],
                5_000,
            );
            let _ = run_clean_status_timeout(
                "ip",
                &["-6", "rule", "del", "fwmark", mark_spec, "lookup", "100"],
                5_000,
            );
        }
        let _ = fs::remove_file(TPROXY_OWNER_FILE);
        return Ok(());
    }
    // Prepare the opt-in DIRECT set before touching ip rules / nft, so a bad
    // configuration or oversized CN list leaves the previously working TPROXY
    // table untouched.
    let direct_set = match direct_meta {
        Some(meta) if meta.direct_offload => Some(TproxyDirectSet::from_meta(meta)?),
        _ => None,
    };
    let direct_fakeip4 = direct_meta.and_then(|meta| meta.fakeip4.as_deref());
    for mark_spec in ["0x1/0xff", "0x1"] {
        let _ = run_clean_status_timeout(
            "ip",
            &["rule", "del", "fwmark", mark_spec, "lookup", "100"],
            5_000,
        );
    }
    run_clean_status_timeout(
        "ip",
        &["rule", "add", "fwmark", "0x1/0xff", "lookup", "100"],
        5_000,
    )?;
    if let Err(e) = run_clean_status_timeout(
        "ip",
        &["route", "replace", "local", "0.0.0.0/0", "dev", "lo", "table", "100"],
        5_000,
    ) {
        let _ = apply_tproxy_hooks_live(false, tproxy_port, None, None, None);
        return Err(e);
    }
    for mark_spec in ["0x1/0xff", "0x1"] {
        let _ = run_clean_status_timeout(
            "ip",
            &["-6", "rule", "del", "fwmark", mark_spec, "lookup", "100"],
            5_000,
        );
    }
    let v6_ok = match run_clean_status_timeout(
        "ip",
        &["-6", "rule", "add", "fwmark", "0x1/0xff", "lookup", "100"],
        5_000,
    ) {
        Ok(()) => {
            if run_clean_status_timeout(
                "ip",
                &["-6", "route", "replace", "local", "::/0", "dev", "lo", "table", "100"],
                5_000,
            )
            .is_ok()
            {
                true
            } else {
                let _ = run_clean_status_timeout(
                    "ip",
                    &["-6", "rule", "del", "fwmark", "0x1/0xff", "lookup", "100"],
                    5_000,
                );
                false
            }
        }
        Err(_) => false,
    };
    let script = render_tproxy_nft_with_direct(
        tproxy_port,
        1,
        direct_fakeip4,
        fakeip6,
        v6_ok,
        direct_set.as_ref(),
    );
    if let Err(e) = run_nft_stdin(&script) {
        let _ = apply_tproxy_hooks_live(false, tproxy_port, None, None, None);
        return Err(e);
    }
    if let Some(own) = owner {
        let _ = write_atomic_0600(Path::new(TPROXY_OWNER_FILE), &format!("{own}\n"));
    }
    Ok(())
}

fn proxy_init_script(app: &str) -> Option<&'static str> {
    let init_candidates: &[&str] = match app {
        "sing-box" => &["/etc/init.d/sing-box"],
        "xray-core" => &["/etc/init.d/xray", "/etc/init.d/xray-core"],
        _ => &["/etc/init.d/mihomo"],
    };
    init_candidates.iter().find(|p| Path::new(p).exists()).copied()
}

fn stop_single_proxy_process_live(app: &str) {
    let (cfg_path, _, proc_names, _, _) = proxy_engine_defaults(app);
    let _ = ensure_proxy_uci_enabled(None, app, cfg_path, false);
    if let Some(init) = proxy_init_script(app) {
        let _ = run_clean_status_timeout(init, &["stop"], 8_000);
        let _ = run_clean_status_timeout(init, &["disable"], 5_000);
    }
    let pid_path = format!("/var/run/ferro-{app}.pid");
    stop_by_pidfile_or_proc(&pid_path, proc_names);
}

fn verify_proxy_started_and_stable(proc_names: &[&str]) -> bool {
    let deadline = Instant::now() + Duration::from_millis(1000);
    let mut saw_pid = false;
    while Instant::now() < deadline {
        if scan_proc_for_names(Path::new("/proc"), proc_names).is_some() {
            saw_pid = true;
            break;
        }
        thread::sleep(Duration::from_millis(100));
    }
    if !saw_pid {
        return false;
    }
    // Brief stability check to catch immediate crash on malformed config before mounting TPROXY.
    thread::sleep(Duration::from_millis(300));
    scan_proc_for_names(Path::new("/proc"), proc_names).is_some()
}

fn spawn_proxy_detached_logged(
    app: &str,
    bin: &str,
    args: &[&str],
    log_path: &str,
    pid_path: &str,
) -> Result<u32, String> {
    if let Ok(meta) = fs::metadata(log_path) {
        if meta.len() > 256 * 1024 {
            let _ = fs::write(log_path, "");
        }
    }
    let log_file = OpenOptions::new()
        .create(true)
        .append(true)
        .open(log_path)
        .map_err(|e| format!("failed opening log file {log_path}: {e}"))?;
    let log_err = log_file
        .try_clone()
        .map_err(|e| format!("failed cloning log handle: {e}"))?;
    let mut cmd = Command::new(bin);
    cmd.args(args)
        .env_remove("LD_PRELOAD")
        .stdin(Stdio::null())
        .stdout(Stdio::from(log_file))
        .stderr(Stdio::from(log_err));
    if matches!(app, "mihomo" | "sing-box") {
        cmd.env("QUIC_GO_DISABLE_GSO", "1");
    }
    if matches!(app, "mihomo" | "sing-box" | "xray-core") {
        let meminfo = fs::read_to_string("/proc/meminfo").unwrap_or_default();
        let limit_mib = compute_go_mem_limit_mib(&meminfo);
        cmd.env("GOMEMLIMIT", format!("{limit_mib}MiB"));
    }
    unsafe {
        cmd.pre_exec(|| {
            setsid_current();
            Ok(())
        });
    }
    let mut child = cmd
        .spawn()
        .map_err(|e| format!("failed launching {bin}: {e}"))?;
    let pid = child.id();
    let _ = write_atomic_0600(Path::new(pid_path), &format!("{pid}\n"));
    let _ = thread::Builder::new()
        .name("ferro-app-reap".to_string())
        .stack_size(128 * 1024)
        .spawn(move || {
            let _ = child.wait();
        });
    Ok(pid)
}

fn is_engine_preferred_tun_name(app: &str, name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    match app {
        "mihomo" => name == "Meta" || lower.starts_with("mihomo") || lower.starts_with("clash"),
        "sing-box" => lower.starts_with("sing-box") || lower.starts_with("singbox"),
        "xray-core" => lower.starts_with("xray"),
        _ => false,
    }
}

fn unique_tun_match<'a>(
    candidates: &'a [zwrt_netd::turbo::TunInterfaceInfo],
    pred: impl Fn(&zwrt_netd::turbo::TunInterfaceInfo) -> bool,
) -> Option<&'a str> {
    let mut iter = candidates.iter().filter(|t| pred(t));
    let first = iter.next()?;
    iter.next().is_none().then_some(first.name.as_str())
}

/// Select a confirmed proxy-owned TUN device on fresh start, requiring an unambiguous match
/// and never matching VPN interfaces or unrelated pre-existing generic `tun*` devices.
fn select_proxy_tun_dev<'a>(
    candidates: &'a [zwrt_netd::turbo::TunInterfaceInfo],
    pre_existing: &[String],
    app: &str,
) -> Option<&'a str> {
    let eligible = |t: &zwrt_netd::turbo::TunInterfaceInfo| {
        t.xdp_fastpath_eligible && npu_tun::is_allowed_proxy_tun_name(&t.name)
    };
    let is_new = |t: &zwrt_netd::turbo::TunInterfaceInfo| !pre_existing.iter().any(|p| p == &t.name);
    unique_tun_match(candidates, |t| {
        eligible(t) && is_new(t) && is_engine_preferred_tun_name(app, &t.name)
    })
    .or_else(|| unique_tun_match(candidates, |t| eligible(t) && is_new(t)))
    .or_else(|| {
        unique_tun_match(candidates, |t| {
            eligible(t) && is_engine_preferred_tun_name(app, &t.name)
        })
    })
}

/// Select the bound TUN interface during reconcile/refresh or cold-boot recovery.
/// - When `recorded_tun` is present, ONLY that exact device is accepted.
/// - When absent (fresh boot tmpfs where `/var/run/ferro/npu_tun.owner` does not exist yet,
///   or post-IPsec reconcile), prefer an unambiguous engine-named TUN (`Meta`/`mihomo*`/
///   `sing-box*`/`xray*`); if none matches, accept ONLY a single unambiguous eligible generic
///   `tun*`/`utun*` device (VPN interfaces `xfrm*`/`wg*`/`tailscale*`/`zt*` are strictly excluded
///   by `is_allowed_proxy_tun_name`, and multiple ambiguous devices return `None`).
fn select_existing_proxy_tun_dev<'a>(
    candidates: &'a [zwrt_netd::turbo::TunInterfaceInfo],
    app: &str,
    recorded_tun: Option<&str>,
) -> Option<&'a str> {
    let eligible = |t: &zwrt_netd::turbo::TunInterfaceInfo| {
        t.xdp_fastpath_eligible && npu_tun::is_allowed_proxy_tun_name(&t.name)
    };
    if let Some(bound) = recorded_tun {
        return candidates
            .iter()
            .find(|t| eligible(t) && t.name == bound)
            .map(|t| t.name.as_str());
    }
    unique_tun_match(candidates, |t| {
        eligible(t) && is_engine_preferred_tun_name(app, &t.name)
    })
    .or_else(|| unique_tun_match(candidates, eligible))
}

fn poll_tun_with_backoff<F>(
    backoff_ms: &[u64],
    mut discover: impl FnMut() -> Vec<zwrt_netd::turbo::TunInterfaceInfo>,
    mut select: F,
) -> Option<String>
where
    F: FnMut(&[zwrt_netd::turbo::TunInterfaceInfo]) -> Option<String>,
{
    let tuns = discover();
    if let Some(dev) = select(&tuns) {
        return Some(dev);
    }
    for &delay_ms in backoff_ms {
        if delay_ms > 0 {
            thread::sleep(Duration::from_millis(delay_ms));
        }
        let tuns = discover();
        if let Some(dev) = select(&tuns) {
            return Some(dev);
        }
    }
    None
}

fn poll_proxy_tun_dev(pre_existing: &[String], app: &str) -> Option<String> {
    poll_tun_with_backoff(
        TUN_POLL_BACKOFF_MS,
        zwrt_netd::turbo::discover_tun_interfaces,
        |tuns| select_proxy_tun_dev(tuns, pre_existing, app).map(str::to_string),
    )
}

fn poll_existing_proxy_tun_dev(app: &str, recorded_tun: Option<&str>) -> Option<String> {
    poll_tun_with_backoff(
        TUN_POLL_BACKOFF_MS,
        zwrt_netd::turbo::discover_tun_interfaces,
        |tuns| select_existing_proxy_tun_dev(tuns, app, recorded_tun).map(str::to_string),
    )
}

/// Zero-fork IPv4 (`/proc/net/route`) OR IPv6 (`/proc/net/ipv6_route`) default route check.
pub(super) fn has_default_route(sysroot: Option<&Path>) -> bool {
    let v4_path = resolve_path(sysroot, "/proc/net/route");
    let v6_path = resolve_path(sysroot, "/proc/net/ipv6_route");
    let mut saw_proc = false;
    if let Ok(raw) = fs::read_to_string(&v4_path) {
        saw_proc = true;
        for line in raw.lines().skip(1) {
            let cols: Vec<&str> = line.split_ascii_whitespace().collect();
            if cols.len() >= 8
                && cols[0] != "lo"
                && cols[1] == "00000000"
                && cols[7] == "00000000"
                && u32::from_str_radix(cols[3], 16).is_ok_and(|flags| (flags & 0x1) != 0)
            {
                return true;
            }
        }
    }
    if let Ok(raw) = fs::read_to_string(&v6_path) {
        saw_proc = true;
        for line in raw.lines() {
            let cols: Vec<&str> = line.split_ascii_whitespace().collect();
            if cols.len() >= 10
                && cols[9] != "lo"
                && cols[0] == "00000000000000000000000000000000"
                && cols[1] == "00"
                && u32::from_str_radix(cols[8], 16)
                    .is_ok_and(|flags| (flags & 0x1) != 0 && (flags & 0x0020_0000) == 0)
            {
                return true;
            }
        }
    }
    if saw_proc || sysroot.is_some() {
        return false;
    }
    run_capture_clean("ip", &["route", "show", "default"]).is_some_and(|s| !s.trim().is_empty())
        || run_capture_clean("ip", &["-6", "route", "show", "default"])
            .is_some_and(|s| !s.trim().is_empty())
}

fn is_dns_reachable_for_mihomo(ota_cfg: &OtaConfig) -> bool {
    let mut hosts = Vec::new();
    for url in mihomo_candidates(ota_cfg, MIHOMO_API_LATEST) {
        let host = extract_sub_url_host(&url);
        let clean = host.trim_start_matches('[').trim_end_matches(']');
        if !clean.is_empty() && !hosts.iter().any(|h| h == clean) {
            hosts.push(clean.to_string());
        }
    }
    if hosts.is_empty() {
        hosts.push("api.github.com".to_string());
    }
    hosts.iter().any(|host| {
        (host.as_str(), 443u16)
            .to_socket_addrs()
            .ok()
            .is_some_and(|mut it| it.next().is_some())
    })
}

fn parse_ubus_service_running(json_str: &str, service_name: &str) -> bool {
    let Some(root) = JsonParser::parse(json_str) else {
        return false;
    };
    let Some(svc) = root.get(service_name) else {
        return false;
    };
    let Some(instances) = svc.get("instances").and_then(|v| v.as_obj()) else {
        return false;
    };
    instances.iter().any(|(_, inst)| {
        inst.get("running")
            .and_then(|v| v.as_bool_flex())
            .unwrap_or(false)
            || inst
                .get("pid")
                .and_then(|v| v.as_u64_flex())
                .is_some_and(|pid| pid > 0)
    })
}

fn is_procd_service_active(service_name: &str) -> bool {
    if service_name.is_empty()
        || !service_name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
    {
        return false;
    }
    let query = format!(r#"{{"name":"{service_name}"}}"#);
    run_capture_clean("ubus", &["call", "service", "list", &query])
        .is_some_and(|out| parse_ubus_service_running(&out, service_name))
}

fn append_proxy_boot_log(app: &str, line: &str) {
    let path = format!("/tmp/ferro-proxy-{app}.log");
    if let Ok(mut f) = OpenOptions::new().create(true).append(true).open(&path) {
        let _ = writeln!(f, "[ferro-boot-reconcile] {line}");
    }
}

fn can_disarm_npu_owner(current_owner: Option<&str>, app: &str) -> bool {
    current_owner == Some(app)
}

fn disarm_if_npu_owner(app: &str) -> Option<String> {
    let owner = npu_tun::read_npu_tun_owner(None);
    if !can_disarm_npu_owner(owner.as_deref(), app) {
        return None;
    }
    match npu_tun::disarm_npu_tun_offload() {
        Ok(()) => {
            npu_tun::clear_npu_tun_owner(None);
            None
        }
        Err(e) => Some(format!("NPU TUN 卸载撤销失败：{e}")),
    }
}

fn mark_restore_npu_offload_rearmed(sysroot: Option<&Path>) {
    let root = sysroot.unwrap_or_else(|| Path::new("/"));
    if !ferro_pkg_restore::state::persistent_state_path(root).is_file() {
        return;
    }
    let Ok(_guard) =
        ferro_common::flock::FileLock::lock(&ferro_pkg_restore::state::state_lock_path(root))
    else {
        return;
    };
    let Ok(Some(mut st)) = ferro_pkg_restore::state::load_persistent_state(root) else {
        return;
    };
    if !st.npu_offload_rearmed {
        st.npu_offload_rearmed = true;
        st.updated_at = ferro_pkg_restore::state::now_unix_secs();
        let _ = ferro_pkg_restore::state::persist_state_unlocked(root, &st);
    }
}

fn activate_and_record_npu_offload(
    app: &str,
    mode: &str,
    dev: &str,
    fakeip4: Option<&str>,
    fakeip6: Option<&str>,
    bypass_ports: &[u16],
    direct_cidrs_v4: &[String],
    direct_cidrs_v6: &[String],
) -> Result<npu_tun::NpuArmOutcome, String> {
    let outcome = npu_tun::arm_npu_tun_offload(
        mode,
        Some(dev),
        fakeip4,
        fakeip6,
        bypass_ports,
        direct_cidrs_v4,
        direct_cidrs_v6,
    )?;
    if !outcome.active {
        return match npu_tun::disarm_npu_tun_offload() {
            Ok(()) => Err(format!("NPU TUN 卸载未激活（{dev}），已保持软件转发")),
            Err(de) => Err(format!("NPU TUN 卸载未激活（{dev}），且回滚失败：{de}")),
        };
    }
    if let Err(we) = npu_tun::write_npu_tun_owner(None, app, Some(dev)) {
        return match npu_tun::disarm_npu_tun_offload() {
            Ok(()) => Err(format!("NPU 归属记录写入失败，已回滚至软件转发：{we}")),
            Err(de) => Err(format!("NPU 归属记录写入失败（{we}），且回滚失败：{de}")),
        };
    }
    mark_restore_npu_offload_rearmed(None);
    Ok(outcome)
}

/// Run a closure while holding `PROXY_CTL_LOCK` (in-process mutex + cross-process
/// `FERRO_PROXY_CTL_LOCK`) so IPsec GW and proxy transitions serialize cleanly.
/// Callers holding `IPSEC_GW_LOCK` must preserve strict lock order: `IPSEC_GW_LOCK → PROXY_CTL_LOCK`.
pub(crate) fn with_proxy_ctl_lock<T>(f: impl FnOnce() -> T) -> T {
    let _ctl_guard = lock_proxy_ctl();
    f()
}

/// Sysroot-aware variant of [`with_proxy_ctl_lock`] for deterministic cross-process flock tests.
pub(crate) fn with_proxy_ctl_lock_under<T>(sysroot: Option<&Path>, f: impl FnOnce() -> T) -> T {
    let _ctl_guard = super::shared::lock_proxy_ctl_under(sysroot);
    f()
}

/// Disarm any active proxy NPU TUN offload (caller must already hold `PROXY_CTL_LOCK`).
/// Preserves the owner file when disarm fails so subsequent recovery remains possible.
pub(crate) fn disarm_active_proxy_npu_locked() -> Result<(), String> {
    npu_tun::disarm_npu_tun_offload()?;
    npu_tun::clear_npu_tun_owner(None);
    Ok(())
}

fn choose_reconcile_proxy_owner(sysroot: Option<&Path>) -> Option<(&'static str, ProxyEngineMeta)> {
    if npu_tun::is_ipsec_gw_enabled(sysroot) {
        return None;
    }
    let proc_root = resolve_path(sysroot, "/proc");
    let eligible = |core: &'static str| -> Option<ProxyEngineMeta> {
        let (_, _, procs, _, _) = proxy_engine_defaults(core);
        if scan_proc_for_names(&proc_root, procs).is_none() {
            return None;
        }
        let meta = load_proxy_meta(sysroot, core);
        (meta.npu_offload && matches!(meta.mode.as_str(), "tun" | "mixed")).then_some(meta)
    };
    if let Some((owner, _)) = npu_tun::read_npu_tun_binding(sysroot) {
        if let Some(&core) = PROXY_ENGINES.iter().find(|&&c| c == owner) {
            if let Some(meta) = eligible(core) {
                return Some((core, meta));
            }
        }
        return None;
    }
    for &core in &PROXY_ENGINES {
        if let Some(meta) = eligible(core) {
            return Some((core, meta));
        }
    }
    None
}

/// Re-arm an eligible running proxy's NPU TUN offload after IPsec GW shuts down
/// (caller must already hold `PROXY_CTL_LOCK`).
pub(crate) fn reconcile_proxy_npu_offload_locked() -> Result<(), String> {
    if npu_tun::is_ipsec_gw_enabled(None) {
        return Ok(());
    }
    let binding = npu_tun::read_npu_tun_binding(None);
    let Some((app, meta)) = choose_reconcile_proxy_owner(None) else {
        return Ok(());
    };
    let recorded_tun = binding
        .as_ref()
        .filter(|(owner, _)| owner == app)
        .and_then(|(_, dev)| dev.as_deref());
    let tuns = zwrt_netd::turbo::discover_tun_interfaces();
    let Some(dev) = select_existing_proxy_tun_dev(&tuns, app, recorded_tun) else {
        return Ok(());
    };
    activate_and_record_npu_offload(
        app,
        &meta.mode,
        dev,
        meta.fakeip4.as_deref(),
        meta.fakeip6.as_deref(),
        &[],
        if meta.direct_offload { &meta.direct_cidrs_v4 } else { &[] },
        if meta.direct_offload { &meta.direct_cidrs_v6 } else { &[] },
    )?;
    npu_tun::apply_proxy_sys_tuning(Some(dev));
    Ok(())
}

/// Refresh CN bypass ranges for the currently active proxy NPU offload owner after rule updates
/// (caller must already hold `PROXY_CTL_LOCK`). Preserves owner state on any failure.
pub(crate) fn refresh_proxy_npu_cn_ranges_locked() -> Result<(), String> {
    if npu_tun::is_ipsec_gw_enabled(None) {
        return Ok(());
    }
    let Some((owner, recorded_tun)) = npu_tun::read_npu_tun_binding(None) else {
        return Ok(());
    };
    let Some(&app) = PROXY_ENGINES.iter().find(|&&c| c == owner) else {
        return Ok(());
    };
    let (_, _, procs, _, _) = proxy_engine_defaults(app);
    if scan_proc_for_names(Path::new("/proc"), procs).is_none() {
        return Ok(());
    }
    let meta = load_proxy_meta(None, app);
    if !meta.npu_offload || !matches!(meta.mode.as_str(), "tun" | "mixed") {
        return Ok(());
    }
    let tuns = zwrt_netd::turbo::discover_tun_interfaces();
    let Some(dev) = select_existing_proxy_tun_dev(&tuns, app, recorded_tun.as_deref()) else {
        return Err(format!("NPU 归属接口已不存在或无法唯一确认（{app}），保持当前状态未刷新"));
    };
    activate_and_record_npu_offload(
        app,
        &meta.mode,
        dev,
        meta.fakeip4.as_deref(),
        meta.fakeip6.as_deref(),
        &[],
        if meta.direct_offload { &meta.direct_cidrs_v4 } else { &[] },
        if meta.direct_offload { &meta.direct_cidrs_v6 } else { &[] },
    )?;
    Ok(())
}

fn collect_boot_restore_cores(sysroot: Option<&Path>) -> Vec<(&'static str, ProxyEngineMeta)> {
    let mut out = Vec::new();
    for core in PROXY_ENGINES {
        let meta = load_proxy_meta(sysroot, core);
        if !meta.enabled {
            continue;
        }
        let (_, bins, _, _, _) = proxy_engine_defaults(core);
        if first_existing_path(sysroot, bins).is_some() {
            out.push((core, meta));
        }
    }
    out
}

/// Returns `true` when Mihomo's persisted metadata/config exists after an upgrade from an
/// older release (e.g. v5.0.4) whose sysupgrade did not carry `/usr/bin/mihomo`, so a
/// one-shot non-blocking boot recovery should pull the binary without touching saved configs.
pub(super) fn needs_mihomo_boot_recovery(sysroot: Option<&Path>) -> bool {
    let (cfg_path, bins, _, _, _) = proxy_engine_defaults("mihomo");
    if first_existing_path(sysroot, bins).is_some() {
        return false;
    }
    let meta_path = resolve_path(sysroot, "/etc/ferro/proxy-mihomo.json");
    if !meta_path.exists() {
        return false;
    }
    let meta = load_proxy_meta(sysroot, "mihomo");
    let has_cfg = fs::read_to_string(resolve_path(sysroot, cfg_path))
        .map(|s| !s.trim().is_empty())
        .unwrap_or(false);
    meta.enabled || has_cfg
}

fn append_mihomo_recovery_log(line: &str) {
    if let Ok(mut f) = OpenOptions::new()
        .create(true)
        .append(true)
        .open("/tmp/ferro-proxy-mihomo.log")
    {
        let _ = writeln!(f, "[ferro-boot-recover] {line}");
    }
}

fn spawn_mihomo_boot_recovery() {
    if MIHOMO_BOOT_RECOVERY_STARTED.swap(true, Ordering::AcqRel) {
        return;
    }
    let spawned = thread::Builder::new()
        .name("ferro-mihomo-recover".to_string())
        .stack_size(256 * 1024)
        .spawn(|| {
            struct ResetRecoveryFlag;
            impl Drop for ResetRecoveryFlag {
                fn drop(&mut self) {
                    MIHOMO_BOOT_RECOVERY_STARTED.store(false, Ordering::Release);
                }
            }
            let _reset_on_exit = ResetRecoveryFlag;

            let (_, bins, procs, _, _) = proxy_engine_defaults("mihomo");
            append_mihomo_recovery_log(
                "检测到已保留的 Mihomo 配置但缺少 /usr/bin/mihomo，正在等待 IPv4/IPv6 路由与 DNS 就绪后自动拉回内核…",
            );
            let ota_cfg = OtaConfig::load(None);
            for _ in 0..30 {
                if first_existing_path(None, bins).is_some() {
                    break;
                }
                if has_default_route(None) && is_dns_reachable_for_mihomo(&ota_cfg) {
                    break;
                }
                thread::sleep(Duration::from_secs(3));
            }

            let mut installed_ok = first_existing_path(None, bins).is_some();
            if !installed_ok {
                for attempt in 1..=2 {
                    if first_existing_path(None, bins).is_some() {
                        installed_ok = true;
                        break;
                    }
                    match install_mihomo_live_inner(None, true) {
                        Ok(ver) => {
                            append_mihomo_recovery_log(&format!(
                                "Mihomo 内核已自动恢复至 /usr/bin/mihomo（{ver}），原有配置未覆盖"
                            ));
                            installed_ok = true;
                            break;
                        }
                        Err(e) => {
                            append_mihomo_recovery_log(&format!(
                                "自动恢复 Mihomo 内核失败（第 {attempt}/2 次）：{e}"
                            ));
                            if attempt < 2 {
                                thread::sleep(Duration::from_secs(20));
                            }
                        }
                    }
                }
            }

            if installed_ok {
                // An offline upload can finish while the boot worker is waiting for WAN.
                // Re-check installation and liveness under the same lock used by the uploader.
                let _ctl_guard = lock_proxy_ctl();
                let meta = load_proxy_meta(None, "mihomo");
                if meta.enabled && first_existing_path(None, bins).is_some()
                    && ensure_proxy_config_nonempty(None, "mihomo").is_ok()
                    && scan_proc_for_names(Path::new("/proc"), procs).is_none()
                {
                    match control_proxy_engine_locked("mihomo", "start", &meta) {
                        Ok(Some(note)) => {
                            append_mihomo_recovery_log(&format!(
                                "Mihomo 已按保留配置自动拉起运行（{note}）"
                            ));
                        }
                        Ok(None) => {
                            append_mihomo_recovery_log("Mihomo 已按保留配置自动拉起运行");
                        }
                        Err(e) => {
                            append_mihomo_recovery_log(&format!(
                                "Mihomo 内核已恢复，但自动启动未完成（可在全局代理页面重试）：{e}"
                            ));
                        }
                    }
                }
            } else {
                append_mihomo_recovery_log(
                    "自动拉回未完成（已保留配置与订阅，请在「全局代理」一键恢复内核或上传本地文件离线恢复）",
                );
            }
        });
    if spawned.is_err() {
        MIHOMO_BOOT_RECOVERY_STARTED.store(false, Ordering::Release);
    }
}

/// Signal `ferro-apid` to reconcile newly restored APK packages (`sing-box`, `xray-core`,
/// `mihomo`, `frpc`, `lucky`, `tailscale`, `kmod-nft-connlimit`, `mwan3`, `rp-pppoe-server`)
/// by atomically incrementing the monotonic `/run/ferro/reconcile-apps.gen` counter.
pub(crate) fn write_reconcile_trigger(sysroot: Option<&Path>, _reason: &str) {
    let root = sysroot.unwrap_or_else(|| Path::new("/"));
    let _ = ferro_pkg_restore::bump_reconcile_gen(root);
}

fn has_pending_reconcile(sysroot: Option<&Path>, last_seen: &AtomicU64) -> bool {
    let root = sysroot.unwrap_or_else(|| Path::new("/"));
    let cur_gen = ferro_pkg_restore::read_reconcile_gen(root);
    if cur_gen > last_seen.load(Ordering::Acquire) {
        return true;
    }
    resolve_path(sysroot, APP_RECONCILE_TRIGGER_PATH).exists()
}

/// Consume pending trigger in isolated sysroot tests (supports both monotonic `.gen` and legacy `.trigger`).
#[cfg(test)]
pub(super) fn take_reconcile_trigger(sysroot: Option<&Path>) -> bool {
    let legacy = fs::remove_file(resolve_path(sysroot, APP_RECONCILE_TRIGGER_PATH)).is_ok();
    let gen_path = resolve_path(sysroot, ferro_pkg_restore::RECONCILE_GEN_PATH);
    let had_gen = fs::read_to_string(&gen_path)
        .ok()
        .and_then(|s| s.trim().parse::<u64>().ok())
        .is_some_and(|v| v > 0);
    if had_gen {
        let _ = fs::remove_file(&gen_path);
    }
    legacy || had_gen
}

/// Double-checked generation-counter reconcile driver: guarantees ZERO lost wakeups when
/// a new `.gen` bump or legacy `.trigger` arrives while a reconcile pass is already running.
fn run_reconcile_driver(
    sysroot: Option<&Path>,
    last_seen: &AtomicU64,
    in_flight: &AtomicBool,
    mut run_once: impl FnMut(),
) {
    let root = sysroot.unwrap_or_else(|| Path::new("/"));
    let legacy_path = resolve_path(sysroot, APP_RECONCILE_TRIGGER_PATH);
    loop {
        let target_gen = ferro_pkg_restore::read_reconcile_gen(root);
        let legacy_consumed = fs::remove_file(&legacy_path).is_ok();
        let seen = last_seen.load(Ordering::Acquire);
        if target_gen <= seen && !legacy_consumed {
            in_flight.store(false, Ordering::Release);
            let after_gen = ferro_pkg_restore::read_reconcile_gen(root);
            let after_legacy = legacy_path.exists();
            if (after_gen > last_seen.load(Ordering::Acquire) || after_legacy)
                && !in_flight.swap(true, Ordering::AcqRel)
            {
                continue;
            }
            break;
        }
        if target_gen > seen {
            last_seen.fetch_max(target_gen, Ordering::AcqRel);
        }
        run_once();
    }
}

/// Check monotonic `/run/ferro/reconcile-apps.gen` (plus legacy `.trigger` fallback) and
/// spawn the off-loop reconcile worker without losing concurrent triggers.
/// Reconciles `mwan_isp`, `ikuai_ctrl`, `gateway_opt`, and `app_store` (including `tailscale`,
/// `frpc`, `lucky`, proxy engines, and ZFP4 NPU TUN offload).
pub(crate) fn spawn_reconcile_if_triggered(sysroot: Option<&Path>) -> bool {
    if sysroot.is_some() {
        let legacy = fs::remove_file(resolve_path(sysroot, APP_RECONCILE_TRIGGER_PATH)).is_ok();
        let gen_path = resolve_path(sysroot, ferro_pkg_restore::RECONCILE_GEN_PATH);
        let had_gen = fs::read_to_string(&gen_path)
            .ok()
            .and_then(|s| s.trim().parse::<u64>().ok())
            .is_some_and(|v| v > 0);
        if had_gen {
            let _ = fs::remove_file(&gen_path);
        }
        return legacy || had_gen;
    }
    if !has_pending_reconcile(None, &LAST_SEEN_RECONCILE_GEN) {
        return false;
    }
    if RECONCILE_IN_FLIGHT.swap(true, Ordering::AcqRel) {
        // Worker is already running and will re-check `.gen` / `.trigger` before exiting.
        return true;
    }
    let spawned = thread::Builder::new()
        .name("ferro-app-reconcile".to_string())
        .stack_size(256 * 1024)
        .spawn(|| {
            run_reconcile_driver(None, &LAST_SEEN_RECONCILE_GEN, &RECONCILE_IN_FLIGHT, || {
                crate::mwan_isp::restore_on_boot(None);
                crate::ikuai_ctrl::restore_on_boot(None);
                crate::gateway_opt::restore_on_boot(None);
                restore_on_boot(None);
            });
        });
    if spawned.is_err() {
        RECONCILE_IN_FLIGHT.store(false, Ordering::Release);
    }
    true
}

fn other_live_npu_owner(app: &str) -> Option<String> {
    let cur_owner = npu_tun::read_npu_tun_owner(None)?;
    if cur_owner != app
        && PROXY_ENGINES.iter().any(|&c| {
            c == cur_owner
                && scan_proc_for_names(Path::new("/proc"), proxy_engine_defaults(c).2).is_some()
        })
    {
        Some(cur_owner)
    } else {
        None
    }
}

/// Restore user-enabled transparent proxy cores, `ferro_tproxy` hooks/policy routes,
/// ZFP4 NPU TUN offload, and proxy sysctl tuning on boot.
pub fn restore_on_boot(sysroot: Option<&Path>) {
    if sysroot.is_some() {
        return;
    }
    let mut tproxy_restored = false;
    for (core, meta) in collect_boot_restore_cores(None) {
        if meta.mode == "tproxy" && tproxy_restored {
            continue;
        }
        if core == "mihomo" {
            let _ = ensure_mihomo_init_script(None);
        }
        if ensure_proxy_config_nonempty(None, core).is_err() {
            continue;
        }
        let (_, _, procs, _, _) = proxy_engine_defaults(core);
        let already_running = scan_proc_for_names(Path::new("/proc"), procs).is_some();
        if already_running {
            let _ctl_guard = lock_proxy_ctl();
            let ipsec_active = npu_tun::is_ipsec_gw_enabled(None);
            if meta.mode == "tproxy" {
                if !ipsec_active {
                    match apply_tproxy_hooks_live(
                        true,
                        meta.tproxy_port,
                        meta.fakeip6.as_deref(),
                        Some(core),
                        Some(&meta),
                    ) {
                        Ok(()) => {
                            npu_tun::apply_proxy_sys_tuning(None);
                            tproxy_restored = true;
                        }
                        Err(e) => {
                            append_proxy_boot_log(
                                core,
                                &format!("boot TPROXY hook reapply failed: {e}"),
                            );
                        }
                    }
                }
            } else if meta.npu_offload
                && !ipsec_active
                && matches!(meta.mode.as_str(), "tun" | "mixed")
            {
                if let Some(other) = other_live_npu_owner(core) {
                    append_proxy_boot_log(
                        core,
                        &format!("NPU TUN offload currently owned by live {other}; keeping SW path"),
                    );
                    npu_tun::apply_proxy_sys_tuning(None);
                } else {
                    let binding = npu_tun::read_npu_tun_binding(None);
                    let owns_binding = binding.as_ref().is_some_and(|(o, _)| o == core);
                    let recorded_tun = binding
                        .filter(|(owner, _)| owner == core)
                        .and_then(|(_, dev)| dev);
                    let already_armed = owns_binding
                        && npu_tun::query_npu_tun_status().is_some_and(|st| st.active);
                    if already_armed {
                        npu_tun::apply_proxy_sys_tuning(recorded_tun.as_deref());
                    } else if let Some(dev) =
                        poll_existing_proxy_tun_dev(core, recorded_tun.as_deref())
                    {
                        match activate_and_record_npu_offload(
                            core,
                            &meta.mode,
                            &dev,
                            meta.fakeip4.as_deref(),
                            meta.fakeip6.as_deref(),
                            &[],
                            if meta.direct_offload { &meta.direct_cidrs_v4 } else { &[] },
                            if meta.direct_offload { &meta.direct_cidrs_v6 } else { &[] },
                        ) {
                            Ok(outcome) => {
                                npu_tun::apply_proxy_sys_tuning(Some(&dev));
                                append_proxy_boot_log(
                                    core,
                                    &format!(
                                        "ZFP4 NPU TUN offload armed on '{dev}' (api=v{}, active={})",
                                        outcome.api_version, outcome.active
                                    ),
                                );
                            }
                            Err(e) => {
                                append_proxy_boot_log(
                                    core,
                                    &format!("ZFP4 NPU TUN offload arm failed on '{dev}': {e}"),
                                );
                                npu_tun::apply_proxy_sys_tuning(Some(&dev));
                            }
                        }
                    } else {
                        append_proxy_boot_log(
                            core,
                            "no unambiguous proxy TUN device detected within 8s on cold boot; keeping SW path",
                        );
                        npu_tun::apply_proxy_sys_tuning(None);
                    }
                }
            }
        } else {
            match control_proxy_engine_live(core, "start", &meta) {
                Ok(note) => {
                    if let Some(n) = note {
                        append_proxy_boot_log(core, &format!("boot start note: {n}"));
                    }
                    if meta.mode == "tproxy" {
                        npu_tun::apply_proxy_sys_tuning(None);
                        tproxy_restored = true;
                    }
                }
                Err(e) => {
                    append_proxy_boot_log(core, &format!("boot start failed: {e}"));
                }
            }
        }
    }
    super::tunnels::restore_tailscale_on_boot(None);
    super::tunnels::restore_frpc_on_boot(None);
    super::downloads::restore_lucky_on_boot(None);
    if needs_mihomo_boot_recovery(None) {
        spawn_mihomo_boot_recovery();
    }
}

fn control_proxy_engine_live(
    app: &str,
    action: &str,
    meta: &ProxyEngineMeta,
) -> Result<Option<String>, String> {
    let _ctl_guard = lock_proxy_ctl();
    control_proxy_engine_locked(app, action, meta)
}

fn control_proxy_engine_locked(
    app: &str,
    action: &str,
    meta: &ProxyEngineMeta,
) -> Result<Option<String>, String> {
    let (cfg_path, bins, proc_names, _, _) = proxy_engine_defaults(app);
    if app == "mihomo" && matches!(action, "start" | "restart") {
        ensure_mihomo_init_script(None)?;
    }
    let init_opt = proxy_init_script(app);
    let pid_path = format!("/var/run/ferro-{app}.pid");
    let log_path = format!("/tmp/ferro-proxy-{app}.log");

    match action {
        "stop" => {
            let npu_note = disarm_if_npu_owner(app);
            stop_single_proxy_process_live(app);
            if should_teardown_tproxy(None, app) {
                let _ = apply_tproxy_hooks_live(false, meta.tproxy_port, None, None, None);
            }
            Ok(npu_note)
        }
        "start" | "restart" => {
            let Some(bin) = first_existing_path(None, bins) else {
                return Err(format!("未安装 {app} 核心程序"));
            };
            if meta.mode == "tproxy" && npu_tun::is_ipsec_gw_enabled(None) {
                return Err(
                    "硬件 IPsec 网关运行中，无法启动 TPROXY 透明代理（避免 fwmark 标记冲突）"
                        .to_string(),
                );
            }
            // Verify config exists & is non-empty BEFORE touching processes or mounting TPROXY!
            if let Err(e) = ensure_proxy_config_nonempty(None, app) {
                if should_teardown_tproxy(None, app) {
                    let _ = apply_tproxy_hooks_live(false, meta.tproxy_port, None, None, None);
                }
                if action == "restart" {
                    if let Some(note) = disarm_if_npu_owner(app) {
                        return Err(format!("{e}（{note}）"));
                    }
                }
                return Err(e);
            }

            // Enforce single-active proxy core in tproxy mode: stop any other running tproxy core cleanly.
            if meta.mode == "tproxy" {
                for other in other_active_tproxy_cores(None, app) {
                    if let Some(note) = disarm_if_npu_owner(other) {
                        return Err(note);
                    }
                    stop_single_proxy_process_live(other);
                    let _g = lock_store();
                    let mut other_meta = load_proxy_meta(None, other);
                    if other_meta.enabled {
                        other_meta.enabled = false;
                        let _ = save_proxy_meta(None, other, &other_meta);
                    }
                }
            }

            // Always disarm owned offload and stop any existing instance before launching replacement.
            if let Some(note) = disarm_if_npu_owner(app) {
                return Err(note);
            }
            if action == "restart" || scan_proc_for_names(Path::new("/proc"), proc_names).is_some() {
                stop_single_proxy_process_live(app);
            }

            // Snapshot existing TUN devices after stopping `app` so unrelated VPNs are never hijacked.
            let pre_existing_tuns: Vec<String> = if matches!(meta.mode.as_str(), "tun" | "mixed") {
                zwrt_netd::turbo::discover_tun_interfaces()
                    .into_iter()
                    .map(|t| t.name)
                    .collect()
            } else {
                Vec::new()
            };

            // Ensure UCI enabled='1' (especially for OpenWrt `/etc/init.d/sing-box`).
            let _ = ensure_proxy_uci_enabled(None, app, cfg_path, true);

            let mut launched_alive = false;
            let mut procd_managed = false;
            if let Some(init) = init_opt {
                let svc_name = Path::new(init).file_name().and_then(|s| s.to_str());
                let _ = run_clean_status_timeout(init, &["enable"], 5_000);
                if run_clean_status_timeout(init, &["start"], 10_000).is_ok() {
                    let init_deadline = Instant::now() + Duration::from_millis(PROCD_START_WAIT_MS);
                    while Instant::now() < init_deadline {
                        if scan_proc_for_names(Path::new("/proc"), proc_names).is_some() {
                            launched_alive = true;
                            break;
                        }
                        if let Some(svc) = svc_name {
                            if is_procd_service_active(svc) {
                                procd_managed = true;
                            }
                        }
                        thread::sleep(Duration::from_millis(150));
                    }
                    if !launched_alive && !procd_managed {
                        if let Some(svc) = svc_name {
                            procd_managed = is_procd_service_active(svc);
                        }
                    }
                }
            }

            // Fallback to direct detached launch ONLY if no init script OR procd did NOT claim
            // an active instance within 3s (prevents dual-instance Mihomo/Sing-box collisions).
            if !launched_alive && !procd_managed {
                let args: Vec<&str> = match app {
                    "sing-box" => vec!["run", "-c", cfg_path],
                    "xray-core" => vec!["run", "-c", cfg_path],
                    _ => vec!["-d", "/etc/mihomo", "-f", cfg_path],
                };
                if let Err(e) = spawn_proxy_detached_logged(app, &bin, &args, &log_path, &pid_path) {
                    let note = disarm_if_npu_owner(app)
                        .map(|n| format!("（{n}）"))
                        .unwrap_or_default();
                    if should_teardown_tproxy(None, app) {
                        let _ = apply_tproxy_hooks_live(false, meta.tproxy_port, None, None, None);
                    }
                    if action == "start" {
                        stop_single_proxy_process_live(app);
                    }
                    return Err(format!("{e}{note}"));
                }
            }

            // Verify proxy process ACTUALLY started and stays alive BEFORE mounting `ferro_tproxy`!
            if !verify_proxy_started_and_stable(proc_names) {
                let npu_err = disarm_if_npu_owner(app)
                    .map(|n| format!("（{n}）"))
                    .unwrap_or_default();
                if should_teardown_tproxy(None, app) {
                    let _ = apply_tproxy_hooks_live(false, meta.tproxy_port, None, None, None);
                }
                if action == "start" {
                    stop_single_proxy_process_live(app);
                }
                let secret_hold = proxy_log_secrets(meta);
                let sec_refs: Vec<&str> = secret_hold.iter().map(|s| s.as_str()).collect();
                let recent_logs = collect_app_logs(None, app, proc_names, &sec_refs);
                let hint = recent_logs
                    .iter()
                    .rev()
                    .take(3)
                    .cloned()
                    .collect::<Vec<_>>()
                    .into_iter()
                    .rev()
                    .collect::<Vec<_>>()
                    .join(" | ");
                return Err(if hint.is_empty() {
                    format!("{app} 进程启动失败或立即退出，已撤回透明代理规则防止断网{npu_err}")
                } else {
                    format!("{app} 进程启动失败（已撤回透明代理防断网）：{hint}{npu_err}")
                });
            }

            if meta.mode == "tproxy" {
                if let Err(e) = apply_tproxy_hooks_live(
                    true,
                    meta.tproxy_port,
                    meta.fakeip6.as_deref(),
                    Some(app),
                    Some(&meta),
                ) {
                    let note = disarm_if_npu_owner(app)
                        .map(|n| format!("（{n}）"))
                        .unwrap_or_default();
                    stop_single_proxy_process_live(app);
                    return Err(format!("{e}{note}"));
                }
            } else if should_teardown_tproxy(None, app) {
                let _ = apply_tproxy_hooks_live(false, meta.tproxy_port, None, None, None);
            }

            let mut npu_note: Option<String> = None;
            if meta.npu_offload && matches!(meta.mode.as_str(), "tun" | "mixed") {
                if npu_tun::is_ipsec_gw_enabled(None) {
                    npu_note = Some("IPsec 网关运行中，已暂缓 NPU TUN 卸载".to_string());
                } else {
                    let other_live_owner = other_live_npu_owner(app);
                    if let Some(other) = other_live_owner {
                        npu_note = Some(format!(
                            "NPU TUN 卸载正由运行中的 {other} 持有，{app} 保持软件转发"
                        ));
                    } else if let Some(dev) = poll_proxy_tun_dev(&pre_existing_tuns, app) {
                        match activate_and_record_npu_offload(
                            app,
                            &meta.mode,
                            &dev,
                            meta.fakeip4.as_deref(),
                            meta.fakeip6.as_deref(),
                            &[],
                            if meta.direct_offload { &meta.direct_cidrs_v4 } else { &[] },
                            if meta.direct_offload { &meta.direct_cidrs_v6 } else { &[] },
                        ) {
                            Ok(outcome) => {
                                npu_tun::apply_proxy_sys_tuning(Some(&dev));
                                if !outcome.ppu_dport_armed && outcome.api_version >= 2 {
                                    npu_note = Some(
                                        "NPU TUN 已启用（硬件 DPORT 未就绪，端口排除由内核软件位图执行）"
                                            .to_string(),
                                    );
                                }
                            }
                            Err(e) => {
                                npu_note = Some(format!("NPU TUN 卸载未启用，已保持软件转发：{e}"));
                            }
                        }
                    } else {
                        npu_note = Some(
                            "未检测到归属该核心的新建 TUN 接口，已保持软件转发".to_string(),
                        );
                    }
                }
            }
            Ok(npu_note)
        }
        _ => Ok(None),
    }
}

pub(super) fn handle_proxy_engine_post(
    app: &str,
    root: &JVal,
    action: &str,
    sysroot: Option<&Path>,
    req_id: &str,
) -> Result<(AppDetailReply, Option<TxCommitResult>), HttpResponse> {
    if action == "logout" {
        return Err(HttpResponse::error_json(
            400,
            "VALIDATION_ERROR",
            "logout is not supported for proxy engines",
            req_id,
        ));
    }
    if action == "install_mihomo" {
        if app != "mihomo" {
            return Err(HttpResponse::error_json(
                400,
                "VALIDATION_ERROR",
                "install_mihomo is only supported for mihomo",
                req_id,
            ));
        }
        let requested_tag = match root.get("version").or_else(|| root.get("tag")) {
            Some(v) => {
                let s = v.as_str().map(|x| x.trim()).unwrap_or("");
                if s.is_empty() {
                    None
                } else if is_valid_release_tag(s) {
                    Some(s.to_string())
                } else {
                    return Err(HttpResponse::error_json(
                        400,
                        "VALIDATION_ERROR",
                        "invalid mihomo version tag",
                        req_id,
                    ));
                }
            }
            None => None,
        };
        if sysroot.is_some() {
            let ver = requested_tag.as_deref().unwrap_or("dry-run");
            return Ok((
                AppDetailReply {
                    action: "install_mihomo".to_string(),
                    applied_live: false,
                    message: "测试模式已校验 Mihomo 安装参数（未发起网络下载）".to_string(),
                    use_live_sysroot: false,
                    tailscale_login_url_fallback: None,
                    version: Some(ver.to_string()),
                },
                None,
            ));
        }
        return match install_mihomo_live(requested_tag.as_deref()) {
            Ok(ver) => {
                let _ctl_guard = lock_proxy_ctl();
                let meta = load_proxy_meta(None, "mihomo");
                let has_cfg = ensure_proxy_config_nonempty(None, "mihomo").is_ok();
                let (_, _, procs, _, _) = proxy_engine_defaults("mihomo");
                let msg = if meta.enabled
                    && has_cfg
                    && scan_proc_for_names(Path::new("/proc"), procs).is_none()
                {
                    match control_proxy_engine_locked("mihomo", "start", &meta) {
                        Ok(Some(note)) => format!(
                            "Mihomo ({ver}) 已安装至 /usr/bin/mihomo，并已按保留配置自动启动（{note}）"
                        ),
                        Ok(None) => format!(
                            "Mihomo ({ver}) 已安装至 /usr/bin/mihomo，并已按保留配置自动启动"
                        ),
                        Err(e) => format!(
                            "Mihomo ({ver}) 已安装至 /usr/bin/mihomo（配置已保留，自动启动未完成：{e}）"
                        ),
                    }
                } else if has_cfg || !meta.sub_url.is_empty() {
                    format!("Mihomo ({ver}) 已安装至 /usr/bin/mihomo（已无损保留原有配置）")
                } else {
                    format!("Mihomo ({ver}) 已安装至 /usr/bin/mihomo")
                };
                Ok((
                    AppDetailReply {
                        action: "install_mihomo".to_string(),
                        applied_live: true,
                        message: msg,
                        use_live_sysroot: true,
                        tailscale_login_url_fallback: None,
                        version: Some(ver),
                    },
                    None,
                ))
            }
            Err(e) => Err(HttpResponse::error_json(500, "INSTALL_ERROR", &e, req_id)),
        };
    }

    let (cfg_path, _, procs, _, _) = proxy_engine_defaults(app);
    let proxy_hook = ReloadHook::proxy(app)
        .map_err(|e| HttpResponse::error_json(400, "VALIDATION_ERROR", &e, req_id))?;
    let meta_abs_path = format!("/etc/ferro/proxy-{app}.json");
    let was_running = scan_proc_for_names(&resolve_path(sysroot, "/proc"), procs).is_some();

    if action == "fetch_sub" {
        let existing_meta = load_proxy_meta(sysroot, app);
        let sub_url = match root.get("sub_url") {
            Some(v) => {
                let Some(raw_s) = v.as_str() else {
                    return Err(HttpResponse::error_json(
                        400,
                        "VALIDATION_ERROR",
                        "sub_url must be a string",
                        req_id,
                    ));
                };
                if raw_s.is_empty() {
                    if existing_meta.sub_url.is_empty() {
                        return Err(HttpResponse::error_json(
                            400,
                            "VALIDATION_ERROR",
                            "请先填写机场订阅链接",
                            req_id,
                        ));
                    }
                    existing_meta.sub_url.clone()
                } else {
                    match validate_sub_url(raw_s) {
                        Ok(u) => u,
                        Err(e) => {
                            return Err(HttpResponse::error_json(400, "VALIDATION_ERROR", &e, req_id));
                        }
                    }
                }
            }
            None => {
                if existing_meta.sub_url.is_empty() {
                    return Err(HttpResponse::error_json(
                        400,
                        "VALIDATION_ERROR",
                        "请先填写机场订阅链接",
                        req_id,
                    ));
                }
                match validate_sub_url(&existing_meta.sub_url) {
                    Ok(u) => u,
                    Err(e) => {
                        return Err(HttpResponse::error_json(400, "VALIDATION_ERROR", &e, req_id));
                    }
                }
            }
        };

        let preview = redact_sub_url(&sub_url);
        let now_ts = unix_now_sec();

        if sysroot.is_some() {
            let mut meta = {
                let _guard = lock_store();
                load_proxy_meta(sysroot, app)
            };
            meta.sub_url = sub_url;
            meta.sub_updated_at = now_ts;
            let mut bundle = TxBundle::new("proxy")
                .with_file(TxFileChange::file(
                    &meta_abs_path,
                    render_proxy_meta_json(&meta).into_bytes(),
                    0o600,
                ))
                .with_hook(proxy_hook.clone());
            let is_class_a =
                (was_running || meta.enabled) && matches!(meta.mode.as_str(), "tproxy" | "tun");
            let mut tx_commit: Option<TxCommitResult> = None;
            if is_class_a {
                for ch in stage_proxy_uci_changes(sysroot, app, cfg_path, meta.enabled) {
                    bundle = bundle.with_file(ch);
                }
                match commit_timed_tx(
                    sysroot,
                    &bundle,
                    |f| validate_proxy_bundle(f, sysroot),
                    || Ok(()),
                ) {
                    Ok(tx) => tx_commit = Some(tx),
                    Err(e) => return Err(e.to_http_response(req_id)),
                }
            } else if let Err(e) = apply_sync_bundle(
                sysroot,
                &bundle,
                |f| validate_proxy_bundle(f, sysroot),
                || Ok(()),
            ) {
                return Err(e.to_http_response(req_id));
            }
            let msg = format!("测试模式已校验并保存订阅地址（{preview}，未发起网络请求）");
            return Ok((
                AppDetailReply {
                    action: "fetch_sub".to_string(),
                    applied_live: false,
                    message: msg,
                    use_live_sysroot: false,
                    tailscale_login_url_fallback: None,
                    version: None,
                },
                tx_commit,
            ));
        }

        let payload = match fetch_sub_live(app, &sub_url) {
            Ok(p) => p,
            Err(e) => return Err(HttpResponse::error_json(502, "SUB_FETCH_ERROR", &e, req_id)),
        };
        let (payload, sync_note, updated_meta, kb) = {
            let _guard = lock_store();
            let prev_meta = load_proxy_meta(None, app);
            let (payload, sync_note) = subscription::sync_tproxy(app, payload, &prev_meta)
                .map_err(|e| HttpResponse::error_json(422, "SUB_CONFIG_ERROR", e, req_id))?;
            let kb = payload.len().div_ceil(1024);
            let mut meta = prev_meta;
            meta.sub_url = sub_url;
            meta.sub_updated_at = now_ts;
            (payload, sync_note, meta, kb)
        };

        let mut bundle = TxBundle::new("proxy")
            .with_file(TxFileChange::file(cfg_path, payload.into_bytes(), 0o600))
            .with_file(TxFileChange::file(
                &meta_abs_path,
                render_proxy_meta_json(&updated_meta).into_bytes(),
                0o600,
            ))
            .with_hook(proxy_hook.clone());
        for ch in stage_proxy_uci_changes(None, app, cfg_path, updated_meta.enabled) {
            bundle = bundle.with_file(ch);
        }

        let is_class_a = (was_running || updated_meta.enabled)
            && matches!(updated_meta.mode.as_str(), "tproxy" | "tun");
        let mut npu_note: Option<String> = None;
        let mut tx_commit: Option<TxCommitResult> = None;

        if is_class_a {
            let tx = commit_timed_tx(
                None,
                &bundle,
                |f| validate_proxy_bundle(f, None),
                || {
                    if was_running {
                        let note = control_proxy_engine_live(app, "restart", &updated_meta)?;
                        npu_note = note;
                    }
                    Ok(())
                },
            )
            .map_err(|e| e.to_http_response(req_id))?;
            if let Some(ref reload_err) = tx.reload_error {
                let _ = rollback_tx(None, Some(&tx.tx_id), None);
                return Err(HttpResponse::error_json(
                    500,
                    "SERVICE_CONTROL_ERROR",
                    &format!("{reload_err}（已回滚至上一份订阅配置）"),
                    req_id,
                ));
            }
            tx_commit = Some(tx);
        } else {
            apply_sync_bundle(
                None,
                &bundle,
                |f| validate_proxy_bundle(f, None),
                || {
                    if was_running {
                        let note = control_proxy_engine_live(app, "restart", &updated_meta)?;
                        npu_note = note;
                    }
                    Ok(())
                },
            )
            .map_err(|e| e.to_http_response(req_id))?;
        }

        let mut msg = if was_running {
            format!("订阅已拉取（{kb} KB · {preview}），并已自动重载运行中的 {app}")
        } else {
            format!("订阅已拉取（{kb} KB · {preview}）并写入 {cfg_path}，点击「启动核心」生效")
        };
        msg.push_str(sync_note);
        if let Some(note) = npu_note {
            msg.push_str(&format!("（{note}）"));
        }
        return Ok((
            AppDetailReply {
                action: "fetch_sub".to_string(),
                applied_live: true,
                message: msg,
                use_live_sysroot: true,
                tailscale_login_url_fallback: None,
                version: None,
            },
            tx_commit,
        ));
    }

    let explicit_restart = if root.has_key("restart") {
        root.get("restart").and_then(|v| v.as_bool_flex())
    } else {
        None
    };

    let (meta, staged_cfg_text): (ProxyEngineMeta, Option<String>) = {
        let _guard = lock_store();
        let mut meta = load_proxy_meta(sysroot, app);
        let mut staged_cfg_text: Option<String> = None;

        if action == "save" {
            if root.has_key("enabled") {
                match root.get("enabled").and_then(|v| v.as_bool_flex()) {
                    Some(b) => meta.enabled = b,
                    None => {
                        return Err(HttpResponse::error_json(
                            400,
                            "VALIDATION_ERROR",
                            "invalid enabled value",
                            req_id,
                        ));
                    }
                }
            }
            if root.has_key("mode") {
                let mode = root
                    .get("mode")
                    .and_then(|v| v.as_str())
                    .map(|s| s.trim().to_ascii_lowercase())
                    .unwrap_or_default();
                if !matches!(mode.as_str(), "tproxy" | "tun" | "mixed") {
                    return Err(HttpResponse::error_json(
                        400,
                        "VALIDATION_ERROR",
                        "mode must be tproxy, tun, or mixed",
                        req_id,
                    ));
                }
                meta.mode = mode;
            }
            if root.has_key("webui_port") {
                match root.get("webui_port").and_then(|v| v.as_u64_flex()) {
                    Some(p) if p <= 65535 => meta.webui_port = p as u16,
                    _ => {
                        return Err(HttpResponse::error_json(
                            400,
                            "VALIDATION_ERROR",
                            "webui_port must be 0..65535",
                            req_id,
                        ));
                    }
                }
            }
            if root.has_key("tproxy_port") {
                match root.get("tproxy_port").and_then(|v| v.as_u64_flex()) {
                    Some(p) if (1..=65535).contains(&p) => meta.tproxy_port = p as u16,
                    _ => {
                        return Err(HttpResponse::error_json(
                            400,
                            "VALIDATION_ERROR",
                            "tproxy_port must be 1..65535",
                            req_id,
                        ));
                    }
                }
            }
            if root.has_key("npu_offload") {
                match root.get("npu_offload").and_then(|v| v.as_bool_flex()) {
                    Some(b) => meta.npu_offload = b,
                    None => {
                        return Err(HttpResponse::error_json(
                            400,
                            "VALIDATION_ERROR",
                            "invalid npu_offload value",
                            req_id,
                        ));
                    }
                }
            }
            if root.has_key("direct_offload") {
                match root.get("direct_offload").and_then(|v| v.as_bool_flex()) {
                    Some(b) => meta.direct_offload = b,
                    None => {
                        return Err(HttpResponse::error_json(
                            400,
                            "VALIDATION_ERROR",
                            "invalid direct_offload value",
                            req_id,
                        ));
                    }
                }
            }
            if root.has_key("direct_cidrs_v4") {
                match parse_direct_cidr_array(root, "direct_cidrs_v4", false) {
                    Ok(v) => meta.direct_cidrs_v4 = v,
                    Err(e) => {
                        return Err(HttpResponse::error_json(
                            400,
                            "VALIDATION_ERROR",
                            &e,
                            req_id,
                        ));
                    }
                }
            }
            if root.has_key("direct_cidrs_v6") {
                match parse_direct_cidr_array(root, "direct_cidrs_v6", true) {
                    Ok(v) => meta.direct_cidrs_v6 = v,
                    Err(e) => {
                        return Err(HttpResponse::error_json(
                            400,
                            "VALIDATION_ERROR",
                            &e,
                            req_id,
                        ));
                    }
                }
            }
            if let Some(v) = root.get("fakeip4") {
                let Some(s) = v.as_str() else {
                    return Err(HttpResponse::error_json(
                        400,
                        "VALIDATION_ERROR",
                        "fakeip4 must be a CIDR string",
                        req_id,
                    ));
                };
                let t = s.trim();
                if t.is_empty() {
                    meta.fakeip4 = None;
                } else if npu_tun::parse_cidr4(t).is_some_and(|x| x.3 >= 1) {
                    meta.fakeip4 = Some(t.to_string());
                } else {
                    return Err(HttpResponse::error_json(
                        400,
                        "VALIDATION_ERROR",
                        "invalid fakeip4 CIDR",
                        req_id,
                    ));
                }
            }
            if let Some(v) = root.get("fakeip6") {
                let Some(s) = v.as_str() else {
                    return Err(HttpResponse::error_json(
                        400,
                        "VALIDATION_ERROR",
                        "fakeip6 must be a CIDR string",
                        req_id,
                    ));
                };
                let t = s.trim();
                if t.is_empty() {
                    meta.fakeip6 = None;
                } else if npu_tun::parse_cidr6(t).is_some_and(|x| x.4 >= 1) {
                    meta.fakeip6 = Some(t.to_string());
                } else {
                    return Err(HttpResponse::error_json(
                        400,
                        "VALIDATION_ERROR",
                        "invalid fakeip6 CIDR",
                        req_id,
                    ));
                }
            }
            let clear_sub = root
                .get("clear_sub_url")
                .and_then(|v| v.as_bool_flex())
                .unwrap_or(false);
            if clear_sub {
                meta.sub_url.clear();
                meta.sub_updated_at = 0;
            } else if let Some(sub_v) = root.get("sub_url") {
                let Some(sub_s) = sub_v.as_str() else {
                    return Err(HttpResponse::error_json(
                        400,
                        "VALIDATION_ERROR",
                        "sub_url must be a string",
                        req_id,
                    ));
                };
                if !sub_s.is_empty() {
                    match validate_sub_url(sub_s) {
                        Ok(u) => meta.sub_url = u,
                        Err(e) => {
                            return Err(HttpResponse::error_json(400, "VALIDATION_ERROR", &e, req_id));
                        }
                    }
                }
            }
            // Reject starting TPROXY while IPsec-GW is active BEFORE staging any disk write.
            let will_start_tproxy = meta.mode == "tproxy"
                && (explicit_restart == Some(true)
                    || (explicit_restart.is_none() && meta.enabled));
            if will_start_tproxy && npu_tun::is_ipsec_gw_enabled(sysroot) {
                return Err(HttpResponse::error_json(
                    409,
                    "CONFLICT",
                    "硬件 IPsec 网关运行中，无法启动 TPROXY 透明代理（避免 fwmark 标记冲突）；请先关闭 IPsec 网关或切换为 TUN 模式",
                    req_id,
                ));
            }
            let cfg_text_opt = root
                .get("config_content")
                .or_else(|| root.get("config_text"))
                .or_else(|| root.get("config"))
                .and_then(|v| v.as_str());
            if let Some(cfg_text) = cfg_text_opt {
                if cfg_text.len() > MAX_PROXY_CONFIG_BYTES {
                    return Err(HttpResponse::error_json(
                        413,
                        "PAYLOAD_TOO_LARGE",
                        "proxy configuration exceeds 512 KiB limit",
                        req_id,
                    ));
                }
                if cfg_text.bytes().any(|b| b == 0) {
                    return Err(HttpResponse::error_json(
                        400,
                        "VALIDATION_ERROR",
                        "proxy configuration contains NUL byte",
                        req_id,
                    ));
                }
                let full_cfg_path = resolve_path(sysroot, cfg_path);
                let existing_nonempty = fs::read_to_string(&full_cfg_path)
                    .map(|s| !s.trim().is_empty())
                    .unwrap_or(false);
                if cfg_text.trim().is_empty() {
                    if existing_nonempty {
                        return Err(HttpResponse::error_json(
                            400,
                            "VALIDATION_ERROR",
                            "配置内容不能为空，已阻止覆盖现有代理配置",
                            req_id,
                        ));
                    }
                    if meta.enabled || explicit_restart == Some(true) {
                        return Err(HttpResponse::error_json(
                            400,
                            "VALIDATION_ERROR",
                            "请先填写有效的代理配置后再启用或启动",
                            req_id,
                        ));
                    }
                } else {
                    if matches!(app, "sing-box" | "xray-core")
                        && !matches!(JsonParser::parse(cfg_text), Some(JVal::Obj(_)))
                    {
                        return Err(HttpResponse::error_json(
                            400,
                            "VALIDATION_ERROR",
                            "JSON configuration must be a valid JSON object",
                            req_id,
                        ));
                    }
                    staged_cfg_text = Some(cfg_text.to_string());
                }
            }
        } else if action == "start" {
            if meta.mode == "tproxy" && npu_tun::is_ipsec_gw_enabled(sysroot) {
                return Err(HttpResponse::error_json(
                    409,
                    "CONFLICT",
                    "硬件 IPsec 网关运行中，无法启动 TPROXY 透明代理（避免 fwmark 标记冲突）；请先关闭 IPsec 网关或切换为 TUN 模式",
                    req_id,
                ));
            }
            meta.enabled = true;
        } else if action == "restart" {
            if meta.mode == "tproxy" && npu_tun::is_ipsec_gw_enabled(sysroot) {
                return Err(HttpResponse::error_json(
                    409,
                    "CONFLICT",
                    "硬件 IPsec 网关运行中，无法启动 TPROXY 透明代理（避免 fwmark 标记冲突）；请先关闭 IPsec 网关或切换为 TUN 模式",
                    req_id,
                ));
            }
        } else if action == "stop" {
            meta.enabled = false;
        }
        (meta, staged_cfg_text)
    };

    let ctl_act_opt: Option<&str> = match action {
        "stop" => Some("stop"),
        "start" => Some("start"),
        "restart" => Some("restart"),
        _ => match explicit_restart {
            Some(true) => Some("restart"),
            // Explicit `restart: false` persists config/meta only without bouncing the engine.
            Some(false) => None,
            None => {
                if meta.enabled {
                    Some("restart")
                } else {
                    Some("stop")
                }
            }
        },
    };

    let will_activate = match action {
        "stop" => false,
        "start" | "restart" => true,
        _ => match explicit_restart {
            Some(true) => true,
            Some(false) => was_running,
            None => meta.enabled || was_running,
        },
    };
    let is_transparent = matches!(meta.mode.as_str(), "tproxy" | "tun");
    let is_class_a = action != "stop" && is_transparent && will_activate;

    let mut bundle = TxBundle::new("proxy")
        .with_file(TxFileChange::file(
            &meta_abs_path,
            render_proxy_meta_json(&meta).into_bytes(),
            0o600,
        ))
        .with_hook(proxy_hook);

    if let Some(ref cfg_text) = staged_cfg_text {
        bundle = bundle.with_file(TxFileChange::file(
            cfg_path,
            cfg_text.as_bytes().to_vec(),
            0o600,
        ));
    }
    let uci_enable = action == "start" || (action != "stop" && meta.enabled);
    for ch in stage_proxy_uci_changes(sysroot, app, cfg_path, uci_enable) {
        bundle = bundle.with_file(ch);
    }
    if will_activate && meta.mode == "tproxy" {
        bundle = bundle.with_file(TxFileChange::file(
            TPROXY_OWNER_FILE,
            format!("{app}\n").into_bytes(),
            0o600,
        ));
    } else if action == "stop"
        && should_teardown_tproxy(sysroot, app)
        && resolve_path(sysroot, TPROXY_OWNER_FILE).exists()
    {
        bundle = bundle.with_file(TxFileChange::delete(TPROXY_OWNER_FILE, None));
    }

    let mut applied_live = false;
    let mut npu_note: Option<String> = None;
    let mut tx_commit: Option<TxCommitResult> = None;

    let must_validate_disk_cfg = staged_cfg_text.is_none()
        && will_activate
        && (matches!(action, "start" | "restart")
            || sysroot.is_none()
            || resolve_path(sysroot, cfg_path).exists());
    let validate_staged = |f: &[TxFileChange]| -> Result<(), crate::infra::tx::TxError> {
        validate_proxy_bundle(f, sysroot)?;
        if must_validate_disk_cfg {
            ensure_proxy_config_nonempty(sysroot, app)
                .map_err(crate::infra::tx::TxError::validation)?;
        }
        Ok(())
    };

    if is_class_a {
        let tx = commit_timed_tx(
            sysroot,
            &bundle,
            validate_staged,
            || {
                if sysroot.is_none() {
                    if let Some(ctl_act) = ctl_act_opt {
                        let note = control_proxy_engine_live(app, ctl_act, &meta)?;
                        applied_live = true;
                        npu_note = note;
                    }
                }
                Ok(())
            },
        )
        .map_err(|e| e.to_http_response(req_id))?;

        if let Some(ref reload_err) = tx.reload_error {
            let _ = rollback_tx(sysroot, Some(&tx.tx_id), None);
            return Err(HttpResponse::error_json(
                500,
                "SERVICE_CONTROL_ERROR",
                reload_err,
                req_id,
            ));
        }
        tx_commit = Some(tx);
    } else {
        apply_sync_bundle(
            sysroot,
            &bundle,
            validate_staged,
            || {
                if sysroot.is_none() {
                    if let Some(ctl_act) = ctl_act_opt {
                        let note = control_proxy_engine_live(app, ctl_act, &meta)?;
                        applied_live = true;
                        npu_note = note;
                    }
                }
                Ok(())
            },
        )
        .map_err(|e| e.to_http_response(req_id))?;
    }

    let mut msg = match action {
        "stop" => format!("{app} 代理核心已停止"),
        "start" => format!("{app} 代理核心已启动"),
        "restart" => format!("{app} 代理核心已重启"),
        _ => format!("{app} 配置已保存"),
    };
    if let Some(note) = npu_note {
        msg.push_str(&format!("（{note}）"));
    }
    Ok((
        AppDetailReply {
            action: action.to_string(),
            applied_live,
            message: msg,
            use_live_sysroot: false,
            tailscale_login_url_fallback: None,
            version: None,
        },
        tx_commit,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mihomo_release_and_download_share_ota_mirror_order_and_filters() {
        let dir = super::super::shared::make_sysroot("mirror_order");
        fs::write(dir.join("etc/config/zte_ota"),
            "config ota 'main'\n option mirror_mode 'auto'\n option mirror_prefix 'https://mirror.example.org/cache/'\n").unwrap();
        let mut cfg = OtaConfig::load(Some(&dir));
        for mode in ["auto", "proxy", "custom"] {
            cfg.mirror_mode = mode.to_string();
            for url in [
                MIHOMO_API_LATEST,
                &format!("{MIHOMO_API_TAGS}/v1"),
                &format!("{MIHOMO_RELEASE_BASE}/latest/download/version.txt"),
                &format!("{MIHOMO_RELEASE_BASE}/download/v1/checksums.txt"),
                &format!("{MIHOMO_RELEASE_BASE}/download/v1/mihomo-linux-arm64-v1.gz"),
            ] {
                let urls = mihomo_candidates(&cfg, url);
                assert_eq!(urls[0], format!("https://mirror.example.org/cache/{url}"));
                assert_eq!(urls.last().unwrap(), url);
                assert_eq!(urls.len(), BUILTIN_MIRROR_PREFIXES.len() + 2);
            }
        }
        cfg.mirror_mode = "direct".into();
        assert_eq!(mihomo_candidates(&cfg, MIHOMO_API_LATEST), [MIHOMO_API_LATEST]);
        cfg.mirror_mode = "auto".into();
        for bad in ["http://mirror.example.org/", "https://localhost/", "https://gateway.lan/",
                    "https://mirror.example.org/../", "https://mirror.example.org/?url=",
                    "https://mirror.example.org/#x", BUILTIN_MIRROR_PREFIXES[0]] {
            cfg.mirror_prefix = bad.into();
            let candidates = mihomo_candidates(&cfg, MIHOMO_API_LATEST);
            assert_eq!(candidates.len(), BUILTIN_MIRROR_PREFIXES.len() + 1);
            assert_eq!(candidates[0], join_mirror_prefix(BUILTIN_MIRROR_PREFIXES[0], MIHOMO_API_LATEST));
        }
        for bad in ["https://github.com.example.org/MetaCubeX/mihomo/releases/",
                    "https://api.github.com/repos/other/release", "http://github.com/"] {
            assert!(mihomo_candidates(&cfg, bad).is_empty());
        }
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn mihomo_metadata_retries_invalid_mirrors_then_uses_verified_release_paths() {
        fn mock(args: &[&str], _: usize, timeout: u64, label: &str) -> Result<Vec<u8>, String> {
            assert!(timeout > 0 && timeout <= 12_000);
            assert!(args.windows(2).any(|p| p == ["--proto", "=https"]));
            assert!(args.windows(2).any(|p| p == ["--proto-redir", "=https"]));
            let url = *args.last().unwrap();
            if url.starts_with("https://mirror.example.org/") {
                return Ok(b"<html>unavailable</html>".to_vec());
            }
            if url.starts_with(BUILTIN_MIRROR_PREFIXES[0]) && label == "mihomo-version" {
                return Ok(b"v1\n".to_vec());
            }
            if url.starts_with(BUILTIN_MIRROR_PREFIXES[1]) && label == "mihomo-checksums" {
                return Ok(format!("{}  mihomo-linux-arm64-v1.gz\n", "a".repeat(64)).into_bytes());
            }
            Err("offline".into())
        }
        let mut sources = MihomoSources {
            ota: OtaConfig { mirror_prefix: "https://mirror.example.org/".into(), ..OtaConfig::default() },
            deadline: Instant::now() + Duration::from_secs(30),
            request: mock,
        };
        let (tag, assets, _) = resolve_mihomo_release(&sources, None).unwrap();
        assert_eq!(tag, "v1");
        assert_eq!(assets[0].name, "mihomo-linux-arm64-v1.gz");
        let urls = [format!("{MIHOMO_RELEASE_BASE}/download/v1/checksums.txt")];
        let sums = fetch_checksum_text(&sources, &urls, &assets).unwrap();
        assert_eq!(parse_sha256_checksums(&sums, &assets[0].name), Some("a".repeat(64)));
        sources.deadline = Instant::now();
        assert!(fetch_checksum_text(&sources, &urls, &assets).is_none());
        assert!(resolve_mihomo_release(&sources, None).is_err());
    }

    #[test]
    fn mihomo_standard_arm64_beats_variants_and_rejects_mismatched_paths() {
        let json = r#"{"tag_name":"v1","assets":[
            {"name":"mihomo-linux-arm64-v1-with_gvisor.gz","browser_download_url":"https://github.com/MetaCubeX/mihomo/releases/download/v1/mihomo-linux-arm64-v1-with_gvisor.gz"},
            {"name":"mihomo-linux-arm64-compatible-v1.gz","browser_download_url":"https://github.com/MetaCubeX/mihomo/releases/download/v1/mihomo-linux-arm64-compatible-v1.gz"},
            {"name":"mihomo-linux-arm64-v1.gz","browser_download_url":"https://github.com/MetaCubeX/mihomo/releases/download/v1/mihomo-linux-arm64-v1.gz"},
            {"name":"mihomo-linux-arm64-v1.gz","browser_download_url":"https://github.com/MetaCubeX/mihomo/releases/download/v2/other.gz"}
        ]}"#;
        let (_, assets, _) = parse_mihomo_release_json_assets(json).unwrap();
        assert_eq!(assets.len(), 2);
        assert_eq!(assets[0].name, "mihomo-linux-arm64-v1.gz");
        assert!(assets[1].name.contains("compatible"));
    }

    #[test]
    fn proxy_sub_url_validation_ssrf_and_payload_checks() {
        // Valid Clash / Sing-box subscription URLs
        for ok in [
            "https://sub.example.com/api/v1/client/subscribe?token=abc123XYZ&flag=clash",
            "http://airport.example.org:8443/link/MyLongToken987654?clash=1&emoji=true",
            "https://1.1.1.1/sub?token=publicip",
            "https://[2606:4700:4700::1111]/sub",
        ] {
            assert!(validate_sub_url(ok).is_ok(), "should accept valid URL: {ok}");
        }

        // Invalid schemes, SSRF targets, control/whitespace, shell metacharacters, oversized
        let too_long = format!("https://sub.example.com/{}", "a".repeat(MAX_SUB_URL_LEN));
        for bad in [
            "",
            "file:///etc/passwd",
            "ftp://example.com/sub.yaml",
            "gopher://example.com/1",
            "https://127.0.0.1/sub",
            "http://127.0.0.2:8080/sub",
            "https://127.1/sub",
            "https://0177.0.0.1/sub",
            "https://0x7f000001/sub",
            "https://2130706433/sub",
            "https://localhost/sub",
            "https://api.localhost/sub",
            "https://router.local/sub",
            "https://nas.lan/sub",
            "https://metadata.internal/sub",
            "https://singlelabel/sub",
            "http://10.0.0.1/sub",
            "http://172.16.0.5/sub",
            "http://192.168.10.1/sub",
            "http://169.254.169.254/latest/meta-data",
            "http://100.64.0.1/sub",
            "http://0.0.0.0/sub",
            "https://[::1]/sub",
            "https://[::ffff:127.0.0.1]/sub",
            "https://[fe80::1]/sub",
            "https://[fc00::1]/sub",
            "https://good.example.com@127.0.0.1/sub",
            "https://sub.example.com/sub with space",
            "https://sub.example.com/sub\nline2",
            "https://sub.example.com/sub\r\nHost: evil",
            "https://sub.example.com/sub;id",
            "https://sub.example.com/sub|cat",
            "https://sub.example.com/sub`id`",
            "https://sub.example.com/sub$(whoami)",
            "https://sub.example.com/sub'quote",
            "https://sub.example.com/sub\"quote",
            too_long.as_str(),
        ] {
            assert!(validate_sub_url(bad).is_err(), "MUST reject URL: {bad}");
        }

        // Redaction previews NEVER expose path, query, or token
        let secret_url = "https://sub.airport.example:8443/api/v1/subscribe/PathSecret998877?token=TopSecretToken42&flag=clash";
        assert_eq!(extract_sub_url_host(secret_url), "sub.airport.example");
        let preview = redact_sub_url(secret_url);
        assert_eq!(preview, "https://sub.airport.example:8443/***");
        assert!(!preview.contains("PathSecret998877"));
        assert!(!preview.contains("TopSecretToken42"));

        // Payload validation for mihomo (YAML) vs sing-box / xray-core (JSON object)
        assert!(validate_sub_payload("mihomo", "mixed-port: 7890\nmode: rule\nproxies:\n  - name: HK\n").is_ok());
        assert!(validate_sub_payload("mihomo", "<!DOCTYPE html><html><body>403</body></html>").is_err());
        assert!(validate_sub_payload("mihomo", "dm1lc3M6Ly9leGFtcGxlCg==").is_err());
        assert!(validate_sub_payload("sing-box", r#"{"inbounds":[],"outbounds":[]}"#).is_ok());
        assert!(validate_sub_payload("sing-box", "mixed-port: 7890\n").is_err());
        assert!(validate_sub_payload("xray-core", "[1,2,3]").is_err());

        // ELF64 aarch64 binary header verification
        let mut good_elf = [0u8; 24];
        good_elf[0..4].copy_from_slice(b"\x7fELF");
        good_elf[4] = 2; // ELFCLASS64
        good_elf[5] = 1; // ELFDATA2LSB
        good_elf[18..20].copy_from_slice(&183u16.to_le_bytes()); // EM_AARCH64
        assert!(verify_elf64_aarch64(&good_elf).is_ok());

        let mut x86_elf = good_elf;
        x86_elf[18..20].copy_from_slice(&62u16.to_le_bytes()); // EM_X86_64
        assert!(verify_elf64_aarch64(&x86_elf).is_err());
        assert!(verify_elf64_aarch64(b"#!/bin/sh\necho hi").is_err());
        assert!(verify_elf64_aarch64(&good_elf[..10]).is_err());

        // Mihomo release JSON parser prefers the exact standard arm64 asset, then compatible
        let rel_json = r#"{"tag_name":"v1.19.15","assets":[
            {"name":"mihomo-linux-amd64-v1.19.15.gz","browser_download_url":"https://github.com/MetaCubeX/mihomo/releases/download/v1.19.15/mihomo-linux-amd64-v1.19.15.gz"},
            {"name":"mihomo-linux-arm64-v1.19.15.gz","browser_download_url":"https://github.com/MetaCubeX/mihomo/releases/download/v1.19.15/mihomo-linux-arm64-v1.19.15.gz"},
            {"name":"mihomo-linux-arm64-compatible-v1.19.15.gz","browser_download_url":"https://github.com/MetaCubeX/mihomo/releases/download/v1.19.15/mihomo-linux-arm64-compatible-v1.19.15.gz"}
        ]}"#;
        let (tag, urls) = parse_mihomo_release_json(rel_json).expect("parse release json");
        assert_eq!(tag, "v1.19.15");
        assert!(urls[0].ends_with("mihomo-linux-arm64-v1.19.15.gz"));
        assert!(urls[1].ends_with("mihomo-linux-arm64-compatible-v1.19.15.gz"));
    }

    #[test]
    fn npu_tun_selection_ownership_and_ipsec_gw_reconcile() {
        use zwrt_netd::turbo::TunInterfaceInfo;
        let mk_tun = |name: &str, eligible: bool| TunInterfaceInfo {
            name: name.to_string(),
            tun_flags: 0x1001,
            is_tun: true,
            no_pi: eligible,
            vnet_hdr: false,
            xdp_fastpath_eligible: eligible,
            operstate: "up".to_string(),
            tx_queue_len: 500,
        };
        let cands = vec![
            mk_tun("tailscale0", true),
            mk_tun("wg0", true),
            mk_tun("xfrm0", true),
            mk_tun("zt0", true),
            mk_tun("tun0", true),
            mk_tun("Meta", true),
        ];
        // Pre-existing generic tun0 and VPN devices are never hijacked by unrelated engine.
        let pre = vec!["tun0".to_string(), "Meta".to_string(), "tailscale0".to_string()];
        assert_eq!(select_proxy_tun_dev(&cands, &pre, "sing-box"), None);
        // Owner engine still matches its own engine-named device (`Meta`).
        assert_eq!(select_proxy_tun_dev(&cands, &pre, "mihomo"), Some("Meta"));
        // Newly created generic `utun0` is picked while VPN prefixes remain excluded.
        let cands_new = vec![mk_tun("tailscale0", true), mk_tun("utun0", true)];
        assert_eq!(select_proxy_tun_dev(&cands_new, &pre, "sing-box"), Some("utun0"));
        // Multiple ambiguous new generic TUNs return None instead of picking first eligible.
        let cands_ambig = vec![mk_tun("utun0", true), mk_tun("tun1", true)];
        assert_eq!(select_proxy_tun_dev(&cands_ambig, &pre, "sing-box"), None);
        // Reconcile/refresh strictly respects recorded bound device and never falls back to first eligible.
        let multi = vec![mk_tun("tun0", true), mk_tun("utun0", true), mk_tun("Meta", true)];
        assert_eq!(select_existing_proxy_tun_dev(&multi, "mihomo", Some("utun0")), Some("utun0"));
        assert_eq!(select_existing_proxy_tun_dev(&multi, "mihomo", Some("utun9")), None);
        assert_eq!(select_existing_proxy_tun_dev(&[mk_tun("tun0", true), mk_tun("utun0", true)], "mihomo", None), None);
        assert_eq!(select_existing_proxy_tun_dev(&multi, "mihomo", None), Some("Meta"));
        assert_eq!(select_existing_proxy_tun_dev(&[mk_tun("wg0", true), mk_tun("xfrm0", true)], "mihomo", None), None);

        // Independent NPU ownership: engine B never disarms engine A.
        assert!(can_disarm_npu_owner(Some("mihomo"), "mihomo"));
        assert!(!can_disarm_npu_owner(Some("mihomo"), "xray-core"));
        assert!(!can_disarm_npu_owner(None, "xray-core"));

        // IPsec GW enabled suppresses reconcile; removing flag re-selects eligible running owner.
        let dir = super::super::shared::make_sysroot("npu_reconcile");
        fs::create_dir_all(dir.join("proc/4100")).unwrap();
        fs::write(dir.join("proc/4100/comm"), "mihomo\n").unwrap();
        fs::create_dir_all(dir.join("proc/4101")).unwrap();
        fs::write(dir.join("proc/4101/comm"), "sing-box\n").unwrap();
        let m_tun = ProxyEngineMeta {
            enabled: true,
            mode: "tun".to_string(),
            webui_port: 9090,
            tproxy_port: 7893,
            sub_url: String::new(),
            sub_updated_at: 0,
            npu_offload: true,
            direct_offload: false,
            direct_cidrs_v4: Vec::new(),
            direct_cidrs_v6: Vec::new(),
            fakeip4: None,
            fakeip6: None,
        };
        let m_tp = ProxyEngineMeta {
            mode: "tproxy".to_string(),
            ..m_tun.clone()
        };
        save_proxy_meta(Some(&dir), "mihomo", &m_tun).unwrap();
        save_proxy_meta(Some(&dir), "sing-box", &m_tp).unwrap();
        npu_tun::write_npu_tun_owner(Some(&dir), "mihomo", Some("Meta")).unwrap();
        fs::create_dir_all(dir.join("etc/ipsec-gw")).unwrap();
        fs::write(dir.join("etc/ipsec-gw/enabled"), "").unwrap();
        assert!(choose_reconcile_proxy_owner(Some(&dir)).is_none());

        fs::remove_file(dir.join("etc/ipsec-gw/enabled")).unwrap();
        let (owner, meta) = choose_reconcile_proxy_owner(Some(&dir)).expect("eligible owner");
        assert_eq!(owner, "mihomo");
        assert_eq!(meta.mode, "tun");

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn mihomo_sha256_gomemlimit_tproxy_fakeip6_boot_scan_and_ipsec_conflict() {
        let digest = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
        let rel_json = format!(
            r#"{{"tag_name":"v1.19.15","assets":[
                {{"name":"mihomo-linux-arm64-compatible-v1.19.15.gz","digest":"sha256:{digest}","browser_download_url":"https://github.com/MetaCubeX/mihomo/releases/download/v1.19.15/mihomo-linux-arm64-compatible-v1.19.15.gz"}},
                {{"name":"checksums.txt","browser_download_url":"https://github.com/MetaCubeX/mihomo/releases/download/v1.19.15/checksums.txt"}}
            ]}}"#
        );
        let (tag, assets, cs_urls) = parse_mihomo_release_json_assets(&rel_json).expect("assets");
        assert_eq!(tag, "v1.19.15");
        assert_eq!(assets[0].sha256.as_deref(), Some(digest));
        assert_eq!(cs_urls.len(), 1);
        let cs_txt = format!(
            "{digest}  ./mihomo-linux-arm64-compatible-v1.19.15.gz\n\
             deadbeef  other.gz\n"
        );
        assert_eq!(
            parse_sha256_checksums(&cs_txt, "mihomo-linux-arm64-compatible-v1.19.15.gz").as_deref(),
            Some(digest)
        );
        assert_eq!(parse_sha256_checksums(&cs_txt, "missing.gz"), None);
        assert_eq!(parse_sha256_digest_field("sha256:bad"), None);

        assert_eq!(compute_go_mem_limit_mib("MemTotal:       262144 kB\n"), 96);
        assert_eq!(compute_go_mem_limit_mib("MemTotal:       524288 kB\n"), 128);
        assert_eq!(compute_go_mem_limit_mib("MemTotal:      2097152 kB\n"), 256);
        assert_eq!(compute_go_mem_limit_mib(""), 96);

        let nft_v6 = render_tproxy_nft(7893, 1);
        let fakeip_pos = nft_v6.find("ip6 daddr fc00::/18").expect("fakeip6 rule");
        let res_pos = nft_v6.find("ip6 daddr @reserved_v6 return").expect("reserved_v6");
        assert!(fakeip_pos < res_pos, "fakeip6 must precede reserved_v6 bypass");
        let nft_v4_only = render_tproxy_nft_ex(7893, 1, None, false);
        assert!(!nft_v4_only.contains("tproxy ip6"));
        assert!(nft_v4_only.contains("tproxy ip to :7893"));

        let dir = super::super::shared::make_sysroot("boot_conflict");
        fs::write(dir.join("usr/bin/mihomo"), b"stub").unwrap();
        fs::write(dir.join("usr/bin/sing-box"), b"stub").unwrap();
        let m_on = ProxyEngineMeta {
            enabled: true,
            mode: "tproxy".to_string(),
            webui_port: 9090,
            tproxy_port: 7893,
            sub_url: String::new(),
            sub_updated_at: 0,
            npu_offload: true,
            direct_offload: false,
            direct_cidrs_v4: Vec::new(),
            direct_cidrs_v6: Vec::new(),
            fakeip4: None,
            fakeip6: None,
        };
        let m_off = ProxyEngineMeta { enabled: false, ..m_on.clone() };
        save_proxy_meta(Some(&dir), "mihomo", &m_on).unwrap();
        save_proxy_meta(Some(&dir), "sing-box", &m_off).unwrap();
        let boot_list = collect_boot_restore_cores(Some(&dir));
        assert_eq!(boot_list.len(), 1);
        assert_eq!(boot_list[0].0, "mihomo");
        restore_on_boot(Some(&dir));

        // 409 CONFLICT when starting TPROXY while IPsec-GW enabled; TUN mode remains allowed.
        fs::create_dir_all(dir.join("etc/ipsec-gw")).unwrap();
        fs::write(dir.join("etc/ipsec-gw/enabled"), "").unwrap();
        let start_tp = super::super::catalog::handle_app_config_post(
            &super::super::shared::make_post(r#"{"app":"mihomo","action":"start"}"#),
            Some(&dir),
            &crate::snapshot::BoardCapabilities::g100s_17n3(),
            "c1",
        );
        assert_eq!(start_tp.status, 409);
        let save_tp = super::super::catalog::handle_app_config_post(
            &super::super::shared::make_post(
                r#"{"app":"mihomo","action":"save","enabled":true,"mode":"tproxy","restart":true,"config_content":"mixed-port: 7890\n"}"#,
            ),
            Some(&dir),
            &crate::snapshot::BoardCapabilities::g100s_17n3(),
            "c2",
        );
        assert_eq!(save_tp.status, 409);
        assert!(!dir.join("etc/mihomo/config.yaml").exists());
        let save_tun = super::super::catalog::handle_app_config_post(
            &super::super::shared::make_post(
                r#"{"app":"mihomo","action":"save","enabled":true,"mode":"tun","restart":true,"config_content":"mixed-port: 7890\n"}"#,
            ),
            Some(&dir),
            &crate::snapshot::BoardCapabilities::g100s_17n3(),
            "c3",
        );
        assert_eq!(save_tun.status, 200);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn mihomo_boot_recovery_predicate_and_reconcile_trigger_consumption() {
        let dir = super::super::shared::make_sysroot("mihomo_recover");

        // Fresh router: no proxy-mihomo.json -> no boot recovery
        assert!(!needs_mihomo_boot_recovery(Some(&dir)));

        // Upgrade from v5.0.4: proxy-mihomo.json with enabled=true, binary missing -> needs recovery
        let m_on = ProxyEngineMeta {
            enabled: true,
            mode: "tproxy".to_string(),
            webui_port: 9090,
            tproxy_port: 7893,
            sub_url: "https://sub.example.com/clash?token=abc".to_string(),
            sub_updated_at: 1770000000,
            npu_offload: true,
            direct_offload: false,
            direct_cidrs_v4: Vec::new(),
            direct_cidrs_v6: Vec::new(),
            fakeip4: None,
            fakeip6: None,
        };
        save_proxy_meta(Some(&dir), "mihomo", &m_on).unwrap();
        assert!(needs_mihomo_boot_recovery(Some(&dir)));

        // Disabled meta without config.yaml -> no recovery
        let m_off = ProxyEngineMeta { enabled: false, ..m_on.clone() };
        save_proxy_meta(Some(&dir), "mihomo", &m_off).unwrap();
        assert!(!needs_mihomo_boot_recovery(Some(&dir)));

        // Disabled meta WITH non-empty config.yaml -> needs recovery (v5.0.4 upgrade with saved config)
        fs::create_dir_all(dir.join("etc/mihomo")).unwrap();
        fs::write(dir.join("etc/mihomo/config.yaml"), "mixed-port: 7890\n").unwrap();
        assert!(needs_mihomo_boot_recovery(Some(&dir)));

        // Binary preserved offline -> no network recovery needed!
        fs::write(dir.join("usr/bin/mihomo"), b"elf").unwrap();
        assert!(!needs_mihomo_boot_recovery(Some(&dir)));

        // Reconcile trigger write + atomic single-shot consume
        assert!(!take_reconcile_trigger(Some(&dir)));
        write_reconcile_trigger(Some(&dir), "sing-box tailscale");
        assert!(spawn_reconcile_if_triggered(Some(&dir)));
        assert!(!take_reconcile_trigger(Some(&dir)));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn reconcile_gen_counter_has_zero_lost_wakeups_under_concurrent_bumps() {
        use std::sync::{Arc, Barrier};

        let dir = super::super::shared::make_sysroot("reconcile_gen_race");
        let last_seen = Arc::new(AtomicU64::new(0));
        let in_flight = Arc::new(AtomicBool::new(false));
        let runs = Arc::new(AtomicU64::new(0));

        // 1. Initial bump -> generation 1
        write_reconcile_trigger(Some(&dir), "first");
        assert_eq!(ferro_pkg_restore::read_reconcile_gen(&dir), 1);
        assert!(has_pending_reconcile(Some(&dir), &last_seen));

        // 2. While pass 1 is mid-flight, another thread bumps `.gen` to 2 AND 3 concurrently!
        //    The driver MUST NOT lose the mid-flight wakeup and must execute a 2nd pass covering gen=3.
        let entered_pass1 = Arc::new(Barrier::new(2));
        let bumped_midflight = Arc::new(Barrier::new(2));
        let d_bg = dir.clone();
        let ls_bg = Arc::clone(&last_seen);
        let if_bg = Arc::clone(&in_flight);
        let runs_bg = Arc::clone(&runs);
        let b1 = Arc::clone(&entered_pass1);
        let b2 = Arc::clone(&bumped_midflight);

        assert!(!in_flight.swap(true, Ordering::AcqRel));
        let worker = thread::spawn(move || {
            run_reconcile_driver(Some(&d_bg), &ls_bg, &if_bg, || {
                let n = runs_bg.fetch_add(1, Ordering::AcqRel) + 1;
                if n == 1 {
                    b1.wait();
                    b2.wait();
                }
            });
        });

        entered_pass1.wait();
        // Concurrent bumps while worker is mid-flight (`in_flight == true`)
        assert!(in_flight.load(Ordering::Acquire));
        write_reconcile_trigger(Some(&dir), "second");
        write_reconcile_trigger(Some(&dir), "third");
        assert_eq!(ferro_pkg_restore::read_reconcile_gen(&dir), 3);
        bumped_midflight.wait();

        worker.join().unwrap();
        assert_eq!(runs.load(Ordering::Acquire), 2, "must coalesce and re-run for mid-flight bumps");
        assert_eq!(last_seen.load(Ordering::Acquire), 3);
        assert!(!in_flight.load(Ordering::Acquire));
        assert!(!has_pending_reconcile(Some(&dir), &last_seen));

        // 3. Backward compatibility: legacy `.trigger` file still wakes the driver even without `.gen` bump
        let legacy_path = dir.join("run/ferro/reconcile-apps.trigger");
        fs::create_dir_all(legacy_path.parent().unwrap()).unwrap();
        fs::write(&legacy_path, "legacy-script\n").unwrap();
        assert!(has_pending_reconcile(Some(&dir), &last_seen));
        assert!(!in_flight.swap(true, Ordering::AcqRel));
        run_reconcile_driver(Some(&dir), &last_seen, &in_flight, || {
            runs.fetch_add(1, Ordering::AcqRel);
        });
        assert_eq!(runs.load(Ordering::Acquire), 3);
        assert!(!legacy_path.exists());
        assert!(!in_flight.load(Ordering::Acquire));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn mihomo_init_script_supports_usr_sbin_and_upgrades_old_managed_script() {
        let script = render_mihomo_init_script();
        assert!(script.contains("/usr/bin/mihomo"), "{script}");
        assert!(script.contains("/usr/sbin/mihomo"), "{script}");
        assert!(script.contains("procd_set_param command \"$bin\""), "{script}");
        assert!(script.contains("QUIC_GO_DISABLE_GSO=1"), "{script}");

        // Realistic tmpfs threshold (`gz_max + 8 MiB` = 33 MiB, NOT 72 MiB!)
        assert_eq!(MIN_TMP_FREE_BYTES_MIHOMO, 33 * 1024 * 1024);

        // Old FerroOS-managed init script hardcoding `/usr/bin/mihomo` is upgraded in place
        let dir = super::super::shared::make_sysroot("mihomo_init_upgrade");
        let init_path = dir.join("etc/init.d/mihomo");
        fs::create_dir_all(init_path.parent().unwrap()).unwrap();
        fs::write(
            &init_path,
            "#!/bin/sh /etc/rc.common\n# Managed by FerroOS ferro-apid\n[ -x /usr/bin/mihomo ] || return 0\n",
        )
        .unwrap();
        ensure_mihomo_init_script(Some(&dir)).unwrap();
        let upgraded = fs::read_to_string(&init_path).unwrap();
        assert!(upgraded.contains("/usr/sbin/mihomo"), "{upgraded}");

        // Custom non-managed init script is preserved untouched
        fs::write(&init_path, "#!/bin/sh\n# custom user script\n").unwrap();
        fs::set_permissions(&init_path, fs::Permissions::from_mode(0o755)).unwrap();
        ensure_mihomo_init_script(Some(&dir)).unwrap();
        assert!(fs::read_to_string(&init_path).unwrap().contains("# custom user script"));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn cold_boot_tun_discovery_already_running_procd_ownership_and_dual_stack_route() {
        use zwrt_netd::turbo::TunInterfaceInfo;
        let mk_tun = |name: &str, eligible: bool| TunInterfaceInfo {
            name: name.to_string(),
            tun_flags: 0x1001,
            is_tun: true,
            no_pi: eligible,
            vnet_hdr: false,
            xdp_fastpath_eligible: eligible,
            operstate: "up".to_string(),
            tx_queue_len: 500,
        };

        // 1. Cold-boot adaptive backoff sums to exactly 8,000 ms
        let total_ms: u64 = TUN_POLL_BACKOFF_MS.iter().sum();
        assert_eq!(total_ms, 8_000);

        // 2. When `already_running == true` and `/var/run/ferro/npu_tun.owner` is absent (`None`):
        //    unambiguous single `utun0`/`tun0` alongside VPN devices (`tailscale0`/`wg0`/`xfrm0`/`zt0`) IS discovered!
        let only_singbox_tun = vec![
            mk_tun("tailscale0", true),
            mk_tun("wg0", true),
            mk_tun("xfrm0", true),
            mk_tun("zt0", true),
            mk_tun("utun0", true),
        ];
        assert_eq!(
            select_existing_proxy_tun_dev(&only_singbox_tun, "sing-box", None),
            Some("utun0")
        );
        // Delayed cold-boot TUN creation (appears on 4th poll attempt) is discovered by `poll_tun_with_backoff`
        let mut attempts = 0usize;
        let found = poll_tun_with_backoff(
            &[0, 0, 0, 0, 0],
            || {
                attempts += 1;
                if attempts >= 4 {
                    only_singbox_tun.clone()
                } else {
                    vec![mk_tun("tailscale0", true), mk_tun("wg0", true)]
                }
            },
            |tuns| select_existing_proxy_tun_dev(tuns, "sing-box", None).map(str::to_string),
        );
        assert_eq!(found.as_deref(), Some("utun0"));
        assert_eq!(attempts, 4);

        // 3. `ubus call service list` procd ownership parser
        let active_ubus = r#"{"mihomo":{"instances":{"instance1":{"running":true,"pid":4242}}}}"#;
        let stopped_ubus = r#"{"mihomo":{"instances":{"instance1":{"running":false}}}}"#;
        let empty_ubus = r#"{}"#;
        assert!(parse_ubus_service_running(active_ubus, "mihomo"));
        assert!(!parse_ubus_service_running(stopped_ubus, "mihomo"));
        assert!(!parse_ubus_service_running(empty_ubus, "mihomo"));
        assert!(!parse_ubus_service_running(active_ubus, "sing-box"));

        // 4. IPv4-only and IPv6-only default route detection
        let dir = super::super::shared::make_sysroot("dual_stack_route");
        fs::create_dir_all(dir.join("proc/net")).unwrap();
        fs::write(dir.join("proc/net/route"), "Iface\tDestination\tGateway\tFlags\tRefCnt\tUse\tMetric\tMask\tMTU\tWindow\tIRTT\n").unwrap();
        fs::write(dir.join("proc/net/ipv6_route"), "").unwrap();
        assert!(!has_default_route(Some(&dir)));

        // IPv6 RTF_REJECT (0x00200000) default route must NOT false-positive as reachable!
        fs::write(
            dir.join("proc/net/ipv6_route"),
            "00000000000000000000000000000000 00 00000000000000000000000000000000 00 00000000000000000000000000000000 ffffffff 00000001 00000000 00200001 pppoe-wan\n",
        )
        .unwrap();
        assert!(!has_default_route(Some(&dir)));

        // IPv6-only usable default route detected!
        fs::write(
            dir.join("proc/net/ipv6_route"),
            "00000000000000000000000000000000 00 00000000000000000000000000000000 00 fe800000000000000000000000000001 00000100 00000001 00000000 00000003 pppoe-wan\n",
        )
        .unwrap();
        assert!(has_default_route(Some(&dir)));

        // IPv4-only default route detected!
        fs::write(dir.join("proc/net/ipv6_route"), "").unwrap();
        fs::write(
            dir.join("proc/net/route"),
            "Iface\tDestination\tGateway\tFlags\tRefCnt\tUse\tMetric\tMask\tMTU\tWindow\tIRTT\n\
             pppoe-wan\t00000000\t0100000A\t0003\t0\t0\t0\t00000000\t0\t0\t0\n",
        )
        .unwrap();
        assert!(has_default_route(Some(&dir)));

        // 5. `mark_restore_npu_offload_rearmed` updates pkg-restore-state.json + runtime mirror
        let seeded = ferro_common::manifest::PkgRestoreState {
            schema: 1,
            state: ferro_common::manifest::RestoreOverallState::Completed,
            reason: Some("boot".to_string()),
            updated_at: 1_766_620_000,
            dismissed: false,
            npu_offload_rearmed: false,
            items: Vec::new(),
            raw_binaries: Vec::new(),
            geo_assets: Vec::new(),
        };
        ferro_pkg_restore::state::persist_state_locked(&dir, &seeded).unwrap();
        mark_restore_npu_offload_rearmed(Some(&dir));
        let updated = ferro_pkg_restore::read_restore_status(&dir).expect("restore state");
        assert!(updated.npu_offload_rearmed);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn wave3_proxy_class_a_tproxy_tun_vs_class_b_mixed_stop_and_mutex() {
        use std::collections::BTreeMap;
        let dir = super::super::shared::make_sysroot("w3_proxy_tx");
        fs::create_dir_all(dir.join("usr/sbin")).unwrap();
        fs::create_dir_all(dir.join("etc/mihomo")).unwrap();
        fs::create_dir_all(dir.join("etc/ipsec-gw")).unwrap();
        fs::write(dir.join("usr/sbin/mihomo"), b"stub").unwrap();
        let valid_yaml = "mixed-port: 7890\nallow-lan: true\nmode: rule\n";
        fs::write(dir.join("etc/mihomo/config.yaml"), valid_yaml).unwrap();

        let board = crate::snapshot::BoardCapabilities::g100s_17n3();
        let tx_manifest = dir.join("tmp/ferro-net-tx/manifest.json");
        let make_post = |body: &str| crate::http::HttpRequest {
            method: "POST".to_string(),
            target: "/api/system/app-config".to_string(),
            path: "/api/system/app-config".to_string(),
            query: String::new(),
            headers: BTreeMap::new(),
            body: body.as_bytes().to_vec(),
        };

        // 1. mode=mixed save -> Class B (zero /tmp/ferro-net-tx)
        let r_mixed = crate::app_store::handle_app_config_post(
            &make_post(r#"{"app":"mihomo","action":"save","mode":"mixed","content":"mixed-port: 7890\nmode: rule\n"}"#),
            Some(&dir),
            &board,
            "w3-px-mixed",
        );
        assert_eq!(r_mixed.status, 200, "{}", String::from_utf8_lossy(&r_mixed.body));
        assert!(!String::from_utf8_lossy(&r_mixed.body).contains(r#""tx_id""#));
        assert!(!tx_manifest.exists());

        // 2. save mode=tproxy with restart=false while disabled -> Class B (zero /tmp/ferro-net-tx)
        let r_save_off = crate::app_store::handle_app_config_post(
            &make_post(r#"{"app":"mihomo","action":"save","mode":"tproxy","restart":false}"#),
            Some(&dir),
            &board,
            "w3-px-save-off",
        );
        assert_eq!(r_save_off.status, 200, "{}", String::from_utf8_lossy(&r_save_off.body));
        assert!(!String::from_utf8_lossy(&r_save_off.body).contains(r#""tx_id""#));
        assert!(!tx_manifest.exists());

        // 3. TPROXY <-> IPsec-GW mutex -> 409 CONFLICT pre-commit with 0 disk writes & no tx dir
        fs::write(dir.join("etc/ipsec-gw/enabled"), "1\n").unwrap();
        let r_mutex = crate::app_store::handle_app_config_post(
            &make_post(r#"{"app":"mihomo","action":"start","mode":"tproxy"}"#),
            Some(&dir),
            &board,
            "w3-px-mutex",
        );
        assert_eq!(r_mutex.status, 409, "{}", String::from_utf8_lossy(&r_mutex.body));
        assert!(!tx_manifest.exists());
        let _ = fs::remove_file(dir.join("etc/ipsec-gw/enabled"));

        // 4. start in mode=tproxy -> Class A (tx_id + nested tx + manifest)
        let r_tproxy = crate::app_store::handle_app_config_post(
            &make_post(r#"{"app":"mihomo","action":"start","mode":"tproxy"}"#),
            Some(&dir),
            &board,
            "w3-px-tproxy",
        );
        assert_eq!(r_tproxy.status, 200, "{}", String::from_utf8_lossy(&r_tproxy.body));
        let tp_body = String::from_utf8_lossy(&r_tproxy.body);
        assert!(tp_body.contains(r#""tx_id":"tx-"#), "{tp_body}");
        assert!(tp_body.contains(r#""tx":{"#), "{tp_body}");
        assert!(tp_body.contains(r#""proxy""#), "{tp_body}");
        assert!(tx_manifest.exists());
        crate::infra::tx::rollback_tx(Some(&dir), None, None).unwrap();

        // 5. save with restart=true in mode=tun -> Class A
        let r_tun = crate::app_store::handle_app_config_post(
            &make_post(r#"{"app":"mihomo","action":"save","mode":"tun","restart":true}"#),
            Some(&dir),
            &board,
            "w3-px-tun",
        );
        assert_eq!(r_tun.status, 200, "{}", String::from_utf8_lossy(&r_tun.body));
        assert!(String::from_utf8_lossy(&r_tun.body).contains(r#""tx_id":"tx-"#));
        assert!(tx_manifest.exists());
        crate::infra::tx::rollback_tx(Some(&dir), None, None).unwrap();

        // 6. stop -> Class B (zero /tmp/ferro-net-tx)
        let r_stop = crate::app_store::handle_app_config_post(
            &make_post(r#"{"app":"mihomo","action":"stop"}"#),
            Some(&dir),
            &board,
            "w3-px-stop",
        );
        assert_eq!(r_stop.status, 200, "{}", String::from_utf8_lossy(&r_stop.body));
        assert!(!String::from_utf8_lossy(&r_stop.body).contains(r#""tx_id""#));
        assert!(!tx_manifest.exists());

        // 7. Empty config rejected pre-commit on start (0 disk writes & no tx dir)
        fs::write(dir.join("etc/mihomo/config.yaml"), "   \n").unwrap();
        let r_empty = crate::app_store::handle_app_config_post(
            &make_post(r#"{"app":"mihomo","action":"start","mode":"tproxy"}"#),
            Some(&dir),
            &board,
            "w3-px-empty",
        );
        assert_eq!(r_empty.status, 400, "{}", String::from_utf8_lossy(&r_empty.body));
        assert!(!tx_manifest.exists());

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn tproxy_direct_offload_renders_only_when_requested() {
        let plain = render_tproxy_nft_ex(7893, 1, None, true);
        assert!(!plain.contains("direct_v4"));
        assert!(!plain.contains("direct_v6"));
        assert!(!plain.contains("0x00000200"));

        let meta = ProxyEngineMeta {
            enabled: true,
            mode: "tproxy".to_string(),
            webui_port: 9090,
            tproxy_port: 7893,
            sub_url: String::new(),
            sub_updated_at: 0,
            npu_offload: true,
            direct_offload: true,
            direct_cidrs_v4: vec!["203.0.113.0/24".to_string()],
            direct_cidrs_v6: vec!["2001:db8::/48".to_string()],
            fakeip4: None,
            fakeip6: None,
        };
        let set = TproxyDirectSet::from_sources(
            &meta,
            "define cn = { 1.0.1.0/24 }\n",
            "define cn6 = { 2400:da00::/32 }\n",
        )
        .expect("direct set");
        assert!(set.v4.iter().any(|&(s, e)| {
            s == u32::from(Ipv4Addr::new(1, 0, 1, 0))
                && e == u32::from(Ipv4Addr::new(1, 0, 1, 255))
        }));
        assert!(set.v4.iter().any(|&(s, e)| {
            s == u32::from(Ipv4Addr::new(203, 0, 113, 0))
                && e == u32::from(Ipv4Addr::new(203, 0, 113, 255))
        }));
        assert!(set.v6.iter().any(|&(s, _)| s == u128::from("2400:da00::".parse::<Ipv6Addr>().unwrap())));

        let nft = render_tproxy_nft_with_direct(7893, 1, None, None, true, Some(&set));
        assert!(nft.contains("set direct_v4 {"));
        assert!(nft.contains("set direct_v6 {"));
        assert!(nft.contains("1.0.1.0-1.0.1.255"));
        assert!(nft.contains("203.0.113.0-203.0.113.255"));
        assert!(nft.contains("ip daddr @direct_v4 meta l4proto { tcp, udp } meta mark set meta mark & 0xffff00ff | 0x00000200 counter accept comment \"ferro:tproxy-direct-v4\""));
        assert!(!nft.contains("meta mark set (meta mark"));
        let fake4 = nft.find("ip daddr 198.18.0.0/15 meta l4proto { tcp, udp } tproxy ip to :7893").expect("v4 fakeip guard");
        let direct4_rule = nft.find("ip daddr @direct_v4 meta l4proto").expect("v4 direct rule");
        assert!(fake4 < direct4_rule, "Fake-IP v4 must be protected before DIRECT v4");
        let direct4 = nft.find("ip daddr @direct_v4 meta l4proto").expect("v4 direct rule");
        let tproxy4 = nft.find("meta nfproto ipv4 meta l4proto { tcp, udp } tproxy ip to :7893").expect("v4 tproxy rule");
        assert!(direct4 < tproxy4, "DIRECT v4 must precede TPROXY");
        let direct6 = nft.find("ip6 daddr @direct_v6 meta l4proto").expect("v6 direct rule");
        let tproxy6 = nft.find("meta nfproto ipv6 meta l4proto { tcp, udp } tproxy ip6 to :7893").expect("v6 tproxy rule");
        assert!(direct6 < tproxy6, "DIRECT v6 must precede TPROXY");
        let reserved6 = nft.find("ip6 daddr @reserved_v6 return").expect("reserved v6");
        assert!(reserved6 < direct6, "reserved_v6 bypass must precede DIRECT v6");
        assert!(nft.find("tproxy ip to :7893").unwrap() < tproxy6);

        // Empty sets are still created when opt-in is enabled, allowing a live
        // `nft add element inet ferro_tproxy direct_v4 { ... }` operator test.
        let empty_nft = render_tproxy_nft_with_direct(7893, 1, None, None, true, Some(&TproxyDirectSet::default()));
        assert!(empty_nft.contains("set direct_v4 {"));
        assert!(empty_nft.contains("ip daddr @direct_v4 meta l4proto"));
        assert!(!empty_nft.contains("elements = {\n            \n"));

        // Overlapping / adjacent ranges are merged in Rust before reaching nft.
        assert_eq!(merge_host_ranges_u32(vec![(10, 10), (11, 12), (20, 20), (21, 21)]), vec![(10, 12), (20, 21)]);
        assert_eq!(merge_host_ranges_u128(vec![(100, 100), (101, 105), (200, 200)]), vec![(100, 105), (200, 200)]);

        // nft set injection cannot use /0 (would bypass the proxy for the whole family).
        let ok = JsonParser::parse(r#"{"direct_cidrs_v4":["203.0.113.0/24","198.51.100.7/32"]}"#).unwrap();
        assert_eq!(parse_direct_cidr_array(&ok, "direct_cidrs_v4", false).unwrap(), vec![
            "203.0.113.0/24".to_string(), "198.51.100.7/32".to_string()
        ]);
        let bad_zero = JsonParser::parse(r#"{"direct_cidrs_v4":["0.0.0.0/0"]}"#).unwrap();
        assert!(parse_direct_cidr_array(&bad_zero, "direct_cidrs_v4", false).is_err());
        let bad_v6 = JsonParser::parse(r#"{"direct_cidrs_v6":["::/0"]}"#).unwrap();
        assert!(parse_direct_cidr_array(&bad_v6, "direct_cidrs_v6", true).is_err());
        let bad_type = JsonParser::parse(r#"{"direct_cidrs_v4":"203.0.113.0/24"}"#).unwrap();
        assert!(parse_direct_cidr_array(&bad_type, "direct_cidrs_v4", false).is_err());
    }

    #[test]
    fn tproxy_direct_meta_roundtrips_optional_fields() {
        let dir = super::super::shared::make_sysroot("tproxy_direct_meta");
        fs::create_dir_all(dir.join("etc/ferro")).unwrap();
        fs::write(
            dir.join("etc/ferro/proxy-mihomo.json"),
            r#"{"enabled":false,"mode":"tproxy","direct_offload":true,"direct_cidrs_v4":["203.0.113.0/24"],"direct_cidrs_v6":["2001:db8::/48"]}"#,
        )
        .unwrap();
        let meta = load_proxy_meta(Some(&dir), "mihomo");
        assert!(meta.direct_offload);
        assert_eq!(meta.direct_cidrs_v4, vec!["203.0.113.0/24".to_string()]);
        assert_eq!(meta.direct_cidrs_v6, vec!["2001:db8::/48".to_string()]);
        let json = render_proxy_meta_json(&meta);
        assert!(json.contains(r#""direct_offload":true"#));
        assert!(json.contains(r#""direct_cidrs_v4":["203.0.113.0/24"]"#));
        assert!(json.contains(r#""direct_cidrs_v6":["2001:db8::/48"]"#));
        save_proxy_meta(Some(&dir), "mihomo", &meta).unwrap();
        let again = load_proxy_meta(Some(&dir), "mihomo");
        assert_eq!(again.direct_offload, meta.direct_offload);
        assert_eq!(again.direct_cidrs_v4, meta.direct_cidrs_v4);
        assert_eq!(again.direct_cidrs_v6, meta.direct_cidrs_v6);
        let _ = fs::remove_dir_all(&dir);
    }
}
