// SPDX-License-Identifier: GPL-2.0-only
//! Global transparent proxy engines (`sing-box`, `xray-core`, `mihomo`):
//! SSRF/subscription checks, Mihomo installation, TPROXY nftables hooks, and action handler.

use std::fs::{self, OpenOptions};
use std::io::{Read, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, ToSocketAddrs};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use zte_ota::sha256::{is_valid_sha256_hex, sha256_file, sha256_hex_eq};
use zte_sys::json::JsonWriter;

use crate::crypto::random_hex_token;
use crate::http::HttpResponse;
use crate::infra::sys::{setsid_current, write_atomic_mode};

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
const MIN_TMP_FREE_BYTES_MIHOMO: u64 = 72 * 1024 * 1024;
const MIN_OVERLAY_FREE_BYTES_MIHOMO: u64 = 48 * 1024 * 1024;
const MAX_MIHOMO_GZ_BYTES: usize = 25 * 1024 * 1024;
const MAX_MIHOMO_BIN_BYTES: usize = 64 * 1024 * 1024;
const MIHOMO_MIRROR_PREFIX: &str = "https://ota.heroicus.cn/";
const MIHOMO_RELEASE_BASE: &str = "https://github.com/MetaCubeX/mihomo/releases";
const MIHOMO_API_LATEST: &str = "https://api.github.com/repos/MetaCubeX/mihomo/releases/latest";
const MIHOMO_API_TAGS: &str = "https://api.github.com/repos/MetaCubeX/mihomo/releases/tags";
const MIHOMO_INIT_SCRIPT: &str = "/etc/init.d/mihomo";
const TPROXY_OWNER_FILE: &str = "/var/run/ferro-tproxy-owner";
pub(super) const APP_RECONCILE_TRIGGER_PATH: &str = "/run/ferro/reconcile-apps.trigger";

static MIHOMO_BOOT_RECOVERY_STARTED: AtomicBool = AtomicBool::new(false);
static RECONCILE_IN_FLIGHT: AtomicBool = AtomicBool::new(false);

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

fn parse_mihomo_release_json_assets(
    json_str: &str,
) -> Option<(String, Vec<MihomoAsset>, Vec<String>)> {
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
        if !url.starts_with("https://github.com/MetaCubeX/mihomo/releases/download/")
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
            || !name.starts_with("mihomo-linux-arm64")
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
        if name.starts_with("mihomo-linux-arm64-compatible-v") && compat.is_none() {
            compat = Some(item);
        } else if name.starts_with("mihomo-linux-arm64-v") && std_a.is_none() {
            std_a = Some(item);
        } else if fallback.is_none() {
            fallback = Some(item);
        }
    }
    let mut out = Vec::new();
    for item in [compat, std_a, fallback].into_iter().flatten() {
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
\t[ -x /usr/bin/mihomo ] || return 0\n\
\tlocal mem_kb mem_mb limit_mb\n\
\tmem_kb=\"$(awk '/^MemTotal:/{print $2; exit}' /proc/meminfo 2>/dev/null)\"\n\
\tmem_mb=$(( ${mem_kb:-393216} / 1024 ))\n\
\tlimit_mb=$(( mem_mb / 4 ))\n\
\t[ \"$limit_mb\" -lt 96 ] && limit_mb=96\n\
\t[ \"$limit_mb\" -gt 256 ] && limit_mb=256\n\
\tprocd_open_instance\n\
\tprocd_set_param env QUIC_GO_DISABLE_GSO=1 \"GOMEMLIMIT=${limit_mb}MiB\"\n\
\tprocd_set_param command /usr/bin/mihomo -d /etc/mihomo -f /etc/mihomo/config.yaml\n\
\tprocd_set_param respawn 3600 5 5\n\
\tprocd_set_param stdout 0\n\
\tprocd_set_param stderr 1\n\
\tprocd_close_instance\n\
}\n"
    .to_string()
}

fn ensure_mihomo_init_script() {
    let p = Path::new(MIHOMO_INIT_SCRIPT);
    if !p.exists() {
        let _ = write_atomic_mode(p, render_mihomo_init_script().as_bytes(), 0o755);
    }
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
            .create(true)
            .truncate(true)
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
        .arg(src_gz)
        .env_remove("LD_PRELOAD")
        .stdin(Stdio::null())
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
            .create(true)
            .truncate(true)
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
                        return Err("解压后的二进制超过 64 MiB 安全上限".to_string());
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

fn fetch_mihomo_release_api(api_direct: &str) -> Option<(String, Vec<MihomoAsset>, Vec<String>)> {
    let api_mirror = format!("{MIHOMO_MIRROR_PREFIX}{api_direct}");
    for aurl in [api_mirror.as_str(), api_direct] {
        if let Ok(bytes) = run_curl_bounded_bytes(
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
                "8",
                "--max-time",
                "20",
                "--max-filesize",
                "524288",
                "-H",
                "Accept: application/vnd.github+json",
                "-A",
                "FerroOS-AppStore/4.2",
                "--",
                aurl,
            ],
            524_288,
            25_000,
            "mihomo-release-api",
        ) {
            if let Ok(s) = std::str::from_utf8(&bytes) {
                if let Some(parsed) = parse_mihomo_release_json_assets(s) {
                    return Some(parsed);
                }
            }
        }
    }
    None
}

fn fetch_checksum_text(direct_urls: &[String]) -> Option<String> {
    for direct in direct_urls {
        let mirror = format!("{MIHOMO_MIRROR_PREFIX}{direct}");
        for url in [mirror.as_str(), direct.as_str()] {
            if let Ok(bytes) = run_curl_bounded_bytes(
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
                    "8",
                    "--max-time",
                    "15",
                    "--max-filesize",
                    "65536",
                    "-A",
                    "FerroOS-AppStore/4.2",
                    "--",
                    url,
                ],
                65_536,
                20_000,
                "mihomo-checksums",
            ) {
                if let Ok(s) = String::from_utf8(bytes) {
                    if !s.trim().is_empty() {
                        return Some(s);
                    }
                }
            }
        }
    }
    None
}

fn install_mihomo_live(requested_tag: Option<&str>) -> Result<String, String> {
    install_mihomo_live_inner(requested_tag, false)
}

fn install_mihomo_live_inner(
    requested_tag: Option<&str>,
    skip_if_present: bool,
) -> Result<String, String> {
    let _ctl_guard = lock_proxy_ctl();
    if skip_if_present {
        let (_, bins, _, _, _) = proxy_engine_defaults("mihomo");
        if let Some(bin) = first_existing_path(None, bins) {
            ensure_mihomo_init_script();
            let probed = run_capture_clean(&bin, &["-v"])
                .and_then(|out| {
                    out.lines()
                        .next()
                        .map(|l| l.trim().to_string())
                        .filter(|l| !l.is_empty())
                })
                .unwrap_or_else(|| "existing".to_string());
            return Ok(probed);
        }
    }
    if let Some(avail) = crate::live_hw::fs_avail_bytes(Path::new("/tmp")) {
        if avail < MIN_TMP_FREE_BYTES_MIHOMO {
            return Err(format!(
                "临时目录 /tmp 可用空间不足 72 MiB（当前仅剩 {} MiB），无法下载解压 Mihomo",
                avail / (1024 * 1024)
            ));
        }
    }
    check_overlay_space_mihomo()?;

    let mut tag_resolved = String::new();
    let mut assets: Vec<MihomoAsset> = Vec::new();
    let mut checksum_urls: Vec<String> = Vec::new();

    if let Some(req_tag) = requested_tag {
        let api_tag = format!("{MIHOMO_API_TAGS}/{req_tag}");
        if let Some((tag, parsed_assets, cs_urls)) = fetch_mihomo_release_api(&api_tag) {
            tag_resolved = tag;
            assets = parsed_assets;
            checksum_urls = cs_urls;
        } else {
            tag_resolved = req_tag.to_string();
            for name in [
                format!("mihomo-linux-arm64-compatible-{req_tag}.gz"),
                format!("mihomo-linux-arm64-{req_tag}.gz"),
            ] {
                let url = format!("{MIHOMO_RELEASE_BASE}/download/{req_tag}/{name}");
                assets.push(MihomoAsset {
                    name,
                    url,
                    sha256: None,
                });
            }
        }
    } else if let Some((tag, parsed_assets, cs_urls)) = fetch_mihomo_release_api(MIHOMO_API_LATEST) {
        tag_resolved = tag;
        assets = parsed_assets;
        checksum_urls = cs_urls;
    } else {
        // Fallback: resolve latest tag via `version.txt`, then query its release API metadata.
        let ver_direct = format!("{MIHOMO_RELEASE_BASE}/latest/download/version.txt");
        let ver_mirror = format!("{MIHOMO_MIRROR_PREFIX}{ver_direct}");
        for vurl in [ver_mirror.as_str(), ver_direct.as_str()] {
            if let Ok(bytes) = run_curl_bounded_bytes(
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
                    "8",
                    "--max-time",
                    "15",
                    "--max-filesize",
                    "256",
                    "-A",
                    "FerroOS-AppStore/4.2",
                    "--",
                    vurl,
                ],
                256,
                18_000,
                "mihomo-version",
            ) {
                if let Ok(s) = std::str::from_utf8(&bytes) {
                    let cand = s.trim();
                    if is_valid_release_tag(cand) {
                        let api_tag = format!("{MIHOMO_API_TAGS}/{cand}");
                        if let Some((tag, parsed_assets, cs_urls)) =
                            fetch_mihomo_release_api(&api_tag)
                        {
                            tag_resolved = tag;
                            assets = parsed_assets;
                            checksum_urls = cs_urls;
                        } else {
                            tag_resolved = cand.to_string();
                            for name in [
                                format!("mihomo-linux-arm64-compatible-{cand}.gz"),
                                format!("mihomo-linux-arm64-{cand}.gz"),
                            ] {
                                let url = format!("{MIHOMO_RELEASE_BASE}/download/{cand}/{name}");
                                assets.push(MihomoAsset {
                                    name,
                                    url,
                                    sha256: None,
                                });
                            }
                        }
                        break;
                    }
                }
            }
        }
    }

    if assets.is_empty() {
        return Err("无法获取 Mihomo 最新版本信息，请检查路由器外网连通性或稍后重试".to_string());
    }

    // Fill missing SHA-256 digests from official checksum file assets (fail closed if unavailable).
    if assets.iter().any(|a| a.sha256.is_none()) {
        for cname in ["checksums.txt", "sha256sum.txt", "sha256sums.txt"] {
            let cu = format!("{MIHOMO_RELEASE_BASE}/download/{tag_resolved}/{cname}");
            if !checksum_urls.iter().any(|u| u == &cu) {
                checksum_urls.push(cu);
            }
        }
        if let Some(cs_text) = fetch_checksum_text(&checksum_urls) {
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

    let tmp_gz = PathBuf::from("/tmp/mihomo.new.gz");
    let tmp_bin = PathBuf::from("/tmp/mihomo.new");
    let _gz_guard = TempPathGuard(tmp_gz.clone());
    let _bin_guard = TempPathGuard(tmp_bin.clone());

    let mut downloaded = false;
    let mut last_err = String::from("下载 Mihomo 安装包失败");
    'outer: for (asset, expected_sha) in verified_assets {
        let mirror_url = format!("{MIHOMO_MIRROR_PREFIX}{}", asset.url);
        for url in [mirror_url.as_str(), asset.url.as_str()] {
            let _ = fs::remove_file(&tmp_gz);
            let label = redact_sub_url(url);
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
                    "26214400",
                    "-A",
                    "FerroOS-AppStore/4.2",
                    "--",
                    url,
                ],
                &tmp_gz,
                MAX_MIHOMO_GZ_BYTES,
                50_000,
                &label,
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

    let bin_sz = gunzip_file_bounded(&tmp_gz, &tmp_bin, MAX_MIHOMO_BIN_BYTES, 30_000)?;
    let _ = fs::remove_file(&tmp_gz);
    if bin_sz < 100 * 1024 {
        return Err("解压后的 Mihomo 二进制体积异常偏小，已中止安装".to_string());
    }

    let mut hdr = [0u8; 64];
    {
        let mut f =
            fs::File::open(&tmp_bin).map_err(|e| format!("无法打开解压后的 Mihomo 文件: {e}"))?;
        f.read_exact(&mut hdr)
            .map_err(|e| format!("无法读取 Mihomo ELF 文件头: {e}"))?;
    }
    verify_elf64_aarch64(&hdr)?;
    check_overlay_space_mihomo()?;

    // Stage inside /usr/bin on the same filesystem for atomic rename (avoids EXDEV across tmpfs->overlay).
    let stage_path = PathBuf::from(format!(
        "/usr/bin/.mihomo.new.{}.{}",
        std::process::id(),
        &random_hex_token()[..8]
    ));
    let _stage_guard = TempPathGuard(stage_path.clone());
    fs::copy(&tmp_bin, &stage_path).map_err(|e| {
        format!("写入 /usr/bin 失败（请检查 overlay 剩余闪存空间）: {e}")
    })?;
    fs::set_permissions(&stage_path, fs::Permissions::from_mode(0o755))
        .map_err(|e| format!("设置 Mihomo 可执行权限失败: {e}"))?;
    if let Ok(f) = fs::File::open(&stage_path) {
        let _ = f.sync_all();
    }
    fs::rename(&stage_path, Path::new("/usr/bin/mihomo"))
        .map_err(|e| format!("原子替换 /usr/bin/mihomo 失败: {e}"))?;
    let _ = fs::create_dir_all("/etc/mihomo");
    let _ = fs::remove_file(&tmp_bin);
    ensure_mihomo_init_script();

    let probed_ver = run_capture_clean("/usr/bin/mihomo", &["-v"])
        .and_then(|out| {
            out.lines()
                .next()
                .map(|l| l.trim().to_string())
                .filter(|l| !l.is_empty())
        })
        .unwrap_or_else(|| tag_resolved.clone());
    Ok(probed_ver)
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

fn save_proxy_meta(sysroot: Option<&Path>, app: &str, meta: &ProxyEngineMeta) -> Result<(), String> {
    let mut w = JsonWriter::with_capacity(256 + meta.sub_url.len());
    w.begin_obj();
    w.kv_bool("enabled", meta.enabled);
    w.kv_str("mode", &meta.mode);
    w.kv_u64("webui_port", meta.webui_port as u64);
    w.kv_u64("tproxy_port", meta.tproxy_port as u64);
    w.kv_bool("npu_offload", meta.npu_offload);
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
    write_atomic_0600(
        &resolve_path(sysroot, &format!("/etc/ferro/proxy-{app}.json")),
        &w.into_string(),
    )
}

/// Render optional `table inet ferro_tproxy` nftables ruleset for transparent proxy engines
/// (`mode == "tproxy"`), matching IPv6 Fake-IP before `reserved_v6` bypass and skipping IPv6
/// TPROXY redirect when `enable_v6` is false.
fn render_tproxy_nft_ex(
    tproxy_port: u16,
    fwmark: u32,
    fakeip6: Option<&str>,
    enable_v6: bool,
) -> String {
    let f6 = fakeip6
        .filter(|s| npu_tun::parse_cidr6(s).is_some_and(|x| x.4 >= 1))
        .unwrap_or("fc00::/18");
    let v6_fakeip_rule = if enable_v6 {
        format!(
            "        ip6 daddr {f6} meta l4proto {{ tcp, udp }} tproxy ip6 to :{tproxy_port} meta mark set 0x{fwmark:x} accept\n"
        )
    } else {
        String::new()
    };
    let v6_tproxy_rule = if enable_v6 {
        format!(
            "        meta nfproto ipv6 meta l4proto {{ tcp, udp }} tproxy ip6 to :{tproxy_port} meta mark set 0x{fwmark:x} accept\n"
        )
    } else {
        String::new()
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
    chain prerouting {{\n\
        type filter hook prerouting priority mangle; policy accept;\n\
        iifname != \"br-lan\" return\n\
        meta mark 0xff return\n\
        ip daddr @reserved_v4 return\n\
{v6_fakeip_rule}\
        ip6 daddr @reserved_v6 return\n\
        meta nfproto ipv4 meta l4proto {{ tcp, udp }} tproxy ip to :{tproxy_port} meta mark set 0x{fwmark:x} accept\n\
{v6_tproxy_rule}\
    }}\n\
}}\n"
    )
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
) -> Result<(), String> {
    if !enable {
        let _ = run_clean_status_timeout(
            "nft",
            &["delete", "table", "inet", "ferro_tproxy"],
            5_000,
        );
        let _ = run_clean_status_timeout(
            "ip",
            &["rule", "del", "fwmark", "0x1", "lookup", "100"],
            5_000,
        );
        let _ = run_clean_status_timeout(
            "ip",
            &["-6", "rule", "del", "fwmark", "0x1", "lookup", "100"],
            5_000,
        );
        let _ = fs::remove_file(TPROXY_OWNER_FILE);
        return Ok(());
    }
    let _ = run_clean_status_timeout(
        "ip",
        &["rule", "del", "fwmark", "0x1", "lookup", "100"],
        5_000,
    );
    run_clean_status_timeout(
        "ip",
        &["rule", "add", "fwmark", "0x1", "lookup", "100"],
        5_000,
    )?;
    if let Err(e) = run_clean_status_timeout(
        "ip",
        &["route", "replace", "local", "0.0.0.0/0", "dev", "lo", "table", "100"],
        5_000,
    ) {
        let _ = apply_tproxy_hooks_live(false, tproxy_port, None, None);
        return Err(e);
    }
    let _ = run_clean_status_timeout(
        "ip",
        &["-6", "rule", "del", "fwmark", "0x1", "lookup", "100"],
        5_000,
    );
    let v6_ok = match run_clean_status_timeout(
        "ip",
        &["-6", "rule", "add", "fwmark", "0x1", "lookup", "100"],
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
                    &["-6", "rule", "del", "fwmark", "0x1", "lookup", "100"],
                    5_000,
                );
                false
            }
        }
        Err(_) => false,
    };
    let script = render_tproxy_nft_ex(tproxy_port, 1, fakeip6, v6_ok);
    if let Err(e) = run_nft_stdin(&script) {
        let _ = apply_tproxy_hooks_live(false, tproxy_port, None, None);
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

/// Select the bound TUN interface during reconcile/refresh without any first-eligible fallback.
/// When `recorded_tun` is present, ONLY that exact device is accepted; when absent (legacy 1-line
/// owner file or post-IPsec reconcile), only an unambiguous engine-preferred name is accepted.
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
}

fn poll_proxy_tun_dev(pre_existing: &[String], app: &str) -> Option<String> {
    for attempt in 0..6 {
        let tuns = zwrt_netd::turbo::discover_tun_interfaces();
        if let Some(dev) = select_proxy_tun_dev(&tuns, pre_existing, app) {
            return Some(dev.to_string());
        }
        if attempt < 5 {
            thread::sleep(Duration::from_millis(250));
        }
    }
    None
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

fn activate_and_record_npu_offload(
    app: &str,
    mode: &str,
    dev: &str,
    fakeip4: Option<&str>,
    fakeip6: Option<&str>,
    bypass_ports: &[u16],
) -> Result<npu_tun::NpuArmOutcome, String> {
    let outcome = npu_tun::arm_npu_tun_offload(mode, Some(dev), fakeip4, fakeip6, bypass_ports)?;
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
    Ok(outcome)
}

/// Run a closure while holding `PROXY_CTL_LOCK` so IPsec GW and proxy transitions serialize cleanly.
/// Callers holding `IPSEC_GW_LOCK` must preserve strict lock order: `IPSEC_GW_LOCK → PROXY_CTL_LOCK`.
pub(crate) fn with_proxy_ctl_lock<T>(f: impl FnOnce() -> T) -> T {
    let _ctl_guard = lock_proxy_ctl();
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
    let _ = thread::Builder::new()
        .name("ferro-mihomo-recover".to_string())
        .stack_size(256 * 1024)
        .spawn(|| {
            let (_, bins, procs, _, _) = proxy_engine_defaults("mihomo");
            append_mihomo_recovery_log(
                "检测到已保留的 Mihomo 配置但缺少 /usr/bin/mihomo，正在等待网络就绪后自动拉回内核…",
            );
            for _ in 0..30 {
                if first_existing_path(None, bins).is_some() {
                    break;
                }
                if run_capture_clean("ip", &["route", "show", "default"])
                    .is_some_and(|s| !s.trim().is_empty())
                {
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
                let meta = load_proxy_meta(None, "mihomo");
                if meta.enabled
                    && ensure_proxy_config_nonempty(None, "mihomo").is_ok()
                    && scan_proc_for_names(Path::new("/proc"), procs).is_none()
                {
                    match control_proxy_engine_live("mihomo", "start", &meta) {
                        Ok(_) => {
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
                    "自动拉回未完成（已保留全部配置与订阅，请联网后在「安全与代理 → 全局代理」点击「一键恢复内核」）",
                );
            }
        });
}

/// Signal `ferro-apid` to reconcile newly restored app packages (`sing-box`, `xray-core`,
/// `mihomo`, `frpc`, `lucky`) once `restore-user-packages` or APK install finishes.
pub(crate) fn write_reconcile_trigger(sysroot: Option<&Path>, reason: &str) {
    let p = resolve_path(sysroot, APP_RECONCILE_TRIGGER_PATH);
    if let Some(parent) = p.parent() {
        let _ = fs::create_dir_all(parent);
    }
    let _ = fs::write(&p, format!("{reason}\n"));
}

/// Atomically consume `/run/ferro/reconcile-apps.trigger` (single `unlink`, O(1) on tmpfs).
pub(super) fn take_reconcile_trigger(sysroot: Option<&Path>) -> bool {
    let p = resolve_path(sysroot, APP_RECONCILE_TRIGGER_PATH);
    fs::remove_file(&p).is_ok()
}

/// Consume the post-package-restore trigger if present and run `restore_on_boot` off-loop.
pub(crate) fn spawn_reconcile_if_triggered(sysroot: Option<&Path>) -> bool {
    if !take_reconcile_trigger(sysroot) {
        return false;
    }
    if sysroot.is_some() {
        return true;
    }
    if RECONCILE_IN_FLIGHT.swap(true, Ordering::AcqRel) {
        return true;
    }
    let spawned = thread::Builder::new()
        .name("ferro-app-reconcile".to_string())
        .stack_size(256 * 1024)
        .spawn(|| {
            restore_on_boot(None);
            RECONCILE_IN_FLIGHT.store(false, Ordering::Release);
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
            ensure_mihomo_init_script();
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
                if !ipsec_active
                    && apply_tproxy_hooks_live(
                        true,
                        meta.tproxy_port,
                        meta.fakeip6.as_deref(),
                        Some(core),
                    )
                    .is_ok()
                {
                    npu_tun::apply_proxy_sys_tuning(None);
                    tproxy_restored = true;
                }
            } else if meta.npu_offload && !ipsec_active && matches!(meta.mode.as_str(), "tun" | "mixed") {
                if other_live_npu_owner(core).is_some() {
                    npu_tun::apply_proxy_sys_tuning(None);
                } else {
                    let recorded_tun = npu_tun::read_npu_tun_binding(None)
                        .filter(|(owner, _)| owner == core)
                        .and_then(|(_, dev)| dev);
                    let tuns = zwrt_netd::turbo::discover_tun_interfaces();
                    if let Some(dev) =
                        select_existing_proxy_tun_dev(&tuns, core, recorded_tun.as_deref())
                    {
                        if activate_and_record_npu_offload(
                            core,
                            &meta.mode,
                            dev,
                            meta.fakeip4.as_deref(),
                            meta.fakeip6.as_deref(),
                            &[],
                        )
                        .is_ok()
                        {
                            npu_tun::apply_proxy_sys_tuning(Some(dev));
                        }
                    } else {
                        npu_tun::apply_proxy_sys_tuning(None);
                    }
                }
            }
        } else if control_proxy_engine_live(core, "start", &meta).is_ok() && meta.mode == "tproxy" {
            npu_tun::apply_proxy_sys_tuning(None);
            tproxy_restored = true;
        }
    }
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
    let (cfg_path, bins, proc_names, _, _) = proxy_engine_defaults(app);
    if app == "mihomo" && matches!(action, "start" | "restart") {
        ensure_mihomo_init_script();
    }
    let init_opt = proxy_init_script(app);
    let pid_path = format!("/var/run/ferro-{app}.pid");
    let log_path = format!("/tmp/ferro-proxy-{app}.log");

    match action {
        "stop" => {
            let npu_note = disarm_if_npu_owner(app);
            stop_single_proxy_process_live(app);
            if should_teardown_tproxy(None, app) {
                let _ = apply_tproxy_hooks_live(false, meta.tproxy_port, None, None);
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
                    let _ = apply_tproxy_hooks_live(false, meta.tproxy_port, None, None);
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
            if let Some(init) = init_opt {
                let _ = run_clean_status_timeout(init, &["enable"], 5_000);
                if run_clean_status_timeout(init, &["start"], 10_000).is_ok() {
                    let init_deadline = Instant::now() + Duration::from_millis(800);
                    while Instant::now() < init_deadline {
                        if scan_proc_for_names(Path::new("/proc"), proc_names).is_some() {
                            launched_alive = true;
                            break;
                        }
                        thread::sleep(Duration::from_millis(100));
                    }
                }
            }

            // Fallback to direct detached launch if no init script OR init script exited 0 without spawning!
            if !launched_alive {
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
                        let _ = apply_tproxy_hooks_live(false, meta.tproxy_port, None, None);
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
                    let _ = apply_tproxy_hooks_live(false, meta.tproxy_port, None, None);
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
                ) {
                    let note = disarm_if_npu_owner(app)
                        .map(|n| format!("（{n}）"))
                        .unwrap_or_default();
                    stop_single_proxy_process_live(app);
                    return Err(format!("{e}{note}"));
                }
            } else if should_teardown_tproxy(None, app) {
                let _ = apply_tproxy_hooks_live(false, meta.tproxy_port, None, None);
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
) -> Result<AppDetailReply, HttpResponse> {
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
            return Ok(AppDetailReply {
                action: "install_mihomo".to_string(),
                applied_live: false,
                message: "测试模式已校验 Mihomo 安装参数（未发起网络下载）".to_string(),
                use_live_sysroot: false,
                tailscale_login_url_fallback: None,
                version: Some(ver.to_string()),
            });
        }
        return match install_mihomo_live(requested_tag.as_deref()) {
            Ok(ver) => {
                let meta = load_proxy_meta(None, "mihomo");
                let has_cfg = ensure_proxy_config_nonempty(None, "mihomo").is_ok();
                let (_, _, procs, _, _) = proxy_engine_defaults("mihomo");
                let msg = if meta.enabled
                    && has_cfg
                    && scan_proc_for_names(Path::new("/proc"), procs).is_none()
                {
                    match control_proxy_engine_live("mihomo", "start", &meta) {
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
                Ok(AppDetailReply {
                    action: "install_mihomo".to_string(),
                    applied_live: true,
                    message: msg,
                    use_live_sysroot: true,
                    tailscale_login_url_fallback: None,
                    version: Some(ver),
                })
            }
            Err(e) => Err(HttpResponse::error_json(500, "INSTALL_ERROR", &e, req_id)),
        };
    }

    let (cfg_path, _, procs, _, _) = proxy_engine_defaults(app);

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
            {
                let _guard = lock_store();
                let mut meta = load_proxy_meta(sysroot, app);
                meta.sub_url = sub_url;
                meta.sub_updated_at = now_ts;
                if let Err(e) = save_proxy_meta(sysroot, app, &meta) {
                    return Err(HttpResponse::error_json(500, "CONFIG_WRITE_ERROR", &e, req_id));
                }
            }
            let msg = format!("测试模式已校验并保存订阅地址（{preview}，未发起网络请求）");
            return Ok(AppDetailReply {
                action: "fetch_sub".to_string(),
                applied_live: false,
                message: msg,
                use_live_sysroot: false,
                tailscale_login_url_fallback: None,
                version: None,
            });
        }

        let payload = match fetch_sub_live(app, &sub_url) {
            Ok(p) => p,
            Err(e) => return Err(HttpResponse::error_json(502, "SUB_FETCH_ERROR", &e, req_id)),
        };
        let kb = (payload.len() + 1023) / 1024;
        let (prev_cfg, prev_meta, updated_meta) = {
            let _guard = lock_store();
            let full_cfg_path = resolve_path(None, cfg_path);
            let prev_cfg = fs::read_to_string(&full_cfg_path).ok();
            let prev_meta = load_proxy_meta(None, app);
            if let Err(e) = write_atomic_0600(&full_cfg_path, &payload) {
                return Err(HttpResponse::error_json(500, "CONFIG_WRITE_ERROR", &e, req_id));
            }
            let mut meta = prev_meta.clone();
            meta.sub_url = sub_url;
            meta.sub_updated_at = now_ts;
            if let Err(e) = save_proxy_meta(None, app, &meta) {
                if let Some(ref old) = prev_cfg {
                    let _ = write_atomic_0600(&full_cfg_path, old);
                } else {
                    let _ = fs::remove_file(&full_cfg_path);
                }
                return Err(HttpResponse::error_json(500, "CONFIG_WRITE_ERROR", &e, req_id));
            }
            (prev_cfg, prev_meta, meta)
        };

        let was_running = scan_proc_for_names(Path::new("/proc"), procs).is_some();
        let npu_note = if was_running {
            match control_proxy_engine_live(app, "restart", &updated_meta) {
                Ok(note) => note,
                Err(e) => {
                    {
                        let _guard = lock_store();
                        let full_cfg_path = resolve_path(None, cfg_path);
                        if let Some(ref old) = prev_cfg {
                            let _ = write_atomic_0600(&full_cfg_path, old);
                        } else {
                            let _ = fs::remove_file(&full_cfg_path);
                        }
                        let _ = save_proxy_meta(None, app, &prev_meta);
                    }
                    if prev_cfg.is_some() {
                        let _ = control_proxy_engine_live(app, "restart", &prev_meta);
                    }
                    return Err(HttpResponse::error_json(
                        500,
                        "SERVICE_CONTROL_ERROR",
                        &format!("{e}（已回滚至上一份订阅配置）"),
                        req_id,
                    ));
                }
            }
        } else {
            None
        };
        let mut msg = if was_running {
            format!("订阅已拉取（{kb} KB · {preview}），并已自动重载运行中的 {app}")
        } else {
            format!("订阅已拉取（{kb} KB · {preview}）并写入 {cfg_path}，点击「启动核心」生效")
        };
        if let Some(note) = npu_note {
            msg.push_str(&format!("（{note}）"));
        }
        return Ok(AppDetailReply {
            action: "fetch_sub".to_string(),
            applied_live: true,
            message: msg,
            use_live_sysroot: true,
            tailscale_login_url_fallback: None,
            version: None,
        });
    }

    let explicit_restart = if root.has_key("restart") {
        root.get("restart").and_then(|v| v.as_bool_flex())
    } else {
        None
    };

    let (meta, prev_enabled) = {
        let _guard = lock_store();
        let mut meta = load_proxy_meta(sysroot, app);
        let prev_enabled = meta.enabled;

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
            // Reject starting TPROXY while IPsec-GW is active BEFORE writing config or meta.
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
                    if let Err(e) = write_atomic_0600(&full_cfg_path, cfg_text) {
                        return Err(HttpResponse::error_json(500, "CONFIG_WRITE_ERROR", &e, req_id));
                    }
                }
            }
            if let Err(e) = save_proxy_meta(sysroot, app, &meta) {
                return Err(HttpResponse::error_json(500, "CONFIG_WRITE_ERROR", &e, req_id));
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
            let _ = save_proxy_meta(sysroot, app, &meta);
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
            let _ = save_proxy_meta(sysroot, app, &meta);
        }
        (meta, prev_enabled)
    };

    let (applied_live, npu_note) = if sysroot.is_none() {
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
        if let Some(ctl_act) = ctl_act_opt {
            match control_proxy_engine_live(app, ctl_act, &meta) {
                Ok(note) => (true, note),
                Err(e) => {
                    if matches!(action, "start" | "save") && matches!(ctl_act, "start" | "restart") {
                        {
                            let _g = lock_store();
                            let mut reverted = meta.clone();
                            reverted.enabled = prev_enabled;
                            let _ = save_proxy_meta(None, app, &reverted);
                        }
                        if !prev_enabled {
                            let _ = ensure_proxy_uci_enabled(None, app, cfg_path, false);
                            if let Some(init) = proxy_init_script(app) {
                                let _ = run_clean_status_timeout(init, &["disable"], 5_000);
                            }
                        }
                    }
                    return Err(HttpResponse::error_json(500, "SERVICE_CONTROL_ERROR", &e, req_id));
                }
            }
        } else {
            (false, None)
        }
    } else {
        (false, None)
    };

    let mut msg = match action {
        "stop" => format!("{app} 代理核心已停止"),
        "start" => format!("{app} 代理核心已启动"),
        "restart" => format!("{app} 代理核心已重启"),
        _ => format!("{app} 配置已保存"),
    };
    if let Some(note) = npu_note {
        msg.push_str(&format!("（{note}）"));
    }
    Ok(AppDetailReply {
        action: action.to_string(),
        applied_live,
        message: msg,
        use_live_sysroot: false,
        tailscale_login_url_fallback: None,
        version: None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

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

        // Mihomo release JSON parser prefers `-compatible` and falls back to standard arm64 `.gz`
        let rel_json = r#"{"tag_name":"v1.19.15","assets":[
            {"name":"mihomo-linux-amd64-v1.19.15.gz","browser_download_url":"https://github.com/MetaCubeX/mihomo/releases/download/v1.19.15/mihomo-linux-amd64-v1.19.15.gz"},
            {"name":"mihomo-linux-arm64-v1.19.15.gz","browser_download_url":"https://github.com/MetaCubeX/mihomo/releases/download/v1.19.15/mihomo-linux-arm64-v1.19.15.gz"},
            {"name":"mihomo-linux-arm64-compatible-v1.19.15.gz","browser_download_url":"https://github.com/MetaCubeX/mihomo/releases/download/v1.19.15/mihomo-linux-arm64-compatible-v1.19.15.gz"}
        ]}"#;
        let (tag, urls) = parse_mihomo_release_json(rel_json).expect("parse release json");
        assert_eq!(tag, "v1.19.15");
        assert!(urls[0].ends_with("mihomo-linux-arm64-compatible-v1.19.15.gz"));
        assert!(urls[1].ends_with("mihomo-linux-arm64-v1.19.15.gz"));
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
}
