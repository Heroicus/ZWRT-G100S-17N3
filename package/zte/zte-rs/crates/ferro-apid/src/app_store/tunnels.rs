// SPDX-License-Identifier: GPL-2.0-only
//! Mesh VPN and tunneling plugin backends: Tailscale, ZeroTier, and FRPC.

use std::collections::BTreeSet;
use std::fs;
use std::path::Path;

use zte_sys::json::JsonWriter;

use crate::http::HttpResponse;

use super::shared::{
    first_existing_path, has_control_chars, is_truthy, is_valid_cidr, is_valid_domain,
    is_valid_host_or_ip, is_valid_hostname, is_valid_proxy_name, is_valid_zerotier_nwid,
    lock_store, resolve_path, run_capture_clean, run_clean_status, run_clean_status_timeout,
    sanitize_app_log_line, spawn_detached_logged, stop_by_pidfile_or_proc, write_atomic_0600,
    AppDetailReply, JVal, JsonParser, UciDoc,
};

const MAX_FRPC_PROXIES: usize = 128;
const MAX_ZEROTIER_NETS: usize = 32;

// ===========================================================================
// 1. Tailscale
// ===========================================================================

#[derive(Clone, Debug, Default)]
pub(super) struct TailscalePref {
    pub(super) enabled: Option<bool>,
    pub(super) hostname: String,
    pub(super) advertise_routes: String,
    pub(super) advertise_exit_node: bool,
    pub(super) accept_routes: bool,
    pub(super) accept_dns: bool,
    pub(super) has_auth_key: bool,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct TailscalePeer {
    pub hostname: String,
    pub dns_name: String,
    pub ip: String,
    pub os: String,
    pub online: bool,
    pub rx_bytes: u64,
    pub tx_bytes: u64,
    pub direct: bool,
    pub relay: String,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct TailscaleLiveStatus {
    pub backend_state: String,
    pub online: bool,
    pub hostname: String,
    pub tailscale_ip: String,
    pub tailscale_ips: Vec<String>,
    pub login_url: String,
    pub peers: Vec<TailscalePeer>,
}

/// Parse `tailscale status --json` output into structured live state and peers.
pub fn parse_tailscale_status_json(raw: &str) -> TailscaleLiveStatus {
    let mut st = TailscaleLiveStatus::default();
    let Some(root) = JsonParser::parse(raw) else {
        return st;
    };
    st.backend_state = root
        .get("BackendState")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();
    st.login_url = root
        .get("AuthURL")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();
    if let Some(self_obj) = root.get("Self") {
        st.online = self_obj
            .get("Online")
            .and_then(|v| v.as_bool_flex())
            .unwrap_or(st.backend_state == "Running");
        st.hostname = self_obj
            .get("HostName")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string();
        if let Some(ips) = self_obj.get("TailscaleIPs").and_then(|v| v.as_arr()) {
            for item in ips {
                if let Some(ip) = item.as_str() {
                    if !ip.is_empty() {
                        st.tailscale_ips.push(ip.to_string());
                    }
                }
            }
        }
    } else {
        st.online = st.backend_state == "Running";
    }
    st.tailscale_ip = st.tailscale_ips.first().cloned().unwrap_or_default();

    if let Some(peer_entries) = root.get("Peer").and_then(|v| v.as_obj()) {
        for (_, pval) in peer_entries {
            let hostname = pval
                .get("HostName")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string();
            let dns_name = pval
                .get("DNSName")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .trim_end_matches('.')
                .to_string();
            let ip = pval
                .get("TailscaleIPs")
                .and_then(|v| v.as_arr())
                .and_then(|a| a.first())
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string();
            let os = pval
                .get("OS")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string();
            let online = pval
                .get("Online")
                .and_then(|v| v.as_bool_flex())
                .unwrap_or(false);
            let rx_bytes = pval
                .get("RxBytes")
                .and_then(|v| v.as_u64_flex())
                .unwrap_or(0);
            let tx_bytes = pval
                .get("TxBytes")
                .and_then(|v| v.as_u64_flex())
                .unwrap_or(0);
            let direct = pval
                .get("CurAddr")
                .and_then(|v| v.as_str())
                .map(|s| !s.is_empty())
                .unwrap_or(false);
            let relay = pval
                .get("Relay")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string();
            st.peers.push(TailscalePeer {
                hostname,
                dns_name,
                ip,
                os,
                online,
                rx_bytes,
                tx_bytes,
                direct,
                relay,
            });
        }
        st.peers.sort_by(|a, b| {
            b.online
                .cmp(&a.online)
                .then_with(|| a.hostname.cmp(&b.hostname))
        });
    }
    st
}

pub(super) fn load_tailscale_pref(sysroot: Option<&Path>) -> TailscalePref {
    let path = resolve_path(sysroot, "/etc/ferro/app-tailscale.json");
    let Ok(raw) = fs::read_to_string(&path) else {
        return TailscalePref::default();
    };
    let Some(root) = JsonParser::parse(&raw) else {
        return TailscalePref::default();
    };
    TailscalePref {
        enabled: root.get("enabled").and_then(|v| v.as_bool_flex()),
        hostname: root
            .get("hostname")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string(),
        advertise_routes: root
            .get("advertise_routes")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string(),
        advertise_exit_node: root
            .get("advertise_exit_node")
            .and_then(|v| v.as_bool_flex())
            .unwrap_or(false),
        accept_routes: root
            .get("accept_routes")
            .and_then(|v| v.as_bool_flex())
            .unwrap_or(false),
        accept_dns: root
            .get("accept_dns")
            .and_then(|v| v.as_bool_flex())
            .unwrap_or(false),
        has_auth_key: root
            .get("has_auth_key")
            .and_then(|v| v.as_bool_flex())
            .unwrap_or(false),
    }
}

fn save_tailscale_pref(sysroot: Option<&Path>, pref: &TailscalePref) -> Result<(), String> {
    let mut w = JsonWriter::with_capacity(256);
    w.begin_obj();
    if let Some(en) = pref.enabled {
        w.kv_bool("enabled", en);
    }
    w.kv_str("hostname", &pref.hostname);
    w.kv_str("advertise_routes", &pref.advertise_routes);
    w.kv_bool("advertise_exit_node", pref.advertise_exit_node);
    w.kv_bool("accept_routes", pref.accept_routes);
    w.kv_bool("accept_dns", pref.accept_dns);
    w.kv_bool("has_auth_key", pref.has_auth_key);
    w.end_obj();
    write_atomic_0600(
        &resolve_path(sysroot, "/etc/ferro/app-tailscale.json"),
        &w.into_string(),
    )
}

pub(super) fn build_tailscale_up_args(pref: &TailscalePref, auth_key: Option<&str>) -> Vec<String> {
    // Always bound `tailscale up` with `--timeout` (<= 8s) so interactive browser login
    // NEVER hangs the HTTP handler!
    let timeout_arg = if auth_key.is_some() {
        "--timeout=8s"
    } else {
        "--timeout=5s"
    };
    let mut args: Vec<String> = vec![
        "up".to_string(),
        timeout_arg.to_string(),
        format!("--accept-dns={}", pref.accept_dns),
        format!(
            "--accept-routes={}",
            if pref.accept_routes { "true" } else { "false" }
        ),
        format!(
            "--advertise-exit-node={}",
            if pref.advertise_exit_node { "true" } else { "false" }
        ),
    ];
    if !pref.hostname.is_empty() {
        args.push(format!("--hostname={}", pref.hostname));
    }
    if !pref.advertise_routes.is_empty() {
        args.push(format!("--advertise-routes={}", pref.advertise_routes));
    }
    if let Some(ak) = auth_key {
        args.push(format!("--authkey={ak}"));
    }
    args
}

pub(super) fn extract_tailscale_auth_url(text: &str) -> String {
    for tok in text.split_ascii_whitespace() {
        let cleaned = tok.trim_matches(|c: char| matches!(c, '"' | '\'' | '(' | ')' | ',' | ';'));
        if cleaned.starts_with("https://") && cleaned.len() > 12 {
            return cleaned.to_string();
        }
    }
    String::new()
}

pub(super) fn probe_tailscale_live(sysroot: Option<&Path>, installed: bool) -> TailscaleLiveStatus {
    if !installed {
        return TailscaleLiveStatus::default();
    }
    let raw = if let Some(root) = sysroot {
        fs::read_to_string(root.join("tmp/tailscale-status.json")).unwrap_or_default()
    } else {
        let bin = first_existing_path(None, &["/usr/sbin/tailscale", "/usr/bin/tailscale"])
            .unwrap_or_else(|| "tailscale".to_string());
        run_capture_clean(&bin, &["status", "--json"]).unwrap_or_default()
    };
    parse_tailscale_status_json(&raw)
}

pub(super) fn tailscale_summary(installed: bool, running: bool, live: &TailscaleLiveStatus) -> String {
    if !installed {
        return "未安装".to_string();
    }
    if !running {
        return "已安装未运行".to_string();
    }
    if live.online && !live.tailscale_ip.is_empty() {
        format!("已上线 · {} · {} 个节点", live.tailscale_ip, live.peers.len())
    } else if !live.login_url.is_empty() {
        "等待浏览器扫码登录授权".to_string()
    } else {
        format!(
            "运行中 · {}",
            if live.backend_state.is_empty() {
                "就绪"
            } else {
                &live.backend_state
            }
        )
    }
}

// ===========================================================================
// 2. ZeroTier
// ===========================================================================

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ZeroTierLiveNet {
    pub id: String,
    pub name: String,
    pub mac: String,
    pub status: String,
    pub net_type: String,
    pub dev: String,
    pub assigned_ips: String,
}

#[derive(Clone, Debug, Default)]
pub(super) struct ZeroTierConfig {
    pub(super) enabled: bool,
    pub(super) networks: Vec<String>,
}

fn is_mac_token(tok: &str) -> bool {
    let b = tok.as_bytes();
    b.len() == 17
        && b[2] == b':'
        && b[5] == b':'
        && b[8] == b':'
        && b[11] == b':'
        && b[14] == b':'
        && b.iter()
            .enumerate()
            .all(|(i, &ch)| matches!(i, 2 | 5 | 8 | 11 | 14) || ch.is_ascii_hexdigit())
}

/// Parse `zerotier-cli listnetworks` lines into structured live network records,
/// anchoring on the MAC address column so network names containing spaces never shift fields.
pub fn parse_zerotier_listnetworks(raw: &str) -> Vec<ZeroTierLiveNet> {
    let mut out = Vec::new();
    for line in raw.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.contains("<nwid>") {
            continue;
        }
        let toks: Vec<&str> = trimmed.split_ascii_whitespace().collect();
        // Format: 200 listnetworks <nwid> <name (may have spaces)> <mac> <status> <type> <dev> <assigned_ips...>
        if toks.len() >= 8 && toks[1] == "listnetworks" && is_valid_zerotier_nwid(toks[2]) {
            if let Some(rel) = toks[3..].iter().position(|t| is_mac_token(t)) {
                let mac_idx = 3 + rel;
                if mac_idx + 3 < toks.len() {
                    out.push(ZeroTierLiveNet {
                        id: toks[2].to_ascii_lowercase(),
                        name: toks[3..mac_idx].join(" "),
                        mac: toks[mac_idx].to_string(),
                        status: toks[mac_idx + 1].to_string(),
                        net_type: toks[mac_idx + 2].to_string(),
                        dev: toks[mac_idx + 3].to_string(),
                        assigned_ips: if mac_idx + 4 < toks.len() {
                            toks[mac_idx + 4..].join(",")
                        } else {
                            String::new()
                        },
                    });
                    continue;
                }
            }
            out.push(ZeroTierLiveNet {
                id: toks[2].to_ascii_lowercase(),
                name: toks[3].to_string(),
                mac: toks[4].to_string(),
                status: toks[5].to_string(),
                net_type: toks[6].to_string(),
                dev: toks[7].to_string(),
                assigned_ips: if toks.len() > 8 {
                    toks[8..].join(",")
                } else {
                    String::new()
                },
            });
        }
    }
    out
}

pub(super) fn load_zerotier_config(sysroot: Option<&Path>) -> ZeroTierConfig {
    let raw = fs::read_to_string(resolve_path(sysroot, "/etc/config/zerotier")).unwrap_or_default();
    let doc = UciDoc::parse(&raw);
    let sec = doc.first_by_type("zerotier");
    let enabled = is_truthy(sec.and_then(|s| s.get_option("enabled")));
    let mut seen = BTreeSet::new();
    let mut networks = Vec::new();
    if let Some(s) = sec {
        for raw_id in s.get_list("join") {
            let norm = raw_id.trim().to_ascii_lowercase();
            if is_valid_zerotier_nwid(&norm) && seen.insert(norm.clone()) {
                networks.push(norm);
            }
        }
    }
    ZeroTierConfig { enabled, networks }
}

pub(super) fn probe_zerotier_live(sysroot: Option<&Path>, installed: bool) -> Vec<ZeroTierLiveNet> {
    if !installed {
        return Vec::new();
    }
    let raw = if let Some(root) = sysroot {
        fs::read_to_string(root.join("tmp/zerotier-listnetworks.txt")).unwrap_or_default()
    } else {
        let bin = first_existing_path(None, &["/usr/bin/zerotier-cli", "/usr/sbin/zerotier-cli"])
            .unwrap_or_else(|| "zerotier-cli".to_string());
        run_capture_clean(&bin, &["listnetworks"]).unwrap_or_default()
    };
    parse_zerotier_listnetworks(&raw)
}

// ===========================================================================
// 3. FRPC (`/etc/frp/frpc.toml`)
// ===========================================================================

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FrpcProxy {
    pub name: String,
    pub proxy_type: String,
    pub local_ip: String,
    pub local_port: u16,
    pub remote_port: u16,
    pub custom_domains: Vec<String>,
}

#[derive(Clone, Debug)]
pub struct FrpcConfig {
    pub enabled: bool,
    pub server_addr: String,
    pub server_port: u16,
    pub token: String,
    pub proxies: Vec<FrpcProxy>,
}

impl Default for FrpcConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            server_addr: String::new(),
            server_port: 7000,
            token: String::new(),
            proxies: Vec::new(),
        }
    }
}

fn unquote_toml_str(raw: &str) -> String {
    let s = raw.trim();
    if s.len() >= 2 && s.starts_with('"') && s.ends_with('"') {
        let inner = &s[1..s.len() - 1];
        let mut out = String::with_capacity(inner.len());
        let mut chars = inner.chars();
        while let Some(c) = chars.next() {
            if c == '\\' {
                match chars.next() {
                    Some('"') => out.push('"'),
                    Some('\\') => out.push('\\'),
                    Some('n') => out.push('\n'),
                    Some('t') => out.push('\t'),
                    Some(other) => out.push(other),
                    None => break,
                }
            } else {
                out.push(c);
            }
        }
        return out;
    }
    if s.len() >= 2 && s.starts_with('\'') && s.ends_with('\'') {
        return s[1..s.len() - 1].to_string();
    }
    s.to_string()
}

fn parse_toml_string_array(raw: &str) -> Vec<String> {
    let s = raw.trim();
    let inner = s
        .strip_prefix('[')
        .and_then(|t| t.strip_suffix(']'))
        .unwrap_or(s);
    inner
        .split(',')
        .map(unquote_toml_str)
        .map(|d| d.trim().to_string())
        .filter(|d| !d.is_empty())
        .collect()
}

fn escape_toml_str(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

/// Parse `/etc/frp/frpc.toml` into structured config (handles dotted keys, `[auth]`, `[[proxies]]`).
pub fn parse_frpc_toml(raw: &str) -> FrpcConfig {
    let mut cfg = FrpcConfig::default();
    #[derive(PartialEq, Eq)]
    enum Sec {
        Root,
        Auth,
        Proxy,
        Other,
    }
    let mut sec = Sec::Root;

    for raw_line in raw.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if line == "[[proxies]]" {
            sec = Sec::Proxy;
            cfg.proxies.push(FrpcProxy {
                name: String::new(),
                proxy_type: "tcp".to_string(),
                local_ip: "127.0.0.1".to_string(),
                local_port: 80,
                remote_port: 0,
                custom_domains: Vec::new(),
            });
            continue;
        }
        if line.starts_with('[') && line.ends_with(']') {
            let hdr = line.trim_matches(|c| c == '[' || c == ']').trim();
            sec = if hdr == "auth" { Sec::Auth } else { Sec::Other };
            continue;
        }
        let Some((k_raw, v_raw)) = line.split_once('=') else {
            continue;
        };
        let key = k_raw.trim();
        let val = v_raw.trim();
        match sec {
            Sec::Root => match key {
                "serverAddr" => cfg.server_addr = unquote_toml_str(val),
                "serverPort" => {
                    if let Ok(p) = val.parse::<u16>() {
                        if p > 0 {
                            cfg.server_port = p;
                        }
                    }
                }
                "auth.token" => cfg.token = unquote_toml_str(val),
                _ => {}
            },
            Sec::Auth => {
                if key == "token" {
                    cfg.token = unquote_toml_str(val);
                }
            }
            Sec::Proxy => {
                if let Some(p) = cfg.proxies.last_mut() {
                    match key {
                        "name" => p.name = unquote_toml_str(val),
                        "type" => p.proxy_type = unquote_toml_str(val),
                        "localIP" => p.local_ip = unquote_toml_str(val),
                        "localPort" => {
                            if let Ok(n) = val.parse::<u16>() {
                                p.local_port = n;
                            }
                        }
                        "remotePort" => {
                            if let Ok(n) = val.parse::<u16>() {
                                p.remote_port = n;
                            }
                        }
                        "customDomains" => p.custom_domains = parse_toml_string_array(val),
                        _ => {}
                    }
                }
            }
            Sec::Other => {}
        }
    }
    cfg.proxies.retain(|p| !p.name.is_empty());
    cfg
}

/// Render `/etc/frp/frpc.toml` cleanly from validated config.
pub fn render_frpc_toml(cfg: &FrpcConfig) -> String {
    let mut out = String::with_capacity(512);
    out.push_str("# Managed by FerroOS App Store\n");
    out.push_str(&format!("serverAddr = {}\n", escape_toml_str(&cfg.server_addr)));
    out.push_str(&format!("serverPort = {}\n", cfg.server_port));
    if !cfg.token.is_empty() {
        out.push_str("auth.method = \"token\"\n");
        out.push_str(&format!("auth.token = {}\n", escape_toml_str(&cfg.token)));
    }
    for p in &cfg.proxies {
        out.push_str("\n[[proxies]]\n");
        out.push_str(&format!("name = {}\n", escape_toml_str(&p.name)));
        out.push_str(&format!("type = {}\n", escape_toml_str(&p.proxy_type)));
        out.push_str(&format!("localIP = {}\n", escape_toml_str(&p.local_ip)));
        out.push_str(&format!("localPort = {}\n", p.local_port));
        if p.remote_port > 0 {
            out.push_str(&format!("remotePort = {}\n", p.remote_port));
        }
        if !p.custom_domains.is_empty() {
            let quoted: Vec<String> = p.custom_domains.iter().map(|d| escape_toml_str(d)).collect();
            out.push_str(&format!("customDomains = [{}]\n", quoted.join(", ")));
        }
    }
    out
}

pub(super) fn load_frpc_config(sysroot: Option<&Path>) -> FrpcConfig {
    let raw = fs::read_to_string(resolve_path(sysroot, "/etc/frp/frpc.toml")).unwrap_or_default();
    let mut cfg = parse_frpc_toml(&raw);
    if let Ok(meta) = fs::read_to_string(resolve_path(sysroot, "/etc/ferro/app-frpc.json")) {
        if let Some(root) = JsonParser::parse(&meta) {
            if let Some(b) = root.get("enabled").and_then(|v| v.as_bool_flex()) {
                cfg.enabled = b;
            }
        }
    }
    cfg
}

fn save_frpc_meta(sysroot: Option<&Path>, enabled: bool) -> Result<(), String> {
    let mut w = JsonWriter::with_capacity(64);
    w.begin_obj();
    w.kv_bool("enabled", enabled);
    w.end_obj();
    write_atomic_0600(
        &resolve_path(sysroot, "/etc/ferro/app-frpc.json"),
        &w.into_string(),
    )
}

/// Restore user-enabled FRPC client on boot or after `restore-user-packages` reinstalls `frpc`.
pub(super) fn restore_frpc_on_boot(sysroot: Option<&Path>) {
    if sysroot.is_some() {
        return;
    }
    let cfg = load_frpc_config(None);
    if !cfg.enabled || cfg.server_addr.is_empty() {
        return;
    }
    let Some(bin) = first_existing_path(None, &["/usr/bin/frpc", "/usr/sbin/frpc"]) else {
        return;
    };
    if super::shared::scan_proc_for_names(Path::new("/proc"), &["frpc"]).is_some() {
        return;
    }
    if Path::new("/etc/init.d/frpc").exists() {
        let _ = run_clean_status_timeout("/etc/init.d/frpc", &["enable"], 5_000);
        let _ = run_clean_status_timeout("/etc/init.d/frpc", &["start"], 8_000);
        if super::shared::scan_proc_for_names(Path::new("/proc"), &["frpc"]).is_some() {
            return;
        }
    }
    if Path::new("/etc/frp/frpc.toml").exists() {
        let _ = spawn_detached_logged(
            &bin,
            &["-c", "/etc/frp/frpc.toml"],
            "/tmp/ferro-proxy-frpc.log",
            "/var/run/ferro-frpc.pid",
        );
    }
}


pub(super) fn handle_tailscale_post(
    root: &JVal,
    action: &str,
    sysroot: Option<&Path>,
    req_id: &str,
) -> Result<AppDetailReply, HttpResponse> {
    let mut auth_key_arg: Option<String> = None;
    let prev_has_auth_key: bool;
    let pref = {
        let _guard = lock_store();
        let mut pref = load_tailscale_pref(sysroot);
        prev_has_auth_key = pref.has_auth_key;

        if matches!(action, "save" | "start" | "restart") {
            pref.enabled = Some(true);
            if root.has_key("hostname") {
                let h = root
                    .get("hostname")
                    .and_then(|v| v.as_str())
                    .map(|s| s.trim())
                    .unwrap_or("");
                if !h.is_empty() && !is_valid_hostname(h) {
                    return Err(HttpResponse::error_json(
                        400,
                        "VALIDATION_ERROR",
                        "invalid tailscale hostname",
                        req_id,
                    ));
                }
                pref.hostname = h.to_string();
            }
            if root.has_key("advertise_routes") {
                let raw_routes = root
                    .get("advertise_routes")
                    .and_then(|v| v.as_str())
                    .map(|s| s.trim())
                    .unwrap_or("");
                let mut valid_routes = Vec::new();
                for part in raw_routes.split(',').map(|s| s.trim()).filter(|s| !s.is_empty()) {
                    if !is_valid_cidr(part) || valid_routes.len() >= 32 {
                        return Err(HttpResponse::error_json(
                            400,
                            "VALIDATION_ERROR",
                            "advertise_routes must be comma-separated valid CIDRs",
                            req_id,
                        ));
                    }
                    valid_routes.push(part.to_string());
                }
                pref.advertise_routes = valid_routes.join(",");
            }
            if root.has_key("advertise_exit_node") {
                if let Some(b) = root
                    .get("advertise_exit_node")
                    .and_then(|v| v.as_bool_flex())
                {
                    pref.advertise_exit_node = b;
                }
            }
            if root.has_key("accept_routes") {
                if let Some(b) = root.get("accept_routes").and_then(|v| v.as_bool_flex()) {
                    pref.accept_routes = b;
                }
            }
            if let Some(value) = root.get("accept_dns") {
                pref.accept_dns = value.as_bool_flex().ok_or_else(|| {
                    HttpResponse::error_json(400, "VALIDATION_ERROR", "invalid accept_dns", req_id)
                })?;
            }
            let clear_auth_key = root
                .get("clear_auth_key")
                .and_then(|v| v.as_bool_flex())
                .unwrap_or(false);
            if clear_auth_key {
                pref.has_auth_key = false;
            } else if let Some(ak) = root.get("auth_key").and_then(|v| v.as_str()) {
                let trimmed = ak.trim();
                if !trimmed.is_empty() {
                    if trimmed.len() > 256
                        || trimmed.starts_with('-')
                        || has_control_chars(trimmed)
                        || trimmed.chars().any(|c| c.is_ascii_whitespace())
                    {
                        return Err(HttpResponse::error_json(
                            400,
                            "VALIDATION_ERROR",
                            "invalid tailscale auth_key",
                            req_id,
                        ));
                    }
                    pref.has_auth_key = true;
                    auth_key_arg = Some(trimmed.to_string());
                }
            }
        } else if action == "stop" {
            pref.enabled = Some(false);
        } else if action == "logout" {
            pref.enabled = Some(false);
            pref.has_auth_key = false;
        }

        if let Err(e) = save_tailscale_pref(sysroot, &pref) {
            return Err(HttpResponse::error_json(500, "CONFIG_WRITE_ERROR", &e, req_id));
        }
        pref
        // `_guard` is DROPPED here BEFORE running any blocking `tailscale` CLI command!
    };

    let mut fallback_login_url = String::new();
    let mut needs_browser_auth = false;

    let applied_live = if sysroot.is_none() {
        let Some(bin) = first_existing_path(None, &["/usr/sbin/tailscale", "/usr/bin/tailscale"])
        else {
            return Err(HttpResponse::error_json(
                409,
                "NOT_INSTALLED",
                "未安装 Tailscale (/usr/sbin/tailscale)",
                req_id,
            ));
        };
        let init_exists = Path::new("/etc/init.d/tailscale").exists();
        match action {
            "stop" => {
                let _ = run_clean_status_timeout(&bin, &["down"], 6_000);
                if init_exists {
                    let _ = run_clean_status_timeout("/etc/init.d/tailscale", &["stop"], 8_000);
                }
            }
            "logout" => {
                if let Err(e) = run_clean_status_timeout(&bin, &["logout"], 8_000) {
                    return Err(HttpResponse::error_json(500, "SERVICE_CONTROL_ERROR", &e, req_id));
                }
            }
            "save" | "start" | "restart" => {
                if init_exists {
                    let _ = run_clean_status_timeout("/etc/init.d/tailscale", &["enable"], 5_000);
                    let _ = run_clean_status_timeout(
                        "/etc/init.d/tailscale",
                        &[if action == "restart" { "restart" } else { "start" }],
                        8_000,
                    );
                }
                let args = build_tailscale_up_args(&pref, auth_key_arg.as_deref());
                let arg_refs: Vec<&str> = args.iter().map(|s| s.as_str()).collect();
                // Run `tailscale up` with bounded `--timeout<=8s` AND hard process timeout WITHOUT
                // holding `APP_STORE_LOCK`, then immediately inspect `tailscale status --json`
                // so interactive login URLs (`AuthURL`) are surfaced immediately without hanging!
                let up_res = crate::live_hw::run_cmd_capture_timeout(&bin, &arg_refs, 8_500);
                let live_after = probe_tailscale_live(None, true);

                match up_res {
                    Ok((0, stdout, stderr)) => {
                        if live_after.login_url.is_empty() {
                            let combined = format!("{stdout}\n{stderr}");
                            fallback_login_url = extract_tailscale_auth_url(&combined);
                        }
                        if !live_after.login_url.is_empty() || !fallback_login_url.is_empty() {
                            needs_browser_auth = true;
                        }
                    }
                    Ok((code, stdout, stderr)) => {
                        let combined = format!("{stdout}\n{stderr}");
                        if live_after.login_url.is_empty() {
                            fallback_login_url = extract_tailscale_auth_url(&combined);
                        }
                        let has_login = !live_after.login_url.is_empty()
                            || !fallback_login_url.is_empty()
                            || live_after.backend_state == "NeedsLogin";
                        if has_login {
                            needs_browser_auth = true;
                        } else if !live_after.online {
                            if auth_key_arg.is_some() {
                                let _g = lock_store();
                                let mut revert = load_tailscale_pref(None);
                                revert.has_auth_key = prev_has_auth_key;
                                let _ = save_tailscale_pref(None, &revert);
                            }
                            let raw_err = stderr
                                .lines()
                                .chain(stdout.lines())
                                .find(|l| !l.trim().is_empty())
                                .unwrap_or("tailscale up failed");
                            let secrets = [auth_key_arg.as_deref().unwrap_or("")];
                            let clean = sanitize_app_log_line(raw_err, &secrets);
                            return Err(HttpResponse::error_json(
                                500,
                                "SERVICE_CONTROL_ERROR",
                                &format!("tailscale up exited ({code}): {clean}"),
                                req_id,
                            ));
                        }
                    }
                    Err(timeout_err) => {
                        let has_login = !live_after.login_url.is_empty()
                            || live_after.backend_state == "NeedsLogin";
                        if has_login {
                            needs_browser_auth = true;
                        } else if !live_after.online {
                            if auth_key_arg.is_some() {
                                let _g = lock_store();
                                let mut revert = load_tailscale_pref(None);
                                revert.has_auth_key = prev_has_auth_key;
                                let _ = save_tailscale_pref(None, &revert);
                            }
                            let secrets = [auth_key_arg.as_deref().unwrap_or("")];
                            let clean = sanitize_app_log_line(&timeout_err, &secrets);
                            return Err(HttpResponse::error_json(
                                500,
                                "SERVICE_CONTROL_ERROR",
                                &clean,
                                req_id,
                            ));
                        }
                    }
                }
            }
            _ => {}
        }
        true
    } else {
        false
    };

    let msg = if needs_browser_auth {
        "已发起 Tailscale 浏览器授权，请点击下方登录链接完成登录"
    } else {
        match action {
            "stop" => "Tailscale 已下线停止",
            "logout" => "Tailscale 已退出当前账号登录",
            "restart" => "Tailscale 已重启并重新上线",
            _ => "Tailscale 配置已应用",
        }
    };
    Ok(AppDetailReply {
        action: action.to_string(),
        applied_live,
        message: msg.to_string(),
        use_live_sysroot: false,
        tailscale_login_url_fallback: if fallback_login_url.is_empty() {
            None
        } else {
            Some(fallback_login_url)
        },
        version: None,
    })
}

pub(super) fn handle_zerotier_post(
    root: &JVal,
    action: &str,
    sysroot: Option<&Path>,
    req_id: &str,
) -> Result<AppDetailReply, HttpResponse> {
    if action == "logout" {
        return Err(HttpResponse::error_json(
            400,
            "VALIDATION_ERROR",
            "logout is not supported for zerotier",
            req_id,
        ));
    }
    let cfg_path = resolve_path(sysroot, "/etc/config/zerotier");

    if action == "save" {
        let enabled_upd = if root.has_key("enabled") {
            match root.get("enabled").and_then(|v| v.as_bool_flex()) {
                Some(b) => Some(b),
                None => {
                    return Err(HttpResponse::error_json(
                        400,
                        "VALIDATION_ERROR",
                        "invalid enabled value",
                        req_id,
                    ));
                }
            }
        } else {
            None
        };

        let nets_upd: Option<Vec<String>> = if root.has_key("networks") {
            let mut parsed = Vec::new();
            let mut seen = BTreeSet::new();
            let push_one = |s: &str, parsed: &mut Vec<String>, seen: &mut BTreeSet<String>| -> Result<(), ()> {
                let norm = s.trim().to_ascii_lowercase();
                if norm.is_empty() {
                    return Ok(());
                }
                if !is_valid_zerotier_nwid(&norm) || parsed.len() >= MAX_ZEROTIER_NETS {
                    return Err(());
                }
                if seen.insert(norm.clone()) {
                    parsed.push(norm);
                }
                Ok(())
            };
            match root.get("networks") {
                Some(JVal::Arr(arr)) => {
                    for item in arr {
                        let Some(s) = item.as_str() else {
                            return Err(HttpResponse::error_json(
                                400,
                                "VALIDATION_ERROR",
                                "zerotier network ID must be a 16-char hex string",
                                req_id,
                            ));
                        };
                        if push_one(s, &mut parsed, &mut seen).is_err() {
                            return Err(HttpResponse::error_json(
                                400,
                                "VALIDATION_ERROR",
                                "zerotier network ID must be exactly 16 hex characters",
                                req_id,
                            ));
                        }
                    }
                }
                Some(JVal::Str(s)) => {
                    for tok in s.split(|c: char| matches!(c, ',' | '\n' | '\r' | ' ' | '\t')) {
                        if push_one(tok, &mut parsed, &mut seen).is_err() {
                            return Err(HttpResponse::error_json(
                                400,
                                "VALIDATION_ERROR",
                                "zerotier network ID must be exactly 16 hex characters",
                                req_id,
                            ));
                        }
                    }
                }
                _ => {
                    return Err(HttpResponse::error_json(
                        400,
                        "VALIDATION_ERROR",
                        "networks must be an array or comma-separated string of 16-hex IDs",
                        req_id,
                    ));
                }
            }
            Some(parsed)
        } else {
            None
        };

        {
            let _guard = lock_store();
            let raw = fs::read_to_string(&cfg_path).unwrap_or_default();
            let mut doc = UciDoc::parse(&raw);
            {
                let sec = doc.ensure_by_type_mut("zerotier", "sample_config");
                if let Some(b) = enabled_upd {
                    sec.set_option("enabled", if b { "1" } else { "0" });
                }
                if let Some(ref nets) = nets_upd {
                    sec.set_list("join", nets);
                }
            }
            if let Err(e) = write_atomic_0600(&cfg_path, &doc.render()) {
                return Err(HttpResponse::error_json(500, "UCI_WRITE_ERROR", &e, req_id));
            }
        }
    } else if matches!(action, "start" | "stop") {
        let _guard = lock_store();
        let raw = fs::read_to_string(&cfg_path).unwrap_or_default();
        let mut doc = UciDoc::parse(&raw);
        let sec = doc.ensure_by_type_mut("zerotier", "sample_config");
        sec.set_option("enabled", if action == "start" { "1" } else { "0" });
        let _ = write_atomic_0600(&cfg_path, &doc.render());
    }

    let cfg_now = load_zerotier_config(sysroot);
    let applied_live = if sysroot.is_none() {
        if matches!(action, "save" | "start" | "stop") {
            let _ = run_clean_status("uci", &["commit", "zerotier"]);
        }
        let init = Path::new("/etc/init.d/zerotier");
        if !init.exists() {
            return Err(HttpResponse::error_json(
                409,
                "NOT_INSTALLED",
                "未找到 /etc/init.d/zerotier 服务脚本",
                req_id,
            ));
        }
        match action {
            "stop" => {
                let _ = run_clean_status("/etc/init.d/zerotier", &["stop"]);
                let _ = run_clean_status("/etc/init.d/zerotier", &["disable"]);
            }
            "start" | "restart" => {
                let _ = run_clean_status("/etc/init.d/zerotier", &["enable"]);
                if let Err(e) = run_clean_status("/etc/init.d/zerotier", &[action]) {
                    return Err(HttpResponse::error_json(500, "SERVICE_CONTROL_ERROR", &e, req_id));
                }
            }
            "save" => {
                if cfg_now.enabled {
                    let _ = run_clean_status("/etc/init.d/zerotier", &["enable"]);
                    if let Err(e) = run_clean_status("/etc/init.d/zerotier", &["restart"]) {
                        return Err(HttpResponse::error_json(500, "SERVICE_CONTROL_ERROR", &e, req_id));
                    }
                } else {
                    let _ = run_clean_status("/etc/init.d/zerotier", &["stop"]);
                    let _ = run_clean_status("/etc/init.d/zerotier", &["disable"]);
                }
            }
            _ => {}
        }
        true
    } else {
        false
    };

    let msg = match action {
        "stop" => "ZeroTier 服务已停止",
        "start" => "ZeroTier 服务已启动",
        "restart" => "ZeroTier 服务已重启",
        _ => "ZeroTier 配置已保存并同步",
    };
    Ok(AppDetailReply {
        action: action.to_string(),
        applied_live,
        message: msg.to_string(),
        use_live_sysroot: false,
        tailscale_login_url_fallback: None,
        version: None,
    })
}

pub(super) fn handle_frpc_post(
    root: &JVal,
    action: &str,
    sysroot: Option<&Path>,
    req_id: &str,
) -> Result<AppDetailReply, HttpResponse> {
    if action == "logout" {
        return Err(HttpResponse::error_json(
            400,
            "VALIDATION_ERROR",
            "logout is not supported for frpc",
            req_id,
        ));
    }
    let mut cfg = load_frpc_config(sysroot);

    if action == "save" {
        if root.has_key("enabled") {
            match root.get("enabled").and_then(|v| v.as_bool_flex()) {
                Some(b) => cfg.enabled = b,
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
        if let Some(addr_v) = root.get("server_addr").or_else(|| root.get("serverAddr")) {
            let addr = addr_v.as_str().map(|s| s.trim()).unwrap_or("");
            if !addr.is_empty() && !is_valid_host_or_ip(addr) {
                return Err(HttpResponse::error_json(
                    400,
                    "VALIDATION_ERROR",
                    "invalid frpc server_addr",
                    req_id,
                ));
            }
            cfg.server_addr = addr.to_string();
        }
        if let Some(port_v) = root.get("server_port").or_else(|| root.get("serverPort")) {
            match port_v.as_u64_flex() {
                Some(p) if (1..=65535).contains(&p) => cfg.server_port = p as u16,
                _ => {
                    return Err(HttpResponse::error_json(
                        400,
                        "VALIDATION_ERROR",
                        "server_port must be 1..65535",
                        req_id,
                    ));
                }
            }
        }
        let clear_token = root
            .get("clear_token")
            .and_then(|v| v.as_bool_flex())
            .unwrap_or(false);
        if clear_token {
            cfg.token.clear();
        } else if let Some(tok) = root
            .get("token")
            .or_else(|| root.get("auth_token"))
            .and_then(|v| v.as_str())
        {
            if !tok.is_empty() {
                if tok.len() > 256 || has_control_chars(tok) {
                    return Err(HttpResponse::error_json(
                        400,
                        "VALIDATION_ERROR",
                        "invalid frpc token",
                        req_id,
                    ));
                }
                cfg.token = tok.to_string();
            }
        }
        if let Some(proxies_v) = root.get("proxies") {
            let Some(arr) = proxies_v.as_arr() else {
                return Err(HttpResponse::error_json(
                    400,
                    "VALIDATION_ERROR",
                    "proxies must be an array",
                    req_id,
                ));
            };
            if arr.len() > MAX_FRPC_PROXIES {
                return Err(HttpResponse::error_json(
                    400,
                    "VALIDATION_ERROR",
                    "too many frpc proxies (max 128)",
                    req_id,
                ));
            }
            let mut next_proxies = Vec::with_capacity(arr.len());
            let mut seen_names = BTreeSet::new();
            for item in arr {
                let name = item
                    .get("name")
                    .and_then(|v| v.as_str())
                    .map(|s| s.trim())
                    .unwrap_or("");
                if !is_valid_proxy_name(name) || !seen_names.insert(name.to_string()) {
                    return Err(HttpResponse::error_json(
                        400,
                        "VALIDATION_ERROR",
                        "invalid or duplicate proxy name",
                        req_id,
                    ));
                }
                let ptype = item
                    .get("type")
                    .and_then(|v| v.as_str())
                    .map(|s| s.trim().to_ascii_lowercase())
                    .unwrap_or_else(|| "tcp".to_string());
                if !matches!(
                    ptype.as_str(),
                    "tcp" | "udp" | "http" | "https" | "stcp" | "xtcp"
                ) {
                    return Err(HttpResponse::error_json(
                        400,
                        "VALIDATION_ERROR",
                        "proxy type must be tcp, udp, http, https, stcp, or xtcp",
                        req_id,
                    ));
                }
                let local_ip = item
                    .get("local_ip")
                    .or_else(|| item.get("localIP"))
                    .and_then(|v| v.as_str())
                    .map(|s| s.trim())
                    .filter(|s| !s.is_empty())
                    .unwrap_or("127.0.0.1");
                if !is_valid_host_or_ip(local_ip) {
                    return Err(HttpResponse::error_json(
                        400,
                        "VALIDATION_ERROR",
                        "invalid proxy local_ip",
                        req_id,
                    ));
                }
                let Some(local_port) = item
                    .get("local_port")
                    .or_else(|| item.get("localPort"))
                    .and_then(|v| v.as_u64_flex())
                    .filter(|&p| (1..=65535).contains(&p))
                else {
                    return Err(HttpResponse::error_json(
                        400,
                        "VALIDATION_ERROR",
                        "invalid proxy local_port",
                        req_id,
                    ));
                };
                let remote_port = item
                    .get("remote_port")
                    .or_else(|| item.get("remotePort"))
                    .and_then(|v| v.as_u64_flex())
                    .unwrap_or(0);
                if remote_port > 65535
                    || (matches!(ptype.as_str(), "tcp" | "udp") && remote_port == 0)
                {
                    return Err(HttpResponse::error_json(
                        400,
                        "VALIDATION_ERROR",
                        "invalid proxy remote_port",
                        req_id,
                    ));
                }
                let mut domains = Vec::new();
                if let Some(dv) = item
                    .get("custom_domains")
                    .or_else(|| item.get("customDomains"))
                {
                    match dv {
                        JVal::Arr(darr) => {
                            for d in darr {
                                if let Some(ds) = d.as_str() {
                                    let t = ds.trim();
                                    if !t.is_empty() {
                                        if !is_valid_domain(t) {
                                            return Err(HttpResponse::error_json(
                                                400,
                                                "VALIDATION_ERROR",
                                                "invalid custom_domain",
                                                req_id,
                                            ));
                                        }
                                        domains.push(t.to_string());
                                    }
                                }
                            }
                        }
                        JVal::Str(ds) => {
                            for t in ds.split(',').map(|x| x.trim()).filter(|x| !x.is_empty()) {
                                if !is_valid_domain(t) {
                                    return Err(HttpResponse::error_json(
                                        400,
                                        "VALIDATION_ERROR",
                                        "invalid custom_domain",
                                        req_id,
                                    ));
                                }
                                domains.push(t.to_string());
                            }
                        }
                        _ => {}
                    }
                }
                next_proxies.push(FrpcProxy {
                    name: name.to_string(),
                    proxy_type: ptype,
                    local_ip: local_ip.to_string(),
                    local_port: local_port as u16,
                    remote_port: remote_port as u16,
                    custom_domains: domains,
                });
            }
            cfg.proxies = next_proxies;
        }

        let _guard = lock_store();
        if let Err(e) = write_atomic_0600(
            &resolve_path(sysroot, "/etc/frp/frpc.toml"),
            &render_frpc_toml(&cfg),
        ) {
            return Err(HttpResponse::error_json(500, "CONFIG_WRITE_ERROR", &e, req_id));
        }
        if let Err(e) = save_frpc_meta(sysroot, cfg.enabled) {
            return Err(HttpResponse::error_json(500, "CONFIG_WRITE_ERROR", &e, req_id));
        }
    } else if action == "start" {
        let _guard = lock_store();
        cfg.enabled = true;
        let _ = save_frpc_meta(sysroot, true);
    } else if action == "stop" {
        let _guard = lock_store();
        cfg.enabled = false;
        let _ = save_frpc_meta(sysroot, false);
    }

    let applied_live = if sysroot.is_none() {
        let init_exists = Path::new("/etc/init.d/frpc").exists();
        let bin_opt = first_existing_path(None, &["/usr/bin/frpc", "/usr/sbin/frpc"]);
        let want_run = match action {
            "stop" => false,
            "start" | "restart" => true,
            _ => cfg.enabled,
        };
        if !want_run {
            if init_exists {
                let _ = run_clean_status("/etc/init.d/frpc", &["stop"]);
                let _ = run_clean_status("/etc/init.d/frpc", &["disable"]);
            }
            stop_by_pidfile_or_proc("/var/run/ferro-frpc.pid", &["frpc"]);
        } else {
            let Some(bin) = bin_opt else {
                return Err(HttpResponse::error_json(
                    409,
                    "NOT_INSTALLED",
                    "未安装 FRPC (/usr/bin/frpc)",
                    req_id,
                ));
            };
            if init_exists {
                let _ = run_clean_status("/etc/init.d/frpc", &["enable"]);
                if let Err(e) = run_clean_status("/etc/init.d/frpc", &["restart"]) {
                    return Err(HttpResponse::error_json(500, "SERVICE_CONTROL_ERROR", &e, req_id));
                }
            } else {
                stop_by_pidfile_or_proc("/var/run/ferro-frpc.pid", &["frpc"]);
                if let Err(e) = spawn_detached_logged(
                    &bin,
                    &["-c", "/etc/frp/frpc.toml"],
                    "/tmp/ferro-proxy-frpc.log",
                    "/var/run/ferro-frpc.pid",
                ) {
                    return Err(HttpResponse::error_json(500, "SERVICE_CONTROL_ERROR", &e, req_id));
                }
            }
        }
        true
    } else {
        false
    };

    let msg = match action {
        "stop" => "FRPC 客户端已停止",
        "start" => "FRPC 客户端已启动",
        "restart" => "FRPC 客户端已重启",
        _ => "FRPC 配置 (/etc/frp/frpc.toml) 已保存",
    };
    Ok(AppDetailReply {
        action: action.to_string(),
        applied_live,
        message: msg.to_string(),
        use_live_sysroot: false,
        tailscale_login_url_fallback: None,
        version: None,
    })
}
