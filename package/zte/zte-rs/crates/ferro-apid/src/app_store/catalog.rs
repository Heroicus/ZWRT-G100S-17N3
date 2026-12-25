// SPDX-License-Identifier: GPL-2.0-only
//! App catalog overview (`?app=all`), per-app detail JSON builders, and public HTTP handlers
//! (`GET/POST /api/system/app-config`).

use std::fs;
use std::path::Path;

use zte_sys::json::JsonWriter;

use crate::http::{HttpRequest, HttpResponse};
use crate::infra::tx::TxCommitResult;
use crate::snapshot::BoardCapabilities;

use super::downloads::{
    handle_aria2_post, handle_lucky_post, load_aria2_config, load_lucky_enabled,
};
use super::generic;
use super::npu_tun;
use super::proxy::{
    extract_sub_url_host, handle_proxy_engine_post, load_proxy_meta, proxy_engine_defaults,
    proxy_log_secrets,
};
use super::shared::{
    any_path_exists, canonical_app_id, collect_app_logs, redact_sub_url, resolve_path,
    scan_proc_for_names, AppDetailReply, JsonParser, UciDoc, DEFAULT_LUCKY_PORT, PROXY_ENGINES,
    TPROXY_SELF_MARK,
};
use super::tunnels::{
    handle_frpc_post, handle_tailscale_post, handle_zerotier_post, load_frpc_config,
    load_tailscale_pref, load_zerotier_config, probe_tailscale_live, probe_zerotier_live,
    tailscale_summary,
};

// ===========================================================================
// App Catalog Overview (`?app=all`) & Per-App Detail Builders
// ===========================================================================

#[derive(Default)]
struct AppSummaryEntry {
    id: &'static str,
    zh_name: &'static str,
    category: &'static str,
    installed: bool,
    running: bool,
    enabled: bool,
    has_native_config: bool,
    webui_port: u16,
    webui_path: &'static str,
    route_hint: &'static str,
    mode: String,
    summary: String,
    tproxy_port: u16,
    has_saved_config: bool,
    config_bytes: u64,
    has_sub_url: bool,
    sub_url_host: String,
    sub_url_preview: String,
    sub_updated_at: u64,
}

fn collect_all_apps_summary(sysroot: Option<&Path>) -> Vec<AppSummaryEntry> {
    let proc_root = resolve_path(sysroot, "/proc");
    let mut list = Vec::with_capacity(11);

    // 1. tailscale
    {
        let installed = any_path_exists(
            sysroot,
            &["/usr/sbin/tailscale", "/usr/bin/tailscale", "/usr/sbin/tailscaled"],
        );
        let running = scan_proc_for_names(&proc_root, &["tailscaled"]).is_some();
        let live = probe_tailscale_live(sysroot, installed);
        let ts_saved = any_path_exists(
            sysroot,
            &[
                "/etc/tailscale/tailscaled.state",
                "/var/lib/tailscale/tailscaled.state",
                "/etc/ferro/app-tailscale.json",
            ],
        );
        list.push(AppSummaryEntry {
            id: "tailscale",
            zh_name: "Tailscale 异地组网",
            category: "mesh_remote",
            installed,
            running,
            has_native_config: true,
            webui_port: 0,
            webui_path: "",
            route_hint: "",
            mode: String::new(),
            summary: if !installed && ts_saved {
                "未安装 · 已保留组网配置".to_string()
            } else {
                tailscale_summary(installed, running, &live)
            },
            has_saved_config: ts_saved,
            ..Default::default()
        });
    }

    // 2. zerotier
    {
        let installed = any_path_exists(
            sysroot,
            &[
                "/usr/bin/zerotier-one",
                "/usr/sbin/zerotier-one",
                "/usr/bin/zerotier-cli",
            ],
        );
        let running = scan_proc_for_names(&proc_root, &["zerotier-one"]).is_some();
        let cfg = load_zerotier_config(sysroot);
        let zt_saved = !cfg.networks.is_empty()
            || any_path_exists(
                sysroot,
                &[
                    "/var/lib/zerotier-one/identity.secret",
                    "/etc/zerotier/identity.secret",
                ],
            );
        let summary = if !installed {
            if !cfg.networks.is_empty() {
                format!("未安装 · 已保留 {} 个网络配置", cfg.networks.len())
            } else if zt_saved {
                "未安装 · 已保留节点身份".to_string()
            } else {
                "未安装".to_string()
            }
        } else if running {
            format!("运行中 · 已配置 {} 个网络", cfg.networks.len())
        } else {
            format!("已安装未运行 · {} 个网络", cfg.networks.len())
        };
        list.push(AppSummaryEntry {
            id: "zerotier",
            zh_name: "ZeroTier 虚拟局域网",
            category: "mesh_remote",
            installed,
            running,
            has_native_config: true,
            webui_port: 0,
            webui_path: "",
            route_hint: "",
            mode: String::new(),
            summary,
            has_saved_config: zt_saved,
            ..Default::default()
        });
    }

    // 3. frpc
    {
        let installed = any_path_exists(sysroot, &["/usr/bin/frpc", "/usr/sbin/frpc"]);
        let running = scan_proc_for_names(&proc_root, &["frpc"]).is_some();
        let cfg = load_frpc_config(sysroot);
        let frp_saved = !cfg.server_addr.is_empty() || !cfg.proxies.is_empty();
        let summary = if !installed {
            if !cfg.server_addr.is_empty() {
                format!("未安装 · 已保留配置 ({}:{})", cfg.server_addr, cfg.server_port)
            } else {
                "未安装".to_string()
            }
        } else if !cfg.server_addr.is_empty() {
            format!(
                "{}:{} · {} 条映射",
                cfg.server_addr,
                cfg.server_port,
                cfg.proxies.len()
            )
        } else if running {
            "运行中".to_string()
        } else {
            "已安装待配置".to_string()
        };
        list.push(AppSummaryEntry {
            id: "frpc",
            zh_name: "FRP 内网穿透客户端",
            category: "mesh_remote",
            installed,
            running,
            has_native_config: true,
            webui_port: 0,
            webui_path: "",
            route_hint: "",
            mode: String::new(),
            summary,
            has_saved_config: frp_saved,
            ..Default::default()
        });
    }

    // 4. aria2
    {
        let installed = any_path_exists(sysroot, &["/usr/bin/aria2c", "/usr/sbin/aria2c"]);
        let running = scan_proc_for_names(&proc_root, &["aria2c"]).is_some();
        let cfg = load_aria2_config(sysroot);
        let summary = if !installed {
            "未安装".to_string()
        } else if running {
            format!("运行中 · RPC :{} · {}", cfg.rpc_listen_port, cfg.dir)
        } else {
            format!("已安装未运行 · RPC :{}", cfg.rpc_listen_port)
        };
        list.push(AppSummaryEntry {
            id: "aria2",
            zh_name: "Aria2 离线下载引擎",
            category: "storage_dl",
            installed,
            running,
            has_native_config: true,
            webui_port: 0,
            webui_path: "",
            route_hint: "",
            mode: String::new(),
            summary,
            ..Default::default()
        });
    }

    // 5-7. sing-box / xray-core / mihomo
    for (id, zh_name) in [
        ("sing-box", "Sing-box 透明代理核心"),
        ("xray-core", "Xray-core 代理引擎"),
        ("mihomo", "Mihomo (Clash Meta) 代理核心"),
    ] {
        let (cfg_path, bins, procs, _, _) = proxy_engine_defaults(id);
        let installed = any_path_exists(sysroot, bins);
        let running = scan_proc_for_names(&proc_root, procs).is_some();
        let meta = load_proxy_meta(sysroot, id);
        let cfg_raw = fs::read_to_string(resolve_path(sysroot, cfg_path)).unwrap_or_default();
        let config_bytes = cfg_raw.len() as u64;
        let has_config_file = !cfg_raw.trim().is_empty();
        let has_sub_url = !meta.sub_url.is_empty();
        let has_saved_config = has_config_file || has_sub_url;
        let webui_port = if installed { meta.webui_port } else { 0 };
        let webui_path = if webui_port > 0 { "/ui" } else { "" };
        let summary = if !installed {
            if has_config_file && has_sub_url {
                "内核未安装 · 已保留配置与订阅".to_string()
            } else if has_sub_url {
                "内核未安装 · 已保留订阅".to_string()
            } else if has_config_file {
                "内核未安装 · 已保留配置".to_string()
            } else {
                "未安装".to_string()
            }
        } else if running {
            format!("运行中 · {} 模式", meta.mode.to_ascii_uppercase())
        } else {
            format!("已安装未启动 · {} 模式", meta.mode.to_ascii_uppercase())
        };
        list.push(AppSummaryEntry {
            id,
            zh_name,
            category: "proxy_sec",
            installed,
            running,
            enabled: meta.enabled,
            has_native_config: true,
            webui_port,
            webui_path,
            route_hint: "#security/proxy",
            mode: meta.mode,
            summary,
            tproxy_port: meta.tproxy_port,
            has_saved_config,
            config_bytes,
            has_sub_url,
            sub_url_host: extract_sub_url_host(&meta.sub_url),
            sub_url_preview: redact_sub_url(&meta.sub_url),
            sub_updated_at: meta.sub_updated_at,
        });
    }

    // 8. lucky
    {
        let installed = any_path_exists(sysroot, &["/usr/bin/lucky", "/usr/sbin/lucky"]);
        let running = scan_proc_for_names(&proc_root, &["lucky"]).is_some();
        let has_saved = any_path_exists(
            sysroot,
            &["/etc/lucky/lucky.conf", "/etc/ferro/app-lucky.json"],
        );
        let summary = if !installed {
            if has_saved {
                "未安装 · 已保留配置".to_string()
            } else {
                "未安装".to_string()
            }
        } else if running {
            format!("运行中 · WebUI :{DEFAULT_LUCKY_PORT}")
        } else {
            "已安装未运行".to_string()
        };
        list.push(AppSummaryEntry {
            id: "lucky",
            zh_name: "Lucky 反代与全能网络工具",
            category: "mesh_remote",
            installed,
            running,
            enabled: running || load_lucky_enabled(sysroot),
            has_native_config: true,
            webui_port: if installed { DEFAULT_LUCKY_PORT } else { 0 },
            webui_path: if installed { "/" } else { "" },
            route_hint: "",
            mode: String::new(),
            summary,
            has_saved_config: has_saved,
            ..Default::default()
        });
    }

    // 9. ddnsto
    {
        let installed = any_path_exists(sysroot, &["/usr/sbin/ddnstod", "/usr/bin/ddnstod"]);
        let running = scan_proc_for_names(&proc_root, &["ddnstod"]).is_some();
        list.push(AppSummaryEntry {
            id: "ddnsto",
            zh_name: "DDNSTO 远程控制",
            category: "mesh_remote",
            installed,
            running,
            has_native_config: false,
            webui_port: 0,
            webui_path: "",
            route_hint: "#security/ddnsto",
            mode: String::new(),
            summary: if !installed {
                "未安装".to_string()
            } else if running {
                "运行中 · 远程穿透在线".to_string()
            } else {
                "已安装未运行".to_string()
            },
            ..Default::default()
        });
    }

    // 10. prplmesh
    {
        let installed = any_path_exists(
            sysroot,
            &[
                "/opt/prplmesh",
                "/usr/bin/prplmesh-helper",
                "/etc/init.d/prplmesh",
            ],
        );
        let running = scan_proc_for_names(
            &proc_root,
            &["beerocks_controller", "beerocks_agent", "prplmesh"],
        )
        .is_some();
        list.push(AppSummaryEntry {
            id: "prplmesh",
            zh_name: "EasyMesh 异品牌组网 (prplMesh)",
            category: "mesh_remote",
            installed,
            running,
            has_native_config: false,
            webui_port: 0,
            webui_path: "",
            route_hint: "#wireless/mesh",
            mode: String::new(),
            summary: if !installed {
                "未安装".to_string()
            } else if running {
                "运行中 · EasyMesh 协议栈活跃".to_string()
            } else {
                "已安装未运行".to_string()
            },
            ..Default::default()
        });
    }

    // 11. ipsec-gw
    {
        let installed = resolve_path(sysroot, "/usr/sbin/ipsec-gw-ctl").exists();
        let enabled = resolve_path(sysroot, "/etc/ipsec-gw/enabled").exists();
        let running = if sysroot.is_some() {
            enabled
        } else {
            enabled && scan_proc_for_names(&proc_root, &["charon", "charon-systemd"]).is_some()
        };
        list.push(AppSummaryEntry {
            id: "ipsec-gw",
            zh_name: "硬件加速 IPsec 代理网关",
            category: "proxy_sec",
            installed,
            running,
            has_native_config: false,
            webui_port: 0,
            webui_path: "",
            route_hint: "#security/proxy",
            mode: String::new(),
            summary: if !installed {
                "未安装".to_string()
            } else if running {
                "运行中 · BTTL SEC 硬件加密加速".to_string()
            } else if enabled {
                "已开启 · 隧道未运行".to_string()
            } else {
                "已内置 · 待开启".to_string()
            },
            ..Default::default()
        });
    }

    list
}

fn load_ddnsto_secrets(sysroot: Option<&Path>) -> Vec<String> {
    let Ok(raw) = fs::read_to_string(resolve_path(sysroot, "/etc/config/ddnsto")) else {
        return Vec::new();
    };
    let doc = UciDoc::parse(&raw);
    let mut secrets = Vec::new();
    for sec in doc.sections.iter().filter(|s| s.stype == "ddnsto") {
        for key in ["token", "feat_password"] {
            if let Some(val) = sec.get_option(key) {
                if !val.is_empty() {
                    secrets.push(val.to_string());
                }
            }
        }
    }
    secrets
}

fn write_logs_array(w: &mut JsonWriter, logs: &[String]) {
    w.key_arr("logs");
    for l in logs {
        w.val_str(l);
    }
    w.end_arr();
}

fn render_app_detail_json(
    app: &str,
    sysroot: Option<&Path>,
    board: &BoardCapabilities,
    extra_action: Option<&str>,
    applied_live: Option<bool>,
    message: Option<&str>,
) -> String {
    render_app_detail_json_with_version(
        app,
        sysroot,
        board,
        extra_action,
        applied_live,
        message,
        None,
    )
}

fn render_app_detail_json_with_version(
    app: &str,
    sysroot: Option<&Path>,
    board: &BoardCapabilities,
    extra_action: Option<&str>,
    applied_live: Option<bool>,
    message: Option<&str>,
    version: Option<&str>,
) -> String {
    render_app_detail_json_ex(
        app,
        sysroot,
        board,
        extra_action,
        applied_live,
        message,
        None,
        version,
        None,
    )
}

#[allow(clippy::too_many_arguments)]
fn render_app_detail_json_ex(
    app: &str,
    sysroot: Option<&Path>,
    board: &BoardCapabilities,
    extra_action: Option<&str>,
    applied_live: Option<bool>,
    message: Option<&str>,
    tailscale_login_url_fallback: Option<&str>,
    version: Option<&str>,
    tx_commit: Option<&TxCommitResult>,
) -> String {
    let proc_root = resolve_path(sysroot, "/proc");
    let mut w = JsonWriter::with_capacity(1024);
    w.begin_obj();
    w.kv_bool("ok", true);
    w.kv_str("board_id", &board.board_id);
    w.kv_str("compatible", &board.compatible);
    w.kv_str("app", app);

    match app {
        "tailscale" => {
            let installed = any_path_exists(
                sysroot,
                &["/usr/sbin/tailscale", "/usr/bin/tailscale", "/usr/sbin/tailscaled"],
            );
            let pid = scan_proc_for_names(&proc_root, &["tailscaled"]);
            let pref = load_tailscale_pref(sysroot);
            let mut live = probe_tailscale_live(sysroot, installed);
            if live.login_url.is_empty() {
                if let Some(fb) = tailscale_login_url_fallback {
                    if !fb.is_empty() {
                        live.login_url = fb.to_string();
                    }
                }
            }
            let logs = collect_app_logs(sysroot, "tailscale", &["tailscale", "tailscaled"], &[]);
            let hostname = if !pref.hostname.is_empty() {
                pref.hostname.clone()
            } else {
                live.hostname.clone()
            };
            w.kv_str("zh_name", "Tailscale 异地组网");
            w.kv_bool("installed", installed);
            w.kv_bool("running", pid.is_some());
            w.kv_u64("pid", pid.unwrap_or(0) as u64);
            w.kv_u64("webui_port", 0);
            w.kv_str("webui_path", "");
            w.kv_str("route_hint", "");
            w.kv_str("summary", &tailscale_summary(installed, pid.is_some(), &live));
            w.kv_bool("online", live.online);
            w.kv_str("backend_state", &live.backend_state);
            w.kv_str("tailscale_ip", &live.tailscale_ip);
            w.key_arr("tailscale_ips");
            for ip in &live.tailscale_ips {
                w.val_str(ip);
            }
            w.end_arr();
            w.kv_str("login_url", &live.login_url);
            w.kv_str("hostname", &hostname);
            w.kv_str("advertise_routes", &pref.advertise_routes);
            w.kv_bool("advertise_exit_node", pref.advertise_exit_node);
            w.kv_bool("accept_routes", pref.accept_routes);
            w.kv_bool("accept_dns", pref.accept_dns);
            w.kv_str("netfilter_mode", pref.effective_netfilter_mode());
            w.kv_bool("has_auth_key", pref.has_auth_key);
            w.key_arr("peers");
            for p in &live.peers {
                w.begin_obj();
                w.kv_str("hostname", &p.hostname);
                w.kv_str("dns_name", &p.dns_name);
                w.kv_str("ip", &p.ip);
                w.kv_str("os", &p.os);
                w.kv_bool("online", p.online);
                w.kv_u64("rx_bytes", p.rx_bytes);
                w.kv_u64("tx_bytes", p.tx_bytes);
                w.kv_bool("direct", p.direct);
                w.kv_str("relay", &p.relay);
                w.end_obj();
            }
            w.end_arr();
            write_logs_array(&mut w, &logs);
        }
        "zerotier" => {
            let installed = any_path_exists(
                sysroot,
                &[
                    "/usr/bin/zerotier-one",
                    "/usr/sbin/zerotier-one",
                    "/usr/bin/zerotier-cli",
                ],
            );
            let pid = scan_proc_for_names(&proc_root, &["zerotier-one"]);
            let cfg = load_zerotier_config(sysroot);
            let live_nets = probe_zerotier_live(sysroot, installed);
            let logs = collect_app_logs(sysroot, "zerotier", &["zerotier"], &[]);
            let summary = if !installed {
                "未安装".to_string()
            } else if pid.is_some() {
                format!("运行中 · {} 个配置网络 / {} 个活跃网络", cfg.networks.len(), live_nets.len())
            } else {
                "已安装未运行".to_string()
            };
            w.kv_str("zh_name", "ZeroTier 虚拟局域网");
            w.kv_bool("installed", installed);
            w.kv_bool("running", pid.is_some());
            w.kv_u64("pid", pid.unwrap_or(0) as u64);
            w.kv_u64("webui_port", 0);
            w.kv_str("webui_path", "");
            w.kv_str("route_hint", "");
            w.kv_str("summary", &summary);
            w.kv_bool("enabled", cfg.enabled);
            w.key_arr("networks");
            for n in &cfg.networks {
                w.val_str(n);
            }
            w.end_arr();
            w.key_arr("live_networks");
            for ln in &live_nets {
                w.begin_obj();
                w.kv_str("id", &ln.id);
                w.kv_str("name", &ln.name);
                w.kv_str("mac", &ln.mac);
                w.kv_str("status", &ln.status);
                w.kv_str("type", &ln.net_type);
                w.kv_str("dev", &ln.dev);
                w.kv_str("assigned_ips", &ln.assigned_ips);
                w.end_obj();
            }
            w.end_arr();
            write_logs_array(&mut w, &logs);
        }
        "frpc" => {
            let installed = any_path_exists(sysroot, &["/usr/bin/frpc", "/usr/sbin/frpc"]);
            let pid = scan_proc_for_names(&proc_root, &["frpc"]);
            let cfg = load_frpc_config(sysroot);
            let secrets = [cfg.token.as_str()];
            let logs = collect_app_logs(sysroot, "frpc", &["frpc"], &secrets);
            let summary = if !installed {
                "未安装".to_string()
            } else if !cfg.server_addr.is_empty() {
                format!("{}:{} · {} 条映射", cfg.server_addr, cfg.server_port, cfg.proxies.len())
            } else {
                "已安装待配置".to_string()
            };
            w.kv_str("zh_name", "FRP 内网穿透客户端");
            w.kv_bool("installed", installed);
            w.kv_bool("running", pid.is_some());
            w.kv_u64("pid", pid.unwrap_or(0) as u64);
            w.kv_u64("webui_port", 0);
            w.kv_str("webui_path", "");
            w.kv_str("route_hint", "");
            w.kv_str("summary", &summary);
            w.kv_bool("enabled", cfg.enabled);
            w.kv_str("server_addr", &cfg.server_addr);
            w.kv_u64("server_port", cfg.server_port as u64);
            w.kv_bool("has_token", !cfg.token.is_empty());
            w.key_arr("proxies");
            for p in &cfg.proxies {
                w.begin_obj();
                w.kv_str("name", &p.name);
                w.kv_str("type", &p.proxy_type);
                w.kv_str("local_ip", &p.local_ip);
                w.kv_u64("local_port", p.local_port as u64);
                w.kv_u64("remote_port", p.remote_port as u64);
                w.key_arr("custom_domains");
                for d in &p.custom_domains {
                    w.val_str(d);
                }
                w.end_arr();
                w.end_obj();
            }
            w.end_arr();
            write_logs_array(&mut w, &logs);
        }
        "aria2" => {
            let installed = any_path_exists(sysroot, &["/usr/bin/aria2c", "/usr/sbin/aria2c"]);
            let pid = scan_proc_for_names(&proc_root, &["aria2c"]);
            let cfg = load_aria2_config(sysroot);
            let secrets = [cfg.rpc_secret.as_str()];
            let logs = collect_app_logs(sysroot, "aria2", &["aria2"], &secrets);
            let summary = if !installed {
                "未安装".to_string()
            } else if pid.is_some() {
                format!("运行中 · RPC :{} · {}", cfg.rpc_listen_port, cfg.dir)
            } else {
                format!("已安装未运行 · RPC :{}", cfg.rpc_listen_port)
            };
            w.kv_str("zh_name", "Aria2 离线下载引擎");
            w.kv_bool("installed", installed);
            w.kv_bool("running", pid.is_some());
            w.kv_u64("pid", pid.unwrap_or(0) as u64);
            w.kv_u64("webui_port", 0);
            w.kv_str("webui_path", "");
            w.kv_str("route_hint", "");
            w.kv_str("summary", &summary);
            w.kv_bool("enabled", cfg.enabled);
            w.kv_str("dir", &cfg.dir);
            w.kv_u64("rpc_listen_port", cfg.rpc_listen_port as u64);
            w.kv_bool("has_secret", !cfg.rpc_secret.is_empty());
            w.kv_u64("max_concurrent_downloads", cfg.max_concurrent_downloads as u64);
            write_logs_array(&mut w, &logs);
        }
        "sing-box" | "xray-core" | "mihomo" => {
            let (cfg_path, bins, procs, _, _) = proxy_engine_defaults(app);
            let installed = any_path_exists(sysroot, bins);
            let pid = scan_proc_for_names(&proc_root, procs);
            let meta = load_proxy_meta(sysroot, app);
            let cfg_content =
                fs::read_to_string(resolve_path(sysroot, cfg_path)).unwrap_or_default();
            let secret_hold = proxy_log_secrets(&meta);
            let sec_refs: Vec<&str> = secret_hold.iter().map(|s| s.as_str()).collect();
            let logs = collect_app_logs(sysroot, app, procs, &sec_refs);
            let zh_name = match app {
                "sing-box" => "Sing-box 透明代理核心",
                "xray-core" => "Xray-core 代理引擎",
                _ => "Mihomo (Clash Meta) 代理核心",
            };
            let has_config_file = !cfg_content.trim().is_empty();
            let has_sub_url = !meta.sub_url.is_empty();
            let has_saved_config = has_config_file || has_sub_url;
            let webui_path = if meta.webui_port > 0 { "/ui" } else { "" };
            let summary = if !installed {
                if has_config_file && has_sub_url {
                    "内核未安装 · 已保留配置与订阅".to_string()
                } else if has_sub_url {
                    "内核未安装 · 已保留订阅".to_string()
                } else if has_config_file {
                    "内核未安装 · 已保留配置".to_string()
                } else {
                    "未安装".to_string()
                }
            } else if pid.is_some() {
                format!("运行中 · {} 模式", meta.mode.to_ascii_uppercase())
            } else {
                format!("已安装未启动 · {} 模式", meta.mode.to_ascii_uppercase())
            };
            w.kv_str("zh_name", zh_name);
            w.kv_bool("installed", installed);
            w.kv_bool("running", pid.is_some());
            w.kv_u64("pid", pid.unwrap_or(0) as u64);
            w.kv_u64("webui_port", meta.webui_port as u64);
            w.kv_str("webui_path", webui_path);
            w.kv_str("route_hint", "#security/proxy");
            w.kv_str("summary", &summary);
            w.kv_bool("enabled", meta.enabled);
            w.kv_str("mode", &meta.mode);
            w.kv_u64("tproxy_port", meta.tproxy_port as u64);
            w.kv_str("self_mark", TPROXY_SELF_MARK);
            w.kv_bool("has_saved_config", has_saved_config);
            w.kv_bool("has_sub_url", has_sub_url);
            w.kv_str("sub_url_host", &extract_sub_url_host(&meta.sub_url));
            w.kv_str("sub_url_preview", &redact_sub_url(&meta.sub_url));
            w.kv_u64("sub_updated_at", meta.sub_updated_at);
            w.kv_str("config_path", cfg_path);
            w.kv_str("config_content", &cfg_content);
            w.kv_u64("config_bytes", cfg_content.len() as u64);
            w.kv_bool("npu_offload", meta.npu_offload);
            if let Some(ref f4) = meta.fakeip4 {
                w.kv_str("fakeip4", f4);
            }
            if let Some(ref f6) = meta.fakeip6 {
                w.kv_str("fakeip6", f6);
            }
            if sysroot.is_none() {
                if let Some(st) = npu_tun::query_npu_tun_status() {
                    let owner = npu_tun::read_npu_tun_owner(None);
                    w.key_obj("npu_offload_status");
                    st.write_json_fields(&mut w, owner.as_deref());
                    w.end_obj();
                }
            }
            write_logs_array(&mut w, &logs);
        }
        "lucky" => {
            let installed = any_path_exists(sysroot, &["/usr/bin/lucky", "/usr/sbin/lucky"]);
            let pid = scan_proc_for_names(&proc_root, &["lucky"]);
            let lucky_en = load_lucky_enabled(sysroot);
            let has_saved = any_path_exists(
                sysroot,
                &["/etc/lucky/lucky.conf", "/etc/ferro/app-lucky.json"],
            );
            let logs = collect_app_logs(sysroot, "lucky", &["lucky"], &[]);
            let summary = if !installed {
                if has_saved {
                    "未安装 · 已保留配置".to_string()
                } else {
                    "未安装".to_string()
                }
            } else if pid.is_some() {
                format!("运行中 · WebUI :{DEFAULT_LUCKY_PORT}")
            } else {
                "已安装未运行".to_string()
            };
            w.kv_str("zh_name", "Lucky 反代与全能网络工具");
            w.kv_bool("installed", installed);
            w.kv_bool("running", pid.is_some());
            w.kv_u64("pid", pid.unwrap_or(0) as u64);
            w.kv_bool("enabled", pid.is_some() || lucky_en);
            w.kv_bool("has_saved_config", has_saved);
            w.kv_u64("webui_port", DEFAULT_LUCKY_PORT as u64);
            w.kv_str("webui_path", "/");
            w.kv_str("route_hint", "");
            w.kv_str("summary", &summary);
            write_logs_array(&mut w, &logs);
        }
        "ddnsto" => {
            let installed = any_path_exists(sysroot, &["/usr/sbin/ddnstod", "/usr/bin/ddnstod"]);
            let pid = scan_proc_for_names(&proc_root, &["ddnstod"]);
            let secret_hold = load_ddnsto_secrets(sysroot);
            let sec_refs: Vec<&str> = secret_hold.iter().map(|s| s.as_str()).collect();
            let logs = collect_app_logs(sysroot, "ddnsto", &["ddnsto", "ddnstod"], &sec_refs);
            w.kv_str("zh_name", "DDNSTO 远程控制");
            w.kv_bool("installed", installed);
            w.kv_bool("running", pid.is_some());
            w.kv_u64("pid", pid.unwrap_or(0) as u64);
            w.kv_bool("has_native_config", false);
            w.kv_u64("webui_port", 0);
            w.kv_str("webui_path", "");
            w.kv_str("route_hint", "#security/ddnsto");
            w.kv_str(
                "summary",
                if pid.is_some() { "运行中" } else if installed { "已安装未运行" } else { "未安装" },
            );
            write_logs_array(&mut w, &logs);
        }
        "prplmesh" => {
            let installed = any_path_exists(
                sysroot,
                &["/opt/prplmesh", "/usr/bin/prplmesh-helper", "/etc/init.d/prplmesh"],
            );
            let pid = scan_proc_for_names(
                &proc_root,
                &["beerocks_controller", "beerocks_agent", "prplmesh"],
            );
            let logs = collect_app_logs(sysroot, "prplmesh", &["prplmesh", "beerocks"], &[]);
            w.kv_str("zh_name", "EasyMesh 异品牌组网 (prplMesh)");
            w.kv_bool("installed", installed);
            w.kv_bool("running", pid.is_some());
            w.kv_u64("pid", pid.unwrap_or(0) as u64);
            w.kv_bool("has_native_config", false);
            w.kv_u64("webui_port", 0);
            w.kv_str("webui_path", "");
            w.kv_str("route_hint", "#wireless/mesh");
            w.kv_str(
                "summary",
                if pid.is_some() { "运行中" } else if installed { "已安装未运行" } else { "未安装" },
            );
            write_logs_array(&mut w, &logs);
        }
        _ => {
            // ipsec-gw
            let installed = resolve_path(sysroot, "/usr/sbin/ipsec-gw-ctl").exists();
            let enabled = resolve_path(sysroot, "/etc/ipsec-gw/enabled").exists();
            let running = if sysroot.is_some() {
                enabled
            } else {
                enabled && scan_proc_for_names(&proc_root, &["charon", "charon-systemd"]).is_some()
            };
            let logs = collect_app_logs(sysroot, "ipsec-gw", &["ipsec-gw", "charon", "swanctl"], &[]);
            w.kv_str("zh_name", "硬件加速 IPsec 代理网关");
            w.kv_bool("installed", installed);
            w.kv_bool("running", running);
            w.kv_u64("pid", 0);
            w.kv_bool("has_native_config", false);
            w.kv_u64("webui_port", 0);
            w.kv_str("webui_path", "");
            w.kv_str("route_hint", "#security/proxy");
            w.kv_str(
                "summary",
                if running {
                    "运行中 · 硬件加密加速"
                } else if enabled {
                    "已开启 · 隧道未运行"
                } else if installed {
                    "已内置 · 待开启"
                } else {
                    "未安装"
                },
            );
            write_logs_array(&mut w, &logs);
        }
    }

    if let Some(act) = extra_action {
        w.kv_str("action", act);
    }
    if let Some(live) = applied_live {
        w.kv_bool("applied_live", live);
    }
    if let Some(ver) = version {
        w.kv_str("version", ver);
    }
    if let Some(msg) = message {
        w.kv_str("message", msg);
    }
    if let Some(tx) = tx_commit {
        tx.to_json_fields(&mut w);
    }
    w.end_obj();
    w.into_string()
}

// ===========================================================================
// Public HTTP Handlers
// ===========================================================================

/// `GET /api/system/app-config?app=all|<id>` — inspect all 11 curated apps or detailed
/// redacted native configuration, live peers/networks, and last 60 redacted log lines.
pub fn handle_app_config_get(
    req: &HttpRequest,
    sysroot: Option<&Path>,
    board: &BoardCapabilities,
) -> HttpResponse {
    let req_id = req.request_id();
    let app_raw = req
        .query_param_decoded("app")
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());

    // Lock-free read: all config files are replaced atomically via `write_atomic_0600`, so GET
    // NEVER blocks behind slow external CLI commands (e.g. `tailscale up` or `init.d`).
    if app_raw.is_none() || app_raw.as_deref().is_some_and(|s| s.eq_ignore_ascii_case("all")) {
        let apps = collect_all_apps_summary(sysroot);
        let mut w = JsonWriter::with_capacity(2048);
        w.begin_obj();
        w.kv_bool("ok", true);
        w.kv_str("board_id", &board.board_id);
        w.kv_str("compatible", &board.compatible);
        w.key_arr("apps");
        for a in &apps {
            w.begin_obj();
            w.kv_str("id", a.id);
            w.kv_str("zh_name", a.zh_name);
            w.kv_str("category", a.category);
            w.kv_bool("installed", a.installed);
            w.kv_bool("running", a.running);
            w.kv_bool("has_native_config", a.has_native_config);
            w.kv_u64("webui_port", a.webui_port as u64);
            w.kv_str("webui_path", a.webui_path);
            w.kv_str("route_hint", a.route_hint);
            w.kv_str("mode", &a.mode);
            w.kv_str("summary", &a.summary);
            if PROXY_ENGINES.contains(&a.id) {
                w.kv_bool("enabled", a.enabled);
                w.kv_bool("has_saved_config", a.has_saved_config);
                w.kv_u64("config_bytes", a.config_bytes);
                w.kv_u64("tproxy_port", a.tproxy_port as u64);
                w.kv_str("self_mark", TPROXY_SELF_MARK);
                w.kv_bool("has_sub_url", a.has_sub_url);
                w.kv_str("sub_url_host", &a.sub_url_host);
                w.kv_str("sub_url_preview", &a.sub_url_preview);
                w.kv_u64("sub_updated_at", a.sub_updated_at);
            } else if a.id == "lucky" {
                w.kv_bool("enabled", a.enabled);
                w.kv_bool("has_saved_config", a.has_saved_config);
            }
            w.end_obj();
        }
        w.end_arr();
        w.end_obj();
        return HttpResponse::json(200, w.into_string());
    }

    let raw = app_raw.as_deref().unwrap_or("");
    let Some(app) = canonical_app_id(raw) else {
        return generic::handle_generic_app_get(raw, sysroot, board, &req_id);
    };
    HttpResponse::json(
        200,
        render_app_detail_json(app, sysroot, board, None, None, None),
    )
}

/// `POST /api/system/app-config` — configure, start, stop, restart, logout, or fetch redacted
/// logs for native zero-SSH plugins (`tailscale`, `zerotier`, `frpc`, `aria2`, `sing-box`,
/// `xray-core`, `mihomo`, `lucky`).
pub fn handle_app_config_post(
    req: &HttpRequest,
    sysroot: Option<&Path>,
    board: &BoardCapabilities,
    req_id: &str,
) -> HttpResponse {
    let body = String::from_utf8_lossy(&req.body);
    let Some(root) = JsonParser::parse(&body) else {
        return HttpResponse::error_json(400, "VALIDATION_ERROR", "invalid JSON body", req_id);
    };
    let app_raw = root
        .get("app")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .trim();
    let action = root
        .get("action")
        .and_then(|v| v.as_str())
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "save".to_string());
    let Some(app) = canonical_app_id(app_raw) else {
        return generic::handle_generic_app_post(app_raw, &root, &action, sysroot, board, req_id);
    };
    if !matches!(
        action.as_str(),
        "save" | "start" | "stop" | "restart" | "logout" | "logs" | "fetch_sub" | "install_mihomo"
    ) {
        return HttpResponse::error_json(
            400,
            "VALIDATION_ERROR",
            "action must be save, start, stop, restart, logout, logs, fetch_sub, or install_mihomo",
            req_id,
        );
    }
    if action == "install_mihomo" && app != "mihomo" {
        return HttpResponse::error_json(
            400,
            "VALIDATION_ERROR",
            "install_mihomo is only supported for mihomo",
            req_id,
        );
    }
    if action == "fetch_sub" && !PROXY_ENGINES.contains(&app) {
        return HttpResponse::error_json(
            400,
            "VALIDATION_ERROR",
            "fetch_sub is only supported for sing-box, xray-core, and mihomo",
            req_id,
        );
    }

    // NEVER hold `APP_STORE_LOCK` across blocking external commands; each handler acquires
    // `lock_store()` ONLY around brief local config file load/save sections.
    if action == "logs" {
        let (keywords, secret_hold): (&[&str], Vec<String>) = match app {
            "tailscale" => (&["tailscale", "tailscaled"], Vec::new()),
            "zerotier" => (&["zerotier"], Vec::new()),
            "frpc" => {
                let c = load_frpc_config(sysroot);
                (&["frpc"], vec![c.token])
            }
            "aria2" => {
                let c = load_aria2_config(sysroot);
                (&["aria2"], vec![c.rpc_secret])
            }
            "sing-box" => (&["sing-box"], proxy_log_secrets(&load_proxy_meta(sysroot, "sing-box"))),
            "xray-core" => (
                &["xray", "xray-core"],
                proxy_log_secrets(&load_proxy_meta(sysroot, "xray-core")),
            ),
            "mihomo" => (&["mihomo"], proxy_log_secrets(&load_proxy_meta(sysroot, "mihomo"))),
            "lucky" => (&["lucky"], Vec::new()),
            "ddnsto" => (&["ddnsto", "ddnstod"], load_ddnsto_secrets(sysroot)),
            "prplmesh" => (&["prplmesh", "beerocks"], Vec::new()),
            _ => (&["ipsec-gw", "charon", "swanctl"], Vec::new()),
        };
        let sec_refs: Vec<&str> = secret_hold.iter().map(|s| s.as_str()).collect();
        let logs = collect_app_logs(sysroot, app, keywords, &sec_refs);
        let joined = logs.join("\n");
        let mut w = JsonWriter::with_capacity(joined.len() + 256);
        w.begin_obj();
        w.kv_bool("ok", true);
        w.kv_str("board_id", &board.board_id);
        w.kv_str("compatible", &board.compatible);
        w.kv_str("app", app);
        w.kv_str("action", "logs");
        w.kv_u64("count", logs.len() as u64);
        write_logs_array(&mut w, &logs);
        w.kv_str("log", &joined);
        w.end_obj();
        return HttpResponse::json(200, w.into_string());
    }

    let result: Result<(AppDetailReply, Option<TxCommitResult>), HttpResponse> = match app {
        "tailscale" => handle_tailscale_post(&root, &action, sysroot, req_id).map(|r| (r, None)),
        "zerotier" => handle_zerotier_post(&root, &action, sysroot, req_id).map(|r| (r, None)),
        "frpc" => handle_frpc_post(&root, &action, sysroot, req_id).map(|r| (r, None)),
        "aria2" => handle_aria2_post(&root, &action, sysroot, req_id).map(|r| (r, None)),
        "sing-box" | "xray-core" | "mihomo" => {
            handle_proxy_engine_post(app, &root, &action, sysroot, req_id)
        }
        "lucky" => handle_lucky_post(&action, sysroot, req_id).map(|r| (r, None)),
        _ => {
            return HttpResponse::error_json(
                400,
                "USE_DEDICATED_ROUTE",
                "该组件拥有独立管理页面，请使用其专用接口进行配置",
                req_id,
            );
        }
    };
    match result {
        Ok((reply, tx_commit)) => HttpResponse::json(
            200,
            render_app_detail_json_ex(
                app,
                if reply.use_live_sysroot { None } else { sysroot },
                board,
                Some(&reply.action),
                Some(reply.applied_live),
                Some(&reply.message),
                reply.tailscale_login_url_fallback.as_deref(),
                reply.version.as_deref(),
                tx_commit.as_ref(),
            ),
        ),
        Err(resp) => resp,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    use super::super::proxy::{
        ensure_proxy_config_nonempty, ensure_proxy_uci_enabled, other_active_tproxy_cores,
        render_tproxy_nft, should_teardown_tproxy, MAX_PROXY_CONFIG_BYTES,
    };
    use super::super::shared::{make_get, make_post, make_sysroot};
    use super::super::tunnels::{
        build_tailscale_up_args, extract_tailscale_auth_url, parse_tailscale_status_json,
        parse_zerotier_listnetworks, TailscalePref,
    };

    #[test]
    fn tailscale_dns_defaults_off_and_persists_explicit_choice() {
        let dir = make_sysroot("tailscale_dns");
        let board = BoardCapabilities::g100s_17n3();
        let path = dir.join("etc/ferro/app-tailscale.json");
        fs::write(&path, r#"{"accept_routes":true}"#).unwrap();
        let args = || build_tailscale_up_args(&load_tailscale_pref(Some(&dir)), None);
        assert!(args().iter().any(|a| a == "--accept-dns=false"));
        for (action, expected) in [
            (r#""action":"start""#, false),
            (r#""action":"save","accept_dns":true"#, true),
            (r#""action":"restart""#, true),
            (r#""action":"save","accept_dns":false"#, false),
        ] {
            let body = format!(r#"{{"app":"tailscale",{action}}}"#);
            let resp = handle_app_config_post(&make_post(&body), Some(&dir), &board, "dns");
            assert_eq!(resp.status, 200);
            let field = format!(r#""accept_dns":{expected}"#);
            assert!(String::from_utf8_lossy(&resp.body).contains(&field));
            assert!(fs::read_to_string(&path).unwrap().contains(&field));
            assert!(args().contains(&format!("--accept-dns={expected}")));
        }
        let invalid = make_post(r#"{"app":"tailscale","action":"save","accept_dns":"invalid"}"#);
        assert_eq!(handle_app_config_post(&invalid, Some(&dir), &board, "dns").status, 400);
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn app_all_returns_11_apps_with_live_runtime_status() {
        let dir = make_sysroot("all");
        let board = BoardCapabilities::g100s_17n3();

        fs::write(dir.join("usr/sbin/tailscale"), b"stub").unwrap();
        fs::write(dir.join("usr/bin/lucky"), b"stub").unwrap();
        fs::write(dir.join("usr/sbin/ipsec-gw-ctl"), b"stub").unwrap();
        fs::write(dir.join("etc/ipsec-gw/enabled"), b"").unwrap();
        fs::create_dir_all(dir.join("proc/2100")).unwrap();
        fs::write(dir.join("proc/2100/comm"), "tailscaled\n").unwrap();
        fs::write(
            dir.join("tmp/tailscale-status.json"),
            r#"{"BackendState":"Running","AuthURL":"","Self":{"HostName":"ferro-gw","Online":true,"TailscaleIPs":["100.64.0.10"]},"Peer":{"k1":{"HostName":"nas","DNSName":"nas.ts.net.","TailscaleIPs":["100.64.0.20"],"OS":"linux","Online":true,"RxBytes":1024,"TxBytes":2048,"CurAddr":"1.2.3.4:41641"}}}"#,
        )
        .unwrap();

        let resp = handle_app_config_get(&make_get("app=all"), Some(&dir), &board);
        assert_eq!(resp.status, 200);
        let body = String::from_utf8_lossy(&resp.body);
        for app_id in [
            "tailscale",
            "zerotier",
            "frpc",
            "aria2",
            "sing-box",
            "xray-core",
            "mihomo",
            "lucky",
            "ddnsto",
            "prplmesh",
            "ipsec-gw",
        ] {
            assert!(body.contains(&format!("\"id\":\"{app_id}\"")), "missing {app_id}");
        }
        assert!(body.contains("100.64.0.10"));
        assert!(body.contains("\"webui_port\":16601"));
        assert!(body.contains("\"route_hint\":\"#security/ddnsto\""));
        assert!(body.contains("\"route_hint\":\"#wireless/mesh\""));
        assert!(body.contains("\"route_hint\":\"#security/proxy\""));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn tailscale_zerotier_frpc_aria2_crud_validation_and_secret_redaction() {
        let dir = make_sysroot("plugins");
        let board = BoardCapabilities::g100s_17n3();

        fs::write(dir.join("usr/sbin/tailscale"), b"stub").unwrap();
        fs::write(dir.join("usr/bin/zerotier-one"), b"stub").unwrap();
        fs::write(dir.join("usr/bin/frpc"), b"stub").unwrap();
        fs::write(dir.join("usr/bin/aria2c"), b"stub").unwrap();

        // 1. Tailscale: save with auth_key -> NEVER echoed; rejects bad CIDR & bad hostname.
        assert_eq!(
            handle_app_config_post(
                &make_post(r#"{"app":"tailscale","action":"save","advertise_routes":"not-a-cidr"}"#),
                Some(&dir),
                &board,
                "t0"
            )
            .status,
            400
        );
        let ts = handle_app_config_post(
            &make_post(
                r#"{"app":"tailscale","action":"save","auth_key":"tskey-auth-SECRET123","hostname":"ferro-home","advertise_routes":"192.168.100.0/24","advertise_exit_node":true,"accept_routes":true}"#,
            ),
            Some(&dir),
            &board,
            "t1",
        );
        assert_eq!(ts.status, 200);
        let ts_s = String::from_utf8_lossy(&ts.body);
        assert!(ts_s.contains("\"has_auth_key\":true"));
        assert!(ts_s.contains("\"hostname\":\"ferro-home\""));
        assert!(!ts_s.contains("SECRET123"), "tailscale auth_key leaked!");

        // 2. ZeroTier: strictly validates 16-hex network IDs & parses listnetworks.
        assert_eq!(
            handle_app_config_post(
                &make_post(r#"{"app":"zerotier","action":"save","enabled":true,"networks":["invalid-id"]}"#),
                Some(&dir),
                &board,
                "z0"
            )
            .status,
            400
        );
        fs::write(
            dir.join("tmp/zerotier-listnetworks.txt"),
            "200 listnetworks <nwid> <name> <mac> <status> <type> <dev> <ZT assigned ips>\n\
             200 listnetworks 8056c2e21c000001 earth.zt 12:34:56:78:9a:bc OK PUBLIC zt0 10.147.20.5/24\n",
        )
        .unwrap();
        let zt = handle_app_config_post(
            &make_post(
                r#"{"app":"zerotier","action":"save","enabled":true,"networks":["8056C2E21C000001"]}"#,
            ),
            Some(&dir),
            &board,
            "z1",
        );
        assert_eq!(zt.status, 200);
        let zt_s = String::from_utf8_lossy(&zt.body);
        assert!(zt_s.contains("\"8056c2e21c000001\""));
        assert!(zt_s.contains("\"assigned_ips\":\"10.147.20.5/24\""));
        let zt_uci = fs::read_to_string(dir.join("etc/config/zerotier")).unwrap();
        assert!(zt_uci.contains("list join '8056c2e21c000001'"));

        // 3. FRPC: writes 0600 TOML with [[proxies]], NEVER echoes token, redacts logs.
        let frp = handle_app_config_post(
            &make_post(
                r#"{"app":"frpc","action":"save","enabled":true,"server_addr":"frp.example.com","server_port":7000,"token":"FrpTopSecret#88","proxies":[{"name":"ssh","type":"tcp","local_ip":"127.0.0.1","local_port":22,"remote_port":6022},{"name":"web","type":"http","local_ip":"192.168.100.1","local_port":80,"custom_domains":["rtr.example.com"]}]}"#,
            ),
            Some(&dir),
            &board,
            "f1",
        );
        assert_eq!(frp.status, 200);
        let frp_s = String::from_utf8_lossy(&frp.body);
        assert!(frp_s.contains("\"has_token\":true"));
        assert!(frp_s.contains("\"server_addr\":\"frp.example.com\""));
        assert!(frp_s.contains("\"name\":\"ssh\""));
        assert!(frp_s.contains("\"rtr.example.com\""));
        assert!(!frp_s.contains("FrpTopSecret"), "frpc token leaked!");

        let toml = fs::read_to_string(dir.join("etc/frp/frpc.toml")).unwrap();
        assert!(toml.contains("serverAddr = \"frp.example.com\""));
        assert!(toml.contains("[[proxies]]"));
        let frp_mode = fs::metadata(dir.join("etc/frp/frpc.toml"))
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(frp_mode, 0o600);

        // Log redaction test for frpc.
        fs::write(
            dir.join("tmp/ferro-proxy-frpc.log"),
            "frpc: connected token=FrpTopSecret#88 ok\n",
        )
        .unwrap();
        let frp_logs = handle_app_config_post(
            &make_post(r#"{"app":"frpc","action":"logs"}"#),
            Some(&dir),
            &board,
            "f2",
        );
        assert_eq!(frp_logs.status, 200);
        let fl_s = String::from_utf8_lossy(&frp_logs.body);
        assert!(!fl_s.contains("FrpTopSecret"));
        assert!(fl_s.contains("[REDACTED]"));

        // 4. Aria2: writes 0600 UCI, validates dir traversal, NEVER echoes rpc_secret.
        assert_eq!(
            handle_app_config_post(
                &make_post(r#"{"app":"aria2","action":"save","dir":"/mnt/../etc"}"#),
                Some(&dir),
                &board,
                "a0"
            )
            .status,
            400
        );
        let a2 = handle_app_config_post(
            &make_post(
                r#"{"app":"aria2","action":"save","enabled":true,"dir":"/mnt/sda1/dl","rpc_listen_port":6800,"rpc_secret":"AriaSecret!77","max_concurrent_downloads":8}"#,
            ),
            Some(&dir),
            &board,
            "a1",
        );
        assert_eq!(a2.status, 200);
        let a2_s = String::from_utf8_lossy(&a2.body);
        assert!(a2_s.contains("\"has_secret\":true"));
        assert!(a2_s.contains("\"max_concurrent_downloads\":8"));
        assert!(!a2_s.contains("AriaSecret"), "aria2 rpc_secret leaked!");

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn proxy_engines_save_size_cap_json_validation_and_tproxy_nft() {
        let dir = make_sysroot("proxy");
        let board = BoardCapabilities::g100s_17n3();

        fs::write(dir.join("usr/bin/sing-box"), b"stub").unwrap();
        fs::write(dir.join("usr/bin/mihomo"), b"stub").unwrap();

        // Reject invalid JSON for sing-box.
        assert_eq!(
            handle_app_config_post(
                &make_post(r#"{"app":"sing-box","action":"save","config_content":"{bad json"}"#),
                Some(&dir),
                &board,
                "px0"
            )
            .status,
            400
        );

        // Save valid sing-box config & metadata.
        let sb = handle_app_config_post(
            &make_post(
                r#"{"app":"sing-box","action":"save","enabled":true,"mode":"tproxy","webui_port":9090,"tproxy_port":7895,"config_content":"{\"log\":{\"level\":\"info\"}}"}"#,
            ),
            Some(&dir),
            &board,
            "px1",
        );
        assert_eq!(sb.status, 200);
        let sb_s = String::from_utf8_lossy(&sb.body);
        assert!(sb_s.contains("\"mode\":\"tproxy\""));
        assert!(sb_s.contains("\"webui_port\":9090"));
        assert!(sb_s.contains("\"config_path\":\"/etc/sing-box/config.json\""));

        let sb_mode = fs::metadata(dir.join("etc/sing-box/config.json"))
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(sb_mode, 0o600);

        // Save valid mihomo YAML config.
        let mh = handle_app_config_post(
            &make_post(
                r#"{"app":"mihomo","action":"save","enabled":true,"mode":"tun","webui_port":9090,"config_content":"mixed-port: 7890\nmode: rule\n"}"#,
            ),
            Some(&dir),
            &board,
            "px2",
        );
        assert_eq!(mh.status, 200);
        assert!(String::from_utf8_lossy(&mh.body).contains("\"mode\":\"tun\""));
        assert!(fs::read_to_string(dir.join("etc/mihomo/config.yaml"))
            .unwrap()
            .contains("mixed-port: 7890"));

        // Verify tproxy nft ruleset generation uses masked RMW preserving meta mark [31:8].
        let nft = render_tproxy_nft(7895, 1);
        assert!(nft.contains("table inet ferro_tproxy {"));
        assert!(nft.contains("meta mark 0xff return"));
        assert!(nft.contains("tproxy ip to :7895 meta mark set meta mark & 0xffffff00 | 0x1 accept"));
        assert!(nft.contains("tproxy ip6 to :7895 meta mark set meta mark & 0xffffff00 | 0x1 accept"));
        assert!(!nft.contains("meta mark set 0x1 "));
        assert!(zwrt_fw::audit_ruleset_metadata_isolation(&nft).is_ok());

        // Verify >512 KiB config rejection.
        let oversized = format!(
            "{{\"app\":\"mihomo\",\"action\":\"save\",\"config_content\":\"{}\"}}",
            "a".repeat(MAX_PROXY_CONFIG_BYTES + 1)
        );
        assert_eq!(
            handle_app_config_post(&make_post(&oversized), Some(&dir), &board, "px3").status,
            413
        );

        // Verify xray-core save + lucky GET/POST + built-in detail views.
        fs::write(dir.join("usr/bin/xray"), b"stub").unwrap();
        fs::write(dir.join("usr/bin/lucky"), b"stub").unwrap();
        let xr = handle_app_config_post(
            &make_post(
                r#"{"app":"xray-core","action":"save","enabled":true,"mode":"mixed","config_text":"{\"inbounds\":[]}"}"#,
            ),
            Some(&dir),
            &board,
            "px4",
        );
        assert_eq!(xr.status, 200);
        assert!(String::from_utf8_lossy(&xr.body).contains("\"mode\":\"mixed\""));
        assert!(fs::read_to_string(dir.join("etc/xray/config.json"))
            .unwrap()
            .contains("inbounds"));

        let lk = handle_app_config_get(&make_get("app=lucky"), Some(&dir), &board);
        assert_eq!(lk.status, 200);
        assert!(String::from_utf8_lossy(&lk.body).contains("\"webui_port\":16601"));
        let lk_p = handle_app_config_post(
            &make_post(r#"{"app":"lucky","action":"restart"}"#),
            Some(&dir),
            &board,
            "px5",
        );
        assert_eq!(lk_p.status, 200);

        for builtin in ["ddnsto", "prplmesh", "ipsec-gw"] {
            let g = handle_app_config_get(&make_get(&format!("app={builtin}")), Some(&dir), &board);
            assert_eq!(g.status, 200);
            assert!(String::from_utf8_lossy(&g.body).contains("\"has_native_config\":false"));
        }

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn v420_p0_category_zombie_logs_tproxy_mutex_and_tailscale_timeout() {
        let dir = make_sysroot("v420_p0");
        let board = BoardCapabilities::g100s_17n3();

        // 1. Category alignment: ZERO "proxy_security", ALL proxy apps + ipsec-gw use "proxy_sec"!
        let all_resp = handle_app_config_get(&make_get("app=all"), Some(&dir), &board);
        assert_eq!(all_resp.status, 200);
        let all_body = String::from_utf8_lossy(&all_resp.body);
        assert!(
            !all_body.contains("proxy_security"),
            "legacy proxy_security category must be eliminated: {all_body}"
        );
        for id in ["sing-box", "xray-core", "mihomo", "ipsec-gw"] {
            assert!(
                all_body.contains(&format!("\"id\":\"{id}\"")),
                "missing {id} in app=all"
            );
        }
        assert!(all_body.contains("\"category\":\"proxy_sec\""));

        // 2. Tailscale: bounded --timeout<=8s args + AuthURL extraction + Relay parsing + clear_auth_key.
        let ts_pref = TailscalePref {
            enabled: Some(true),
            hostname: "ferro-g100".to_string(),
            advertise_routes: "192.168.10.0/24".to_string(),
            advertise_exit_node: false,
            accept_routes: true,
            accept_dns: false,
            netfilter_mode: "off".to_string(),
            has_auth_key: false,
        };
        let args_interactive = build_tailscale_up_args(&ts_pref, None);
        assert!(args_interactive.iter().any(|a| a == "--timeout=5s"), "{args_interactive:?}");
        assert!(
            args_interactive.iter().any(|a| a == "--netfilter-mode=off"),
            "{args_interactive:?}"
        );
        let args_with_key = build_tailscale_up_args(&ts_pref, Some("tskey-auth-abc"));
        assert!(args_with_key.iter().any(|a| a == "--accept-dns=false"));
        assert!(args_with_key.iter().any(|a| a == "--timeout=8s"), "{args_with_key:?}");
        assert_eq!(
            extract_tailscale_auth_url(
                "To authenticate, visit:\n\n\thttps://login.tailscale.com/a/1234abcd\n"
            ),
            "https://login.tailscale.com/a/1234abcd"
        );
        let ts_parsed = parse_tailscale_status_json(
            r#"{"BackendState":"NeedsLogin","AuthURL":"https://login.tailscale.com/a/xyz","Self":{"HostName":"ferro","Online":false},"Peer":{"p1":{"HostName":"mac","DNSName":"mac.ts.net.","TailscaleIPs":["100.64.0.9"],"OS":"macOS","Online":true,"RxBytes":10,"TxBytes":20,"CurAddr":"","Relay":"hkg"}}}"#,
        );
        assert_eq!(ts_parsed.login_url, "https://login.tailscale.com/a/xyz");
        assert_eq!(ts_parsed.peers.len(), 1);
        assert_eq!(ts_parsed.peers[0].relay, "hkg");

        // 3. Zombie process filtering in scan_proc_for_names (both `/proc/<pid>/stat` & `status`).
        fs::create_dir_all(dir.join("proc/3001")).unwrap();
        fs::write(dir.join("proc/3001/comm"), "sing-box\n").unwrap();
        fs::write(dir.join("proc/3001/stat"), "3001 (sing-box) Z 1 3001 3001 0 -1\n").unwrap();
        fs::create_dir_all(dir.join("proc/3002")).unwrap();
        fs::write(dir.join("proc/3002/comm"), "mihomo\n").unwrap();
        fs::write(dir.join("proc/3002/status"), "Name:\tmihomo\nState:\tZ (zombie)\n").unwrap();
        assert_eq!(
            scan_proc_for_names(&dir.join("proc"), &["sing-box"]),
            None,
            "zombie sing-box from stat must NOT report running"
        );
        assert_eq!(
            scan_proc_for_names(&dir.join("proc"), &["mihomo"]),
            None,
            "zombie mihomo from status must NOT report running"
        );
        // Live sleeping process IS detected while zombie sibling is ignored.
        fs::create_dir_all(dir.join("proc/3003")).unwrap();
        fs::write(dir.join("proc/3003/comm"), "sing-box\n").unwrap();
        fs::write(dir.join("proc/3003/stat"), "3003 (sing-box) S 1 3003 3003 0 -1\n").unwrap();
        assert_eq!(
            scan_proc_for_names(&dir.join("proc"), &["sing-box"]),
            Some(3003)
        );

        // 4. Dedicated log preserves stack-trace lines WITHOUT process-name keyword even when sys_log is non-empty!
        fs::write(
            dir.join("var/log/sing-box.log"),
            "daemon.info syslogd: unrelated router event\ndaemon.info sing-box: started\n",
        )
        .unwrap();
        fs::write(
            dir.join("tmp/ferro-proxy-sing-box.log"),
            "FATAL[0000] decode config: unknown field \"bad_key\"\ngoroutine 1 [running]:\nmain.start(token=TopSecret99)\n",
        )
        .unwrap();
        let logs = collect_app_logs(Some(&dir), "sing-box", &["sing-box"], &["TopSecret99"]);
        let joined = logs.join("\n");
        assert!(joined.contains("decode config: unknown field"), "{joined}");
        assert!(joined.contains("goroutine 1 [running]:"), "{joined}");
        assert!(!joined.contains("unrelated router event"), "{joined}");
        assert!(!joined.contains("TopSecret99"), "secret leaked in log: {joined}");
        assert!(joined.contains("[REDACTED]"), "{joined}");

        // 5. Proxy engine GET exposes `tproxy_port` + `self_mark: "0xff"`, POST updates `tproxy_port`,
        //    non-empty config guard blocks empty wipeout, UCI sync enables sing-box, and TPROXY
        //    mutual exclusion checks other active tproxy cores!
        fs::write(dir.join("usr/bin/sing-box"), b"stub").unwrap();
        fs::write(dir.join("usr/bin/xray"), b"stub").unwrap();
        let sb_save = handle_app_config_post(
            &make_post(
                r#"{"app":"sing-box","action":"save","enabled":true,"mode":"tproxy","tproxy_port":7896,"config_content":"{\"inbounds\":[]}"}"#,
            ),
            Some(&dir),
            &board,
            "v1",
        );
        assert_eq!(sb_save.status, 200);
        let sb_get = handle_app_config_get(&make_get("app=sing-box"), Some(&dir), &board);
        assert_eq!(sb_get.status, 200);
        let sb_body = String::from_utf8_lossy(&sb_get.body);
        assert!(sb_body.contains("\"tproxy_port\":7896"), "{sb_body}");
        assert!(sb_body.contains("\"self_mark\":\"0xff\""), "{sb_body}");

        // Blocking empty wipeout of existing non-empty proxy config.
        let wipe = handle_app_config_post(
            &make_post(r#"{"app":"sing-box","action":"save","enabled":true,"config_content":""}"#),
            Some(&dir),
            &board,
            "v2",
        );
        assert_eq!(wipe.status, 400);
        assert!(ensure_proxy_config_nonempty(Some(&dir), "sing-box").is_ok());
        assert!(ensure_proxy_config_nonempty(Some(&dir), "xray-core").is_err());

        // UCI sync for sing-box writes `enabled '1'` and `conffile '/etc/sing-box/config.json'`.
        ensure_proxy_uci_enabled(Some(&dir), "sing-box", "/etc/sing-box/config.json", true).unwrap();
        let sb_uci = fs::read_to_string(dir.join("etc/config/sing-box")).unwrap();
        assert!(sb_uci.contains("option enabled '1'"), "{sb_uci}");
        assert!(sb_uci.contains("option conffile '/etc/sing-box/config.json'"), "{sb_uci}");

        // TPROXY mutual exclusion: sing-box (pid 3003) is running in tproxy mode, so stopping xray-core
        // MUST NOT tear down `ferro_tproxy`, while stopping sing-box (when xray is not running) DOES!
        assert_eq!(
            other_active_tproxy_cores(Some(&dir), "xray-core"),
            vec!["sing-box"]
        );
        assert!(!should_teardown_tproxy(Some(&dir), "xray-core"));
        assert!(should_teardown_tproxy(Some(&dir), "sing-box"));

        // 6. ZeroTier listnetworks with spaces in network name parses cleanly without column shift!
        let zt_nets = parse_zerotier_listnetworks(
            "200 listnetworks 8056c2e21c000001 Home Office LAN 12:34:56:78:9a:bc OK PRIVATE zt0 10.147.20.8/24\n",
        );
        assert_eq!(zt_nets.len(), 1);
        assert_eq!(zt_nets[0].name, "Home Office LAN");
        assert_eq!(zt_nets[0].mac, "12:34:56:78:9a:bc");
        assert_eq!(zt_nets[0].status, "OK");
        assert_eq!(zt_nets[0].net_type, "PRIVATE");
        assert_eq!(zt_nets[0].dev, "zt0");
        assert_eq!(zt_nets[0].assigned_ips, "10.147.20.8/24");

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn proxy_install_mihomo_fetch_sub_and_zero_token_leak_in_sysroot() {
        let dir = make_sysroot("mihomo_sub");
        let board = BoardCapabilities::g100s_17n3();

        // 1. install_mihomo in sysroot mode validates safely without network, rejects non-mihomo & bad tag
        let bad_app = handle_app_config_post(
            &make_post(r#"{"app":"sing-box","action":"install_mihomo"}"#),
            Some(&dir),
            &board,
            "im0",
        );
        assert_eq!(bad_app.status, 400);

        let bad_tag = handle_app_config_post(
            &make_post(r#"{"app":"mihomo","action":"install_mihomo","version":"../evil"}"#),
            Some(&dir),
            &board,
            "im1",
        );
        assert_eq!(bad_tag.status, 400);

        let ok_inst = handle_app_config_post(
            &make_post(r#"{"app":"mihomo","action":"install_mihomo"}"#),
            Some(&dir),
            &board,
            "im2",
        );
        assert_eq!(ok_inst.status, 200);
        let ok_inst_s = String::from_utf8_lossy(&ok_inst.body);
        assert!(ok_inst_s.contains("\"ok\":true"), "{ok_inst_s}");
        assert!(ok_inst_s.contains("\"action\":\"install_mihomo\""), "{ok_inst_s}");
        assert!(ok_inst_s.contains("\"applied_live\":false"), "{ok_inst_s}");
        assert!(ok_inst_s.contains("\"version\":\"dry-run\""), "{ok_inst_s}");

        // 2. fetch_sub rejects non-proxy app, empty missing URL, and SSRF URL
        assert_eq!(
            handle_app_config_post(
                &make_post(r#"{"app":"frpc","action":"fetch_sub","sub_url":"https://sub.example.com/a"}"#),
                Some(&dir),
                &board,
                "fs0"
            )
            .status,
            400
        );
        assert_eq!(
            handle_app_config_post(
                &make_post(r#"{"app":"mihomo","action":"fetch_sub"}"#),
                Some(&dir),
                &board,
                "fs1"
            )
            .status,
            400
        );
        assert_eq!(
            handle_app_config_post(
                &make_post(r#"{"app":"mihomo","action":"fetch_sub","sub_url":"http://127.0.0.1:8080/sub"}"#),
                Some(&dir),
                &board,
                "fs2"
            )
            .status,
            400
        );

        // 3. fetch_sub with valid URL saves 0600 meta and NEVER leaks token in POST, GET detail, app=all, or logs!
        let sub_secret = "SubSecretTokenXYZ789";
        let sub_url = format!(
            "https://sub.airport.example/api/v1/subscribe?token={sub_secret}&flag=clash"
        );
        let fs_ok = handle_app_config_post(
            &make_post(&format!(
                r#"{{"app":"mihomo","action":"fetch_sub","sub_url":"{sub_url}"}}"#
            )),
            Some(&dir),
            &board,
            "fs3",
        );
        assert_eq!(fs_ok.status, 200);
        let fs_s = String::from_utf8_lossy(&fs_ok.body);
        assert!(fs_s.contains("\"has_sub_url\":true"), "{fs_s}");
        assert!(fs_s.contains("\"sub_url_host\":\"sub.airport.example\""), "{fs_s}");
        assert!(
            fs_s.contains("\"sub_url_preview\":\"https://sub.airport.example/***\""),
            "{fs_s}"
        );
        assert!(!fs_s.contains(sub_secret), "subscription token leaked in POST response: {fs_s}");

        // Meta file on disk is 0600
        let meta_mode = fs::metadata(dir.join("etc/ferro/proxy-mihomo.json"))
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(meta_mode, 0o600);

        // Second fetch_sub omitting `sub_url` reuses saved URL cleanly
        let fs_reuse = handle_app_config_post(
            &make_post(r#"{"app":"mihomo","action":"fetch_sub"}"#),
            Some(&dir),
            &board,
            "fs4",
        );
        assert_eq!(fs_reuse.status, 200);
        let fs_reuse_s = String::from_utf8_lossy(&fs_reuse.body);
        assert!(fs_reuse_s.contains("\"has_sub_url\":true"), "{fs_reuse_s}");
        assert!(!fs_reuse_s.contains(sub_secret), "token leaked on reuse: {fs_reuse_s}");

        // GET detail & GET app=all NEVER leak subscription token
        let g_det = handle_app_config_get(&make_get("app=mihomo"), Some(&dir), &board);
        assert_eq!(g_det.status, 200);
        let g_det_s = String::from_utf8_lossy(&g_det.body);
        assert!(g_det_s.contains("\"has_sub_url\":true"), "{g_det_s}");
        assert!(g_det_s.contains("\"sub_url_preview\":\"https://sub.airport.example/***\""), "{g_det_s}");
        assert!(!g_det_s.contains(sub_secret), "token leaked in GET detail: {g_det_s}");

        let g_all = handle_app_config_get(&make_get("app=all"), Some(&dir), &board);
        assert_eq!(g_all.status, 200);
        let g_all_s = String::from_utf8_lossy(&g_all.body);
        assert!(g_all_s.contains("\"has_sub_url\":true"), "{g_all_s}");
        assert!(!g_all_s.contains(sub_secret), "token leaked in GET app=all: {g_all_s}");

        // Logs redaction: even if mihomo logs the full URL or token, logs redact it!
        fs::write(
            dir.join("tmp/ferro-proxy-mihomo.log"),
            format!("mihomo: fetching {sub_url}\nmihomo: failed token={sub_secret}\n"),
        )
        .unwrap();
        let logs_resp = handle_app_config_post(
            &make_post(r#"{"app":"mihomo","action":"logs"}"#),
            Some(&dir),
            &board,
            "fs5",
        );
        assert_eq!(logs_resp.status, 200);
        let logs_s = String::from_utf8_lossy(&logs_resp.body);
        assert!(!logs_s.contains(sub_secret), "token leaked in logs: {logs_s}");
        assert!(logs_s.contains("[REDACTED]"), "{logs_s}");

        // Clearing saved sub_url via save + clear_sub_url works
        let clr = handle_app_config_post(
            &make_post(r#"{"app":"mihomo","action":"save","clear_sub_url":true}"#),
            Some(&dir),
            &board,
            "fs6",
        );
        assert_eq!(clr.status, 200);
        let clr_s = String::from_utf8_lossy(&clr.body);
        assert!(clr_s.contains("\"has_sub_url\":false"), "{clr_s}");
        assert!(clr_s.contains("\"sub_url_preview\":\"\""), "{clr_s}");

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn uninstalled_proxy_and_apps_expose_preserved_config_and_sub_metadata() {
        let dir = make_sysroot("uninst_saved");
        let board = BoardCapabilities::g100s_17n3();

        // Mihomo binary intentionally ABSENT, but preserved config.yaml & proxy-mihomo.json exist!
        fs::create_dir_all(dir.join("etc/mihomo")).unwrap();
        fs::create_dir_all(dir.join("etc/ferro")).unwrap();
        fs::write(
            dir.join("etc/mihomo/config.yaml"),
            "mixed-port: 7890\nmode: rule\nproxies: []\n",
        )
        .unwrap();
        fs::write(
            dir.join("etc/ferro/proxy-mihomo.json"),
            r#"{"enabled":true,"mode":"tun","webui_port":9090,"tproxy_port":7893,"sub_url":"https://sub.keep.example/api?token=KeepSecret888","sub_updated_at":1770000123}"#,
        )
        .unwrap();

        // Also simulate preserved Tailscale state, ZeroTier config, FRPC config, and Lucky enabled state while uninstalled.
        fs::create_dir_all(dir.join("var/lib/tailscale")).unwrap();
        fs::write(dir.join("var/lib/tailscale/tailscaled.state"), b"state").unwrap();
        fs::create_dir_all(dir.join("etc/frp")).unwrap();
        fs::write(dir.join("etc/frp/frpc.toml"), "serverAddr = \"frp.keep.example\"\nserverPort = 7000\n").unwrap();
        fs::create_dir_all(dir.join("etc/lucky")).unwrap();
        fs::write(dir.join("etc/lucky/lucky.conf"), "{}\n").unwrap();

        let all_resp = handle_app_config_get(&make_get("app=all"), Some(&dir), &board);
        assert_eq!(all_resp.status, 200);
        let all_s = String::from_utf8_lossy(&all_resp.body);
        assert!(all_s.contains("\"id\":\"mihomo\""), "{all_s}");
        assert!(all_s.contains("\"installed\":false"), "{all_s}");
        assert!(all_s.contains("\"has_saved_config\":true"), "{all_s}");
        assert!(all_s.contains("\"has_sub_url\":true"), "{all_s}");
        assert!(all_s.contains("\"sub_url_preview\":\"https://sub.keep.example/***\""), "{all_s}");
        assert!(all_s.contains("\"sub_updated_at\":1770000123"), "{all_s}");
        assert!(all_s.contains("内核未安装 · 已保留配置与订阅"), "{all_s}");
        assert!(all_s.contains("未安装 · 已保留组网配置"), "{all_s}");
        assert!(all_s.contains("frp.keep.example:7000"), "{all_s}");
        assert!(!all_s.contains("KeepSecret888"), "secret leaked in app=all: {all_s}");

        let det_resp = handle_app_config_get(&make_get("app=mihomo"), Some(&dir), &board);
        assert_eq!(det_resp.status, 200);
        let det_s = String::from_utf8_lossy(&det_resp.body);
        assert!(det_s.contains("\"installed\":false"), "{det_s}");
        assert!(det_s.contains("\"has_saved_config\":true"), "{det_s}");
        assert!(det_s.contains("\"has_sub_url\":true"), "{det_s}");
        assert!(det_s.contains("mixed-port: 7890"), "{det_s}");
        assert!(det_s.contains("\"sub_url_preview\":\"https://sub.keep.example/***\""), "{det_s}");
        assert!(!det_s.contains("KeepSecret888"), "secret leaked in detail: {det_s}");

        // Lucky POST start/stop persists enabled flag in /etc/ferro/app-lucky.json.
        let lk_start = handle_app_config_post(
            &make_post(r#"{"app":"lucky","action":"start"}"#),
            Some(&dir),
            &board,
            "lk1",
        );
        assert_eq!(lk_start.status, 200);
        assert!(String::from_utf8_lossy(&lk_start.body).contains("\"enabled\":true"));
        assert!(load_lucky_enabled(Some(&dir)));

        let lk_stop = handle_app_config_post(
            &make_post(r#"{"app":"lucky","action":"stop"}"#),
            Some(&dir),
            &board,
            "lk2",
        );
        assert_eq!(lk_stop.status, 200);
        assert!(!load_lucky_enabled(Some(&dir)));

        // Tailscale POST stop persists enabled:false so restore-user-packages respects disabled state.
        let ts_stop = handle_app_config_post(
            &make_post(r#"{"app":"tailscale","action":"stop"}"#),
            Some(&dir),
            &board,
            "ts_stop",
        );
        assert_eq!(ts_stop.status, 200);
        assert_eq!(load_tailscale_pref(Some(&dir)).enabled, Some(false));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn ddnsto_logs_redact_uci_secrets_and_kv_flags() {
        let dir = make_sysroot("ddnsto_redact");
        let board = BoardCapabilities::g100s_17n3();
        fs::write(
            dir.join("etc/config/ddnsto"),
            "config ddnsto\n\toption token 'DdnstoTok9988'\n\toption feat_password 'FeatPass7766'\n",
        )
        .unwrap();
        fs::write(
            dir.join("var/log/ddnsto.log"),
            "ddnstod: raw DdnstoTok9988 feat_password=OtherSecret1 pass=ShortPass --token=CliTok22\n\
             ddnstod: pwd FeatPass7766\n",
        )
        .unwrap();
        let resp = handle_app_config_post(
            &make_post(r#"{"app":"ddnsto","action":"logs"}"#),
            Some(&dir),
            &board,
            "dd1",
        );
        assert_eq!(resp.status, 200);
        let s = String::from_utf8_lossy(&resp.body);
        for leak in ["DdnstoTok9988", "FeatPass7766", "OtherSecret1", "ShortPass", "CliTok22"] {
            assert!(!s.contains(leak), "ddnsto secret leaked ({leak}): {s}");
        }
        assert!(s.contains("[REDACTED]"), "{s}");
        let _ = fs::remove_dir_all(&dir);
    }
}
