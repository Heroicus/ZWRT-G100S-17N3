// SPDX-License-Identifier: GPL-2.0-only
//! Aria2 download engine and Lucky reverse-proxy service handlers.

use std::fs;
use std::path::Path;

use zte_sys::json::JsonWriter;

use crate::http::HttpResponse;

use super::shared::{
    first_existing_path, has_control_chars, is_truthy, lock_store, resolve_path, run_clean_status,
    run_clean_status_timeout, scan_proc_for_names, spawn_detached_logged, stop_by_pidfile_or_proc,
    write_atomic_0600, AppDetailReply, JVal, JsonParser, UciDoc,
};

// ===========================================================================
// 4. Aria2 (`/etc/config/aria2`)
// ===========================================================================

#[derive(Clone, Debug)]
pub(super) struct Aria2Config {
    pub(super) enabled: bool,
    pub(super) dir: String,
    pub(super) rpc_listen_port: u16,
    pub(super) rpc_secret: String,
    pub(super) max_concurrent_downloads: u32,
}

impl Default for Aria2Config {
    fn default() -> Self {
        Self {
            enabled: false,
            dir: "/mnt/sda1/downloads".to_string(),
            rpc_listen_port: 6800,
            rpc_secret: String::new(),
            max_concurrent_downloads: 5,
        }
    }
}

pub(super) fn load_aria2_config(sysroot: Option<&Path>) -> Aria2Config {
    let raw = fs::read_to_string(resolve_path(sysroot, "/etc/config/aria2")).unwrap_or_default();
    let doc = UciDoc::parse(&raw);
    let sec = doc.first_by_type("aria2");
    let mut cfg = Aria2Config::default();
    if let Some(s) = sec {
        cfg.enabled = is_truthy(s.get_option("enabled"));
        if let Some(d) = s.get_option("dir") {
            if !d.is_empty() {
                cfg.dir = d.to_string();
            }
        }
        if let Some(p) = s
            .get_option("rpc_listen_port")
            .and_then(|v| v.parse::<u16>().ok())
            .filter(|&p| p >= 1)
        {
            cfg.rpc_listen_port = p;
        }
        if let Some(sec_val) = s.get_option("rpc_secret") {
            cfg.rpc_secret = sec_val.to_string();
        }
        if let Some(m) = s
            .get_option("max_concurrent_downloads")
            .and_then(|v| v.parse::<u32>().ok())
            .filter(|&m| (1..=64).contains(&m))
        {
            cfg.max_concurrent_downloads = m;
        }
    }
    cfg
}


pub(super) fn handle_aria2_post(
    root: &JVal,
    action: &str,
    sysroot: Option<&Path>,
    req_id: &str,
) -> Result<AppDetailReply, HttpResponse> {
    if action == "logout" {
        return Err(HttpResponse::error_json(
            400,
            "VALIDATION_ERROR",
            "logout is not supported for aria2",
            req_id,
        ));
    }
    let cfg_path = resolve_path(sysroot, "/etc/config/aria2");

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
        let dir_upd = if root.has_key("dir") {
            let d = root
                .get("dir")
                .and_then(|v| v.as_str())
                .map(|s| s.trim())
                .unwrap_or("");
            if !d.starts_with('/') || d.len() > 256 || d.contains("..") || has_control_chars(d) {
                return Err(HttpResponse::error_json(
                    400,
                    "VALIDATION_ERROR",
                    "dir must be a clean absolute path without '..'",
                    req_id,
                ));
            }
            Some(d.to_string())
        } else {
            None
        };
        let port_upd = if root.has_key("rpc_listen_port") {
            match root.get("rpc_listen_port").and_then(|v| v.as_u64_flex()) {
                Some(p) if (1..=65535).contains(&p) => Some(p as u16),
                _ => {
                    return Err(HttpResponse::error_json(
                        400,
                        "VALIDATION_ERROR",
                        "rpc_listen_port must be 1..65535",
                        req_id,
                    ));
                }
            }
        } else {
            None
        };
        let max_conc_upd = if root.has_key("max_concurrent_downloads") {
            match root
                .get("max_concurrent_downloads")
                .and_then(|v| v.as_u64_flex())
            {
                Some(n) if (1..=64).contains(&n) => Some(n as u32),
                _ => {
                    return Err(HttpResponse::error_json(
                        400,
                        "VALIDATION_ERROR",
                        "max_concurrent_downloads must be 1..64",
                        req_id,
                    ));
                }
            }
        } else {
            None
        };
        let clear_secret = root
            .get("clear_secret")
            .and_then(|v| v.as_bool_flex())
            .unwrap_or(false);
        let secret_upd = root.get("rpc_secret").and_then(|v| v.as_str());
        if let Some(s) = secret_upd {
            if s.len() > 128 || has_control_chars(s) {
                return Err(HttpResponse::error_json(
                    400,
                    "VALIDATION_ERROR",
                    "invalid rpc_secret",
                    req_id,
                ));
            }
        }

        {
            let _guard = lock_store();
            let raw = fs::read_to_string(&cfg_path).unwrap_or_default();
            let mut doc = UciDoc::parse(&raw);
            {
                let sec = doc.ensure_by_type_mut("aria2", "main");
                if let Some(b) = enabled_upd {
                    sec.set_option("enabled", if b { "1" } else { "0" });
                }
                if let Some(ref d) = dir_upd {
                    sec.set_option("dir", d);
                }
                if let Some(p) = port_upd {
                    sec.set_option("rpc_listen_port", &p.to_string());
                }
                if let Some(m) = max_conc_upd {
                    sec.set_option("max_concurrent_downloads", &m.to_string());
                }
                if clear_secret {
                    sec.delete_option("rpc_secret");
                    sec.set_option("rpc_auth_method", "none");
                } else if let Some(s) = secret_upd {
                    if !s.is_empty() {
                        sec.set_option("rpc_secret", s);
                        sec.set_option("rpc_auth_method", "token");
                    }
                }
                sec.set_option("rpc_listen_all", "true");
            }
            if let Err(e) = write_atomic_0600(&cfg_path, &doc.render()) {
                return Err(HttpResponse::error_json(500, "UCI_WRITE_ERROR", &e, req_id));
            }
        }
    } else if matches!(action, "start" | "stop") {
        let _guard = lock_store();
        let raw = fs::read_to_string(&cfg_path).unwrap_or_default();
        let mut doc = UciDoc::parse(&raw);
        let sec = doc.ensure_by_type_mut("aria2", "main");
        sec.set_option("enabled", if action == "start" { "1" } else { "0" });
        let _ = write_atomic_0600(&cfg_path, &doc.render());
    }

    let cfg_now = load_aria2_config(sysroot);
    let applied_live = if sysroot.is_none() {
        if matches!(action, "save" | "start" | "stop") {
            let _ = run_clean_status("uci", &["commit", "aria2"]);
        }
        let init = Path::new("/etc/init.d/aria2");
        if !init.exists() {
            return Err(HttpResponse::error_json(
                409,
                "NOT_INSTALLED",
                "未找到 /etc/init.d/aria2 服务脚本",
                req_id,
            ));
        }
        match action {
            "stop" => {
                let _ = run_clean_status("/etc/init.d/aria2", &["stop"]);
                let _ = run_clean_status("/etc/init.d/aria2", &["disable"]);
            }
            "start" | "restart" => {
                let _ = run_clean_status("/etc/init.d/aria2", &["enable"]);
                if let Err(e) = run_clean_status("/etc/init.d/aria2", &[action]) {
                    return Err(HttpResponse::error_json(500, "SERVICE_CONTROL_ERROR", &e, req_id));
                }
            }
            "save" => {
                if cfg_now.enabled {
                    let _ = run_clean_status("/etc/init.d/aria2", &["enable"]);
                    if let Err(e) = run_clean_status("/etc/init.d/aria2", &["restart"]) {
                        return Err(HttpResponse::error_json(500, "SERVICE_CONTROL_ERROR", &e, req_id));
                    }
                } else {
                    let _ = run_clean_status("/etc/init.d/aria2", &["stop"]);
                    let _ = run_clean_status("/etc/init.d/aria2", &["disable"]);
                }
            }
            _ => {}
        }
        true
    } else {
        false
    };

    let msg = match action {
        "stop" => "Aria2 下载服务已停止",
        "start" => "Aria2 下载服务已启动",
        "restart" => "Aria2 下载服务已重启",
        _ => "Aria2 配置已保存",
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

pub(super) fn load_lucky_enabled(sysroot: Option<&Path>) -> bool {
    let raw = fs::read_to_string(resolve_path(sysroot, "/etc/ferro/app-lucky.json")).unwrap_or_default();
    JsonParser::parse(&raw)
        .and_then(|r| r.get("enabled").and_then(|v| v.as_bool_flex()))
        .unwrap_or(false)
}

fn save_lucky_meta(sysroot: Option<&Path>, enabled: bool) -> Result<(), String> {
    let mut w = JsonWriter::with_capacity(64);
    w.begin_obj();
    w.kv_bool("enabled", enabled);
    w.end_obj();
    write_atomic_0600(
        &resolve_path(sysroot, "/etc/ferro/app-lucky.json"),
        &w.into_string(),
    )
}

/// Restore user-enabled Lucky reverse-proxy daemon on boot or after package restore.
pub(super) fn restore_lucky_on_boot(sysroot: Option<&Path>) {
    if sysroot.is_some() || !load_lucky_enabled(None) {
        return;
    }
    let Some(bin) = first_existing_path(None, &["/usr/bin/lucky", "/usr/sbin/lucky"]) else {
        return;
    };
    if scan_proc_for_names(Path::new("/proc"), &["lucky"]).is_some() {
        return;
    }
    if Path::new("/etc/init.d/lucky").exists() {
        let _ = run_clean_status_timeout("/etc/init.d/lucky", &["enable"], 5_000);
        let _ = run_clean_status_timeout("/etc/init.d/lucky", &["start"], 8_000);
        if scan_proc_for_names(Path::new("/proc"), &["lucky"]).is_some() {
            return;
        }
    }
    let _ = fs::create_dir_all("/etc/lucky");
    let _ = spawn_detached_logged(
        &bin,
        &["-cd", "/etc/lucky"],
        "/tmp/ferro-proxy-lucky.log",
        "/var/run/ferro-lucky.pid",
    );
}

pub(super) fn handle_lucky_post(
    action: &str,
    sysroot: Option<&Path>,
    req_id: &str,
) -> Result<AppDetailReply, HttpResponse> {
    if !matches!(action, "start" | "stop" | "restart") {
        return Err(HttpResponse::error_json(
            400,
            "VALIDATION_ERROR",
            "lucky supports start, stop, restart, or logs",
            req_id,
        ));
    }
    let want_enabled = action != "stop";
    let applied_live = if sysroot.is_none() {
        let init_exists = Path::new("/etc/init.d/lucky").exists();
        let bin_opt = first_existing_path(None, &["/usr/bin/lucky", "/usr/sbin/lucky"]);
        if action == "stop" {
            {
                let _guard = lock_store();
                let _ = save_lucky_meta(None, false);
            }
            if init_exists {
                let _ = run_clean_status("/etc/init.d/lucky", &["stop"]);
                let _ = run_clean_status("/etc/init.d/lucky", &["disable"]);
            }
            stop_by_pidfile_or_proc("/var/run/ferro-lucky.pid", &["lucky"]);
        } else {
            let Some(bin) = bin_opt else {
                return Err(HttpResponse::error_json(
                    409,
                    "NOT_INSTALLED",
                    "未安装 Lucky (/usr/bin/lucky)",
                    req_id,
                ));
            };
            {
                let _guard = lock_store();
                let _ = save_lucky_meta(None, true);
            }
            if init_exists {
                let _ = run_clean_status("/etc/init.d/lucky", &["enable"]);
                if let Err(e) = run_clean_status("/etc/init.d/lucky", &[action]) {
                    return Err(HttpResponse::error_json(500, "SERVICE_CONTROL_ERROR", &e, req_id));
                }
            } else {
                stop_by_pidfile_or_proc("/var/run/ferro-lucky.pid", &["lucky"]);
                let _ = fs::create_dir_all("/etc/lucky");
                if let Err(e) = spawn_detached_logged(
                    &bin,
                    &["-cd", "/etc/lucky"],
                    "/tmp/ferro-proxy-lucky.log",
                    "/var/run/ferro-lucky.pid",
                ) {
                    return Err(HttpResponse::error_json(500, "SERVICE_CONTROL_ERROR", &e, req_id));
                }
            }
        }
        true
    } else {
        let _guard = lock_store();
        let _ = save_lucky_meta(sysroot, want_enabled);
        false
    };

    let msg = match action {
        "stop" => "Lucky 服务已停止",
        "start" => "Lucky 服务已启动（WebUI :16601）",
        _ => "Lucky 服务已重启（WebUI :16601）",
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
