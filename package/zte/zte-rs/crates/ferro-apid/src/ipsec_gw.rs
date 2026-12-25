// SPDX-License-Identifier: GPL-2.0-only
//! Hardware-accelerated IPsec split-routing gateway backend
//! (`GET/POST /api/security/ipsec-gw`).
//!
//! Directly delegates all configuration validation, atomic `0600` UCI persistence,
//! tunnel lifecycle (`up`/`down`/`restart`/`reload-nft`), GeoIP/domain list updates,
//! and bounded-timeout terse telemetry (`nft -t`) to [`ferro_ipsec`].
//!
//! Security & locking invariants:
//! - ZERO shell spawns (`ipsec-gw-ctl`, `ipsec-gw-update`, `uci commit`), ZERO duplicate parsers.
//! - Strict cross-process lock order: `FERRO_IPSEC_LOCK` -> `FERRO_PROXY_CTL_LOCK`.
//! - Symmetric TPROXY mutual exclusion: maps `ferro_ipsec` `"CONFLICT: ..."` -> HTTP `409 Conflict`.
//! - Strict RFC 8259 JSON parsing (`ferro_common::json::JsonValue`) — no substring key matching.
//! - Quote-stripping public IPv4/IPv6 redaction in `sa_summary` (`ferro_ipsec::redact_public_ips_in_line`).

use std::fs;
use std::path::Path;
use std::sync::{Mutex, MutexGuard};

use ferro_common::json::JsonValue;
use ferro_common::locks::{acquire, acquire_under, FERRO_IPSEC_LOCK};
use ferro_common::uci::UciPackage;
use ferro_ipsec::config::{
    IpsecGwConfig, DEFAULT_CN_DNS, DEFAULT_IF_ID, DEFAULT_OVERSEAS_DNS, DEFAULT_TUNNEL_V4,
    DEFAULT_TUNNEL_V6,
};
pub use ferro_ipsec::redact_public_ips_in_line;
pub use ferro_ipsec::status::{
    parse_nft_ipsec_gw_counters, parse_swanctl_sas, parse_xfrm0_addrs, parse_zx279133_ipsec_stats,
    HwIpsecStats,
};

use crate::http::{HttpRequest, HttpResponse};
use crate::infra::tx::{
    apply_sync_bundle, commit_timed_tx, rollback_tx, ReloadHook, TxBundle, TxCommitResult,
    TxFileChange,
};
use crate::infra::tx_schema::validate_ipsec_uci;
use crate::snapshot::{resolve_in_sysroot, BoardCapabilities};

static IPSEC_GW_LOCK: Mutex<()> = Mutex::new(());

/// Combined in-process mutex + cross-process `flock(2)` guard for [`FERRO_IPSEC_LOCK`].
/// Drop order guarantees kernel flock is released before releasing the in-process mutex.
pub(crate) struct IpsecGwLockGuard {
    _flock: Option<ferro_common::flock::FileLock>,
    _mutex: MutexGuard<'static, ()>,
}

fn lock_ipsec_gw(sysroot: Option<&Path>) -> IpsecGwLockGuard {
    let mutex = IPSEC_GW_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let flock = match sysroot {
        Some(root) => acquire_under(root, FERRO_IPSEC_LOCK).ok(),
        None => acquire(FERRO_IPSEC_LOCK).ok(),
    };
    IpsecGwLockGuard {
        _flock: flock,
        _mutex: mutex,
    }
}

/// Execute `f` while holding `IPSEC_GW_LOCK` (in-process mutex + cross-process `FERRO_IPSEC_LOCK`).
/// Callers that also touch transparent-proxy offload must preserve strict lock order:
/// `FERRO_IPSEC_LOCK -> FERRO_PROXY_CTL_LOCK`.
pub(crate) fn with_ipsec_gw_lock<T>(f: impl FnOnce() -> T) -> T {
    let _guard = lock_ipsec_gw(None);
    f()
}

fn root_path(sysroot: Option<&Path>) -> &Path {
    sysroot.unwrap_or_else(|| Path::new("/"))
}

fn json_bool_flex(val: &JsonValue) -> Option<bool> {
    if let Some(b) = val.as_bool() {
        return Some(b);
    }
    if let Some(s) = val.as_str() {
        return match s.trim().to_ascii_lowercase().as_str() {
            "1" | "true" | "yes" | "on" => Some(true),
            "0" | "false" | "no" | "off" => Some(false),
            _ => None,
        };
    }
    if let Some(n) = val.as_u64() {
        return Some(n != 0);
    }
    None
}

fn json_u64_flex(val: &JsonValue) -> Option<u64> {
    if let Some(n) = val.as_u64() {
        return Some(n);
    }
    if let Some(s) = val.as_str() {
        let t = s.trim();
        if let Some(hex) = t.strip_prefix("0x").or_else(|| t.strip_prefix("0X")) {
            return u64::from_str_radix(hex, 16).ok();
        }
        return t.parse::<u64>().ok();
    }
    None
}

fn get_str_field<'a>(obj: &'a JsonValue, key: &str, request_id: &str) -> Result<Option<&'a str>, HttpResponse> {
    let Some(v) = obj.get(key) else {
        return Ok(None);
    };
    if v.is_null() {
        return Ok(Some(""));
    }
    match v.as_str() {
        Some(s) => Ok(Some(s.trim())),
        None => Err(HttpResponse::error_json(
            400,
            "VALIDATION_ERROR",
            &format!("invalid {key} value"),
            request_id,
        )),
    }
}

fn get_str_alias<'a>(
    obj: &'a JsonValue,
    primary: &str,
    alias: &str,
    request_id: &str,
) -> Result<Option<&'a str>, HttpResponse> {
    if obj.get(primary).is_some() {
        get_str_field(obj, primary, request_id)
    } else if obj.get(alias).is_some() {
        get_str_field(obj, alias, request_id)
    } else {
        Ok(None)
    }
}

/// Stage `/etc/config/ipsec_gw` in memory matching `ferro_ipsec::save_config_locked` field-for-field
/// (never writes disk directly; fed into `infra::tx::{commit_timed_tx, apply_sync_bundle}`).
fn render_ipsec_uci_for_cfg(root: &Path, cfg: &IpsecGwConfig) -> Result<String, String> {
    ferro_ipsec::validate_config(cfg)?;
    let mut pkg = UciPackage::load_or_empty(root, "ipsec_gw")
        .map_err(|e| format!("failed loading /etc/config/ipsec_gw: {e}"))?;
    let spec = if pkg.section_by_name("main").is_some() {
        "main".to_string()
    } else if let Some(first) = pkg.sections_of_type("ipsec_gw").into_iter().next() {
        first
            .name()
            .map(str::to_string)
            .unwrap_or_else(|| "@ipsec_gw[0]".to_string())
    } else {
        pkg.ensure_named_section("ipsec_gw", "main");
        "main".to_string()
    };

    pkg.set(&spec, "enabled", if cfg.enabled { "1" } else { "0" });
    match cfg
        .server_v4
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        Some(v4) => {
            pkg.set(&spec, "server_v4", v4);
            pkg.delete_option(&spec, "remote_v4");
        }
        None => {
            pkg.delete_option(&spec, "server_v4");
            pkg.delete_option(&spec, "remote_v4");
        }
    }
    match cfg
        .server_v6
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        Some(v6) => {
            pkg.set(&spec, "server_v6", v6);
            pkg.delete_option(&spec, "remote_v6");
        }
        None => {
            pkg.delete_option(&spec, "server_v6");
            pkg.delete_option(&spec, "remote_v6");
        }
    }
    if cfg.local_id.is_empty() {
        pkg.delete_option(&spec, "local_id");
    } else {
        pkg.set(&spec, "local_id", &cfg.local_id);
    }
    if cfg.remote_id.is_empty() {
        pkg.delete_option(&spec, "remote_id");
    } else {
        pkg.set(&spec, "remote_id", &cfg.remote_id);
    }
    pkg.set(&spec, "auth_mode", &cfg.auth_mode);
    if cfg.psk.is_empty() {
        pkg.delete_option(&spec, "psk");
    } else {
        pkg.set(&spec, "psk", &cfg.psk);
    }
    pkg.set(&spec, "tunnel_v4", &cfg.tunnel_v4);
    pkg.delete_option(&spec, "xfrm_v4");
    pkg.delete_option(&spec, "local_v4");
    pkg.set(&spec, "tunnel_v6", &cfg.tunnel_v6);
    pkg.delete_option(&spec, "xfrm_v6");
    pkg.delete_option(&spec, "local_v6");
    pkg.set(&spec, "if_id", &cfg.if_id.to_string());
    pkg.set(&spec, "fwmark", &format!("0x{:02x}", cfg.fwmark));
    pkg.set(&spec, "route_table", &cfg.route_table.to_string());
    pkg.set(&spec, "mtu", &cfg.mtu.to_string());
    pkg.set(&spec, "mss", &cfg.mss.to_string());
    pkg.set(&spec, "route_mode", &cfg.route_mode);
    pkg.set(&spec, "dns_mode", &cfg.dns_mode);
    pkg.set(&spec, "cn_dns", &cfg.cn_dns);
    pkg.set(&spec, "overseas_dns", &cfg.overseas_dns.join(" "));
    pkg.set(&spec, "block_dot", if cfg.block_dot { "1" } else { "0" });
    pkg.set(
        &spec,
        "force_overseas_ipv4",
        if cfg.force_overseas_ipv4 { "1" } else { "0" },
    );
    if cfg.wan_iface.is_empty() {
        pkg.delete_option(&spec, "wan_iface");
        pkg.delete_option(&spec, "wan_dev");
    } else {
        pkg.set(&spec, "wan_iface", &cfg.wan_iface);
        pkg.delete_option(&spec, "wan_dev");
    }
    Ok(pkg.render())
}

/// Remove stale managed `/etc/swanctl/conf.d/ferro-ipsec-gw.conf` ONLY when no user custom
/// `.conf` exists and remote/PSK was cleared (NEVER touches custom `vps.conf`!).
fn cleanup_stale_managed_swanctl_only(sysroot: Option<&Path>, cfg: &IpsecGwConfig) {
    let conf_dir = resolve_in_sysroot(sysroot, "/etc/swanctl/conf.d");
    let has_custom = fs::read_dir(&conf_dir)
        .ok()
        .map(|rd| {
            rd.flatten().any(|e| {
                let name = e.file_name();
                let s = name.to_string_lossy();
                s.ends_with(".conf") && s != "ferro-ipsec-gw.conf"
            })
        })
        .unwrap_or(false);
    if !has_custom {
        let has_remote = cfg.server_v4.as_deref().is_some_and(|s| !s.is_empty())
            || cfg.server_v6.as_deref().is_some_and(|s| !s.is_empty());
        let missing_psk = cfg.auth_mode == "psk" && cfg.psk.is_empty();
        if !has_remote || missing_psk {
            let _ = fs::remove_file(conf_dir.join("ferro-ipsec-gw.conf"));
        }
    }
}

fn collect_ipsec_gw_json(
    sysroot: Option<&Path>,
    board: &BoardCapabilities,
    extra_action: Option<&str>,
    applied_live: Option<bool>,
    message: Option<&str>,
    tx_commit: Option<&TxCommitResult>,
) -> String {
    let root = root_path(sysroot);
    let mut pairs = vec![
        ("ok".to_string(), JsonValue::Bool(true)),
        ("board_id".to_string(), JsonValue::Str(board.board_id.clone())),
        (
            "compatible".to_string(),
            JsonValue::Str(board.compatible.clone()),
        ),
    ];

    if let Ok(JsonValue::Object(status_pairs)) = ferro_ipsec::cmd_status_json(root) {
        pairs.extend(status_pairs);
    }

    if let Some(act) = extra_action {
        pairs.push(("action".to_string(), JsonValue::Str(act.to_string())));
    }
    if let Some(live) = applied_live {
        pairs.push(("applied_live".to_string(), JsonValue::Bool(live)));
    }
    if let Some(msg) = message {
        pairs.push(("message".to_string(), JsonValue::Str(msg.to_string())));
    }
    if let Some(tx) = tx_commit {
        let mut tw = zte_sys::json::JsonWriter::with_capacity(512);
        tw.begin_obj();
        tx.to_json_fields(&mut tw);
        tw.end_obj();
        if let Ok(JsonValue::Object(tx_pairs)) = JsonValue::parse(&tw.into_string()) {
            for (k, v) in tx_pairs {
                if !pairs.iter().any(|(ek, _)| ek == &k) {
                    pairs.push((k, v));
                }
            }
        }
    }

    JsonValue::Object(pairs).to_json_string()
}

fn map_ipsec_ctl_error(err: String, request_id: &str) -> HttpResponse {
    if err.starts_with("CONFLICT:") {
        HttpResponse::error_json(409, "CONFLICT", &err, request_id)
    } else {
        HttpResponse::error_json(500, "SERVICE_CONTROL_ERROR", &err, request_id)
    }
}

/// `GET /api/security/ipsec-gw` — inspect live hardware IPsec gateway state & telemetry.
pub fn handle_security_ipsec_gw_get(
    sysroot: Option<&Path>,
    board: &BoardCapabilities,
) -> HttpResponse {
    HttpResponse::json(200, collect_ipsec_gw_json(sysroot, board, None, None, None, None))
}

/// `POST /api/security/ipsec-gw` — control tunnel (`up`/`down`/`restart`/`update_rules`/`set_mode`)
/// or save generic `/etc/config/ipsec_gw` parameters without touching custom `swanctl` files.
pub fn handle_security_ipsec_gw_post(
    req: &HttpRequest,
    sysroot: Option<&Path>,
    board: &BoardCapabilities,
    request_id: &str,
) -> HttpResponse {
    let body = String::from_utf8_lossy(&req.body);
    let parsed = match JsonValue::parse(&body) {
        Ok(v) if v.as_obj().is_some() => v,
        _ => {
            return HttpResponse::error_json(
                400,
                "VALIDATION_ERROR",
                "request body must be a valid JSON object",
                request_id,
            );
        }
    };

    let action_opt = parsed
        .get_str("action")
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty());

    let ipsec_guard = lock_ipsec_gw(sysroot);
    let root = root_path(sysroot);
    let is_live = sysroot.is_none();

    if let Some(ref action) = action_opt {
        if matches!(action.as_str(), "up" | "down" | "restart" | "update_rules") {
            let mut msg_override: Option<String> = None;
            let mut tx_commit: Option<TxCommitResult> = None;
            let mut rollback_on_err: Option<(String, HttpResponse)> = None;

            if action == "update_rules" {
                // Run list update OUTSIDE PROXY_CTL_LOCK (holding FERRO_IPSEC_LOCK only)
                // so proxy control stays responsive during downloads/reloads.
                if is_live {
                    if let Err(e) = ferro_ipsec::cmd_update_lists_locked(root, false, false) {
                        return HttpResponse::error_json(500, "RULE_UPDATE_ERROR", &e, request_id);
                    }
                    // Strict lock order: FERRO_IPSEC_LOCK -> FERRO_PROXY_CTL_LOCK.
                    let res = crate::app_store::with_proxy_ctl_lock_under(sysroot, || {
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
                }
            } else {
                // Strict lock order: FERRO_IPSEC_LOCK -> FERRO_PROXY_CTL_LOCK -> FERRO_NET_TX_LOCK.
                // Note: `commit_timed_tx` / `apply_sync_bundle` drops `FERRO_NET_TX_LOCK` BEFORE
                // running `reload_fn`, so `ferro_ipsec::cmd_*_locked` runs with zero AB-BA risk.
                let res = crate::app_store::with_proxy_ctl_lock_under(sysroot, || {
                    match action.as_str() {
                        "up" | "restart" => {
                            let mut cfg = ferro_ipsec::load_config(root).map_err(|e| {
                                HttpResponse::error_json(500, "UCI_READ_ERROR", &e, request_id)
                            })?;
                            cfg.enabled = true;
                            let rendered = render_ipsec_uci_for_cfg(root, &cfg).map_err(|e| {
                                HttpResponse::error_json(400, "VALIDATION_ERROR", &e, request_id)
                            })?;
                            let bundle = TxBundle::new("ipsec_gw")
                                .with_file(TxFileChange::uci(
                                    "ipsec_gw",
                                    "/etc/config/ipsec_gw",
                                    rendered,
                                    0o600,
                                ))
                                .with_file(TxFileChange::file(
                                    "/etc/ipsec-gw/enabled",
                                    Vec::new(),
                                    0o644,
                                ))
                                .with_hook(ReloadHook::IpsecGw);

                            // Pre-check TPROXY conflict before disarming live NPU offload.
                            if let Err(e) = validate_ipsec_uci(&bundle.files, sysroot) {
                                return Err(e.to_http_response(request_id));
                            }
                            if is_live {
                                if let Err(e) = crate::app_store::disarm_active_proxy_npu_locked() {
                                    let err_msg = if action == "up" {
                                        format!("无法撤销现有 NPU TUN 卸载，已阻止启动 IPsec 网关：{e}")
                                    } else {
                                        format!("无法撤销现有 NPU TUN 卸载，已中止 IPsec 网关重启：{e}")
                                    };
                                    return Err(HttpResponse::error_json(
                                        500,
                                        "NPU_DISARM_ERROR",
                                        &err_msg,
                                        request_id,
                                    ));
                                }
                            }

                            let tx = commit_timed_tx(
                                sysroot,
                                &bundle,
                                |f| validate_ipsec_uci(f, sysroot),
                                || {
                                    let ctl_res = if action == "up" {
                                        ferro_ipsec::cmd_up_locked(root)
                                    } else {
                                        ferro_ipsec::cmd_restart_locked(root)
                                    };
                                    match ctl_res {
                                        Ok(_) => {
                                            if is_live {
                                                crate::app_store::apply_sec_tuning(None, false);
                                            }
                                            Ok(())
                                        }
                                        Err(e) => {
                                            if is_live {
                                                let reconcile_note =
                                                    crate::app_store::reconcile_proxy_npu_offload_locked()
                                                        .err()
                                                        .map(|re| format!("（代理 NPU 卸载恢复失败：{re}）"))
                                                        .unwrap_or_default();
                                                if reconcile_note.is_empty() {
                                                    Err(e)
                                                } else {
                                                    Err(format!("{e}{reconcile_note}"))
                                                }
                                            } else {
                                                Err(e)
                                            }
                                        }
                                    }
                                },
                            )
                            .map_err(|e| e.to_http_response(request_id))?;

                            if let Some(ref reload_err) = tx.reload_error {
                                // Defer `rollback_tx` until after FERRO_PROXY_CTL_LOCK and
                                // FERRO_IPSEC_LOCK are dropped to avoid self-deadlock on ReloadHook::IpsecGw.
                                rollback_on_err = Some((
                                    tx.tx_id.clone(),
                                    map_ipsec_ctl_error(reload_err.clone(), request_id),
                                ));
                                return Ok(None);
                            }
                            tx_commit = Some(tx);
                            Ok(None)
                        }
                        "down" => {
                            let mut cfg = ferro_ipsec::load_config(root).map_err(|e| {
                                HttpResponse::error_json(500, "UCI_READ_ERROR", &e, request_id)
                            })?;
                            cfg.enabled = false;
                            let rendered = render_ipsec_uci_for_cfg(root, &cfg).map_err(|e| {
                                HttpResponse::error_json(400, "VALIDATION_ERROR", &e, request_id)
                            })?;
                            // Class B sync bundle (no 90s banner; hooks empty to keep FERRO_IPSEC_LOCK deadlock-free).
                            let bundle = TxBundle::new("ipsec_gw")
                                .with_file(TxFileChange::uci(
                                    "ipsec_gw",
                                    "/etc/config/ipsec_gw",
                                    rendered,
                                    0o600,
                                ))
                                .with_file(TxFileChange::delete("/etc/ipsec-gw/enabled", None));
                            let mut npu_note: Option<String> = None;
                            apply_sync_bundle(
                                sysroot,
                                &bundle,
                                |f| validate_ipsec_uci(f, sysroot),
                                || {
                                    ferro_ipsec::cmd_down_locked(root)?;
                                    if is_live {
                                        if let Err(e) =
                                            crate::app_store::reconcile_proxy_npu_offload_locked()
                                        {
                                            npu_note = Some(format!(
                                                "硬件加速 IPsec 分流网关已关闭（代理 NPU 卸载恢复失败，保持软件转发：{e}）"
                                            ));
                                        }
                                    }
                                    Ok(())
                                },
                            )
                            .map_err(|e| e.to_http_response(request_id))?;
                            Ok(npu_note)
                        }
                        _ => Ok(None),
                    }
                });
                if let Some((failed_tx_id, resp)) = rollback_on_err {
                    drop(ipsec_guard);
                    let _ = rollback_tx(sysroot, Some(&failed_tx_id), None);
                    return resp;
                }
                match res {
                    Ok(note) => msg_override = note,
                    Err(resp) => return resp,
                }
            }

            let default_msg = match action.as_str() {
                "up" => "硬件加速 IPsec 分流网关已开启",
                "down" => "硬件加速 IPsec 分流网关已关闭",
                "restart" => "IPsec 隧道已重连",
                _ => "GeoIP 与国内域名分流规则已更新",
            };
            let msg = msg_override.as_deref().unwrap_or(default_msg);
            return HttpResponse::json(
                200,
                collect_ipsec_gw_json(
                    sysroot,
                    board,
                    Some(action),
                    Some(is_live),
                    Some(msg),
                    tx_commit.as_ref(),
                ),
            );
        } else if action == "set_mode" {
            let mode = parsed
                .get_str("route_mode")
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
            let mut cfg = match ferro_ipsec::load_config(root) {
                Ok(c) => c,
                Err(e) => return HttpResponse::error_json(500, "UCI_READ_ERROR", &e, request_id),
            };
            cfg.route_mode = mode.clone();
            let rendered = match render_ipsec_uci_for_cfg(root, &cfg) {
                Ok(r) => r,
                Err(e) => return HttpResponse::error_json(400, "VALIDATION_ERROR", &e, request_id),
            };
            let enabled_live = resolve_in_sysroot(sysroot, "/etc/ipsec-gw/enabled").exists();
            let mut bundle = TxBundle::new("ipsec_gw")
                .with_file(TxFileChange::uci(
                    "ipsec_gw",
                    "/etc/config/ipsec_gw",
                    rendered,
                    0o600,
                ))
                .with_hook(ReloadHook::IpsecGw);
            if enabled_live {
                bundle = bundle.with_file(TxFileChange::file(
                    "/etc/ipsec-gw/enabled",
                    Vec::new(),
                    0o644,
                ));
            }
            let tx = match commit_timed_tx(
                sysroot,
                &bundle,
                |f| validate_ipsec_uci(f, sysroot),
                || {
                    if is_live && enabled_live {
                        ferro_ipsec::cmd_reload_nft_locked(root).map(|_| ())
                    } else {
                        Ok(())
                    }
                },
            ) {
                Ok(t) => t,
                Err(e) => return e.to_http_response(request_id),
            };
            if let Some(ref reload_err) = tx.reload_error {
                let failed_tx_id = tx.tx_id.clone();
                let err_msg = reload_err.clone();
                drop(ipsec_guard);
                let _ = rollback_tx(sysroot, Some(&failed_tx_id), None);
                return HttpResponse::error_json(500, "NFT_RELOAD_ERROR", &err_msg, request_id);
            }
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
                    Some(is_live),
                    Some(msg),
                    Some(&tx),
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

    // Generic `/etc/config/ipsec_gw` save via `ferro_ipsec::{load_config, validate_config, save_config_locked}`
    // (zero `uci commit` clobber, strictly never touches custom `/etc/swanctl/conf.d/*.conf`!).
    let mut cfg = match ferro_ipsec::load_config(root) {
        Ok(c) => c,
        Err(e) => return HttpResponse::error_json(500, "UCI_READ_ERROR", &e, request_id),
    };
    let prev_route_mode = cfg.route_mode.clone();
    let prev_cn_dns = cfg.cn_dns.clone();
    let prev_dns_mode = cfg.dns_mode.clone();
    let prev_block_dot = cfg.block_dot;
    let prev_force_v4 = cfg.force_overseas_ipv4;

    if let Some(v) = parsed.get("enabled") {
        let Some(b) = json_bool_flex(v) else {
            return HttpResponse::error_json(400, "VALIDATION_ERROR", "invalid enabled value", request_id);
        };
        cfg.enabled = b;
    }

    if let Some(v) = match get_str_alias(&parsed, "server_v4", "remote_v4", request_id) {
        Ok(v) => v,
        Err(r) => return r,
    } {
        cfg.server_v4 = if v.is_empty() { None } else { Some(v.to_string()) };
    }
    if let Some(v) = match get_str_alias(&parsed, "server_v6", "remote_v6", request_id) {
        Ok(v) => v,
        Err(r) => return r,
    } {
        cfg.server_v6 = if v.is_empty() { None } else { Some(v.to_string()) };
    }
    if let Some(v) = match get_str_field(&parsed, "remote_id", request_id) {
        Ok(v) => v,
        Err(r) => return r,
    } {
        cfg.remote_id = v.to_string();
    }
    if let Some(v) = match get_str_field(&parsed, "local_id", request_id) {
        Ok(v) => v,
        Err(r) => return r,
    } {
        cfg.local_id = v.to_string();
    }
    if let Some(v) = match get_str_field(&parsed, "auth_mode", request_id) {
        Ok(v) => v,
        Err(r) => return r,
    } {
        cfg.auth_mode = if v.is_empty() {
            "psk".to_string()
        } else {
            v.to_ascii_lowercase()
        };
    }
    if let Some(v) = match get_str_alias(&parsed, "tunnel_v4", "local_v4", request_id) {
        Ok(v) => v,
        Err(r) => return r,
    } {
        cfg.tunnel_v4 = if v.is_empty() {
            DEFAULT_TUNNEL_V4.to_string()
        } else {
            v.to_string()
        };
    }
    if let Some(v) = match get_str_alias(&parsed, "tunnel_v6", "local_v6", request_id) {
        Ok(v) => v,
        Err(r) => return r,
    } {
        cfg.tunnel_v6 = if v.is_empty() {
            DEFAULT_TUNNEL_V6.to_string()
        } else {
            v.to_string()
        };
    }
    if let Some(v) = match get_str_field(&parsed, "cn_dns", request_id) {
        Ok(v) => v,
        Err(r) => return r,
    } {
        cfg.cn_dns = if v.is_empty() {
            DEFAULT_CN_DNS.to_string()
        } else {
            v.to_string()
        };
    }
    if let Some(v) = parsed.get("overseas_dns") {
        if v.is_null() {
            cfg.overseas_dns = DEFAULT_OVERSEAS_DNS.iter().map(|s| (*s).to_string()).collect();
        } else if let Some(s) = v.as_str() {
            let trimmed = s.trim();
            if trimmed.is_empty() {
                cfg.overseas_dns = DEFAULT_OVERSEAS_DNS.iter().map(|s| (*s).to_string()).collect();
            } else {
                match ferro_ipsec::parse_and_validate_ip_list(trimmed) {
                    Ok(ips) => cfg.overseas_dns = ips.into_iter().map(|ip| ip.to_string()).collect(),
                    Err(e) => return HttpResponse::error_json(400, "VALIDATION_ERROR", &e, request_id),
                }
            }
        } else if let Some(arr) = v.as_array() {
            let mut joined = Vec::with_capacity(arr.len());
            for item in arr {
                let Some(s) = item.as_str() else {
                    return HttpResponse::error_json(
                        400,
                        "VALIDATION_ERROR",
                        "invalid overseas_dns entry",
                        request_id,
                    );
                };
                joined.push(s.trim());
            }
            let raw_list = joined.join(" ");
            if raw_list.trim().is_empty() {
                cfg.overseas_dns = DEFAULT_OVERSEAS_DNS.iter().map(|s| (*s).to_string()).collect();
            } else {
                match ferro_ipsec::parse_and_validate_ip_list(&raw_list) {
                    Ok(ips) => cfg.overseas_dns = ips.into_iter().map(|ip| ip.to_string()).collect(),
                    Err(e) => return HttpResponse::error_json(400, "VALIDATION_ERROR", &e, request_id),
                }
            }
        } else {
            return HttpResponse::error_json(
                400,
                "VALIDATION_ERROR",
                "invalid overseas_dns value",
                request_id,
            );
        }
    }
    if let Some(v) = parsed.get("if_id") {
        if v.is_null() || v.as_str().is_some_and(|s| s.trim().is_empty()) {
            cfg.if_id = DEFAULT_IF_ID;
        } else if let Some(n) = json_u64_flex(v) {
            if n == 0 || n > u32::MAX as u64 {
                return HttpResponse::error_json(
                    400,
                    "VALIDATION_ERROR",
                    "if_id out of range",
                    request_id,
                );
            }
            cfg.if_id = n as u32;
        } else {
            return HttpResponse::error_json(400, "VALIDATION_ERROR", "invalid if_id", request_id);
        }
    }
    if let Some(v) = parsed.get("fwmark") {
        let Some(n) = json_u64_flex(v).and_then(|x| u8::try_from(x).ok()) else {
            return HttpResponse::error_json(400, "VALIDATION_ERROR", "invalid fwmark", request_id);
        };
        cfg.fwmark = n;
    }
    if let Some(v) = parsed.get("route_table") {
        let Some(n) = json_u64_flex(v).and_then(|x| u32::try_from(x).ok()) else {
            return HttpResponse::error_json(
                400,
                "VALIDATION_ERROR",
                "invalid route_table",
                request_id,
            );
        };
        cfg.route_table = n;
    }
    if let Some(v) = parsed.get("mtu") {
        let Some(n) = json_u64_flex(v).and_then(|x| u16::try_from(x).ok()) else {
            return HttpResponse::error_json(400, "VALIDATION_ERROR", "invalid mtu", request_id);
        };
        cfg.mtu = n;
    }
    if let Some(v) = parsed.get("mss") {
        let Some(n) = json_u64_flex(v).and_then(|x| u16::try_from(x).ok()) else {
            return HttpResponse::error_json(400, "VALIDATION_ERROR", "invalid mss", request_id);
        };
        cfg.mss = n;
    }
    if let Some(v) = match get_str_field(&parsed, "dns_mode", request_id) {
        Ok(v) => v,
        Err(r) => return r,
    } {
        if !v.is_empty() {
            cfg.dns_mode = v.to_ascii_lowercase();
        }
    }
    if let Some(v) = match get_str_field(&parsed, "route_mode", request_id) {
        Ok(v) => v,
        Err(r) => return r,
    } {
        if !v.is_empty() {
            cfg.route_mode = v.to_ascii_lowercase();
        }
    }
    if let Some(v) = match get_str_field(&parsed, "wan_iface", request_id) {
        Ok(v) => v,
        Err(r) => return r,
    } {
        cfg.wan_iface = v.to_string();
    }
    if let Some(v) = parsed.get("block_dot") {
        let Some(b) = json_bool_flex(v) else {
            return HttpResponse::error_json(
                400,
                "VALIDATION_ERROR",
                "invalid block_dot value",
                request_id,
            );
        };
        cfg.block_dot = b;
    }
    if let Some(v) = parsed.get("force_overseas_ipv4") {
        let Some(b) = json_bool_flex(v) else {
            return HttpResponse::error_json(
                400,
                "VALIDATION_ERROR",
                "invalid force_overseas_ipv4 value",
                request_id,
            );
        };
        cfg.force_overseas_ipv4 = b;
    }

    let clear_psk = parsed
        .get("clear_psk")
        .and_then(json_bool_flex)
        .unwrap_or(false);
    if clear_psk {
        cfg.psk.clear();
    } else if let Some(v) = parsed.get("psk") {
        let Some(p) = v.as_str() else {
            return HttpResponse::error_json(400, "VALIDATION_ERROR", "invalid psk value", request_id);
        };
        if !p.is_empty() {
            cfg.psk = p.to_string();
        }
    }

    let rendered = match render_ipsec_uci_for_cfg(root, &cfg) {
        Ok(r) => r,
        Err(e) => return HttpResponse::error_json(400, "VALIDATION_ERROR", &e, request_id),
    };

    let cn_dns_changed = cfg.cn_dns != prev_cn_dns || cfg.dns_mode != prev_dns_mode;
    let nft_changed = cfg.route_mode != prev_route_mode
        || cfg.block_dot != prev_block_dot
        || cfg.force_overseas_ipv4 != prev_force_v4;
    let enabled_live = resolve_in_sysroot(sysroot, "/etc/ipsec-gw/enabled").exists();

    let mut tx_commit: Option<TxCommitResult> = None;
    if enabled_live {
        let bundle = TxBundle::new("ipsec_gw")
            .with_file(TxFileChange::uci(
                "ipsec_gw",
                "/etc/config/ipsec_gw",
                rendered,
                0o600,
            ))
            .with_file(TxFileChange::file(
                "/etc/ipsec-gw/enabled",
                Vec::new(),
                0o644,
            ))
            .with_hook(ReloadHook::IpsecGw);
        let tx = match commit_timed_tx(
            sysroot,
            &bundle,
            |f| validate_ipsec_uci(f, sysroot),
            || {
                cleanup_stale_managed_swanctl_only(sysroot, &cfg);
                if is_live {
                    if cn_dns_changed {
                        ferro_ipsec::cmd_update_lists_locked(root, true, false)?;
                    }
                    if nft_changed {
                        ferro_ipsec::cmd_reload_nft_locked(root)?;
                    }
                }
                Ok(())
            },
        ) {
            Ok(t) => t,
            Err(e) => return e.to_http_response(request_id),
        };
        if let Some(ref reload_err) = tx.reload_error {
            let failed_tx_id = tx.tx_id.clone();
            let err_msg = reload_err.clone();
            drop(ipsec_guard);
            let _ = rollback_tx(sysroot, Some(&failed_tx_id), None);
            return HttpResponse::error_json(500, "NFT_RELOAD_ERROR", &err_msg, request_id);
        }
        tx_commit = Some(tx);
    } else {
        // Disabled: Class B sync bundle (ZERO 90s banner, never touches custom swanctl conf).
        let bundle = TxBundle::new("ipsec_gw").with_file(TxFileChange::uci(
            "ipsec_gw",
            "/etc/config/ipsec_gw",
            rendered,
            0o600,
        ));
        if let Err(e) = apply_sync_bundle(
            sysroot,
            &bundle,
            |f| validate_ipsec_uci(f, sysroot),
            || {
                cleanup_stale_managed_swanctl_only(sysroot, &cfg);
                Ok(())
            },
        ) {
            return e.to_http_response(request_id);
        }
    }

    HttpResponse::json(
        200,
        collect_ipsec_gw_json(
            sysroot,
            board,
            Some("save"),
            Some(is_live),
            Some("IPsec 分流网关通用参数已保存（保留现有 swanctl 配置未改动）"),
            tx_commit.as_ref(),
        ),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;
    use std::fs;
    use std::os::unix::fs::PermissionsExt;
    use std::path::PathBuf;

    const MANAGED_SWANCTL_CONF: &str = "ferro-ipsec-gw.conf";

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
  remote '203.0.113.88' @ 203.0.113.88[4500]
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
        fs::create_dir_all(dir.join("var/lock")).unwrap();
        fs::create_dir_all(dir.join("var/run")).unwrap();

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
    fn ipsec_gw_parsers_extract_hw_stats_nft_xfrm_and_redact_quoted_public_ips() {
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
        assert!(summary.contains("'203.0.*.*'"), "quoted public IPv4 must be redacted: {summary}");
        assert!(summary.contains("203.0.*.*[4500]"));
        assert!(!summary.contains("203.0.113.88"), "public IPv4 leaked: {summary}");
        assert!(!summary.contains("1234:5678"), "public IPv6 leaked: {summary}");

        let masked_v6 = redact_public_ips_in_line("remote '240e:390:1234:5678::1' @ 240e:390:1234:5678::1[4500]");
        assert_eq!(masked_v6, "remote '240e:****' @ 240e:****[4500]");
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
        assert_eq!(p_down.status, 200, "{}", String::from_utf8_lossy(&p_down.body));
        assert!(String::from_utf8_lossy(&p_down.body).contains("\"enabled\":false"));
        assert!(!dir.join("etc/ipsec-gw/enabled").exists());

        let p_up = handle_security_ipsec_gw_post(
            &make_req("{\"action\":\"up\"}"),
            Some(&dir),
            &board,
            "r2",
        );
        assert_eq!(p_up.status, 200, "{}", String::from_utf8_lossy(&p_up.body));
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
        assert_eq!(save.status, 200, "{}", String::from_utf8_lossy(&save.body));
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

        let _ = crate::infra::tx::rollback_tx(Some(&dir), None, None);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn ipsec_gw_tproxy_conflict_returns_409_and_rejects_injection_payloads() {
        let dir = setup_sysroot("conflict_inject");
        let board = BoardCapabilities::g100s_17n3();

        // 1. Symmetric TPROXY exclusion: active ferro_tproxy owner marker -> HTTP 409 Conflict!
        fs::write(dir.join("var/run/ferro-tproxy-owner"), "mihomo\n").unwrap();
        let conflict_up = handle_security_ipsec_gw_post(
            &make_req("{\"action\":\"up\"}"),
            Some(&dir),
            &board,
            "c1",
        );
        assert_eq!(
            conflict_up.status,
            409,
            "active ferro_tproxy must return 409 Conflict: {}",
            String::from_utf8_lossy(&conflict_up.body)
        );
        assert!(String::from_utf8_lossy(&conflict_up.body).contains("CONFLICT"));

        let conflict_restart = handle_security_ipsec_gw_post(
            &make_req("{\"action\":\"restart\"}"),
            Some(&dir),
            &board,
            "c2",
        );
        assert_eq!(conflict_restart.status, 409);

        // 2. Reject awk -v backslash RCE in cn_dns, swanctl injection in remote_id, non-numeric if_id
        let bad_dns = handle_security_ipsec_gw_post(
            &make_req(r#"{"action":"save","cn_dns":"223.5.5.5\\ndhcp-script=/tmp/x"}"#),
            Some(&dir),
            &board,
            "inj1",
        );
        assert_eq!(bad_dns.status, 400);

        let bad_id = handle_security_ipsec_gw_post(
            &make_req(r#"{"action":"save","remote_id":"peer { evil = 1 }"}"#),
            Some(&dir),
            &board,
            "inj2",
        );
        assert_eq!(bad_id.status, 400);

        let bad_if_id = handle_security_ipsec_gw_post(
            &make_req(r#"{"action":"save","if_id":"42; drop"}"#),
            Some(&dir),
            &board,
            "inj3",
        );
        assert_eq!(bad_if_id.status, 400);

        // Cross-process lock files created under sysroot in strict order
        assert!(dir.join("var/lock/ipsec-gw.lock").exists());
        assert!(dir.join("var/lock/ferro-proxy-ctl.lock").exists());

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

        let _ = crate::infra::tx::rollback_tx(Some(&dir), None, None);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn wave3_ipsec_gw_class_a_vs_class_b_tproxy_mutex_and_vps_preservation() {
        let dir = setup_sysroot("w3_tx");
        let board = BoardCapabilities::g100s_17n3();
        let tx_manifest = dir.join("tmp/ferro-net-tx/manifest.json");

        // 1. down -> Class B (no /tmp/ferro-net-tx)
        let r_down = handle_security_ipsec_gw_post(
            &make_req(r#"{"action":"down"}"#),
            Some(&dir),
            &board,
            "w3-ipsec-down",
        );
        assert_eq!(r_down.status, 200);
        assert!(!String::from_utf8_lossy(&r_down.body).contains(r#""tx_id""#));
        assert!(!tx_manifest.exists());

        // 2. save while disabled -> Class B (no /tmp/ferro-net-tx)
        let r_save_off = handle_security_ipsec_gw_post(
            &make_req(r#"{"action":"save","cn_dns":"223.6.6.6"}"#),
            Some(&dir),
            &board,
            "w3-ipsec-save-off",
        );
        assert_eq!(r_save_off.status, 200);
        assert!(!String::from_utf8_lossy(&r_save_off.body).contains(r#""tx_id""#));
        assert!(!tx_manifest.exists());

        // 3. TPROXY conflict on `up` -> 409 pre-commit rejection with 0 disk writes & no tx dir
        fs::write(dir.join("var/run/ferro-tproxy-owner"), "mihomo\n").unwrap();
        let r_conflict = handle_security_ipsec_gw_post(
            &make_req(r#"{"action":"up"}"#),
            Some(&dir),
            &board,
            "w3-ipsec-conflict",
        );
        assert_eq!(r_conflict.status, 409);
        assert!(!dir.join("etc/ipsec-gw/enabled").exists());
        assert!(!tx_manifest.exists());
        let _ = fs::remove_file(dir.join("var/run/ferro-tproxy-owner"));

        // 4. up -> Class A (tx_id + nested tx + manifest; custom vps.conf preserved)
        let r_up = handle_security_ipsec_gw_post(
            &make_req(r#"{"action":"up"}"#),
            Some(&dir),
            &board,
            "w3-ipsec-up",
        );
        assert_eq!(r_up.status, 200, "{}", String::from_utf8_lossy(&r_up.body));
        let up_body = String::from_utf8_lossy(&r_up.body);
        assert!(up_body.contains(r#""tx_id":"tx-"#), "{up_body}");
        assert!(up_body.contains(r#""tx":{"#), "{up_body}");
        assert!(up_body.contains(r#""ipsec_gw""#), "{up_body}");
        assert!(tx_manifest.exists());

        // 5. set_mode global & save while live enabled -> Class A (chains cleanly onto active tx!)
        let r_mode = handle_security_ipsec_gw_post(
            &make_req(r#"{"action":"set_mode","route_mode":"global"}"#),
            Some(&dir),
            &board,
            "w3-ipsec-mode",
        );
        assert_eq!(r_mode.status, 200);
        assert!(String::from_utf8_lossy(&r_mode.body).contains(r#""tx_id":"tx-"#));

        let r_save_on = handle_security_ipsec_gw_post(
            &make_req(r#"{"action":"save","cn_dns":"119.29.29.29"}"#),
            Some(&dir),
            &board,
            "w3-ipsec-save-on",
        );
        assert_eq!(r_save_on.status, 200);
        assert!(String::from_utf8_lossy(&r_save_on.body).contains(r#""tx_id":"tx-"#));
        assert_eq!(
            fs::read_to_string(dir.join("etc/swanctl/conf.d/vps.conf")).unwrap(),
            "# hand-tuned vps conf\n"
        );
        crate::infra::tx::rollback_tx(Some(&dir), None, None).unwrap();
        assert!(!tx_manifest.exists());

        let _ = fs::remove_dir_all(&dir);
    }
}
