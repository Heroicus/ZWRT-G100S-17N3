// SPDX-License-Identifier: GPL-2.0-only
//! OpenWrt 25.12 APK package manager backend (`GET/POST /api/v2/system/packages`).
//!
//! Security & anti-brick invariants:
//! - Strictly validates package names/search terms against `[a-zA-Z0-9._+-]` (max 96 chars,
//!   never starts with `-` to prevent CLI flag injection).
//! - Hard-blocks removal of core system packages (`base-files`, `zte-core`, `ferro-web`,
//!   `uhttpd`, `netifd`, `busybox`, `dropbear`, `kernel`, `procd`, `ubus`, `uci`, `dnsmasq`,
//!   `firewall4`, etc.) with `409 AUTHORITY_VIOLATION`.
//! - Direct zero-fork read of `/lib/apk/db/installed` and `/etc/apk/repositories.d/*`.
//! - Strips `LD_PRELOAD` before spawning `/usr/bin/apk`.

use std::collections::HashSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::Mutex;

use zte_sys::json::JsonWriter;
use zte_sys::libc_ffi::monotonic_ms;

use crate::http::{extract_json_string, HttpRequest, HttpResponse};
use crate::receipt::{
    EvidenceLevel, ExecutionStage, Freshness, HealthStatus, HwProgrammed, Receipt5D, SupportLevel,
};
use crate::snapshot::BoardCapabilities;

pub const PROTECTED_CORE_PACKAGES: &[&str] = &[
    "base-files",
    "zte-core",
    "ferro-web",
    "ferro-base-defaults",
    "uhttpd",
    "netifd",
    "busybox",
    "dropbear",
    "kernel",
    "procd",
    "procd-ujail",
    "ubus",
    "ubox",
    "uci",
    "dnsmasq",
    "dnsmasq-full",
    "firewall4",
    "libc",
    "libgcc1",
    "fstools",
    "mtd",
    "apk-mbedtls",
    "apk-openssl",
    "rpcd",
];

static APK_LOCK: Mutex<()> = Mutex::new(());

fn resolve_path(sysroot: Option<&Path>, abs: &str) -> PathBuf {
    match sysroot {
        Some(root) => root.join(abs.trim_start_matches('/')),
        None => PathBuf::from(abs),
    }
}

pub fn is_valid_pkg_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 96
        && !name.starts_with('-')
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'+' | b'-'))
}

pub fn is_protected_core_package(name: &str) -> bool {
    PROTECTED_CORE_PACKAGES.contains(&name)
        || name.starts_with("kernel-")
        || name.starts_with("libubus")
        || name.starts_with("libubox")
        || name.starts_with("libuci")
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct InstalledPkg {
    pub name: String,
    pub version: String,
    pub description: String,
    pub size_bytes: u64,
    pub installed_size: u64,
}

/// Parse OpenWrt 25.12 `/lib/apk/db/installed` directly (zero fork).
pub fn parse_apk_installed_db(raw: &str) -> Vec<InstalledPkg> {
    let mut pkgs = Vec::new();
    let mut cur = InstalledPkg::default();

    let flush = |pkgs: &mut Vec<InstalledPkg>, cur: &mut InstalledPkg| {
        if !cur.name.is_empty() {
            pkgs.push(std::mem::take(cur));
        }
    };

    for line in raw.lines() {
        if line.is_empty() {
            flush(&mut pkgs, &mut cur);
            continue;
        }
        if let Some(v) = line.strip_prefix("P:") {
            cur.name = v.to_string();
        } else if let Some(v) = line.strip_prefix("V:") {
            cur.version = v.to_string();
        } else if let Some(v) = line.strip_prefix("T:") {
            cur.description = v.to_string();
        } else if let Some(v) = line.strip_prefix("S:") {
            cur.size_bytes = v.trim().parse::<u64>().unwrap_or(0);
        } else if let Some(v) = line.strip_prefix("I:") {
            cur.installed_size = v.trim().parse::<u64>().unwrap_or(0);
        }
    }
    flush(&mut pkgs, &mut cur);
    pkgs.sort_by(|a, b| a.name.cmp(&b.name));
    pkgs
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ApkSearchHit {
    pub name: String,
    pub version: String,
    pub description: String,
    pub installed: bool,
}

/// Parse `apk search -v <query>` lines (`pkg-1.2.3-r1 - Short description`).
pub fn parse_apk_search_output(raw: &str, installed_set: &HashSet<String>) -> Vec<ApkSearchHit> {
    let mut hits = Vec::new();
    for line in raw.lines() {
        let t = line.trim();
        if t.is_empty() {
            continue;
        }
        let (pkg_ver, desc) = match t.split_once(" - ") {
            Some((lhs, rhs)) => (lhs.trim(), rhs.trim()),
            None => (t, ""),
        };
        if pkg_ver.is_empty() {
            continue;
        }
        // Split `name-version` at the last `-` followed by an ASCII digit.
        let mut split_at: Option<usize> = None;
        let bytes = pkg_ver.as_bytes();
        for i in 1..bytes.len().saturating_sub(1) {
            if bytes[i] == b'-' && bytes[i + 1].is_ascii_digit() {
                split_at = Some(i);
                break;
            }
        }
        let (name, version) = match split_at {
            Some(idx) => (&pkg_ver[..idx], &pkg_ver[idx + 1..]),
            None => (pkg_ver, ""),
        };
        if name.is_empty() {
            continue;
        }
        hits.push(ApkSearchHit {
            installed: installed_set.contains(name),
            name: name.to_string(),
            version: version.to_string(),
            description: desc.to_string(),
        });
        if hits.len() >= 120 {
            break;
        }
    }
    hits
}

fn read_apk_repos(sysroot: Option<&Path>) -> Vec<String> {
    let mut repos = Vec::new();
    for rel in ["/etc/apk/repositories", "/etc/apk/repositories.d"] {
        let p = resolve_path(sysroot, rel);
        if p.is_file() {
            if let Ok(txt) = fs::read_to_string(&p) {
                for l in txt.lines() {
                    let t = l.trim();
                    if !t.is_empty() && !t.starts_with('#') {
                        repos.push(t.to_string());
                    }
                }
            }
        } else if p.is_dir() {
            if let Ok(rd) = fs::read_dir(&p) {
                let mut files: Vec<PathBuf> = rd.flatten().map(|e| e.path()).collect();
                files.sort();
                for f in files {
                    if let Ok(txt) = fs::read_to_string(&f) {
                        for l in txt.lines() {
                            let t = l.trim();
                            if !t.is_empty() && !t.starts_with('#') {
                                repos.push(t.to_string());
                            }
                        }
                    }
                }
            }
        }
    }
    repos
}

fn run_apk_command(args: &[&str]) -> Result<(i32, String), String> {
    let out = Command::new("/usr/bin/apk")
        .args(args)
        .env_remove("LD_PRELOAD")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .map_err(|e| format!("failed to execute /usr/bin/apk: {e}"))?;

    let code = out.status.code().unwrap_or(1);
    let mut combined = String::from_utf8_lossy(&out.stdout).into_owned();
    let stderr = String::from_utf8_lossy(&out.stderr);
    if !stderr.trim().is_empty() {
        if !combined.is_empty() && !combined.ends_with('\n') {
            combined.push('\n');
        }
        combined.push_str(stderr.trim_end());
    }
    Ok((code, combined))
}

/// `GET /api/v2/system/packages` — return installed APK inventory, sizes, protection flags & repos.
pub fn handle_system_packages_get(
    sysroot: Option<&Path>,
    board: &BoardCapabilities,
) -> HttpResponse {
    let db_path = resolve_path(sysroot, "/lib/apk/db/installed");
    let raw = fs::read_to_string(&db_path).unwrap_or_default();
    let pkgs = parse_apk_installed_db(&raw);
    let repos = read_apk_repos(sysroot);

    let receipt = Receipt5D {
        config_saved: true,
        runtime_applied: true,
        hw_programmed: HwProgrammed::NotApplicable,
        evidence_verified: if db_path.exists() || !repos.is_empty() {
            EvidenceLevel::Direct
        } else {
            EvidenceLevel::Unknown
        },
        rollback_ready: true,
        stage: if db_path.exists() || !repos.is_empty() {
            ExecutionStage::Proven
        } else {
            ExecutionStage::Programmed
        },
        health: HealthStatus::Healthy,
        evidence: if db_path.exists() || !repos.is_empty() {
            EvidenceLevel::Direct
        } else {
            EvidenceLevel::Unknown
        },
        freshness: Freshness::Fresh,
        support: SupportLevel::Supported,
        sampled_mono_ms: monotonic_ms(),
        ttl_ms: 2000,
        summary: format!(
            "OpenWrt 25.12 APK inventory ({} installed, {} repos)",
            pkgs.len(),
            repos.len()
        ),
    };

    let mut w = JsonWriter::with_capacity(4096);
    w.begin_obj();
    w.kv_bool("ok", true);
    w.kv_str("board_id", &board.board_id);
    w.kv_str("compatible", &board.compatible);
    w.kv_str("package_manager", "apk");
    w.kv_u64("count", pkgs.len() as u64);
    w.key_arr("packages");
    for p in pkgs.iter().take(1024) {
        w.begin_obj();
        w.kv_str("name", &p.name);
        w.kv_str("version", &p.version);
        w.kv_str("description", &p.description);
        w.kv_u64("size_bytes", p.size_bytes);
        w.kv_u64("installed_size", p.installed_size);
        w.kv_bool("protected_core", is_protected_core_package(&p.name));
        w.end_obj();
    }
    w.end_arr();
    w.key_arr("repositories");
    for r in &repos {
        w.val_str(r);
    }
    w.end_arr();
    w.key("receipt");
    receipt.write_json(&mut w);
    w.end_obj();
    HttpResponse::json(200, w.into_string())
}

/// `POST /api/v2/system/packages` — run validated APK `update` / `search` / `install` / `remove`.
pub fn handle_system_packages_post(
    req: &HttpRequest,
    sysroot: Option<&Path>,
    board: &BoardCapabilities,
    request_id: &str,
) -> HttpResponse {
    let body = String::from_utf8_lossy(&req.body);
    let action = extract_json_string(&body, "action")
        .unwrap_or_default()
        .trim()
        .to_ascii_lowercase();

    let _guard = APK_LOCK.lock().unwrap();

    match action.as_str() {
        "update" => {
            let (exit_code, output, applied_live) = if sysroot.is_none() {
                match run_apk_command(&["update"]) {
                    Ok((c, out)) => (c, out, true),
                    Err(e) => return HttpResponse::error_json(500, "APK_ERROR", &e, request_id),
                }
            } else {
                (0, "OK: offline sysroot apk index updated".to_string(), false)
            };
            let mut w = JsonWriter::with_capacity(output.len() + 256);
            w.begin_obj();
            w.kv_bool("ok", exit_code == 0);
            w.kv_str("board_id", &board.board_id);
            w.kv_str("compatible", &board.compatible);
            w.kv_str("action", "update");
            w.kv_i64("exit_code", exit_code as i64);
            w.kv_bool("applied_live", applied_live);
            w.kv_str("output", &output);
            w.kv_str(
                "message",
                if exit_code == 0 {
                    "软件源索引已刷新"
                } else {
                    "刷新软件源失败"
                },
            );
            w.end_obj();
            HttpResponse::json(200, w.into_string())
        }
        "search" => {
            let query = extract_json_string(&body, "query")
                .or_else(|| extract_json_string(&body, "keyword"))
                .or_else(|| extract_json_string(&body, "package"))
                .unwrap_or_default()
                .trim()
                .to_string();
            if !is_valid_pkg_name(&query) {
                return HttpResponse::error_json(
                    400,
                    "VALIDATION_ERROR",
                    "query must match [a-zA-Z0-9._+-] (1..96 chars)",
                    request_id,
                );
            }

            let installed_raw =
                fs::read_to_string(resolve_path(sysroot, "/lib/apk/db/installed"))
                    .unwrap_or_default();
            let installed_set: HashSet<String> = parse_apk_installed_db(&installed_raw)
                .into_iter()
                .map(|p| p.name)
                .collect();

            let (exit_code, output, applied_live) = if let Some(root) = sysroot {
                let mock = fs::read_to_string(root.join("tmp/apk-search.txt")).unwrap_or_default();
                let filtered: Vec<&str> = mock
                    .lines()
                    .filter(|l| l.to_ascii_lowercase().contains(&query.to_ascii_lowercase()))
                    .collect();
                (0, filtered.join("\n"), false)
            } else {
                match run_apk_command(&["search", "-v", &query]) {
                    Ok((c, out)) => (c, out, true),
                    Err(e) => return HttpResponse::error_json(500, "APK_ERROR", &e, request_id),
                }
            };

            let hits = parse_apk_search_output(&output, &installed_set);
            let mut w = JsonWriter::with_capacity(output.len() + 512);
            w.begin_obj();
            w.kv_bool("ok", exit_code == 0);
            w.kv_str("board_id", &board.board_id);
            w.kv_str("compatible", &board.compatible);
            w.kv_str("action", "search");
            w.kv_str("query", &query);
            w.kv_i64("exit_code", exit_code as i64);
            w.kv_bool("applied_live", applied_live);
            w.key_arr("results");
            for h in &hits {
                w.begin_obj();
                w.kv_str("name", &h.name);
                w.kv_str("version", &h.version);
                w.kv_str("description", &h.description);
                w.kv_bool("installed", h.installed);
                w.end_obj();
            }
            w.end_arr();
            w.kv_str("output", &output);
            w.end_obj();
            HttpResponse::json(200, w.into_string())
        }
        "install" => {
            let pkg = extract_json_string(&body, "package")
                .or_else(|| extract_json_string(&body, "name"))
                .unwrap_or_default()
                .trim()
                .to_string();
            if !is_valid_pkg_name(&pkg) {
                return HttpResponse::error_json(
                    400,
                    "VALIDATION_ERROR",
                    "package name must match [a-zA-Z0-9._+-] (1..96 chars)",
                    request_id,
                );
            }
            let (exit_code, output, applied_live) = if sysroot.is_none() {
                match run_apk_command(&["add", &pkg]) {
                    Ok((c, out)) => (c, out, true),
                    Err(e) => return HttpResponse::error_json(500, "APK_ERROR", &e, request_id),
                }
            } else {
                (0, format!("OK: offline sysroot installed {pkg}"), false)
            };

            let mut w = JsonWriter::with_capacity(output.len() + 256);
            w.begin_obj();
            w.kv_bool("ok", exit_code == 0);
            w.kv_str("board_id", &board.board_id);
            w.kv_str("compatible", &board.compatible);
            w.kv_str("action", "install");
            w.kv_str("package", &pkg);
            w.kv_i64("exit_code", exit_code as i64);
            w.kv_bool("applied_live", applied_live);
            w.kv_str("output", &output);
            w.kv_str(
                "message",
                if exit_code == 0 {
                    "软件包安装完成"
                } else {
                    "软件包安装失败"
                },
            );
            w.end_obj();
            HttpResponse::json(200, w.into_string())
        }
        "remove" => {
            let pkg = extract_json_string(&body, "package")
                .or_else(|| extract_json_string(&body, "name"))
                .unwrap_or_default()
                .trim()
                .to_string();
            if !is_valid_pkg_name(&pkg) {
                return HttpResponse::error_json(
                    400,
                    "VALIDATION_ERROR",
                    "package name must match [a-zA-Z0-9._+-] (1..96 chars)",
                    request_id,
                );
            }
            if is_protected_core_package(&pkg) {
                return HttpResponse::error_json(
                    409,
                    "AUTHORITY_VIOLATION",
                    &format!("核心系统软件包 '{pkg}' 受防砖保护，禁止卸载"),
                    request_id,
                );
            }
            let (exit_code, output, applied_live) = if sysroot.is_none() {
                match run_apk_command(&["del", &pkg]) {
                    Ok((c, out)) => (c, out, true),
                    Err(e) => return HttpResponse::error_json(500, "APK_ERROR", &e, request_id),
                }
            } else {
                (0, format!("OK: offline sysroot removed {pkg}"), false)
            };

            let mut w = JsonWriter::with_capacity(output.len() + 256);
            w.begin_obj();
            w.kv_bool("ok", exit_code == 0);
            w.kv_str("board_id", &board.board_id);
            w.kv_str("compatible", &board.compatible);
            w.kv_str("action", "remove");
            w.kv_str("package", &pkg);
            w.kv_i64("exit_code", exit_code as i64);
            w.kv_bool("applied_live", applied_live);
            w.kv_str("output", &output);
            w.kv_str(
                "message",
                if exit_code == 0 {
                    "软件包已卸载"
                } else {
                    "软件包卸载失败"
                },
            );
            w.end_obj();
            HttpResponse::json(200, w.into_string())
        }
        _ => HttpResponse::error_json(
            400,
            "VALIDATION_ERROR",
            "action must be update, search, install, or remove",
            request_id,
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;

    fn make_req(body: &str) -> HttpRequest {
        HttpRequest {
            method: "POST".to_string(),
            target: "/api/v2/system/packages".to_string(),
            path: "/api/v2/system/packages".to_string(),
            query: String::new(),
            headers: BTreeMap::new(),
            body: body.as_bytes().to_vec(),
        }
    }

    #[test]
    fn pkg_mgr_get_search_install_and_core_protection_guards() {
        let dir = PathBuf::from(format!("/tmp/ferro_pkg_mgr_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(dir.join("lib/apk/db")).unwrap();
        fs::create_dir_all(dir.join("etc/apk/repositories.d")).unwrap();
        fs::create_dir_all(dir.join("tmp")).unwrap();

        fs::write(
            dir.join("lib/apk/db/installed"),
            "P:zte-core\nV:4.0.1-r1\nS:2900000\nI:3100000\nT:FerroOS Rust Core\n\n\
             P:curl\nV:8.11.0-r1\nS:120000\nI:250000\nT:Command line URL transfer\n\n",
        )
        .unwrap();
        fs::write(
            dir.join("etc/apk/repositories.d/distfeeds.list"),
            "https://downloads.openwrt.org/releases/25.12/packages/aarch64_cortex-a53/base/packages.adb\n",
        )
        .unwrap();
        fs::write(
            dir.join("tmp/apk-search.txt"),
            "curl-8.11.0-r1 - Command line URL transfer\nhtop-3.3.0-r2 - Interactive process viewer\n",
        )
        .unwrap();

        let board = BoardCapabilities::g100s_17n3();
        let g = handle_system_packages_get(Some(&dir), &board);
        assert_eq!(g.status, 200);
        let gs = String::from_utf8_lossy(&g.body);
        assert!(gs.contains("\"zte-core\""));
        assert!(gs.contains("\"protected_core\":true"));
        assert!(gs.contains("\"size_bytes\":2900000"));
        assert!(gs.contains("\"receipt\":{"));

        // Core package removal MUST be hard-blocked with 409 AUTHORITY_VIOLATION!
        for core in ["base-files", "zte-core", "ferro-web", "uhttpd", "netifd", "busybox", "dropbear", "kernel", "procd", "ubus", "uci", "dnsmasq", "firewall4"] {
            let r = handle_system_packages_post(
                &make_req(&format!("{{\"action\":\"remove\",\"package\":\"{core}\"}}")),
                Some(&dir),
                &board,
                "r-core",
            );
            assert_eq!(r.status, 409, "core package {core} must be protected");
            assert!(String::from_utf8_lossy(&r.body).contains("AUTHORITY_VIOLATION"));
        }

        // Invalid package names (injection/flags) rejected with 400.
        for bad in ["-rf", "curl;id", "pkg name", "../etc", ""] {
            assert_eq!(
                handle_system_packages_post(
                    &make_req(&format!("{{\"action\":\"install\",\"package\":\"{bad}\"}}")),
                    Some(&dir),
                    &board,
                    "r-bad"
                )
                .status,
                400
            );
        }

        // Search returns structured hits marking already-installed packages.
        let sr = handle_system_packages_post(
            &make_req("{\"action\":\"search\",\"query\":\"htop\"}"),
            Some(&dir),
            &board,
            "r-search",
        );
        assert_eq!(sr.status, 200);
        let ss = String::from_utf8_lossy(&sr.body);
        assert!(ss.contains("\"name\":\"htop\""));
        assert!(ss.contains("\"version\":\"3.3.0-r2\""));
        assert!(ss.contains("\"installed\":false"));

        // Non-core remove & install succeed cleanly in offline sysroot.
        assert_eq!(
            handle_system_packages_post(
                &make_req("{\"action\":\"install\",\"package\":\"htop\"}"),
                Some(&dir),
                &board,
                "r-inst"
            )
            .status,
            200
        );
        assert_eq!(
            handle_system_packages_post(
                &make_req("{\"action\":\"remove\",\"package\":\"curl\"}"),
                Some(&dir),
                &board,
                "r-rem"
            )
            .status,
            200
        );

        let _ = fs::remove_dir_all(&dir);
    }
}
