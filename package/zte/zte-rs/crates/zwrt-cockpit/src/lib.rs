// SPDX-License-Identifier: GPL-2.0-only
//! ZWRT-OS 2.0 Cockpit — Pure-Rust embedded pre-compressed static PWA assets.
//!
//! Zero external crates, zero runtime disk I/O, zero build-time Node/Python
//! dependencies. All assets are pre-compressed into deterministic `assets/*.gz`
//! payloads totaling well under the 256 KiB budget.

mod assets_manifest;
#[cfg(test)]
mod gunzip_test;

use assets_manifest::{
    ALL_ASSETS, APP_CSS, APP_JS, DIAGNOSTICS_HTML, ICON_SVG, INDEX_HTML, LOGIN_CSS, LOGIN_HTML,
    MAINTENANCE_HTML, MANIFEST_JSON, OBSERVATIONS_HTML, PRODUCT_HTML, REACT_DIAGNOSTICS_JS,
    REACT_HOME_CSS, REACT_HOME_JS, REACT_LOGIN_JS, REACT_OPERATIONS_JS, REACT_RUNTIME_JS,
    REACT_SETTINGS_JS, RESCUE_HTML, SETTINGS_HTML, SW_JS, TRANSPORT_JS, UPGRADE_HTML,
};

/// Hard ceiling for total embedded gzipped web asset payload (256 KiB).
pub const MAX_GZIP_BUDGET_BYTES: usize = 256 * 1024;
/// Source artifact budget for the Home entry cohort, not a browser transfer measurement.
pub const MAX_HOME_ENTRY_GZIP_BYTES: usize = 150 * 1024;

/// A pre-compressed embedded static HTTP asset served by `zte-agentd`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StaticAsset {
    pub mime: &'static str,
    pub bytes: &'static [u8],
    pub gzipped: bool,
    pub etag: &'static str,
}

/// Metadata entry for an embedded Cockpit asset.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AssetEntry {
    pub route: &'static str,
    pub source_file: &'static str,
    pub raw_bytes: usize,
    pub asset: StaticAsset,
}

/// Summary produced by [`verify_embedded_assets`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifyReport {
    pub asset_count: usize,
    pub total_gzip_bytes: usize,
    pub total_raw_bytes: usize,
    pub budget_bytes: usize,
    pub home_entry_gzip_bytes: usize,
}

/// Returns the complete static manifest of embedded Cockpit assets.
pub fn all_assets() -> &'static [AssetEntry] {
    ALL_ASSETS
}

/// Resolves an HTTP request path to an embedded pre-compressed Cockpit asset.
///
/// `/` and `/index.html` are the React Network Overview. The separate diagnostics
/// shell serves existing feature routes such as `/xray`, `/net`, and `/sys`.
/// Exact assets strip query strings/fragments. Path traversal and backend
/// API routes are not static assets.
pub fn get_asset(path: &str) -> Option<StaticAsset> {
    let clean = path
        .split('?')
        .next()
        .unwrap_or("")
        .split('#')
        .next()
        .unwrap_or("");

    if clean.contains("..") || clean.contains('\\') || clean.contains('\0') {
        return None;
    }

    let normalized = if clean.is_empty() {
        "/"
    } else if clean.starts_with('/') {
        clean
    } else {
        return None;
    };

    match normalized {
        "/" | "/index.html" => Some(INDEX_HTML),
        "/diagnostics.html" => Some(DIAGNOSTICS_HTML),
        "/observations" | "/observations/" | "/observations.html" => Some(OBSERVATIONS_HTML),
        "/settings" | "/settings/" | "/settings.html" => Some(SETTINGS_HTML),
        "/network" | "/network/" | "/wireless" | "/wireless/" | "/fiber" | "/fiber/"
        | "/diagnosis" | "/diagnosis/" | "/system" | "/system/" | "/product.html" => Some(PRODUCT_HTML),
        "/login" | "/login/" | "/login.html" => Some(LOGIN_HTML),
        "/maintenance" | "/maintenance/" | "/maintenance.html" => Some(MAINTENANCE_HTML),
        "/upgrade" | "/upgrade/" | "/upgrade.html" => Some(UPGRADE_HTML),
        "/rescue" | "/rescue/" | "/rescue.html" => Some(RESCUE_HTML),
        "/transport.js" => Some(TRANSPORT_JS),
        "/app.css" => Some(APP_CSS),
        "/app.js" => Some(APP_JS),
        "/react-home.js" => Some(REACT_HOME_JS),
        "/react-runtime.js" => Some(REACT_RUNTIME_JS),
        "/react-diagnostics.js" => Some(REACT_DIAGNOSTICS_JS),
        "/react-settings.js" => Some(REACT_SETTINGS_JS),
        "/react-login.js" => Some(REACT_LOGIN_JS),
        "/react-operations.js" => Some(REACT_OPERATIONS_JS),
        "/react-home.css" => Some(REACT_HOME_CSS),
        "/login.css" => Some(LOGIN_CSS),
        "/manifest.json" => Some(MANIFEST_JSON),
        "/sw.js" => Some(SW_JS),
        "/icon.svg" => Some(ICON_SVG),
        _ => {
            if is_backend_route(normalized) || normalized.starts_with("/login/") {
                return None;
            }
            let last_seg = normalized.rsplit('/').next().unwrap_or("");
            if last_seg.contains('.') {
                return None;
            }
            Some(DIAGNOSTICS_HTML)
        }
    }
}

fn is_backend_route(path: &str) -> bool {
    path == "/api"
        || path.starts_with("/api/")
        || path == "/mcp"
        || path.starts_with("/mcp/")
        || path == "/rpc"
        || path.starts_with("/rpc/")
}

/// Returns the total byte length of all unique embedded gzipped web assets.
pub fn total_gzip_bytes() -> usize {
    ALL_ASSETS.iter().map(|entry| entry.asset.bytes.len()).sum()
}

/// Gzip source sizes for all known Home entry resources, including PWA metadata.
pub fn home_entry_gzip_bytes() -> usize {
    [INDEX_HTML, REACT_HOME_CSS, REACT_HOME_JS, REACT_RUNTIME_JS, ICON_SVG, MANIFEST_JSON, SW_JS]
        .iter()
        .map(|asset| asset.bytes.len())
        .sum()
}

/// Returns the total uncompressed byte length of all embedded Cockpit assets.
pub fn total_raw_bytes() -> usize {
    ALL_ASSETS.iter().map(|entry| entry.raw_bytes).sum()
}

/// Validates embedded asset headers, ISIZE trailers, ETags, routes, and size budget.
pub fn verify_embedded_assets() -> Result<VerifyReport, String> {
    if ALL_ASSETS.is_empty() {
        return Err("no embedded cockpit assets".into());
    }

    for entry in ALL_ASSETS {
        let b = entry.asset.bytes;
        if !entry.asset.gzipped {
            return Err(format!("asset {} is not marked gzipped", entry.route));
        }
        if b.len() < 18 {
            return Err(format!("asset {} too short for valid gzip ({} B)", entry.route, b.len()));
        }
        if b[0] != 0x1f || b[1] != 0x8b || b[2] != 0x08 {
            return Err(format!("asset {} has invalid gzip/deflate header", entry.route));
        }
        let isize_trailer = u32::from_le_bytes([
            b[b.len() - 4],
            b[b.len() - 3],
            b[b.len() - 2],
            b[b.len() - 1],
        ]);
        if isize_trailer != entry.raw_bytes as u32 {
            return Err(format!(
                "asset {} gzip ISIZE {} != recorded raw_bytes {}",
                entry.route, isize_trailer, entry.raw_bytes
            ));
        }
        if entry.asset.mime.is_empty() || !entry.asset.etag.starts_with('"') || !entry.asset.etag.ends_with('"') {
            return Err(format!("asset {} has malformed mime/etag", entry.route));
        }
        let resolved = get_asset(entry.route)
            .ok_or_else(|| format!("route {} failed to resolve", entry.route))?;
        if resolved != entry.asset {
            return Err(format!("route {} resolved to unexpected asset", entry.route));
        }
    }

    // Verify root & SPA fallback resolution plus API isolation
    if get_asset("/") != Some(INDEX_HTML) {
        return Err("root route '/' did not resolve to index.html".into());
    }
    if get_asset("/wifi") != Some(DIAGNOSTICS_HTML) {
        return Err("SPA fallback route '/wifi' did not resolve to diagnostics.html".into());
    }
    if get_asset("/api/v2/xray").is_some() {
        return Err("API route '/api/v2/xray' must not resolve to static asset".into());
    }
    if get_asset("/../etc/passwd").is_some() {
        return Err("path traversal must be rejected".into());
    }

    let gz = total_gzip_bytes();
    if gz > MAX_GZIP_BUDGET_BYTES {
        return Err(format!(
            "total gzip payload {} B exceeds {} B budget",
            gz, MAX_GZIP_BUDGET_BYTES
        ));
    }

    let home_entry = home_entry_gzip_bytes();
    if home_entry > MAX_HOME_ENTRY_GZIP_BYTES {
        return Err(format!("Home entry gzip source {home_entry} B exceeds {MAX_HOME_ENTRY_GZIP_BYTES} B budget"));
    }

    Ok(VerifyReport {
        home_entry_gzip_bytes: home_entry,
        asset_count: ALL_ASSETS.len(),
        total_gzip_bytes: gz,
        total_raw_bytes: total_raw_bytes(),
        budget_bytes: MAX_GZIP_BUDGET_BYTES,
    })
}

fn format_info_text() -> String {
    let mut out = String::new();
    let gz = total_gzip_bytes();
    let raw = total_raw_bytes();
    out.push_str("ZWRT-OS 2.0 Cockpit Embedded Assets\n");
    out.push_str(&format!(
        "{:<16} {:>9} {:>9} {:>7}  {:<34} {}\n",
        "ROUTE", "GZIP(B)", "RAW(B)", "RATIO", "MIME", "ETAG"
    ));
    for e in ALL_ASSETS {
        let ratio = (e.asset.bytes.len() as f64) * 100.0 / (e.raw_bytes.max(1) as f64);
        out.push_str(&format!(
            "{:<16} {:>9} {:>9} {:>6.1}%  {:<34} {}\n",
            e.route,
            e.asset.bytes.len(),
            e.raw_bytes,
            ratio,
            e.asset.mime,
            e.asset.etag
        ));
    }
    out.push_str(&format!(
        "TOTAL: {} assets, {} B ({:.2} KiB) gzipped / {} B ({:.2} KiB) raw, budget {} KiB\n",
        ALL_ASSETS.len(),
        gz,
        gz as f64 / 1024.0,
        raw,
        raw as f64 / 1024.0,
        MAX_GZIP_BUDGET_BYTES / 1024
    ));
    out.push_str(&format!(
        "HOME ENTRY SOURCES: {} B / {} B gzip budget (browser transfer not measured)\n",
        home_entry_gzip_bytes(), MAX_HOME_ENTRY_GZIP_BYTES
    ));
    out
}

fn format_info_json() -> String {
    let mut out = String::new();
    out.push_str("{\"name\":\"ZWRT-OS 2.0 Cockpit\",");
    out.push_str(&format!(
        "\"asset_count\":{},\"total_gzip_bytes\":{},\"total_raw_bytes\":{},\"budget_bytes\":{},\"home_entry_gzip_bytes\":{},\"home_entry_budget_bytes\":{},\"assets\":[",
        ALL_ASSETS.len(),
        total_gzip_bytes(),
        total_raw_bytes(),
        MAX_GZIP_BUDGET_BYTES,
        home_entry_gzip_bytes(),
        MAX_HOME_ENTRY_GZIP_BYTES
    ));
    for (idx, e) in ALL_ASSETS.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        let escaped_etag = e.asset.etag.replace('"', "\\\"");
        out.push_str(&format!(
            "{{\"route\":\"{}\",\"mime\":\"{}\",\"gzip_bytes\":{},\"raw_bytes\":{},\"gzipped\":{},\"etag\":\"{}\"}}",
            e.route,
            e.asset.mime,
            e.asset.bytes.len(),
            e.raw_bytes,
            e.asset.gzipped,
            escaped_etag
        ));
    }
    out.push_str("]}\n");
    out
}

fn format_usage() -> &'static str {
    "Usage: zwrt-cockpit <info|verify> [--json]\n\
     \n\
     Commands:\n\
       info    Display embedded Cockpit PWA asset sizes, MIMEs, and ETags\n\
       verify  Validate gzip headers, ISIZE trailers, routes, and 256 KiB budget\n"
}

/// CLI entrypoint for the `zwrt-cockpit` applet (`info`, `verify`).
pub fn run_cli(args: &[String]) -> i32 {
    let slice = match args.first().map(|s| s.as_str()) {
        Some(first)
            if first == "zwrt-cockpit"
                || first.ends_with("/zwrt-cockpit")
                || first.ends_with("\\zwrt-cockpit") =>
        {
            &args[1..]
        }
        _ => args,
    };

    let mut cmd: Option<&str> = None;
    let mut json = false;

    for arg in slice {
        match arg.as_str() {
            "--json" | "-j" => json = true,
            "-h" | "--help" | "help" => {
                print!("{}", format_usage());
                return 0;
            }
            "info" | "verify" => {
                if cmd.is_some() {
                    eprintln!("zwrt-cockpit: unexpected extra command '{arg}'");
                    return 2;
                }
                cmd = Some(arg.as_str());
            }
            other => {
                eprintln!("zwrt-cockpit: unknown argument '{other}'\n{}", format_usage());
                return 2;
            }
        }
    }

    match cmd.unwrap_or("info") {
        "info" => {
            if json {
                print!("{}", format_info_json());
            } else {
                print!("{}", format_info_text());
            }
            0
        }
        "verify" => match verify_embedded_assets() {
            Ok(report) => {
                if json {
                    println!(
                        "{{\"ok\":true,\"asset_count\":{},\"total_gzip_bytes\":{},\"total_raw_bytes\":{},\"budget_bytes\":{}}}",
                        report.asset_count,
                        report.total_gzip_bytes,
                        report.total_raw_bytes,
                        report.budget_bytes
                    );
                } else {
                    println!(
                        "OK: {} embedded assets verified ({} B / {:.2} KiB gzipped < {} KiB budget)",
                        report.asset_count,
                        report.total_gzip_bytes,
                        report.total_gzip_bytes as f64 / 1024.0,
                        report.budget_bytes / 1024
                    );
                }
                0
            }
            Err(err) => {
                if json {
                    println!("{{\"ok\":false,\"error\":\"{}\"}}", err.replace('"', "\\\""));
                } else {
                    eprintln!("FAIL: {err}");
                }
                1
            }
        },
        _ => 2,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::gunzip_test::{gunzip, validate_json};
    use std::path::PathBuf;

    fn web_source_path(filename: &str) -> PathBuf {
        PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("web")
            .join(filename)
    }

    #[test]
    fn all_primary_routes_and_spa_fallback_resolve() {
        let exact = [
            ("/", "text/html; charset=utf-8"),
            ("/index.html", "text/html; charset=utf-8"),
            ("/diagnostics.html", "text/html; charset=utf-8"),
            ("/observations", "text/html; charset=utf-8"),
            ("/observations.html", "text/html; charset=utf-8"),
            ("/settings", "text/html; charset=utf-8"),
            ("/settings.html", "text/html; charset=utf-8"),
            ("/login", "text/html; charset=utf-8"),
            ("/login/", "text/html; charset=utf-8"),
            ("/login.html", "text/html; charset=utf-8"),
            ("/react-login.js", "application/javascript; charset=utf-8"),
            ("/login.css", "text/css; charset=utf-8"),
            ("/transport.js", "application/javascript; charset=utf-8"),
            ("/app.css", "text/css; charset=utf-8"),
            ("/app.js", "application/javascript; charset=utf-8"),
            ("/react-home.js", "application/javascript; charset=utf-8"),
            ("/react-home.css", "text/css; charset=utf-8"),
            ("/manifest.json", "application/manifest+json; charset=utf-8"),
            ("/sw.js", "application/javascript; charset=utf-8"),
            ("/icon.svg", "image/svg+xml"),
        ];
        for (route, expected_mime) in exact {
            let asset = get_asset(route).unwrap_or_else(|| panic!("route {route} returned None"));
            assert_eq!(asset.mime, expected_mime, "mime mismatch on {route}");
            assert!(asset.gzipped, "asset {route} must be gzipped");
            assert!(asset.etag.starts_with('"') && asset.etag.ends_with('"'));
            assert!(asset.bytes.len() >= 18);
        }

        // Query string & fragment stripping
        assert_eq!(get_asset("/app.js?v=2.0.0"), Some(APP_JS));
        assert_eq!(get_asset("/app.css#top"), Some(APP_CSS));

        // SPA fallback routes resolve to index.html
        for spa in ["/xray", "/net", "/wifi", "/pon", "/sys", "/mesh/nodes"] {
            assert_eq!(get_asset(spa), Some(DIAGNOSTICS_HTML), "SPA fallback failed for {spa}");
        }

        // Backend APIs, unknown file extensions, and path traversal return None
        for blocked in [
            "/api",
            "/api/v2/xray",
            "/api/v2/stream",
            "/api/v2/ferro-auth/login",
            "/login/child",
            "/mcp",
            "/rpc/call",
            "/nonexistent.png",
            "/favicon.ico",
            "/../etc/passwd",
            "/web/..\\secret",
            "relative/no-leading-slash",
        ] {
            assert_eq!(get_asset(blocked), None, "route {blocked} should return None");
        }
    }

    #[test]
    fn gzip_magic_and_core_budget() {
        let total = total_gzip_bytes();
        assert!(total > 0, "total gzip bytes must be > 0");
        assert!(
            total <= MAX_GZIP_BUDGET_BYTES,
            "total gzip payload {total} B exceeds 256 KiB ({MAX_GZIP_BUDGET_BYTES} B)"
        );
        for entry in all_assets() {
            assert_eq!(
                &entry.asset.bytes[..2],
                &[0x1f, 0x8b],
                "invalid gzip magic on {}",
                entry.route
            );
            assert_eq!(entry.asset.bytes[2], 0x08, "expected deflate CM on {}", entry.route);
        }
    }

    #[test]
    fn pure_rust_gunzip_matches_source_utf8_and_syntax() {
        for entry in all_assets() {
            let decompressed = gunzip(entry.asset.bytes)
                .unwrap_or_else(|e| panic!("gunzip failed for {}: {e}", entry.route));
            assert_eq!(
                decompressed.len(),
                entry.raw_bytes,
                "decompressed byte length mismatch for {}",
                entry.route
            );

            // Must be valid UTF-8
            let text = std::str::from_utf8(&decompressed)
                .unwrap_or_else(|e| panic!("invalid UTF-8 after gunzip for {}: {e}", entry.route));
            assert!(!text.trim().is_empty(), "empty asset after gunzip: {}", entry.route);

            // Exact byte-for-byte parity with source file in web/
            let src_path = web_source_path(entry.source_file);
            let disk_bytes = std::fs::read(&src_path)
                .unwrap_or_else(|e| panic!("failed reading {}: {e}", src_path.display()));
            assert_eq!(
                decompressed, disk_bytes,
                "embedded {}.gz drifted from web/{}; re-run tools/pack_assets.py",
                entry.source_file, entry.source_file
            );
        }
    }

    #[test]
    fn home_entry_excludes_the_legacy_engine_and_keeps_unknown_fallback() {
        let raw = gunzip(get_asset("/").expect("Home route").bytes).expect("gunzip Home");
        let html = std::str::from_utf8(&raw).expect("Home UTF-8");
        assert!(html.contains(r#"id="react-home-root""#));
        assert!(html.contains("光纤接入：未知 · WAN 接口：未知"));
        assert!(!html.contains(r#"src="/transport.js""#));
        assert!(html.contains(r#"src="/react-home.js""#));
        assert!(!html.contains(r#"src="/app.js""#));
        assert!(!html.contains(r#"href="/app.css""#));
        assert!(home_entry_gzip_bytes() <= MAX_HOME_ENTRY_GZIP_BYTES);
        assert_ne!(get_asset("/"), get_asset("/xray"));
        let sw = String::from_utf8(gunzip(SW_JS.bytes).expect("gunzip SW")).expect("SW UTF-8");
        let home_assets = sw.split("const HOME_NETWORK_ONLY =").nth(1).unwrap().split("]);").next().unwrap();
        assert!(!home_assets.contains("/app.js"));
        assert!(!home_assets.contains("/app.css"));
        assert!(home_assets.contains("/react-runtime.js"));
        assert!(home_assets.contains("/index.html"));
        assert!(home_assets.contains("/sw.js"));
        for page in ["/react-diagnostics.js", "/react-settings.js", "/react-operations.js"] {
            assert!(!home_assets.contains(page));
        }
    }

    #[test]
    fn manifest_json_is_strict_valid_json_with_pwa_fields() {
        let raw = gunzip(MANIFEST_JSON.bytes).expect("gunzip manifest.json");
        let text = std::str::from_utf8(&raw).expect("manifest utf8");
        validate_json(text).expect("manifest.json must be valid RFC 8259 JSON");
        assert!(text.contains("\"name\": \"FerroOS Cockpit\""));
        assert!(text.contains("\"display\": \"standalone\""));
        assert!(text.contains("\"/icon.svg\""));
    }

    #[test]
    fn served_board_profile_is_an_observation_not_a_selector() {
        let html = String::from_utf8(gunzip(DIAGNOSTICS_HTML.bytes).expect("gunzip")).expect("html UTF-8");
        assert!(html.contains(r#"<span id="hud-board" class="board-identity" role="status""#));
        assert!(html.contains("后端报告的主板身份\">未知</span>"));
        assert!(!html.contains(r#"<select id="hud-board""#));
        assert!(html.contains(r#"href="/upgrade#firmware""#));
        assert!(!html.contains(r#"id="btn-sysup-flash""#));

        let js = String::from_utf8(gunzip(APP_JS.bytes).expect("gunzip")).expect("JS UTF-8");
        assert!(js.contains("raw.board_identity"));
        assert!(js.contains("!LEGACY_READ_ROUTES.has(path)"));
        assert!(!js.contains("method: 'POST'"));
        assert!(!js.contains("normalizeBoard("));
        assert!(!js.contains("getBoardDefaultLanPorts("));
        assert!(!js.contains("已下发 zwrt-sysupgrade"));
    }

    #[test]
    fn html_css_js_svg_contain_all_cockpit_subsystems() {
        let html_raw = gunzip(DIAGNOSTICS_HTML.bytes).expect("gunzip diagnostics.html");
        let html = std::str::from_utf8(&html_raw).expect("html utf8");
        assert!(html.starts_with("<!DOCTYPE html>"));
        assert!(html.contains("</html>"));
        for required in [
            "hud-board",
            "hud-boot-ms",
            "tx-banner",
            "确认保留",
            "立即回滚",
            "OLT 光纤",
            "GEM / T-CONT",
            "PPU / ZCAM 硬件表",
            "WOE 无线直发",
            "2.5G SFI 有线",
            "TUN-XDP 零拷贝",
            "CPU 慢路径",
            "TUN-XDP × IPsec / kTLS",
            "合规 ≤40 MHz",
            "zte-mesh",
            "ZX279201 + UX3326S",
            "ZOAF × 8-Queue HQoS × Autorate v2",
            "cgroup v2",
            "MCP 接口说明",
            "/upgrade#firmware",
        ] {
            assert!(html.contains(required), "diagnostics.html missing required cockpit element: {required}");
        }

        let js_raw = gunzip(APP_JS.bytes).expect("gunzip app.js");
        let js = std::str::from_utf8(&js_raw).expect("js utf8");
        for endpoint in [
            "/api/v2/xray",
            "/api/v2/stream",
            "/api/v2/flight",
            "/api/v2/diag/export",
            "/api/v2/mesh",
            "/api/v2/fttr",
            "/api/v2/sandbox",
        ] {
            assert!(js.contains(endpoint), "app.js missing endpoint/tool: {endpoint}");
        }
        let login = String::from_utf8(gunzip(REACT_LOGIN_JS.bytes).expect("gunzip react-login.js"))
            .expect("login JS utf8");
        for endpoint in ["/api/v2/ferro-auth/login", "/api/v2/ferro-auth/logout"] {
            assert!(login.contains(endpoint), "React login missing: {endpoint}");
            assert!(!js.contains(endpoint), "old app.js must not own: {endpoint}");
            assert!(get_asset(endpoint).is_none(), "auth must not resolve to a static page");
        }
        assert!(get_asset("/login/child").is_none());
        assert!(!login.contains("/api/v2/auth/login"));
        assert!(!js.contains("/api/v2/sysupgrade/inspect"), "old JS must not still upload artifacts");
        let ops = String::from_utf8(gunzip(REACT_OPERATIONS_JS.bytes).expect("gunzip operations.js"))
            .expect("operations JS utf8");
        assert!(ops.contains("不接收固件文件，也不执行安装"));
        for forbidden in ["/api/v2/sysupgrade", "application/octet-stream", "firmware-file"] {
            assert!(!ops.contains(forbidden), "packaged operations must not expose firmware intake: {forbidden}");
        }
        let upgrade = String::from_utf8(gunzip(UPGRADE_HTML.bytes).expect("gunzip upgrade.html"))
            .expect("upgrade HTML utf8");
        assert!(upgrade.contains("/rescue"));
        assert!(!upgrade.contains("<input") && !upgrade.contains("/transport.js"));
        // Balanced braces sanity check
        assert_eq!(js.matches('{').count(), js.matches('}').count(), "unbalanced braces in app.js");

        let css_raw = gunzip(APP_CSS.bytes).expect("gunzip app.css");
        let css = std::str::from_utf8(&css_raw).expect("css utf8");
        // Default Bright Luminous Tech Glacier theme + opt-in pearl/mecha/night presets
        assert!(css.contains("#eef4fc"));
        assert!(css.contains("#0c172a"));
        assert!(css.contains("body[data-theme=\"glacier\"]"));
        assert!(css.contains("body[data-theme=\"pearl\"]"));
        assert!(css.contains("body[data-theme=\"mecha\"]"));
        assert!(css.contains("body[data-theme=\"night\"]"));
        assert!(css.contains("#070b14"));
        assert!(css.contains("#0d1424"));
        assert!(css.contains("tabular-nums"));
        assert_eq!(css.matches('{').count(), css.matches('}').count(), "unbalanced braces in app.css");

        let svg_raw = gunzip(ICON_SVG.bytes).expect("gunzip icon.svg");
        let svg = std::str::from_utf8(&svg_raw).expect("svg utf8");
        assert!(svg.trim_start().starts_with("<svg"));
        assert!(svg.trim_end().ends_with("</svg>"));

        let sw_raw = gunzip(SW_JS.bytes).expect("gunzip sw.js");
        let sw = std::str::from_utf8(&sw_raw).expect("sw utf8");
        assert!(sw.contains("self.addEventListener('fetch'"));
        assert!(sw.contains("'/api'"));
    }

    #[test]
    fn cli_info_verify_and_json_output() {
        assert!(verify_embedded_assets().is_ok());

        let json_out = format_info_json();
        validate_json(&json_out).expect("CLI info --json must emit strict valid JSON");

        assert_eq!(run_cli(&["zwrt-cockpit".into(), "info".into()]), 0);
        assert_eq!(run_cli(&["info".into(), "--json".into()]), 0);
        assert_eq!(run_cli(&["zwrt-cockpit".into(), "verify".into()]), 0);
        assert_eq!(run_cli(&["verify".into(), "--json".into()]), 0);
        assert_eq!(run_cli(&["--help".into()]), 0);
        assert_eq!(run_cli(&["unknown-cmd".into()]), 2);
    }

    #[test]
    fn etags_are_unique_and_total_gzip_matches_sum() {
        let mut seen = std::collections::HashSet::new();
        let mut sum = 0usize;
        for e in all_assets() {
            assert!(
                seen.insert(e.asset.etag),
                "duplicate ETag detected on {}",
                e.route
            );
            sum += e.asset.bytes.len();
        }
        assert_eq!(sum, total_gzip_bytes());
        assert_eq!(seen.len(), 23);
    }

    #[test]
    fn gunzip_rejects_corrupted_crc_and_bad_magic() {
        assert!(gunzip(&[0x00, 0x01, 0x02]).is_err());
        let mut tampered = MANIFEST_JSON.bytes.to_vec();
        let len = tampered.len();
        tampered[len - 6] ^= 0xff; // flip CRC32 byte
        assert!(gunzip(&tampered).is_err());
    }

    #[test]
    fn wifi_24g_bandwidth_guardrail_forbids_80_and_160_mhz() {
        let html_raw = gunzip(DIAGNOSTICS_HTML.bytes).expect("gunzip diagnostics.html");
        let html = std::str::from_utf8(&html_raw).expect("html utf8");
        let start = html.find("id=\"w24-bw\"").expect("w24-bw select exists");
        let end = html[start..].find("</select>").expect("w24-bw closes");
        let select_block = &html[start..start + end];
        assert!(select_block.contains("value=\"20\""));
        assert!(select_block.contains("value=\"40\""));
        assert!(!select_block.contains("value=\"80\""));
        assert!(!select_block.contains("value=\"160\""));
    }

    #[test]
    fn backend_compatibility_read_contract_alignment() {
        let js_raw = gunzip(APP_JS.bytes).expect("gunzip app.js");
        let js = std::str::from_utf8(&js_raw).expect("js utf8");
        for required in [
            "setBoardIdentity",
            "raw.board_identity",
            "zte,g100s-17n3",
            "zte,g100p-17n3-256m",
            "zte,g100p-17n6",
            "uptime_s",
            "boot_timing.total_boot_ms",
            "softirq_pct",
            "memory.used_kb",
            "memory.total_kb",
            "memory.zram_mem_used_kb",
            "memory.zram_swap_used_kb",
            "npu?.conntrack_complete",
            "npu?.conntrack_total",
            "npu?.conntrack_hw",
            "npu.tcp_ofo_delta",
            "pon.optical.rx_dbm",
            "pon.optical.tx_dbm",
            "pon.optical.temp_c",
            "pon.optical.bias_ma",
            "pon.optical.vcc_v",
            "ts_sec",
            "e.summary",
            "laser_safety.laser_currently_enabled",
        ] {
            assert!(
                js.contains(required),
                "app.js missing backend contract token: {required}"
            );
        }
        // The legacy panel cannot infer flows or collisions from ZCAM occupancy.
        // The separate React observations UI still decodes the typed slot receipt.
        for unsupported in ["npu.hw_flows", "npu.zcam_used", "npu.zcam_error"] {
            assert!(!js.contains(unsupported), "legacy panel consumed {unsupported}");
        }
        assert!(js.contains("t.ppuFlows = null;") && js.contains("t.ppuCollisions = null;"));
        assert!(js.contains("t.ppuFlows === null ? '未知'"));
        assert!(js.contains("t.ppuCollisions === null ? '未知'"));
        let observations_model = include_str!("../web/react-home/diagnostics.ts");
        assert!(observations_model.contains("npu.zcam_receipt"));
        assert!(js.contains("const LEGACY_READ_ROUTES"));
        assert!(!js.contains("method: 'POST'"));
        assert!(!js.contains("startTxBanner"));
        assert!(!js.contains("?token="));
        assert!(js.contains("new EventSource('/api/v2/stream')"));
    }

    #[test]
    fn bright_glacier_bookmarks_remain_read_only() {
        let html_raw = gunzip(DIAGNOSTICS_HTML.bytes).expect("gunzip diagnostics.html");
        let html = std::str::from_utf8(&html_raw).expect("html utf8");

        // 1. Glacier Bright Luminous Tech default + 4-preset switcher + Cmd+K modal
        assert!(html.contains("<body data-theme=\"glacier\">"));
        for required in [
            "id=\"theme-switcher\"",
            "data-set-theme=\"glacier\"",
            "data-set-theme=\"pearl\"",
            "data-set-theme=\"mecha\"",
            "data-set-theme=\"night\"",
            "冰川蓝",
            "珠光白",
            "机甲紫",
            "暗夜",
            "id=\"btn-cmdk\"",
            "id=\"modal-cmdk\"",
            "id=\"cmdk-input\"",
            "id=\"cmdk-list\"",
        ] {
            assert!(html.contains(required), "index.html missing theme/Cmd+K element: {required}");
        }

        // 2. No hardcoded fake demo numbers baked into static HTML
        for forbidden in ["1.84 Gbps", "-18.4 dBm", "162.4 kpps", "18 Active", "116 / 384M"] {
            assert!(
                !html.contains(forbidden),
                "index.html must not hardcode fake demo value: {forbidden}"
            );
        }

        // 3. Full PPPoE / Multi-WAN form for wan0 & wan1
        for required in [
            "id=\"wan0-device\"",
            "id=\"wan0-proto\"",
            "id=\"wan0-vlan\"",
            "id=\"wan0-user\"",
            "id=\"wan0-pass\"",
            "id=\"wan0-pass-eye\"",
            "id=\"wan0-ip\"",
            "id=\"wan0-mask\"",
            "id=\"wan0-gw\"",
            "id=\"wan1-device\"",
            "id=\"wan1-proto\"",
            "id=\"wan1-vlan\"",
            "id=\"wan1-user\"",
            "id=\"wan1-pass\"",
            "id=\"wan1-pass-eye\"",
            "id=\"wan1-ip\"",
            "id=\"wan1-mask\"",
            "id=\"wan1-gw\"",
            "id=\"btn-wan-dial-save\"",
            "拨号配置只能在正式授权入口提交",
        ] {
            assert!(html.contains(required), "index.html missing PPPoE/WAN form control: {required}");
        }

        assert!(html.contains(r#"id="legacy-panels" hidden"#));
        assert!(html.contains(r#"id="btn-wan-dial-save" type="button" disabled"#));
        // 4. Snapshot expiry, no credentials in the stream URL and no configuration dispatch.
        let js_raw = gunzip(APP_JS.bytes).expect("gunzip app.js");
        let js = std::str::from_utf8(&js_raw).expect("js utf8");
        for required in [
            "localStorage.getItem('zwrt_theme')",
            "state.live = true",
            "enterLiveMode()",
            "invalidateLegacySnapshot",
            "if (epoch !== backendEpoch || state.token || sse) return",
            "LEGACY_SNAPSHOT_MAX_AGE",
            "PD0 懒池待机 · 已省 5 MiB",
            "bpool_state",
            "ArrowDown",
            "ArrowUp",
        ] {
            assert!(js.contains(required), "app.js missing required live/UI logic: {required}");
        }
    }
}
