// SPDX-License-Identifier: GPL-2.0-only
//! Manifest loader and backward-compatible legacy synthesis for `ferro-pkg-restore`.

use std::collections::HashSet;
use std::fs;
use std::path::Path;

use ferro_common::json;
use ferro_common::manifest::{
    is_valid_pkg_name, GeoAssetEntry, PkgRestoreManifest, RawBinaryEntry, RestoreSource,
    PKG_RESTORE_MANIFEST_REL_PATH, PKG_RESTORE_MANIFEST_SCHEMA,
};

use crate::state::{
    now_unix_secs, resolve_sysroot, LEGACY_DISABLED_SERVICES_REL_PATH, LEGACY_DONE_REL_PATH,
    LEGACY_INSTALLED_REL_PATH, LEGACY_SKIPPED_REL_PATH, LEGACY_WORLD_REL_PATH,
};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LoadedManifest {
    pub manifest: PkgRestoreManifest,
    pub rejected_tokens: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ManifestDiscovery {
    Ready(LoadedManifest),
    LegacyDone,
    None,
}

/// Strictly validate a single package line from legacy text files.
/// Returns:
/// - `Ok(None)` for blank lines or `#` comments
/// - `Ok(Some(pkg))` for a valid package name passing `is_valid_pkg_name`
/// - `Err(bad_token)` for rejected/malicious tokens (`--allow-untrusted`, `*`, `../`, `!neg`, `@tag`, etc.)
pub fn sanitize_pkg_line(raw_line: &str) -> Result<Option<String>, String> {
    let trimmed = raw_line.trim();
    if trimmed.is_empty() || trimmed.starts_with('#') {
        return Ok(None);
    }
    if trimmed.starts_with('!')
        || trimmed.contains('@')
        || trimmed.contains('*')
        || trimmed.contains('?')
        || trimmed.contains('/')
        || trimmed.contains('\\')
        || trimmed.chars().any(char::is_whitespace)
        || !is_valid_pkg_name(trimmed)
    {
        return Err(trimmed.to_string());
    }
    Ok(Some(trimmed.to_string()))
}

/// Load `<sysroot>/etc/backup/pkg-restore-manifest.json` if present, otherwise synthesize
/// a v1 manifest from legacy `user_world_packages.txt` / `installed_packages.txt`,
/// `upgrade-preserved-skipped.txt`, and `/etc/ferro/{proxy,app}-*.json`.
pub fn load_or_synthesize_manifest(sysroot: &Path) -> Result<ManifestDiscovery, String> {
    let manifest_path = resolve_sysroot(sysroot, PKG_RESTORE_MANIFEST_REL_PATH);
    if manifest_path.is_file() {
        let raw = fs::read_to_string(&manifest_path)
            .map_err(|e| format!("read {}: {e}", manifest_path.display()))?;
        let mut manifest = PkgRestoreManifest::parse(&raw)?;
        manifest.apk_world = dedup_preserve_order(manifest.apk_world);
        manifest.disabled_services = dedup_preserve_order(manifest.disabled_services);
        return Ok(ManifestDiscovery::Ready(LoadedManifest {
            manifest,
            rejected_tokens: Vec::new(),
        }));
    }

    if resolve_sysroot(sysroot, LEGACY_DONE_REL_PATH).is_file() {
        return Ok(ManifestDiscovery::LegacyDone);
    }

    let world_path = resolve_sysroot(sysroot, LEGACY_WORLD_REL_PATH);
    let installed_path = resolve_sysroot(sysroot, LEGACY_INSTALLED_REL_PATH);
    let skipped_path = resolve_sysroot(sysroot, LEGACY_SKIPPED_REL_PATH);

    if !world_path.is_file() && !installed_path.is_file() && !skipped_path.is_file() {
        return Ok(ManifestDiscovery::None);
    }

    let mut apk_world = Vec::new();
    let mut rejected_tokens = Vec::new();

    if world_path.is_file() {
        let raw = fs::read_to_string(&world_path)
            .map_err(|e| format!("read {}: {e}", world_path.display()))?;
        for line in raw.lines() {
            match sanitize_pkg_line(line) {
                Ok(Some(pkg)) => apk_world.push(pkg),
                Ok(None) => {}
                Err(bad) => rejected_tokens.push(bad),
            }
        }
    }

    if apk_world.is_empty() && installed_path.is_file() {
        let raw = fs::read_to_string(&installed_path)
            .map_err(|e| format!("read {}: {e}", installed_path.display()))?;
        for line in raw.lines() {
            let trimmed = line.trim();
            if trimmed.is_empty() || trimmed.starts_with('#') {
                continue;
            }
            let mut parts = line.split('\t');
            let Some(name_raw) = parts.next() else {
                continue;
            };
            let Some(origin) = parts.next() else {
                continue;
            };
            if origin.trim() != "overlay" {
                continue;
            }
            match sanitize_pkg_line(name_raw) {
                Ok(Some(pkg)) => {
                    // Legacy installed_packages.txt fallback excludes transitive lib* soname
                    // packages to avoid polluting /etc/apk/world or hitting ABI bumps.
                    if !pkg.starts_with("lib") {
                        apk_world.push(pkg);
                    }
                }
                Ok(None) => {}
                Err(bad) => rejected_tokens.push(bad),
            }
        }
    }

    let disabled_services = collect_legacy_disabled_services(sysroot);
    let (raw_binaries, geo_assets) = collect_legacy_raw_and_geo(sysroot);

    let manifest = PkgRestoreManifest {
        schema: PKG_RESTORE_MANIFEST_SCHEMA,
        source: RestoreSource::LegacySynthesized,
        created_at: now_unix_secs(),
        from_version: String::new(),
        from_kernel: String::new(),
        from_vermagic: String::new(),
        board: String::new(),
        apk_world: dedup_preserve_order(apk_world),
        disabled_services: dedup_preserve_order(disabled_services),
        custom_apk_keys: Vec::new(),
        raw_binaries,
        geo_assets,
    };

    Ok(ManifestDiscovery::Ready(LoadedManifest {
        manifest,
        rejected_tokens,
    }))
}

fn dedup_preserve_order(items: Vec<String>) -> Vec<String> {
    let mut seen = HashSet::new();
    let mut out = Vec::with_capacity(items.len());
    for item in items {
        if seen.insert(item.clone()) {
            out.push(item);
        }
    }
    out
}

/// Read JSON `"enabled"` flag from `/etc/ferro/<filename>` strictly via `ferro_common::json`.
pub fn read_ferro_json_enabled(path: &Path) -> Option<bool> {
    let raw = fs::read_to_string(path).ok()?;
    let val = json::parse(&raw).ok()?;
    let enabled = val.get("enabled")?;
    match enabled {
        json::JsonValue::Bool(b) => Some(*b),
        json::JsonValue::Uint(n) => Some(*n != 0),
        json::JsonValue::Int(n) => Some(*n != 0),
        json::JsonValue::Str(s) => match s.trim().to_ascii_lowercase().as_str() {
            "1" | "true" | "yes" | "on" => Some(true),
            "0" | "false" | "no" | "off" => Some(false),
            _ => None,
        },
        _ => None,
    }
}

fn collect_legacy_disabled_services(sysroot: &Path) -> Vec<String> {
    let mut disabled = Vec::new();

    // Check /etc/ferro/{proxy,app}-*.json for explicit enabled:false
    let ferro_dir = resolve_sysroot(sysroot, "/etc/ferro");
    if let Ok(entries) = fs::read_dir(&ferro_dir) {
        let mut names: Vec<String> = entries
            .filter_map(|e| e.ok())
            .filter_map(|e| e.file_name().to_str().map(String::from))
            .collect();
        names.sort();
        for fname in names {
            if !fname.ends_with(".json") {
                continue;
            }
            let stem = &fname[..fname.len() - 5];
            let svc = if let Some(s) = stem.strip_prefix("proxy-") {
                if s == "xray-core" {
                    "xray"
                } else {
                    s
                }
            } else if let Some(s) = stem.strip_prefix("app-") {
                s
            } else {
                continue;
            };
            if read_ferro_json_enabled(&ferro_dir.join(&fname)) == Some(false) {
                disabled.push(svc.to_string());
                if stem == "proxy-xray-core" {
                    disabled.push("xray-core".to_string());
                }
            }
        }
    }

    // Read snapshot persisted by ferro-migrate during S10boot before boot:18 deletes 10_disable_services
    let legacy_disabled_snapshot = resolve_sysroot(sysroot, LEGACY_DISABLED_SERVICES_REL_PATH);
    if let Ok(raw) = fs::read_to_string(&legacy_disabled_snapshot) {
        for line in raw.lines() {
            let trimmed = line.trim();
            if trimmed.is_empty() || trimmed.starts_with('#') {
                continue;
            }
            if is_valid_pkg_name(trimmed) {
                disabled.push(trimmed.to_string());
            }
        }
    }

    // Fallback: check /etc/uci-defaults/10_disable_services if still present (tests / direct runs)
    let disable_script = resolve_sysroot(sysroot, "/etc/uci-defaults/10_disable_services");
    if let Ok(raw) = fs::read_to_string(&disable_script) {
        for line in raw.lines() {
            if let Some(svc) = parse_disable_services_line(line) {
                disabled.push(svc);
            }
        }
    }

    disabled
}

fn parse_disable_services_line(line: &str) -> Option<String> {
    let trimmed = line.trim();
    if trimmed.is_empty() || trimmed.starts_with('#') {
        return None;
    }
    let mut parts = trimmed.split_whitespace();
    let raw_cmd = parts.next()?;
    let action = parts.next()?;
    if action.trim_matches(|c| c == '\'' || c == '"') != "disable" {
        return None;
    }
    let unquoted = if let Some(inner) = raw_cmd.strip_prefix('\'').and_then(|s| s.strip_suffix('\''))
    {
        inner.replace("'\\''", "'")
    } else if let Some(inner) = raw_cmd.strip_prefix('"').and_then(|s| s.strip_suffix('"')) {
        inner.to_string()
    } else {
        raw_cmd.trim_matches(|c| c == '\'' || c == '"').to_string()
    };
    let svc = unquoted.strip_prefix("/etc/init.d/")?;
    if !svc.is_empty() && !svc.contains('/') && is_valid_pkg_name(svc) {
        Some(svc.to_string())
    } else {
        None
    }
}

fn collect_legacy_raw_and_geo(sysroot: &Path) -> (Vec<RawBinaryEntry>, Vec<GeoAssetEntry>) {
    let mut raw_binaries = Vec::new();
    let mut geo_assets = Vec::new();
    let mut seen_raw_ids: HashSet<String> = HashSet::new();

    // 1. Parse /etc/backup/upgrade-preserved-skipped.txt
    let skipped_path = resolve_sysroot(sysroot, LEGACY_SKIPPED_REL_PATH);
    if let Ok(raw) = fs::read_to_string(&skipped_path) {
        for line in raw.lines() {
            let trimmed = line.trim();
            if let Some(rest) = trimmed.strip_prefix("Skipping offline preserve for ") {
                let (path_str, reason) = match rest.split_once(':') {
                    Some((p, r)) => (p.trim(), r.trim()),
                    None => (rest.trim(), "skipped"),
                };
                if path_str.is_empty() {
                    continue;
                }
                if let Some((id, json_name)) = raw_binary_id_for_path(path_str) {
                    if seen_raw_ids.insert(id.to_string()) {
                        let enabled = ferro_raw_bin_enabled(sysroot, id, json_name);
                        raw_binaries.push(RawBinaryEntry {
                            id: id.to_string(),
                            path: path_str.to_string(),
                            sha256: None,
                            size: 0,
                            status: "skipped".to_string(),
                            skip_reason: Some(reason.to_string()),
                            init_script: Some(format!("/etc/init.d/{id}")),
                            enabled,
                        });
                    }
                } else {
                    geo_assets.push(GeoAssetEntry {
                        path: path_str.to_string(),
                        sha256: None,
                        size: 0,
                        status: "skipped".to_string(),
                        skip_reason: Some(reason.to_string()),
                    });
                }
            }
        }
    }

    // 2. Discover preserved mihomo / lucky binaries on disk or referenced by /etc/ferro/*.json
    for (id, json_name) in [("mihomo", "proxy-mihomo.json"), ("lucky", "app-lucky.json")] {
        if seen_raw_ids.contains(id) {
            continue;
        }
        let bin_candidates = [format!("/usr/bin/{id}"), format!("/usr/sbin/{id}")];
        let found_bin = bin_candidates
            .iter()
            .find(|p| resolve_sysroot(sysroot, p).is_file())
            .cloned();
        let json_path = resolve_sysroot(sysroot, &format!("/etc/ferro/{json_name}"));
        let init_path = resolve_sysroot(sysroot, &format!("/etc/init.d/{id}"));

        if let Some(bin_abs) = found_bin {
            if json_path.is_file() || init_path.is_file() || has_rc_start_link(sysroot, id) {
                let size = fs::metadata(resolve_sysroot(sysroot, &bin_abs))
                    .map(|m| m.len())
                    .unwrap_or(0);
                let enabled = ferro_raw_bin_enabled(sysroot, id, json_name);
                seen_raw_ids.insert(id.to_string());
                raw_binaries.push(RawBinaryEntry {
                    id: id.to_string(),
                    path: bin_abs,
                    sha256: None,
                    size,
                    status: "preserved".to_string(),
                    skip_reason: None,
                    init_script: Some(format!("/etc/init.d/{id}")),
                    enabled,
                });
            }
        } else if read_ferro_json_enabled(&json_path) == Some(true) {
            seen_raw_ids.insert(id.to_string());
            raw_binaries.push(RawBinaryEntry {
                id: id.to_string(),
                path: format!("/usr/bin/{id}"),
                sha256: None,
                size: 0,
                status: "missing".to_string(),
                skip_reason: Some("enabled in config but binary not present".to_string()),
                init_script: Some(format!("/etc/init.d/{id}")),
                enabled: true,
            });
        }
    }

    (raw_binaries, geo_assets)
}

fn raw_binary_id_for_path(path: &str) -> Option<(&'static str, &'static str)> {
    match path {
        "/usr/bin/mihomo" | "/usr/sbin/mihomo" => Some(("mihomo", "proxy-mihomo.json")),
        "/usr/bin/lucky" | "/usr/sbin/lucky" => Some(("lucky", "app-lucky.json")),
        _ => None,
    }
}

fn ferro_raw_bin_enabled(sysroot: &Path, id: &str, json_name: &str) -> bool {
    let json_path = resolve_sysroot(sysroot, &format!("/etc/ferro/{json_name}"));
    if let Some(enabled) = read_ferro_json_enabled(&json_path) {
        return enabled;
    }
    has_rc_start_link(sysroot, id)
}

fn has_rc_start_link(sysroot: &Path, id: &str) -> bool {
    let rc_dir = resolve_sysroot(sysroot, "/etc/rc.d");
    let Ok(entries) = fs::read_dir(&rc_dir) else {
        return false;
    };
    for entry in entries.flatten() {
        let name = entry.file_name();
        let s = name.to_string_lossy();
        if s.starts_with('S') && s.ends_with(id) {
            let digits = &s[1..s.len() - id.len()];
            if !digits.is_empty() && digits.bytes().all(|b| b.is_ascii_digit()) {
                return true;
            }
        }
    }
    false
}
