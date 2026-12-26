// SPDX-License-Identifier: GPL-2.0-only
//! Zero-fork `/lib/apk/db/installed` parser, ROM key hygiene, feed analysis,
//! and APK stderr error classification.

use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::Path;

use ferro_common::atomic_io;
use ferro_common::manifest::is_valid_pkg_name;

use crate::state::resolve_sysroot;

pub const APK_INSTALLED_REL_PATH: &str = "lib/apk/db/installed";
pub const APK_REPOS_DIR_REL_PATH: &str = "etc/apk/repositories.d";
pub const APK_REPOS_FILE_REL_PATH: &str = "etc/apk/repositories";
pub const APK_KEYS_REL_PATH: &str = "etc/apk/keys";
pub const ROM_APK_KEYS_REL_PATH: &str = "rom/etc/apk/keys";
pub const G100S_KMODS_FEED_REL_PATH: &str = "etc/apk/repositories.d/g100s-kmods.list";
pub const G100S_KMODS_PARKED_REL_PATH: &str = "etc/apk/repositories.d/.g100s-kmods.list.parked";

/// Parsed view of `/lib/apk/db/installed`: installed package names (`P:`),
/// virtual provides (`p:` -> all installed provider package names), declared dependencies (`D:`),
/// and `/etc/init.d/*` scripts per package.
#[derive(Debug, Default, Clone)]
pub struct InstalledApkDb {
    pub packages: HashSet<String>,
    pub provides: HashMap<String, Vec<String>>,
    pub dependencies: HashMap<String, Vec<String>>,
    pub init_scripts: HashMap<String, Vec<String>>,
}

impl InstalledApkDb {
    pub fn load(sysroot: &Path) -> Self {
        let path = resolve_sysroot(sysroot, APK_INSTALLED_REL_PATH);
        match fs::read_to_string(&path) {
            Ok(raw) => Self::parse(&raw),
            Err(_) => Self::default(),
        }
    }

    pub fn parse(raw: &str) -> Self {
        let mut db = Self::default();
        let mut cur_pkg: Option<String> = None;
        let mut cur_dir = String::new();

        for line in raw.lines() {
            let line = line.strip_suffix('\r').unwrap_or(line);
            if line.is_empty() {
                cur_pkg = None;
                cur_dir.clear();
                continue;
            }
            if let Some(pkg) = line.strip_prefix("P:") {
                let name = pkg.trim();
                if !name.is_empty() {
                    db.packages.insert(name.to_string());
                    cur_pkg = Some(name.to_string());
                    cur_dir.clear();
                }
            } else if let Some(prov_line) = line.strip_prefix("p:") {
                if let Some(ref owner) = cur_pkg {
                    for tok in prov_line.split_whitespace() {
                        if tok.starts_with('!') {
                            continue;
                        }
                        let base = strip_apk_constraint(tok);
                        if !base.is_empty() && is_valid_apk_symbol(base) {
                            let list = db.provides.entry(base.to_string()).or_default();
                            if !list.iter().any(|existing| existing == owner) {
                                list.push(owner.clone());
                            }
                        }
                    }
                }
            } else if let Some(dep_line) = line.strip_prefix("D:") {
                if let Some(ref owner) = cur_pkg {
                    let list = db.dependencies.entry(owner.clone()).or_default();
                    for tok in dep_line.split_whitespace() {
                        // Ignore APK conflict constraints such as `!zmeshd<1.1.0-r17`.
                        if tok.starts_with('!') {
                            continue;
                        }
                        let base = strip_apk_constraint(tok);
                        if !base.is_empty()
                            && is_valid_apk_symbol(base)
                            && !list.iter().any(|existing| existing == base)
                        {
                            list.push(base.to_string());
                        }
                    }
                }
            } else if let Some(dir) = line.strip_prefix("F:") {
                cur_dir = dir.trim().trim_matches('/').to_string();
            } else if let Some(file) = line.strip_prefix("R:") {
                if let Some(ref owner) = cur_pkg {
                    let fname = file.trim().trim_start_matches('/');
                    let init_name = if cur_dir == "etc/init.d" && !fname.contains('/') {
                        Some(fname)
                    } else if cur_dir.is_empty() {
                        fname.strip_prefix("etc/init.d/").filter(|s| !s.contains('/'))
                    } else {
                        None
                    };
                    if let Some(svc) = init_name {
                        if !svc.is_empty() && is_valid_pkg_name(svc) {
                            let list = db.init_scripts.entry(owner.clone()).or_default();
                            if !list.iter().any(|existing| existing == svc) {
                                list.push(svc.to_string());
                            }
                        }
                    }
                }
            }
        }
        db
    }

    /// Returns `true` if `pkg` is directly installed (`P:`) or provided (`p:`).
    pub fn is_satisfied(&self, pkg: &str) -> bool {
        self.packages.contains(pkg) || self.provides.get(pkg).is_some_and(|v| !v.is_empty())
    }

    /// Returns a package name satisfying `pkg` (either `pkg` itself, or a transitively
    /// satisfied provider of `p:pkg` when multiple providers exist, falling back to the
    /// first recorded provider).
    pub fn provider_of(&self, pkg: &str) -> Option<&str> {
        if let Some(exact) = self.packages.get(pkg) {
            return Some(exact.as_str());
        }
        let providers = self.provides.get(pkg)?;
        if let Some(healthy) = providers
            .iter()
            .find(|cand| self.is_transitively_satisfied(cand).is_ok())
        {
            return Some(healthy.as_str());
        }
        providers.first().map(String::as_str)
    }

    fn resolve_dep_providers<'a>(&'a self, dep: &str) -> Vec<&'a str> {
        let mut out = Vec::new();
        let mut push_unique = |cand: &'a str| {
            if !out.contains(&cand) {
                out.push(cand);
            }
        };
        if let Some(exact) = self.packages.get(dep) {
            push_unique(exact.as_str());
        }
        if let Some(list) = self.provides.get(dep) {
            for p in list {
                push_unique(p.as_str());
            }
        }
        if let Some((prefix, bare)) = dep.split_once(':') {
            if matches!(prefix, "so" | "cmd" | "pc" | "shlib" | "virtual") && !bare.is_empty() {
                if let Some(exact) = self.packages.get(bare) {
                    push_unique(exact.as_str());
                }
                if let Some(list) = self.provides.get(bare) {
                    for p in list {
                        push_unique(p.as_str());
                    }
                }
            }
        }
        out
    }

    fn check_pkg_transitive<'a>(
        &'a self,
        pkg: &'a str,
        active: &mut HashSet<&'a str>,
        memo: &mut HashMap<&'a str, Result<(), Vec<String>>>,
    ) -> (Result<(), Vec<String>>, bool) {
        if let Some(cached) = memo.get(pkg) {
            return (cached.clone(), false);
        }
        if !active.insert(pkg) {
            // Coinductive cycle back-edge: assume ancestor is satisfied while evaluating cycle.
            return (Ok(()), true);
        }

        let mut missing: Vec<String> = Vec::new();
        let mut missing_seen: HashSet<String> = HashSet::new();
        let mut hit_cycle = false;

        if let Some(deps) = self.dependencies.get(pkg) {
            for dep in deps {
                let (dep_res, dep_cycle) = self.check_symbol_transitive(dep, active, memo);
                if dep_cycle {
                    hit_cycle = true;
                }
                if let Err(dep_missing) = dep_res {
                    for m in dep_missing {
                        if missing_seen.insert(m.clone()) {
                            missing.push(m);
                        }
                    }
                }
            }
        }

        active.remove(pkg);
        let res = if missing.is_empty() {
            Ok(())
        } else {
            Err(missing)
        };
        // Err is unconditionally valid (failed even with optimistic cycle back-edges);
        // Ok is unconditionally valid whenever it did not rely on an active cycle ancestor.
        if res.is_err() || !hit_cycle {
            memo.insert(pkg, res.clone());
        }
        (res, hit_cycle)
    }

    fn check_symbol_transitive<'a>(
        &'a self,
        sym: &str,
        active: &mut HashSet<&'a str>,
        memo: &mut HashMap<&'a str, Result<(), Vec<String>>>,
    ) -> (Result<(), Vec<String>>, bool) {
        let candidates = self.resolve_dep_providers(sym);
        if candidates.is_empty() {
            return (Err(vec![sym.to_string()]), false);
        }

        let mut combined_missing: Vec<String> = Vec::new();
        let mut missing_seen: HashSet<String> = HashSet::new();
        for cand in candidates {
            let (cand_res, cand_cycle) = self.check_pkg_transitive(cand, active, memo);
            if cand_res.is_ok() {
                return (Ok(()), cand_cycle);
            }
            if let Err(errs) = cand_res {
                for m in errs {
                    if missing_seen.insert(m.clone()) {
                        combined_missing.push(m);
                    }
                }
            }
        }
        (Err(combined_missing), false)
    }

    /// Verify that `pkg` and all of its transitive `D:` dependencies are satisfied
    /// by installed packages (`P:`) or virtual provides (`p:`), treating a virtual `p:`
    /// symbol as satisfied whenever **ANY** installed provider of that symbol is
    /// transitively satisfied, with cycle protection.
    pub fn is_transitively_satisfied(&self, pkg: &str) -> Result<(), Vec<String>> {
        let mut active: HashSet<&str> = HashSet::new();
        let mut memo: HashMap<&str, Result<(), Vec<String>>> = HashMap::new();
        self.check_symbol_transitive(pkg, &mut active, &mut memo).0
    }

    pub fn init_scripts_for(&self, pkg: &str) -> &[String] {
        self.init_scripts
            .get(pkg)
            .map(Vec::as_slice)
            .unwrap_or(&[])
    }
}

fn is_valid_apk_symbol(sym: &str) -> bool {
    if is_valid_pkg_name(sym) {
        return true;
    }
    if let Some((ns, rest)) = sym.split_once(':') {
        return !ns.is_empty()
            && ns
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
            && !rest.is_empty()
            && rest.bytes().all(|b| b.is_ascii_graphic());
    }
    sym.starts_with('/') && sym.len() > 1 && sym.bytes().all(|b| b.is_ascii_graphic())
}

fn strip_apk_constraint(tok: &str) -> &str {
    let end = tok
        .find(|c: char| matches!(c, '=' | '~' | '<' | '>' | '@'))
        .unwrap_or(tok.len());
    &tok[..end]
}

/// Ensure every key in `/rom/etc/apk/keys/*` is present and identical in `/etc/apk/keys/*`
/// so stale overlay files from a backup never shadow rotated ROM signing keys.
/// Returns the names of any keys that were restored/unshadowed.
pub fn ensure_rom_apk_keys_unshadowed(sysroot: &Path) -> Result<Vec<String>, String> {
    let rom_keys_dir = resolve_sysroot(sysroot, ROM_APK_KEYS_REL_PATH);
    if !rom_keys_dir.is_dir() {
        return Ok(Vec::new());
    }
    let etc_keys_dir = resolve_sysroot(sysroot, APK_KEYS_REL_PATH);
    let mut restored = Vec::new();

    let mut entries: Vec<_> = fs::read_dir(&rom_keys_dir)
        .map_err(|e| format!("read_dir {}: {e}", rom_keys_dir.display()))?
        .filter_map(|e| e.ok())
        .collect();
    entries.sort_by_key(|e| e.file_name());

    for entry in entries {
        let path = entry.path();
        if !path.is_file() {
            continue;
        }
        let fname = entry.file_name();
        let name_str = fname.to_string_lossy().into_owned();
        if name_str.is_empty() || name_str.contains('/') || name_str.starts_with('.') {
            continue;
        }
        let rom_bytes =
            fs::read(&path).map_err(|e| format!("read ROM key {}: {e}", path.display()))?;
        let target = etc_keys_dir.join(&name_str);

        let needs_restore = match fs::symlink_metadata(&target) {
            Ok(meta) if meta.file_type().is_symlink() => true,
            Ok(_) => match fs::read(&target) {
                Ok(cur) => cur != rom_bytes,
                Err(_) => true,
            },
            Err(_) => true,
        };

        if needs_restore {
            atomic_io::write_atomic(&target, &rom_bytes, 0o644)
                .map_err(|e| format!("restore ROM key {}: {e}", target.display()))?;
            restored.push(name_str);
        }
    }

    Ok(restored)
}

/// Parse active HTTPS (and HTTP fallback) repository hostnames from
/// `/etc/apk/repositories.d/*.list` and `/etc/apk/repositories`.
pub fn parse_repo_hosts(sysroot: &Path) -> Vec<String> {
    let mut https_hosts = Vec::new();
    let mut http_hosts = Vec::new();
    let mut seen = HashSet::new();

    let mut files = Vec::new();
    let repos_dir = resolve_sysroot(sysroot, APK_REPOS_DIR_REL_PATH);
    if let Ok(rd) = fs::read_dir(&repos_dir) {
        let mut list_files: Vec<_> = rd
            .filter_map(|e| e.ok())
            .map(|e| e.path())
            .filter(|p| p.extension().and_then(|s| s.to_str()) == Some("list") && p.is_file())
            .collect();
        list_files.sort();
        files.extend(list_files);
    }
    let main_repos = resolve_sysroot(sysroot, APK_REPOS_FILE_REL_PATH);
    if main_repos.is_file() {
        files.push(main_repos);
    }

    for file in files {
        let Ok(raw) = fs::read_to_string(&file) else {
            continue;
        };
        for line in raw.lines() {
            let trimmed = line.trim();
            if trimmed.is_empty() || trimmed.starts_with('#') {
                continue;
            }
            if let Some((is_https, host)) = extract_url_host(trimmed) {
                if seen.insert(host.clone()) {
                    if is_https {
                        https_hosts.push(host);
                    } else {
                        http_hosts.push(host);
                    }
                }
            }
        }
    }

    https_hosts.extend(http_hosts);
    https_hosts
}

fn extract_url_host(line: &str) -> Option<(bool, String)> {
    let (is_https, rest) = if let Some(r) = line.strip_prefix("https://") {
        (true, r)
    } else if let Some(r) = line.strip_prefix("http://") {
        (false, r)
    } else {
        return None;
    };
    let authority = rest.split(['/', '?', '#', ' ', '\t']).next()?;
    if authority.is_empty() {
        return None;
    }
    // Strip optional userinfo@
    let hostport = authority.rsplit('@').next().unwrap_or(authority);
    let host = if let Some(stripped) = hostport.strip_prefix('[') {
        stripped.split(']').next()?
    } else {
        hostport.split(':').next()?
    };
    if host.is_empty() {
        None
    } else {
        Some((is_https, host.to_ascii_lowercase()))
    }
}

/// Returns `true` if the `g100s-kmods` feed is disabled/commented out (e.g., `local-` builds).
pub fn is_local_kmods_disabled(sysroot: &Path) -> bool {
    let feed_path = resolve_sysroot(sysroot, G100S_KMODS_FEED_REL_PATH);
    if let Ok(raw) = fs::read_to_string(&feed_path) {
        let has_active_url = raw.lines().any(|line| {
            let t = line.trim();
            !t.is_empty() && !t.starts_with('#')
        });
        return !has_active_url;
    }

    for rel in ["etc/openwrt_release", "rom/etc/openwrt_release"] {
        if let Ok(raw) = fs::read_to_string(resolve_sysroot(sysroot, rel)) {
            if raw.lines().any(|l| {
                let t = l.trim();
                t.starts_with("DISTRIB_REVISION='local-")
                    || t.starts_with("DISTRIB_REVISION=\"local-")
            }) {
                return true;
            }
        }
    }
    false
}

/// Returns `true` if `pkg` belongs to the G100S/G100P kernel-matched kmods feed.
pub fn is_kmod_feed_pkg(pkg: &str) -> bool {
    pkg.starts_with("kmod-") || matches!(pkg, "ddnsto" | "prplmesh-helper" | "prplmesh")
}

/// RAII guard (used strictly while holding `FERRO_APK_LOCK_PATH`) that temporarily parks
/// `g100s-kmods.list` when none of the pending packages need the kmods feed, avoiding
/// `apk update` `rc=3` against an unpublished versioned kmods index.
pub struct ScopedKmodsFeedPark {
    active_path: std::path::PathBuf,
    parked_path: std::path::PathBuf,
    parked: bool,
}

impl ScopedKmodsFeedPark {
    pub fn maybe_park(sysroot: &Path, pending_pkgs: &[String]) -> Self {
        let active_path = resolve_sysroot(sysroot, G100S_KMODS_FEED_REL_PATH);
        let parked_path = resolve_sysroot(sysroot, G100S_KMODS_PARKED_REL_PATH);

        // Crash-recovery self-heal if a prior run died mid-transaction.
        if parked_path.exists() && !active_path.exists() {
            let _ = fs::rename(&parked_path, &active_path);
        }

        let needs_kmods = pending_pkgs.iter().any(|p| is_kmod_feed_pkg(p));
        let mut parked = false;
        if !needs_kmods
            && fs::symlink_metadata(&active_path)
                .map(|m| m.file_type().is_file())
                .unwrap_or(false)
            && fs::rename(&active_path, &parked_path).is_ok()
        {
            parked = true;
        }
        Self {
            active_path,
            parked_path,
            parked,
        }
    }
}

impl Drop for ScopedKmodsFeedPark {
    fn drop(&mut self) {
        if self.parked && self.parked_path.exists() && !self.active_path.exists() {
            let _ = fs::rename(&self.parked_path, &self.active_path);
        }
    }
}

/// Remove cached `/tmp/cache/apk/APKINDEX.*.tar.gz` (and `/var/cache/apk/APKINDEX.*.tar.gz`)
/// index archives after package restore converges, reclaiming `~980 KB` of `tmpfs` RAM.
pub fn cleanup_apk_index_cache(sysroot: &Path) -> usize {
    let mut removed = 0usize;
    for rel in ["tmp/cache/apk", "var/cache/apk"] {
        let dir = resolve_sysroot(sysroot, rel);
        let Ok(entries) = fs::read_dir(&dir) else {
            continue;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            let Some(name) = path.file_name().and_then(|s| s.to_str()) else {
                continue;
            };
            if name.starts_with("APKINDEX.")
                && name.ends_with(".tar.gz")
                && fs::remove_file(&path).is_ok()
            {
                removed += 1;
            }
        }
    }
    removed
}

/// Returns `true` if `pkg` is a large proxy core requiring 24 MiB overlay headroom.
pub fn is_proxy_pkg(pkg: &str) -> bool {
    matches!(pkg, "sing-box" | "xray-core" | "xray" | "mihomo")
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ApkErrorClass {
    TlsClockError,
    NoSpace,
    AbiMismatch,
    NotFound,
    Transient,
}

/// Detect TLS certificate validity / wall-clock skew errors in `apk` output.
pub fn is_tls_clock_error(output: &str) -> bool {
    let lower = output.to_ascii_lowercase();
    if lower.contains("certificate is not yet valid")
        || lower.contains("certificate has expired")
        || lower.contains("not yet valid")
        || lower.contains("not valid yet")
        || lower.contains("validity starts in the future")
        || lower.contains("validity has expired")
        || lower.contains("asn_before_date")
        || lower.contains("asn_after_date")
        || lower.contains("bad time")
        || lower.contains("clock skew")
    {
        return true;
    }
    let has_tls = lower.contains("x509")
        || lower.contains("ssl")
        || lower.contains("tls")
        || lower.contains("certificate");
    let has_time = lower.contains("expired")
        || lower.contains("future")
        || lower.contains("clock")
        || lower.contains("notbefore")
        || lower.contains("notafter");
    has_tls && has_time
}

/// Parse `<N> distinct packages available` count from `apk update` output.
pub fn parse_distinct_packages_count(output: &str) -> Option<usize> {
    let lower = output.to_ascii_lowercase();
    let idx = lower.find("distinct packages available")?;
    let prefix = lower[..idx].trim_end();
    let num_tok = prefix
        .rsplit(|c: char| !c.is_ascii_digit())
        .next()
        .filter(|s| !s.is_empty())?;
    num_tok.parse::<usize>().ok()
}

/// Returns `true` if `<sysroot>/var/cache/apk` or `<sysroot>/etc/apk/cache` holds
/// at least one non-empty cached remote repository index (`*.adb` or `APKINDEX*.tar.gz`).
pub fn has_cached_remote_apk_index(sysroot: &Path) -> bool {
    for rel in ["var/cache/apk", "etc/apk/cache"] {
        let dir = resolve_sysroot(sysroot, rel);
        let Ok(entries) = fs::read_dir(&dir) else {
            continue;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            let Some(name) = path.file_name().and_then(|s| s.to_str()) else {
                continue;
            };
            let is_index = name.ends_with(".adb")
                || (name.starts_with("APKINDEX.") && name.ends_with(".tar.gz"));
            if is_index && fs::metadata(&path).is_ok_and(|m| m.is_file() && m.len() > 0) {
                return true;
            }
        }
    }
    false
}

/// Returns `true` when `apk update` loaded at least one remote repository index.
///
/// OpenWrt 25.12 `apk-tools` v3 always prints `<E> errors; <M> distinct packages available`
/// counting locally installed ROM packages even when every remote fetch failed; therefore
/// we require either an `OK:` summary line, a distinct-package count strictly greater than
/// `installed_pkg_count`, or a non-empty cached remote index file on disk.
pub fn apk_update_has_usable_indexes(
    output: &str,
    installed_pkg_count: usize,
    sysroot: &Path,
) -> bool {
    if output
        .lines()
        .any(|line| line.trim_start().to_ascii_lowercase().starts_with("ok:"))
    {
        return true;
    }
    if let Some(count) = parse_distinct_packages_count(output) {
        if count > installed_pkg_count {
            return true;
        }
    }
    has_cached_remote_apk_index(sysroot)
}

/// Returns `true` when `apk` output contains transient network / mirror fetch failure markers.
pub fn has_transient_fetch_error(output: &str) -> bool {
    let lower = output.to_ascii_lowercase();
    lower.contains("temporary error")
        || lower.contains("try again later")
        || lower.contains("could not resolve")
        || lower.contains("name resolution")
        || lower.contains("connection timed out")
        || lower.contains("connection refused")
        || lower.contains("connection reset")
        || lower.contains("network is unreachable")
        || lower.contains("host is unreachable")
        || lower.contains("operation timed out")
        || lower.contains("failed to fetch")
        || lower.contains("http error 5")
        || lower.contains("bad gateway")
        || lower.contains("service unavailable")
        || lower.contains("gateway timeout")
        || lower.contains("i/o error")
}

/// Classify an `apk add` failure into terminal vs transient buckets.
pub fn classify_apk_error(output: &str) -> ApkErrorClass {
    if is_tls_clock_error(output) {
        return ApkErrorClass::TlsClockError;
    }
    let lower = output.to_ascii_lowercase();
    if lower.contains("no space left on device") || lower.contains("enospc") {
        return ApkErrorClass::NoSpace;
    }
    if has_transient_fetch_error(output) {
        return ApkErrorClass::Transient;
    }
    if lower.contains("kernel=")
        || lower.contains("vermagic")
        || (lower.contains("unsatisfiable") && lower.contains("kernel"))
        || (lower.contains("unable to select packages")
            && lower.contains("kernel-")
            && lower.contains("required by"))
    {
        return ApkErrorClass::AbiMismatch;
    }
    if lower.contains("unable to select packages")
        || lower.contains("no such package")
        || lower.contains("unsatisfiable constraints")
    {
        return ApkErrorClass::NotFound;
    }
    ApkErrorClass::Transient
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn virtual_provides_multi_provider_succeeds_when_any_provider_is_healthy() {
        let db = InstalledApkDb::parse(concat!(
            "P:wget-broken\n",
            "p:wget-any=1.0 cmd:wget\n",
            "D:libssl-missing\n\n",
            "P:uclient-fetch\n",
            "p:wget-any=2.0 cmd:wget\n",
            "D:libuclient\n\n",
            "P:libuclient\n\n",
            "P:my-app\n",
            "D:wget-any\n\n",
        ));

        assert_eq!(
            db.provides.get("wget-any").map(Vec::as_slice),
            Some(&["wget-broken".to_string(), "uclient-fetch".to_string()][..])
        );
        // First provider (`wget-broken`) is missing `libssl-missing`, second (`uclient-fetch`)
        // is transitively healthy -> BOTH direct virtual lookup and dependent package pass!
        assert_eq!(db.is_transitively_satisfied("wget-any"), Ok(()));
        assert_eq!(db.is_transitively_satisfied("my-app"), Ok(()));
        assert_eq!(db.provider_of("wget-any"), Some("uclient-fetch"));

        // When ALL providers of a virtual symbol are broken, report missing transitive deps.
        let all_broken = InstalledApkDb::parse(concat!(
            "P:prov-a\n",
            "p:virt-x\n",
            "D:missing-a\n\n",
            "P:prov-b\n",
            "p:virt-x\n",
            "D:missing-b\n\n",
            "P:consumer\n",
            "D:virt-x\n\n",
        ));
        let err = all_broken.is_transitively_satisfied("consumer").unwrap_err();
        assert!(err.contains(&"missing-a".to_string()), "{err:?}");
        assert!(err.contains(&"missing-b".to_string()), "{err:?}");
    }
}
