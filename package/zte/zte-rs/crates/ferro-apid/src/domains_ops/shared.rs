// SPDX-License-Identifier: GPL-2.0-only
//! Shared helpers, UCI runners, input validators, detached command spawning,
//! and test utilities for `domains_ops` submodules.

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use ferro_common::atomic_io;
use ferro_common::tx::ReloadHook;

use crate::domains_net::{parse_uci_file, UciSection};
use crate::http::HttpRequest;
use crate::infra::tx::{apply_sync_bundle, TxBundle, TxError, TxFileChange};
use crate::snapshot::resolve_in_sysroot;

pub(super) use crate::infra::json::{extract_json_bool_flex, extract_json_u64_flex};
pub(super) use crate::infra::sys::{
    is_live_openwrt_sysroot, is_valid_mac_colon as is_valid_mac, read_sys_str,
    run_uci as run_uci_cmd, spawn_detached_shell_cmd,
};

#[cfg(test)]
use std::collections::BTreeMap;
#[cfg(test)]
use crate::http::HttpResponse;

static TASK_SEQ: AtomicU64 = AtomicU64::new(1);

pub(super) fn next_task_id(prefix: &str) -> String {
    let n = TASK_SEQ.fetch_add(1, Ordering::Relaxed);
    format!("{prefix}-{n:06x}")
}

// ----------------------------------------------------------------------------
// Live OpenWrt UCI & Service Execution Helpers (strictly gated off in tests & sysroot mode)
// ----------------------------------------------------------------------------

/// Live-hardware gate for handlers whose signature receives `tx_state_dir` rather than `sysroot`.
pub(super) fn is_live_openwrt_for_tx(tx_state_dir: &Path) -> bool {
    !cfg!(test)
        && crate::live_hw::is_live_openwrt(tx_state_dir)
        && Path::new("/etc/config").is_dir()
}

/// Resolved execution target for handlers taking `tx_state_dir` instead of `sysroot`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum TxTarget {
    /// Live OpenWrt router hardware (`/`).
    Live,
    /// Isolated sysroot with real `/etc/config/*` UCI files (either `<root>/run/zwrt/tx`
    /// from `ApidServer` or a direct sysroot directory containing `etc/config/`).
    Sysroot(PathBuf),
    /// Legacy offline state-only directory (no `etc/config/` associated with `tx_state_dir`).
    OfflineTsv,
}

impl TxTarget {
    pub(crate) fn is_live(&self) -> bool {
        matches!(self, Self::Live)
    }

    pub(crate) fn sysroot_opt(&self) -> Option<&Path> {
        match self {
            Self::Live | Self::OfflineTsv => None,
            Self::Sysroot(p) => Some(p.as_path()),
        }
    }

    pub(crate) fn is_uci_backed(&self) -> bool {
        !matches!(self, Self::OfflineTsv)
    }
}

/// Resolve whether a `tx_state_dir`-based handler should execute against live OpenWrt,
/// an isolated `sysroot` UCI tree (via `infra::tx`), or legacy offline TSV staging.
pub(crate) fn resolve_tx_target(tx_state_dir: &Path) -> TxTarget {
    if is_live_openwrt_for_tx(tx_state_dir) {
        return TxTarget::Live;
    }
    if tx_state_dir.ends_with(Path::new("run/zwrt/tx")) {
        if let Some(root) = tx_state_dir
            .parent()
            .and_then(Path::parent)
            .and_then(Path::parent)
        {
            if root != Path::new("/") {
                return TxTarget::Sysroot(root.to_path_buf());
            }
        }
    }
    if tx_state_dir.join("etc/config").is_dir() {
        return TxTarget::Sysroot(tx_state_dir.to_path_buf());
    }
    TxTarget::OfflineTsv
}

/// Execute a list of OpenWrt init/reload commands sequentially with a 10s cap per step,
/// skipping missing init scripts and surfacing non-zero exit codes / stderr.
pub(crate) fn run_reload_cmds_live(reloads: &[(&str, &[&str])]) -> Result<(), String> {
    for (prog, args) in reloads {
        if !Path::new(prog).exists() {
            continue;
        }
        let (code, _stdout, stderr) = crate::live_hw::run_cmd_capture_timeout(prog, args, 10_000)?;
        if code != 0 {
            let err = stderr.trim();
            return Err(if err.is_empty() {
                format!("{prog} {} exited {code}", args.join(" "))
            } else {
                format!("{prog} {} exited {code}: {err}", args.join(" "))
            });
        }
    }
    Ok(())
}

/// Pre-reload live `dnsmasq --test` syntax verification (skipped on non-live hosts or if binary absent).
pub(crate) fn run_dnsmasq_test_live() -> Result<(), String> {
    let bin = "/usr/sbin/dnsmasq";
    if !Path::new(bin).exists() {
        return Ok(());
    }
    let (code, _stdout, stderr) = crate::live_hw::run_cmd_capture_timeout(bin, &["--test"], 5_000)?;
    if code != 0 {
        let err = stderr.trim();
        return Err(if err.is_empty() {
            format!("dnsmasq --test exited {code}")
        } else {
            format!("dnsmasq --test failed: {err}")
        });
    }
    Ok(())
}

/// Extract bare hostname/IP (without port) from request `Host`/`X-Forwarded-Host`, falling back
/// to `/etc/config/network` `lan.ipaddr` or `"192.168.10.1"`.
pub(crate) fn extract_redirect_host(req: &HttpRequest, sysroot: Option<&Path>) -> String {
    if let Some(raw) = req.effective_host().map(str::trim).filter(|s| !s.is_empty()) {
        if raw.starts_with('[') {
            if let Some(end) = raw.find(']') {
                return raw[..=end].to_string();
            }
        } else if let Some((h, port)) = raw.rsplit_once(':') {
            if !h.is_empty() && !h.contains(':') && port.bytes().all(|b| b.is_ascii_digit()) {
                return h.to_string();
            }
        }
        return raw.to_string();
    }
    let net = parse_uci_file(&resolve_in_sysroot(sysroot, "/etc/config/network"));
    if let Some(ip) = net
        .iter()
        .find(|s| s.stype == "interface" && s.name == "lan")
        .and_then(|s| s.opt("ipaddr"))
        .map(|s| s.split('/').next().unwrap_or(s).trim())
        .filter(|s| !s.is_empty())
    {
        return ip.to_string();
    }
    "192.168.10.1".to_string()
}

/// Build `http(s)://<new_ip>[:port]/` preserving active scheme (and non-default port if present).
pub(crate) fn build_lan_redirect_url(req: &HttpRequest, new_ip: &str) -> String {
    let scheme = if req.is_forwarded_https() {
        "https"
    } else {
        "http"
    };
    let custom_port = req.effective_host().and_then(|raw| {
        let trimmed = raw.trim();
        let port_str = if trimmed.starts_with('[') {
            trimmed.rsplit_once("]:").map(|(_, p)| p)
        } else if trimmed.matches(':').count() == 1 {
            trimmed.rsplit_once(':').map(|(_, p)| p)
        } else {
            None
        }?;
        let port: u16 = port_str.parse().ok()?;
        let is_default = (scheme == "http" && port == 80) || (scheme == "https" && port == 443);
        (!is_default).then_some(port)
    });
    match custom_port {
        Some(p) => format!("{scheme}://{new_ip}:{p}/"),
        None => format!("{scheme}://{new_ip}/"),
    }
}

/// Class B atomic UCI persistence backed by [`crate::infra::tx::apply_sync_bundle`]:
/// validates strictly in-memory, writes atomically (preserving mode or using `mode`), clears
/// stale `/tmp/.uci/<pkg>` deltas, drops `FERRO_NET_TX_LOCK` before reloading, and immediately
/// restores the exact pre-edit bytes + mode + re-runs reload hooks on any write or reload failure.
/// NEVER creates `/tmp/ferro-net-tx` or activates the 90s confirm banner.
#[allow(clippy::too_many_arguments)]
pub(crate) fn apply_uci_sync<V>(
    sysroot: Option<&Path>,
    domain: &str,
    pkg: &str,
    rendered_uci: String,
    mode: u32,
    hooks: Vec<ReloadHook>,
    reloads: &[(&str, &[&str])],
    validator: V,
) -> Result<(), TxError>
where
    V: FnOnce(&[TxFileChange]) -> Result<(), TxError>,
{
    let mut bundle = TxBundle::new(domain).with_file(TxFileChange::uci(
        pkg,
        format!("/etc/config/{pkg}"),
        rendered_uci,
        mode,
    ));
    for h in hooks {
        bundle = bundle.with_hook(h);
    }
    let live = is_live_openwrt_sysroot(sysroot);
    apply_sync_bundle(sysroot, &bundle, validator, || {
        if live {
            run_reload_cmds_live(reloads)
        } else {
            Ok(())
        }
    })
}

fn sanitize_uci_val(raw: &str) -> Result<String, &'static str> {
    let s = raw.trim();
    if s.len() > 256 || s.bytes().any(|b| b < 0x20 || b == 0x7f) {
        return Err("invalid control character or excessive length in UCI value");
    }
    Ok(s.to_string())
}

pub(super) fn is_valid_uci_ident(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 64
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
}

pub(super) fn is_valid_zone_policy(s: &str) -> bool {
    matches!(s, "ACCEPT" | "REJECT" | "DROP")
}

pub(super) fn is_valid_host_or_ip(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 253
        && !s.starts_with('-')
        && s.bytes().all(|b| {
            b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_' | b':' | b'/')
        })
}

pub(super) fn cidr_prefix_to_netmask(prefix: u32) -> Option<String> {
    if prefix > 32 {
        return None;
    }
    let mask: u32 = if prefix == 0 {
        0
    } else {
        (!0u32).checked_shl(32 - prefix).unwrap_or(0)
    };
    Some(format!(
        "{}.{}.{}.{}",
        (mask >> 24) & 0xff,
        (mask >> 16) & 0xff,
        (mask >> 8) & 0xff,
        mask & 0xff
    ))
}

/// Extract a JSON array of strings (`"servers":["223.5.5.5","119.29.29.29"]`) or comma-separated string.
/// Preserves `None` when the key is explicitly `null` so callers (e.g. DNS `servers`) never clear config.
pub(super) fn extract_json_string_list(body: &str, key: &str) -> Option<Vec<String>> {
    if crate::infra::json::extract_json_value_raw(body, key)? == "null" {
        return None;
    }
    crate::infra::json::extract_json_string_array(body, key)
}

/// Locate a real UCI section selector (`<pkg>.<name>` for named sections, or
/// `<pkg>.@<stype>[<0-based-idx>]` for anonymous sections) inside `/etc/config/<pkg>`.
pub(super) fn find_live_uci_section_ref<F>(pkg: &str, stype: &str, predicate: F) -> Option<String>
where
    F: Fn(&UciSection) -> bool,
{
    let path = Path::new("/etc/config").join(pkg);
    let sections = parse_uci_file(&path);
    let mut type_idx: usize = 0;
    for sec in &sections {
        if sec.stype != stype {
            continue;
        }
        if predicate(sec) {
            if !sec.name.is_empty() && !sec.name.starts_with('@') {
                return Some(format!("{pkg}.{}", sec.name));
            }
            return Some(format!("{pkg}.@{stype}[{type_idx}]"));
        }
        type_idx += 1;
    }
    None
}

pub(super) fn uci_set(key: &str, val: &str) -> Result<(), String> {
    let clean = sanitize_uci_val(val)?;
    let arg = format!("{key}={clean}");
    run_uci_cmd(&["set", &arg]).map(|_| ())
}

#[allow(dead_code)]
pub(crate) fn uci_revert_quiet(pkg: &str) {
    let _ = crate::infra::sys::run_uci_quiet(&["revert", pkg]);
}

/// Commit a staged UCI package and run each reload command sequentially with a 10s wall-clock cap.
///
/// Fixes `#1318` §1.5 (broken post-commit no-op `uci revert`): snapshots `/etc/config/<pkg>`
/// bytes + Unix mode BEFORE committing, clears any stale `/tmp/.uci/<pkg>` deltas after write,
/// and if commit or any reload step fails, atomically restores the exact pre-edit file bytes +
/// mode (or removes a newly created file) and re-invokes `reloads`.
#[allow(dead_code)]
pub(crate) fn uci_commit_and_reload(pkg: &str, reloads: &[(&str, &[&str])]) -> Result<(), String> {
    let cfg_path = PathBuf::from(format!("/etc/config/{pkg}"));
    let existed = cfg_path.exists();
    let orig_bytes = if existed {
        Some(
            fs::read(&cfg_path)
                .map_err(|e| format!("failed snapshotting /etc/config/{pkg}: {e}"))?,
        )
    } else {
        None
    };
    let orig_mode = if existed {
        atomic_io::file_mode(&cfg_path)
            .map(|m| m & 0o777)
            .filter(|&m| m != 0)
            .unwrap_or(0o600)
    } else {
        0o600
    };

    if let Err(e) = run_uci_cmd(&["commit", pkg]) {
        uci_revert_quiet(pkg);
        if let Some(ref bytes) = orig_bytes {
            let _ = atomic_io::write_atomic(&cfg_path, bytes, orig_mode);
        } else if !existed {
            let _ = fs::remove_file(&cfg_path);
        }
        return Err(e);
    }
    // Never leave stale /tmp/.uci/<pkg> deltas behind.
    uci_revert_quiet(pkg);
    crate::live_hw::invalidate_live_caches_for_pkg(pkg);

    if let Err(reload_err) = run_reload_cmds_live(reloads) {
        if let Some(ref bytes) = orig_bytes {
            let _ = atomic_io::write_atomic(&cfg_path, bytes, orig_mode);
        } else if !existed {
            let _ = fs::remove_file(&cfg_path);
        }
        uci_revert_quiet(pkg);
        crate::live_hw::invalidate_live_caches_for_pkg(pkg);
        let _ = run_reload_cmds_live(reloads);
        return Err(format!(
            "UCI package '{pkg}' reload failed (restored original config): {reload_err}"
        ));
    }
    Ok(())
}

pub(super) fn is_safe_uci_value(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 128
        && !s.bytes().any(|b| {
            b < 0x20 || b == 0x7f || matches!(b, b'\'' | b'"' | b'`' | b'$' | b';' | b'|' | b'&')
        })
}

pub(super) fn read_ttyd_uci_enabled(sysroot: Option<&Path>) -> Option<bool> {
    let ttyd_uci = parse_uci_file(&resolve_in_sysroot(sysroot, "/etc/config/ttyd"));
    let sec = ttyd_uci.iter().find(|s| s.stype == "ttyd")?;
    if sec.opt("enable").is_some() {
        Some(sec.opt_bool("enable", true))
    } else if sec.opt("enabled").is_some() {
        Some(sec.opt_bool("enabled", true))
    } else {
        // OpenWrt ttyd.init: `config_get_bool enable "$1" enable 1`
        Some(true)
    }
}

#[cfg(test)]
pub(super) fn tmp_dir(tag: &str) -> PathBuf {
    let p = PathBuf::from(format!("/tmp/fa4_ops_{}_{}", std::process::id(), tag));
    let _ = fs::remove_dir_all(&p);
    fs::create_dir_all(&p).unwrap();
    p
}

#[cfg(test)]
pub(super) fn make_post(path: &str, body: &str) -> HttpRequest {
    HttpRequest {
        method: "POST".to_string(),
        target: path.to_string(),
        path: path.to_string(),
        query: String::new(),
        headers: BTreeMap::new(),
        body: body.as_bytes().to_vec(),
    }
}

#[cfg(test)]
pub(super) fn resp_body(r: &HttpResponse) -> String {
    String::from_utf8_lossy(&r.body).into_owned()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn helpers_validate_inputs_parse_string_lists_and_convert_cidr() {
        assert_eq!(
            extract_json_string_list(r#"{"servers":["223.5.5.5","119.29.29.29"]}"#, "servers"),
            Some(vec!["223.5.5.5".to_string(), "119.29.29.29".to_string()])
        );
        assert_eq!(
            extract_json_string_list(r#"{"servers":"223.5.5.5, 1.1.1.1"}"#, "servers"),
            Some(vec!["223.5.5.5".to_string(), "1.1.1.1".to_string()])
        );
        assert_eq!(extract_json_string_list(r#"{"servers":null}"#, "servers"), None);
        assert_eq!(
            extract_json_string_list(r#"{"servers":[]}"#, "servers"),
            Some(vec![])
        );
        assert_eq!(cidr_prefix_to_netmask(24).as_deref(), Some("255.255.255.0"));
        assert_eq!(cidr_prefix_to_netmask(16).as_deref(), Some("255.255.0.0"));
        assert_eq!(cidr_prefix_to_netmask(32).as_deref(), Some("255.255.255.255"));
        assert_eq!(cidr_prefix_to_netmask(33), None);

        assert!(is_valid_mac("AA:bb:cc:11:22:33"));
        assert!(!is_valid_mac("AA:bb:cc:11:22"));
        assert!(!is_valid_mac("zz:bb:cc:11:22:33"));
        assert!(is_valid_host_or_ip("223.5.5.5"));
        assert!(is_valid_host_or_ip("nas.home.lan"));
        assert!(!is_valid_host_or_ip("-c 1 127.0.0.1"));
        assert!(!is_valid_host_or_ip("127.0.0.1;rm -rf /"));
    }

    #[test]
    fn run_cmd_capture_timeout_strips_ld_preload_from_child_env() {
        let (code, stdout, _) = crate::live_hw::run_cmd_capture_timeout(
            "sh",
            &["-c", "printf '%s' \"${LD_PRELOAD:-UNSET}\""],
            2000,
        )
        .expect("sh should run");
        assert_eq!(code, 0);
        assert_eq!(stdout, "UNSET");
    }

    #[test]
    fn apply_uci_sync_restores_exact_bytes_and_mode_on_reload_failure_without_tx_banner() {
        use std::os::unix::fs::PermissionsExt;

        let dir = tmp_dir("apply_uci_sync_rb");
        let etc = dir.join("etc/config");
        fs::create_dir_all(&etc).unwrap();
        let cfg = etc.join("ddns");
        let orig = "config service 'home'\n\toption enabled '0'\n";
        fs::write(&cfg, orig).unwrap();
        fs::set_permissions(&cfg, fs::Permissions::from_mode(0o600)).unwrap();

        let bundle = TxBundle::new("ddns").with_file(TxFileChange::uci(
            "ddns",
            "/etc/config/ddns",
            "config service 'home'\n\toption enabled '1'\n",
            0o600,
        ));
        let err = apply_sync_bundle(
            Some(&dir),
            &bundle,
            |_| Ok(()),
            || Err("simulated init.d reload failure".to_string()),
        )
        .unwrap_err();
        assert_eq!(err.status, 500);
        assert_eq!(fs::read_to_string(&cfg).unwrap(), orig);
        assert_eq!(fs::metadata(&cfg).unwrap().permissions().mode() & 0o777, 0o600);
        assert!(!dir.join("tmp/ferro-net-tx").exists());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn resolve_tx_target_distinguishes_sysroot_vs_offline_tsv() {
        let dir = tmp_dir("tx_target");
        let tsv_only = dir.join("state");
        fs::create_dir_all(&tsv_only).unwrap();
        assert_eq!(resolve_tx_target(&tsv_only), TxTarget::OfflineTsv);

        let sysroot = dir.join("sys");
        let run_tx = sysroot.join("run/zwrt/tx");
        fs::create_dir_all(sysroot.join("etc/config")).unwrap();
        fs::create_dir_all(&run_tx).unwrap();
        assert_eq!(resolve_tx_target(&run_tx), TxTarget::Sysroot(sysroot.clone()));
        assert_eq!(resolve_tx_target(&sysroot), TxTarget::Sysroot(sysroot));

        let _ = fs::remove_dir_all(&dir);
    }
}
