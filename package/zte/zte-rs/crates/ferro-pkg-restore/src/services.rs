// SPDX-License-Identifier: GPL-2.0-only
//! Immediate `default_postinst` neutralization and topological 4-stage service activation.

use std::collections::HashSet;
use std::fs;
use std::path::Path;

use ferro_common::atomic_io::write_atomic_str;
use ferro_common::manifest::PkgRestoreManifest;
use ferro_common::uci::UciPackage;

use crate::apk::InstalledApkDb;
use crate::manifest::read_ferro_json_enabled;
use crate::readiness::SystemOps;
use crate::state::{bump_reconcile_gen, resolve_sysroot};

/// Patch unguarded `tailscaled ... --cleanup` lines in `/etc/init.d/tailscale` so
/// accidental or repeated `/etc/init.d/tailscale start` invocations NEVER invoke
/// `--cleanup` while `tailscaled` is alive (Issue #50 Problem 2).
///
/// Returns `Some(patched)` when at least one line was updated, or `None` if already
/// guarded / no matching line exists (strictly idempotent).
pub fn harden_tailscale_init_content(raw: &str) -> Option<String> {
    let mut changed = false;
    let mut out = String::with_capacity(raw.len() + 48);

    for seg in raw.split_inclusive('\n') {
        let (line, nl) = match seg.strip_suffix('\n') {
            Some(l) => (l, "\n"),
            None => (seg, ""),
        };
        let trimmed_start = line.trim_start_matches([' ', '\t']);
        let indent_len = line.len() - trimmed_start.len();
        let indent = &line[..indent_len];
        let trimmed = trimmed_start.trim_end_matches([' ', '\t', '\r']);

        let is_tailscaled_cmd = trimmed.starts_with("/usr/sbin/tailscaled ")
            || trimmed.starts_with("/usr/bin/tailscaled ")
            || trimmed.starts_with("tailscaled ");
        let has_cleanup_flag = trimmed
            .split_ascii_whitespace()
            .any(|tok| tok == "--cleanup");
        let already_guarded = trimmed.contains("pidof")
            || trimmed.contains("pgrep")
            || trimmed.contains("||")
            || trimmed.contains("&&");

        if !trimmed.starts_with('#') && is_tailscaled_cmd && has_cleanup_flag && !already_guarded {
            out.push_str(indent);
            out.push_str("pidof tailscaled >/dev/null || ");
            out.push_str(trimmed);
            out.push_str(nl);
            changed = true;
        } else {
            out.push_str(seg);
        }
    }

    changed.then_some(out)
}

/// Idempotently harden `<sysroot>/etc/init.d/tailscale` in place via atomic `0755` write.
/// Returns `Ok(true)` if the script was patched, `Ok(false)` if absent or already hardened.
pub fn harden_tailscale_init_script(sysroot: &Path) -> Result<bool, String> {
    let init_path = resolve_sysroot(sysroot, "/etc/init.d/tailscale");
    if !init_path.is_file() {
        return Ok(false);
    }
    let raw = fs::read_to_string(&init_path)
        .map_err(|e| format!("failed reading {}: {e}", init_path.display()))?;
    let Some(patched) = harden_tailscale_init_content(&raw) else {
        return Ok(false);
    };
    write_atomic_str(&init_path, &patched, 0o755)
        .map_err(|e| format!("failed writing {}: {e}", init_path.display()))?;
    Ok(true)
}

fn proc_entry_is_zombie(pdir: &Path) -> bool {
    if let Ok(stat) = fs::read_to_string(pdir.join("stat")) {
        if let Some(close_paren) = stat.rfind(')') {
            let rest = stat[close_paren + 1..].trim_start();
            if matches!(rest.as_bytes().first(), Some(b'Z' | b'X' | b'x')) {
                return true;
            }
        }
    }
    if let Ok(status) = fs::read_to_string(pdir.join("status")) {
        if status.lines().any(|l| {
            l.starts_with("State:")
                && matches!(
                    l["State:".len()..].trim_start().as_bytes().first(),
                    Some(b'Z' | b'X' | b'x')
                )
        }) {
            return true;
        }
    }
    false
}

/// Check `<sysroot>/proc` for a live (non-zombie) `tailscaled` process.
pub fn is_tailscaled_running(sysroot: &Path) -> bool {
    let proc_dir = resolve_sysroot(sysroot, "/proc");
    let Ok(rd) = fs::read_dir(&proc_dir) else {
        return false;
    };
    for ent in rd.flatten() {
        let fname = ent.file_name();
        let Some(s) = fname.to_str() else {
            continue;
        };
        if !s.bytes().all(|b| b.is_ascii_digit()) {
            continue;
        }
        let pdir = ent.path();
        if proc_entry_is_zombie(&pdir) {
            continue;
        }
        if let Ok(comm) = fs::read_to_string(pdir.join("comm")) {
            if comm.trim() == "tailscaled" {
                return true;
            }
        }
        if let Ok(cmdline) = fs::read(pdir.join("cmdline")) {
            if let Some(argv0) = cmdline.split(|&b| b == 0).next() {
                if let Ok(arg0) = std::str::from_utf8(argv0) {
                    let base = arg0.rsplit('/').next().unwrap_or(arg0);
                    if base == "tailscaled" {
                        return true;
                    }
                }
            }
        }
    }
    false
}

fn is_truthy(val: &str) -> bool {
    matches!(
        val.trim().to_ascii_lowercase().as_str(),
        "1" | "true" | "yes" | "on"
    )
}

fn is_falsy(val: &str) -> bool {
    matches!(
        val.trim().to_ascii_lowercase().as_str(),
        "0" | "false" | "no" | "off"
    )
}

/// Zero-fork UCI check whether `<sysroot>/etc/config/<cfg>` enables `<stype>` (or `main`).
pub fn is_uci_section_enabled(sysroot: &Path, cfg: &str, stype: &str) -> bool {
    let Ok(pkg) = UciPackage::load(sysroot, cfg) else {
        return false;
    };
    if let Some(v) = pkg.get(&format!("@{stype}[0]"), "enabled") {
        return is_truthy(v);
    }
    if let Some(v) = pkg.get("main", "enabled") {
        return is_truthy(v);
    }
    pkg.sections()
        .iter()
        .any(|s| s.get("enabled").is_some_and(is_truthy))
}

/// Zero-fork UCI check whether `<sysroot>/etc/config/<cfg>` explicitly disables the service
/// (has at least one falsy `option enabled` and zero truthy `option enabled`).
pub fn is_uci_explicitly_disabled(sysroot: &Path, cfg: &str) -> bool {
    let Ok(pkg) = UciPackage::load(sysroot, cfg) else {
        return false;
    };
    let mut saw_false = false;
    for sec in pkg.sections() {
        if let Some(v) = sec.get("enabled") {
            if is_truthy(v) {
                return false;
            }
            if is_falsy(v) {
                saw_false = true;
            }
        }
    }
    saw_false
}

/// Extract non-empty DDNSTO token from `/etc/config/ddnsto` via zero-fork UCI AST.
pub fn uci_ddnsto_token(sysroot: &Path) -> Option<String> {
    let pkg = UciPackage::load(sysroot, "ddnsto").ok()?;
    if let Some(tok) = pkg.get("@ddnsto[0]", "token") {
        let t = tok.trim();
        if !t.is_empty() {
            return Some(t.to_string());
        }
    }
    for sec in pkg.sections() {
        if let Some(tok) = sec.get("token") {
            let t = tok.trim();
            if !t.is_empty() {
                return Some(t.to_string());
            }
        }
    }
    None
}

fn ferro_json_enabled_for_service(sysroot: &Path, pkg: &str, svc: &str) -> Option<bool> {
    let mut candidates = vec![
        format!("/etc/ferro/app-{svc}.json"),
        format!("/etc/ferro/proxy-{svc}.json"),
    ];
    if pkg != svc {
        candidates.push(format!("/etc/ferro/app-{pkg}.json"));
        candidates.push(format!("/etc/ferro/proxy-{pkg}.json"));
    }
    if svc == "xray" || pkg == "xray-core" {
        candidates.push("/etc/ferro/proxy-xray-core.json".to_string());
    }
    for rel in candidates {
        let path = resolve_sysroot(sysroot, &rel);
        if path.is_file() {
            if let Some(val) = read_ferro_json_enabled(&path) {
                return Some(val);
            }
        }
    }
    None
}

fn has_ferro_proxy_json(sysroot: &Path, pkg: &str) -> bool {
    let name = match pkg {
        "xray" | "xray-core" => "proxy-xray-core.json",
        "sing-box" => "proxy-sing-box.json",
        "mihomo" => "proxy-mihomo.json",
        _ => return false,
    };
    resolve_sysroot(sysroot, &format!("/etc/ferro/{name}")).is_file()
}

/// Returns `true` if `svc` (from `pkg`) must remain disabled/stopped according to
/// `manifest.disabled_services`, `/etc/ferro/*.json` (`enabled: false/0`), or `/etc/config/<svc>`.
pub fn is_service_explicitly_disabled(
    sysroot: &Path,
    manifest: &PkgRestoreManifest,
    pkg: &str,
    svc: &str,
) -> bool {
    if manifest
        .disabled_services
        .iter()
        .any(|s| s == svc || s == pkg)
    {
        return true;
    }
    if ferro_json_enabled_for_service(sysroot, pkg, svc) == Some(false) {
        return true;
    }
    if is_uci_explicitly_disabled(sysroot, svc) {
        return true;
    }
    if pkg != svc && is_uci_explicitly_disabled(sysroot, pkg) {
        return true;
    }
    false
}

fn default_service_for_pkg(pkg: &str) -> &str {
    match pkg {
        "ddns-scripts" => "ddns",
        "rp-pppoe-server" => "pppoe-server",
        "prplmesh-helper" => "prplmesh",
        "xray-core" => "xray",
        other => other,
    }
}

fn discover_pkg_init_scripts(sysroot: &Path, db: &InstalledApkDb, pkg: &str) -> Vec<String> {
    let mut svcs: Vec<String> = db.init_scripts_for(pkg).to_vec();
    let fallback = default_service_for_pkg(pkg);
    for cand in [fallback, pkg] {
        if !svcs.iter().any(|s| s == cand)
            && resolve_sysroot(sysroot, &format!("/etc/init.d/{cand}")).is_file()
        {
            svcs.push(cand.to_string());
        }
    }
    svcs
}

/// Immediately neutralize OpenWrt `default_postinst` unconditional enable+start after `apk add`.
///
/// Inspects `/lib/apk/db/installed` for `/etc/init.d/*` scripts belonging to `pkg`:
/// - If listed in `manifest.disabled_services` OR explicitly disabled in `/etc/ferro/*.json`
///   or `/etc/config/<svc>`, runs `<init> stop && <init> disable`.
/// - If `pkg` is a Ferro-managed proxy engine (`sing-box`/`xray-core`) with `/etc/ferro/proxy-*.json`,
///   stops the stock daemon so Stage 4 `ferro-apid` starts it with `QUIC_GO_DISABLE_GSO=1`,
///   `GOMEMLIMIT`, `ferro_tproxy`, and ZFP4 NPU offload.
/// - If `pkg == "rp-pppoe-server"`, stops stock `pppoe-server` so Stage 4 `gateway_opt` syncs
///   runtime files before starting.
pub fn neutralize_postinst_for_pkg(
    sysroot: &Path,
    manifest: &PkgRestoreManifest,
    pkg: &str,
    ops: &dyn SystemOps,
    logs: &mut Vec<String>,
) {
    let db = InstalledApkDb::load(sysroot);
    let svcs = discover_pkg_init_scripts(sysroot, &db, pkg);
    for svc in svcs {
        let init_path = resolve_sysroot(sysroot, &format!("/etc/init.d/{svc}"));
        if !init_path.is_file() {
            continue;
        }
        if svc == "tailscale" || pkg == "tailscale" {
            match harden_tailscale_init_script(sysroot) {
                Ok(true) => logs.push(
                    "hardened /etc/init.d/tailscale after apk add (--cleanup guarded by pidof)"
                        .to_string(),
                ),
                Ok(false) => {}
                Err(e) => logs.push(format!(
                    "warning: failed hardening /etc/init.d/tailscale: {e}"
                )),
            }
        }
        let init_cmd = init_path.to_string_lossy().into_owned();

        if is_service_explicitly_disabled(sysroot, manifest, pkg, &svc) {
            let stop_res = ops.run_cmd(&init_cmd, &["stop"]);
            let disable_res = ops.run_cmd(&init_cmd, &["disable"]);
            logs.push(format!(
                "neutralized default_postinst for disabled service '{svc}' (pkg={pkg}, stop_ok={}, disable_ok={})",
                stop_res.as_ref().is_ok_and(|o| o.success()),
                disable_res.as_ref().is_ok_and(|o| o.success()),
            ));
        } else if has_ferro_proxy_json(sysroot, pkg) || pkg == "rp-pppoe-server" {
            let stop_res = ops.run_cmd(&init_cmd, &["stop"]);
            logs.push(format!(
                "stopped stock postinst service '{svc}' (pkg={pkg}) pending Stage 4 ferro-apid reconcile (stop_ok={})",
                stop_res.as_ref().is_ok_and(|o| o.success()),
            ));
        }
    }
}

fn init_script_enabled(init_cmd: &str, ops: &dyn SystemOps) -> bool {
    ops.run_cmd(init_cmd, &["enabled"])
        .is_ok_and(|out| out.success())
}

fn enable_and_start_service(
    sysroot: &Path,
    svc: &str,
    do_enable: bool,
    ops: &dyn SystemOps,
    logs: &mut Vec<String>,
) {
    let init_path = resolve_sysroot(sysroot, &format!("/etc/init.d/{svc}"));
    if !init_path.is_file() {
        return;
    }
    let init_cmd = init_path.to_string_lossy().into_owned();
    if do_enable {
        if let Ok(out) = ops.run_cmd(&init_cmd, &["enable"]) {
            if !out.success() {
                logs.push(format!(
                    "failed enabling restored service '{svc}' (rc={}): {}",
                    out.exit_code,
                    out.combined().trim()
                ));
            }
        }
    }
    match ops.run_cmd(&init_cmd, &["start"]) {
        Ok(out) if out.success() => {
            logs.push(format!("started restored service: {svc}"));
        }
        Ok(out) => {
            logs.push(format!(
                "failed starting restored service '{svc}' (rc={}): {}",
                out.exit_code,
                out.combined().trim()
            ));
        }
        Err(e) => {
            logs.push(format!("failed starting restored service '{svc}': {e}"));
        }
    }
}

fn has_tailscale_state(sysroot: &Path) -> bool {
    for rel in [
        "/etc/tailscale/tailscaled.state",
        "/var/lib/tailscale/tailscaled.state",
    ] {
        let p = resolve_sysroot(sysroot, rel);
        if fs::metadata(&p).is_ok_and(|m| m.is_file() && m.len() > 0) {
            return true;
        }
    }
    false
}

fn resolve_tool_cmd(sysroot: &Path, abs: &str) -> String {
    let candidate = resolve_sysroot(sysroot, abs);
    if candidate.is_file() {
        candidate.to_string_lossy().into_owned()
    } else {
        abs.to_string()
    }
}

/// Execute topological 4-stage service activation and always bump `/run/ferro/reconcile-apps.gen`:
/// - Stage 1 (Kmods & Storage): `kmod-fs-*` -> `kmodloader` + `block mount` BEFORE `aria2`/`ksmbd`/`samba4`.
/// - Stage 2 (Network / QoS / Gateway): `kmod-usb-net-*` -> `zx279133-wan-ports` + `sqm-npu reload`.
/// - Stage 3 (Non-Proxy Apps): `zerotier`, `ddnsto` (token non-empty), `aria2`, `frpc`, `lucky`,
///   `tailscale`, generic enabled apps (respecting `disabled_services`, logging actual exit status).
/// - Stage 4 (Reconcile & Proxy/NPU Callback): atomically bump `/run/ferro/reconcile-apps.gen`.
pub fn activate_services_staged(
    sysroot: &Path,
    manifest: &PkgRestoreManifest,
    restored_pkgs: &[String],
    repaired_raw_bins: &[String],
    ops: &dyn SystemOps,
    logs: &mut Vec<String>,
) -> Result<u64, String> {
    // ---- Stage 1: Kmods & Storage ----
    if restored_pkgs.iter().any(|p| p.starts_with("kmod-fs-")) {
        let kmodloader = resolve_tool_cmd(sysroot, "/sbin/kmodloader");
        match ops.run_cmd(&kmodloader, &[]) {
            Ok(out) if out.success() => logs.push("stage1: kmodloader succeeded".to_string()),
            Ok(out) => logs.push(format!(
                "stage1: kmodloader failed (rc={}): {}",
                out.exit_code,
                out.combined().trim()
            )),
            Err(e) => logs.push(format!("stage1: kmodloader error: {e}")),
        }

        let block = resolve_tool_cmd(sysroot, "/sbin/block");
        match ops.run_cmd(&block, &["mount"]) {
            Ok(out) if out.success() => logs.push("stage1: block mount succeeded".to_string()),
            Ok(out) => logs.push(format!(
                "stage1: block mount failed (rc={}): {}",
                out.exit_code,
                out.combined().trim()
            )),
            Err(e) => logs.push(format!("stage1: block mount error: {e}")),
        }
    }

    // ---- Stage 2: Network / QoS / Gateway ----
    if restored_pkgs.iter().any(|p| p.starts_with("kmod-usb-net-")) {
        let wan_ports = resolve_sysroot(sysroot, "/etc/init.d/zx279133-wan-ports");
        if wan_ports.is_file() {
            let cmd = wan_ports.to_string_lossy().into_owned();
            match ops.run_cmd(&cmd, &["reload"]) {
                Ok(out) if out.success() => {
                    logs.push("stage2: zx279133-wan-ports reload succeeded".to_string())
                }
                Ok(out) => logs.push(format!(
                    "stage2: zx279133-wan-ports reload failed (rc={})",
                    out.exit_code
                )),
                Err(e) => logs.push(format!("stage2: zx279133-wan-ports error: {e}")),
            }
        }
        let sqm = resolve_sysroot(sysroot, "/etc/init.d/sqm-npu");
        if sqm.is_file() {
            let cmd = sqm.to_string_lossy().into_owned();
            match ops.run_cmd(&cmd, &["reload"]) {
                Ok(out) if out.success() => {
                    logs.push("stage2: sqm-npu reload succeeded".to_string())
                }
                Ok(out) => logs.push(format!(
                    "stage2: sqm-npu reload failed (rc={})",
                    out.exit_code
                )),
                Err(e) => logs.push(format!("stage2: sqm-npu error: {e}")),
            }
        }
    }

    // ---- Stage 3: Non-Proxy App Services ----
    let mut started_svcs: HashSet<String> = HashSet::new();

    for pkg in restored_pkgs {
        match pkg.as_str() {
            "sing-box" | "xray-core" | "xray" | "mihomo" => {
                // Ferro-managed proxy engines are started by ferro-apid in Stage 4 with
                // QUIC_GO_DISABLE_GSO, GOMEMLIMIT, ferro_tproxy, and ZFP4 NPU offload.
                if !has_ferro_proxy_json(sysroot, pkg) {
                    let svc = default_service_for_pkg(pkg);
                    if !is_service_explicitly_disabled(sysroot, manifest, pkg, svc)
                        && is_uci_section_enabled(sysroot, svc, svc)
                        && started_svcs.insert(svc.to_string())
                    {
                        enable_and_start_service(sysroot, svc, true, ops, logs);
                    }
                }
            }
            "rp-pppoe-server" | "mwan3" => {
                // Reconciled cleanly by ferro-apid (gateway_opt / mwan_isp) in Stage 4.
            }
            "zerotier" => {
                if !is_service_explicitly_disabled(sysroot, manifest, pkg, "zerotier")
                    && is_uci_section_enabled(sysroot, "zerotier", "zerotier")
                    && started_svcs.insert("zerotier".to_string())
                {
                    enable_and_start_service(sysroot, "zerotier", true, ops, logs);
                }
            }
            "ddnsto" => {
                if !is_service_explicitly_disabled(sysroot, manifest, pkg, "ddnsto")
                    && is_uci_section_enabled(sysroot, "ddnsto", "ddnsto")
                    && uci_ddnsto_token(sysroot).is_some()
                    && started_svcs.insert("ddnsto".to_string())
                {
                    enable_and_start_service(sysroot, "ddnsto", true, ops, logs);
                }
            }
            "aria2" => {
                if !is_service_explicitly_disabled(sysroot, manifest, pkg, "aria2")
                    && is_uci_section_enabled(sysroot, "aria2", "aria2")
                    && started_svcs.insert("aria2".to_string())
                {
                    enable_and_start_service(sysroot, "aria2", true, ops, logs);
                }
            }
            "frpc" => {
                if !is_service_explicitly_disabled(sysroot, manifest, pkg, "frpc") {
                    let app_json =
                        read_ferro_json_enabled(&resolve_sysroot(sysroot, "/etc/ferro/app-frpc.json"));
                    if app_json != Some(true)
                        && is_uci_section_enabled(sysroot, "frpc", "frpc")
                        && started_svcs.insert("frpc".to_string())
                    {
                        enable_and_start_service(sysroot, "frpc", true, ops, logs);
                    }
                }
            }
            "lucky" => {
                if !is_service_explicitly_disabled(sysroot, manifest, pkg, "lucky") {
                    let app_json = read_ferro_json_enabled(&resolve_sysroot(
                        sysroot,
                        "/etc/ferro/app-lucky.json",
                    ));
                    let init_path = resolve_sysroot(sysroot, "/etc/init.d/lucky");
                    if app_json != Some(true)
                        && init_path.is_file()
                        && init_script_enabled(&init_path.to_string_lossy(), ops)
                        && started_svcs.insert("lucky".to_string())
                    {
                        enable_and_start_service(sysroot, "lucky", true, ops, logs);
                    }
                }
            }
            "tailscale" => {
                if !is_service_explicitly_disabled(sysroot, manifest, pkg, "tailscale") {
                    let init_path = resolve_sysroot(sysroot, "/etc/init.d/tailscale");
                    if init_path.is_file() {
                        match harden_tailscale_init_script(sysroot) {
                            Ok(true) => logs.push(
                                "hardened /etc/init.d/tailscale (--cleanup guarded by pidof)"
                                    .to_string(),
                            ),
                            Ok(false) => {}
                            Err(e) => logs.push(format!(
                                "warning: failed hardening /etc/init.d/tailscale: {e}"
                            )),
                        }
                        let app_enabled = read_ferro_json_enabled(&resolve_sysroot(
                            sysroot,
                            "/etc/ferro/app-tailscale.json",
                        )) == Some(true);
                        let should_start = has_tailscale_state(sysroot)
                            || app_enabled
                            || init_script_enabled(&init_path.to_string_lossy(), ops);
                        if should_start && started_svcs.insert("tailscale".to_string()) {
                            if is_tailscaled_running(sysroot) {
                                let init_cmd = init_path.to_string_lossy().into_owned();
                                let _ = ops.run_cmd(&init_cmd, &["enable"]);
                                logs.push(
                                    "tailscaled already running; skipped duplicate /etc/init.d/tailscale start"
                                        .to_string(),
                                );
                            } else {
                                enable_and_start_service(sysroot, "tailscale", true, ops, logs);
                            }
                        }
                    }
                }
            }
            other => {
                if other.starts_with("kmod-") {
                    continue;
                }
                let svc = default_service_for_pkg(other);
                let init_path = resolve_sysroot(sysroot, &format!("/etc/init.d/{svc}"));
                if init_path.is_file()
                    && !is_service_explicitly_disabled(sysroot, manifest, other, svc)
                {
                    let should_start = is_uci_section_enabled(sysroot, svc, svc)
                        || init_script_enabled(&init_path.to_string_lossy(), ops);
                    if should_start && started_svcs.insert(svc.to_string()) {
                        enable_and_start_service(sysroot, svc, false, ops, logs);
                    }
                }
            }
        }
    }

    // Verified raw binary `lucky` (if not handled by app-lucky.json in Stage 4)
    if repaired_raw_bins.iter().any(|id| id == "lucky")
        && !is_service_explicitly_disabled(sysroot, manifest, "lucky", "lucky")
    {
        let app_json =
            read_ferro_json_enabled(&resolve_sysroot(sysroot, "/etc/ferro/app-lucky.json"));
        if app_json != Some(true) && started_svcs.insert("lucky".to_string()) {
            enable_and_start_service(sysroot, "lucky", false, ops, logs);
        }
    }

    // ---- Stage 4: Reconcile & Proxy/NPU Callback ----
    // Always atomically bump `/run/ferro/reconcile-apps.gen` so ferro-apid reconciles
    // ikuai_ctrl, mwan_isp, gateway_opt, tailscale, frpc, lucky, and proxy + TPROXY + ZFP4 NPU offload!
    let gen = bump_reconcile_gen(sysroot)?;
    logs.push(format!(
        "stage4: bumped /run/ferro/reconcile-apps.gen -> {gen}"
    ));
    Ok(gen)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::sync::Mutex;
    use std::time::Duration;

    use ferro_common::manifest::{PkgRestoreManifest, RestoreSource, PKG_RESTORE_MANIFEST_SCHEMA};

    use crate::readiness::CmdOutput;

    static SEQ: AtomicU64 = AtomicU64::new(0);

    fn temp_root(tag: &str) -> std::path::PathBuf {
        let id = SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "ferro-pkg-restore-svc-{tag}-{}-{id}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    struct RecOps {
        cmds: Mutex<Vec<(String, Vec<String>)>>,
    }

    impl RecOps {
        fn new() -> Self {
            Self {
                cmds: Mutex::new(Vec::new()),
            }
        }
        fn calls(&self) -> Vec<(String, Vec<String>)> {
            self.cmds.lock().unwrap().clone()
        }
    }

    impl SystemOps for RecOps {
        fn has_default_route(&self, _sysroot: &Path) -> bool {
            true
        }
        fn resolve_host(&self, _host: &str) -> bool {
            true
        }
        fn now_unix_secs(&self) -> u64 {
            1_766_620_500
        }
        fn overlay_avail_bytes(&self, _sysroot: &Path) -> Option<u64> {
            Some(64 * 1024 * 1024)
        }
        fn sleep(&self, _duration: Duration) {}
        fn run_cmd(&self, program: &str, args: &[&str]) -> Result<CmdOutput, String> {
            self.cmds.lock().unwrap().push((
                program.to_string(),
                args.iter().map(|s| (*s).to_string()).collect(),
            ));
            Ok(CmdOutput::ok(""))
        }
    }

    fn empty_manifest() -> PkgRestoreManifest {
        PkgRestoreManifest {
            schema: PKG_RESTORE_MANIFEST_SCHEMA,
            source: RestoreSource::Sysupgrade,
            created_at: 1_766_620_000,
            from_version: "6.0.0".to_string(),
            from_kernel: "7.3.10".to_string(),
            from_vermagic: "0123456789abcdef0123456789abcdef".to_string(),
            board: "zte,g100s-17n3".to_string(),
            apk_world: vec!["tailscale".to_string()],
            disabled_services: Vec::new(),
            custom_apk_keys: Vec::new(),
            raw_binaries: Vec::new(),
            geo_assets: Vec::new(),
        }
    }

    #[test]
    fn issue50_harden_tailscale_init_script_idempotent_and_preserves_0755() {
        let dir = temp_root("harden");
        let init_path = dir.join("etc/init.d/tailscale");
        fs::create_dir_all(init_path.parent().unwrap()).unwrap();
        let stock = concat!(
            "#!/bin/sh /etc/rc.common\n",
            "USE_PROCD=1\n",
            "start_service() {\n",
            "\t# /usr/sbin/tailscaled --cleanup (comment untouched)\n",
            "\t/usr/sbin/tailscaled --cleanup\n",
            "\tprocd_open_instance\n",
            "\tprocd_set_param command /usr/sbin/tailscaled\n",
            "\tprocd_close_instance\n",
            "}\n",
        );
        fs::write(&init_path, stock).unwrap();
        fs::set_permissions(&init_path, fs::Permissions::from_mode(0o755)).unwrap();

        // First pass patches cleanly and preserves 0755
        assert!(harden_tailscale_init_script(&dir).unwrap());
        let after1 = fs::read_to_string(&init_path).unwrap();
        assert!(
            after1.contains("\tpidof tailscaled >/dev/null || /usr/sbin/tailscaled --cleanup\n"),
            "{after1}"
        );
        assert!(
            after1.contains("\t# /usr/sbin/tailscaled --cleanup (comment untouched)\n"),
            "{after1}"
        );
        let mode = fs::metadata(&init_path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o755);

        // Second pass is a pure no-op (strictly idempotent)
        assert!(!harden_tailscale_init_script(&dir).unwrap());
        assert_eq!(fs::read_to_string(&init_path).unwrap(), after1);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn issue50_stage3_tailscale_hardens_before_start_and_skips_when_running() {
        let dir = temp_root("stage3-ts");
        let init_path = dir.join("etc/init.d/tailscale");
        fs::create_dir_all(init_path.parent().unwrap()).unwrap();
        fs::write(
            &init_path,
            "#!/bin/sh /etc/rc.common\nstart_service() {\n\t/usr/sbin/tailscaled --cleanup\n}\n",
        )
        .unwrap();
        fs::create_dir_all(dir.join("etc/ferro")).unwrap();
        fs::write(dir.join("etc/ferro/app-tailscale.json"), r#"{"enabled":true}"#).unwrap();

        // Case 1: tailscaled NOT running -> hardens script AND invokes enable + start
        let ops1 = RecOps::new();
        let mut logs1 = Vec::new();
        activate_services_staged(
            &dir,
            &empty_manifest(),
            &["tailscale".to_string()],
            &[],
            &ops1,
            &mut logs1,
        )
        .unwrap();
        let patched = fs::read_to_string(&init_path).unwrap();
        assert!(patched.contains("pidof tailscaled >/dev/null || /usr/sbin/tailscaled --cleanup"));
        assert!(ops1
            .calls()
            .iter()
            .any(|(p, a)| p.ends_with("/etc/init.d/tailscale") && a == &["start"]));

        // Case 2: tailscaled ALREADY running in /proc -> skips duplicate `start`, only runs `enable`
        fs::create_dir_all(dir.join("proc/4242")).unwrap();
        fs::write(dir.join("proc/4242/comm"), "tailscaled\n").unwrap();
        let ops2 = RecOps::new();
        let mut logs2 = Vec::new();
        activate_services_staged(
            &dir,
            &empty_manifest(),
            &["tailscale".to_string()],
            &[],
            &ops2,
            &mut logs2,
        )
        .unwrap();
        assert!(
            !ops2
                .calls()
                .iter()
                .any(|(p, a)| p.ends_with("/etc/init.d/tailscale") && a == &["start"]),
            "MUST NOT call /etc/init.d/tailscale start when tailscaled is already running: {:?}",
            ops2.calls()
        );
        assert!(ops2
            .calls()
            .iter()
            .any(|(p, a)| p.ends_with("/etc/init.d/tailscale") && a == &["enable"]));

        let _ = fs::remove_dir_all(&dir);
    }
}
