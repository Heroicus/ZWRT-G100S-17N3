// SPDX-License-Identifier: GPL-2.0-only
//! FerroOS 6.0 IPsec gateway controller, GeoIP/domain feed updater, and event-driven watchdog.
//!
//! Zero external crates; all side effects abstracted behind `CmdRunner`, `NpuCtl`, and `Clock`
//! with `--root <dir>` support for offline host unit & fault-injection testing.

pub mod config;
pub mod daemon;
pub mod dataplane;
pub mod dns;
pub mod lists;
pub mod lock;
pub mod status;
pub mod swanctl;
pub mod sys;

use std::fs;
use std::path::{Path, PathBuf};

use ferro_common::atomic_io;
use ferro_common::json::JsonValue;
use zte_sys::libc_ffi::SIGTERM;

pub use config::{
    is_valid_id_token, load_config, parse_and_validate_ip_list, save_config, save_config_locked,
    validate_config, IpsecGwConfig,
};
pub use status::redact_public_ips_in_line;

use daemon::{cmd_boot_reconcile, cmd_event, run_watch_daemon, signal_watch_daemon};
use dataplane::{
    apply_fw_zone, apply_nft_rules, check_tproxy_conflict, clear_routes,
    discover_all_live_global_v6, discover_wan_devs, discover_wan_global_v6, remove_fw_zone,
    setup_routes, setup_xfrm_dev,
};
use dns::{apply_dhcp_dns_state, remove_cn_domains_for_global_mode, restore_dhcp_dns_state};
use lists::{ensure_cn_domains_up_to_date_locked, update_lists_locked_with};
use lock::{acquire_ipsec_and_proxy_locks, acquire_ipsec_lock};
use status::{format_status_text, status_json_with};
use swanctl::{
    active_swanctl_confs, align_all_swanctl_confs, discover_profile_endpoints,
    list_custom_swanctl_files, sync_managed_swanctl,
};
use sys::{
    is_live_root, resolve_root, CmdRunner, NoopNpuCtl, NpuCtl, OfflineSysrootRunner, RealCmdRunner,
    RealNpuCtl,
};

const ENABLED_FLAG: &str = "/etc/ipsec-gw/enabled";
const CMD_TIMEOUT_MS: u64 = 10_000;

/// Bring up the IPsec gateway under strict lock order (`FERRO_IPSEC_LOCK -> FERRO_PROXY_CTL_LOCK`).
/// Returns `Err("CONFLICT: ...")` if `ferro_tproxy` is active.
pub fn cmd_up(root: &Path) -> Result<String, String> {
    let _locks = acquire_ipsec_and_proxy_locks(root)?;
    cmd_up_locked(root)
}

/// Bring up the IPsec gateway assuming the caller already holds `FERRO_IPSEC_LOCK -> FERRO_PROXY_CTL_LOCK`.
pub fn cmd_up_locked(root: &Path) -> Result<String, String> {
    if is_live_root(root) {
        cmd_up_locked_with(root, &RealCmdRunner, &RealNpuCtl)
    } else {
        cmd_up_locked_with(root, &OfflineSysrootRunner::new(root), &NoopNpuCtl)
    }
}

/// Tear down the IPsec gateway under strict lock order (`FERRO_IPSEC_LOCK -> FERRO_PROXY_CTL_LOCK`).
/// NEVER touches `/etc/rc.local` even if legacy `rc.local.pre.bak` exists.
pub fn cmd_down(root: &Path) -> Result<String, String> {
    let _locks = acquire_ipsec_and_proxy_locks(root)?;
    cmd_down_locked(root)
}

/// Tear down the IPsec gateway assuming the caller already holds `FERRO_IPSEC_LOCK -> FERRO_PROXY_CTL_LOCK`.
pub fn cmd_down_locked(root: &Path) -> Result<String, String> {
    if is_live_root(root) {
        cmd_down_locked_with(root, &RealCmdRunner)
    } else {
        cmd_down_locked_with(root, &OfflineSysrootRunner::new(root))
    }
}

/// Atomically restart the IPsec gateway under a single unbroken lock acquisition
/// (zero 1s lock gap, zero double `dnsmasq`/`firewall` restart).
pub fn cmd_restart(root: &Path) -> Result<String, String> {
    let _locks = acquire_ipsec_and_proxy_locks(root)?;
    cmd_restart_locked(root)
}

/// Restart the IPsec gateway assuming the caller already holds `FERRO_IPSEC_LOCK -> FERRO_PROXY_CTL_LOCK`.
pub fn cmd_restart_locked(root: &Path) -> Result<String, String> {
    if is_live_root(root) {
        cmd_restart_locked_with(root, &RealCmdRunner, &RealNpuCtl)
    } else {
        cmd_restart_locked_with(root, &OfflineSysrootRunner::new(root), &NoopNpuCtl)
    }
}

/// Hot-reload `table inet ipsec_gw` and policy routes under `FERRO_IPSEC_LOCK`
/// (re-checks `/etc/ipsec-gw/enabled` inside the lock to eliminate down/reload TOCTOU).
pub fn cmd_reload_nft(root: &Path) -> Result<String, String> {
    let _lock = acquire_ipsec_lock(root)?;
    cmd_reload_nft_locked(root)
}

/// Hot-reload `table inet ipsec_gw` assuming caller already holds `FERRO_IPSEC_LOCK`.
pub fn cmd_reload_nft_locked(root: &Path) -> Result<String, String> {
    if is_live_root(root) {
        reload_nft_locked(root, &RealCmdRunner)
    } else {
        reload_nft_locked(root, &OfflineSysrootRunner::new(root))
    }
}

/// Refresh split-DNS and/or GeoIP v4/v6 sets under `FERRO_IPSEC_LOCK`.
pub fn cmd_update_lists(root: &Path, dns_only: bool, no_restart: bool) -> Result<String, String> {
    let _lock = acquire_ipsec_lock(root)?;
    cmd_update_lists_locked(root, dns_only, no_restart)
}

/// Refresh split-DNS / GeoIP lists assuming caller already holds `FERRO_IPSEC_LOCK`.
pub fn cmd_update_lists_locked(
    root: &Path,
    dns_only: bool,
    no_restart: bool,
) -> Result<String, String> {
    if is_live_root(root) {
        update_lists_locked_with(root, dns_only, no_restart, false, &RealCmdRunner)
    } else {
        update_lists_locked_with(
            root,
            dns_only,
            no_restart,
            false,
            &OfflineSysrootRunner::new(root),
        )
    }
}

/// Collect live IPsec gateway telemetry and configuration status as JSON (bounded 3s timeouts).
pub fn cmd_status_json(root: &Path) -> Result<JsonValue, String> {
    if is_live_root(root) {
        status_json_with(root, &RealCmdRunner)
    } else {
        status_json_with(root, &OfflineSysrootRunner::new(root))
    }
}

/// Testable core `cmd_up` implementation with injected `CmdRunner` and `NpuCtl`.
pub fn cmd_up_with(
    root: &Path,
    runner: &dyn CmdRunner,
    npu: &dyn NpuCtl,
) -> Result<String, String> {
    let _locks = acquire_ipsec_and_proxy_locks(root)?;
    cmd_up_locked_with(root, runner, npu)
}

/// Testable core `cmd_up` assuming caller already holds `FERRO_IPSEC_LOCK -> FERRO_PROXY_CTL_LOCK`.
pub fn cmd_up_locked_with(
    root: &Path,
    runner: &dyn CmdRunner,
    npu: &dyn NpuCtl,
) -> Result<String, String> {
    // 1. Symmetric TPROXY conflict check BEFORE any mutation.
    check_tproxy_conflict(root, runner)?;

    // 2. Load & strictly validate config.
    let cfg = load_config(root)?;
    validate_config(&cfg)?;

    // 3. Ensure swanctl profile exists (never overwrites custom confs; deletes stale managed conf if unconfigured).
    if list_custom_swanctl_files(root).is_empty() {
        sync_managed_swanctl(root, &cfg)?;
    }
    let confs = active_swanctl_confs(root);
    if confs.is_empty() {
        return Err(
            "no swanctl profile configured (set remote endpoint and credentials or install /etc/swanctl/conf.d/*.conf)"
                .to_string(),
        );
    }

    // 4. Discover all connections, child SAs, and remote endpoints.
    let (discovered_conns, remotes_v4, remotes_v6) = discover_profile_endpoints(root, &cfg);

    // 5. Direct NPU TUN disarm via zte-sys ioctl — abort immediately on failure!
    npu.disarm_tun(root)?;

    // 6. Prepare CN domain drop-in (split mode: ensure generated; global mode: remove so CN DNS never loops into xfrm0).
    if cfg.route_mode == "global" {
        remove_cn_domains_for_global_mode(root);
    } else {
        let _ = ensure_cn_domains_up_to_date_locked(root, &cfg, runner);
    }

    // Rollback helper: cleanly removes xfrm0, routes, nft, fw zone, swanctl, and enabled flag.
    // Note: /etc/config/dhcp is NOT mutated until step 11 (commit-last ordering!).
    let rollback = |stop_swanctl: bool| {
        let _ = fs::remove_file(resolve_root(root, ENABLED_FLAG));
        let _ = config::set_uci_enabled_locked(root, false);
        let _ = runner.run("nft", &["delete", "table", "inet", "ipsec_gw"], 3_000);
        clear_routes(root, &cfg, runner);
        let _ = runner.run("ip", &["link", "del", "xfrm0"], 3_000);
        let _ = remove_fw_zone(root, runner);
        if stop_swanctl {
            for c in &discovered_conns {
                let _ = runner.run("swanctl", &["--terminate", "--ike", &c.name], 3_000);
            }
            let _ = runner.run("/etc/init.d/swanctl", &["stop"], 8_000);
        }
    };

    // 7. Configure xfrm0 & scoped policy routes.
    let wan_devs = discover_wan_devs(&cfg, runner);
    if let Err(e) = setup_xfrm_dev(&cfg, &wan_devs, runner) {
        rollback(false);
        return Err(e);
    }
    if let Err(e) = setup_routes(root, &cfg, &remotes_v4, &remotes_v6, runner) {
        rollback(false);
        return Err(e);
    }

    // 8. Wire firewall wan zone & apply validated nftables ruleset (ZERO fw-hook.sh index-0 bypass!).
    if let Err(e) = apply_fw_zone(root, runner) {
        rollback(false);
        return Err(e);
    }
    if let Err(e) = apply_nft_rules(root, &cfg, &remotes_v4, &remotes_v6, runner) {
        rollback(false);
        return Err(e);
    }

    // 9. Atomically align IPv6 local_addrs per-connection across swanctl confs (`0600`)
    //    and generate `/var/ipsec/strongswan.conf` (`threads = 6`, missing plugin suppression).
    let wan_v6 = discover_wan_global_v6(&wan_devs, runner);
    let live_v6s = discover_all_live_global_v6(runner);
    let _ = align_all_swanctl_confs(root, wan_v6, &live_v6s);
    let _ = swanctl::sync_runtime_strongswan_conf(root);

    // 10. Start strongSwan & verify `swanctl --load-all` succeeds BEFORE mutating DNS!
    let _ = runner.run("/etc/init.d/swanctl", &["enable"], CMD_TIMEOUT_MS);
    let start_res = runner.run("/etc/init.d/swanctl", &["start"], CMD_TIMEOUT_MS);
    if let Err(e) = start_res {
        rollback(true);
        return Err(format!("failed starting swanctl service: {e}"));
    } else if let Ok(out) = start_res {
        if out.code != 0 {
            rollback(true);
            return Err(format!(
                "swanctl service start failed (code {}): {}",
                out.code,
                out.stderr.trim()
            ));
        }
    }

    let max_load_attempts = if is_live_root(root) { 5 } else { 1 };
    let mut last_load_err = String::new();
    let mut loaded = false;
    for attempt in 0..max_load_attempts {
        match runner.run("swanctl", &["--load-all"], CMD_TIMEOUT_MS) {
            Ok(out) if out.code == 0 => {
                loaded = true;
                break;
            }
            Ok(out) => {
                last_load_err = format!(
                    "swanctl --load-all failed (code {}): {}",
                    out.code,
                    out.stderr.trim()
                );
            }
            Err(e) => {
                last_load_err = format!("swanctl --load-all failed: {e}");
            }
        }
        if attempt + 1 < max_load_attempts {
            std::thread::sleep(std::time::Duration::from_millis(300));
        }
    }
    if !loaded {
        rollback(true);
        return Err(last_load_err);
    }

    // Initiate ALL discovered child SAs (not hardcoded `--child xfrm0`!).
    let mut children: Vec<String> = Vec::new();
    for conn in &discovered_conns {
        for ch in &conn.children {
            if !children.contains(ch) {
                children.push(ch.clone());
            }
        }
    }
    if children.is_empty() {
        children.push("xfrm0".to_string());
    }
    for ch in &children {
        let _ = runner.run(
            "swanctl",
            &["--initiate", "--child", ch, "--timeout", "10"],
            15_000,
        );
    }

    // 11. COMMIT-LAST: mutate /etc/config/dhcp ONLY after dataplane & swanctl succeeded!
    if let Err(e) = apply_dhcp_dns_state(root, &cfg, runner) {
        rollback(true);
        let _ = restore_dhcp_dns_state(root, &cfg, runner);
        return Err(e);
    }

    // 12. Mark enabled flag & persist UCI enabled='1' last.
    if let Err(e) = atomic_io::write_atomic_str(&resolve_root(root, ENABLED_FLAG), "", 0o644) {
        rollback(true);
        let _ = restore_dhcp_dns_state(root, &cfg, runner);
        return Err(format!("failed writing {ENABLED_FLAG}: {e}"));
    }
    let _ = config::set_uci_enabled_locked(root, true);

    // 13. Start procd-managed watch daemon if installed.
    if resolve_root(root, "/etc/init.d/ferro-ipsec").exists() {
        let _ = runner.run("/etc/init.d/ferro-ipsec", &["start"], 5_000);
    }

    Ok("ipsec-gw up".to_string())
}

/// Testable core `cmd_down` implementation with injected `CmdRunner`.
pub fn cmd_down_with(root: &Path, runner: &dyn CmdRunner) -> Result<String, String> {
    let _locks = acquire_ipsec_and_proxy_locks(root)?;
    cmd_down_locked_with(root, runner)
}

/// Testable core `cmd_down` assuming caller already holds `FERRO_IPSEC_LOCK -> FERRO_PROXY_CTL_LOCK`.
/// NEVER touches `/etc/rc.local` even if `rc.local.pre.bak` exists.
pub fn cmd_down_locked_with(root: &Path, runner: &dyn CmdRunner) -> Result<String, String> {
    let cfg = load_config(root).unwrap_or_default();
    let (discovered_conns, _, _) = discover_profile_endpoints(root, &cfg);

    // 1. Clear enabled marker & UCI enabled='0' first so watch/hotplug stops reconciling.
    let _ = fs::remove_file(resolve_root(root, ENABLED_FLAG));
    let _ = config::set_uci_enabled_locked(root, false);

    // 2. Stop watch daemon cleanly.
    let _ = signal_watch_daemon(root, SIGTERM);
    if resolve_root(root, "/etc/init.d/ferro-ipsec").exists() {
        let _ = runner.run("/etc/init.d/ferro-ipsec", &["stop"], 5_000);
    }

    // 3. Tear down nftables, scoped policy routes, xfrm0, and firewall wan zone.
    let _ = runner.run("nft", &["delete", "table", "inet", "ipsec_gw"], 5_000);
    clear_routes(root, &cfg, runner);
    let _ = runner.run("ip", &["link", "del", "xfrm0"], 5_000);
    let _ = remove_fw_zone(root, runner);

    // 4. Terminate ALL discovered IKE connections (no leaked multi-conn SAs!), stop & disable swanctl.
    let mut terminated_any = false;
    for conn in &discovered_conns {
        let _ = runner.run("swanctl", &["--terminate", "--ike", &conn.name], 5_000);
        terminated_any = true;
    }
    if !terminated_any {
        let _ = runner.run("swanctl", &["--terminate", "--ike", "ferro_gw"], 5_000);
        let _ = runner.run("swanctl", &["--terminate", "--ike", "vps"], 5_000);
    }
    let _ = runner.run("/etc/init.d/swanctl", &["stop"], CMD_TIMEOUT_MS);
    let _ = runner.run("/etc/init.d/swanctl", &["disable"], CMD_TIMEOUT_MS);

    // 5. Surgically restore all 7 dnsmasq keys & remove applied overseas DNS.
    restore_dhcp_dns_state(root, &cfg, runner)?;

    Ok("ipsec-gw down".to_string())
}

/// Testable core `cmd_restart` implementation with injected `CmdRunner` and `NpuCtl`.
pub fn cmd_restart_with(
    root: &Path,
    runner: &dyn CmdRunner,
    npu: &dyn NpuCtl,
) -> Result<String, String> {
    let _locks = acquire_ipsec_and_proxy_locks(root)?;
    cmd_restart_locked_with(root, runner, npu)
}

/// Atomic restart under a single unbroken lock (zero 1s lock gap, zero double `dnsmasq`/`firewall` restart).
pub fn cmd_restart_locked_with(
    root: &Path,
    runner: &dyn CmdRunner,
    npu: &dyn NpuCtl,
) -> Result<String, String> {
    // Pre-validate before tearing down the live tunnel!
    check_tproxy_conflict(root, runner)?;
    let cfg = load_config(root)?;
    validate_config(&cfg)?;

    let (discovered_conns, _, _) = discover_profile_endpoints(root, &cfg);
    let _ = runner.run("nft", &["delete", "table", "inet", "ipsec_gw"], 5_000);
    clear_routes(root, &cfg, runner);
    let _ = runner.run("ip", &["link", "del", "xfrm0"], 5_000);
    for conn in &discovered_conns {
        let _ = runner.run("swanctl", &["--terminate", "--ike", &conn.name], 5_000);
    }
    if discovered_conns.is_empty() {
        let _ = runner.run("swanctl", &["--terminate", "--ike", "ferro_gw"], 5_000);
    }

    // Re-run full up sequence under the SAME lock (single dnsmasq restart, single firewall check).
    cmd_up_locked_with(root, runner, npu)?;
    Ok("ipsec-gw restarted".to_string())
}

/// Reload nftables ruleset, policy routes, and split/global `10-cn-domains.conf` while holding `FERRO_IPSEC_LOCK`.
pub fn reload_nft_locked(root: &Path, runner: &dyn CmdRunner) -> Result<String, String> {
    if !resolve_root(root, ENABLED_FLAG).exists() {
        return Ok("disabled; skipped reload-nft".to_string());
    }
    let cfg = load_config(root)?;
    validate_config(&cfg)?;
    let (_, remotes_v4, remotes_v6) = discover_profile_endpoints(root, &cfg);

    setup_routes(root, &cfg, &remotes_v4, &remotes_v6, runner)?;
    apply_nft_rules(root, &cfg, &remotes_v4, &remotes_v6, runner)?;

    let dns_changed = if cfg.route_mode == "global" {
        remove_cn_domains_for_global_mode(root)
    } else {
        ensure_cn_domains_up_to_date_locked(root, &cfg, runner).unwrap_or(false)
    };
    if dns_changed {
        let _ = runner.run("/etc/init.d/dnsmasq", &["restart"], CMD_TIMEOUT_MS);
    }

    Ok("ipsec-gw nft reloaded".to_string())
}

/// Multi-call CLI entrypoint (`ferro-ipsec`).
pub fn run_cli(args: &[String]) -> i32 {
    let mut root = PathBuf::from("/");
    let mut positional: Vec<String> = Vec::new();
    let mut action_flag = String::new();
    let mut iface_flag = String::new();
    let mut dns_only = false;
    let mut no_restart = false;
    let mut if_enabled = false;
    let mut json_out = false;

    let mut i = 0usize;
    // Multicall dispatch passes C-style argv with the canonical applet name
    // ("ferro-ipsec") at args[0]. Direct unit-test calls may omit it.
    if args.first().map(|s| s.rsplit('/').next() == Some("ferro-ipsec")).unwrap_or(false) {
        i = 1;
    }
    while i < args.len() {
        match args[i].as_str() {
            "--root" => {
                if let Some(val) = args.get(i + 1) {
                    root = PathBuf::from(val);
                    i += 2;
                    continue;
                }
                eprintln!("ferro-ipsec: --root requires a path argument");
                return 2;
            }
            "--action" => {
                if let Some(val) = args.get(i + 1) {
                    action_flag = val.clone();
                    i += 2;
                    continue;
                }
                i += 1;
            }
            "--iface" => {
                if let Some(val) = args.get(i + 1) {
                    iface_flag = val.clone();
                    i += 2;
                    continue;
                }
                i += 1;
            }
            "--dns-only" => {
                dns_only = true;
                i += 1;
            }
            "--no-restart" => {
                no_restart = true;
                i += 1;
            }
            "--if-enabled" => {
                if_enabled = true;
                i += 1;
            }
            "--json" => {
                json_out = true;
                i += 1;
            }
            "-h" | "--help" => {
                println!(
                    "Usage: ferro-ipsec {{up|enable|down|disable|restart|reload-nft|boot|event|watch|update|status}} [--root <dir>]"
                );
                return 0;
            }
            other => {
                positional.push(other.to_string());
                i += 1;
            }
        }
    }

    let sub = positional.first().map(String::as_str).unwrap_or("status");
    let res: Result<String, String> = match sub {
        "up" | "enable" => cmd_up(&root),
        "down" | "disable" => cmd_down(&root),
        "restart" => cmd_restart(&root),
        "reload-nft" | "reload_nft" => cmd_reload_nft(&root),
        "boot" => cmd_boot_reconcile(&root),
        "event" => cmd_event(&root, &action_flag, &iface_flag),
        "watch" => run_watch_daemon(&root).map(|()| String::new()),
        "update" => {
            if is_live_root(&root) {
                lists::update_lists_with(&root, dns_only, no_restart, if_enabled, &RealCmdRunner)
            } else {
                lists::update_lists_with(
                    &root,
                    dns_only,
                    no_restart,
                    if_enabled,
                    &OfflineSysrootRunner::new(&root),
                )
            }
        }
        "status" => cmd_status_json(&root).map(|v| {
            if json_out {
                v.to_json_string()
            } else {
                format_status_text(&v)
            }
        }),
        other => Err(format!(
            "unknown subcommand '{other}' (expected up|enable|down|disable|restart|reload-nft|boot|event|watch|update|status)"
        )),
    };

    match res {
        Ok(out) => {
            if !out.is_empty() {
                if out.ends_with('\n') {
                    print!("{out}");
                } else {
                    println!("{out}");
                }
            }
            0
        }
        Err(e) => {
            eprintln!("ferro-ipsec: {e}");
            1
        }
    }
}

#[cfg(test)]
mod tests;

#[cfg(test)]
mod argv0_dispatch_tests {
    use super::run_cli;
    use std::fs;
    use std::sync::atomic::{AtomicU64, Ordering};

    static TMP_SEQ: AtomicU64 = AtomicU64::new(0);

    #[test]
    fn run_cli_skips_multicall_argv0_for_help_and_status() {
        // Direct regression coverage for commit d882b0ef (multicall argv[0] dispatch).
        assert_eq!(run_cli(&["ferro-ipsec".into(), "--help".into()]), 0);
        assert_eq!(
            run_cli(&["/usr/sbin/ferro-ipsec".into(), "--help".into()]),
            0
        );
        assert_eq!(run_cli(&["--help".into()]), 0);

        // Also exercise subcommand resolution (without `--help` short-circuit) so reverting
        // d882b0ef immediately fails with `unknown subcommand 'ferro-ipsec'`.
        let id = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let root = std::env::temp_dir().join(format!(
            "ferro-ipsec-argv0-{}-{id}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(&root).unwrap();
        let root_s = root.to_string_lossy().into_owned();

        assert_eq!(
            run_cli(&[
                "ferro-ipsec".into(),
                "status".into(),
                "--root".into(),
                root_s.clone(),
                "--json".into(),
            ]),
            0
        );
        assert_eq!(
            run_cli(&[
                "/usr/sbin/ferro-ipsec".into(),
                "status".into(),
                "--root".into(),
                root_s.clone(),
                "--json".into(),
            ]),
            0
        );
        assert_eq!(
            run_cli(&[
                "/usr/sbin/ferro-ipsec".into(),
                "--root".into(),
                root_s,
                "--json".into(),
            ]),
            0
        );

        let _ = fs::remove_dir_all(&root);
    }
}

