// SPDX-License-Identifier: GPL-2.0-only
//! Detached pure-Rust transaction rollback watchdog (`ferro-ops tx-watchdog`).
//!
//! Survives `ferro-apid` restarts (mandatory for `uhttpd.main.redirect_https` handoffs),
//! sleeps monotonically in <=100ms chunks (immune to RTC-less NTP wall-clock jumps),
//! exits cleanly on `SIGTERM`/`SIGINT` when confirmed, and executes the exact shared
//! `ferro_common::tx::restore_manifest_bundle` on expiry.

use std::path::PathBuf;
use std::thread;
use std::time::Duration;

use ferro_common::tx::{
    monotonic_ms, run_uhttpd_https_handoff, run_watchdog, WatchdogConfig, WatchdogExit,
};

fn usage() -> &'static str {
    "Usage:\n  ferro-ops tx-watchdog --tx-dir <dir> --tx-id <id> --lock <lock> [--root <sysroot>] [--timeout-ms <ms>] [--deadline-mono-ms <ms>] [--hook-log <file>]\n  ferro-ops tx-watchdog --run-hook uhttpd-https [--delay-ms <ms>]\n"
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WatchdogCommand {
    Watch(WatchdogConfig),
    RunHook { hook: String, delay_ms: u64 },
}

fn next_arg(args: &[String], idx: &mut usize, flag: &str) -> Result<String, String> {
    *idx += 1;
    args.get(*idx)
        .cloned()
        .filter(|s| !s.is_empty())
        .ok_or_else(|| format!("missing value for {flag}"))
}

pub fn parse_command(args: &[String]) -> Result<Option<WatchdogCommand>, String> {
    let mut tx_dir: Option<PathBuf> = None;
    let mut tx_id: Option<String> = None;
    let mut lock_path: Option<PathBuf> = None;
    let mut sysroot: Option<PathBuf> = None;
    let mut timeout_ms: Option<u64> = None;
    let mut deadline_mono_ms: Option<u64> = None;
    let mut hook_log: Option<PathBuf> = None;
    let mut run_hook: Option<String> = None;
    let mut delay_ms: u64 = 0;

    let mut i = 0usize;
    while i < args.len() {
        match args[i].as_str() {
            "-h" | "--help" | "help" => return Ok(None),
            "--tx-dir" => tx_dir = Some(PathBuf::from(next_arg(args, &mut i, "--tx-dir")?)),
            "--tx-id" => tx_id = Some(next_arg(args, &mut i, "--tx-id")?),
            "--lock" => lock_path = Some(PathBuf::from(next_arg(args, &mut i, "--lock")?)),
            "--root" => sysroot = Some(PathBuf::from(next_arg(args, &mut i, "--root")?)),
            "--timeout-ms" => {
                let raw = next_arg(args, &mut i, "--timeout-ms")?;
                let ms = raw
                    .parse::<u64>()
                    .map_err(|_| format!("invalid --timeout-ms '{raw}'"))?;
                timeout_ms = Some(ms);
            }
            "--deadline-mono-ms" => {
                let raw = next_arg(args, &mut i, "--deadline-mono-ms")?;
                let dl = raw
                    .parse::<u64>()
                    .map_err(|_| format!("invalid --deadline-mono-ms '{raw}'"))?;
                deadline_mono_ms = Some(dl);
            }
            "--hook-log" => hook_log = Some(PathBuf::from(next_arg(args, &mut i, "--hook-log")?)),
            "--run-hook" => {
                let hook = next_arg(args, &mut i, "--run-hook")?;
                if hook != "uhttpd-https" {
                    return Err(format!(
                        "unsupported --run-hook '{hook}' (expected uhttpd-https)"
                    ));
                }
                run_hook = Some(hook);
            }
            "--delay-ms" => {
                let raw = next_arg(args, &mut i, "--delay-ms")?;
                delay_ms = raw
                    .parse::<u64>()
                    .map_err(|_| format!("invalid --delay-ms '{raw}'"))?;
            }
            other => return Err(format!("unknown argument '{other}'")),
        }
        i += 1;
    }

    if let Some(hook) = run_hook {
        return Ok(Some(WatchdogCommand::RunHook { hook, delay_ms }));
    }

    let tx_dir = tx_dir.ok_or_else(|| "missing required --tx-dir".to_string())?;
    let tx_id = tx_id.ok_or_else(|| "missing required --tx-id".to_string())?;
    let lock_path = lock_path.ok_or_else(|| "missing required --lock".to_string())?;

    Ok(Some(WatchdogCommand::Watch(WatchdogConfig {
        tx_dir,
        tx_id,
        lock_path,
        sysroot,
        timeout_ms,
        deadline_mono_ms,
        hook_log,
    })))
}

pub fn parse_args(args: &[String]) -> Result<Option<WatchdogConfig>, String> {
    match parse_command(args)? {
        None => Ok(None),
        Some(WatchdogCommand::Watch(cfg)) => Ok(Some(cfg)),
        Some(WatchdogCommand::RunHook { hook, .. }) => {
            Err(format!("--run-hook '{hook}' does not produce a WatchdogConfig"))
        }
    }
}

fn sleep_monotonic_ms(delay_ms: u64) {
    if delay_ms == 0 {
        return;
    }
    let target = monotonic_ms().saturating_add(delay_ms);
    loop {
        let now = monotonic_ms();
        if now >= target {
            break;
        }
        let chunk = (target - now).min(100);
        thread::sleep(Duration::from_millis(chunk));
    }
}

pub fn run_cli(args: &[String]) -> i32 {
    let cmd = match parse_command(args) {
        Ok(Some(c)) => c,
        Ok(None) => {
            print!("{}", usage());
            return 0;
        }
        Err(e) => {
            eprintln!("ferro-ops tx-watchdog: {e}\n{}", usage());
            return 2;
        }
    };

    match cmd {
        WatchdogCommand::Watch(cfg) => match run_watchdog(&cfg) {
            Ok(
                WatchdogExit::DisarmedBySignal
                | WatchdogExit::Noop
                | WatchdogExit::RolledBack { .. },
            ) => 0,
            Err(e) => {
                eprintln!("ferro-ops tx-watchdog: {e}");
                1
            }
        },
        WatchdogCommand::RunHook { hook, delay_ms } => {
            sleep_monotonic_ms(delay_ms);
            let res = match hook.as_str() {
                "uhttpd-https" => run_uhttpd_https_handoff(),
                other => Err(format!("unsupported --run-hook '{other}'")),
            };
            match res {
                Ok(()) => 0,
                Err(e) => {
                    eprintln!("ferro-ops tx-watchdog --run-hook {hook}: {e}");
                    1
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::path::Path;
    use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
    use std::sync::Arc;
    use std::thread;
    use std::time::Duration;

    use ferro_common::atomic_io;
    use ferro_common::flock::FileLock;
    use ferro_common::sha256::sha256_hex;
    use ferro_common::tx::{
        ensure_tx_dir_0700, monotonic_ms, read_recent_outcome, run_watchdog_with_stop,
        tx_dir_path, tx_lock_path, write_manifest, ReloadHook, SysfsBaseline, TxBackupEntry,
        TxManifest, TxOutcomePhase, LAST_OUTCOME_TTL_MS, TX_BACKUPS_DIR, TX_MANIFEST_VERSION,
    };

    static SEQ: AtomicU64 = AtomicU64::new(0);

    fn temp_root(tag: &str) -> PathBuf {
        let id = SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "ferro-ops-txwd-{tag}-{}-{id}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(dir.join("etc/config")).unwrap();
        dir
    }

    fn stage_sample_tx(root: &Path, tx_id: &str, timeout_ms: u64) -> (PathBuf, PathBuf, PathBuf) {
        let tx_dir = tx_dir_path(Some(root));
        let lock_path = tx_lock_path(Some(root));
        let net_path = root.join("etc/config/network");
        let orig = b"config interface 'lan'\n\toption ipaddr '192.168.10.1'\n";
        let mutated = b"config interface 'lan'\n\toption ipaddr '10.99.99.1'\n";
        atomic_io::write_atomic(&net_path, mutated, 0o600).unwrap();

        ensure_tx_dir_0700(&tx_dir).unwrap();
        let backups = tx_dir.join(TX_BACKUPS_DIR);
        atomic_io::ensure_dir(&backups, 0o700).unwrap();
        atomic_io::write_atomic(&backups.join("00.network"), orig, 0o600).unwrap();

        let now = monotonic_ms();
        let manifest = TxManifest {
            version: TX_MANIFEST_VERSION,
            tx_id: tx_id.to_string(),
            tx_kind: "net_tx".to_string(),
            domains: vec!["network_core".to_string()],
            redirect_url: None,
            created_mono_ms: now,
            deadline_mono_ms: now.saturating_add(timeout_ms),
            min_confirm_mono_ms: 0,
            timeout_secs: 90,
            files: vec![TxBackupEntry {
                backup_name: "00.network".to_string(),
                target_path: "/etc/config/network".to_string(),
                existed: true,
                mode: 0o600,
                sha256: sha256_hex(orig),
                uci_pkg: Some("network".to_string()),
            }],
            sysfs_baselines: vec![SysfsBaseline::new(
                "/sys/module/npu_pon/parameters/l2br_epon_untagged",
                "N",
            )],
            reload_hooks: vec![ReloadHook::Network],
            watchdog_pid: 0,
            watchdog_start_ticks: 0,
        };
        write_manifest(&tx_dir, &manifest).unwrap();
        (tx_dir, lock_path, net_path)
    }

    #[test]
    fn cli_arg_parsing_and_help() {
        assert_eq!(run_cli(&["--help".into()]), 0);
        assert_eq!(run_cli(&[]), 2);
        assert_eq!(run_cli(&["--bogus".into()]), 2);

        let cfg = parse_args(&[
            "--tx-dir".into(),
            "/tmp/tx".into(),
            "--tx-id".into(),
            "tx-1".into(),
            "--lock".into(),
            "/tmp/tx.lock".into(),
            "--root".into(),
            "/tmp/sys".into(),
            "--timeout-ms".into(),
            "250".into(),
            "--hook-log".into(),
            "/tmp/hooks.log".into(),
        ])
        .unwrap()
        .unwrap();
        assert_eq!(cfg.tx_id, "tx-1");
        assert_eq!(cfg.timeout_ms, Some(250));
        assert_eq!(cfg.sysroot.as_deref(), Some(std::path::Path::new("/tmp/sys")));
        assert_eq!(
            cfg.hook_log.as_deref(),
            Some(std::path::Path::new("/tmp/hooks.log"))
        );

        // --run-hook uhttpd-https mode (pure-Rust deferred handoff)
        let cmd = parse_command(&[
            "--run-hook".into(),
            "uhttpd-https".into(),
            "--delay-ms".into(),
            "1000".into(),
        ])
        .unwrap()
        .unwrap();
        assert_eq!(
            cmd,
            WatchdogCommand::RunHook {
                hook: "uhttpd-https".to_string(),
                delay_ms: 1000,
            }
        );

        let cmd_default_delay =
            parse_command(&["--run-hook".into(), "uhttpd-https".into()])
                .unwrap()
                .unwrap();
        assert_eq!(
            cmd_default_delay,
            WatchdogCommand::RunHook {
                hook: "uhttpd-https".to_string(),
                delay_ms: 0,
            }
        );

        assert!(parse_command(&["--run-hook".into(), "evil".into()]).is_err());
        assert!(
            parse_command(&[
                "--run-hook".into(),
                "uhttpd-https".into(),
                "--delay-ms".into(),
                "notanumber".into(),
            ])
            .is_err()
        );
        assert_eq!(run_cli(&["--run-hook".into(), "evil".into()]), 2);
    }

    #[test]
    fn watchdog_expires_and_rolls_back_files_sysfs_and_hooks() {
        let root = temp_root("expire");
        let sysfs = root.join("sys/module/npu_pon/parameters/l2br_epon_untagged");
        fs::create_dir_all(sysfs.parent().unwrap()).unwrap();
        fs::write(&sysfs, "Y\n").unwrap();
        let (tx_dir, lock_path, net_path) = stage_sample_tx(&root, "tx-exp-1", 120);
        let hook_log = root.join("hooks.log");

        let rc = run_cli(&[
            "--tx-dir".into(),
            tx_dir.to_string_lossy().into_owned(),
            "--tx-id".into(),
            "tx-exp-1".into(),
            "--lock".into(),
            lock_path.to_string_lossy().into_owned(),
            "--root".into(),
            root.to_string_lossy().into_owned(),
            "--timeout-ms".into(),
            "120".into(),
            "--hook-log".into(),
            hook_log.to_string_lossy().into_owned(),
        ]);
        assert_eq!(rc, 0);
        assert!(fs::read_to_string(&net_path).unwrap().contains("192.168.10.1"));
        assert_eq!(fs::read_to_string(&sysfs).unwrap().trim(), "N");
        assert_eq!(fs::read_to_string(&hook_log).unwrap(), "network\n");
        let outcome = read_recent_outcome(&tx_dir, monotonic_ms(), LAST_OUTCOME_TTL_MS).unwrap();
        assert_eq!(outcome.phase, TxOutcomePhase::RolledBack);

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn watchdog_disarm_by_stop_flag_does_not_rollback() {
        let root = temp_root("disarm");
        let (tx_dir, lock_path, net_path) = stage_sample_tx(&root, "tx-disarm-1", 5_000);
        let hook_log = root.join("hooks.log");
        let stop = Arc::new(AtomicBool::new(false));
        let stop_bg = Arc::clone(&stop);

        let cfg = WatchdogConfig {
            tx_dir,
            tx_id: "tx-disarm-1".to_string(),
            lock_path,
            sysroot: Some(root.clone()),
            timeout_ms: Some(5_000),
            deadline_mono_ms: None,
            hook_log: Some(hook_log.clone()),
        };
        let handle = thread::spawn(move || run_watchdog_with_stop(&cfg, &stop_bg));
        thread::sleep(Duration::from_millis(60));
        stop.store(true, Ordering::SeqCst);

        let res = handle.join().unwrap().unwrap();
        assert_eq!(res, WatchdogExit::DisarmedBySignal);
        assert!(fs::read_to_string(&net_path).unwrap().contains("10.99.99.1"));
        assert!(!hook_log.exists());

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn watchdog_lock_serialization_exits_noop_when_confirmed_under_lock() {
        let root = temp_root("lockrace");
        let (tx_dir, lock_path, net_path) = stage_sample_tx(&root, "tx-race-1", 80);
        let hook_log = root.join("hooks.log");

        // T10(a): Hold FERRO_NET_TX_LOCK across watchdog expiry, confirm under lock, then release.
        let guard = FileLock::lock(&lock_path).unwrap();
        let cfg = WatchdogConfig {
            tx_dir: tx_dir.clone(),
            tx_id: "tx-race-1".to_string(),
            lock_path: lock_path.clone(),
            sysroot: Some(root.clone()),
            timeout_ms: Some(80),
            deadline_mono_ms: None,
            hook_log: Some(hook_log.clone()),
        };
        let stop = Arc::new(AtomicBool::new(false));
        let handle = thread::spawn(move || run_watchdog_with_stop(&cfg, &stop));

        // Wait past watchdog expiry while still holding lock, then simulate confirm clearing manifest
        thread::sleep(Duration::from_millis(160));
        ferro_common::tx::cleanup_active_manifest_and_backups(&tx_dir);
        drop(guard);

        let res = handle.join().unwrap().unwrap();
        assert_eq!(res, WatchdogExit::Noop);
        assert!(fs::read_to_string(&net_path).unwrap().contains("10.99.99.1"));
        assert!(!hook_log.exists());

        let _ = fs::remove_dir_all(&root);
    }
}
