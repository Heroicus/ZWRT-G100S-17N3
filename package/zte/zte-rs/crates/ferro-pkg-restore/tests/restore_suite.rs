// SPDX-License-Identifier: GPL-2.0-only
//! Host unit + mock-APK integration test suite for `ferro-pkg-restore`
//! covering all 4 test groups from Wave 1 Pillar 3 specification.

use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;

use ferro_common::atomic_io;
use ferro_common::flock::FileLock;
use ferro_common::manifest::{
    GeoAssetEntry, PkgItemStatus, PkgRestoreManifest, RawBinaryEntry, RestoreOverallState,
    RestoreSource, TerminalReason, FERRO_APK_LOCK_PATH, FERRO_PKG_RESTORE_LOCK_PATH,
    PKG_RESTORE_MANIFEST_REL_PATH, PKG_RESTORE_MANIFEST_SCHEMA, PKG_RESTORE_STATE_REL_PATH,
};
use ferro_common::sha256::sha256_hex;
use ferro_pkg_restore::apk::{self, InstalledApkDb};
use ferro_pkg_restore::engine::{
    build_plan_json, run_cli, run_restore, RunOptions, RunReason,
};
use ferro_pkg_restore::manifest::{load_or_synthesize_manifest, ManifestDiscovery};
use ferro_pkg_restore::raw_bin::{verify_and_repair_raw_assets, verify_elf64_aarch64_header};
use ferro_pkg_restore::readiness::{
    check_proc_default_route, has_ipv4_default_route, has_ipv6_default_route, CmdOutput, SystemOps,
    BACKOFF_MAX_TOTAL_MS,
};
use ferro_pkg_restore::{
    bump_reconcile_gen, dismiss_restore_warnings, mark_package_removed_by_user,
    read_reconcile_gen, read_restore_status,
};

static TEST_SEQ: AtomicU64 = AtomicU64::new(0);

struct TempSysroot {
    root: PathBuf,
}

impl TempSysroot {
    fn new(tag: &str) -> Self {
        let id = TEST_SEQ.fetch_add(1, Ordering::Relaxed);
        let root = std::env::temp_dir().join(format!(
            "ferro-pkg-restore-test-{tag}-{}-{id}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(&root).unwrap();
        Self { root }
    }

    fn path(&self) -> &Path {
        &self.root
    }

    fn write(&self, rel: &str, content: &str) {
        let p = self.root.join(rel.trim_start_matches('/'));
        if let Some(parent) = p.parent() {
            fs::create_dir_all(parent).unwrap();
        }
        fs::write(&p, content).unwrap();
    }

    fn write_bytes(&self, rel: &str, bytes: &[u8]) {
        let p = self.root.join(rel.trim_start_matches('/'));
        if let Some(parent) = p.parent() {
            fs::create_dir_all(parent).unwrap();
        }
        fs::write(&p, bytes).unwrap();
    }

    fn write_manifest(&self, m: &PkgRestoreManifest) {
        self.write(PKG_RESTORE_MANIFEST_REL_PATH, &m.to_json_pretty());
    }

    fn setup_default_repos(&self) {
        self.write(
            "etc/apk/repositories.d/distfeeds.list",
            "https://downloads.openwrt.org/releases/25.12/packages/aarch64_generic/base/packages.adb\n",
        );
        self.write(
            "etc/apk/repositories.d/g100s-kmods.list",
            "https://heroicus.github.io/ZWRT-G100S-17N3/kmods/v6.0.0/packages.adb\n",
        );
        self.write("var/state/ntp_last_sync", "");
    }
}

impl Drop for TempSysroot {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.root);
    }
}

type CmdHandler = Box<dyn Fn(&str, &[String]) -> Result<CmdOutput, String> + Send + Sync>;

struct MockOps {
    has_route: bool,
    dns_ok: bool,
    now_secs: u64,
    overlay_avail: Option<u64>,
    sleeps: Mutex<Vec<Duration>>,
    commands: Mutex<Vec<(String, Vec<String>)>>,
    handler: Mutex<CmdHandler>,
}

impl MockOps {
    fn ready() -> Self {
        Self {
            has_route: true,
            dns_ok: true,
            now_secs: 1_766_620_500,
            overlay_avail: Some(64 * 1024 * 1024),
            sleeps: Mutex::new(Vec::new()),
            commands: Mutex::new(Vec::new()),
            handler: Mutex::new(Box::new(|_, _| Ok(CmdOutput::ok("OK: 100 distinct packages available\n")))),
        }
    }

    fn with_handler<F>(mut self, f: F) -> Self
    where
        F: Fn(&str, &[String]) -> Result<CmdOutput, String> + Send + Sync + 'static,
    {
        self.handler = Mutex::new(Box::new(f));
        self
    }

    fn recorded_commands(&self) -> Vec<(String, Vec<String>)> {
        self.commands.lock().unwrap().clone()
    }

    fn recorded_sleeps(&self) -> Vec<Duration> {
        self.sleeps.lock().unwrap().clone()
    }
}

impl SystemOps for MockOps {
    fn has_default_route(&self, _sysroot: &Path) -> bool {
        self.has_route
    }

    fn resolve_host(&self, _host: &str) -> bool {
        self.dns_ok
    }

    fn now_unix_secs(&self) -> u64 {
        self.now_secs
    }

    fn overlay_avail_bytes(&self, _sysroot: &Path) -> Option<u64> {
        self.overlay_avail
    }

    fn sleep(&self, duration: Duration) {
        self.sleeps.lock().unwrap().push(duration);
    }

    fn run_cmd(&self, program: &str, args: &[&str]) -> Result<CmdOutput, String> {
        let owned_args: Vec<String> = args.iter().map(|s| (*s).to_string()).collect();
        self.commands
            .lock()
            .unwrap()
            .push((program.to_string(), owned_args.clone()));
        let h = self.handler.lock().unwrap();
        h(program, &owned_args)
    }
}

fn make_manifest(pkgs: &[&str]) -> PkgRestoreManifest {
    PkgRestoreManifest {
        schema: PKG_RESTORE_MANIFEST_SCHEMA,
        source: RestoreSource::Sysupgrade,
        created_at: 1_766_620_000,
        from_version: "5.0.10".to_string(),
        from_kernel: "7.3.10".to_string(),
        from_vermagic: "0123456789abcdef0123456789abcdef".to_string(),
        board: "zte,g100s-17n3".to_string(),
        apk_world: pkgs.iter().map(|s| (*s).to_string()).collect(),
        disabled_services: Vec::new(),
        custom_apk_keys: Vec::new(),
        raw_binaries: Vec::new(),
        geo_assets: Vec::new(),
    }
}

fn fake_elf64_aarch64(machine: u16, extra: &[u8]) -> Vec<u8> {
    let mut buf = vec![0u8; 64];
    buf[0..4].copy_from_slice(b"\x7fELF");
    buf[4] = 2; // ELFCLASS64
    buf[5] = 1; // ELFDATA2LSB
    buf[6] = 1; // EV_CURRENT
    buf[18..20].copy_from_slice(&machine.to_le_bytes());
    buf.extend_from_slice(extra);
    buf
}

// ============================================================================
// GROUP 1: Manifest, Legacy Synthesis, Injection Rejection & ROM `P:`/`p:` Dedup
// ============================================================================

#[test]
fn group1_v1_manifest_and_rom_provides_dedup() {
    let env = TempSysroot::new("g1-provides");
    env.setup_default_repos();
    env.write_manifest(&make_manifest(&[
        "miniupnpd",
        "dnsmasq",
        "tailscale",
        "aria2",
    ]));
    env.write(
        "lib/apk/db/installed",
        concat!(
            "P:miniupnpd-nftables\n",
            "V:2.3.7-r1\n",
            "p:miniupnpd=2.3.7-r1\n\n",
            "P:dnsmasq-full\n",
            "V:2.90-r3\n",
            "p:dnsmasq=2.90-r3 dnsmasq-dhcpv6\n\n",
        ),
    );

    let ops = MockOps::ready();
    let res = run_restore(
        &RunOptions {
            reason: RunReason::Boot,
            sysroot: env.path().to_path_buf(),
        },
        &ops,
    );
    assert_eq!(res.exit_code, 0);
    let st = res.state.expect("state persisted");
    assert_eq!(st.state, RestoreOverallState::Completed);

    let by_name: HashMap<&str, &ferro_common::manifest::PkgItemState> =
        st.items.iter().map(|i| (i.name.as_str(), i)).collect();
    assert_eq!(by_name["miniupnpd"].status, PkgItemStatus::SatisfiedInRom);
    assert_eq!(
        by_name["miniupnpd"].detail.as_deref(),
        Some("provided by miniupnpd-nftables")
    );
    assert_eq!(by_name["dnsmasq"].status, PkgItemStatus::SatisfiedInRom);
    assert_eq!(by_name["tailscale"].status, PkgItemStatus::Installed);
    assert_eq!(by_name["aria2"].status, PkgItemStatus::Installed);

    // Ensure `apk add --` ONLY received the two missing packages
    let cmds = ops.recorded_commands();
    let add_cmd = cmds
        .iter()
        .find(|(_, a)| a.first().map(String::as_str) == Some("add"))
        .expect("expected batched apk add");
    assert_eq!(
        add_cmd.1,
        vec!["add", "--", "tailscale", "aria2"]
    );
}

#[test]
fn group1_legacy_world_synthesis_and_injection_rejection() {
    let env = TempSysroot::new("g1-legacy-inject");
    env.write(
        "etc/backup/user_world_packages.txt",
        concat!(
            "# comment line\n",
            "tailscale\n",
            "--allow-untrusted\n",
            "--repositories-file=/tmp/evil\n",
            "foo*\n",
            "../etc/passwd\n",
            "!negated-pkg\n",
            "pkg@edge\n",
            "multi token\n",
            "aria2\n",
            "tailscale\n",
        ),
    );
    env.write(
        "etc/backup/upgrade-preserved-skipped.txt",
        concat!(
            "Skipping offline preserve for /usr/bin/lucky: low /tmp or RAM\n",
            "Skipping offline preserve for /etc/mihomo/geoip.metadb: size exceeds budget\n",
        ),
    );
    env.write("etc/ferro/app-frpc.json", r#"{"enabled": false}"#);

    let ManifestDiscovery::Ready(loaded) = load_or_synthesize_manifest(env.path()).unwrap() else {
        panic!("expected synthesized legacy manifest");
    };
    assert_eq!(loaded.manifest.source, RestoreSource::LegacySynthesized);
    assert_eq!(loaded.manifest.apk_world, vec!["tailscale", "aria2"]);
    assert_eq!(loaded.rejected_tokens.len(), 7);
    assert!(loaded.rejected_tokens.iter().any(|t| t == "--allow-untrusted"));
    assert!(loaded.rejected_tokens.iter().any(|t| t == "foo*"));
    assert!(loaded.rejected_tokens.iter().any(|t| t == "../etc/passwd"));
    assert!(loaded.rejected_tokens.iter().any(|t| t == "!negated-pkg"));
    assert!(loaded.rejected_tokens.iter().any(|t| t == "pkg@edge"));
    assert!(loaded.manifest.disabled_services.contains(&"frpc".to_string()));
    assert_eq!(loaded.manifest.raw_binaries.len(), 1);
    assert_eq!(loaded.manifest.raw_binaries[0].id, "lucky");
    assert_eq!(loaded.manifest.raw_binaries[0].status, "skipped");
    assert_eq!(loaded.manifest.geo_assets.len(), 1);
    assert_eq!(loaded.manifest.geo_assets[0].path, "/etc/mihomo/geoip.metadb");
}

#[test]
fn group1_legacy_installed_packages_fallback_excludes_lib_sonames() {
    let env = TempSysroot::new("g1-legacy-inst");
    env.write(
        "etc/backup/installed_packages.txt",
        concat!(
            "base-files\trom\n",
            "libfoo1\toverlay\n",
            "libstdcpp6\toverlay\n",
            "tailscale\toverlay\n",
            "aria2\toverlay\n",
            "--evil-flag\toverlay\n",
        ),
    );

    let ManifestDiscovery::Ready(loaded) = load_or_synthesize_manifest(env.path()).unwrap() else {
        panic!("expected fallback manifest");
    };
    assert_eq!(loaded.manifest.apk_world, vec!["tailscale", "aria2"]);
    assert_eq!(loaded.rejected_tokens, vec!["--evil-flag"]);
}

#[test]
fn group1_poisoned_v1_manifest_rejected_and_legacy_done_respected() {
    let env = TempSysroot::new("g1-poison");
    let raw = make_manifest(&["tailscale"])
        .to_json_string()
        .replace("tailscale", "--allow-untrusted");
    env.write(PKG_RESTORE_MANIFEST_REL_PATH, &raw);
    assert!(load_or_synthesize_manifest(env.path()).is_err());

    let env2 = TempSysroot::new("g1-legacy-done");
    env2.write("etc/backup/user_world_packages.txt", "tailscale\n");
    env2.write("etc/backup/restore-user-packages.done", "");
    assert_eq!(
        load_or_synthesize_manifest(env2.path()).unwrap(),
        ManifestDiscovery::LegacyDone
    );
}

#[test]
fn group1_rom_apk_keys_unshadowed_preserving_custom_keys() {
    let env = TempSysroot::new("g1-keys");
    env.write("rom/etc/apk/keys/public-key.pem", "ROTATED-ROM-KEY\n");
    env.write("etc/apk/keys/public-key.pem", "STALE-OVERLAY-KEY\n");
    env.write("etc/apk/keys/thirdparty.pem", "CUSTOM-FEED-KEY\n");

    let restored = apk::ensure_rom_apk_keys_unshadowed(env.path()).unwrap();
    assert_eq!(restored, vec!["public-key.pem"]);
    assert_eq!(
        fs::read_to_string(env.path().join("etc/apk/keys/public-key.pem")).unwrap(),
        "ROTATED-ROM-KEY\n"
    );
    assert_eq!(
        fs::read_to_string(env.path().join("etc/apk/keys/thirdparty.pem")).unwrap(),
        "CUSTOM-FEED-KEY\n"
    );
}

// ============================================================================
// GROUP 2: Readiness Gate, Backoff Timing, Flock Contention & User-Uninstall
// ============================================================================

#[test]
fn group2_ipv4_only_and_ipv6_only_route_parsing() {
    let v4_lan_only = "\
Iface\tDestination\tGateway\tFlags\tRefCnt\tUse\tMetric\tMask\tMTU\tWindow\tIRTT
br-lan\t0001A8C0\t00000000\t0001\t0\t0\t0\t00FFFFFF\t0\t0\t0
lo\t00000000\t00000000\t0001\t0\t0\t0\t00000000\t0\t0\t0
";
    assert!(!has_ipv4_default_route(v4_lan_only));

    let v4_wan = "\
Iface\tDestination\tGateway\tFlags\tRefCnt\tUse\tMetric\tMask\tMTU\tWindow\tIRTT
pppoe-wan\t00000000\t0100000A\t0003\t0\t0\t0\t00000000\t0\t0\t0
";
    assert!(has_ipv4_default_route(v4_wan));

    // IPv6 reject route must NOT count
    let v6_reject = "00000000000000000000000000000000 00 00000000000000000000000000000000 00 00000000000000000000000000000000 ffffffff 00000001 00000000 00200201 lo\n";
    assert!(!has_ipv6_default_route(v6_reject));

    // IPv6-only WAN default route
    let v6_wan = "00000000000000000000000000000000 00 00000000000000000000000000000000 00 fe800000000000000000000000000001 00000200 00000001 00000000 00050003 pppoe-wan\n";
    assert!(has_ipv6_default_route(v6_wan));

    let env = TempSysroot::new("g2-v6only");
    env.write("proc/net/route", v4_lan_only);
    env.write("proc/net/ipv6_route", v6_wan);
    assert!(check_proc_default_route(env.path()));
}

#[test]
fn group2_dns_broken_while_route_present_bounded_backoff_under_65s() {
    let env = TempSysroot::new("g2-dns-broken");
    env.setup_default_repos();
    env.write_manifest(&make_manifest(&["tailscale"]));

    // Simulates ipsec-gw scenario: route/ICMP works, DNS fails -> MUST stay waiting_wan!
    let mut ops = MockOps::ready();
    ops.has_route = true;
    ops.dns_ok = false;

    let res = run_restore(
        &RunOptions {
            reason: RunReason::Boot,
            sysroot: env.path().to_path_buf(),
        },
        &ops,
    );
    assert_eq!(res.exit_code, 0);
    assert!(ops.recorded_commands().is_empty(), "apk must not be invoked when DNS fails");

    let sleeps = ops.recorded_sleeps();
    assert_eq!(sleeps.len(), 3, "expected 3-step bounded backoff");
    assert!((4_500..=5_500).contains(&sleeps[0].as_millis()));
    assert!((13_500..=16_500).contains(&sleeps[1].as_millis()));
    assert!((40_500..=49_500).contains(&sleeps[2].as_millis()));
    let total_ms: u128 = sleeps.iter().map(|d| d.as_millis()).sum();
    assert!(
        total_ms <= BACKOFF_MAX_TOTAL_MS as u128 && total_ms < 65_000,
        "total backoff {total_ms}ms must stay strictly < 65s"
    );

    let st = read_restore_status(env.path()).expect("status persisted");
    assert_eq!(st.state, RestoreOverallState::WaitingWan);
    assert_eq!(st.reason.as_deref(), Some("dns_unresolved"));

    // Boot reason encountering `no_default_route` must persist `waiting_wan` and exit IMMEDIATELY (0 sleeps)
    let env_boot = TempSysroot::new("g2-boot-no-route");
    env_boot.setup_default_repos();
    env_boot.write_manifest(&make_manifest(&["iperf3"]));
    let mut ops_no_route = MockOps::ready();
    ops_no_route.has_route = false;
    let res_boot = run_restore(
        &RunOptions {
            reason: RunReason::Boot,
            sysroot: env_boot.path().to_path_buf(),
        },
        &ops_no_route,
    );
    assert_eq!(res_boot.exit_code, 0);
    assert!(
        ops_no_route.recorded_sleeps().is_empty(),
        "--reason boot + no_default_route must exit with 0 sleeps"
    );
    let st_boot = read_restore_status(env_boot.path()).unwrap();
    assert_eq!(st_boot.state, RestoreOverallState::WaitingWan);
    assert_eq!(st_boot.reason.as_deref(), Some("no_default_route"));

    // Non-kmod convergence restores `g100s-kmods.list` cleanly and purges `/tmp/cache/apk/APKINDEX.*.tar.gz`
    let env_cache = TempSysroot::new("g2-cache-purge");
    env_cache.setup_default_repos();
    env_cache.write(
        "etc/apk/repositories.d/g100s-kmods.list",
        "https://heroicus.github.io/ZWRT-G100S-17N3/kmods/v6.0.2/packages.adb\n",
    );
    env_cache.write("tmp/cache/apk/APKINDEX.deadbeef.tar.gz", "cached-index");
    env_cache.write_manifest(&make_manifest(&["iperf3"]));
    let ops_ok = MockOps::ready();
    let res_ok = run_restore(
        &RunOptions {
            reason: RunReason::Iface,
            sysroot: env_cache.path().to_path_buf(),
        },
        &ops_ok,
    );
    assert_eq!(res_ok.exit_code, 0);
    assert!(env_cache
        .path()
        .join("etc/apk/repositories.d/g100s-kmods.list")
        .is_file());
    assert!(!env_cache
        .path()
        .join("tmp/cache/apk/APKINDEX.deadbeef.tar.gz")
        .exists());
}

#[test]
fn group2_clock_behind_build_epoch_and_apk_tls_error_waiting_ntp() {
    // Case A: Clock behind /rom/etc/openwrt_release mtime -> immediate WaitingNtp (0 sleeps)
    let env = TempSysroot::new("g2-ntp-clock");
    env.write(
        "etc/apk/repositories.d/distfeeds.list",
        "https://downloads.openwrt.org/releases/25.12/packages.adb\n",
    );
    env.write("rom/etc/openwrt_release", "DISTRIB_RELEASE='25.12'\n");
    env.write_manifest(&make_manifest(&["tailscale"]));

    let mut ops = MockOps::ready();
    ops.now_secs = 1_000_000; // far behind current file mtime

    let res = run_restore(
        &RunOptions {
            reason: RunReason::Boot,
            sysroot: env.path().to_path_buf(),
        },
        &ops,
    );
    assert_eq!(res.exit_code, 0);
    assert!(ops.recorded_sleeps().is_empty());
    assert!(ops.recorded_commands().is_empty());
    let st = read_restore_status(env.path()).unwrap();
    assert_eq!(st.state, RestoreOverallState::WaitingNtp);

    // Touch /var/state/ntp_last_sync and wake via NTP hotplug reason -> completes!
    env.write("var/state/ntp_last_sync", "");
    let ops2 = MockOps::ready();
    let res2 = run_restore(
        &RunOptions {
            reason: RunReason::Ntp,
            sysroot: env.path().to_path_buf(),
        },
        &ops2,
    );
    assert_eq!(res2.exit_code, 0);
    assert_eq!(
        read_restore_status(env.path()).unwrap().state,
        RestoreOverallState::Completed
    );

    // Case B: apk update returns TLS cert validity error -> immediate WaitingNtp
    let env_tls = TempSysroot::new("g2-ntp-tls");
    env_tls.setup_default_repos();
    env_tls.write_manifest(&make_manifest(&["tailscale"]));
    let ops_tls = MockOps::ready().with_handler(|_, args| {
        if args.first().map(String::as_str) == Some("update") {
            Ok(CmdOutput::err(
                1,
                "ERROR: https://downloads.openwrt.org/packages.adb: SSL certificate is not yet valid",
            ))
        } else {
            Ok(CmdOutput::ok(""))
        }
    });
    let res_tls = run_restore(
        &RunOptions {
            reason: RunReason::Boot,
            sysroot: env_tls.path().to_path_buf(),
        },
        &ops_tls,
    );
    assert_eq!(res_tls.exit_code, 0);
    assert!(ops_tls.recorded_sleeps().is_empty());
    let st_tls = read_restore_status(env_tls.path()).unwrap();
    assert_eq!(st_tls.state, RestoreOverallState::WaitingNtp);
    assert_eq!(st_tls.reason.as_deref(), Some("apk_tls_cert_time_error"));
}

#[test]
fn group2_flock_contention_and_concurrent_user_uninstall_never_reinstalled() {
    let env = TempSysroot::new("g2-flock");
    env.setup_default_repos();
    env.write_manifest(&make_manifest(&["tailscale", "aria2"]));

    // 1. Single-instance lock held -> immediate O(1) exit 0 no-op
    let inst_lock = FileLock::lock(
        &env.path()
            .join(FERRO_PKG_RESTORE_LOCK_PATH.trim_start_matches('/')),
    )
    .unwrap();
    let ops_busy = MockOps::ready();
    let busy_res = run_restore(
        &RunOptions {
            reason: RunReason::Iface,
            sysroot: env.path().to_path_buf(),
        },
        &ops_busy,
    );
    assert_eq!(busy_res.exit_code, 0);
    assert!(busy_res.skipped_busy);
    assert!(ops_busy.recorded_commands().is_empty());
    drop(inst_lock);

    // 2. Simulate pkg_mgr holding FERRO_APK_LOCK_PATH while uninstalling `tailscale`
    // and calling mark_package_removed_by_user (MUST NOT self-deadlock!).
    let apk_lock_path = env
        .path()
        .join(FERRO_APK_LOCK_PATH.trim_start_matches('/'));
    let pkg_mgr_lock = FileLock::lock(&apk_lock_path).unwrap();
    mark_package_removed_by_user(env.path(), "tailscale").unwrap();

    let sysroot_clone = env.path().to_path_buf();
    let ops = Arc::new(MockOps::ready());
    let ops_ref = Arc::clone(&ops);
    let restore_thread = thread::spawn(move || {
        run_restore(
            &RunOptions {
                reason: RunReason::Boot,
                sysroot: sysroot_clone,
            },
            ops_ref.as_ref(),
        )
    });

    // Give restore thread time to hit FERRO_APK_LOCK_PATH, then release pkg_mgr lock
    thread::sleep(Duration::from_millis(60));
    drop(pkg_mgr_lock);

    let res = restore_thread.join().unwrap();
    assert_eq!(res.exit_code, 0);

    // `tailscale` must remain RemovedByUser and NEVER be passed to `apk add`!
    let cmds = ops.recorded_commands();
    let add_cmd = cmds
        .iter()
        .find(|(_, a)| a.first().map(String::as_str) == Some("add"))
        .expect("expected apk add for aria2");
    assert_eq!(add_cmd.1, vec!["add", "--", "aria2"]);

    let st = read_restore_status(env.path()).unwrap();
    assert_eq!(st.state, RestoreOverallState::Completed);
    let ts = st.items.iter().find(|i| i.name == "tailscale").unwrap();
    assert_eq!(
        ts.status,
        PkgItemStatus::FailedTerminal(TerminalReason::RemovedByUser)
    );
    let aria = st.items.iter().find(|i| i.name == "aria2").unwrap();
    assert_eq!(aria.status, PkgItemStatus::Installed);
}

#[test]
fn group2_dismiss_warnings_and_manual_retry_preserves_user_removals() {
    let env = TempSysroot::new("g2-dismiss");
    env.setup_default_repos();
    env.write_manifest(&make_manifest(&["tailscale", "missing-pkg"]));

    let ops_fail = MockOps::ready().with_handler(|_, args| {
        if args.first().map(String::as_str) == Some("add") {
            if args.iter().any(|a| a == "missing-pkg") {
                return Ok(CmdOutput::err(
                    1,
                    "ERROR: unable to select packages:\n  missing-pkg (no such package):",
                ));
            }
        }
        Ok(CmdOutput::ok("OK: 100 distinct packages available\n"))
    });
    let res = run_restore(
        &RunOptions {
            reason: RunReason::Boot,
            sysroot: env.path().to_path_buf(),
        },
        &ops_fail,
    );
    assert_eq!(res.exit_code, 0);
    let st = read_restore_status(env.path()).unwrap();
    assert_eq!(st.state, RestoreOverallState::CompletedWithWarnings);
    assert!(!st.dismissed);

    // Verify 0600 permissions on persistent state
    let p_mode = atomic_io::file_mode(&env.path().join(PKG_RESTORE_STATE_REL_PATH));
    assert_eq!(p_mode, Some(0o600));

    // Dismiss warnings once -> true, second time -> false
    assert!(dismiss_restore_warnings(env.path()).unwrap());
    assert!(!dismiss_restore_warnings(env.path()).unwrap());
    assert!(read_restore_status(env.path()).unwrap().dismissed);

    // User removes tailscale
    mark_package_removed_by_user(env.path(), "tailscale").unwrap();

    // Boot trigger does NOT retry completed_with_warnings
    let ops_noop = MockOps::ready();
    let res_boot = run_restore(
        &RunOptions {
            reason: RunReason::Boot,
            sysroot: env.path().to_path_buf(),
        },
        &ops_noop,
    );
    assert!(res_boot.skipped_completed);
    assert!(ops_noop.recorded_commands().is_empty());

    // Manual retry retries missing-pkg, clears dismissed, but STILL skips RemovedByUser tailscale!
    let ops_manual = MockOps::ready();
    let res_manual = run_restore(
        &RunOptions {
            reason: RunReason::Manual,
            sysroot: env.path().to_path_buf(),
        },
        &ops_manual,
    );
    assert_eq!(res_manual.exit_code, 0);
    let add_cmd = ops_manual
        .recorded_commands()
        .into_iter()
        .find(|(_, a)| a.first().map(String::as_str) == Some("add"))
        .expect("manual retry should attempt missing-pkg");
    assert_eq!(add_cmd.1, vec!["add", "--", "missing-pkg"]);
    let st_after = read_restore_status(env.path()).unwrap();
    assert!(!st_after.dismissed);
    assert_eq!(st_after.state, RestoreOverallState::Completed);
}

// ============================================================================
// GROUP 3: Mock-APK Solver, Error Classification, Space Guard & Postinst Neutralization
// ============================================================================

#[test]
fn group3_partial_batch_failure_isolates_not_found_and_abi_mismatch() {
    let env = TempSysroot::new("g3-classify");
    env.setup_default_repos();
    env.write_manifest(&make_manifest(&[
        "tailscale",
        "nonexistent-pkg",
        "kmod-fs-btrfs",
    ]));

    let ops = MockOps::ready().with_handler(|_, args| {
        if args.first().map(String::as_str) == Some("update") {
            return Ok(CmdOutput::ok("OK: 12000 distinct packages available\n"));
        }
        if args.first().map(String::as_str) == Some("add") {
            if args.len() > 3 {
                return Ok(CmdOutput::err(1, "ERROR: solver failed on batch"));
            }
            match args.last().map(String::as_str) {
                Some("tailscale") => return Ok(CmdOutput::ok("OK: installed tailscale\n")),
                Some("nonexistent-pkg") => {
                    return Ok(CmdOutput::err(
                        1,
                        "ERROR: unable to select packages:\n  nonexistent-pkg (no such package):",
                    ));
                }
                Some("kmod-fs-btrfs") => {
                    return Ok(CmdOutput::err(
                        1,
                        "ERROR: unsatisfiable constraints:\n  kernel=7.3.10~deadbeef (missing)\n    required by: kmod-fs-btrfs-7.3.10-r1[kernel=7.3.10~deadbeef]",
                    ));
                }
                _ => {}
            }
        }
        Ok(CmdOutput::ok(""))
    });

    let res = run_restore(
        &RunOptions {
            reason: RunReason::Boot,
            sysroot: env.path().to_path_buf(),
        },
        &ops,
    );
    assert_eq!(res.exit_code, 0);
    let st = read_restore_status(env.path()).unwrap();
    assert_eq!(st.state, RestoreOverallState::CompletedWithWarnings);

    let by_name: HashMap<&str, PkgItemStatus> =
        st.items.iter().map(|i| (i.name.as_str(), i.status)).collect();
    assert_eq!(by_name["tailscale"], PkgItemStatus::Installed);
    assert_eq!(
        by_name["nonexistent-pkg"],
        PkgItemStatus::FailedTerminal(TerminalReason::NotFound)
    );
    assert_eq!(
        by_name["kmod-fs-btrfs"],
        PkgItemStatus::FailedTerminal(TerminalReason::AbiMismatch)
    );

    // Reboot must NOT retry terminal errors forever
    let ops_reboot = MockOps::ready();
    let res2 = run_restore(
        &RunOptions {
            reason: RunReason::Boot,
            sysroot: env.path().to_path_buf(),
        },
        &ops_reboot,
    );
    assert!(res2.skipped_completed);
    assert!(ops_reboot.recorded_commands().is_empty());
}

#[test]
fn group3_local_kmods_disabled_does_not_block_standard_packages() {
    let env = TempSysroot::new("g3-local-kmods");
    env.write(
        "etc/apk/repositories.d/distfeeds.list",
        "https://downloads.openwrt.org/releases/25.12/packages.adb\n",
    );
    env.write(
        "etc/apk/repositories.d/g100s-kmods.list",
        "# local kernel: https://heroicus.github.io/ZWRT-G100S-17N3/kmods/v5.0.10/packages.adb\n",
    );
    env.write("var/state/ntp_last_sync", "");
    env.write_manifest(&make_manifest(&[
        "kmod-fs-btrfs",
        "ddnsto",
        "prplmesh-helper",
        "tailscale",
    ]));

    let ops = MockOps::ready();
    let res = run_restore(
        &RunOptions {
            reason: RunReason::Boot,
            sysroot: env.path().to_path_buf(),
        },
        &ops,
    );
    assert_eq!(res.exit_code, 0);
    let st = read_restore_status(env.path()).unwrap();
    assert_eq!(st.state, RestoreOverallState::CompletedWithWarnings);

    let by_name: HashMap<&str, PkgItemStatus> =
        st.items.iter().map(|i| (i.name.as_str(), i.status)).collect();
    assert_eq!(
        by_name["kmod-fs-btrfs"],
        PkgItemStatus::FailedTerminal(TerminalReason::LocalKmodsDisabled)
    );
    assert_eq!(
        by_name["ddnsto"],
        PkgItemStatus::FailedTerminal(TerminalReason::LocalKmodsDisabled)
    );
    assert_eq!(
        by_name["prplmesh-helper"],
        PkgItemStatus::FailedTerminal(TerminalReason::LocalKmodsDisabled)
    );
    assert_eq!(by_name["tailscale"], PkgItemStatus::Installed);

    let add_cmd = ops
        .recorded_commands()
        .into_iter()
        .find(|(_, a)| a.first().map(String::as_str) == Some("add"))
        .expect("standard pkg tailscale must still be installed");
    assert_eq!(add_cmd.1, vec!["add", "--", "tailscale"]);
}

#[test]
fn group3_overlay_low_space_abort_standard_and_proxy_thresholds() {
    // 10 MiB < 12 MiB for standard package
    let env1 = TempSysroot::new("g3-nospace-std");
    env1.setup_default_repos();
    env1.write_manifest(&make_manifest(&["aria2"]));
    let mut ops1 = MockOps::ready();
    ops1.overlay_avail = Some(10 * 1024 * 1024);

    let res1 = run_restore(
        &RunOptions {
            reason: RunReason::Boot,
            sysroot: env1.path().to_path_buf(),
        },
        &ops1,
    );
    assert_eq!(res1.exit_code, 0);
    assert!(ops1.recorded_commands().is_empty());
    let st1 = read_restore_status(env1.path()).unwrap();
    assert_eq!(st1.state, RestoreOverallState::CompletedWithWarnings);
    assert_eq!(
        st1.items[0].status,
        PkgItemStatus::FailedTerminal(TerminalReason::NoSpace)
    );

    // 18 MiB >= 12 MiB but < 24 MiB for proxy package `sing-box`
    let env2 = TempSysroot::new("g3-nospace-proxy");
    env2.setup_default_repos();
    env2.write_manifest(&make_manifest(&["sing-box"]));
    let mut ops2 = MockOps::ready();
    ops2.overlay_avail = Some(18 * 1024 * 1024);

    let res2 = run_restore(
        &RunOptions {
            reason: RunReason::Boot,
            sysroot: env2.path().to_path_buf(),
        },
        &ops2,
    );
    assert_eq!(res2.exit_code, 0);
    assert!(ops2.recorded_commands().is_empty());
    assert_eq!(
        read_restore_status(env2.path()).unwrap().items[0].status,
        PkgItemStatus::FailedTerminal(TerminalReason::NoSpace)
    );
}

#[test]
fn group3_default_postinst_neutralization_stops_and_disables_disabled_and_proxy_services() {
    let env = TempSysroot::new("g3-postinst");
    env.setup_default_repos();
    let mut m = make_manifest(&["samba4-server", "adguardhome", "frpc", "sing-box"]);
    m.disabled_services = vec!["samba4".to_string()];
    env.write_manifest(&m);

    env.write(
        "etc/config/adguardhome",
        "config adguardhome 'main'\n\toption enabled '0'\n",
    );
    env.write("etc/ferro/app-frpc.json", r#"{"enabled": false}"#);
    env.write("etc/ferro/proxy-sing-box.json", r#"{"enabled": true}"#);

    let root_for_mock = env.path().to_path_buf();
    let ops = MockOps::ready().with_handler(move |_, args| {
        if args.first().map(String::as_str) == Some("add") {
            // Simulate apk installing init scripts and recording them in /lib/apk/db/installed
            for svc in ["samba4", "adguardhome", "frpc", "sing-box"] {
                let p = root_for_mock.join(format!("etc/init.d/{svc}"));
                fs::create_dir_all(p.parent().unwrap()).unwrap();
                fs::write(&p, "#!/bin/sh\n").unwrap();
            }
            let db_path = root_for_mock.join("lib/apk/db/installed");
            fs::create_dir_all(db_path.parent().unwrap()).unwrap();
            fs::write(
                &db_path,
                concat!(
                    "P:samba4-server\nF:etc/init.d\nR:samba4\n\n",
                    "P:adguardhome\nF:etc/init.d\nR:adguardhome\n\n",
                    "P:frpc\nF:etc/init.d\nR:frpc\n\n",
                    "P:sing-box\nF:etc/init.d\nR:sing-box\n\n",
                ),
            )
            .unwrap();
        }
        Ok(CmdOutput::ok("OK\n"))
    });

    let res = run_restore(
        &RunOptions {
            reason: RunReason::Boot,
            sysroot: env.path().to_path_buf(),
        },
        &ops,
    );
    assert_eq!(res.exit_code, 0);

    let cmds = ops.recorded_commands();
    let has_call = |svc: &str, action: &str| {
        cmds.iter()
            .any(|(prog, a)| prog.ends_with(&format!("/etc/init.d/{svc}")) && a == &[action])
    };

    // All three disabled services MUST be stopped & disabled, NEVER started
    for svc in ["samba4", "adguardhome", "frpc"] {
        assert!(has_call(svc, "stop"), "{svc} must be stopped after default_postinst");
        assert!(has_call(svc, "disable"), "{svc} must be disabled after default_postinst");
        assert!(!has_call(svc, "start"), "{svc} must NEVER be started");
    }

    // Ferro-managed sing-box stock init MUST be stopped pending Stage 4 ferro-apid reconcile
    assert!(has_call("sing-box", "stop"));
    assert!(!has_call("sing-box", "start"));
    assert_eq!(read_reconcile_gen(env.path()), 1);
}

// ============================================================================
// GROUP 4: Raw Binaries, `K*` Symlink Repair, 4-Stage Ordering & Concurrent Gen Counter
// ============================================================================

#[test]
fn group4_raw_binary_elf64_sha256_init_repair_and_skipped_reporting() {
    let env = TempSysroot::new("g4-rawbin");
    env.setup_default_repos();

    let mihomo_bytes = fake_elf64_aarch64(183, b"mihomo-aarch64-payload");
    let mihomo_sha = sha256_hex(&mihomo_bytes);
    env.write_bytes("usr/sbin/mihomo", &mihomo_bytes);
    // Init script wrongly hardcoded /usr/bin/mihomo instead of /usr/sbin/mihomo
    env.write(
        "etc/init.d/mihomo",
        "#!/bin/sh /etc/rc.common\nSTART=99\nSTOP=10\nstart_service() {\n\t[ -x /usr/bin/mihomo ] || return 0\n\tprocd_set_param command /usr/bin/mihomo -d /etc/mihomo\n}\n",
    );

    // Wrong arch (x86_64 = 62) binary for corruption detection
    let bad_elf = fake_elf64_aarch64(62, b"x86-binary");
    assert!(verify_elf64_aarch64_header(&bad_elf).is_err());
    assert!(verify_elf64_aarch64_header(&mihomo_bytes).is_ok());

    let mut manifest = make_manifest(&[]);
    manifest.raw_binaries = vec![
        RawBinaryEntry {
            id: "mihomo".to_string(),
            path: "/usr/sbin/mihomo".to_string(),
            sha256: Some(mihomo_sha),
            size: mihomo_bytes.len() as u64,
            status: "preserved".to_string(),
            skip_reason: None,
            init_script: Some("/etc/init.d/mihomo".to_string()),
            enabled: true,
        },
        RawBinaryEntry {
            id: "lucky".to_string(),
            path: "/usr/bin/lucky".to_string(),
            sha256: None,
            size: 12_000_000,
            status: "skipped".to_string(),
            skip_reason: Some("low_tmp_budget".to_string()),
            init_script: Some("/etc/init.d/lucky".to_string()),
            enabled: true,
        },
    ];
    manifest.geo_assets = vec![GeoAssetEntry {
        path: "/etc/mihomo/geoip.metadb".to_string(),
        sha256: None,
        size: 4_000_000,
        status: "skipped".to_string(),
        skip_reason: Some("low_tmp_budget".to_string()),
    }];
    env.write_manifest(&manifest);

    let root_clone = env.path().to_path_buf();
    let ops = MockOps::ready().with_handler(move |prog, args| {
        // Simulate OpenWrt rc.common `enable` creating BOTH S99mihomo and K10mihomo
        if prog.ends_with("/etc/init.d/mihomo") && args == ["enable"] {
            let rc_dir = root_clone.join("etc/rc.d");
            fs::create_dir_all(&rc_dir).unwrap();
            fs::write(rc_dir.join("S99mihomo"), "").unwrap();
            fs::write(rc_dir.join("K10mihomo"), "").unwrap();
        }
        Ok(CmdOutput::ok(""))
    });

    let res = run_restore(
        &RunOptions {
            reason: RunReason::Boot,
            sysroot: env.path().to_path_buf(),
        },
        &ops,
    );
    assert_eq!(res.exit_code, 0);

    // Init script binary path was repaired to /usr/sbin/mihomo
    let repaired_init = fs::read_to_string(env.path().join("etc/init.d/mihomo")).unwrap();
    assert!(repaired_init.contains("/usr/sbin/mihomo"));
    assert!(!repaired_init.contains("/usr/bin/mihomo"));

    // Both S* and K* links restored via `<init> enable`
    assert!(env.path().join("etc/rc.d/S99mihomo").exists());
    assert!(env.path().join("etc/rc.d/K10mihomo").exists());

    // State reflects verified mihomo, needs_manual_upload lucky, skipped_geo geoip
    let st = read_restore_status(env.path()).unwrap();
    assert_eq!(st.state, RestoreOverallState::CompletedWithWarnings);
    assert_eq!(st.raw_binaries[0].status, "verified");
    assert_eq!(st.raw_binaries[1].status, "needs_manual_upload");
    assert_eq!(
        st.raw_binaries[1].skip_reason.as_deref(),
        Some("low_tmp_budget")
    );
    assert_eq!(st.geo_assets[0].status, "skipped_geo");

    // Verify SHA-256 tamper detection marks corrupted and does NOT call enable
    let env_bad = TempSysroot::new("g4-rawbin-bad");
    env_bad.write_bytes("usr/bin/mihomo", &mihomo_bytes);
    env_bad.write("etc/init.d/mihomo", "#!/bin/sh\n");
    let mut bad_m = make_manifest(&[]);
    bad_m.raw_binaries = vec![RawBinaryEntry {
        id: "mihomo".to_string(),
        path: "/usr/bin/mihomo".to_string(),
        sha256: Some("0".repeat(64)),
        size: mihomo_bytes.len() as u64,
        status: "preserved".to_string(),
        skip_reason: None,
        init_script: Some("/etc/init.d/mihomo".to_string()),
        enabled: true,
    }];
    let mut bad_st = ferro_common::manifest::PkgRestoreState {
        schema: 1,
        state: RestoreOverallState::Running,
        reason: None,
        updated_at: 0,
        dismissed: false,
        npu_offload_rearmed: false,
        items: Vec::new(),
        raw_binaries: bad_m.raw_binaries.clone(),
        geo_assets: Vec::new(),
    };
    let ops_bad = MockOps::ready();
    verify_and_repair_raw_assets(env_bad.path(), &bad_m, &mut bad_st, &ops_bad);
    assert_eq!(bad_st.raw_binaries[0].status, "corrupted");
    assert!(ops_bad.recorded_commands().is_empty());
}

#[test]
fn group4_four_stage_topological_ordering_kmod_fs_block_mount_before_aria2() {
    let env = TempSysroot::new("g4-stages");
    env.setup_default_repos();
    // Intentionally place aria2 BEFORE kmod-fs-btrfs to verify topological stage ordering!
    env.write_manifest(&make_manifest(&[
        "aria2",
        "kmod-fs-btrfs",
        "kmod-usb-net-rtl8152",
        "ddnsto",
        "rp-pppoe-server",
        "zerotier",
    ]));

    for svc in [
        "aria2",
        "ddnsto",
        "pppoe-server",
        "zerotier",
        "zx279133-wan-ports",
        "sqm-npu",
    ] {
        env.write(&format!("etc/init.d/{svc}"), "#!/bin/sh\n");
    }
    env.write(
        "etc/config/aria2",
        "config aria2 'main'\n\toption enabled '1'\n",
    );
    // ddnsto enabled but empty token -> MUST NOT start!
    env.write(
        "etc/config/ddnsto",
        "config ddnsto\n\toption enabled '1'\n\toption token ''\n",
    );
    // zerotier enabled but mock start fails -> MUST NOT falsely log "started restored service"
    env.write(
        "etc/config/zerotier",
        "config zerotier 'sample'\n\toption enabled '1'\n",
    );

    let ops = MockOps::ready().with_handler(|prog, args| {
        if prog.ends_with("/etc/init.d/zerotier") && args == ["start"] {
            return Ok(CmdOutput::err(1, "zerotier daemon failed"));
        }
        Ok(CmdOutput::ok("OK\n"))
    });

    let res = run_restore(
        &RunOptions {
            reason: RunReason::Boot,
            sysroot: env.path().to_path_buf(),
        },
        &ops,
    );
    assert_eq!(res.exit_code, 0);

    let cmds = ops.recorded_commands();
    let idx_of = |needle_prog: &str, needle_args: &[&str]| -> Option<usize> {
        cmds.iter().position(|(p, a)| {
            p.ends_with(needle_prog)
                && a.iter().map(String::as_str).collect::<Vec<_>>() == needle_args
        })
    };

    let idx_kmodloader = idx_of("kmodloader", &[]).expect("Stage 1 kmodloader");
    let idx_block_mount = idx_of("block", &["mount"]).expect("Stage 1 block mount");
    let idx_wan_ports =
        idx_of("/etc/init.d/zx279133-wan-ports", &["reload"]).expect("Stage 2 wan-ports");
    let idx_sqm_reload = idx_of("/etc/init.d/sqm-npu", &["reload"]).expect("Stage 2 sqm-npu");
    let idx_aria2_start = idx_of("/etc/init.d/aria2", &["start"]).expect("Stage 3 aria2 start");

    assert!(idx_kmodloader < idx_block_mount, "kmodloader must precede block mount");
    assert!(
        idx_block_mount < idx_aria2_start,
        "Stage 1 block mount MUST precede Stage 3 aria2 start"
    );
    assert!(
        idx_wan_ports < idx_aria2_start && idx_sqm_reload < idx_aria2_start,
        "Stage 2 network/QoS reloads MUST precede Stage 3 apps"
    );

    // ddnsto (empty token) and pppoe-server (reconciled by gateway_opt in Stage 4) MUST NOT be started directly
    assert!(idx_of("/etc/init.d/ddnsto", &["start"]).is_none());
    assert!(idx_of("/etc/init.d/pppoe-server", &["start"]).is_none());

    // Failing zerotier start must log failure, NEVER falsely log "started restored service: zerotier"
    assert!(
        !res.logs
            .iter()
            .any(|l| l.contains("started restored service: zerotier")),
        "must not falsely log started on failure"
    );
    assert!(
        res.logs
            .iter()
            .any(|l| l.contains("failed starting restored service 'zerotier'")),
        "must log actual failure status"
    );

    // Stage 4 bumped /run/ferro/reconcile-apps.gen
    assert_eq!(res.reconcile_gen, Some(1));
    assert_eq!(read_reconcile_gen(env.path()), 1);
}

#[test]
fn group4_all_satisfied_in_rom_bumps_reconcile_gen_and_concurrent_bumps_never_lose_wakeups() {
    let env = TempSysroot::new("g4-reconcile-gen");
    env.setup_default_repos();
    env.write_manifest(&make_manifest(&["tailscale"]));
    env.write("lib/apk/db/installed", "P:tailscale\nV:1.78.0-r1\n\n");

    let ops = MockOps::ready();
    let res = run_restore(
        &RunOptions {
            reason: RunReason::Boot,
            sysroot: env.path().to_path_buf(),
        },
        &ops,
    );
    assert_eq!(res.exit_code, 0);
    assert!(ops.recorded_commands().is_empty());
    assert_eq!(
        read_reconcile_gen(env.path()),
        1,
        "reconcile-apps.gen MUST still bump when all packages are SatisfiedInRom"
    );

    // Stress-test concurrent bumps across 8 threads × 25 bumps = 200 additional increments
    let root = Arc::new(env.path().to_path_buf());
    let mut handles = Vec::new();
    for _ in 0..8 {
        let r = Arc::clone(&root);
        handles.push(thread::spawn(move || {
            for _ in 0..25 {
                bump_reconcile_gen(&r).unwrap();
            }
        }));
    }
    for h in handles {
        h.join().unwrap();
    }
    assert_eq!(
        read_reconcile_gen(env.path()),
        201,
        "atomic flocked reconcile-apps.gen must lose ZERO concurrent wakeups"
    );
}

#[test]
fn group4_cli_plan_status_run_and_apk_db_init_script_parser() {
    let env = TempSysroot::new("g4-cli");
    env.write_manifest(&make_manifest(&["miniupnpd"]));
    env.write(
        "lib/apk/db/installed",
        "P:miniupnpd-nftables\np:miniupnpd=2.3.7\nF:etc/init.d\nR:miniupnpd\n\n",
    );

    let db = InstalledApkDb::load(env.path());
    assert!(db.is_satisfied("miniupnpd"));
    assert_eq!(db.init_scripts_for("miniupnpd-nftables"), &["miniupnpd"]);

    let plan_raw = build_plan_json(env.path()).unwrap();
    assert!(plan_raw.contains("satisfied_in_rom"));

    let root_s = env.path().to_string_lossy().into_owned();
    assert_eq!(run_cli(&["ferro-pkg-restore".into(), "--help".into()]), 0);
    assert_eq!(
        run_cli(&[
            "ferro-pkg-restore".into(),
            "plan".into(),
            "--root".into(),
            root_s.clone()
        ]),
        0
    );
    assert_eq!(
        run_cli(&[
            "ferro-pkg-restore".into(),
            "status".into(),
            "--root".into(),
            root_s.clone()
        ]),
        0
    );
    assert_eq!(
        run_cli(&[
            "ferro-pkg-restore".into(),
            "run".into(),
            "--reason".into(),
            "boot".into(),
            "--root".into(),
            root_s.clone()
        ]),
        0
    );
    assert_eq!(
        read_restore_status(env.path()).unwrap().state,
        RestoreOverallState::Completed
    );
    assert_eq!(read_reconcile_gen(env.path()), 1);
}

#[test]
fn group3_transient_network_error_recovers_after_bounded_backoff_and_ddnsto_starts_with_token() {
    let env = TempSysroot::new("g3-transient-recover");
    env.setup_default_repos();
    env.write_manifest(&make_manifest(&["ddnsto"]));
    env.write("etc/init.d/ddnsto", "#!/bin/sh\n");
    env.write(
        "etc/config/ddnsto",
        "config ddnsto\n\toption enabled '1'\n\toption token 'valid-token-xyz'\n",
    );

    let attempts = Arc::new(AtomicU64::new(0));
    let attempts_c = Arc::clone(&attempts);
    let ops = MockOps::ready().with_handler(move |_, args| {
        if args.first().map(String::as_str) == Some("add") {
            let n = attempts_c.fetch_add(1, Ordering::Relaxed);
            if n < 2 {
                return Ok(CmdOutput::err(
                    1,
                    "ERROR: https://heroicus.github.io/...: temporary error (try again later)",
                ));
            }
        }
        Ok(CmdOutput::ok("OK: 100 distinct packages available\n"))
    });

    let res = run_restore(
        &RunOptions {
            reason: RunReason::Boot,
            sysroot: env.path().to_path_buf(),
        },
        &ops,
    );
    assert_eq!(res.exit_code, 0);
    assert_eq!(ops.recorded_sleeps().len(), 1, "recovered after first backoff");
    let st = read_restore_status(env.path()).unwrap();
    assert_eq!(st.state, RestoreOverallState::Completed);
    assert_eq!(st.items[0].status, PkgItemStatus::Installed);

    // ddnsto with non-empty token MUST start in Stage 3
    let cmds = ops.recorded_commands();
    assert!(cmds
        .iter()
        .any(|(p, a)| p.ends_with("/etc/init.d/ddnsto") && a == &["start"]));
}

#[test]
fn group3_apk_update_all_repos_fail_local_distinct_count_never_marks_not_found() {
    let env = TempSysroot::new("g3-update-full-outage");
    env.setup_default_repos();
    env.write_manifest(&make_manifest(&["tailscale", "aria2"]));
    // 3 locally installed ROM packages
    env.write(
        "lib/apk/db/installed",
        "P:base-files\nV:1\n\nP:busybox\nV:1\n\nP:zte-core\nV:1\n\n",
    );

    // apk-tools v3 prints `<E> errors; <local_count> distinct packages available` even when
    // every remote repository fetch failed transiently!
    let ops_outage = MockOps::ready().with_handler(|_, args| {
        if args.first().map(String::as_str) == Some("update") {
            return Ok(CmdOutput {
                exit_code: 1,
                stdout: "fetch https://downloads.openwrt.org/packages.adb\n2 errors; 3 distinct packages available\n".to_string(),
                stderr: "ERROR: https://downloads.openwrt.org/packages.adb: temporary error (try again later)\n".to_string(),
            });
        }
        panic!("apk add must NOT be invoked when apk update loaded zero remote indexes: {args:?}");
    });

    let res = run_restore(
        &RunOptions {
            reason: RunReason::Boot,
            sysroot: env.path().to_path_buf(),
        },
        &ops_outage,
    );
    assert_eq!(res.exit_code, 0);
    assert_eq!(ops_outage.recorded_sleeps().len(), 3);
    let st = read_restore_status(env.path()).unwrap();
    assert_eq!(
        st.state,
        RestoreOverallState::Pending,
        "full feed outage must stay retryable Pending, never CompletedWithWarnings"
    );
    for item in &st.items {
        assert_eq!(
            item.status,
            PkgItemStatus::FailedTransient,
            "{} must remain FailedTransient, never FailedTerminal(NotFound)",
            item.name
        );
    }

    // Subsequent iface wakeup after feeds recover succeeds completely
    let ops_ok = MockOps::ready();
    let res2 = run_restore(
        &RunOptions {
            reason: RunReason::Iface,
            sysroot: env.path().to_path_buf(),
        },
        &ops_ok,
    );
    assert_eq!(res2.exit_code, 0);
    let st2 = read_restore_status(env.path()).unwrap();
    assert_eq!(st2.state, RestoreOverallState::Completed);
    assert!(st2.items.iter().all(|i| i.status == PkgItemStatus::Installed));
}

#[test]
fn group3_apk_update_partial_transient_outage_defers_not_found_to_transient() {
    let env = TempSysroot::new("g3-update-partial-outage");
    env.setup_default_repos();
    env.write_manifest(&make_manifest(&["tailscale", "ddnsto"]));
    env.write(
        "lib/apk/db/installed",
        "P:base-files\nV:1\n\nP:busybox\nV:1\n\n",
    );

    let ops = MockOps::ready().with_handler(|_, args| {
        if args.first().map(String::as_str) == Some("update") {
            return Ok(CmdOutput {
                exit_code: 1,
                stdout: "1 errors; 12400 distinct packages available\n".to_string(),
                stderr: "ERROR: https://heroicus.github.io/kmods/packages.adb: temporary error (try again later)\n".to_string(),
            });
        }
        if args.first().map(String::as_str) == Some("add") {
            if args.len() > 3 {
                return Ok(CmdOutput::err(1, "ERROR: unable to select packages:\n  ddnsto (no such package):"));
            }
            if args.last().map(String::as_str) == Some("tailscale") {
                return Ok(CmdOutput::ok("OK: installed tailscale\n"));
            }
            if args.last().map(String::as_str) == Some("ddnsto") {
                return Ok(CmdOutput::err(
                    1,
                    "ERROR: unable to select packages:\n  ddnsto (no such package):",
                ));
            }
        }
        Ok(CmdOutput::ok(""))
    });

    let res = run_restore(
        &RunOptions {
            reason: RunReason::Boot,
            sysroot: env.path().to_path_buf(),
        },
        &ops,
    );
    assert_eq!(res.exit_code, 0);
    let st = read_restore_status(env.path()).unwrap();
    assert_eq!(st.state, RestoreOverallState::Pending);
    let by_name: HashMap<&str, PkgItemStatus> =
        st.items.iter().map(|i| (i.name.as_str(), i.status)).collect();
    assert_eq!(by_name["tailscale"], PkgItemStatus::Installed);
    assert_eq!(
        by_name["ddnsto"],
        PkgItemStatus::FailedTransient,
        "NotFound during partial transient apk update must downgrade to FailedTransient"
    );
}

#[test]
fn group1_legacy_disabled_services_snapshot_neutralizes_postinst_after_boot_deletes_10_disable() {
    let env = TempSysroot::new("g1-legacy-disabled-snap");
    env.setup_default_repos();
    // Legacy v5.0.10 -> v6.0 upgrade: no pkg-restore-manifest.json and 10_disable_services
    // was already deleted by S10boot, leaving ferro-migrate's snapshot file.
    env.write("etc/backup/user_world_packages.txt", "samba4-server\n");
    env.write(
        "etc/backup/legacy-disabled-services.txt",
        "# snapshotted by ferro-migrate\nsamba4\n--invalid-flag\n",
    );

    let ManifestDiscovery::Ready(loaded) = load_or_synthesize_manifest(env.path()).unwrap() else {
        panic!("expected legacy manifest");
    };
    assert_eq!(loaded.manifest.disabled_services, vec!["samba4"]);

    let root_for_mock = env.path().to_path_buf();
    let ops = MockOps::ready().with_handler(move |_, args| {
        if args.first().map(String::as_str) == Some("add") {
            let init = root_for_mock.join("etc/init.d/samba4");
            fs::create_dir_all(init.parent().unwrap()).unwrap();
            fs::write(&init, "#!/bin/sh\n").unwrap();
            let db = root_for_mock.join("lib/apk/db/installed");
            fs::create_dir_all(db.parent().unwrap()).unwrap();
            fs::write(&db, "P:samba4-server\nF:etc/init.d\nR:samba4\n\n").unwrap();
        }
        Ok(CmdOutput::ok("OK: 100 distinct packages available\n"))
    });

    let res = run_restore(
        &RunOptions {
            reason: RunReason::Boot,
            sysroot: env.path().to_path_buf(),
        },
        &ops,
    );
    assert_eq!(res.exit_code, 0);
    let cmds = ops.recorded_commands();
    assert!(cmds
        .iter()
        .any(|(p, a)| p.ends_with("/etc/init.d/samba4") && a == &["stop"]));
    assert!(cmds
        .iter()
        .any(|(p, a)| p.ends_with("/etc/init.d/samba4") && a == &["disable"]));
    assert!(!cmds
        .iter()
        .any(|(p, a)| p.ends_with("/etc/init.d/samba4") && a == &["start"]));
}

#[test]
fn group1_10_disable_services_parses_single_quoted_v6_and_unquoted_legacy_lines() {
    let env = TempSysroot::new("g1-disable-quoted");
    env.write("etc/backup/user_world_packages.txt", "samba4-server\n");
    env.write(
        "etc/uci-defaults/10_disable_services",
        concat!(
            "#!/bin/sh\n",
            "'/etc/init.d/zx279133-wan-ports' disable\n",
            "/etc/init.d/cron disable\n",
            "\"/etc/init.d/samba4\" disable\n",
            "'/etc/init.d/aria2' disable 2>/dev/null || true\n",
            "'/etc/init.d/good' enable\n",
            "'/etc/init.d/foo'\\''bar' disable\n",
            "'/etc/init.d/../evil' disable\n",
        ),
    );

    let ManifestDiscovery::Ready(loaded) = load_or_synthesize_manifest(env.path()).unwrap() else {
        panic!("expected synthesized manifest");
    };
    assert_eq!(
        loaded.manifest.disabled_services,
        vec!["zx279133-wan-ports", "cron", "samba4", "aria2"]
    );
}

// ============================================================================
// GROUP 5: Transitive APK Dependency Verification & Partial Transaction Recovery
// ============================================================================

#[test]
fn group3_apk_db_transitive_dependencies_provides_so_tokens_conflicts_and_cycles() {
    // 1. Exact v5.0.12 live partial-DB state: P:iperf3 (D:libc libiperf3) with libiperf3 absent.
    let partial_db_raw = concat!(
        "P:libgcc1\nV:14.3.0-r5\np:libgcc\n\n",
        "P:libc\nV:1.2.5-r5\nD:libgcc1\np:libc-any so:libc.so.6=0\n\n",
        "P:iperf3\nV:3.22-r1\nD:libc libiperf3\np:iperf3-any\n\n",
    );
    let partial_db = InstalledApkDb::parse(partial_db_raw);
    assert!(partial_db.is_satisfied("iperf3"));
    assert_eq!(
        partial_db.is_transitively_satisfied("iperf3"),
        Err(vec!["libiperf3".to_string()])
    );

    // 2. Once libiperf3 is installed, transitive check succeeds.
    let complete_db_raw = format!(
        "{partial_db_raw}P:libiperf3\nV:3.22-r1\nD:libc\np:so:libiperf.so.0=0.0.0\n\n"
    );
    let complete_db = InstalledApkDb::parse(&complete_db_raw);
    assert_eq!(complete_db.is_transitively_satisfied("iperf3"), Ok(()));

    // 3. Virtual `p:` provides, version operators (>=, <=, =, ~, <, >, @), conflict `!foo`,
    //    `so:` and `cmd:` tokens, and 2-hop transitive checks.
    let rich_db_raw = concat!(
        "P:libc\nV:1.2.5-r5\np:so:libc.so.6=0\n\n",
        "P:busybox\nV:1.37.0-r6\nD:libc\n\n",
        "P:ucode\nV:2025.01.01-r1\nD:libc\n\n",
        "P:kernel\nV:7.3.10-r31\nD:libc\n\n",
        "P:nftables-json\nV:1.1.6-r4\np:nftables=1.1.6-r4\nD:libc\n\n",
        "P:firewall4\nV:2025.03.17-r6\n",
        "p:uci-firewall=2025.03.17~b6e51575-r6\n",
        "D:so:libc.so.6=0 cmd:busybox nftables>=1.1.0 ucode>=2022.03.22 kernel=7.3.10~abc !zmeshd<1.1.0-r17\n\n",
        "P:broken-so-app\nV:1.0\nD:so:libc.so.6 so:libmissing.so.0>=1.0\n\n",
        "P:two-hop-app\nV:1.0\nD:mid-lib\n\n",
        "P:mid-lib\nV:1.0\nD:missing-leaf<=2.0\n\n",
    );
    let rich_db = InstalledApkDb::parse(rich_db_raw);
    assert_eq!(rich_db.is_transitively_satisfied("firewall4"), Ok(()));
    assert_eq!(rich_db.is_transitively_satisfied("uci-firewall"), Ok(()));
    assert_eq!(
        rich_db.is_transitively_satisfied("broken-so-app"),
        Err(vec!["so:libmissing.so.0".to_string()])
    );
    assert_eq!(
        rich_db.is_transitively_satisfied("two-hop-app"),
        Err(vec!["missing-leaf".to_string()])
    );

    // 4. Dependency cycle safety (both satisfied cycle and cycle with a missing leaf).
    let cycle_db = InstalledApkDb::parse(concat!(
        "P:cyc-a\nD:cyc-b\n\n",
        "P:cyc-b\nD:cyc-a\n\n",
        "P:cyc-bad-a\nD:cyc-bad-b\n\n",
        "P:cyc-bad-b\nD:cyc-bad-a missing-in-cycle\n\n",
    ));
    assert_eq!(cycle_db.is_transitively_satisfied("cyc-a"), Ok(()));
    assert_eq!(
        cycle_db.is_transitively_satisfied("cyc-bad-a"),
        Err(vec!["missing-in-cycle".to_string()])
    );
}

#[test]
fn group3_partial_apk_transaction_step_c_recovers_via_apk_fix() {
    let env = TempSysroot::new("g3-partial-fix-ok");
    env.setup_default_repos();
    env.write_manifest(&make_manifest(&["iperf3"]));
    env.write(
        "lib/apk/db/installed",
        "P:libgcc1\nV:14.3.0-r5\n\nP:libc\nV:1.2.5-r5\nD:libgcc1\n\n",
    );

    let root_for_mock = env.path().to_path_buf();
    let ops = MockOps::ready().with_handler(move |_, args| {
        let db_path = root_for_mock.join("lib/apk/db/installed");
        match args.first().map(String::as_str) {
            Some("update") => Ok(CmdOutput::ok("OK: 12000 distinct packages available\n")),
            Some("add") => {
                // Reproduce live apk-tools 3.0.5 partial transaction:
                // writes P:iperf3 (D:libc libiperf3) WITHOUT libiperf3, then exits non-zero.
                let mut cur = fs::read_to_string(&db_path).unwrap_or_default();
                if !cur.contains("P:iperf3\n") {
                    cur.push_str("P:iperf3\nV:3.22-r1\nD:libc libiperf3\np:iperf3-any\n\n");
                    fs::write(&db_path, cur).unwrap();
                }
                Ok(CmdOutput::err(
                    1,
                    "ERROR: transient partial transaction after writing iperf3",
                ))
            }
            Some("fix") => {
                assert!(
                    !args.iter().any(|a| a == "--no-network"),
                    "apk fix must NEVER pass --no-network when pulling missing transitive deps"
                );
                let mut cur = fs::read_to_string(&db_path).unwrap_or_default();
                if !cur.contains("P:libiperf3\n") {
                    cur.push_str("P:libiperf3\nV:3.22-r1\nD:libc\n\n");
                    fs::write(&db_path, cur).unwrap();
                }
                Ok(CmdOutput::ok("(1/1) Installing libiperf3 (3.22-r1)\nOK\n"))
            }
            _ => Ok(CmdOutput::ok("")),
        }
    });

    let res = run_restore(
        &RunOptions {
            reason: RunReason::Boot,
            sysroot: env.path().to_path_buf(),
        },
        &ops,
    );
    assert_eq!(res.exit_code, 0);

    let cmds = ops.recorded_commands();
    assert!(
        cmds.iter()
            .any(|(_, a)| a == &["fix", "--no-scripts"]),
        "Step C must invoke `apk fix --no-scripts` to repair partial DB entry; cmds={cmds:?}"
    );

    let st = read_restore_status(env.path()).expect("status persisted");
    assert_eq!(st.state, RestoreOverallState::Completed);
    assert_eq!(st.items.len(), 1);
    assert_eq!(st.items[0].name, "iperf3");
    assert_eq!(st.items[0].status, PkgItemStatus::Installed);
    assert!(st.items[0].attempts >= 1);
    assert_eq!(st.items[0].detail, None);
}

#[test]
fn group3_partial_apk_transaction_still_missing_deps_stays_pending_until_repaired() {
    let env = TempSysroot::new("g3-partial-fix-fail");
    env.setup_default_repos();
    env.write_manifest(&make_manifest(&["iperf3"]));
    env.write(
        "lib/apk/db/installed",
        "P:libgcc1\nV:14.3.0-r5\n\nP:libc\nV:1.2.5-r5\nD:libgcc1\n\n",
    );

    // Phase 1: Step B writes partial P:iperf3 without libiperf3; `apk fix --no-scripts` also fails
    // to pull libiperf3 -> MUST NOT mark Installed or Completed!
    let root_p1 = env.path().to_path_buf();
    let ops_fail = MockOps::ready().with_handler(move |_, args| {
        let db_path = root_p1.join("lib/apk/db/installed");
        match args.first().map(String::as_str) {
            Some("update") => Ok(CmdOutput::ok("OK: 12000 distinct packages available\n")),
            Some("add") => {
                let mut cur = fs::read_to_string(&db_path).unwrap_or_default();
                if !cur.contains("P:iperf3\n") {
                    cur.push_str("P:iperf3\nV:3.22-r1\nD:libc libiperf3\n\n");
                    fs::write(&db_path, cur).unwrap();
                }
                Ok(CmdOutput::err(1, "ERROR: failed fetching libiperf3"))
            }
            Some("fix") => Ok(CmdOutput::err(
                1,
                "ERROR: libiperf3: temporary error (try again later)",
            )),
            _ => Ok(CmdOutput::ok("")),
        }
    });

    let res1 = run_restore(
        &RunOptions {
            reason: RunReason::Boot,
            sysroot: env.path().to_path_buf(),
        },
        &ops_fail,
    );
    assert_eq!(res1.exit_code, 0);
    assert!(
        ops_fail
            .recorded_commands()
            .iter()
            .any(|(_, a)| a == &["fix", "--no-scripts"]),
        "expected apk fix --no-scripts attempt"
    );

    let st1 = read_restore_status(env.path()).expect("status persisted");
    assert_eq!(
        st1.state,
        RestoreOverallState::Pending,
        "partial DB with missing libiperf3 must remain retryable Pending, never Completed"
    );
    assert_eq!(st1.items[0].status, PkgItemStatus::FailedTransient);
    assert!(
        st1.items[0]
            .detail
            .as_deref()
            .is_some_and(|d| d.contains("libiperf3")),
        "detail must list missing dep libiperf3, got {:?}",
        st1.items[0].detail
    );

    // Dry-run plan must NOT falsely classify broken partial iperf3 as satisfied_in_rom.
    let plan = build_plan_json(env.path()).unwrap();
    assert!(
        plan.contains("\"action\": \"install\""),
        "plan must require install/repair for broken partial DB entry: {plan}"
    );

    // Phase 2: Later iface wakeup where `apk add -- iperf3` exits 0 (package already in DB)
    // WITHOUT installing libiperf3, so Step B post-check invokes `apk fix --no-scripts`
    // which lands libiperf3 and completes cleanly!
    let root_p2 = env.path().to_path_buf();
    let ops_heal = MockOps::ready().with_handler(move |_, args| {
        let db_path = root_p2.join("lib/apk/db/installed");
        match args.first().map(String::as_str) {
            Some("update") => Ok(CmdOutput::ok("OK: 12000 distinct packages available\n")),
            Some("add") => Ok(CmdOutput::ok("OK: 0 MiB in 3 packages\n")),
            Some("fix") => {
                let mut cur = fs::read_to_string(&db_path).unwrap_or_default();
                if !cur.contains("P:libiperf3\n") {
                    cur.push_str("P:libiperf3\nV:3.22-r1\nD:libc\n\n");
                    fs::write(&db_path, cur).unwrap();
                }
                Ok(CmdOutput::ok("(1/1) Installing libiperf3 (3.22-r1)\nOK\n"))
            }
            _ => Ok(CmdOutput::ok("")),
        }
    });

    let res2 = run_restore(
        &RunOptions {
            reason: RunReason::Iface,
            sysroot: env.path().to_path_buf(),
        },
        &ops_heal,
    );
    assert_eq!(res2.exit_code, 0);
    assert!(
        ops_heal
            .recorded_commands()
            .iter()
            .any(|(_, a)| a == &["fix", "--no-scripts"]),
        "Step B post-check must invoke apk fix --no-scripts when partial DB entry still lacks deps"
    );
    let st2 = read_restore_status(env.path()).expect("status persisted");
    assert_eq!(st2.state, RestoreOverallState::Completed);
    assert_eq!(st2.items[0].status, PkgItemStatus::Installed);
    assert_eq!(st2.items[0].detail, None);
}
