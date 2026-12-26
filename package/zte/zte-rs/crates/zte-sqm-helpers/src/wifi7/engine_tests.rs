// SPDX-License-Identifier: GPL-2.0-only
//! Unit tests for the Wi-Fi 7 MLO engine split submodules.

use std::env;
use std::fs;
use std::os::fd::AsRawFd;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use zte_sys::libc_ffi::{flock, LOCK_EX, LOCK_NB};

use super::atomic_io::{matches_file, publish_checked};
use super::lowlat::{recover_migration, save_migration};
use super::plan::{resolve_lowlat_copy_opts, select_primary_ap_pair};
use super::probe::{hostapd_lowlat_matches, lowlat_settings};
use super::state::{
    now_unix_sec, read_op_state, write_op_state_atomic, OpState, Wifi7Context, BACKUP_DIR,
    BACKUP_FILES, CFG_PATH, MIGRATION_SWAP, MIGRATION_UNDO, OP_DEFAULT_DEADLINE_SECS, STATE_DIR,
    ZMESH_CFG,
};
use crate::common::{create_temp_dir, resolve_path, sha256_hex};
use crate::uci_compat::{UciDoc, UciOrderedSection};
use crate::wifi7::parsers::{
    format_sha256_manifest, is_excluded_primary_name, ApplyOptions, IFNAME, OWNER, SECTION,
};

static TEST_ENV_LOCK: Mutex<()> = Mutex::new(());

struct TestEnvGuard {
    root: PathBuf,
    old_sysroot: Option<String>,
    old_path: Option<String>,
    old_poll_ms: Option<String>,
}

impl TestEnvGuard {
    fn new(prefix: &str) -> Self {
        let root = create_temp_dir(&env::temp_dir(), prefix).expect("temp dir");
        let old_sysroot = env::var("ZTE_SYSROOT").ok();
        let old_path = env::var("PATH").ok();
        let old_poll_ms = env::var("ZTE_WIFI7_POLL_MS").ok();

        env::set_var("ZTE_SYSROOT", &root);
        let new_path = match &old_path {
            Some(p) => format!("{}:{p}", root.display()),
            None => format!("{}:/usr/bin:/bin", root.display()),
        };
        env::set_var("PATH", new_path);
        env::set_var("ZTE_WIFI7_POLL_MS", "0");

        Self {
            root,
            old_sysroot,
            old_path,
            old_poll_ms,
        }
    }

    fn write(&self, rel: &str, content: &str, exec: bool) {
        let path = self.root.join(rel);
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).expect("create parent");
        }
        fs::write(&path, content).expect("write fixture file");
        if exec {
            fs::set_permissions(&path, fs::Permissions::from_mode(0o755)).expect("chmod");
        }
    }

    fn install_mock_bins(&self) {
        self.write("iw", "#!/bin/sh\n[ \"$1\" = dev ] && [ \"$#\" = 1 ] && exit 0\nexit 1\n", true);
        self.write("wifi", "#!/bin/sh\nexit 0\n", true);
        self.write("hostapd_cli", "#!/bin/sh\nexit 0\n", true);
        self.write("ubus", "#!/bin/sh\necho '\"mld_set\": {}'\n", true);
        self.write("sync", "#!/bin/sh\nexit 0\n", true);
        self.write("sleep", "#!/bin/sh\nexit 0\n", true);
    }
}

impl Drop for TestEnvGuard {
    fn drop(&mut self) {
        match &self.old_sysroot {
            Some(v) => env::set_var("ZTE_SYSROOT", v),
            None => env::remove_var("ZTE_SYSROOT"),
        }
        match &self.old_path {
            Some(v) => env::set_var("PATH", v),
            None => env::remove_var("PATH"),
        }
        match &self.old_poll_ms {
            Some(v) => env::set_var("ZTE_WIFI7_POLL_MS", v),
            None => env::remove_var("ZTE_WIFI7_POLL_MS"),
        }
        let _ = fs::remove_dir_all(&self.root);
    }
}

fn make_wireless_cfg(extra_2g: &str, extra_5g: &str) -> String {
    format!(
        "config wifi-device 'radio0'\n\
         \toption type 'mac80211'\n\
         \toption path 'test/phy'\n\
         \toption band '2g'\n\
         \toption radio '0'\n\
         \toption htmode 'EHT20'\n\n\
         config wifi-device 'radio1'\n\
         \toption type 'mac80211'\n\
         \toption path 'test/phy'\n\
         \toption band '5g'\n\
         \toption radio '1'\n\
         \toption htmode 'EHT160'\n\n\
         config wifi-iface 'default_radio0'\n\
         \toption device 'radio0'\n\
         \toption mode 'ap'\n\
         \toption network 'lan'\n\
         \toption ssid 'ParityHome'\n\
         \toption key '12345678'\n\
         \toption encryption 'sae-mixed'\n\
         \toption ocv '0'\n\
         \toption ieee80211r '0'\n\
         \toption disabled '0'\n\
         {extra_2g}\n\
         config wifi-iface 'default_radio1'\n\
         \toption device 'radio1'\n\
         \toption macaddr '02:00:00:00:00:4d'\n\
         \toption mode 'ap'\n\
         \toption network 'lan'\n\
         \toption ssid 'ParityHome'\n\
         \toption key '12345678'\n\
         \toption encryption 'sae-mixed'\n\
         \toption ocv '0'\n\
         \toption ieee80211r '0'\n\
         \toption disabled '0'\n\
         {extra_5g}"
    )
}

fn parse_pair(extra_2g: &str, extra_5g: &str) -> (UciOrderedSection, UciOrderedSection) {
    let doc = UciDoc::parse_strict(&make_wireless_cfg(extra_2g, extra_5g)).expect("valid uci");
    let low = doc.section_by_name("default_radio0").expect("2g").clone();
    let src = doc.section_by_name("default_radio1").expect("5g").clone();
    (src, low)
}

#[test]
fn test_resolve_lowlat_copy_opts_defaults_and_user_overrides() {
    // 1. Both unset -> defaults dtim_period='2', uapsd='1'
    let (src, low) = parse_pair("", "");
    assert_eq!(
        resolve_lowlat_copy_opts(&src, &low),
        vec![
            ("dtim_period".to_string(), "2".to_string()),
            ("uapsd".to_string(), "1".to_string()),
        ]
    );

    // 2. 5G AP has dtim_period='1', uapsd='0' while 2.4G AP unset -> allowed and preserved
    let (src, low) = parse_pair("", "\toption dtim_period '1'\n\toption uapsd '0'\n");
    assert_eq!(
        resolve_lowlat_copy_opts(&src, &low),
        vec![
            ("dtim_period".to_string(), "1".to_string()),
            ("uapsd".to_string(), "0".to_string()),
        ]
    );

    // 3. Explicit user custom values on both APs -> preserved
    let (src, low) = parse_pair(
        "\toption dtim_period '3'\n\toption uapsd '1'\n",
        "\toption dtim_period '3'\n\toption uapsd '1'\n",
    );
    assert_eq!(
        resolve_lowlat_copy_opts(&src, &low),
        vec![
            ("dtim_period".to_string(), "3".to_string()),
            ("uapsd".to_string(), "1".to_string()),
        ]
    );

    // 3b. Explicit user custom values on 2.4G AP only (5G AP unset) -> inherited cleanly
    let (src, low) = parse_pair("\toption dtim_period '3'\n\toption uapsd '1'\n", "");
    assert_eq!(
        resolve_lowlat_copy_opts(&src, &low),
        vec![
            ("dtim_period".to_string(), "3".to_string()),
            ("uapsd".to_string(), "1".to_string()),
        ]
    );

    // 4. Canonical uapsd_advertisement_enabled on 5G AP only -> preserved without injecting uapsd
    let (src, low) = parse_pair(
        "",
        "\toption dtim_period '4'\n\toption uapsd_advertisement_enabled '1'\n",
    );
    assert_eq!(
        resolve_lowlat_copy_opts(&src, &low),
        vec![
            ("dtim_period".to_string(), "4".to_string()),
            ("uapsd_advertisement_enabled".to_string(), "1".to_string()),
        ]
    );

    // 5. Semantically equivalent alias across bands -> inherits chosen (5G)
    let (src, low) = parse_pair(
        "\toption uapsd_advertisement_enabled 'off'\n",
        "\toption uapsd '0'\n",
    );
    assert_eq!(
        resolve_lowlat_copy_opts(&src, &low),
        vec![
            ("dtim_period".to_string(), "2".to_string()),
            ("uapsd".to_string(), "0".to_string()),
        ]
    );

    // 6. Differing explicit values across bands -> never refuse, inherit chosen source AP (5G)
    let (src, low) = parse_pair("\toption dtim_period '3'\n", "\toption dtim_period '1'\n");
    assert_eq!(
        resolve_lowlat_copy_opts(&src, &low),
        vec![
            ("dtim_period".to_string(), "1".to_string()),
            ("uapsd".to_string(), "1".to_string()),
        ]
    );

    let (src, low) = parse_pair("\toption uapsd '1'\n", "\toption uapsd '0'\n");
    assert_eq!(
        resolve_lowlat_copy_opts(&src, &low),
        vec![
            ("dtim_period".to_string(), "2".to_string()),
            ("uapsd".to_string(), "0".to_string()),
        ]
    );

    // Within one AP, canonical uapsd_advertisement_enabled wins cleanly without refusing
    let (src, low) = parse_pair(
        "",
        "\toption uapsd '0'\n\toption uapsd_advertisement_enabled '1'\n",
    );
    assert_eq!(
        resolve_lowlat_copy_opts(&src, &low),
        vec![
            ("dtim_period".to_string(), "2".to_string()),
            ("uapsd_advertisement_enabled".to_string(), "1".to_string()),
        ]
    );

    // 7. Invalid values fall back cleanly to safe lowlat defaults instead of hard-blocking
    for extra in [
        "\toption dtim_period '0'\n",
        "\toption dtim_period '256'\n",
        "\toption uapsd '2'\n",
    ] {
        let (src, low) = parse_pair("", extra);
        assert_eq!(
            resolve_lowlat_copy_opts(&src, &low),
            vec![
                ("dtim_period".to_string(), "2".to_string()),
                ("uapsd".to_string(), "1".to_string()),
            ]
        );
    }
}

fn migration_files() -> Vec<Vec<u8>> {
    let mut files = vec![fs::read(resolve_path(CFG_PATH)).unwrap()];
    for name in BACKUP_FILES {
        files.push(fs::read(resolve_path(BACKUP_DIR).join(name)).unwrap());
    }
    files
}

fn managed_ap(env: &TestEnvGuard, opts: &[(&str, &str)]) -> Wifi7Context {
    env.install_mock_bins();
    env.write("etc/config/wireless", &make_wireless_cfg("", ""), false);
    let mut ctx = Wifi7Context::new();
    ctx.prepare();
    assert!(ctx.state.supported, "{}", ctx.state.reason);
    ctx.original_bytes = ctx.plan.snapshot_bytes.clone();
    ctx.plan.copy_opts = opts.iter().map(|&(k, v)| (k.into(), v.into())).collect();
    assert!(ctx.make_candidate(1));
    let mut cfg = String::from_utf8(ctx.candidate_bytes).unwrap();
    cfg.push_str("# preserve independent edits\nconfig wifi-iface 'guest'\n option mode 'ap'\n");
    env.write("etc/config/wireless", &cfg, false);
    let mut managed = Wifi7Context::new();
    managed.prepare();
    assert!(managed.state.managed && managed.state.supported);
    managed
}

#[test]
fn edited_mlo_allows_explicit_disable_but_not_migration() {
    let _guard = TEST_ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let env = TestEnvGuard::new("wifi7-manual-");
    let mut ctx = managed_ap(&env, &[]);
    let cfg = resolve_path(CFG_PATH);
    let orig_mlo = fs::read_to_string(&cfg).unwrap();
    let edited = orig_mlo
        .replace("ParityHome", "Edited")
        .replace("channel '149'", "channel '36'")
        + "\nconfig wifi-iface 'uplink'\n\toption mode 'sta'\n";
    fs::write(&cfg, &edited).unwrap();
    mock_live_ap(&env);
    ctx.prepare();
    assert!(ctx.state.active && ctx.state.supported && ctx.state.can_disable);
    assert_eq!(ctx.state.restore_mode, "split");
    let before = migration_files();
    assert!(ctx.migrate_lowlat().is_err());
    assert_eq!(migration_files(), before);

    // 1. Default disable (keep_current_creds = true) splits preserving new SSID "Edited".
    env.write("iw", r#"#!/bin/sh
[ "$*" = dev ] || exit 1
echo 'Interface ap0
 type AP
 channel 1 (2412 MHz)
Interface ap1
 type AP
 channel 36 (5180 MHz)'
"#, true);
    env.write("hostapd_cli", r#"#!/bin/sh
case "$2" in ap0) freq=2412; dev=radio0 ;; ap1) freq=5180; dev=radio1 ;; *) exit 1 ;; esac
addr=$(awk -v d="$dev" '/^config wifi-iface/{insec=1; matchd=0; mac=""} insec && $1=="option" && $2=="device"{gsub(/\047/,"",$3); if($3==d) matchd=1} insec && $1=="option" && $2=="macaddr"{gsub(/\047/,"",$3); mac=$3} matchd && mac!=""{print mac; exit}' "$ZTE_SYSROOT/etc/config/wireless")
echo "state=ENABLED
freq=$freq
bss[0]=$2"
[ -z "$addr" ] || echo "bssid[0]=$addr"
echo "ssid[0]=Edited"
"#, true);
    ctx.run_apply(0, 1);
    assert!(ctx.failure.is_empty(), "{}", ctx.failure);
    assert!(!resolve_path(BACKUP_DIR).exists());
    let split = UciDoc::load_file(&cfg).unwrap();
    assert!(split.section_by_name(SECTION).is_none());
    let ap2 = split.section_by_name("default_radio0").unwrap();
    let ap5 = split.section_by_name("default_radio1").unwrap();
    assert_eq!(ap2.get_option("ssid"), Some("Edited"));
    assert_eq!(ap5.get_option("ssid"), Some("Edited"));
    assert_eq!(ap2.get_option("encryption"), Some("sae-compat"));
    assert_eq!(ap2.get_option("ieee80211w"), Some("0"));
    assert_ne!(ap2.get_option("macaddr"), ap5.get_option("macaddr"));
    assert_eq!(split.section_by_name("radio1").unwrap().get_option("channel"), Some("36"));
    assert_eq!(split.section_by_name("uplink").unwrap().get_option("mode"), Some("sta"));
    assert!(split.section_by_name("guest").is_some());

    // 2. keep_current_creds = false restores original pre-MLO credentials "ParityHome".
    let env2 = TestEnvGuard::new("wifi7-manual-restore-");
    let mut ctx2 = managed_ap(&env2, &[]);
    let cfg2 = resolve_path(CFG_PATH);
    let edited2 = fs::read_to_string(&cfg2)
        .unwrap()
        .replace("ParityHome", "Edited")
        .replace("channel '149'", "channel '36'")
        + "\nconfig wifi-iface 'uplink'\n\toption mode 'sta'\n";
    fs::write(&cfg2, &edited2).unwrap();
    let restore_opts = ApplyOptions {
        keep_current_creds: false,
        ..ApplyOptions::default()
    };
    ctx2.prepare_with_options(&restore_opts);
    assert!(ctx2.state.can_disable);
    assert_eq!(ctx2.state.restore_mode, "snapshot");
    env2.write("iw", r#"#!/bin/sh
[ "$*" = dev ] || exit 1
echo 'Interface ap0
 type AP
 channel 1 (2412 MHz)
Interface ap1
 type AP
 channel 36 (5180 MHz)'
"#, true);
    env2.write("hostapd_cli", r#"#!/bin/sh
case "$2" in ap0) freq=2412 ;; ap1) freq=5180 ;; *) exit 1 ;; esac
echo "state=ENABLED
freq=$freq
bss[0]=$2
bssid[0]=02:00:00:00:00:4d
ssid[0]=ParityHome"
"#, true);
    ctx2.run_apply(0, 1);
    assert!(ctx2.failure.is_empty(), "{}", ctx2.failure);
    assert!(!resolve_path(BACKUP_DIR).exists());
    let restored = UciDoc::load_file(&cfg2).unwrap();
    assert!(restored.section_by_name(SECTION).is_none());
    for name in ["default_radio0", "default_radio1"] {
        let ap = restored.section_by_name(name).unwrap();
        assert_eq!(ap.get_option("ssid"), Some("ParityHome"));
        assert_eq!(ap.get_option("key"), Some("12345678"));
    }
    assert_eq!(restored.section_by_name("radio1").unwrap().get_option("channel"), Some("36"));
    assert_eq!(restored.section_by_name("uplink").unwrap().get_option("mode"), Some("sta"));
    assert!(restored.section_by_name("guest").is_some());
}

#[test]
fn disable_requires_intact_snapshot_and_managed_identity() {
    let _guard = TEST_ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let env = TestEnvGuard::new("wifi7-restore-");
    let mut ctx = managed_ap(&env, &[]);
    let backup = resolve_path(BACKUP_DIR);
    let cfg = fs::read_to_string(resolve_path(CFG_PATH)).unwrap();
    let mld_mac = UciDoc::parse_strict(&cfg)
        .unwrap()
        .section_by_name(SECTION)
        .unwrap()
        .get_option("macaddr")
        .unwrap()
        .to_string();

    // All 5 snapshot files individually missing, corrupted, or symlinked still allow safe split!
    for name in BACKUP_FILES {
        let file = backup.join(name);
        let saved = env.root.join(format!("saved_{name}"));
        fs::rename(&file, &saved).unwrap();

        // missing
        ctx.prepare();
        assert!(ctx.state.can_disable && ctx.state.supported, "missing {name}: {}", ctx.state.reason);
        assert_eq!(ctx.state.restore_mode, "split");
        assert!(ctx.make_candidate(0), "split failed when missing {name}: {}", ctx.failure);
        let split_doc = UciDoc::parse_strict(std::str::from_utf8(&ctx.candidate_bytes).unwrap()).unwrap();
        assert!(split_doc.section_by_name(SECTION).is_none());
        let ap2 = split_doc.section_by_name("default_radio0").unwrap();
        let ap5 = split_doc.section_by_name("default_radio1").unwrap();
        assert_ne!(ap2.get_option("macaddr"), Some(mld_mac.as_str()));
        assert_ne!(ap5.get_option("macaddr"), Some(mld_mac.as_str()));
        assert_ne!(ap2.get_option("macaddr"), ap5.get_option("macaddr"));
        assert_eq!(ap2.get_option("encryption"), Some("sae-compat"));
        assert_eq!(ap2.get_option("ieee80211w"), Some("0"));
        assert!(ap2.get_entry("mlo").is_none() && ap2.get_entry("zte_owner").is_none() && ap2.get_entry("ifname").is_none() && ap2.get_entry("radio_macaddr").is_none());
        assert!(split_doc.section_by_name("guest").is_some());

        // corrupted
        fs::write(&file, "corrupted").unwrap();
        ctx.prepare();
        assert!(ctx.state.can_disable && ctx.state.supported, "corrupt {name}");
        assert_eq!(ctx.state.restore_mode, "split");
        assert!(ctx.make_candidate(0), "split failed when corrupt {name}: {}", ctx.failure);
        fs::remove_file(&file).unwrap();

        // symlinked
        std::os::unix::fs::symlink(&saved, &file).unwrap();
        ctx.prepare();
        assert!(ctx.state.can_disable && ctx.state.supported, "symlink {name}");
        assert_eq!(ctx.state.restore_mode, "split");
        assert!(ctx.make_candidate(0), "split failed when symlink {name}: {}", ctx.failure);
        fs::remove_file(&file).unwrap();

        fs::rename(&saved, &file).unwrap();
    }
    assert!(Wifi7Context::intact_snapshot());

    // Non-managed / tampered MLD identity MUST still refuse disable!
    for (from, to) in [(OWNER, "other"), (IFNAME, "wlan9"), ("mlo '1'", "mlo '0'")] {
        env.write("etc/config/wireless", &cfg.replace(from, to), false);
        ctx.prepare();
        assert!(!ctx.state.can_disable && !ctx.state.supported && !ctx.make_candidate(0));
    }
}

#[test]
fn enable_pins_only_automatic_5g_channel_and_disable_restores_original() {
    let _guard = TEST_ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    for (htmode, channel, expected_5g) in [
        ("EHT160", "auto", "36"),
        ("EHT160", "", "36"),
        ("EHT80", "auto", "149"),
        ("EHT80", "", "149"),
        ("EHT160", "36", "36"),
    ] {
        let env = TestEnvGuard::new("wifi7-channel-");
        env.install_mock_bins();
        let mut cfg = make_wireless_cfg("", "")
            .replace("band '2g'", "band '2g'\n\toption channel 'auto'")
            .replace("htmode 'EHT160'", &format!("htmode '{htmode}'"));
        if !channel.is_empty() {
            cfg = cfg.replace("band '5g'", &format!("band '5g'\n\toption channel '{channel}'"));
        }
        env.write("etc/config/wireless", &cfg, false);
        let mut ctx = Wifi7Context::new();
        ctx.prepare();
        assert!(ctx.state.supported, "{}", ctx.state.reason);
        ctx.original_bytes = ctx.plan.snapshot_bytes.clone();
        assert!(ctx.make_candidate(1));
        assert_eq!(fs::read_to_string(resolve_path(BACKUP_DIR).join("original")).unwrap(), cfg);
        fs::write(resolve_path(CFG_PATH), &ctx.candidate_bytes).unwrap();
        ctx.prepare();
        let doc = &ctx.plan.snapshot_doc;
        assert_eq!(doc.section_by_name("radio0").unwrap().get_option("channel"), Some("6"));
        assert_eq!(doc.section_by_name("radio1").unwrap().get_option("channel"), Some(expected_5g));
        assert!(!ctx.state.reason.contains("auto"));
        assert!(ctx.make_candidate(0));
        assert_eq!(ctx.candidate_bytes, cfg.as_bytes());
    }
}

#[test]
fn inactive_mlo_with_auto_5g_explains_how_to_recover() {
    let _guard = TEST_ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let env = TestEnvGuard::new("wifi7-auto-");
    let mut ctx = managed_ap(&env, &[]);
    let cfg = fs::read_to_string(resolve_path(CFG_PATH)).unwrap()
        .replace("channel '36'", "channel 'auto'")
        .replace("channel '149'", "channel 'auto'")
        .replace("ParityHome", "Edited");
    env.write("etc/config/wireless", &cfg, false);
    ctx.prepare();
    assert!(ctx.state.managed && !ctx.state.active && ctx.state.supported);
    assert_eq!(ctx.state.reason, "5G 信道设为 auto 会导致 MLO 5G 链路无法就绪，请改用固定信道（如 149）或关闭 MLO");
    assert!(ctx.make_candidate(0));
}

#[test]
fn migration_honours_uci_flock_and_preflight_inode() {
    let _guard = TEST_ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let env = TestEnvGuard::new("wifi7-uci-lock-");
    let mut ctx = managed_ap(&env, &[]);
    let before = migration_files();
    let cfg = resolve_path(CFG_PATH);
    let writer = fs::File::open(&cfg).unwrap();
    assert_eq!(unsafe { flock(writer.as_raw_fd(), LOCK_EX | LOCK_NB) }, 0);
    assert!(ctx.migrate_lowlat().is_err());
    assert_eq!(migration_files(), before);
    drop(writer);

    // A new inode is a concurrent commit even when bytes happen to match.
    let tmp = env.root.join("uci-commit");
    fs::write(&tmp, &before[0]).unwrap();
    fs::rename(tmp, &cfg).unwrap();
    let ino = fs::metadata(&cfg).unwrap().ino();
    assert!(ctx.migrate_lowlat().is_err());
    assert_eq!(fs::metadata(&cfg).unwrap().ino(), ino);
    assert_eq!(migration_files(), before);
}

#[test]
fn migration_exchange_preserves_edits_after_last_check_in_both_directions() {
    let _guard = TEST_ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let env = TestEnvGuard::new("wifi7-uci-rename-");
    let cfg = env.root.join("wireless");
    let stage = env.root.join("stage");
    let tmp = env.root.join("uci");
    for (before, after) in [("original", "migrated"), ("migrated", "original")] {
        for in_place in [false, true] {
            fs::write(&cfg, before).unwrap();
            fs::write(&stage, after).unwrap();
            let old = fs::File::open(&cfg).unwrap();
            let new = fs::File::open(&stage).unwrap();
            assert!(matches_file(&cfg, &old, before.as_bytes()));
            // Reproduce exactly the interval after the final comparison.
            if in_place {
                fs::write(&cfg, "independent").unwrap();
            } else {
                fs::write(&tmp, "independent").unwrap();
                fs::rename(&tmp, &cfg).unwrap();
            }
            let ino = fs::metadata(&cfg).unwrap().ino();
            assert!(!publish_checked(&cfg, &old, before.as_bytes(), &stage, &new, after.as_bytes()));
            assert_eq!(fs::metadata(&cfg).unwrap().ino(), ino);
            assert_eq!(fs::read_to_string(&cfg).unwrap(), "independent");
            assert!(!stage.exists());
        }
    }
}

#[test]
fn migrate_recovers_every_interrupted_replacement_before_preflight() {
    let _guard = TEST_ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let env = TestEnvGuard::new("wifi7-undo-");
    let mut ctx = managed_ap(&env, &[]);
    let before = migration_files();
    ctx.migrate_lowlat().unwrap();
    let after = migration_files();
    let backup = resolve_path(BACKUP_DIR);
    let journal = backup.join(MIGRATION_UNDO);
    let cfg = resolve_path(CFG_PATH);
    let owner = backup.join("owner");
    let manifest = backup.join("manifest");
    let files: [(&Path, &[u8], &[u8]); 3] = [
        (&cfg, &before[0], &after[0]),
        (&owner, &before[4], &after[4]),
        (&manifest, &before[5], &after[5]),
    ];
    // Include a crash after wireless only, during rollback, or after all
    // three durable renames but before the final commit (journal unlink).
    for mask in 0..8 {
        assert!(save_migration(&backup, &files));
        assert_eq!(fs::metadata(&journal).unwrap().permissions().mode() & 0o077, 0);
        for (i, &(path, old, new)) in files.iter().enumerate() {
            fs::write(path, if mask & (1 << i) == 0 { old } else { new }).unwrap();
        }
        let cut = migration_files();
        let mut reader = Wifi7Context::new();
        reader.prepare();
        assert!(reader.state.pending);
        assert_eq!(migration_files(), cut);
        assert!(journal.exists());

        let mut restarted = Wifi7Context::new();
        restarted.prepare_for_write();
        assert!(restarted.state.supported, "mask={mask}: {}", restarted.state.reason);
        assert_eq!(migration_files(), before);
        assert!(!journal.exists());
        assert!(restarted.make_candidate(0));
    }

    // A concurrent commit can have byte-identical content. A live rollback
    // must not undo a replacement inode that this process did not publish.
    assert!(save_migration(&backup, &files));
    let prior = fs::metadata(&cfg).unwrap();
    let tmp = env.root.join("uci-replaced");
    fs::write(&tmp, &after[0]).unwrap();
    fs::rename(&tmp, &cfg).unwrap();
    assert!(recover_migration(None, Some((prior.dev(), prior.ino()))));
    assert_eq!(migration_files(), after);

    // Unknown metadata must stop rollback before touching either other file.
    assert!(save_migration(&backup, &files));
    fs::write(&cfg, &after[0]).unwrap();
    fs::write(&owner, &after[4]).unwrap();
    fs::write(&manifest, "concurrent").unwrap();
    let conflict = migration_files();
    assert!(!recover_migration(None, None));
    assert_eq!(migration_files(), conflict);
    assert!(journal.exists());
    fs::write(&manifest, &after[5]).unwrap();
    // Power loss between exchange and checking the displaced inode.
    let swap = backup.join(MIGRATION_SWAP);
    fs::write(&swap, "external edit").unwrap();
    assert!(!recover_migration(None, None));
    assert_eq!(fs::read_to_string(&swap).unwrap(), "external edit");
    assert_eq!(migration_files(), after);
    assert!(journal.exists());
    fs::remove_file(swap).unwrap();
    fs::write(&journal, "truncated").unwrap();
    assert!(!recover_migration(None, None));
    assert_eq!(migration_files(), after);
}

fn mock_live_ap(env: &TestEnvGuard) {
    env.write("iw", r#"#!/bin/sh
[ "$*" = "dev zte-mld0 info" ] || exit 0
echo 'type AP
MLD with links:
- link ID 0
  channel 1 (2412 MHz)
- link ID 1
  channel 149 (5745 MHz)'
"#, true);
    env.write("hostapd_cli", "#!/bin/sh\necho state=ENABLED\n", true);
    env.write("ubus", r#"#!/bin/sh
[ "$1 $3" = "call get_status" ] || exit 1
case "$2" in
    hostapd.zte-mld0) id=0 ;;
    hostapd.zte-mld0.link1) id=1 ;;
    *) exit 1 ;;
esac
echo "$id" >> "$ZTE_SYSROOT/checked"
cat "$ZTE_SYSROOT/status$id"
"#, true);
    env.write("jsonfilter", r#"#!/bin/sh
[ "$3 $4 $5 $6 $7 $8 $9" = "-e @.ifname -e @.mld_link_id -e @.status -e" ] || exit 1
[ "${10} ${11} ${12}" = "@.dtim_period -e @.uapsd_advertisement_enabled" ] || exit 1
printf '%s\n' "$2"
"#, true);
    env.write("status0", "zte-mld0\n0\nENABLED\n1\n0\n", false);
    env.write("status1", "zte-mld0\n1\nENABLED\n1\n0\n", false);
}

#[test]
fn interrupted_live_reload_waits_for_writer_and_restores_runtime_before_unlink() {
    let _guard = TEST_ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let env = TestEnvGuard::new("wifi7-reload-crash-");
    let mut ctx = managed_ap(&env, &[("dtim_period", "3"), ("uapsd", "0")]);
    let before = migration_files();
    ctx.migrate_lowlat().unwrap();
    let after = migration_files();
    let backup = resolve_path(BACKUP_DIR);
    let journal = backup.join(MIGRATION_UNDO);
    assert!(save_migration(&backup, &[
        (&resolve_path(CFG_PATH), &before[0], &after[0]),
        (&backup.join("owner"), &before[4], &after[4]),
        (&backup.join("manifest"), &before[5], &after[5]),
    ]));
    mock_live_ap(&env);
    for id in 0..2 {
        env.write(&format!("status{id}"), &format!("zte-mld0\n{id}\nENABLED\n3\n1\n"), false);
    }
    env.write("wifi", r#"#!/bin/sh
[ "$1" = reload ] || exit 1
[ -f "$ZTE_SYSROOT/etc/config/.zte-wifi7-original/migrate-lowlat.undo" ] || exit 1
for id in 0 1; do
    printf 'zte-mld0\n%s\nENABLED\n3\n0\n' "$id" > "$ZTE_SYSROOT/status$id"
done
"#, true);
    assert_eq!(crate::wifi7::run(&["status".into()]), 0);
    assert_eq!(migration_files(), after);
    assert!(journal.exists());
    assert!(hostapd_lowlat_matches((3, true)));

    let mut restarted = Wifi7Context::new();
    restarted.prepare_for_write();
    assert!(restarted.state.supported && restarted.state.active);
    assert_eq!(migration_files(), before);
    assert!(hostapd_lowlat_matches((3, false)));
    assert!(!journal.exists());
}

#[test]
fn migrate_preserves_matching_metadata_after_concurrent_radio_edit() {
    let _guard = TEST_ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let env = TestEnvGuard::new("wifi7-edited-");
    let mut ctx = managed_ap(&env, &[]);
    mock_live_ap(&env);
    for id in 0..2 {
        env.write(&format!("status{id}"), &format!("zte-mld0\n{id}\nENABLED\n2\n1\n"), false);
    }
    ctx.prepare();
    assert!(ctx.state.active);
    env.write("wifi", r#"#!/bin/sh
cfg="$ZTE_SYSROOT/etc/config/wireless"
sed "s/htmode 'EHT20'/htmode 'EHT40'/" "$cfg" > "$cfg.changed"
mv "$cfg.changed" "$cfg"
exit 1
"#, true);
    assert!(ctx.migrate_lowlat().is_err());
    let mut recheck = Wifi7Context::new();
    recheck.prepare();
    assert!(recheck.state.supported, "{}", recheck.state.reason);
    assert!(!resolve_path(BACKUP_DIR).join(MIGRATION_UNDO).exists());
    let ap = recheck.plan.snapshot_doc.section_by_name(SECTION).unwrap();
    assert_eq!(lowlat_settings(ap), Some((2, true)));
    assert!(recheck.valid_backup(ap));
    assert!(recheck.make_candidate(0));
    assert!(String::from_utf8(recheck.candidate_bytes).unwrap().contains("EHT40"));
}

#[test]
fn migrate_checks_both_live_links_and_rejects_ineffective_reload() {
    let _guard = TEST_ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let env = TestEnvGuard::new("wifi7-running-");
    let mut ctx = managed_ap(&env, &[]);
    mock_live_ap(&env);
    for id in 0..2 {
        env.write(&format!("status{id}"), &format!("zte-mld0\n{id}\nENABLED\n2\n1\n"), false);
    }
    ctx.prepare();
    assert!(ctx.state.active);
    let before = migration_files();
    env.write("status1", "zte-mld0\n1\nENABLED\n1\n1\n", false);
    let journal = resolve_path(BACKUP_DIR).join(MIGRATION_UNDO);
    // Both APs are ENABLED, link 0 matches dtim=2, but link 1 still reports dtim=1.
    assert!(ctx.migrate_lowlat().unwrap_err().contains("运行参数尚未恢复"));
    assert_eq!(migration_files(), before);
    assert!(journal.exists());
    assert!(fs::read_to_string(env.root.join("checked")).unwrap().starts_with("0\n1\n"));
    env.write("status1", "zte-mld0\n1\nENABLED\n2\n1\n", false);
    ctx = Wifi7Context::new();
    ctx.prepare_for_write();
    assert!(!ctx.state.pending && !journal.exists());
    env.write("status1", "zte-mld0\n1\nENABLED\n2\n0\n", false);
    assert!(!hostapd_lowlat_matches((2, true)));
    env.write("status1", "zte-mld0\n1\nENABLED\n2\n1\n", false);
    env.write("status0", "zte-mld0\n0\nENABLED\n3\n1\n", false);
    assert!(!hostapd_lowlat_matches((2, true)));
    env.write("status0", "zte-mld0\n0\nENABLED\n2\n1\n", false);
    ctx.migrate_lowlat().unwrap();
    env.write("status1", "zte-mld0\n1\nENABLED\n2\n", false);
    assert!(ctx.migrate_lowlat().is_err()); // idempotent path must not falsely stamp
    for id in 0..2 {
        env.write(&format!("status{id}"), &format!("zte-mld0\n{id}\nENABLED\n3\n1\n"), false);
    }
    assert!(hostapd_lowlat_matches((3, true)));
}

#[test]
fn migrate_respects_explicit_dtim_and_both_uapsd_aliases() {
    let _guard = TEST_ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    for opts in [
        &[("dtim_period", "3"), ("uapsd", "1")][..],
        &[("uapsd_advertisement_enabled", "on")],
        &[("dtim_period", "4")],
    ] {
        let env = TestEnvGuard::new("wifi7-custom-");
        let mut ctx = managed_ap(&env, opts);
        let before = migration_files();
        ctx.migrate_lowlat().unwrap();
        let doc = UciDoc::load_file(&resolve_path(CFG_PATH)).unwrap();
        let sec = doc.section_by_name(SECTION).unwrap();
        assert!(ctx.valid_backup(sec));
        for &(k, v) in opts {
            assert_eq!(sec.get_option(k), Some(v));
        }
        if opts.len() == 2 {
            assert_eq!(before, migration_files());
        } else if sec.get_entry("uapsd_advertisement_enabled").is_some() {
            assert!(sec.get_entry("uapsd").is_none());
            assert_eq!(sec.get_option("dtim_period"), Some("2"));
        } else {
            assert_eq!(sec.get_option("uapsd"), Some("1"));
        }
        assert_eq!(doc.section_by_name("guest").unwrap().entries.len(), 1);
    }
}

#[test]
fn migrate_upgrades_v506_uapsd_zero_to_one_idempotently() {
    let _guard = TEST_ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    // 1. Single-quoted, double-quoted, and unquoted option uapsd 0 upgrade cleanly to 1.
    for (line, expected_sub) in [
        ("\toption uapsd '0'\n", "\toption uapsd '1'\n"),
        ("\toption uapsd \"0\"\n", "\toption uapsd \"1\"\n"),
        ("\toption uapsd 0\n", "\toption uapsd 1\n"),
    ] {
        let env = TestEnvGuard::new("wifi7-uapsd-v507-");
        let _seed = managed_ap(&env, &[("dtim_period", "1"), ("uapsd", "0")]);
        let cfg = fs::read_to_string(resolve_path(CFG_PATH)).unwrap();
        assert!(cfg.contains("\toption uapsd '0'\n"), "seed missing uapsd '0':\n{cfg}");
        let cfg_with_guest = cfg
            .replace("\toption uapsd '0'\n", line)
            .replace(
                "config wifi-iface 'guest'\n option mode 'ap'\n",
                "config wifi-iface 'guest'\n option mode 'ap'\n\toption uapsd '0'\n",
            );
        assert_ne!(cfg_with_guest, cfg, "guest section edit failed");
        env.write("etc/config/wireless", &cfg_with_guest, false);
        let doc = UciDoc::parse_strict(&cfg_with_guest).unwrap();
        let sec = doc.section_by_name(SECTION).unwrap();
        let backup = resolve_path(BACKUP_DIR);
        let owner = format!("{}\n", Wifi7Context::owner_digest(sec));
        let old_manifest = fs::read(backup.join("manifest")).unwrap();
        let include_merged = Wifi7Context::manifest_has_merged_creds(&old_manifest);
        let manifest =
            Wifi7Context::backup_manifest(&backup, owner.as_bytes(), include_merged).unwrap();
        fs::write(backup.join("owner"), owner.as_bytes()).unwrap();
        fs::write(backup.join("manifest"), manifest.as_bytes()).unwrap();

        let mut ctx = Wifi7Context::new();
        ctx.prepare();
        ctx.migrate_lowlat().expect("upgrade uapsd 0 -> 1");
        let after_cfg = fs::read_to_string(resolve_path(CFG_PATH)).unwrap();
        let after_doc = UciDoc::parse_strict(&after_cfg).unwrap();
        let after_sec = after_doc.section_by_name(SECTION).unwrap();
        assert_eq!(after_sec.get_option("uapsd"), Some("1"));
        assert!(after_cfg.contains(expected_sub), "expected {expected_sub:?} in:\n{after_cfg}");
        assert_eq!(after_doc.section_by_name("guest").unwrap().get_option("uapsd"), Some("0"));
        assert!(ctx.valid_backup(after_sec));

        // Second run is strictly idempotent.
        let snapshot = migration_files();
        ctx.migrate_lowlat().expect("idempotent second run");
        assert_eq!(migration_files(), snapshot);
    }

    // 2. Canonical uapsd_advertisement_enabled='off' is NOT overwritten by migrate_lowlat.
    let env = TestEnvGuard::new("wifi7-uapsd-alias-");
    let mut ctx = managed_ap(&env, &[("dtim_period", "1"), ("uapsd_advertisement_enabled", "off")]);
    let before = migration_files();
    ctx.migrate_lowlat().expect("keep explicit canonical alias");
    assert_eq!(migration_files(), before);
}

#[test]
fn migrate_rejects_changed_radio_identity_even_with_intact_ap_digest() {
    let _guard = TEST_ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let env = TestEnvGuard::new("wifi7-identity-");
    let mut ctx = managed_ap(&env, &[]);
    let cfg = fs::read_to_string(resolve_path(CFG_PATH)).unwrap();
    let changed = cfg.replace("band '5g'", "band '2g'");
    assert_ne!(changed, cfg);
    env.write("etc/config/wireless", &changed, false);
    ctx.prepare();
    let before = migration_files();
    assert!(ctx.migrate_lowlat().is_err());
    assert_eq!(migration_files(), before);
}

#[test]
fn migrate_rejects_pending_or_invalid_and_rolls_back_all_files() {
    let _guard = TEST_ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let env = TestEnvGuard::new("wifi7-rollback-");
    let mut ctx = managed_ap(&env, &[]);
    let before = migration_files();
    env.write("tmp/.uci/wireless", "pending", false);
    assert!(ctx.migrate_lowlat().is_err());
    assert_ne!(crate::wifi7::run(&["migrate-lowlat".into()]), 0);
    assert_eq!(migration_files(), before);
    fs::remove_file(env.root.join("tmp/.uci/wireless")).unwrap();

    // Fail the first sync, after all three replacements have been made.
    env.write("sync", "#!/bin/sh\n[ -e \"$ZTE_SYSROOT/failed\" ] && exit 0\n: > \"$ZTE_SYSROOT/failed\"\nexit 1\n", true);
    assert!(ctx.migrate_lowlat().is_err());
    assert!(env.root.join("failed").exists());
    assert_eq!(migration_files(), before);
    assert!(ctx.valid_backup(ctx.plan.snapshot_doc.section_by_name(SECTION).unwrap()));

    env.write("etc/config/.zte-wifi7-original/manifest", "invalid", false);
    let invalid = migration_files();
    assert!(ctx.migrate_lowlat().is_err());
    assert_eq!(migration_files(), invalid);
}

#[test]
fn test_mlo_merge_allows_5g_dtim1_uapsd0_and_preserves_custom_values() {
    let _guard = TEST_ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let env = TestEnvGuard::new("wifi7-lowlat-unit-");
    env.install_mock_bins();
    let backup = env.root.join("etc/config/.zte-wifi7-original");

    // Case A: 5G AP already has dtim_period='1' and uapsd='0' (v2.1.2/v2.1.3 default) while 2.4G unset
    env.write(
        "etc/config/wireless",
        &make_wireless_cfg("", "\toption dtim_period '1'\n\toption uapsd '0'\n"),
        false,
    );
    let mut ctx = Wifi7Context::new();
    ctx.prepare();
    assert!(ctx.state.supported, "unexpected block: {}", ctx.state.reason);
    ctx.original_bytes = ctx.plan.snapshot_bytes.clone();
    assert!(ctx.make_candidate(1), "make_candidate failed: {}", ctx.failure);
    let cand_str = std::str::from_utf8(&ctx.candidate_bytes).expect("utf8");
    let cand_doc = UciDoc::parse_strict(cand_str).expect("valid candidate uci");
    let mlo = cand_doc.section_by_name(SECTION).expect("mlo section");
    assert_eq!(mlo.get_option("dtim_period"), Some("1"));
    assert_eq!(mlo.get_option("uapsd"), Some("0"));
    let _ = fs::remove_dir_all(&backup);

    // Case B: Neither AP specifies dtim_period or uapsd -> defaults injected into zte_wifi7_mlo
    env.write("etc/config/wireless", &make_wireless_cfg("", ""), false);
    let mut ctx = Wifi7Context::new();
    ctx.prepare();
    assert!(ctx.state.supported, "unexpected block: {}", ctx.state.reason);
    ctx.original_bytes = ctx.plan.snapshot_bytes.clone();
    assert!(ctx.make_candidate(1), "make_candidate failed: {}", ctx.failure);
    let cand_doc =
        UciDoc::parse_strict(std::str::from_utf8(&ctx.candidate_bytes).expect("utf8"))
            .expect("valid candidate uci");
    let mlo = cand_doc.section_by_name(SECTION).expect("mlo section");
    assert_eq!(mlo.get_option("dtim_period"), Some("2"));
    assert_eq!(mlo.get_option("uapsd"), Some("1"));
    let _ = fs::remove_dir_all(&backup);

    // Case C: User custom dtim_period='3' and uapsd='1' respected on zte_wifi7_mlo
    env.write(
        "etc/config/wireless",
        &make_wireless_cfg(
            "\toption dtim_period '3'\n\toption uapsd '1'\n",
            "\toption dtim_period '3'\n\toption uapsd '1'\n",
        ),
        false,
    );
    let mut ctx = Wifi7Context::new();
    ctx.prepare();
    assert!(ctx.state.supported, "unexpected block: {}", ctx.state.reason);
    ctx.original_bytes = ctx.plan.snapshot_bytes.clone();
    assert!(ctx.make_candidate(1), "make_candidate failed: {}", ctx.failure);
    let cand_doc =
        UciDoc::parse_strict(std::str::from_utf8(&ctx.candidate_bytes).expect("utf8"))
            .expect("valid candidate uci");
    let mlo = cand_doc.section_by_name(SECTION).expect("mlo section");
    assert_eq!(mlo.get_option("dtim_period"), Some("3"));
    assert_eq!(mlo.get_option("uapsd"), Some("1"));
    let _ = fs::remove_dir_all(&backup);

    // Case D: Automatic migration requires an exact digest, unlike explicit disable,
    // while a verified migration that updates owner + manifest remains valid and cleanly restores APs.
    let legacy_mlo_str = format!(
        "config wifi-device 'radio0'\n\
         \toption type 'mac80211'\n\
         \toption band '2g'\n\
         \toption he_mu_edca_ac_vo_aifsn '2'\n\n\
         config wifi-device 'radio1'\n\
         \toption type 'mac80211'\n\
         \toption band '5g'\n\
         \toption he_mu_edca_ac_vo_aifsn '2'\n\n\
         config wifi-iface '{SECTION}'\n\
         \toption zte_owner '{OWNER}'\n\
         \toption ifname '{IFNAME}'\n\
         \tlist device 'radio0'\n\
         \tlist device 'radio1'\n\
         \toption mode 'ap'\n\
         \toption network 'lan'\n\
         \toption mlo '1'\n\
         \toption ssid 'ParityHome'\n\
         \toption disabled '0'\n"
    );
    let legacy_doc = UciDoc::parse_strict(&legacy_mlo_str).expect("legacy doc");
    let legacy_sec = legacy_doc.section_by_name(SECTION).expect("legacy sec");
    let orig_bytes = make_wireless_cfg("", "").into_bytes();
    let aps_bytes = concat!(
        "config wifi-iface 'default_radio0'\n\toption device 'radio0'\n\toption mode 'ap'\n\toption ssid 'ParityHome'\n\n",
        "config wifi-iface 'default_radio1'\n\toption device 'radio1'\n\toption mode 'ap'\n\toption ssid 'ParityHome'\n",
    )
    .as_bytes()
    .to_vec();
    let enabled_bytes = format!("{}\n", sha256_hex(legacy_mlo_str.as_bytes())).into_bytes();
    let owner_bytes = format!("{}\n", Wifi7Context::owner_digest(legacy_sec)).into_bytes();
    let manifest_str = format_sha256_manifest(&[
        ("original", &orig_bytes),
        ("aps", &aps_bytes),
        ("enabled", &enabled_bytes),
        ("owner", &owner_bytes),
    ]);
    fs::create_dir_all(&backup).expect("backup dir");
    fs::write(backup.join("original"), &orig_bytes).expect("orig");
    fs::write(backup.join("aps"), &aps_bytes).expect("aps");
    fs::write(backup.join("enabled"), &enabled_bytes).expect("enabled");
    fs::write(backup.join("owner"), &owner_bytes).expect("owner");
    fs::write(backup.join("manifest"), manifest_str.as_bytes()).expect("manifest");

    // Adding dtim_period='2' / uapsd='1' WITHOUT updating recorded owner digest MUST fail verification
    let migrated_str = format!("{legacy_mlo_str}\toption dtim_period '2'\n\toption uapsd '1'\n");
    let migrated_doc = UciDoc::parse_strict(&migrated_str).expect("migrated doc");
    let migrated_sec = migrated_doc.section_by_name(SECTION).expect("migrated sec");
    let ctx = Wifi7Context::new();
    assert!(
        !ctx.valid_backup(migrated_sec),
        "unrecorded dtim_period/uapsd additions must NOT bypass exact owner digest verification"
    );

    // The real upgrade path must re-sign only the managed AP, even before
    // netifd is up, and never touch the original APs or enabled-file hash.
    env.write("etc/config/wireless", &legacy_mlo_str, false);
    let mut migration = Wifi7Context::new();
    migration.prepare();
    migration.migrate_lowlat().expect("upgrade managed AP");
    assert_eq!(fs::read_to_string(resolve_path(CFG_PATH)).unwrap(), migrated_str);
    assert_eq!(fs::read(backup.join("original")).unwrap(), orig_bytes);
    assert_eq!(fs::read(backup.join("aps")).unwrap(), aps_bytes);
    assert_eq!(fs::read(backup.join("enabled")).unwrap(), enabled_bytes);
    let once = migration_files();
    assert_eq!(crate::wifi7::run(&["migrate-lowlat".into()]), 0);
    assert_eq!(migration_files(), once);

    let mut ctx_migrated = Wifi7Context::new();
    ctx_migrated.prepare();
    assert!(ctx_migrated.state.managed);
    assert!(ctx_migrated.state.supported, "recorded migrated digest must pass preflight: {}", ctx_migrated.state.reason);
    assert!(ctx_migrated.valid_backup(migrated_sec));
    assert!(ctx_migrated.make_candidate(0), "disable after recorded migration must succeed");
    let restored_str = std::str::from_utf8(&ctx_migrated.candidate_bytes).expect("utf8");
    let restored_doc = UciDoc::parse_strict(restored_str).expect("restored uci");
    assert!(restored_doc.section_by_name(SECTION).is_none());
    assert!(restored_doc.section_by_name("default_radio0").is_some());
    assert!(restored_doc.section_by_name("default_radio1").is_some());
    assert_eq!(
        restored_doc.section_by_name("radio1").and_then(|s| s.get_option("he_mu_edca_ac_vo_aifsn")),
        Some("2"),
        "disabling migrated MLO must preserve independent radio lowlat tuning"
    );

    // Subsequent user edits must still invalidate the automatic migration digest.
    let tampered_dtim = UciDoc::parse_strict(&format!(
        "{legacy_mlo_str}\toption dtim_period '3'\n\toption uapsd '1'\n"
    ))
    .expect("tampered doc");
    assert!(
        !ctx_migrated.valid_backup(tampered_dtim.section_by_name(SECTION).expect("sec")),
        "modified dtim_period must fail backup owner verification"
    );

    let tampered_ssid = UciDoc::parse_strict(&migrated_str.replace("ParityHome", "EvilHome"))
        .expect("tampered ssid");
    assert!(
        !ctx_migrated.valid_backup(tampered_ssid.section_by_name(SECTION).expect("sec")),
        "modified ssid must fail backup owner verification"
    );
    let _ = fs::remove_dir_all(&backup);

    // Foreign zte_wifi7_mlo (missing zte_owner or wrong ifname) must be rejected by preflight
    let foreign_mlo = format!(
        "config wifi-iface '{SECTION}'\n\
         \toption ifname 'wlan0'\n\
         \toption mode 'ap'\n\
         \toption mlo '1'\n\
         \toption ssid 'UserMLO'\n"
    );
    env.write("etc/config/wireless", &foreign_mlo, false);
    let mut ctx_foreign = Wifi7Context::new();
    ctx_foreign.prepare();
    assert!(!ctx_foreign.state.managed);
    assert!(!ctx_foreign.state.supported);
}

#[test]
fn heal_mlo_handles_healthy_dfs_cac_and_single_link_recovery() {
    let _lock = TEST_ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let env = TestEnvGuard::new("zte-wifi7-heal.");
    env.install_mock_bins();

    let mlo_cfg = format!(
        "config wifi-device 'radio0'\n\
         \toption type 'mac80211'\n\
         \toption path 'test/phy'\n\
         \toption band '2g'\n\
         \toption radio '0'\n\
         \toption htmode 'EHT20'\n\n\
         config wifi-device 'radio1'\n\
         \toption type 'mac80211'\n\
         \toption path 'test/phy'\n\
         \toption band '5g'\n\
         \toption radio '1'\n\
         \toption htmode 'EHT80'\n\
         \toption channel '149'\n\n\
         config wifi-iface '{SECTION}'\n\
         \tlist device 'radio0'\n\
         \tlist device 'radio1'\n\
         \toption mode 'ap'\n\
         \toption network 'lan'\n\
         \toption ifname 'zte-mld0'\n\
         \toption mlo '1'\n\
         \toption ssid 'ParityHome'\n\
         \toption zte_owner '{OWNER}'\n"
    );
    env.write("etc/config/wireless", &mlo_cfg, false);
    env.write("var/run/hostapd/phy0-ap0", "", false);

    let wifi_log = env.root.join("wifi.log");
    let links_file = env.root.join("mlo_links");
    let cac_file = env.root.join("dfs_cac");
    env.write(
        "iw",
        &format!(
            "#!/bin/sh\n\
             if [ \"$1\" = \"dev\" ] && [ \"$2\" = \"zte-mld0\" ] && [ \"$3\" = \"info\" ]; then\n\
               n=$(cat \"{}\" 2>/dev/null || echo 2)\n\
               echo \"Interface zte-mld0\"\n\
               echo \"    type AP\"\n\
               echo \"    MLD with links:\"\n\
               echo \"     - link ID  0 link addr omitted\"\n\
               echo \"       channel 1 (2412 MHz), width: 20 MHz\"\n\
               if [ \"$n\" = \"2\" ]; then\n\
                 echo \"     - link ID  1 link addr omitted\"\n\
                 echo \"       channel 149 (5745 MHz), width: 80 MHz\"\n\
               fi\n\
               exit 0\n\
             fi\n\
             [ \"$1\" = \"dev\" ] && exit 0\n\
             exit 1\n",
            links_file.display()
        ),
        true,
    );
    env.write(
        "hostapd_cli",
        &format!(
            "#!/bin/sh\n\
             if [ -f \"{}\" ]; then\n\
               echo \"state=DFS\"\n\
               echo \"cac_time_left_seconds=42\"\n\
             else\n\
               echo \"state=ENABLED\"\n\
             fi\n",
            cac_file.display()
        ),
        true,
    );
    env.write(
        "wifi",
        &format!(
            "#!/bin/sh\n\
             printf '%s\\n' \"$*\" >> \"{}\"\n\
             if [ \"$1\" = \"up\" ]; then\n\
               printf '2\\n' > \"{}\"\n\
             fi\n\
             exit 0\n",
            wifi_log.display(),
            links_file.display()
        ),
        true,
    );

    // 1. Healthy 2-link MLO: no-op, wifi never called.
    fs::write(&links_file, "2\n").unwrap();
    let mut ctx = Wifi7Context::new();
    ctx.prepare();
    assert_eq!(ctx.heal_mlo(), Ok(false));
    assert!(ctx.state.active && ctx.state.links == 2);
    assert!(!wifi_log.exists(), "healthy MLO must not trigger wifi down/up");

    // 2. Degraded links=1 during active DFS CAC: MUST refuse to interrupt CAC.
    fs::write(&links_file, "1\n").unwrap();
    fs::write(&cac_file, "1\n").unwrap();
    let mut ctx_cac = Wifi7Context::new();
    ctx_cac.prepare();
    let cac_err = ctx_cac.heal_mlo().expect_err("DFS CAC must refuse heal");
    assert!(cac_err.contains("DFS"), "unexpected error: {cac_err}");
    assert!(!wifi_log.exists(), "DFS CAC must not be interrupted");
    let _ = fs::remove_file(&cac_file);

    // 3. Degraded links=1 outside DFS CAC: executes full wifi down && wifi up -> recovers links=2.
    let mut ctx_heal = Wifi7Context::new();
    ctx_heal.prepare();
    assert_eq!(ctx_heal.heal_mlo(), Ok(true));
    assert!(ctx_heal.state.active && ctx_heal.state.links == 2);
    let calls = fs::read_to_string(&wifi_log).unwrap();
    assert_eq!(calls.lines().collect::<Vec<_>>(), vec!["down", "up"]);
}

#[test]
fn preflight_checks_structural_multi_ap_before_11r_and_ignores_disabled_11r() {
    let _lock = TEST_ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let env = TestEnvGuard::new("zte-wifi7-11r-order.");
    env.install_mock_bins();

    // 1. Disabled default_radio0/1 with ieee80211r='1' MUST NOT trigger 802.11r conflict
    //    when active zmesh_ap_radio0/1 pair has ieee80211r='0'.
    let cfg_disabled_11r = "\
config wifi-device 'radio0'
\toption type 'mac80211'
\toption path 'test/phy'
\toption band '2g'
\toption radio '0'
\toption htmode 'EHT40'

config wifi-device 'radio1'
\toption type 'mac80211'
\toption path 'test/phy'
\toption band '5g'
\toption radio '1'
\toption htmode 'EHT160'

config wifi-iface 'default_radio0'
\toption device 'radio0'
\toption mode 'ap'
\toption network 'lan'
\toption ssid 'Legacy2G'
\toption key '12345678'
\toption encryption 'sae-mixed'
\toption ieee80211r '1'
\toption disabled '1'

config wifi-iface 'default_radio1'
\toption device 'radio1'
\toption mode 'ap'
\toption network 'lan'
\toption ssid 'Legacy5G'
\toption key '12345678'
\toption encryption 'sae-mixed'
\toption ieee80211r '1'
\toption disabled '1'

config wifi-iface 'zmesh_ap_radio0'
\toption device 'radio0'
\toption mode 'ap'
\toption network 'lan'
\toption ssid 'FerroHome'
\toption key '12345678'
\toption encryption 'sae-mixed'
\toption ocv '0'
\toption ieee80211r '0'
\toption disabled '0'

config wifi-iface 'zmesh_ap_radio1'
\toption device 'radio1'
\toption mode 'ap'
\toption network 'lan'
\toption ssid 'FerroHome'
\toption key '12345678'
\toption encryption 'sae-mixed'
\toption ocv '0'
\toption ieee80211r '0'
\toption disabled '0'
";
    env.write("etc/config/wireless", cfg_disabled_11r, false);
    let mut ctx_ok = Wifi7Context::new();
    ctx_ok.prepare();
    assert!(
        ctx_ok.state.supported,
        "disabled default_radio0/1 with ieee80211r=1 must not block MLO: {}",
        ctx_ok.state.reason
    );
    assert!(
        ctx_ok.state.warning.is_empty(),
        "disabled unused AP with 11r must not emit warning: {}",
        ctx_ok.state.warning
    );

    // 2. Real-device 6-section layout: zmesh_ext1_radio0/1 are excluded as Extra and preserved;
    //    zmesh_ap_radio0/1 are uniquely selected as primary and 802.11r is auto-handled (no confirmation lock!).
    let cfg_multi_ap_with_11r = format!(
        "{}\n\
config wifi-iface 'zmesh_ext1_radio0'
\toption device 'radio0'
\toption mode 'ap'
\toption network 'lan'
\toption ssid 'FerroIoT'
\toption key '12345678'
\toption encryption 'psk2'
\toption disabled '0'

config wifi-iface 'zmesh_ext1_radio1'
\toption device 'radio1'
\toption mode 'ap'
\toption network 'lan'
\toption ssid 'FerroIoT5G'
\toption key '12345678'
\toption encryption 'psk2'
\toption disabled '0'
",
        cfg_disabled_11r.replace(
            "config wifi-iface 'zmesh_ap_radio0'\n\toption device 'radio0'\n\toption mode 'ap'\n\toption network 'lan'\n\toption ssid 'FerroHome'\n\toption key '12345678'\n\toption encryption 'sae-mixed'\n\toption ocv '0'\n\toption ieee80211r '0'",
            "config wifi-iface 'zmesh_ap_radio0'\n\toption device 'radio0'\n\toption mode 'ap'\n\toption network 'lan'\n\toption ssid 'FerroHome'\n\toption key '12345678'\n\toption encryption 'sae-mixed'\n\toption ocv '0'\n\toption ieee80211r '1'"
        )
    );
    env.write("etc/config/wireless", &cfg_multi_ap_with_11r, false);
    let mut ctx_extra = Wifi7Context::new();
    ctx_extra.prepare();
    assert!(ctx_extra.state.can_enable);
    assert!(ctx_extra.state.supported);
    assert!(ctx_extra.state.required_confirmations.is_empty());
    assert_eq!(ctx_extra.state.primary_2g, "zmesh_ap_radio0");
    assert_eq!(ctx_extra.state.primary_5g, "zmesh_ap_radio1");
    assert!(
        ctx_extra.state.warning.contains("802.11r"),
        "expected 802.11r auto-disable warning: {}",
        ctx_extra.state.warning
    );

    // 2b. Two equal-priority eligible LAN APs on 2.4G MUST still report structural ambiguity.
    let cfg_ambig = "\
config wifi-device 'radio0'
\toption type 'mac80211'
\toption path 'test/phy'
\toption band '2g'
\toption radio '0'
\toption htmode 'EHT40'

config wifi-device 'radio1'
\toption type 'mac80211'
\toption path 'test/phy'
\toption band '5g'
\toption radio '1'
\toption htmode 'EHT160'

config wifi-iface 'lan_a'
\toption device 'radio0'
\toption mode 'ap'
\toption network 'lan'
\toption ssid 'HomeA'
\toption key '12345678'
\toption encryption 'sae-mixed'
\toption ieee80211r '1'
\toption disabled '0'

config wifi-iface 'lan_b'
\toption device 'radio0'
\toption mode 'ap'
\toption network 'lan'
\toption ssid 'HomeB'
\toption key '12345678'
\toption encryption 'sae-mixed'
\toption disabled '0'

config wifi-iface 'default_radio1'
\toption device 'radio1'
\toption mode 'ap'
\toption network 'lan'
\toption ssid 'HomeA'
\toption key '12345678'
\toption encryption 'sae-mixed'
\toption disabled '0'
";
    env.write("etc/config/wireless", cfg_ambig, false);
    let mut ctx_ambig = Wifi7Context::new();
    ctx_ambig.prepare();
    assert!(!ctx_ambig.state.can_enable);
    assert_eq!(
        ctx_ambig.state.reason,
        "2.4 GHz 有多个候选主热点，无法唯一判定"
    );

    // 3. Single active AP per band with ieee80211r='1' auto-scrubs 802.11r without confirmation deadlock.
    let cfg_single_pair_11r = cfg_disabled_11r.replace(
        "config wifi-iface 'zmesh_ap_radio0'\n\toption device 'radio0'\n\toption mode 'ap'\n\toption network 'lan'\n\toption ssid 'FerroHome'\n\toption key '12345678'\n\toption encryption 'sae-mixed'\n\toption ocv '0'\n\toption ieee80211r '0'",
        "config wifi-iface 'zmesh_ap_radio0'\n\toption device 'radio0'\n\toption mode 'ap'\n\toption network 'lan'\n\toption ssid 'FerroHome'\n\toption key '12345678'\n\toption encryption 'sae-mixed'\n\toption ocv '0'\n\toption ieee80211r '1'",
    );
    env.write("etc/config/wireless", &cfg_single_pair_11r, false);
    let mut ctx_11r = Wifi7Context::new();
    ctx_11r.prepare();
    assert!(ctx_11r.state.supported && ctx_11r.state.can_enable);
    assert!(ctx_11r.state.required_confirmations.is_empty());
    assert!(
        ctx_11r.state.warning.contains("802.11r"),
        "expected 802.11r warning: {}",
        ctx_11r.state.warning
    );
}

#[test]
fn mlo_sae_compat_enable_sets_rsn_override_pmf_zero_and_safe_split_roundtrips() {
    let _lock = TEST_ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let env = TestEnvGuard::new("zte-wifi7-sae-compat.");
    env.install_mock_bins();
    env.write("sys/class/ieee80211/phy0/macaddress", "00:11:22:33:44:00\n", false);
    let cfg = make_wireless_cfg("", "")
        .replace("htmode 'EHT20'", "htmode 'EHT40'\n\toption channel '6'")
        .replace("htmode 'EHT160'", "htmode 'EHT160'\n\toption channel '36'");
    env.write("etc/config/wireless", &cfg, false);
    let opts_compat = ApplyOptions { encryption: "sae-compat".to_string(), ..ApplyOptions::default() };
    let mut ctx = Wifi7Context::new();
    ctx.prepare_for_write_with_options(&opts_compat);
    assert!(ctx.state.can_enable, "reason={}", ctx.state.reason);
    ctx.original_bytes = ctx.plan.snapshot_bytes.clone();
    assert!(ctx.make_candidate(1), "failure={}", ctx.failure);
    let cand = String::from_utf8(ctx.candidate_bytes.clone()).unwrap();
    let mlo = UciDoc::parse_strict(&cand).unwrap().section_by_name(SECTION).unwrap().clone();
    assert_eq!((mlo.get_option("encryption"), mlo.get_option("ieee80211w"), mlo.get_option("gcmp256"), mlo.get_option("sae_ext_key")), (Some("sae-compat"), Some("0"), Some("1"), Some("1")));

    // Safe-split without backup preserves sae-compat + ieee80211w='0' and re-enables cleanly.
    env.write("etc/config/wireless", &cand, false);
    fs::remove_dir_all(resolve_path(BACKUP_DIR)).unwrap();
    let opts_def = ApplyOptions::default();
    ctx.prepare_for_write_with_options(&opts_def);
    assert!(ctx.state.encryption == "sae-compat" && ctx.state.can_disable, "{}", ctx.state.reason);
    assert!(ctx.make_candidate(0), "failure={}", ctx.failure);
    let split_raw = String::from_utf8(ctx.candidate_bytes.clone()).unwrap();
    let split_doc = UciDoc::parse_strict(&split_raw).unwrap();
    for name in ["default_radio0", "default_radio1"] {
        let ap = split_doc.section_by_name(name).unwrap();
        assert_eq!(
            (
                ap.get_option("encryption"),
                ap.get_option("ieee80211w"),
                ap.get_option("gcmp256"),
                ap.get_option("sae_ext_key"),
            ),
            (Some("sae-compat"), Some("0"), Some("1"), Some("1"))
        );
    }

    env.write("etc/config/wireless", &split_raw, false);
    ctx.prepare_for_write_with_options(&opts_def);
    assert!(ctx.state.can_enable && ctx.state.encryption == "sae-compat", "{}", ctx.state.reason);
    ctx.original_bytes = ctx.plan.snapshot_bytes.clone();
    assert!(ctx.make_candidate(1), "failure={}", ctx.failure);
    let reen = UciDoc::parse_strict(std::str::from_utf8(&ctx.candidate_bytes).unwrap()).unwrap().section_by_name(SECTION).unwrap().clone();
    assert_eq!((reen.get_option("encryption"), reen.get_option("ieee80211w"), reen.get_option("gcmp256"), reen.get_option("sae_ext_key")), (Some("sae-compat"), Some("0"), Some("1"), Some("1")));
}

#[test]
fn p1_06_disable_failure_rolls_back_only_when_probe_clean_and_no_dfs_or_edit() {
    let _lock = TEST_ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let env = TestEnvGuard::new("zte-wifi7-p1-06.");
    let mut ctx = managed_ap(&env, &[]);
    let root_s = env.root.display().to_string();
    let cfg_path = resolve_path(CFG_PATH);
    let mlo_cfg = fs::read_to_string(&cfg_path).unwrap();

    let install = |env: &TestEnvGuard, mode: &str| {
        let iw = if mode == "iw-fail" {
            format!("#!/bin/sh\n[ \"$*\" = \"dev zte-mld0 info\" ] && [ -e \"{root_s}/live\" ] && {{ echo 'Interface zte-mld0\n type AP\n MLD with links:\n  - link ID 0\n    channel 1 (2412 MHz)\n  - link ID 1\n    channel 149 (5745 MHz)'; exit 0; }}\nexit 1\n")
        } else {
            format!("#!/bin/sh\nR=\"{root_s}\"\nif [ \"$#\" = 1 ] && [ \"$1\" = dev ]; then [ -e \"$R/live\" ] && exit 0; echo 'Interface ap0\n type AP\n channel 1 (2412 MHz)\nInterface ap1\n type AP\n channel 149 (5745 MHz)'; exit 0; fi\n[ \"$*\" = \"dev zte-mld0 info\" ] && [ -e \"$R/live\" ] || exit 1\necho 'Interface zte-mld0\n type AP\n MLD with links:\n  - link ID 0\n    channel 1 (2412 MHz)\n  - link ID 1\n    channel 149 (5745 MHz)'\n")
        };
        let wifi = if mode == "concurrent-edit" {
            format!("#!/bin/sh\nrm -f \"{root_s}/live\"; echo '# external edit' >> \"{root_s}/etc/config/wireless\"; exit 0\n")
        } else {
            format!("#!/bin/sh\necho reload >> \"{root_s}/wifi.calls\"; if grep -q 'zte_wifi7_mlo' \"{root_s}/etc/config/wireless\"; then touch \"{root_s}/live\"; else rm -f \"{root_s}/live\"; fi\n")
        };
        let hostapd = if mode == "dfs" {
            "#!/bin/sh\nif [ \"$2\" = ap1 ]; then echo state=DFS; echo cac_time_left_seconds=30; else echo state=ENABLED; echo freq=2412; echo bss[0]=ap0; echo ssid[0]=ParityHome; fi\n"
        } else {
            "#!/bin/sh\nif [ \"$1 $2 $3 $5\" = \"-i zte-mld0 -l status\" ]; then echo state=ENABLED; exit 0; fi\ncase \"$2\" in ap0) echo state=ENABLED; echo freq=2412; echo bss[0]=ap0; echo ssid[0]=Wrong;; ap1) echo state=ENABLED; echo freq=5745; echo bss[0]=ap1; echo ssid[0]=Wrong;; *) exit 1;; esac\n"
        };
        env.write("iw", &iw, true);
        env.write("wifi", &wifi, true);
        env.write("hostapd_cli", hostapd, true);
    };

    install(&env, "rollback");
    ctx.prepare(); ctx.run_apply(0, 1);
    assert_eq!(fs::read_to_string(&cfg_path).unwrap(), mlo_cfg);
    assert!(ctx.failure.contains("已恢复原配置") && fs::read_to_string(env.root.join("wifi.calls")).unwrap().lines().count() == 2);

    install(&env, "iw-fail");
    ctx.prepare(); ctx.run_apply(0, 1);
    assert!(!fs::read_to_string(&cfg_path).unwrap().contains("zte_wifi7_mlo") && ctx.failure.contains("iw 异常"));

    let mut ctx_dfs = managed_ap(&env, &[]);
    install(&env, "dfs");
    ctx_dfs.prepare(); ctx_dfs.run_apply(0, 1);
    assert!(!fs::read_to_string(&cfg_path).unwrap().contains("zte_wifi7_mlo") && ctx_dfs.failure.contains("DFS"));

    let mut ctx_edit = managed_ap(&env, &[]);
    install(&env, "concurrent-edit");
    ctx_edit.prepare(); ctx_edit.run_apply(0, 1);
    assert!(fs::read_to_string(&cfg_path).unwrap().contains("# external edit") && ctx_edit.failure.contains("并发修改"));
}

#[test]
fn sae_compat_reason_and_zmesh_mlo_enable_sync() {
    let _lock = TEST_ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let env = TestEnvGuard::new("zte-wifi7-sae-compat-zmesh-");
    env.install_mock_bins();
    env.write("sys/class/ieee80211/phy0/macaddress", "00:11:22:33:44:00\n", false);
    let cfg = make_wireless_cfg("", "")
        .replace("htmode 'EHT20'", "htmode 'EHT40'\n\toption channel '6'")
        .replace("htmode 'EHT160'", "htmode 'EHT160'\n\toption channel '36'");
    env.write("etc/config/wireless", &cfg, false);
    env.write("etc/config/zmesh", "config zmesh 'global'\n\toption enabled '1'\n\toption mlo_enable '0'\n", false);

    let mut ctx = Wifi7Context::new();
    ctx.prepare_with_options(&ApplyOptions { encryption: "sae-compat".to_string(), ..ApplyOptions::default() });
    assert!(ctx.state.supported && ctx.state.reason.contains("RSN Override 2"), "{}", ctx.state.reason);
    assert!(!ctx.state.reason.contains("强制 PMF") && !ctx.state.reason.contains("断开"));

    let root_s = env.root.display().to_string();
    env.write("iw", &format!("#!/bin/sh\nR=\"{root_s}\"\nif [ \"$#\" = 1 ] && [ \"$1\" = dev ]; then [ -e \"$R/live\" ] && exit 0; echo 'Interface ap0\n type AP\n channel 6 (2437 MHz)\nInterface ap1\n type AP\n channel 36 (5180 MHz)'; exit 0; fi\n[ \"$*\" = \"dev zte-mld0 info\" ] && [ -e \"$R/live\" ] || exit 1\necho 'Interface zte-mld0\n type AP\n MLD with links:\n  - link ID  0\n    channel 6 (2437 MHz)\n  - link ID  1\n    channel 36 (5180 MHz)'\n"), true);
    env.write("hostapd_cli", "#!/bin/sh\nif [ \"$1 $2 $3 $5\" = \"-i zte-mld0 -l status\" ]; then echo state=ENABLED; exit 0; fi\ncase \"$2\" in ap0) echo state=ENABLED; echo freq=2437; echo bss[0]=ap0; echo ssid[0]=ParityHome;; ap1) echo state=ENABLED; echo freq=5180; echo bss[0]=ap1; echo bssid[0]=02:00:00:00:00:4d; echo ssid[0]=ParityHome;; *) exit 1;; esac\n", true);
    env.write("wifi", &format!("#!/bin/sh\ntouch \"{root_s}/live\"\n"), true);
    ctx.prepare_for_write();
    ctx.state.operation_id = "op-zmesh-sync".into();
    ctx.state.op_target = "enable".into();
    ctx.run_apply(1, 0);
    assert_eq!(ctx.state.op_phase, "succeeded", "{}", ctx.failure);
    assert!(fs::read_to_string(resolve_path(ZMESH_CFG)).unwrap().contains("option mlo_enable '1'"));
}

#[test]
fn p1_10_primary_ap_excludes_isolate_guest_backhaul_and_multi_ap() {
    let mut cfg = String::new();
    for (name, dev, extra) in [
        ("bad_iso", "radio0", "\toption isolate '1'\n"),
        ("bad_guest", "radio0", "\toption guest '1'\n"),
        ("bad_bh", "radio0", "\toption backhaul '1'\n"),
        ("bad_map", "radio0", "\toption multi_ap '1'\n"),
        ("iot_main", "radio0", ""), ("extra_lan", "radio0", ""), ("home_guest", "radio0", ""),
        ("main_bh", "radio1", ""), ("zmesh_ext1_radio0", "radio0", ""),
        ("good_2g", "radio0", ""), ("good_5g", "radio1", ""),
    ] {
        cfg.push_str(&format!("config wifi-iface '{name}'\n\toption device '{dev}'\n\toption mode 'ap'\n\toption network 'lan'\n\toption disabled '0'\n{extra}\n"));
    }
    let doc = UciDoc::parse_strict(&cfg).unwrap();
    let (i2, i5) = select_primary_ap_pair(&doc, "radio0", "radio1").unwrap();
    assert_eq!((doc.sections[i2].name.as_deref(), doc.sections[i5].name.as_deref()), (Some("good_2g"), Some("good_5g")));
    for ex in ["iot_main", "extra_lan", "home_guest", "main_bh", "ext-5g", "zmesh_ext2"] { assert!(is_excluded_primary_name(ex)); }
    for ok in ["default_radio0", "external_home"] { assert!(!is_excluded_primary_name(ok)); }
}

#[test]
fn op_deadline_sec_roundtrips_extends_and_clears_on_terminal() {
    let _lock = TEST_ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let env = TestEnvGuard::new("zte-wifi7-deadline.");
    let state_dir = resolve_path(STATE_DIR);
    let initial = now_unix_sec() + 260;
    let op = OpState { operation_id: "op-1".into(), op_target: "enable".into(), op_phase: "pending".into(), op_deadline_sec: initial, ..OpState::default() };
    write_op_state_atomic(&state_dir, &op).unwrap();
    assert_eq!(read_op_state(&state_dir).unwrap().op_deadline_sec, initial);
    let mut ctx = Wifi7Context::new();
    ctx.state.operation_id = "op-1".into();
    ctx.state.op_target = "enable".into();
    ctx.state.op_phase = "pending".into();
    ctx.state.op_deadline_sec = initial.saturating_sub(200);
    ctx.extend_op_deadline(OP_DEFAULT_DEADLINE_SECS);
    assert!(read_op_state(&state_dir).unwrap().op_deadline_sec >= now_unix_sec() + OP_DEFAULT_DEADLINE_SECS - 5);
    ctx.finish(1);
    assert_eq!(read_op_state(&state_dir).unwrap().op_deadline_sec, 0);
    let _ = fs::remove_dir_all(&env.root);
}

#[test]
fn bug_2b_03_sae_pwe_allowed_for_mlo_enable() {
    let _lock = TEST_ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let env = TestEnvGuard::new("zte-wifi7-sae-pwe.");
    env.install_mock_bins();
    let cfg = make_wireless_cfg(
        "\toption sae_pwe '2'\n\toption gcmp256 '1'\n\toption sae_ext_key '1'\n",
        "\toption sae_pwe '2'\n",
    );
    env.write("etc/config/wireless", &cfg, false);
    let mut ctx = Wifi7Context::new();
    ctx.prepare();
    assert!(ctx.state.supported && ctx.state.can_enable, "{}", ctx.state.reason);
    ctx.original_bytes = ctx.plan.snapshot_bytes.clone();
    assert!(ctx.make_candidate(1), "{}", ctx.failure);
}

#[test]
fn bug_2b_04_diff_band_disable_keeps_current_creds_by_default() {
    let _lock = TEST_ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let env = TestEnvGuard::new("zte-wifi7-2b-04.");
    env.install_mock_bins();
    let cfg = make_wireless_cfg("", "")
        .replacen("option ssid 'ParityHome'", "option ssid 'Home2G'", 1)
        .replacen("option key '12345678'", "option key 'pass2g1234'", 1)
        .replacen("option ssid 'ParityHome'", "option ssid 'Home5G'", 1)
        .replacen("option key '12345678'", "option key 'pass5g5678'", 1);
    env.write("etc/config/wireless", &cfg, false);

    let enable_opts = ApplyOptions {
        source_band: "5g".to_string(),
        encryption: "sae-compat".to_string(),
        ..ApplyOptions::default()
    };
    let mut ctx = Wifi7Context::new();
    ctx.prepare_with_options(&enable_opts);
    assert!(ctx.state.supported && ctx.state.can_enable, "{}", ctx.state.reason);
    ctx.original_bytes = ctx.plan.snapshot_bytes.clone();
    assert!(ctx.make_candidate(1), "{}", ctx.failure);
    env.write("etc/config/wireless", std::str::from_utf8(&ctx.candidate_bytes).unwrap(), false);

    // Without editing MLO, status compares against BOTH original APs -> credentials_changed=true & split.
    ctx.prepare();
    assert!(ctx.state.snapshot_available && ctx.state.credentials_changed);
    assert_eq!(ctx.state.restore_mode, "split");

    // Default/explicit keep_current_creds=true splits both bands to current MLO creds + sae-compat opts.
    ctx.prepare_with_options(&ApplyOptions {
        keep_current_creds: true,
        ..ApplyOptions::default()
    });
    assert_eq!(ctx.state.restore_mode, "split");
    assert!(ctx.make_candidate(0), "{}", ctx.failure);
    let split = UciDoc::parse_strict(std::str::from_utf8(&ctx.candidate_bytes).unwrap()).unwrap();
    for name in ["default_radio0", "default_radio1"] {
        let ap = split.section_by_name(name).unwrap();
        assert_eq!(
            (
                ap.get_option("ssid"),
                ap.get_option("key"),
                ap.get_option("encryption"),
                ap.get_option("ieee80211w"),
                ap.get_option("gcmp256"),
                ap.get_option("sae_ext_key"),
            ),
            (Some("Home5G"), Some("pass5g5678"), Some("sae-compat"), Some("0"), Some("1"), Some("1"))
        );
    }

    // keep_current_creds=false restores both original snapshot credentials.
    ctx.prepare_with_options(&ApplyOptions {
        keep_current_creds: false,
        ..ApplyOptions::default()
    });
    assert_eq!(ctx.state.restore_mode, "snapshot");
    assert!(ctx.make_candidate(0), "{}", ctx.failure);
    assert_eq!(ctx.candidate_bytes, cfg.as_bytes());
}

#[test]
fn bug_2b_10_disable_keep_creds_syncs_zmesh_global() {
    let _lock = TEST_ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let env = TestEnvGuard::new("zte-wifi7-2b-10.");
    let mut ctx = managed_ap(&env, &[]);
    let cfg = fs::read_to_string(resolve_path(CFG_PATH)).unwrap()
        .replace("option ssid 'ParityHome'", "option ssid 'New'\\''MLO'")
        .replace("12345678", "newpass99")
        .replace("option encryption 'sae'", "option encryption 'sae-compat'");
    env.write("etc/config/wireless", &cfg, false);
    let zmesh_with_5g = "\
config zmesh 'global'
\toption enabled '1'
\toption mlo_enable '1'
\toption ssid 'Old2G'
\toption ssid_5g 'Old5G'
\toption passphrase 'oldpass2g'
\toption passphrase_5g 'oldpass5g'
\toption key 'oldpass2g'
\toption key_5g 'oldpass5g'
\toption encryption 'sae-mixed'
\toption encryption_5g 'sae-mixed'
";
    env.write("etc/config/zmesh", zmesh_with_5g, false);

    ctx.prepare();
    assert!(ctx.make_candidate(0), "{}", ctx.failure);
    assert_eq!(ctx.side_edits.len(), 1);
    let updated = UciDoc::parse_strict(std::str::from_utf8(&ctx.side_edits[0].new_bytes).unwrap()).unwrap();
    let g = updated.section_by_name("global").unwrap();
    assert_eq!(g.get_option("mlo_enable"), Some("0"));
    assert_eq!(g.get_option("ssid"), Some("New'MLO"));
    assert_eq!(g.get_option("ssid_5g"), Some("New'MLO"));
    assert_eq!(g.get_option("passphrase"), Some("newpass99"));
    assert_eq!(g.get_option("passphrase_5g"), Some("newpass99"));
    assert_eq!(g.get_option("key"), Some("newpass99"));
    assert_eq!(g.get_option("key_5g"), Some("newpass99"));
    assert_eq!(g.get_option("encryption"), Some("sae-compat"));
    assert_eq!(g.get_option("encryption_5g"), Some("sae-compat"));

    // Without *_5g options, do not invent them.
    let zmesh_plain = "config zmesh 'global'\n\toption enabled '1'\n\toption mlo_enable '1'\n\toption ssid 'Old'\n\toption passphrase 'oldpass2g'\n\toption key 'oldpass2g'\n\toption encryption 'sae'\n";
    env.write("etc/config/zmesh", zmesh_plain, false);
    ctx.prepare();
    assert!(ctx.make_candidate(0), "{}", ctx.failure);
    let plain_doc = UciDoc::parse_strict(std::str::from_utf8(&ctx.side_edits[0].new_bytes).unwrap()).unwrap();
    let gp = plain_doc.section_by_name("global").unwrap();
    assert_eq!((gp.get_option("ssid"), gp.get_option("passphrase"), gp.get_option("key"), gp.get_option("encryption")), (Some("New'MLO"), Some("newpass99"), Some("newpass99"), Some("sae-compat")));
    assert!(gp.get_entry("ssid_5g").is_none() && gp.get_entry("passphrase_5g").is_none() && gp.get_entry("key_5g").is_none() && gp.get_entry("encryption_5g").is_none());

    // keep_current_creds=false must NOT overwrite zmesh creds.
    env.write("etc/config/zmesh", zmesh_with_5g, false);
    ctx.prepare_with_options(&ApplyOptions {
        keep_current_creds: false,
        ..ApplyOptions::default()
    });
    assert!(ctx.make_candidate(0), "{}", ctx.failure);
    let rb_doc = UciDoc::parse_strict(std::str::from_utf8(&ctx.side_edits[0].new_bytes).unwrap()).unwrap();
    let gr = rb_doc.section_by_name("global").unwrap();
    assert_eq!(gr.get_option("mlo_enable"), Some("0"));
    assert_eq!(gr.get_option("ssid"), Some("Old2G"));
    assert_eq!(gr.get_option("ssid_5g"), Some("Old5G"));
    assert_eq!(gr.get_option("passphrase"), Some("oldpass2g"));
    assert_eq!(gr.get_option("passphrase_5g"), Some("oldpass5g"));
    assert_eq!(gr.get_option("key"), Some("oldpass2g"));
    assert_eq!(gr.get_option("key_5g"), Some("oldpass5g"));
}

#[test]
fn smart_auto_enable_disabled_radio_non_eht_htmode_and_incompatible_channel() {
    let _lock = TEST_ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let env = TestEnvGuard::new("zte-wifi7-smart-radio.");
    env.install_mock_bins();
    let cfg = "\
config wifi-device 'radio0'
\toption type 'mac80211'
\toption path 'test/phy'
\toption band '2g'
\toption radio '0'
\toption country 'US'
\toption htmode 'HT20'
\toption channel '13'
\toption disabled '1'

config wifi-device 'radio1'
\toption type 'mac80211'
\toption path 'test/phy'
\toption band '5g'
\toption radio '1'
\toption country 'CN'
\toption htmode 'HE160'
\toption channel '149'
\toption disabled '0'

config wifi-iface 'default_radio0'
\toption device 'radio0'
\toption mode 'ap'
\toption network 'lan'
\toption ssid 'Home2G'
\toption key 'pass2g1234'
\toption encryption 'psk2'
\toption disabled '1'

config wifi-iface 'default_radio1'
\toption device 'radio1'
\toption mode 'ap'
\toption network 'lan'
\toption macaddr '02:00:00:00:00:4d'
\toption ssid 'Home5G'
\toption key 'pass5g5678'
\toption encryption 'psk2'
\toption disabled '0'
";
    env.write("etc/config/wireless", cfg, false);

    let mut ctx = Wifi7Context::new();
    ctx.prepare();
    assert!(ctx.state.supported && ctx.state.can_enable, "{}", ctx.state.reason);
    assert!(ctx.state.required_confirmations.is_empty());
    assert!(ctx.plan.enable_low_radio);
    assert!(!ctx.plan.enable_high_radio);
    assert!(ctx.plan.low_ap_disabled);
    assert!(!ctx.plan.source_ap_disabled);
    assert_eq!(ctx.plan.upgrade_low_htmode.as_deref(), Some("EHT20"));
    assert_eq!(ctx.plan.upgrade_high_htmode.as_deref(), Some("EHT160"));
    assert_eq!(ctx.plan.pin_low_channel.as_deref(), Some("6"));
    assert_eq!(ctx.plan.pin_high_channel.as_deref(), Some("36"));
    assert!(ctx.plan.pin_high_bg_radar_zero);
    assert_eq!(ctx.state.ssid, "Home5G");
    assert_eq!(ctx.state.encryption, "sae-compat");

    // Live run_apply(1, 0) succeeds even though radio0/default_radio0 were originally disabled
    // (only ap1 is running before enable; zte-mld0 brings both links up after reload).
    let root_s = env.root.display().to_string();
    env.write(
        "iw",
        &format!(
            "#!/bin/sh\nR=\"{root_s}\"\n\
             if [ \"$#\" = 1 ] && [ \"$1\" = dev ]; then\n\
               [ -e \"$R/live\" ] && exit 0\n\
               echo 'Interface ap1\n type AP\n channel 149 (5745 MHz)'\n\
               exit 0\n\
             fi\n\
             [ \"$*\" = \"dev zte-mld0 info\" ] && [ -e \"$R/live\" ] || exit 1\n\
             echo 'Interface zte-mld0\n type AP\n MLD with links:\n  - link ID  0\n    channel 6 (2437 MHz)\n  - link ID  1\n    channel 36 (5180 MHz)'\n"
        ),
        true,
    );
    env.write(
        "hostapd_cli",
        "#!/bin/sh\nif [ \"$1 $2 $3 $5\" = \"-i zte-mld0 -l status\" ]; then echo state=ENABLED; exit 0; fi\ncase \"$2\" in ap1) echo state=ENABLED; echo freq=5745; echo bss[0]=ap1; echo bssid[0]=02:00:00:00:00:4d; echo ssid[0]=Home5G;; *) exit 1;; esac\n",
        true,
    );
    env.write(
        "wifi",
        &format!(
            "#!/bin/sh\nR=\"{root_s}\"\n\
             if [ -e \"$R/fail\" ]; then rm -f \"$R/fail\"; exit 1; fi\n\
             if grep -q 'zte_wifi7_mlo' \"$R/etc/config/wireless\"; then touch \"$R/live\"; else rm -f \"$R/live\"; fi\n\
             exit 0\n"
        ),
        true,
    );

    // 1. Failed enable rolls back atomically to exact original bytes (radio0 disabled, HE160/ch 149).
    env.write("fail", "", false);
    ctx.prepare_for_write();
    ctx.run_apply(1, 0);
    assert_eq!(ctx.state.op_phase, "failed");
    assert!(ctx.failure.contains("已恢复原配置"), "{}", ctx.failure);
    assert_eq!(fs::read_to_string(resolve_path(CFG_PATH)).unwrap(), cfg);
    assert!(!resolve_path(BACKUP_DIR).exists());

    // 2. Successful enable applies disabled='0', EHT20/EHT160, safe ch 6/36, background_radar='0', sae-compat.
    ctx.prepare_for_write();
    ctx.run_apply(1, 0);
    assert_eq!(ctx.state.op_phase, "succeeded", "{}", ctx.failure);
    let enabled_doc = UciDoc::load_file(&resolve_path(CFG_PATH)).unwrap();
    let r0 = enabled_doc.section_by_name("radio0").unwrap();
    let r1 = enabled_doc.section_by_name("radio1").unwrap();
    let mlo = enabled_doc.section_by_name(SECTION).unwrap();
    assert_eq!((r0.get_option("disabled"), r0.get_option("htmode"), r0.get_option("channel")), (Some("0"), Some("EHT20"), Some("6")));
    assert_eq!((r1.get_option("disabled"), r1.get_option("htmode"), r1.get_option("channel"), r1.get_option("background_radar")), (Some("0"), Some("EHT160"), Some("36"), Some("0")));
    assert_eq!((mlo.get_option("ssid"), mlo.get_option("key"), mlo.get_option("encryption"), mlo.get_option("ieee80211w")), (Some("Home5G"), Some("pass5g5678"), Some("sae-compat"), Some("0")));

    // 3. Disabling with keep_current_creds=false restores exact pre-MLO config byte-for-byte!
    ctx.prepare_for_write_with_options(&ApplyOptions {
        keep_current_creds: false,
        ..ApplyOptions::default()
    });
    ctx.run_apply(0, 1);
    assert_eq!(ctx.state.op_phase, "succeeded", "{}", ctx.failure);
    assert_eq!(fs::read_to_string(resolve_path(CFG_PATH)).unwrap(), cfg);
}

#[test]
fn smart_inherits_copyable_acl_scrubs_incompatible_and_keeps_vlan_station_sections() {
    let _lock = TEST_ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let env = TestEnvGuard::new("zte-wifi7-smart-opts.");
    env.install_mock_bins();
    let cfg = "\
config wifi-device 'radio0'
\toption type 'mac80211'
\toption path 'test/phy'
\toption band '2g'
\toption radio '0'
\toption htmode 'HE40'
\toption channel '6'

config wifi-device 'radio1'
\toption type 'mac80211'
\toption path 'test/phy'
\toption band '5g'
\toption radio '1'
\toption htmode 'VHT80'
\toption channel '165'

config wifi-vlan 'vlan10'
\toption iface 'default_radio0'
\toption name 'vlan10'
\toption vid '10'

config wifi-station 'sta1'
\toption iface 'default_radio1'
\toption mac 'aa:bb:cc:dd:ee:ff'

config wifi-iface 'default_radio0'
\toption device 'radio0'
\toption mode 'ap'
\toption network 'lan'
\toption ssid 'Diff2G'
\toption key 'key2g_1234'
\toption encryption 'psk-mixed'
\toption hidden '1'
\toption isolate '0'
\toption dtim_period '3'
\toption uapsd '1'
\toption bss_transition '0'
\toption ocv '1'
\toption wds '1'
\toption maxassoc '64'
\toption disassoc_low_ack '0'
\toption custom_luci_flag 'yes'
\toption disabled '0'

config wifi-iface 'default_radio1'
\toption device 'radio1'
\toption mode 'ap'
\toption network 'lan'
\toption macaddr '02:00:00:00:00:4d'
\toption ssid 'Main5G'
\toption key 'key5g_5678'
\toption encryption 'sae'
\toption hidden '0'
\toption isolate '1'
\toption ieee80211k '1'
\toption ieee80211v '1'
\toption wnm_sleep_mode '1'
\toption rrm_neighbor_report '1'
\toption rrm_beacon_report '1'
\toption multicast_to_unicast '1'
\toption dtim_period '2'
\toption uapsd '0'
\toption macfilter 'allow'
\tlist maclist 'aa:bb:cc:dd:ee:01'
\tlist maclist 'aa:bb:cc:dd:ee:02'
\toption ocv '1'
\toption wds '1'
\toption multi_ap '2'
\toption multi_ap_profile '2'
\toption vlan_file '/etc/hostapd.vlan'
\toption wpa_group_rekey '3600'
\toption ieee80211r '1'
\toption mobility_domain '1234'
\toption disabled '0'
";
    env.write("etc/config/wireless", cfg, false);

    let mut ctx = Wifi7Context::new();
    ctx.prepare();
    assert!(ctx.state.supported && ctx.state.can_enable, "{}", ctx.state.reason);
    assert!(ctx.state.required_confirmations.is_empty());
    assert!(ctx.state.warning.contains("802.11r"), "{}", ctx.state.warning);
    // Pure SAE 5G AP defaults to "sae" when opts.encryption is empty.
    assert_eq!(ctx.state.encryption, "sae");
    assert_eq!(ctx.plan.upgrade_low_htmode.as_deref(), Some("EHT20"));
    assert_eq!(ctx.plan.upgrade_high_htmode.as_deref(), Some("EHT80"));
    assert_eq!(ctx.plan.pin_high_channel.as_deref(), Some("149"));

    ctx.original_bytes = ctx.plan.snapshot_bytes.clone();
    assert!(ctx.make_candidate(1), "{}", ctx.failure);
    let cand = UciDoc::parse_strict(std::str::from_utf8(&ctx.candidate_bytes).unwrap()).unwrap();
    // wifi-vlan and wifi-station remain untouched!
    assert!(cand.section_by_name("vlan10").is_some());
    assert!(cand.section_by_name("sta1").is_some());

    let mlo = cand.section_by_name(SECTION).unwrap();
    assert_eq!(mlo.get_option("ssid"), Some("Main5G"));
    assert_eq!(mlo.get_option("key"), Some("key5g_5678"));
    assert_eq!(mlo.get_option("encryption"), Some("sae"));
    assert_eq!(mlo.get_option("ieee80211w"), Some("2"));
    assert_eq!(mlo.get_option("ieee80211r"), Some("0"));
    // Inherited directly from chosen_sec (5G) despite 2.4G having different values!
    assert_eq!(mlo.get_option("hidden"), Some("0"));
    assert_eq!(mlo.get_option("isolate"), Some("1"));
    assert_eq!(mlo.get_option("ieee80211k"), Some("1"));
    assert_eq!(mlo.get_option("bss_transition"), Some("1"));
    assert_eq!(mlo.get_option("wnm_sleep_mode"), Some("1"));
    assert_eq!(mlo.get_option("rrm_neighbor_report"), Some("1"));
    assert_eq!(mlo.get_option("rrm_beacon_report"), Some("1"));
    assert_eq!(mlo.get_option("multicast_to_unicast"), Some("1"));
    assert_eq!(mlo.get_option("dtim_period"), Some("2"));
    assert_eq!(mlo.get_option("uapsd"), Some("0"));
    assert_eq!(mlo.get_option("macfilter"), Some("allow"));
    assert_eq!(
        mlo.get_str_joined("maclist").as_deref(),
        Some("aa:bb:cc:dd:ee:01 aa:bb:cc:dd:ee:02")
    );
    // Truly MLD-incompatible & unknown extra options are scrubbed!
    for scrubbed in [
        "ieee80211v",
        "mobility_domain",
        "ocv",
        "wds",
        "multi_ap",
        "multi_ap_profile",
        "vlan_file",
        "wpa_group_rekey",
        "maxassoc",
        "custom_luci_flag",
    ] {
        assert!(mlo.get_entry(scrubbed).is_none(), "{scrubbed} should be scrubbed");
    }

    // Explicit source_band="2g" respects 2G creds (psk-mixed -> sae-compat) & 2G copyable opts!
    let _ = fs::remove_dir_all(resolve_path(BACKUP_DIR));
    let mut ctx_2g = Wifi7Context::new();
    ctx_2g.prepare_with_options(&ApplyOptions {
        source_band: "2g".to_string(),
        ..ApplyOptions::default()
    });
    assert!(ctx_2g.state.supported && ctx_2g.state.can_enable);
    assert_eq!(ctx_2g.state.ssid, "Diff2G");
    assert_eq!(ctx_2g.state.encryption, "sae-compat");
    ctx_2g.original_bytes = ctx_2g.plan.snapshot_bytes.clone();
    assert!(ctx_2g.make_candidate(1), "{}", ctx_2g.failure);
    let cand2 = UciDoc::parse_strict(std::str::from_utf8(&ctx_2g.candidate_bytes).unwrap()).unwrap();
    let mlo2 = cand2.section_by_name(SECTION).unwrap();
    assert_eq!((mlo2.get_option("ssid"), mlo2.get_option("hidden"), mlo2.get_option("dtim_period"), mlo2.get_option("uapsd")), (Some("Diff2G"), Some("1"), Some("3"), Some("1")));
}

#[test]
fn genuine_safety_invariants_still_block_open_bad_creds_and_hardware_mismatch() {
    let _lock = TEST_ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let env = TestEnvGuard::new("zte-wifi7-invariants.");
    env.install_mock_bins();

    // 1. Open Wi-Fi (none / empty key) must still refuse.
    let open_cfg = make_wireless_cfg("", "")
        .replace("option encryption 'sae-mixed'", "option encryption 'none'")
        .replace("option key '12345678'\n", "");
    env.write("etc/config/wireless", &open_cfg, false);
    let mut ctx = Wifi7Context::new();
    ctx.prepare();
    assert!(!ctx.state.can_enable && !ctx.state.supported);
    assert!(ctx.state.reason.contains("开放"), "{}", ctx.state.reason);

    // 2. Short password (<8B) must still refuse.
    let short_key = make_wireless_cfg("", "").replace("option key '12345678'", "option key '1234'");
    env.write("etc/config/wireless", &short_key, false);
    ctx.prepare();
    assert!(!ctx.state.can_enable && !ctx.state.supported);

    // 3. Separate wiphy paths must still refuse.
    let diff_phy = make_wireless_cfg("", "").replacen("option path 'test/phy'", "option path 'other/phy'", 1);
    env.write("etc/config/wireless", &diff_phy, false);
    ctx.prepare();
    assert!(!ctx.state.can_enable && !ctx.state.supported);

    // 4. Third-party MLD must still refuse.
    let third_party = format!(
        "{}\nconfig wifi-iface 'user_mld'\n\tlist device 'radio0'\n\tlist device 'radio1'\n\toption mode 'ap'\n\toption mlo '1'\n",
        make_wireless_cfg("", "")
    );
    env.write("etc/config/wireless", &third_party, false);
    ctx.prepare();
    assert!(!ctx.state.can_enable && !ctx.state.supported);
}
