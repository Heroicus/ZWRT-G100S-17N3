// SPDX-License-Identifier: GPL-2.0-only
//! FerroOS 4.0 / ZWRT declarative transactional configuration engine (`/etc/zwrt/config.toml`),
//! three-class configuration authority (`Managed` / `Structured` / `External`),
//! zero-dependency TOML codec, lossless OpenWrt UCI importer & projector, preflight validator,
//! diff engine, intent preset compiler, WAL crash-recovery & external drift detection engine.

pub mod authority;
pub mod cli;
pub mod diff;
pub mod hash;
pub mod intent;
pub mod schema;
pub mod secrets;
pub mod toml;
pub mod tx;
pub mod uci_import;
pub mod validate;

pub use authority::{
    AuthorityRegistry, AuthorityViolation, DiffAuthoritySummary, DomainAuthority, DomainSpec,
    ExternalTaskPhase, CANONICAL_UCI_DOMAINS,
};
pub use cli::run_cli;
pub use diff::{
    diff_configs, diff_configs_redacted, evaluate_tx_diff, ConfigDiff, DiffEntry, DiffKind,
    NormalizedChange, ProjectionDiffEntry, RollbackClass, TxChangeItem, TxChangeOp,
    TxDiffConflict, TxDiffRequest, TxDiffResponse, TxGuardContract, TxGuardHandshake,
    TxGuardState, TxImpactSummary,
};
pub use hash::{sha256_file, sha256_hex, FileFingerprint, Sha256};
pub use intent::{compile_intent, INTENT_PRESETS};
pub use schema::{
    fsync_dir, write_bytes_atomic, write_file_atomic, ControlPlaneConfig, FirewallConfig,
    FttrConfig, LanConfig, MeshConfig, PonConfig, PortForwardRule, SandboxAppConfig, SqmConfig,
    StaticLease, StorageConfig, SystemConfig, WanConfig, WifiRadioConfig, ZwrtConfig,
    DEFAULT_CONFIG_PATH, DEFAULT_STATE_DIR,
};
pub use secrets::{
    collect_secret_refs, find_plaintext_secret_paths, hmac_sha256, is_sensitive_config_path,
    redact_config, redact_value_for_path, resolve_config_secrets, seal_config_secrets,
    write_secret_file_atomic_0600, SealedFieldMigration, SecretError, SecretRef, SecretVault,
    VaultUnlockMode, REDACTED_PLACEHOLDER, SECRET_REF_SCHEME,
};
pub use toml::{flatten_toml, parse_toml, serialize_toml, TomlError, TomlTable, TomlValue};
pub use tx::{
    adopt_external_drift, begin_confirmed, begin_confirmed_at, begin_confirmed_for_path,
    begin_tx_at, check_expired, check_expired_at, confirm, confirm_tx_at, detect_external_drift,
    recover_incomplete_tx, recover_incomplete_tx_at, rollback, rollback_tx_at, run_txguard,
    tx_journal, tx_status, DriftKind, DriftReport, DriftedFile, HeadManifest, JournalTransition,
    ManagedFileWrite, ManagedTargetRecord, RecoveryAction, RecoveryReport, TransactionState,
    TxError, TxGuardOutcome, TxGuardRunOptions, TxGuardRunReport, TxJournal, TxOptions, TxPhase,
    TxStatus, DEFAULT_CONFIRM_TIMEOUT_SECS, DEFAULT_TXGUARD_POLL_MS,
};
pub use uci_import::{
    import_legacy_uci, import_uci_lossless, import_uci_lossless_with_registry, ImportReport,
    LosslessImportResult, MappedFieldRecord, NormalizedFieldRecord, PackageImportSummary,
    PreservedFieldRecord, QuoteStyle, UciDocument, UciEntry, UciParseError, UciSectionAst,
    UnmanagedFieldRecord,
};
pub use validate::{
    parse_ipv4_cidr, preflight_check, preflight_check_for_board, IssueSeverity, PreflightReport,
    ValidationIssue,
};

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;
    use std::fs;
    use std::path::PathBuf;

    fn make_temp_dir(tag: &str) -> PathBuf {
        let mut p = std::env::temp_dir();
        p.push(format!("zwrt_txcfg_test_{}_{}", std::process::id(), tag));
        let _ = fs::remove_dir_all(&p);
        fs::create_dir_all(&p).unwrap();
        p
    }

    #[test]
    fn toml_round_trip_preserves_all_sections_and_arrays() {
        let mut cfg = ZwrtConfig::default();
        cfg.lan.static_leases.push(StaticLease {
            name: "gaming-pc".to_string(),
            mac: "aa:bb:cc:dd:ee:01".to_string(),
            ip: "192.168.1.50".to_string(),
        });
        cfg.firewall.port_forwards.push(PortForwardRule {
            name: "wireguard".to_string(),
            proto: "udp".to_string(),
            src_dport: 51820,
            dest_ip: "192.168.1.50".to_string(),
            dest_port: 51820,
            enabled: true,
        });
        cfg.sandbox.insert(
            "mihomo".to_string(),
            SandboxAppConfig {
                enabled: true,
                binary: "/overlay/zwrt-apps/mihomo/mihomo".to_string(),
                args: vec!["-d".to_string(), "/overlay/zwrt-apps/mihomo".to_string()],
                memory_high_mb: 48,
                memory_max_mb: 80,
                cpu_quota_pct: 40,
                pids_max: 64,
                autostart: true,
                tun_xdp_bypass: true,
            },
        );

        let toml_text = cfg.to_toml();
        let parsed = ZwrtConfig::from_toml(&toml_text).expect("round-trip TOML parse");
        assert_eq!(cfg, parsed);

        let json = parsed.to_json();
        assert!(json.contains("\"hostname\":\"ZWRT-G100S\""));
        assert!(json.contains("\"mihomo\""));
        assert!(json.contains("\"uds_socket\":\"/run/ferro/apid.sock\""));
    }

    #[test]
    fn import_legacy_uci_reads_all_seven_openwrt_files() {
        let dir = make_temp_dir("uci_import");
        fs::write(
            dir.join("network"),
            r#"
config device
	option name 'br-lan'
	option type 'bridge'
	list ports 'lan2'
	list ports 'lan3'
	list ports 'lan4'

config interface 'lan'
	option device 'br-lan'
	option proto 'static'
	option ipaddr '192.168.10.1'
	option netmask '255.255.255.0'

config interface 'wan'
	option device 'pon.41'
	option proto 'pppoe'
	option username 'ct-user@163.gd'
	option password 'secret-pass'

config interface 'wan1'
	option device 'lan1'
	option proto 'dhcp'
	option metric '20'
"#,
        )
        .unwrap();

        fs::write(
            dir.join("wireless"),
            r#"
config wifi-device 'radio0'
	option band '2g'
	option channel '6'
	option htmode 'EHT80'
	option country 'CN'

config wifi-iface 'wifinet0'
	option device 'radio0'
	option ssid 'MyHome-WiFi7'
	option encryption 'sae-mixed'
	option key 'supersecretkey'
	option mld_id 'mld0'

config wifi-device 'radio1'
	option band '5g'
	option channel '36'
	option htmode 'EHT160'

config wifi-iface 'wifinet1'
	option device 'radio1'
	option ssid 'MyHome-WiFi7'
	option encryption 'sae-mixed'
	option key 'supersecretkey'
	option mld_id 'mld0'
"#,
        )
        .unwrap();

        fs::write(
            dir.join("dhcp"),
            r#"
config dnsmasq
	option domain 'home.lan'
	option cachesize '4096'

config dhcp 'lan'
	option start '50'
	option limit '100'
	option leasetime '24h'

config host
	option name 'nas'
	option mac '00:11:22:33:44:55'
	option ip '192.168.10.20'
"#,
        )
        .unwrap();

        fs::write(
            dir.join("firewall"),
            r#"
config defaults
	option flow_offloading '1'
	option flow_offloading_hw '1'
	option fullcone '2'

config zone
	option name 'lan'
	option input 'ACCEPT'

config zone
	option name 'wan'
	option input 'DROP'
	option mtu_fix '1'

config redirect
	option name 'ssh-box'
	option proto 'tcp'
	option src_dport '2222'
	option dest_ip '192.168.10.20'
	option dest_port '22'
"#,
        )
        .unwrap();

        fs::write(
            dir.join("zte_pon"),
            r#"
config pon 'main'
	option enabled '1'
	option mode 'xgpon'
	option serial_number 'ZTEG1234ABCD'
	option loid '2001002003'
"#,
        )
        .unwrap();

        fs::write(
            dir.join("zte_sqm"),
            r#"
config wan 'wan'
	option enabled '1'
	option upload '120000'
	option download '1000000'
	option profile 'gaming'
	option autorate '1'
"#,
        )
        .unwrap();

        fs::write(
            dir.join("zte_iptv"),
            r#"
config iptv 'main'
	option enabled '1'
	option mode 'ipoe_wan_only'
	option vlan_id '43'
	option mcast_vlan '4000'
"#,
        )
        .unwrap();

        let cfg = import_legacy_uci(&dir);
        assert_eq!(cfg.lan.ipaddr, "192.168.10.1");
        assert_eq!(cfg.lan.cidr, "192.168.10.1/24");
        assert_eq!(cfg.lan.local_domain, "home.lan");
        assert_eq!(cfg.lan.static_leases.len(), 1);
        assert_eq!(cfg.wan.len(), 2);
        assert_eq!(cfg.wan["wan0"].proto, "pppoe");
        assert_eq!(cfg.wan["wan0"].vlan_id, Some(41));
        assert_eq!(cfg.wan["wan1"].device, "lan1");
        // 2.4G EHT80 from broken legacy UCI must be clamped to legal 40 MHz
        assert_eq!(cfg.wifi["radio0"].width_mhz, 40);
        assert_eq!(cfg.wifi["radio1"].width_mhz, 160);
        assert_eq!(cfg.pon.serial_number, "ZTEG1234ABCD");
        assert_eq!(cfg.sqm.enabled, true);
        assert_eq!(cfg.sqm.upload_kbps, 120000);
        assert_eq!(cfg.sqm.iptv_enabled, true);
        assert_eq!(cfg.sqm.iptv_vlan_id, 43);
        assert_eq!(cfg.firewall.port_forwards.len(), 1);
        assert!(preflight_check(&cfg).ok);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn preflight_detects_lockout_bad_cidr_24g_over_40mhz_wan_conflicts_and_unsafe_opp() {
        let mut cfg = ZwrtConfig::default();
        cfg.firewall.lan_input = "drop".to_string();
        cfg.lan.cidr = "999.1.1.1/33".to_string();
        cfg.wifi.get_mut("radio0").unwrap().width_mhz = 80;
        // Conflict: lan1 is still in lan.ports AND assigned to wan1
        let mut wan1 = WanConfig::default();
        wan1.device = "lan1".to_string();
        wan1.wanid = 0; // Also conflicts with wan0.wanid
        cfg.wan.insert("wan1".to_string(), wan1);
        cfg.system.cpu_max_mhz = 1300; // Unsafe on fixed rail G100S!

        let report = preflight_check(&cfg);
        assert!(!report.ok);
        let codes: Vec<&str> = report.errors().iter().map(|i| i.code.as_str()).collect();
        assert!(codes.contains(&"ADMIN_LOCKOUT"));
        assert!(codes.contains(&"INVALID_CIDR"));
        assert!(codes.contains(&"ILLEGAL_24G_WIDTH"));
        assert!(codes.contains(&"WAN_PORT_CONFLICT"));
        assert!(codes.contains(&"WAN_ID_CONFLICT"));
        assert!(codes.contains(&"UNSAFE_CPU_OPP"));
    }

    #[test]
    fn diff_produces_text_and_json() {
        let old = ZwrtConfig::default();
        let mut new = old.clone();
        new.system.hostname = "ZWRT-Pro".to_string();
        new.sqm.enabled = true;

        let diff = diff_configs(&old, &new);
        assert_eq!(diff.len(), 2);
        let text = diff.to_text();
        assert!(text.contains("system.hostname"));
        assert!(text.contains("sqm.enabled"));
        let json = diff.to_json();
        assert!(json.contains("\"change_count\":2"));
        assert!(json.contains("\"kind\":\"changed\""));
    }

    #[test]
    fn transactional_commit_confirm_rollback_and_auto_expiry() {
        let dir = make_temp_dir("tx_engine");
        let active_path = dir.join("config.toml");

        let baseline = ZwrtConfig::default();
        baseline.save_atomic(&active_path).unwrap();

        // 1. Begin confirmed + manual rollback
        let mut cand1 = baseline.clone();
        cand1.system.hostname = "Test-Rollback".to_string();
        let st1 = begin_confirmed_at(&dir, &active_path, &cand1, 60, 1000).unwrap();
        assert_eq!(st1.status, TxStatus::Pending);
        assert_eq!(st1.phase, TxPhase::Applied);
        assert_eq!(st1.deadline_sec, 1060);
        assert_eq!(
            ZwrtConfig::load_file(&active_path).unwrap().system.hostname,
            "Test-Rollback"
        );

        let rb = rollback(&dir).unwrap();
        assert_eq!(rb.status, TxStatus::RolledBack);
        assert_eq!(rb.phase, TxPhase::RolledBack);
        assert_eq!(
            ZwrtConfig::load_file(&active_path).unwrap().system.hostname,
            "ZWRT-G100S"
        );

        // 2. Begin confirmed + auto-expiry rollback when timer lapses
        let mut cand2 = baseline.clone();
        cand2.system.hostname = "Test-Expire".to_string();
        let _ = begin_confirmed_at(&dir, &active_path, &cand2, 60, 2000).unwrap();
        assert!(check_expired_at(&dir, 2059).unwrap().is_none());
        let expired = check_expired_at(&dir, 2060)
            .unwrap()
            .expect("must expire at deadline");
        assert_eq!(expired.status, TxStatus::Expired);
        assert_eq!(expired.phase, TxPhase::Expired);
        assert_eq!(
            ZwrtConfig::load_file(&active_path).unwrap().system.hostname,
            "ZWRT-G100S"
        );

        // 3. Begin confirmed + permanent confirm (within synthetic deadline 3060)
        let mut cand3 = baseline.clone();
        cand3.system.hostname = "Test-Confirmed".to_string();
        let _ = begin_confirmed_at(&dir, &active_path, &cand3, 60, 3000).unwrap();
        let conf = confirm_tx_at(&dir, 3030).unwrap();
        assert_eq!(conf.status, TxStatus::Confirmed);
        assert_eq!(conf.phase, TxPhase::Confirmed);
        assert!(check_expired_at(&dir, 9999).unwrap().is_none());
        assert_eq!(
            ZwrtConfig::load_file(&active_path).unwrap().system.hostname,
            "Test-Confirmed"
        );

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn intent_presets_compile_clean_preflight_configs_and_cli_works() {
        let base = ZwrtConfig::default();
        for (preset, _) in INTENT_PRESETS {
            let (compiled, _summary) = compile_intent(&base, preset).expect("intent must compile");
            let report = preflight_check(&compiled);
            assert!(
                report.ok,
                "intent '{preset}' failed preflight: {}",
                report.to_text()
            );
        }

        let dir = make_temp_dir("cli_flow");
        let cfg_p = dir.join("config.toml");
        let cand_p = dir.join("cand.toml");
        let state_p = dir.join("tx");
        base.save_atomic(&cfg_p).unwrap();

        assert_eq!(
            run_cli(&[
                "zwrt-cfg".into(),
                "intent".into(),
                "esports".into(),
                "--config".into(),
                cfg_p.to_string_lossy().into(),
                "--out".into(),
                cand_p.to_string_lossy().into(),
            ]),
            0
        );
        assert_eq!(
            run_cli(&[
                "zwrt-cfg".into(),
                "validate".into(),
                cand_p.to_string_lossy().into(),
                "--json".into(),
            ]),
            0
        );
        assert_eq!(
            run_cli(&[
                "zwrt-cfg".into(),
                "diff".into(),
                cand_p.to_string_lossy().into(),
                "--config".into(),
                cfg_p.to_string_lossy().into(),
                "--json".into(),
            ]),
            0
        );
        assert_eq!(
            run_cli(&[
                "zwrt-cfg".into(),
                "commit".into(),
                cand_p.to_string_lossy().into(),
                "--config".into(),
                cfg_p.to_string_lossy().into(),
                "--state-dir".into(),
                state_p.to_string_lossy().into(),
                "--timeout".into(),
                "60".into(),
                "--json".into(),
            ]),
            0
        );
        assert_eq!(
            run_cli(&[
                "zwrt-cfg".into(),
                "status".into(),
                "--state-dir".into(),
                state_p.to_string_lossy().into(),
                "--json".into(),
            ]),
            0
        );
        assert_eq!(
            run_cli(&[
                "zwrt-cfg".into(),
                "confirm".into(),
                "--state-dir".into(),
                state_p.to_string_lossy().into(),
                "--json".into(),
            ]),
            0
        );
        assert_eq!(
            run_cli(&[
                "zwrt-cfg".into(),
                "drift".into(),
                "--config".into(),
                cfg_p.to_string_lossy().into(),
                "--state-dir".into(),
                state_p.to_string_lossy().into(),
                "--json".into(),
            ]),
            0
        );
        assert_eq!(
            run_cli(&[
                "zwrt-cfg".into(),
                "recover".into(),
                "--state-dir".into(),
                state_p.to_string_lossy().into(),
                "--json".into(),
            ]),
            0
        );
        assert_eq!(
            run_cli(&["zwrt-cfg".into(), "authority".into(), "--json".into()]),
            0
        );

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn toml_parser_handles_multiline_arrays_inline_tables_escapes_and_errors() {
        let src = r#"
# Top comment
[system]
hostname = "ZWRT \"Pro\" #1"
cpu_max_mhz = 1_200

[lan]
ports = [
  "lan1", # 2.5G
  "lan2",
  "lan3",
]

[meta]
inline = { enabled = true, weight = 10, tag = 'literal # not comment' }
"#;
        let tbl = parse_toml(src).expect("valid TOML");
        let sys = tbl["system"].as_table().unwrap();
        assert_eq!(sys["hostname"].as_str(), Some("ZWRT \"Pro\" #1"));
        assert_eq!(sys["cpu_max_mhz"].as_i64(), Some(1200));

        let ports = tbl["lan"].as_table().unwrap()["ports"].as_array().unwrap();
        assert_eq!(ports.len(), 3);
        let inline = tbl["meta"].as_table().unwrap()["inline"].as_table().unwrap();
        assert_eq!(inline["enabled"].as_bool(), Some(true));
        assert_eq!(inline["tag"].as_str(), Some("literal # not comment"));

        let err = parse_toml("[bad\nx = 1").unwrap_err();
        assert_eq!(err.line, 1);
    }

    #[test]
    fn begin_confirmed_rejects_invalid_config_without_mutating_state() {
        let dir = make_temp_dir("tx_reject");
        let mut bad = ZwrtConfig::default();
        bad.wifi.get_mut("radio0").unwrap().width_mhz = 160; // illegal 2.4G >40MHz
        bad.control_plane.require_confirm_secs = 5; // too short for rollback safety
        bad.control_plane.uds_socket = "relative/path.sock".to_string();

        assert!(begin_confirmed(&dir, &bad, 60).is_err());
        assert_eq!(tx_status(&dir).unwrap().status, TxStatus::Idle);
        assert!(!dir.join("active.toml").exists());

        // Valid 3-arg begin_confirmed + rollback round-trip
        let mut good = ZwrtConfig::default();
        good.system.hostname = "Direct-3Arg".to_string();
        let st = begin_confirmed(&dir, &good, 60).unwrap();
        assert_eq!(st.status, TxStatus::Pending);
        assert_eq!(
            ZwrtConfig::load_file(&dir.join("active.toml"))
                .unwrap()
                .system
                .hostname,
            "Direct-3Arg"
        );
        // Second concurrent commit while pending must be rejected
        assert!(begin_confirmed(&dir, &good, 60).is_err());

        let rb = rollback(&dir).unwrap();
        assert_eq!(rb.status, TxStatus::RolledBack);
        assert_eq!(
            ZwrtConfig::load_file(&dir.join("active.toml"))
                .unwrap()
                .system
                .hostname,
            "ZWRT-G100S"
        );

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn default_ipv6_ula_is_valid_rfc4193_hex_and_preflight_rejects_invalid_ula() {
        let cfg = ZwrtConfig::default();
        assert_eq!(cfg.lan.ipv6_ula, "fd00:2791:3300::/48");
        let (addr_s, pfx_s) = cfg.lan.ipv6_ula.split_once('/').unwrap();
        let addr: std::net::Ipv6Addr = addr_s.parse().expect("valid IPv6 ULA address");
        assert_eq!(pfx_s, "48");
        assert_eq!(addr.segments()[0], 0xfd00);
        assert!(preflight_check(&cfg).ok);

        let mut bad = cfg;
        bad.lan.ipv6_ula = "fd00:zwrt::/48".to_string();
        let report = preflight_check(&bad);
        assert!(!report.ok);
        assert!(report.errors().iter().any(|i| i.code == "INVALID_IPV6_ULA"));
    }

    // -----------------------------------------------------------------------
    // P0-08 New Tests: Three-Class DomainAuthority, WAL State Machine,
    // ExternalDrift Detection, Crash Recovery, and Lossless UCI Round-Trip
    // -----------------------------------------------------------------------

    #[test]
    fn three_class_authority_blocks_external_overwrites_and_classifies_domains() {
        let reg = AuthorityRegistry::ferro_default();

        // Class 1: Managed
        for pkg in [
            "network",
            "wireless",
            "firewall",
            "dhcp",
            "pon",
            "zte_pon",
            "dropbear",
            "uhttpd",
            "ferro_auth",
            "multidial",
            "ferro_routing",
        ] {
            assert_eq!(reg.classify_uci_package(pkg), DomainAuthority::Managed, "pkg={pkg}");
            assert!(reg.authorize_uci_write(pkg).is_ok());
        }
        assert_eq!(reg.canonical_uci_package("zte_pon"), "pon");
        assert_eq!(reg.classify_config_path("lan.ipaddr"), DomainAuthority::Managed);
        assert_eq!(reg.classify_config_path("system.ssh_port"), DomainAuthority::Managed);
        assert_eq!(reg.classify_config_path("control_plane.uds_socket"), DomainAuthority::Managed);

        // Class 2: Structured
        for pkg in [
            "sqm-npu",
            "zte_sqm",
            "zte_iptv",
            "zte_roam",
            "usteer",
            "zte_fttr",
            "zte-miniolt",
            "zwrt-olt",
            "system",
            "cpufreq",
            "fstab",
            "ksmbd",
            "ddns",
            "upnpd",
            "strongswan",
        ] {
            assert_eq!(reg.classify_uci_package(pkg), DomainAuthority::Structured, "pkg={pkg}");
            assert!(reg.authorize_uci_write(pkg).is_ok());
        }
        assert_eq!(reg.canonical_uci_package("zte_sqm"), "sqm-npu");
        assert_eq!(reg.classify_config_path("sqm.upload_kbps"), DomainAuthority::Structured);
        assert_eq!(reg.classify_config_path("system.hostname"), DomainAuthority::Structured);

        // Class 3: External / third-party / undeclared -> strictly denied!
        for pkg in ["mihomo", "adguardhome", "openclash", "third_party_vpn", "unknown_pkg"] {
            assert_eq!(reg.classify_uci_package(pkg), DomainAuthority::External, "pkg={pkg}");
            let err = reg.authorize_uci_write(pkg).unwrap_err();
            assert_eq!(err.authority, DomainAuthority::External);
            assert!(err.to_string().contains("forbidden"));
        }
        assert_eq!(reg.classify_config_path("sandbox.mihomo.enabled"), DomainAuthority::External);

        // Transaction engine must reject External TOML or External UCI writes!
        let dir = make_temp_dir("auth_reject");
        let active = dir.join("config.toml");
        let base = ZwrtConfig::default();
        base.save_atomic(&active).unwrap();

        let mut ext_cfg = base.clone();
        ext_cfg.sandbox.insert("mihomo".to_string(), SandboxAppConfig::default());
        let err = begin_tx_at(&dir, &active, &ext_cfg, &TxOptions::default(), 100).unwrap_err();
        assert!(matches!(err, TxError::AuthorityViolation(_)));
        assert_eq!(err.code(), "AUTHORITY_VIOLATION");

        // Also reject External extra_managed_writes target!
        let mut opts = TxOptions::default();
        opts.extra_managed_writes.push(ManagedFileWrite {
            package_name: "third_party_app".to_string(),
            target_path: dir.join("third_party_app"),
            content: "config app 'main'\n".to_string(),
        });
        let mut valid_cfg = base.clone();
        valid_cfg.system.hostname = "Ferro-Auth-Test".to_string();
        let err2 = begin_tx_at(&dir, &active, &valid_cfg, &opts, 101).unwrap_err();
        assert!(matches!(err2, TxError::AuthorityViolation(_)));
        assert!(!dir.join("third_party_app").exists());
        assert_eq!(ZwrtConfig::load_file(&active).unwrap().system.hostname, "ZWRT-G100S");

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn wal_state_machine_external_drift_detection_generation_fence_and_multifile_rollback() {
        let dir = make_temp_dir("wal_drift");
        let active = dir.join("config.toml");
        let net_uci = dir.join("etc_network");
        let base = ZwrtConfig::default();
        base.save_atomic(&active).unwrap();
        fs::write(&net_uci, "config interface 'lan'\n\toption ipaddr '192.168.1.1'\n").unwrap();

        // 1. Commit Gen 1 with managed target file & confirm
        let mut cand1 = base.clone();
        cand1.lan.ipaddr = "192.168.50.1".to_string();
        cand1.lan.cidr = "192.168.50.1/24".to_string();
        let mut opts1 = TxOptions::default();
        opts1.extra_managed_writes.push(ManagedFileWrite {
            package_name: "network".to_string(),
            target_path: net_uci.clone(),
            content: "config interface 'lan'\n\toption ipaddr '192.168.50.1'\n".to_string(),
        });
        let (st1, auth_sum) = begin_tx_at(&dir, &active, &cand1, &opts1, 1000).unwrap();
        assert_eq!(st1.generation, 1);
        assert_eq!(st1.phase, TxPhase::Applied);
        assert!(auth_sum.requires_confirmed_tx);
        assert_eq!(auth_sum.dominant_authority(), DomainAuthority::Managed);

        // Verify WAL journal recorded full ordered phase history before confirm
        let j1 = tx_journal(&dir).unwrap().expect("journal must exist");
        let phases: Vec<TxPhase> = j1.history.iter().map(|h| h.phase).collect();
        assert_eq!(
            phases,
            vec![
                TxPhase::Staging,
                TxPhase::Precheck,
                TxPhase::Journaled,
                TxPhase::Applied,
            ]
        );
        assert_eq!(j1.candidate_sha256, sha256_file(&active).unwrap().0);

        let conf1 = confirm_tx_at(&dir, 1010).unwrap();
        assert_eq!(conf1.phase, TxPhase::Confirmed);
        let head = HeadManifest::load(&dir).unwrap().expect("head manifest");
        assert_eq!(head.generation, 1);

        // 2. Stale generation fence must reject writer holding generation 0
        let mut cand_stale = cand1.clone();
        cand_stale.system.hostname = "StaleWriter".to_string();
        let mut opts_stale = TxOptions::default();
        opts_stale.expected_generation = Some(0);
        let err_stale = begin_tx_at(&dir, &active, &cand_stale, &opts_stale, 1020).unwrap_err();
        assert!(matches!(
            err_stale,
            TxError::StaleGeneration {
                expected: 0,
                actual: 1
            }
        ));

        // 3. Simulate external second-writer modifying managed `network` UCI out-of-band!
        fs::write(
            &net_uci,
            "config interface 'lan'\n\toption ipaddr '192.168.99.1'\n# edited by external script\n",
        )
        .unwrap();

        let drift = detect_external_drift(&dir, &active, &[net_uci.clone()]).unwrap();
        assert!(drift.has_drift);
        assert_eq!(drift.drifted_files.len(), 1);
        assert_eq!(drift.drifted_files[0].kind, DriftKind::Modified);

        // Attempting new transaction MUST fail with explicit ExternalDrift and NOT overwrite!
        let mut cand2 = cand1.clone();
        cand2.system.hostname = "ShouldNotClobber".to_string();
        let err_drift = begin_tx_at(&dir, &active, &cand2, &TxOptions::default(), 1030).unwrap_err();
        assert!(matches!(err_drift, TxError::ExternalDrift(_)));
        assert_eq!(err_drift.code(), "EXTERNAL_DRIFT");
        assert!(fs::read_to_string(&net_uci).unwrap().contains("192.168.99.1"));

        // 4. Re-adopt external drift explicitly, then verify multi-file apply + rollback works!
        let adopted = adopt_external_drift(&dir, &active, &[net_uci.clone()], 1040).unwrap();
        assert_eq!(adopted.generation, 2);
        assert!(!detect_external_drift(&dir, &active, &[net_uci.clone()]).unwrap().has_drift);

        let mut opts3 = TxOptions::default();
        opts3.extra_managed_writes.push(ManagedFileWrite {
            package_name: "network".to_string(),
            target_path: net_uci.clone(),
            content: "config interface 'lan'\n\toption ipaddr '192.168.77.1'\n".to_string(),
        });
        let (st3, _) = begin_tx_at(&dir, &active, &cand2, &opts3, 1050).unwrap();
        assert_eq!(st3.generation, 3);
        assert!(fs::read_to_string(&net_uci).unwrap().contains("192.168.77.1"));

        // Tampering with active config during pending window must block confirm with ExternalDrift!
        let saved_cand_bytes = fs::read(&active).unwrap();
        fs::write(&active, "# tampered during pending\n").unwrap();
        let err_conf_drift = confirm_tx_at(&dir, 1055).unwrap_err();
        assert!(matches!(err_conf_drift, TxError::ExternalDrift(_)));
        fs::write(&active, saved_cand_bytes).unwrap();

        // Rollback must restore BOTH active config AND `network` UCI to pre-tx bytes!
        let rb3 = rollback_tx_at(&dir, TxPhase::RolledBack, "verified multi-file rollback", 1060).unwrap();
        assert_eq!(rb3.phase, TxPhase::RolledBack);
        assert_eq!(ZwrtConfig::load_file(&active).unwrap().system.hostname, "ZWRT-G100S");
        assert!(fs::read_to_string(&net_uci).unwrap().contains("192.168.99.1"));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn crash_recovery_resolves_staging_journaled_expired_and_boot_unconfirmed_tx() {
        let dir = make_temp_dir("crash_recovery");
        let active = dir.join("config.toml");
        let dropbear = dir.join("dropbear");
        let base = ZwrtConfig::default();
        base.save_atomic(&active).unwrap();
        fs::write(&dropbear, "config dropbear\n\toption Port '22'\n").unwrap();

        // Case A: Crash in `Staging` (active never modified) -> CleanedUnappliedStaging
        let j_stage = TxJournal {
            tx_id: "tx-crash-stage".to_string(),
            generation: 1,
            prev_generation: 0,
            phase: TxPhase::Staging,
            active_config_path: active.to_string_lossy().to_string(),
            active_existed_before: true,
            ..TxJournal::default()
        };
        j_stage.save(&dir).unwrap();
        let rep_a = recover_incomplete_tx_at(&dir, 500, false).unwrap();
        assert_eq!(rep_a.action, RecoveryAction::CleanedUnappliedStaging);
        assert_eq!(rep_a.final_phase, TxPhase::Aborted);
        assert_eq!(ZwrtConfig::load_file(&active).unwrap().system.hostname, "ZWRT-G100S");

        // Case B: Crash in `Journaled` AFTER active & target were partially overwritten!
        let mut cand = base.clone();
        cand.system.hostname = "PartialCrashApply".to_string();
        let mut opts = TxOptions::default();
        opts.extra_managed_writes.push(ManagedFileWrite {
            package_name: "dropbear".to_string(),
            target_path: dropbear.clone(),
            content: "config dropbear\n\toption Port '2222'\n".to_string(),
        });
        let _ = begin_tx_at(&dir, &active, &cand, &opts, 600).unwrap();
        // Rewind journal phase to Journaled to simulate power loss mid-apply!
        let mut j_mid = tx_journal(&dir).unwrap().unwrap();
        j_mid.phase = TxPhase::Journaled;
        j_mid.save(&dir).unwrap();

        let rep_b = recover_incomplete_tx_at(&dir, 605, false).unwrap();
        assert_eq!(rep_b.action, RecoveryAction::RolledBackFromJournaled);
        assert_eq!(rep_b.final_phase, TxPhase::RolledBack);
        assert_eq!(rep_b.restored_files.len(), 2);
        assert_eq!(ZwrtConfig::load_file(&active).unwrap().system.hostname, "ZWRT-G100S");
        assert!(fs::read_to_string(&dropbear).unwrap().contains("option Port '22'"));

        // Case C: Reboot recovery (`force_rollback_on_boot=true`) while `Applied` (even before deadline)
        let mut cand_boot = base.clone();
        cand_boot.system.hostname = "LostPowerBeforeConfirm".to_string();
        let _ = begin_tx_at(&dir, &active, &cand_boot, &TxOptions::default(), 700).unwrap();
        // Non-boot check at t=710 -> StillPendingValid
        let rep_pending = recover_incomplete_tx_at(&dir, 710, false).unwrap();
        assert_eq!(rep_pending.action, RecoveryAction::StillPendingValid);
        // Boot recovery at t=715 -> RolledBackUnconfirmedOnBoot!
        let rep_boot = recover_incomplete_tx_at(&dir, 715, true).unwrap();
        assert_eq!(rep_boot.action, RecoveryAction::RolledBackUnconfirmedOnBoot);
        assert_eq!(rep_boot.final_phase, TxPhase::RolledBack);
        assert_eq!(ZwrtConfig::load_file(&active).unwrap().system.hostname, "ZWRT-G100S");

        // Case D: Corrupted snapshot detected via SHA-256 check instead of restoring corrupt bytes
        let _ = begin_tx_at(&dir, &active, &cand_boot, &TxOptions::default(), 800).unwrap();
        fs::write(dir.join("snapshot.toml"), "corrupted_snapshot_bytes").unwrap();
        let err_corrupt = recover_incomplete_tx_at(&dir, 900, false).unwrap_err();
        assert!(matches!(err_corrupt, TxError::IntegrityMismatch { .. }));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn lossless_uci_parser_handles_escapes_comments_lists_multiline_and_anonymous_sections() {
        let raw = r#"# Top header comment
package demo

# Anonymous device section
config device # inline section comment
	option name 'br-lan' # bridge name
	option note 'don'\''t drop quotes'
	option double_esc "say \"hello\" \\ world"
	option multi 'line1
line2'
	option unquoted 1500
	list ports 'lan2' # port 2
	list ports 'lan3'
	list ports 'lan4'

config rule
	option name 'Allow-Ping'
	option proto 'icmp'

config rule
	option name 'Allow-IGMP'
	option proto 'igmp'
"#;
        let doc = UciDocument::parse("demo", raw).expect("lossless parse");
        assert_eq!(doc.sections.len(), 3);
        assert!(doc.sections[0].is_anonymous());
        assert_eq!(doc.sections[0].stable_id, "@device[0]");
        assert_eq!(doc.sections[1].stable_id, "@rule[0]");
        assert_eq!(doc.sections[2].stable_id, "@rule[1]");

        assert_eq!(doc.sections[0].get("note"), Some("don't drop quotes"));
        assert_eq!(doc.sections[0].get("double_esc"), Some("say \"hello\" \\ world"));
        assert_eq!(doc.sections[0].get("multi"), Some("line1\nline2"));
        assert_eq!(doc.sections[0].get("unquoted"), Some("1500"));
        assert_eq!(doc.sections[0].get_list("ports"), vec!["lan2", "lan3", "lan4"]);
        assert!(doc.comment_count() >= 5);

        // Round-trip render -> re-parse must be 100% semantically lossless!
        let rendered = doc.render();
        let reparsed = UciDocument::parse("demo", &rendered).expect("reparse rendered UCI");
        assert_eq!(doc, reparsed);
        assert!(rendered.contains("# Top header comment"));
        assert!(rendered.contains("# inline section comment"));
        assert!(rendered.contains("'don'\\''t drop quotes'"));
    }

    #[test]
    fn lossless_uci_end_to_end_roundtrip_for_real_lan_wan_pon_sqm_dhcp_firewall_ssh_system_and_external() {
        let dir = make_temp_dir("lossless_e2e");

        // 1. Real system UCI (with NTP list, syslog, ZRAM & comments)
        fs::write(
            dir.join("system"),
            r#"# FerroOS system config
config system
	option hostname 'Ferro-G100S'
	option timezone 'CST-8'
	option zonename 'Asia/Shanghai'
	option log_size '128'
	option log_ip '192.168.10.5'
	option zram_comp_algo 'lz4'

config timeserver 'ntp'
	option enabled '1'
	option enable_server '1'
	list server 'ntp.aliyun.com'
	list server 'cn.pool.ntp.org'
"#,
        )
        .unwrap();

        // 2. Real dropbear SSH UCI (anonymous + second instance + auth policy)
        fs::write(
            dir.join("dropbear"),
            r#"# Dropbear SSH instances
config dropbear
	option enable '1'
	option PasswordAuth 'on'
	option RootPasswordAuth 'on'
	option RootLogin '1'
	option Port '2222'
	option Interface 'lan'
	option BannerFile '/etc/banner'
"#,
        )
        .unwrap();

        // 3. Real network UCI (globals, bridge, bridge-vlan, lan, wan PPPoE, wan6, wan1, static route)
        fs::write(
            dir.join("network"),
            r#"# Production network topology
config globals 'globals'
	option ula_prefix 'fd12:3456:789a::/48'
	option packet_steering '1'

config device
	option name 'br-lan'
	option type 'bridge'
	option igmp_snooping '1'
	list ports 'lan2'
	list ports 'lan3'
	list ports 'lan4'
	list ports 'lan5'

config interface 'lan'
	option device 'br-lan'
	option proto 'static'
	option ipaddr '192.168.100.1'
	option netmask '255.255.255.0'
	option ip6assign '60'

config interface 'wan'
	option device 'pon.41'
	option proto 'pppoe'
	option username 'gz_broadband@163.gd'
	option password 'p@ss'\''word#1'
	option ipv6 'auto'
	option peerdns '0'
	list dns '223.5.5.5'
	list dns '119.29.29.29'

config interface 'wan6'
	option device '@wan'
	option proto 'dhcpv6'
	option reqprefix 'auto'

config interface 'wan1'
	option device 'lan1'
	option proto 'dhcp'
	option metric '20'

config route
	option interface 'lan'
	option target '10.88.0.0/16'
	option gateway '192.168.100.254'
"#,
        )
        .unwrap();

        // 4. Real production `pon` UCI (NOT just legacy `zte_pon`!)
        fs::write(
            dir.join("pon"),
            r#"# Production /etc/config/pon
config pon 'main'
	option enabled '1'
	option device 'pon'
	option mode 'xgpon'
	option serial_number 'ZTEG9988AABB'
	option loid '02012345678'
	option operator_id 'CTC'
	option oam_operator 'ctc'
	option ctc_oui '111111'
	option ge_ports '4'
	option enh_sec_mode 'auto'
	option enh_sec_psk 'sn_sn'
	option olt_time '1'
"#,
        )
        .unwrap();

        // 5. Real production `sqm-npu` UCI (with wan_weights, elephant_mb, history_*, aql_mode)
        fs::write(
            dir.join("sqm-npu"),
            r#"# Production /etc/config/sqm-npu
config wan 'wan'
	option enabled '1'
	option wan_ifname 'pppoe-wan'
	option upload '150000'
	option download '1000000'
	option profile 'gaming'
	option wan_weights '245760 65536 65536 16384 16384 16384 4096 1536'
	option strict_q0 '1'
	option elephant_mb '24'
	option autorate '1'
	option autorate_reflectors '223.5.5.5 119.29.29.29'
	option history_enabled '1'
	option aql_mode 'auto'
"#,
        )
        .unwrap();

        // 6. Real DHCP UCI (dnsmasq advanced flags, lan pool + RA, static leases, custom domain)
        fs::write(
            dir.join("dhcp"),
            r#"config dnsmasq
	option domain 'ferro.lan'
	option cachesize '4096'
	option rebind_protection '1'
	option boguspriv '1'
	list server '/corp.internal/10.0.0.53'

config dhcp 'lan'
	option interface 'lan'
	option start '100'
	option limit '150'
	option leasetime '12h'
	option dhcpv6 'server'
	option ra 'server'

config host
	option name 'nas-box'
	option mac '00:11:22:33:44:55'
	option ip '192.168.100.20'
	option duid '00030001001122334455'
"#,
        )
        .unwrap();

        // 7. Real Firewall UCI (defaults, zones, forwarding, DNAT redirect, SNAT nat, custom ipset)
        fs::write(
            dir.join("firewall"),
            r#"config defaults
	option synflood_protect '1'
	option flow_offloading '1'
	option flow_offloading_hw '1'
	option fullcone '2'
	option drop_invalid '1'

config zone
	option name 'lan'
	list network 'lan'
	option input 'ACCEPT'
	option output 'ACCEPT'
	option forward 'ACCEPT'

config zone
	option name 'wan'
	list network 'wan'
	list network 'wan6'
	option input 'DROP'
	option output 'ACCEPT'
	option forward 'REJECT'
	option masq '1'
	option mtu_fix '1'

config redirect
	option name 'WireGuard-Home'
	option src 'wan'
	option dest 'lan'
	option proto 'udp'
	option src_dport '51820'
	option dest_ip '192.168.100.20'
	option dest_port '51820'
	option target 'DNAT'
	option reflection '1'

config nat
	option name 'Custom-SNAT'
	option src 'wan'
	option proto 'all'
	option target 'SNAT'
	option snat_ip '203.0.113.10'

config ipset
	option name 'direct_cn'
	option match 'dst_net'
	option timeout '3600'
"#,
        )
        .unwrap();

        // 8. Real FTTR (`zte_fttr` + `zwrt-olt`) & Wireless (with guest SSID + illegal 2.4G EHT80)
        fs::write(
            dir.join("zte_fttr"),
            "config fttr 'global'\n\toption enabled '1'\n\toption bridge_interface 'lan'\n\toption rogue_detect '1'\n",
        )
        .unwrap();
        fs::write(
            dir.join("wireless"),
            r#"config wifi-device 'radio0'
	option band '2g'
	option channel '6'
	option htmode 'EHT80'
	option path 'platform/soc/wifi0'

config wifi-iface 'default_radio0'
	option device 'radio0'
	option ssid 'Ferro-Main'
	option encryption 'sae-mixed'
	option key 'supersecret123'

config wifi-iface 'guest_radio0'
	option device 'radio0'
	option ssid 'Ferro-Guest'
	option isolate '1'
"#,
        )
        .unwrap();

        // 9. Third-party External package (MUST be classified External & NEVER overwritten!)
        fs::write(
            dir.join("mihomo"),
            "# Third-party proxy package\nconfig mihomo 'config'\n\toption enabled '1'\n\toption profile 'custom.yaml'\n",
        )
        .unwrap();

        // Execute lossless import
        let res = import_uci_lossless(&dir).expect("lossless import");
        assert!(res.report.is_lossless());
        assert_eq!(res.report.dropped_undeclared_count, 0);
        assert!(res.report.comments_preserved >= 6);

        // Verify mapped typed config values
        assert_eq!(res.config.system.hostname, "Ferro-G100S");
        assert_eq!(res.config.system.ssh_enabled, true);
        assert_eq!(res.config.system.ssh_port, 2222);
        assert_eq!(res.config.lan.ipaddr, "192.168.100.1");
        assert_eq!(res.config.lan.ipv6_ula, "fd12:3456:789a::/48");
        assert_eq!(res.config.lan.local_domain, "ferro.lan");
        assert_eq!(res.config.lan.static_leases[0].name, "nas-box");
        assert_eq!(res.config.wan["wan0"].password, "p@ss'word#1");
        assert_eq!(res.config.wan["wan0"].vlan_id, Some(41));
        assert_eq!(res.config.pon.serial_number, "ZTEG9988AABB");
        assert_eq!(res.config.pon.loid, "02012345678");
        assert_eq!(res.config.sqm.upload_kbps, 150000);
        assert_eq!(res.config.sqm.wan_ifname, "pppoe-wan");
        assert_eq!(res.config.firewall.port_forwards[0].src_dport, 51820);
        assert_eq!(res.config.fttr.enabled, true);
        assert_eq!(res.config.fttr.bridge, "br-lan");
        assert_eq!(res.config.wifi["radio0"].width_mhz, 40);
        assert!(preflight_check(&res.config).ok);

        // Verify normalization was explicitly reported (NOT silent!)
        assert_eq!(res.report.normalized_fields.len(), 1);
        assert_eq!(res.report.normalized_fields[0].key, "htmode");
        assert_eq!(res.report.normalized_fields[0].raw_value, "EHT80");

        // Verify unknown/advanced fields are preserved (0 dropped!)
        assert!(res
            .report
            .preserved_fields
            .iter()
            .any(|p| p.package == "pon" && p.key == "ctc_oui" && p.value == "111111"));
        assert!(res
            .report
            .preserved_fields
            .iter()
            .any(|p| p.package == "sqm-npu" && p.key == "wan_weights"));
        assert!(res
            .report
            .preserved_fields
            .iter()
            .any(|p| p.package == "dropbear" && p.key == "BannerFile"));
        assert!(res
            .report
            .preserved_fields
            .iter()
            .any(|p| p.package == "firewall" && p.section_type == "nat" && p.key == "snat_ip"));
        assert!(res
            .report
            .preserved_fields
            .iter()
            .any(|p| p.package == "firewall" && p.section_type == "ipset" && p.key == "timeout"));
        assert!(res
            .report
            .preserved_fields
            .iter()
            .any(|p| p.package == "wireless" && p.section_id == "guest_radio0" && p.key == "ssid"));

        // Verify third-party package classified as External / unmanaged
        assert!(res
            .report
            .unmanaged_fields
            .iter()
            .any(|u| u.package == "mihomo" && u.authority == DomainAuthority::External));

        // Verify JSON report structure
        let rep_json = res.report.to_json();
        assert!(rep_json.contains("\"lossless\":true"));
        assert!(rep_json.contains("\"dropped_undeclared_count\":0"));

        // Verify lossless round-trip projection: edit 3 managed fields, verify comments + unknown
        // fields + list order survive verbatim AND External `mihomo` is NEVER projected!
        let reg = AuthorityRegistry::ferro_default();
        let mut updated = res.config.clone();
        updated.system.hostname = "Ferro-G100S-V4".to_string();
        updated.system.ssh_port = 2200;
        updated.sqm.upload_kbps = 200000;

        let projected = res.project_managed_uci(&updated, &reg).expect("project");
        assert!(!projected.contains_key("mihomo"), "External package must NEVER be projected");
        assert!(res.project_package("mihomo", &updated, &reg).is_err());

        // Check system preserved comments, zonename, NTP list order
        let sys_out = &projected["system"];
        assert!(sys_out.contains("# FerroOS system config"));
        assert!(sys_out.contains("option hostname 'Ferro-G100S-V4'"));
        assert!(sys_out.contains("option zonename 'Asia/Shanghai'"));
        assert!(sys_out.contains("list server 'ntp.aliyun.com'"));
        assert!(sys_out.contains("list server 'cn.pool.ntp.org'"));

        // Check dropbear updated Port while preserving BannerFile & PasswordAuth
        let db_out = &projected["dropbear"];
        assert!(db_out.contains("option Port '2200'"));
        assert!(db_out.contains("option BannerFile '/etc/banner'"));
        assert!(db_out.contains("option PasswordAuth 'on'"));

        // Check sqm-npu updated upload while preserving wan_weights & elephant_mb
        let sqm_out = &projected["sqm-npu"];
        assert!(sqm_out.contains("option upload '200000'"));
        assert!(sqm_out.contains("option wan_weights '245760 65536"));
        assert!(sqm_out.contains("option elephant_mb '24'"));

        // Check firewall preserved SNAT & IPSet sections intact
        let fw_out = &projected["firewall"];
        assert!(fw_out.contains("config nat"));
        assert!(fw_out.contains("option snat_ip '203.0.113.10'"));
        assert!(fw_out.contains("config ipset"));

        // Check network preserved wan6, static route, and escaped PPPoE password
        let net_out = &projected["network"];
        assert!(net_out.contains("config interface 'wan6'"));
        assert!(net_out.contains("option target '10.88.0.0/16'"));
        assert!(net_out.contains("'p@ss'\\''word#1'"));

        // Re-importing projected managed files + untouched mihomo must round-trip cleanly!
        let rt_dir = make_temp_dir("lossless_e2e_rt");
        for (pkg, text) in &projected {
            fs::write(rt_dir.join(pkg), text).unwrap();
        }
        fs::copy(dir.join("mihomo"), rt_dir.join("mihomo")).unwrap();
        let res2 = import_uci_lossless(&rt_dir).expect("re-import round-trip");
        assert!(res2.report.is_lossless());
        assert_eq!(res2.config.system.hostname, "Ferro-G100S-V4");
        assert_eq!(res2.config.system.ssh_port, 2200);
        assert_eq!(res2.config.sqm.upload_kbps, 200000);
        assert_eq!(res2.config.pon.serial_number, "ZTEG9988AABB");
        assert_eq!(res2.config.wan["wan0"].password, "p@ss'word#1");

        let _ = fs::remove_dir_all(&dir);
        let _ = fs::remove_dir_all(&rt_dir);
    }

    // -----------------------------------------------------------------------
    // Wave 2 Tests: SecretRef Vault (0600, EtM, Mode A & B, Sealing/Redaction)
    // and OpenAPI TxDiffRequest/TxDiffResponse + On-Demand txguard Contract
    // -----------------------------------------------------------------------

    #[test]
    fn secret_vault_mode_a_seals_config_with_0600_permissions_versions_rollback_and_tamper_guard() {
        use std::os::unix::fs::PermissionsExt;

        let dir = make_temp_dir("vault_mode_a");
        let vault_dir = dir.join("vault");
        let cfg_path = dir.join("config.toml");

        let mut vault = SecretVault::open_or_init_auto(&vault_dir).expect("init Mode A vault");
        assert_eq!(vault.unlock_mode(), VaultUnlockMode::ModeAAutoBoot);
        assert!(vault.is_unlocked());
        assert_eq!(vault.key_version(), 1);

        // Verify strict 0700 directory and 0600 versioned key + vault files!
        assert_eq!(
            fs::symlink_metadata(&vault_dir).unwrap().permissions().mode() & 0o777,
            0o700
        );
        assert_eq!(
            fs::symlink_metadata(vault_dir.join("vault.key.v1"))
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o600
        );
        assert_eq!(
            fs::symlink_metadata(vault_dir.join("vault.toml"))
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o600
        );

        let mut cfg = ZwrtConfig::default();
        cfg.wan.get_mut("wan0").unwrap().password = "pppoe-ultra-secret-1".to_string();
        cfg.wifi.get_mut("radio0").unwrap().key = "wifi2g-passphrase-1".to_string();
        cfg.wifi.get_mut("radio1").unwrap().key = "wifi5g-passphrase-1".to_string();
        cfg.pon.loid_password = "pon-loid-secret-1".to_string();
        cfg.mesh.cluster_key = "mesh-cluster-secret-1".to_string();
        assert!(cfg.has_plaintext_secrets());
        assert_eq!(cfg.plaintext_secret_paths().len(), 5);

        // Seal & save atomically: ZERO plaintext secrets may ever hit config.toml!
        let (sealed_v1, migrations) = cfg.save_atomic_sealed(&cfg_path, &mut vault, 1000).unwrap();
        assert_eq!(migrations.len(), 5);
        assert!(!sealed_v1.has_plaintext_secrets());
        assert!(preflight_check(&sealed_v1).ok);

        let raw_toml = fs::read_to_string(&cfg_path).unwrap();
        for leaked in [
            "pppoe-ultra-secret-1",
            "wifi2g-passphrase-1",
            "wifi5g-passphrase-1",
            "pon-loid-secret-1",
            "mesh-cluster-secret-1",
        ] {
            assert!(
                !raw_toml.contains(leaked),
                "plaintext secret '{leaked}' must NEVER appear in sealed TOML"
            );
        }
        assert!(raw_toml.contains("secret://wan/wan0.password@v1"));
        assert!(raw_toml.contains("secret://wifi/radio0.key@v1"));
        assert!(raw_toml.contains("secret://pon/loid_password@v1"));
        assert!(raw_toml.contains("secret://mesh/cluster_key@v1"));

        // Reopen vault from disk & resolve back to exact plaintext in memory
        let reopened = SecretVault::open_or_init_auto(&vault_dir).unwrap();
        let loaded_cfg = ZwrtConfig::load_file(&cfg_path).unwrap();
        let resolved = resolve_config_secrets(&loaded_cfg, &reopened).unwrap();
        assert_eq!(resolved, cfg);

        // Rotate PPPoE password -> v2 allocated while v1 stays resolvable for rollback!
        let mut cfg_v2 = sealed_v1.clone();
        cfg_v2.wan.get_mut("wan0").unwrap().password = "pppoe-rotated-secret-2".to_string();
        let (sealed_v2, mig2) = cfg_v2.save_atomic_sealed(&cfg_path, &mut vault, 1010).unwrap();
        assert_eq!(mig2.len(), 1);
        assert_eq!(sealed_v2.wan["wan0"].password, "secret://wan/wan0.password@v2");
        assert_eq!(vault.versions("wan", "wan0.password"), vec![1, 2]);
        // Old rollback generation v1 still decrypts cleanly!
        let old_ref = SecretRef::parse("secret://wan/wan0.password@v1").unwrap();
        assert_eq!(vault.get(&old_ref).unwrap(), "pppoe-ultra-secret-1");

        // Idempotent put with identical plaintext reuses v2 without version churn
        let same_ref = vault.put("wan", "wan0.password", "pppoe-rotated-secret-2", 1020).unwrap();
        assert_eq!(same_ref.version, 2);

        // Prune keeping only HEAD refs drops v1 cleanly while preserving v2
        let head_refs = collect_secret_refs(&sealed_v2);
        let removed = vault.prune_revisions_keeping(&head_refs, 1).unwrap();
        assert_eq!(removed, 1);
        assert_eq!(vault.versions("wan", "wan0.password"), vec![2]);

        // Cross-board master key rotation re-encrypts all entries seamlessly using versioned key files
        vault.rotate_master_key_auto().unwrap();
        assert_eq!(vault.key_version(), 2);
        assert!(vault_dir.join("vault.key.v2").exists());
        assert!(!vault_dir.join("vault.key.v1").exists());
        assert_eq!(
            fs::symlink_metadata(vault_dir.join("vault.key.v2"))
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o600
        );
        let after_rot = SecretVault::open_or_init_auto(&vault_dir).unwrap();
        assert_eq!(after_rot.key_version(), 2);
        assert_eq!(
            after_rot
                .get(&SecretRef::parse("secret://wan/wan0.password@v2").unwrap())
                .unwrap(),
            "pppoe-rotated-secret-2"
        );

        // Shareable profile export redacts all secrets & secret refs
        let profile_toml = sealed_v2.to_shareable_profile_toml();
        assert!(!profile_toml.contains("secret://wan/wan0.password@v2"));
        assert!(profile_toml.contains(REDACTED_PLACEHOLDER));

        // Tampering with ciphertext/tag in vault.toml MUST be rejected by HMAC verification!
        let vault_file = vault_dir.join("vault.toml");
        let orig_vault_txt = fs::read_to_string(&vault_file).unwrap();
        let mut flipped = orig_vault_txt.clone();
        // Inside each `[[secrets]]` BTreeMap table, keys sort alphabetically:
        // `ciphertext_hex`, `created_at_sec`, `nonce_hex`, `ref`, `tag_hex`.
        let ref_pos = flipped
            .find("ref = \"secret://wan/wan0.password@v2\"")
            .expect("wan0.password@v2 in vault.toml");
        let sec_start = flipped[..ref_pos]
            .rfind("[[secrets]]")
            .expect("[[secrets]] header");
        let ct_rel = flipped[sec_start..ref_pos]
            .find("ciphertext_hex = \"")
            .expect("ciphertext_hex in target [[secrets]] block");
        let idx = sec_start + ct_rel + "ciphertext_hex = \"".len();
        let replacement = if flipped.as_bytes()[idx] == b'0' { "1" } else { "0" };
        flipped.replace_range(idx..idx + 1, replacement);
        write_secret_file_atomic_0600(&vault_file, flipped.as_bytes()).unwrap();
        let tampered_vault = SecretVault::open_or_init_auto(&vault_dir).unwrap();
        let err = tampered_vault
            .get(&SecretRef::parse("secret://wan/wan0.password@v2").unwrap())
            .unwrap_err();
        assert!(matches!(err, SecretError::IntegrityFailure(_)));
        // Unrelated intact record must still decrypt cleanly (per-record AAD/MAC isolation)
        assert_eq!(
            tampered_vault
                .get(&SecretRef::parse("secret://mesh/cluster_key@v1").unwrap())
                .unwrap(),
            "mesh-cluster-secret-1"
        );

        // Overly permissive file mode (0644) MUST be rejected!
        fs::set_permissions(&vault_file, fs::Permissions::from_mode(0o644)).unwrap();
        let perm_err = SecretVault::open_or_init_auto(&vault_dir).unwrap_err();
        assert!(matches!(perm_err, SecretError::UnsafePermissions(_)));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn secret_vault_mode_b_external_unlock_enforces_locked_boot_state() {
        let dir = make_temp_dir("vault_mode_b");
        let vault_dir = dir.join("vault_b");

        let mut vault = SecretVault::init_external_unlock(&vault_dir, "Ferro-Admin-Vault-2026!")
            .expect("init Mode B");
        assert_eq!(vault.unlock_mode(), VaultUnlockMode::ModeBExternalUnlock);
        assert!(!vault_dir.join("vault.key").exists());
        assert!(!vault_dir.join("vault.key.v1").exists());

        let sref = vault.put("vpn", "ipsec_psk", "super-strong-ikev2-psk", 2000).unwrap();
        vault.lock();
        assert!(!vault.is_unlocked());
        assert!(matches!(vault.get(&sref), Err(SecretError::VaultLocked)));

        // Cold boot opens in explicit locked state
        let mut cold = SecretVault::open_locked(&vault_dir).unwrap();
        assert!(!cold.is_unlocked());
        assert!(matches!(
            cold.unlock_with_passphrase("wrong-pass"),
            Err(SecretError::InvalidPassphrase)
        ));
        cold.unlock_with_passphrase("Ferro-Admin-Vault-2026!").unwrap();
        assert!(cold.is_unlocked());
        assert_eq!(cold.get(&sref).unwrap(), "super-strong-ikev2-psk");

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn tx_diff_request_response_redacts_secrets_maps_executors_and_arms_txguard_on_demand() {
        let dir = make_temp_dir("tx_diff_guard");
        let reg = AuthorityRegistry::ferro_default();
        let base = ZwrtConfig::default();

        // 1. Managed change (LAN IP + PPPoE plaintext password + Wi-Fi 5G channel) -> txguard 90s + redacted!
        let mut cand_managed = base.clone();
        cand_managed.lan.ipaddr = "192.168.50.1".to_string();
        cand_managed.lan.cidr = "192.168.50.1/24".to_string();
        cand_managed.wan.get_mut("wan0").unwrap().password = "live-isp-secret-999".to_string();
        cand_managed.wifi.get_mut("radio1").unwrap().channel = "149".to_string();

        let req_managed = TxDiffRequest {
            base_generation: 3,
            capability_revision: "cap-v4-g100s".to_string(),
            request_id: "req-diff-001".to_string(),
            changes: vec![TxChangeItem {
                domain: "network".to_string(),
                object_type: "interface".to_string(),
                object_id: "lan".to_string(),
                operation: TxChangeOp::Update,
                values: [("ipaddr".to_string(), "192.168.50.1".to_string())]
                    .into_iter()
                    .collect(),
            }],
        };

        let resp = evaluate_tx_diff(&base, &cand_managed, &req_managed, 3, &reg);
        assert!(!resp.has_conflicts());
        assert!(resp.confirmation_required);
        assert_eq!(resp.rollback_class, RollbackClass::TxguardAutoRollback);
        assert_eq!(resp.expected_management_path, "http://192.168.50.1");
        assert!(resp.txguard.required);
        assert_eq!(resp.txguard.confirm_timeout_secs, 90); // wireless_core requires 90s
        assert!(resp.impact.affected_executors.contains(&"txcfg-network".to_string()));
        assert!(resp.impact.affected_executors.contains(&"txcfg-multiwan".to_string()));
        assert!(resp.impact.affected_executors.contains(&"txcfg-wireless".to_string()));
        assert!(!resp.impact.shared_fault_domain_warnings.is_empty());

        // Plaintext secret MUST NEVER leak in TxDiffResponse JSON or redacted ConfigDiff!
        let json = resp.to_json();
        assert!(!json.contains("live-isp-secret-999"));
        assert!(json.contains(REDACTED_PLACEHOLDER));
        assert!(json.contains("\"rollback_class\":\"txguard_auto_rollback\""));
        assert!(json.contains("\"plan_revision\":\"plan-"));
        assert!(!diff_configs_redacted(&base, &cand_managed)
            .to_text()
            .contains("live-isp-secret-999"));

        // 2. Pure Structured change (SQM upload rate only) -> NO forced 60s confirm / txguard not required!
        let mut cand_struct = base.clone();
        cand_struct.sqm.upload_kbps = 180_000;
        let req_struct = TxDiffRequest {
            base_generation: 3,
            capability_revision: "cap-v4-g100s".to_string(),
            request_id: "req-diff-002".to_string(),
            changes: vec![TxChangeItem {
                domain: "sqm-npu".to_string(),
                object_type: "wan".to_string(),
                object_id: "wan".to_string(),
                operation: TxChangeOp::Update,
                values: [("upload".to_string(), "180000".to_string())]
                    .into_iter()
                    .collect(),
            }],
        };
        let resp_s = evaluate_tx_diff(&base, &cand_struct, &req_struct, 3, &reg);
        assert!(!resp_s.has_conflicts());
        assert!(!resp_s.confirmation_required);
        assert_eq!(resp_s.rollback_class, RollbackClass::SnapshotCompensate);
        assert!(!resp_s.txguard.required);
        assert_eq!(resp_s.txguard.state, TxGuardState::NotRequired);
        assert_eq!(resp_s.txguard.confirm_timeout_secs, 0);
        assert_eq!(resp_s.impact.affected_executors, vec!["adapter-sqm"]);

        // 3. Stale base_generation + External domain request produce explicit OpenAPI conflict codes
        let req_conflict = TxDiffRequest {
            base_generation: 1, // stale (live is 3)
            capability_revision: "cap-v4-g100s".to_string(),
            request_id: "req-diff-003".to_string(),
            changes: vec![TxChangeItem {
                domain: "mihomo".to_string(),
                object_type: "mihomo".to_string(),
                object_id: "config".to_string(),
                operation: TxChangeOp::Update,
                values: BTreeMap::new(),
            }],
        };
        let resp_c = evaluate_tx_diff(&base, &base, &req_conflict, 3, &reg);
        assert!(resp_c.has_conflicts());
        let c_codes: Vec<&str> = resp_c.conflicts.iter().map(|c| c.code.as_str()).collect();
        assert!(c_codes.contains(&"TX_CONFLICT"));
        assert!(c_codes.contains(&"AUTHORITY_VIOLATION"));

        // 4. On-demand TxGuardHandshake READY verification + timeout auto-rollback contract
        let mut hs = TxGuardHandshake::arm_ready(
            &dir,
            "tx-g4-1000-1",
            4,
            4242,
            1000,
            resp.txguard.confirm_timeout_secs,
            &resp.expected_management_path,
        )
        .unwrap();
        hs.verify_ready_for("tx-g4-1000-1", 4).unwrap();
        assert!(hs.verify_ready_for("tx-other", 4).is_err());
        hs.transition(&dir, TxGuardState::Observing).unwrap();
        assert!(!hs.should_auto_rollback(1089));
        assert!(hs.should_auto_rollback(1090));
        hs.transition(&dir, TxGuardState::TriggeredAutoRollback).unwrap();
        let reloaded = TxGuardHandshake::load(&dir).unwrap().expect("txguard persisted");
        assert_eq!(reloaded.state, TxGuardState::TriggeredAutoRollback);
        assert_eq!(reloaded.guard_pid, 4242);

        let _ = fs::remove_dir_all(&dir);
    }

    // -----------------------------------------------------------------------
    // Wave 3 Tests: On-Demand `txguard` Subprocess Executor (Auto-Rollback & Disarm)
    // -----------------------------------------------------------------------

    #[test]
    fn txguard_cli_arms_ready_and_auto_rolls_back_on_timeout() {
        let dir = make_temp_dir("txguard_e2e_timeout");
        let state_dir = dir.join("state");
        let cfg_path = dir.join("config.toml");
        let uci_net = dir.join("network");

        // Establish baseline v1 config + managed UCI target file.
        let mut v1 = ZwrtConfig::default();
        v1.system.hostname = "Ferro-Baseline-V1".to_string();
        v1.lan.ipaddr = "192.168.10.1".to_string();
        v1.lan.cidr = "192.168.10.1/24".to_string();
        v1.save_atomic(&cfg_path).unwrap();
        let v1_uci = "config interface 'lan'\n\toption ipaddr '192.168.10.1'\n";
        fs::write(&uci_net, v1_uci).unwrap();
        let v1_cfg_sha = sha256_file(&cfg_path).unwrap().0;

        // Begin high-risk Managed transaction (changes LAN management IP + network UCI).
        let mut v2 = v1.clone();
        v2.system.hostname = "Ferro-Risky-V2".to_string();
        v2.lan.ipaddr = "192.168.99.1".to_string();
        v2.lan.cidr = "192.168.99.1/24".to_string();
        let mut opts = TxOptions::default();
        opts.timeout_secs = 1;
        opts.extra_managed_writes.push(ManagedFileWrite {
            package_name: "network".to_string(),
            target_path: uci_net.clone(),
            content: "config interface 'lan'\n\toption ipaddr '192.168.99.1'\n".to_string(),
        });
        let (st, _) = begin_tx_at(&state_dir, &cfg_path, &v2, &opts, 5000).unwrap();
        assert_eq!(st.phase, TxPhase::Applied);
        assert_eq!(ZwrtConfig::load_file(&cfg_path).unwrap().lan.ipaddr, "192.168.99.1");

        // Run real CLI `zwrt-txcfg txguard --tx-id <ID> --state-dir <DIR> --timeout 1` in background.
        let state_dir_cl = state_dir.clone();
        let tx_id_cl = st.tx_id.clone();
        let handle = std::thread::spawn(move || {
            let args: Vec<String> = vec![
                "zwrt-txcfg".into(),
                "txguard".into(),
                "--tx-id".into(),
                tx_id_cl,
                "--state-dir".into(),
                state_dir_cl.to_string_lossy().to_string(),
                "--timeout".into(),
                "1".into(),
                "--expected-mgmt".into(),
                "http://192.168.99.1".into(),
                "--poll-ms".into(),
                "20".into(),
                "--json".into(),
            ];
            run_cli(&args)
        });

        // Observe `txguard.toml` armed while watchdog is active.
        let mut saw_armed = false;
        let poll_start = std::time::Instant::now();
        while poll_start.elapsed() < std::time::Duration::from_millis(900) {
            if let Ok(Some(hs)) = TxGuardHandshake::load(&state_dir) {
                if hs.tx_id == st.tx_id
                    && matches!(hs.state, TxGuardState::Ready | TxGuardState::Observing)
                {
                    assert_eq!(hs.generation, st.generation);
                    assert_eq!(hs.guard_pid, std::process::id());
                    assert_eq!(hs.expected_management_path, "http://192.168.99.1");
                    saw_armed = true;
                    break;
                }
            }
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        assert!(saw_armed, "txguard must atomically arm txguard.toml upon startup");

        // Do not confirm -> wait for 1s timeout auto-rollback and clean exit.
        let rc = handle.join().expect("txguard thread");
        assert_eq!(rc, 0, "txguard CLI must exit 0 after completing auto-rollback");

        // Verify active config + managed UCI target restored to exact baseline SHA-256.
        assert_eq!(sha256_file(&cfg_path).unwrap().0, v1_cfg_sha);
        assert_eq!(ZwrtConfig::load_file(&cfg_path).unwrap().lan.ipaddr, "192.168.10.1");
        assert_eq!(fs::read_to_string(&uci_net).unwrap(), v1_uci);

        // Verify WAL journal + txguard.toml terminal states.
        let final_st = tx_status(&state_dir).unwrap();
        assert_eq!(final_st.phase, TxPhase::Expired);
        assert_eq!(final_st.status, TxStatus::Expired);
        let final_hs = TxGuardHandshake::load(&state_dir).unwrap().expect("txguard.toml");
        assert_eq!(final_hs.state, TxGuardState::TriggeredAutoRollback);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn txguard_cli_disarms_promptly_when_confirmed_before_timeout() {
        let dir = make_temp_dir("txguard_e2e_confirm");
        let state_dir = dir.join("state");
        let cfg_path = dir.join("config.toml");

        let v1 = ZwrtConfig::default();
        v1.save_atomic(&cfg_path).unwrap();
        let mut v2 = v1.clone();
        v2.lan.ipaddr = "192.168.77.1".to_string();
        v2.lan.cidr = "192.168.77.1/24".to_string();
        let (st, _) = begin_tx_at(&state_dir, &cfg_path, &v2, &TxOptions::default(), 6000).unwrap();

        let started = std::time::Instant::now();
        let state_dir_cl = state_dir.clone();
        let tx_id_cl = st.tx_id.clone();
        let handle = std::thread::spawn(move || {
            let args: Vec<String> = vec![
                "zwrt-txcfg".into(),
                "txguard".into(),
                "--tx-id".into(),
                tx_id_cl,
                "--state-dir".into(),
                state_dir_cl.to_string_lossy().to_string(),
                "--timeout".into(),
                "10".into(),
                "--poll-ms".into(),
                "20".into(),
            ];
            run_cli(&args)
        });

        // Wait until `txguard` writes READY handshake.
        let mut ready_seen = false;
        while started.elapsed() < std::time::Duration::from_secs(2) {
            if let Ok(Some(hs)) = TxGuardHandshake::load(&state_dir) {
                if hs.tx_id == st.tx_id
                    && matches!(hs.state, TxGuardState::Ready | TxGuardState::Observing)
                {
                    ready_seen = true;
                    break;
                }
            }
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        assert!(ready_seen, "txguard must arm txguard.toml");

        // Confirm transaction before timeout -> txguard must disarm and exit immediately.
        let confirmed = confirm_tx_at(&state_dir, 6005).unwrap();
        assert_eq!(confirmed.phase, TxPhase::Confirmed);

        let rc = handle.join().expect("txguard thread");
        assert_eq!(rc, 0);
        assert!(
            started.elapsed() < std::time::Duration::from_secs(3),
            "txguard must exit promptly upon confirm rather than waiting full 10s timeout"
        );
        assert_eq!(ZwrtConfig::load_file(&cfg_path).unwrap().lan.ipaddr, "192.168.77.1");
        let final_hs = TxGuardHandshake::load(&state_dir).unwrap().expect("txguard.toml");
        assert_eq!(final_hs.state, TxGuardState::DisarmedConfirmed);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn txguard_fast_timeout_and_superseded_tx_isolation() {
        let dir = make_temp_dir("txguard_isolation");
        let state_dir = dir.join("state");
        let cfg_path = dir.join("config.toml");

        // CLI rejects missing `--tx-id` with exit code 2.
        assert_eq!(run_cli(&["zwrt-txcfg".into(), "txguard".into()]), 2);

        // Start & confirm gen 1, then start gen 2 (pending).
        let v1 = ZwrtConfig::default();
        v1.save_atomic(&cfg_path).unwrap();
        let mut v2 = v1.clone();
        v2.system.hostname = "Gen1-Host".to_string();
        let (st1, _) = begin_tx_at(&state_dir, &cfg_path, &v2, &TxOptions::default(), 7000).unwrap();
        confirm_tx_at(&state_dir, 7005).unwrap();

        let mut v3 = v2.clone();
        v3.system.hostname = "Gen2-Pending".to_string();
        let (st2, _) = begin_tx_at(&state_dir, &cfg_path, &v3, &TxOptions::default(), 7010).unwrap();
        assert_eq!(st2.generation, 2);

        // A stale txguard invoked for old gen 1 MUST disarm immediately and NEVER roll back gen 2!
        let mut stale_opts = TxGuardRunOptions::new(&st1.tx_id, &state_dir, 1);
        stale_opts.generation = st1.generation;
        stale_opts.poll_interval_ms = 10;
        stale_opts.timeout_ms_override = Some(100);
        let stale_rep = run_txguard(&stale_opts).unwrap();
        assert_eq!(stale_rep.outcome, TxGuardOutcome::DisarmedAlreadyTerminal);
        assert_eq!(tx_status(&state_dir).unwrap().phase, TxPhase::Applied);
        assert_eq!(ZwrtConfig::load_file(&cfg_path).unwrap().system.hostname, "Gen2-Pending");

        // Real fast-timeout txguard for gen 2 automatically rolls back gen 2 -> gen 1!
        let mut g2_opts = TxGuardRunOptions::new(&st2.tx_id, &state_dir, 1);
        g2_opts.poll_interval_ms = 15;
        g2_opts.timeout_ms_override = Some(120);
        let g2_rep = run_txguard(&g2_opts).unwrap();
        assert_eq!(g2_rep.outcome, TxGuardOutcome::AutoRolledBack);
        assert_eq!(g2_rep.final_phase, TxPhase::Expired);
        assert_eq!(g2_rep.state, TxGuardState::TriggeredAutoRollback);
        assert_eq!(ZwrtConfig::load_file(&cfg_path).unwrap().system.hostname, "Gen1-Host");

        let _ = fs::remove_dir_all(&dir);
    }
}
