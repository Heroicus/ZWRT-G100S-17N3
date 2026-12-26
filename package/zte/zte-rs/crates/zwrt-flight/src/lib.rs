// SPDX-License-Identifier: GPL-2.0-only
//! ZWRT-OS 2.0 256 KiB bounded ring-buffer Hardware Flight Recorder,
//! anonymized diagnostic exporter, and deterministic autonomous self-healing guard.

pub mod blackbox;
pub mod cli;
pub mod heal;
pub mod redact;
pub mod ring;
pub mod sampler;

pub use blackbox::{
    sample_unattended_o1, BlackboxEngine, BlackboxError, BlackboxRing, ConntrackObservation,
    DeltaTracker, FlightFrame128, FreezeMetadata, FreezeWindow, RawBlackboxInput, UnattendedPaths,
    ANOMALY_COUNTER_RESET, ANOMALY_MEM_PRESSURE, ANOMALY_OPTICAL_DRIFT, ANOMALY_PPU_RED_DROP,
    ANOMALY_SEC_FALLBACK, ANOMALY_TCP_OFO_SPIKE, ANOMALY_WAN_LOSS, ANOMALY_WOE_FALLBACK,
    ANOMALY_ZCAM_SYNC_ERR, BLACKBOX_EXPORT_MAGIC, BLACKBOX_FRAME_BYTES, BLACKBOX_FRAME_VERSION,
    BLACKBOX_FREEZE_CAPACITY, BLACKBOX_FREEZE_MAX_PRE, BLACKBOX_RING_CAPACITY, RESET_TCP_OFO,
    SAMPLING_TIER_POST_FREEZE, SAMPLING_TIER_UNATTENDED_1HZ, SAMPLING_TIER_VIEWER_ACTIVE,
    VALID_CONNTRACK, VALID_CPU, VALID_FTTR, VALID_MEM, VALID_MLD_PS, VALID_OPTICAL, VALID_PPU_RED,
    VALID_RATE_SLOTS, VALID_SEC_HW, VALID_TCP_OFO, VALID_THERMAL, VALID_WAN_RATE, VALID_WAN_STATE,
    VALID_WOE_PUNT, VALID_ZCAM,
};
pub use cli::run_cli;
pub use heal::{
    evaluate_heal, recommendations_to_json, recommendations_to_text, record_auto_heal, HealAction,
    HealRecommendation,
};
pub use redact::{export_diagnostic_bundle, is_non_public_ipv4, redact_event, redact_text, RedactionStats};
pub use ring::{
    EventKind, FlightEvent, FlightRing, Severity, DEFAULT_RING_PATH, MAX_RING_BYTES,
};
pub use sampler::{
    detect_anomalies, parse_proc_netstat, sample_counters, FlightThresholds, NetstatTcpExt,
    SamplerPaths, TelemetrySample, DEFAULT_BASELINE_PATH,
};

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;
    use std::fs;
    use std::path::PathBuf;

    fn make_temp_dir(tag: &str) -> PathBuf {
        let mut p = std::env::temp_dir();
        p.push(format!("zwrt_flight_test_{}_{}", std::process::id(), tag));
        let _ = fs::remove_dir_all(&p);
        fs::create_dir_all(&p).unwrap();
        p
    }

    #[test]
    fn ring_buffer_enforces_strict_256kib_bound_and_json_round_trip() {
        let mut ring = FlightRing::new(MAX_RING_BYTES);
        assert_eq!(ring.max_bytes(), 256 * 1024);

        // Push enough events to overflow 256 KiB cleanly
        for i in 0..1200u64 {
            let mut metrics = BTreeMap::new();
            metrics.insert("delta".into(), i.to_string());
            metrics.insert("detail".into(), "x".repeat(120));
            let ev = FlightEvent {
                seq: 0,
                ts_sec: 1_700_000_000 + i,
                uptime_ms: i * 500,
                kind: EventKind::PpuTrap,
                severity: Severity::Warn,
                subsystem: "npu-ppu".into(),
                summary: format!("burst trap event #{i} on zx279133 dataplane"),
                metrics,
            };
            ring.push(ev);
            assert!(
                ring.used_bytes() <= MAX_RING_BYTES,
                "ring exceeded 256 KiB at event {i}"
            );
        }

        assert!(ring.evicted_count() > 0);
        let json = ring.to_json();
        assert!(
            json.len() <= MAX_RING_BYTES,
            "serialized JSON {} exceeded 256 KiB",
            json.len()
        );

        let restored = FlightRing::from_json(&json).expect("flight ring JSON round-trip");
        assert_eq!(restored.len(), ring.len());
        assert_eq!(restored.evicted_count(), ring.evicted_count());
        assert_eq!(
            restored.events().back().unwrap().summary,
            ring.events().back().unwrap().summary
        );
    }

    #[test]
    fn sampler_detects_tcp_ofo_queue_delta_and_all_hardware_anomalies() {
        let dir = make_temp_dir("sampler");
        let dbg = dir.join("debug");
        let cg = dir.join("cgroup");
        let run = dir.join("run");
        fs::create_dir_all(dbg.join("zx279133_pon")).unwrap();
        fs::create_dir_all(cg.join("apps-optional")).unwrap();
        fs::create_dir_all(run.join("tx")).unwrap();

        let netstat_p = dir.join("netstat");
        let paths = SamplerPaths::from_roots(&dbg, &netstat_p, &cg, &run);

        // Baseline tick
        fs::write(
            &netstat_p,
            "TcpExt: SyncookiesSent TCPOFOQueue TCPOFODrop TCPOFOMerge TCPTimeouts\n\
             TcpExt: 0 100 0 12 3\n",
        )
        .unwrap();
        fs::write(
            dbg.join("zx279133-flows-19000000.ethernet"),
            "host_sync pending 0 error 0 zcam_used 120\n",
        )
        .unwrap();
        fs::write(dbg.join("zx279133_wifi"), "mode=woe-hw-d16 woe_enabled=1\nmld_output=0 punt_tx=10 dropped=0 ps_errors=0\n").unwrap();
        fs::write(dbg.join("zx279133_woe"), "soc=zx279133-unified stray=0x0\n").unwrap();
        fs::write(
            dbg.join("zx279133_pon/status"),
            "rx_ring_drops=0\nrx_power_dbm=-18.50\ntx_power_dbm=2.10\n",
        )
        .unwrap();
        fs::write(dbg.join("zx279133-tm"), "red cfg=0x1 c0=0(dn=0,up=0) bc=0(omci_drop=0)\n").unwrap();
        fs::write(cg.join("apps-optional/memory.events"), "low 0\nhigh 0\nmax 0\noom 0\noom_kill 0\n").unwrap();
        fs::write(run.join("net-state.json"), "{\"active_wan\":\"wan0\",\"failover_count\":0,\"loss_pct\":0}").unwrap();
        fs::write(run.join("tx/tx_state.toml"), "[transaction]\ntx_id = \"tx-1\"\nstatus = \"confirmed\"\n").unwrap();

        let base = sample_counters(&paths);
        assert_eq!(base.tcp_ofo_queue, 100);

        // Fault tick triggering IDM TCP OOO, ZCAM collision, PPU drop, WOE fallback, MLO, optical drift, WAN failover, cgroup OOM, TX rollback
        fs::write(
            &netstat_p,
            "TcpExt: SyncookiesSent TCPOFOQueue TCPOFODrop TCPOFOMerge TCPTimeouts\n\
             TcpExt: 0 1450 15 90 12\n",
        )
        .unwrap();
        fs::write(
            dbg.join("zx279133-flows-19000000.ethernet"),
            "host_sync pending 4 error 12 zcam_used 508 flood_ip=192.168.1.99\n",
        )
        .unwrap();
        fs::write(dbg.join("zx279133_wifi"), "mode=linux-sw-only woe_enabled=0\nmld_output=0 punt_tx=500 dropped=45 ps_errors=10\n").unwrap();
        fs::write(dbg.join("zx279133_woe"), "soc=zx279133-unified stray=0x4\n").unwrap();
        fs::write(
            dbg.join("zx279133_pon/status"),
            "rx_ring_drops=80\nrx_power_dbm=-28.10\ntx_power_dbm=2.05\n",
        )
        .unwrap();
        fs::write(dbg.join("zx279133-tm"), "red cfg=0x1 c0=0(dn=120,up=30) bc=0(omci_drop=2)\n").unwrap();
        fs::write(cg.join("apps-optional/memory.events"), "low 0\nhigh 4\nmax 2\noom 1\noom_kill 1\n").unwrap();
        fs::write(run.join("net-state.json"), "{\"active_wan\":\"wan1\",\"failover_count\":1,\"loss_pct\":60}").unwrap();
        fs::write(run.join("tx/tx_state.toml"), "[transaction]\ntx_id = \"tx-2\"\nstatus = \"expired\"\n").unwrap();

        let fault = sample_counters(&paths);
        let events = detect_anomalies(Some(&base), &fault, &FlightThresholds::default());
        let kinds: Vec<EventKind> = events.iter().map(|e| e.kind).collect();

        assert!(kinds.contains(&EventKind::IdmTcpOooSpike));
        assert!(kinds.contains(&EventKind::ZcamCollision));
        assert!(kinds.contains(&EventKind::PpuTrap));
        assert!(kinds.contains(&EventKind::WoeFallback));
        assert!(kinds.contains(&EventKind::MloDisconnect));
        assert!(kinds.contains(&EventKind::OpticalDrift));
        assert!(kinds.contains(&EventKind::WanFailover));
        assert!(kinds.contains(&EventKind::CgroupPressure));
        assert!(kinds.contains(&EventKind::TxRollback));

        // Deterministic self-heal evaluator must produce all concrete HealAction classes
        let recs = evaluate_heal(&events, Some(&fault));
        let action_names: Vec<&str> = recs.iter().map(|r| r.action.kind_name()).collect();
        assert!(action_names.contains(&"rebalance_irq"));
        assert!(action_names.contains(&"quarantine_flooder"));
        assert!(action_names.contains(&"tighten_sqm"));
        assert!(action_names.contains(&"switch_wan"));
        assert!(action_names.contains(&"recover_woe_path"));
        assert!(action_names.contains(&"throttle_sandbox"));
        for r in &recs {
            for ghost in ["zwrt-wifid", "zwrt-sandbox", "set-profile", "zx279133_np"] {
                assert!(
                    !r.command_hint.contains(ghost),
                    "heal command_hint must not reference ghost command '{ghost}': {}",
                    r.command_hint
                );
            }
        }

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn diagnostic_export_redacts_secrets_serials_and_public_ips_only() {
        let mut ring = FlightRing::default();
        let mut metrics = BTreeMap::new();
        metrics.insert("serial_number".into(), "ZTEG99AABBCC".into());
        metrics.insert("loid".into(), "CT1234567890".into());
        metrics.insert("registration_id".into(), "REG998877".into());
        metrics.insert("wan_ip".into(), "203.0.113.42".into());
        metrics.insert("lan_ip".into(), "192.168.1.50".into());
        ring.push(FlightEvent::new(
            EventKind::WanFailover,
            Severity::Warn,
            "netd",
            "ONU ZTEG99AABBCC lost peer 114.114.114.114 from LAN 192.168.1.1 with Bearer mySecretToken123456",
            metrics,
        ));

        let raw_cfg = r#"
[wifi.radio0]
ssid = "HomeWiFi"
key = "MyUltraSecretPsk!"

[pon]
serial_number = "ZTEG11223344"
loid = "LOID-SECRET-01"
loid_password = "loid-pass-99"
registration_id = "REG-SECRET-02"

[wan.wan0]
username = "isp-user"
password = "pppoe-password-77"
gateway = "198.51.100.1"
"#;

        let bundle = export_diagnostic_bundle(&ring, None, Some(raw_cfg), Some("zte,g100s-17n3"));
        assert!(bundle.contains("\"anonymized\":true"));
        assert!(!bundle.contains("ZTEG99AABBCC"));
        assert!(!bundle.contains("ZTEG11223344"));
        assert!(!bundle.contains("CT1234567890"));
        assert!(!bundle.contains("LOID-SECRET-01"));
        assert!(!bundle.contains("REG998877"));
        assert!(!bundle.contains("REG-SECRET-02"));
        assert!(!bundle.contains("MyUltraSecretPsk!"));
        assert!(!bundle.contains("pppoe-password-77"));
        assert!(!bundle.contains("mySecretToken123456"));
        assert!(!bundle.contains("203.0.113.42"));
        assert!(!bundle.contains("114.114.114.114"));
        assert!(!bundle.contains("198.51.100.1"));
        // Private RFC1918 LAN IPs must remain readable for diagnostics
        assert!(bundle.contains("192.168.1.50"));
        assert!(bundle.contains("192.168.1.1"));
    }

    #[test]
    fn cli_runs_all_subcommands_end_to_end() {
        let dir = make_temp_dir("cli");
        let ring_p = dir.join("flight.json");
        let base_p = dir.join("baseline.json");
        let dbg = dir.join("debug");
        let netstat_p = dir.join("netstat");
        let diag_out = dir.join("diag.json");
        fs::create_dir_all(&dbg).unwrap();
        fs::write(
            &netstat_p,
            "TcpExt: TCPOFOQueue TCPOFODrop\nTcpExt: 500 0\n",
        )
        .unwrap();

        let rp = ring_p.to_string_lossy().to_string();
        let bp = base_p.to_string_lossy().to_string();

        assert_eq!(
            run_cli(&[
                "zwrt-flight".into(),
                "sample".into(),
                "--ring".into(),
                rp.clone(),
                "--baseline".into(),
                bp.clone(),
                "--debugfs".into(),
                dbg.to_string_lossy().into(),
                "--netstat".into(),
                netstat_p.to_string_lossy().into(),
                "--json".into(),
            ]),
            0
        );

        // Spike TCPOFOQueue on second sample
        fs::write(
            &netstat_p,
            "TcpExt: TCPOFOQueue TCPOFODrop\nTcpExt: 1800 5\n",
        )
        .unwrap();
        assert_eq!(
            run_cli(&[
                "zwrt-flight".into(),
                "sample".into(),
                "--ring".into(),
                rp.clone(),
                "--baseline".into(),
                bp.clone(),
                "--debugfs".into(),
                dbg.to_string_lossy().into(),
                "--netstat".into(),
                netstat_p.to_string_lossy().into(),
                "--json".into(),
            ]),
            0
        );

        assert_eq!(
            run_cli(&["zwrt-flight".into(), "status".into(), "--ring".into(), rp.clone(), "--json".into()]),
            0
        );
        assert_eq!(
            run_cli(&["zwrt-flight".into(), "events".into(), "--ring".into(), rp.clone(), "--json".into()]),
            0
        );
        assert_eq!(
            run_cli(&[
                "zwrt-flight".into(),
                "heal-check".into(),
                "--ring".into(),
                rp.clone(),
                "--baseline".into(),
                bp.clone(),
                "--json".into(),
            ]),
            0
        );
        assert_eq!(
            run_cli(&[
                "zwrt-flight".into(),
                "export-diag".into(),
                "--ring".into(),
                rp.clone(),
                "--out".into(),
                diag_out.to_string_lossy().into(),
            ]),
            0
        );
        let diag_content = fs::read_to_string(&diag_out).unwrap();
        assert!(diag_content.contains("IdmTcpOooSpike"));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn inline_kv_redaction_and_auto_heal_event_recording_produce_valid_json() {
        let line = "pppoe log loid=CT998877 psk=\"myWifiPass!\" reg_id=REG001 ip=1.2.3.4 lan=10.0.0.5";
        let (redacted, stats) = redact_text(line);
        assert!(!redacted.contains("CT998877"));
        assert!(!redacted.contains("myWifiPass!"));
        assert!(!redacted.contains("REG001"));
        assert!(!redacted.contains("1.2.3.4"));
        assert!(redacted.contains("10.0.0.5"));
        assert!(stats.secrets_redacted >= 3);
        assert_eq!(stats.public_ips_redacted, 1);

        let mut ring = FlightRing::default();
        let ev = FlightEvent::new(
            EventKind::IdmTcpOooSpike,
            Severity::Critical,
            "idm-rx",
            "TCPOFOQueue spike +2000",
            BTreeMap::new(),
        );
        ring.push(ev.clone());
        let recs = evaluate_heal(&[ev], None);
        assert!(!recs.is_empty());
        let heal_seq = record_auto_heal(&mut ring, &recs[0]);
        assert_eq!(heal_seq, 2);
        assert_eq!(ring.events().back().unwrap().kind, EventKind::AutoHeal);

        let sample = TelemetrySample {
            tcp_ofo_queue: 2500,
            suspect_flood_ip: Some("203.0.113.88".to_string()),
            ..TelemetrySample::default()
        };
        let bundle = export_diagnostic_bundle(&ring, Some(&sample), None, Some("zte,g100s-17n3"));
        assert!(!bundle.contains("203.0.113.88"));
        assert!(bundle.contains("<REDACTED_PUBLIC_IP>"));
        // Verify exported diagnostic bundle is strictly valid RFC 8259 JSON
        let parsed = crate::ring::parse_json(&bundle).expect("diagnostic bundle must be valid JSON");
        assert!(parsed.as_obj().is_some());
    }

    #[test]
    fn redaction_handles_multibyte_chinese_utf8_without_panicking() {
        let cfg_with_zh = "\
# 光猫优化配置说明 — 客厅主路由 (G100S-17N3)
[wifi.radio0]
ssid = \"客厅WiFi7-极速光猫🚀\"
key = \"密码SuperSecret88\"
[pon]
# 上行光口序列号 ZTEG1234ABCD 与公网 203.0.113.9
serial_number = \"ZTEG1234ABCD\"
loid = \"光宽带LOID001\"
";
        let (redacted_cfg, stats) = redact_text(cfg_with_zh);
        assert!(redacted_cfg.contains("客厅WiFi7-极速光猫🚀"));
        assert!(redacted_cfg.contains("光猫优化配置说明"));
        assert!(!redacted_cfg.contains("密码SuperSecret88"));
        assert!(!redacted_cfg.contains("ZTEG1234ABCD"));
        assert!(!redacted_cfg.contains("光宽带LOID001"));
        assert!(!redacted_cfg.contains("203.0.113.9"));
        assert!(stats.secrets_redacted >= 3);
        assert_eq!(stats.serials_redacted, 1);
        assert_eq!(stats.public_ips_redacted, 1);

        let mut ring = FlightRing::default();
        ring.push(FlightEvent::new(
            EventKind::OpticalDrift,
            Severity::Warn,
            "pon-光口",
            "主光猫光功率波动：设备 HWTCDEADBEEF 连接到 198.51.100.77（内网 192.168.1.1），psk=客厅密码123",
            BTreeMap::new(),
        ));
        let bundle = export_diagnostic_bundle(&ring, None, Some(cfg_with_zh), Some("zte,g100s-17n3"));
        assert!(bundle.contains("主光猫光功率波动"));
        assert!(!bundle.contains("HWTCDEADBEEF"));
        assert!(!bundle.contains("198.51.100.77"));
        assert!(!bundle.contains("客厅密码123"));
        assert!(bundle.contains("192.168.1.1"));
        assert!(crate::ring::parse_json(&bundle).is_ok());
        // Malformed \u with multi-byte UTF-8 must return Err, never panic
        assert!(crate::ring::parse_json("\"\\u光猫\"").is_err());
    }

    #[test]
    fn blackbox_frame_is_strictly_128_bytes_with_crc_roundtrip() {
        assert_eq!(std::mem::size_of::<FlightFrame128>(), 128);
        assert_eq!(std::mem::align_of::<FlightFrame128>(), 8);

        let mut engine = BlackboxEngine::new();
        assert_eq!(engine.ring().ram_bytes(), 128 * 1024);
        assert_eq!(
            engine.freeze().ram_bytes(),
            0,
            "FreezeWindow must lazily defer 64 KiB allocation until triggered"
        );

        let f = engine.record_raw(
            RawBlackboxInput {
                ts_sec: 1_760_000_001,
                uptime_ms: 12_345,
                config_gen: 42,
                capability_rev: 0x1703_0512,
                cpu_total_x10: Some(125),
                cpu_softirq_x10: Some(32),
                mem_avail_kb: Some(210_000),
                zram_used_kb: Some(4_096),
                conntrack: Some(ConntrackObservation {
                    complete: true,
                    total: 1000,
                    hw_offload: 0,
                    sw_offload: 950,
                }),
                zcam_used: Some(128),
                optical_rx_dbm_x100: Some(-1850),
                soc_temp_c_x10: Some(542),
                hw_rate_slots_used: Some(7),
                ..RawBlackboxInput::default()
            },
            1,
        );
        assert!(f.verify_crc());
        // Strict hw=0 honesty: 0 hardware flows out of 1000 total must be 0.0%, NEVER 95% or 100%.
        assert_eq!(f.hw_offload_pct(), Some(0.0));

        let mut raw = f.to_bytes();
        let decoded = FlightFrame128::from_bytes(&raw).expect("valid 128B decode");
        assert_eq!(decoded, f);

        // Flip one byte and assert CRC catches corruption
        raw[50] ^= 0x01;
        assert!(matches!(
            FlightFrame128::from_bytes(&raw),
            Err(BlackboxError::BadCrc { .. })
        ));
    }

    #[test]
    fn blackbox_unattended_1hz_wraps_1024_slots_with_zero_nand_writes_and_honest_freeze() {
        let mut engine = BlackboxEngine::new();
        // Run 1500 unattended ticks (active_viewers = 0) with NO conntrack scan
        for i in 0..1500u64 {
            let f = engine.record_raw(
                RawBlackboxInput {
                    ts_sec: 1_760_000_000 + i,
                    uptime_ms: i * 1000,
                    config_gen: 7,
                    capability_rev: 1,
                    cpu_total_x10: Some((i % 100) as u16),
                    mem_avail_kb: Some(190_000),
                    zcam_used: Some((i % 512) as u16),
                    tcp_ofo_total: Some(i * 10),
                    conntrack: None, // unattended ticks skip heavy conntrack scan
                    ..RawBlackboxInput::default()
                },
                0,
            );
            assert_eq!(f.sampling_tier, SAMPLING_TIER_UNATTENDED_1HZ);
            assert!(!f.has_field(VALID_CONNTRACK));
            assert_eq!(f.hw_offload_pct(), None);
        }

        assert_eq!(engine.unattended_ticks(), 1500);
        assert_eq!(engine.viewer_ticks(), 0);
        assert_eq!(engine.nand_writes(), 0);
        assert_eq!(engine.ring().len(), BLACKBOX_RING_CAPACITY);
        assert_eq!(engine.ring().overwritten_count(), 1500 - 1024);

        let chrono = engine.ring().chronological();
        assert_eq!(chrono.len(), 1024);
        assert_eq!(chrono.first().unwrap().seq, 477);
        assert_eq!(chrono.last().unwrap().seq, 1500);

        // Trigger freeze: copies 60 ALREADY-RECORDED unattended frames verbatim (no backfill!)
        let meta = engine.trigger_freeze("user_clicked_why_lagged", 60);
        assert_eq!(meta.pre_trigger_count, 60);
        assert_eq!(meta.post_trigger_count, 0);
        assert_eq!(meta.trigger_seq, 1500);
        for pre in engine.freeze().pre_trigger_frames() {
            assert_eq!(pre.sampling_tier, SAMPLING_TIER_UNATTENDED_1HZ);
            assert!(!pre.has_field(VALID_CONNTRACK));
            assert!(pre.verify_crc());
        }

        // Subsequent elevated post-trigger ticks DO NOT mutate pre-trigger frames
        for j in 0..5u64 {
            engine.record_raw(
                RawBlackboxInput {
                    ts_sec: 1_760_001_500 + j,
                    uptime_ms: (1500 + j) * 1000,
                    config_gen: 7,
                    capability_rev: 1,
                    cpu_total_x10: Some(200),
                    mem_avail_kb: Some(180_000),
                    conntrack: Some(ConntrackObservation {
                        complete: true,
                        total: 400,
                        hw_offload: 320,
                        sw_offload: 40,
                    }),
                    ..RawBlackboxInput::default()
                },
                1,
            );
        }
        assert_eq!(engine.freeze().pre_trigger_frames().len(), 60);
        assert_eq!(engine.freeze().post_trigger_frames().len(), 5);
        assert!(engine
            .freeze()
            .pre_trigger_frames()
            .iter()
            .all(|f| !f.has_field(VALID_CONNTRACK)));
        assert!(engine
            .freeze()
            .post_trigger_frames()
            .iter()
            .all(|f| f.sampling_tier == SAMPLING_TIER_POST_FREEZE && f.has_field(VALID_CONNTRACK)));

        // Binary & JSON exports round-trip cleanly with 0 NAND writes
        let bin = engine.export_binary();
        let decoded = BlackboxEngine::decode_binary_export(&bin).expect("binary export decode");
        assert_eq!(decoded.len(), 1024);
        assert_eq!(decoded.last().unwrap().seq, 1505);

        let json = engine.export_json(1500, 10);
        let parsed = crate::ring::parse_json(&json).expect("valid JSON export");
        assert!(parsed.as_obj().is_some());
        assert!(json.contains("\"nand_writes\":0"));
        assert!(json.contains("\"ram_only_invariant\":true"));
        assert_eq!(engine.nand_writes(), 0);
    }

    #[test]
    fn blackbox_delta_tracker_handles_counter_reset_without_underflow() {
        let mut engine = BlackboxEngine::new();
        let _ = engine.record_raw(
            RawBlackboxInput {
                tcp_ofo_total: Some(10_000),
                ..RawBlackboxInput::default()
            },
            0,
        );
        // Counter resets to 50 after interface/module reset
        let f2 = engine.record_raw(
            RawBlackboxInput {
                tcp_ofo_total: Some(50),
                ..RawBlackboxInput::default()
            },
            0,
        );
        assert_eq!(f2.tcp_ofo_delta, 0);
        assert_ne!(f2.counter_reset_mask & RESET_TCP_OFO, 0);
        assert_ne!(f2.anomaly_flags & ANOMALY_COUNTER_RESET, 0);
    }

    #[test]
    fn blackbox_unattended_o1_sampler_reads_mem_and_offload_summary_only() {
        let dir = make_temp_dir("bb_o1");
        fs::create_dir_all(dir.join("proc/net")).unwrap();
        fs::create_dir_all(dir.join("sys/devices/platform/19000000.ethernet")).unwrap();
        fs::write(
            dir.join("proc/meminfo"),
            "MemTotal:        405504 kB\nMemAvailable:    245760 kB\n",
        )
        .unwrap();
        fs::write(
            dir.join("sys/devices/platform/19000000.ethernet/offload_summary"),
            "version=1 generation=9 ready=1 zcam_used=312 zcam_capacity=5120 error=2\n",
        )
        .unwrap();
        fs::write(
            dir.join("proc/net/netstat"),
            "TcpExt: SyncookiesSent TCPOFOQueue\nTcpExt: 0 777\n",
        )
        .unwrap();

        let raw = sample_unattended_o1(&UnattendedPaths::from_root(&dir), 12, 99);
        assert_eq!(raw.mem_avail_kb, Some(245_760));
        assert_eq!(raw.zcam_used, Some(312));
        assert_eq!(raw.zcam_sync_err_total, Some(2));
        assert_eq!(raw.tcp_ofo_total, Some(777));
        assert!(raw.conntrack.is_none());

        let _ = fs::remove_dir_all(&dir);
    }
}
