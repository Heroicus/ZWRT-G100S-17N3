// ============================================================================
// Unit Tests
// ============================================================================

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

use zte_sys::json::JsonWriter;

use crate::domains_net::parse_uci_file;
use crate::http::{extract_json_bool, extract_json_string, extract_json_u64, HttpRequest};
use crate::snapshot::BoardCapabilities;

use super::audit::{evaluate_audit, handle_setup_audit, write_audit_mlo_fields};
use super::live_exec::{select_wifi_reload_plan, WifiReloadPlan};
use super::model::{
    apply_wifi7_status_into_current, effective_mlo_topology_on, extract_json_f64,
    extract_json_object_slice, find_uci_section_ref, is_pon_online, normalize_o_state,
    parse_offload_summary_ready, resolve_safe_fixed_channel, select_primary_wifi_ap_refs,
    AuditCurrent,
};
use super::optimize::{handle_setup_optimize, plan_wifi_optimize_ops};

fn make_temp_dir(tag: &str) -> PathBuf {
    let p = PathBuf::from(format!("/tmp/fa4_setup_wizard_{}_{}", std::process::id(), tag));
    let _ = fs::remove_dir_all(&p);
    fs::create_dir_all(&p).unwrap();
    p
}

fn write_file(root: &Path, rel: &str, content: &str) {
    let full = root.join(rel.trim_start_matches('/'));
    if let Some(parent) = full.parent() {
        fs::create_dir_all(parent).unwrap();
    }
    fs::write(full, content).unwrap();
}

fn post_req(json_body: &str) -> HttpRequest {
    HttpRequest {
        method: "POST".to_string(),
        target: "/api/system/setup/optimize".to_string(),
        path: "/api/system/setup/optimize".to_string(),
        query: String::new(),
        headers: BTreeMap::new(),
        body: json_body.as_bytes().to_vec(),
    }
}

fn setup_bottlenecked_sysroot(root: &Path) {
    write_file(
        root,
        "/etc/config/network",
        "config globals 'globals'\n\toption packet_steering '1'\n\n\
         config interface 'lan'\n\toption ipaddr '192.168.100.1'\n\toption ip6assign '60'\n\n\
         config interface 'wan'\n\toption proto 'pppoe'\n\toption username '13800138000@isp'\n",
    );
    write_file(
        root,
        "/etc/config/firewall",
        "config defaults\n\toption synflood_protect '1'\n\toption flow_offloading '0'\n\toption flow_offloading_hw '0'\n",
    );
    write_file(
        root,
        "/etc/config/wireless",
        "config wifi-device 'radio0'\n\toption band '2g'\n\toption htmode 'EHT40'\n\toption country '00'\n\toption disabled '0'\n\n\
         config wifi-device 'radio1'\n\toption band '5g'\n\toption channel '149'\n\toption htmode 'EHT80'\n\toption country '00'\n\toption disabled '0'\n\n\
         config wifi-iface 'default_radio1'\n\toption device 'radio1'\n\toption mode 'ap'\n\toption network 'lan'\n\toption ssid 'Home5G'\n",
    );
    write_file(
        root,
        "/etc/config/sqm-npu",
        "config wan 'wan'\n\toption enabled '1'\n\toption download '150000'\n\toption upload '30000'\n\toption autorate '0'\n\toption aql_mode 'auto'\n",
    );
    write_file(
        root,
        "/etc/config/dhcp",
        "config dnsmasq\n\toption cachesize '150'\n\toption rebind_protection '0'\n",
    );
    write_file(
        root,
        "/etc/config/cpufreq",
        "config cpufreq\n\toption governor 'powersave'\n\toption minfreq '500000'\n\toption maxfreq '688128'\n",
    );
    write_file(
        root,
        "/proc/sys/net/ipv4/tcp_congestion_control",
        "cubic\n",
    );
    write_file(
        root,
        "/sys/devices/platform/19000000.ethernet/offload_summary",
        "version=1 generation=4 ready=1 zcam_used=12 zcam_capacity=5120 error=0\n",
    );
}

fn setup_optimal_uci_sysroot(root: &Path) {
    write_file(
        root,
        "/etc/config/network",
        "config globals 'globals'\n\toption packet_steering '0'\n\n\
         config interface 'lan'\n\toption ipaddr '192.168.100.1'\n\toption ip6assign '60'\n\n\
         config interface 'wan'\n\toption proto 'pppoe'\n\toption username 'ftth_user@isp'\n\n\
         config interface 'wan6'\n\toption proto 'dhcpv6'\n",
    );
    write_file(
        root,
        "/etc/config/firewall",
        "config defaults\n\toption synflood_protect '1'\n\toption flow_offloading '1'\n\toption flow_offloading_hw '1'\n",
    );
    write_file(
        root,
        "/etc/config/wireless",
        "config wifi-device 'radio0'\n\toption band '2g'\n\toption country 'CN'\n\toption disabled '0'\n\n\
         config wifi-device 'radio1'\n\toption band '5g'\n\toption channel '36'\n\toption htmode 'EHT160'\n\toption country 'CN'\n\toption disabled '0'\n\n\
         config wifi-iface 'zte_mld0'\n\tlist device 'radio0'\n\tlist device 'radio1'\n\toption mode 'ap'\n\toption network 'lan'\n\toption mld 'zte-mld0'\n\toption ssid 'FerroWiFi7'\n",
    );
    write_file(
        root,
        "/etc/config/sqm-npu",
        "config wan 'wan'\n\toption enabled '1'\n\toption download '1000000'\n\toption upload '100000'\n\toption autorate '1'\n\toption aql_mode 'auto'\n",
    );
    write_file(
        root,
        "/etc/config/dhcp",
        "config dnsmasq\n\toption cachesize '2000'\n\toption rebind_protection '1'\n\tlist server '223.5.5.5'\n\tlist server '119.29.29.29'\n",
    );
    write_file(
        root,
        "/etc/config/cpufreq",
        "config cpufreq\n\toption governor 'performance'\n\toption minfreq '688128'\n\toption maxfreq '1200000'\n",
    );
    write_file(
        root,
        "/proc/sys/net/ipv4/tcp_congestion_control",
        "bbr\n",
    );
    write_file(
        root,
        "/sys/devices/platform/19000000.ethernet/offload_summary",
        "version=1 generation=4 ready=1 zcam_used=42 zcam_capacity=5120 error=0\n",
    );
}

#[test]
fn audit_empty_sysroot_has_zero_score_and_no_fake_green() {
    let dir = make_temp_dir("empty");
    let board = BoardCapabilities::g100s_17n3();
    let resp = handle_setup_audit(Some(&dir), &board);
    assert_eq!(resp.status, 200);
    let body = String::from_utf8(resp.body).unwrap();
    assert_eq!(extract_json_u64(&body, "score"), Some(0), "{body}");
    assert_eq!(extract_json_u64(&body, "optimal_count"), Some(0), "{body}");
    assert_eq!(extract_json_u64(&body, "issue_count"), Some(7), "{body}");
    assert!(body.contains("\"npu_ready\":null"), "{body}");
    assert!(body.contains("\"woe_active\":null"), "{body}");
    assert!(body.contains("\"pon_rx_dbm\":null"), "{body}");
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn audit_detects_bottlenecks_and_low_sqm_cap() {
    let dir = make_temp_dir("bottlenecks");
    setup_bottlenecked_sysroot(&dir);
    let board = BoardCapabilities::g100s_17n3();
    let resp = handle_setup_audit(Some(&dir), &board);
    assert_eq!(resp.status, 200);
    let body = String::from_utf8(resp.body).unwrap();

    let score = extract_json_u64(&body, "score").unwrap();
    assert!(score < 40, "bottlenecked config should score low, got {score}: {body}");
    assert_eq!(extract_json_u64(&body, "down_mbps"), Some(150), "{body}");
    assert_eq!(extract_json_u64(&body, "up_mbps"), Some(30), "{body}");
    assert_eq!(extract_json_u64(&body, "packet_steering"), Some(1), "{body}");
    assert!(body.contains("可能人为限速"), "must flag <300Mbps SQM cap: {body}");
    assert!(body.contains("\"id\":\"hw_nat\""), "{body}");
    assert!(body.contains("\"id\":\"packet_steering\""), "{body}");
    assert!(body.contains("\"id\":\"wifi_5g_bw\""), "{body}");
    assert!(body.contains("\"id\":\"sqm_qos\""), "{body}");
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn audit_optimal_uci_offline_honestly_withholds_uncollected_live_points() {
    let dir = make_temp_dir("optimal_offline");
    setup_optimal_uci_sysroot(&dir);
    let board = BoardCapabilities::g100s_17n3();
    let resp = handle_setup_audit(Some(&dir), &board);
    assert_eq!(resp.status, 200);
    let body = String::from_utf8(resp.body).unwrap();

    let score = extract_json_u64(&body, "score").unwrap();
    // Offline sysroot lacks live PON O5 / IPv4 / WOE / MLO-active telemetry -> never fake 100
    assert!(
        (85..=95).contains(&score),
        "expected honest offline score in 85..=95, got {score}: {body}"
    );
    assert_eq!(extract_json_u64(&body, "optimal_count"), Some(5), "{body}");
    assert_eq!(extract_json_u64(&body, "issue_count"), Some(2), "{body}");
    assert_eq!(extract_json_string(&body, "wifi_5g_htmode").as_deref(), Some("EHT160"));
    assert_eq!(extract_json_string(&body, "wifi_country").as_deref(), Some("CN"));
    assert_eq!(extract_json_bool(&body, "wifi_mlo"), Some(true));
    assert_eq!(extract_json_bool(&body, "ipv6_ready"), Some(true));
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn evaluate_audit_reaches_100_only_when_live_telemetry_is_fully_optimal() {
    let cur = AuditCurrent {
        has_network_uci: true,
        has_firewall_uci: true,
        has_wireless_uci: true,
        has_sqm_uci: true,
        has_dhcp_uci: true,
        wan_proto: "pppoe".to_string(),
        wan_username: "user@isp".to_string(),
        wan_ipv4: "100.64.1.2".to_string(),
        pon_o_state: "O5".to_string(),
        pon_rx_dbm: Some(-11.2),
        ipv6_ready: true,
        down_mbps: 1000,
        up_mbps: 100,
        sqm_enabled: true,
        sqm_autorate: false,
        aql_mode: "auto".to_string(),
        tcp_cc: "bbr".to_string(),
        flow_offloading: true,
        flow_offloading_hw: true,
        synflood_protect: true,
        npu_ready: Some(true),
        woe_active: Some(true),
        packet_steering: 0,
        steering_flows: 0,
        cpu_governor: "performance".to_string(),
        cpu_max_khz: Some(1_200_000),
        wifi_ssid: "Ferro7".to_string(),
        wifi_5g_radio: "radio1".to_string(),
        wifi_2g_radio: "radio0".to_string(),
        wifi_5g_htmode: "EHT160".to_string(),
        wifi_5g_channel: "36".to_string(),
        wifi_5g_disabled: false,
        wifi_2g_disabled: false,
        wifi_country: "CN".to_string(),
        wifi_mlo: true,
        wifi_mlo_active: Some(true),
        dns_servers: vec!["223.5.5.5".to_string()],
        dns_cachesize: 2000,
        rebind_protection: true,
        ..Default::default()
    };
    let rep = evaluate_audit(&cur);
    assert_eq!(rep.score, 100);
    assert_eq!(rep.optimal_count, 7);
    assert_eq!(rep.issue_count, 0);
}

#[test]
fn optimize_three_profiles_compute_expected_params_and_raise_score() {
    let dir = make_temp_dir("profiles");
    setup_bottlenecked_sysroot(&dir);
    let tx = dir.join("tx");
    fs::create_dir_all(&tx).unwrap();
    let board = BoardCapabilities::g100s_17n3();

    // 1. max_speed: 100% bandwidth, autorate=off, AQL=auto, keep WAN
    let r_max = handle_setup_optimize(
        &post_req(
            r#"{"profile":"max_speed","down_mbps":1000,"up_mbps":50,"wan_action":"keep","dns_preset":"cn_fast"}"#,
        ),
        Some(&dir),
        &tx,
        &board,
        "req-max",
    );
    assert_eq!(r_max.status, 200);
    let b_max = String::from_utf8(r_max.body).unwrap();
    assert_eq!(extract_json_bool(&b_max, "ok"), Some(true), "{b_max}");
    assert_eq!(extract_json_string(&b_max, "profile").as_deref(), Some("max_speed"));
    assert_eq!(extract_json_u64(&b_max, "applied_count"), Some(4), "{b_max}");
    assert_eq!(extract_json_u64(&b_max, "skipped_count"), Some(1), "{b_max}");
    assert!(b_max.contains("下行 1000 Mbps / 上行 50 Mbps"), "{b_max}");
    assert!(b_max.contains("autorate=关闭"), "{b_max}");
    assert!(b_max.contains("AQL=auto"), "{b_max}");
    assert!(b_max.contains("223.5.5.5"), "{b_max}");
    let before = extract_json_u64(&b_max, "before_score").unwrap();
    let after = extract_json_u64(&b_max, "after_score").unwrap();
    assert!(after > before + 50, "expected huge score jump {before}->{after}: {b_max}");

    // 2. gaming: 95% headroom (950/95), autorate=on, AQL=auto (adaptive gaming AQL without throttling idle 5G/MLO)
    let r_game = handle_setup_optimize(
        &post_req(
            r#"{"profile":"gaming","down_mbps":1000,"up_mbps":100,"wan_action":"keep","dns_preset":"isp"}"#,
        ),
        Some(&dir),
        &tx,
        &board,
        "req-game",
    );
    assert_eq!(r_game.status, 200);
    let b_game = String::from_utf8(r_game.body).unwrap();
    assert_eq!(extract_json_string(&b_game, "profile").as_deref(), Some("gaming"));
    assert!(b_game.contains("下行 950 Mbps / 上行 95 Mbps"), "{b_game}");
    assert!(b_game.contains("autorate=开启"), "{b_game}");
    assert!(b_game.contains("AQL=auto"), "{b_game}");
    assert!(b_game.contains("运营商原生 DNS"), "{b_game}");

    // 3. balanced: 100% bandwidth, autorate=on, AQL=auto
    let r_bal = handle_setup_optimize(
        &post_req(
            r#"{"profile":"balanced","down_mbps":500,"up_mbps":50,"wan_action":"dhcp","wifi_mlo":false}"#,
        ),
        Some(&dir),
        &tx,
        &board,
        "req-bal",
    );
    assert_eq!(r_bal.status, 200);
    let b_bal = String::from_utf8(r_bal.body).unwrap();
    assert_eq!(extract_json_string(&b_bal, "profile").as_deref(), Some("balanced"));
    assert_eq!(extract_json_u64(&b_bal, "applied_count"), Some(5), "{b_bal}");
    assert_eq!(extract_json_u64(&b_bal, "skipped_count"), Some(0), "{b_bal}");
    assert!(b_bal.contains("下行 500 Mbps / 上行 50 Mbps"), "{b_bal}");
    assert!(b_bal.contains("autorate=开启"), "{b_bal}");
    assert!(b_bal.contains("AQL=auto"), "{b_bal}");
    assert!(b_bal.contains("DHCP"), "{b_bal}");
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn optimize_never_echoes_passwords_and_rejects_malicious_inputs() {
    let dir = make_temp_dir("sec");
    setup_bottlenecked_sysroot(&dir);
    let tx = dir.join("tx");
    fs::create_dir_all(&tx).unwrap();
    let board = BoardCapabilities::g100s_17n3();

    let secret_pppoe = "SuperSecretPppoe99!";
    let secret_wifi = "MyUltraSecretWifi2026";
    let payload = format!(
        r#"{{"profile":"max_speed","wan_action":"pppoe","pppoe_user":"13900001111@gd","pppoe_pass":"{secret_pppoe}","wifi_ssid":"FerroHome7","wifi_password":"{secret_wifi}"}}"#
    );
    let ok_resp = handle_setup_optimize(&post_req(&payload), Some(&dir), &tx, &board, "req-sec");
    assert_eq!(ok_resp.status, 200);
    let ok_body = String::from_utf8(ok_resp.body).unwrap();
    assert!(!ok_body.contains(secret_pppoe), "pppoe_pass leaked: {ok_body}");
    assert!(!ok_body.contains(secret_wifi), "wifi_password leaked: {ok_body}");
    assert!(ok_body.contains("FerroHome7"), "{ok_body}");

    // Reject short wifi_password (<8) without echoing it
    let short_pw = handle_setup_optimize(
        &post_req(r#"{"wifi_password":"1234567"}"#),
        Some(&dir),
        &tx,
        &board,
        "req-short",
    );
    assert_eq!(short_pw.status, 400);
    let short_body = String::from_utf8(short_pw.body).unwrap();
    assert!(!short_body.contains("1234567"), "short password echoed: {short_body}");

    // Reject shell / quote / semicolon / backtick / newline injection payloads
    let bad_payloads = [
        r#"{"wifi_ssid":"Home;rm -rf /"}"#,
        r#"{"wifi_ssid":"Home`id`"}"#,
        r#"{"wifi_ssid":"Home'test"}"#,
        r#"{"wifi_password":"validpass;reboot"}"#,
        r#"{"wan_action":"pppoe","pppoe_user":"user\nfake","pppoe_pass":"pass1234"}"#,
        r#"{"wan_action":"pppoe","pppoe_user":"user","pppoe_pass":"bad$pass"}"#,
        r#"{"profile":"unknown_mode"}"#,
        r#"{"wan_action":"bridge"}"#,
        r#"{"dns_preset":"custom;evil"}"#,
        r#"{"down_mbps":-500}"#,
        r#"{"down_mbps":5}"#,
    ];
    for bad in bad_payloads {
        let r = handle_setup_optimize(&post_req(bad), Some(&dir), &tx, &board, "req-inj");
        assert_eq!(r.status, 400, "expected 400 for payload: {bad}");
        let b = String::from_utf8(r.body).unwrap();
        assert!(!b.contains("validpass;reboot"), "bad password echoed: {b}");
        assert!(!b.contains("bad$pass"), "bad password echoed: {b}");
    }

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn optimize_empty_body_defaults_safely_and_helpers_parse_nested_json_and_uci_refs() {
    // 1. Empty JSON body uses safe lazy defaults (keeps WAN, optimizes offload/QoS/WiFi/DNS)
    let dir = make_temp_dir("defaults");
    setup_bottlenecked_sysroot(&dir);
    let tx = dir.join("tx");
    fs::create_dir_all(&tx).unwrap();
    let board = BoardCapabilities::g100s_17n3();
    let resp = handle_setup_optimize(&post_req("{}"), Some(&dir), &tx, &board, "req-def");
    assert_eq!(resp.status, 200);
    let body = String::from_utf8(resp.body).unwrap();
    assert_eq!(extract_json_bool(&body, "ok"), Some(true), "{body}");
    assert_eq!(extract_json_string(&body, "profile").as_deref(), Some("max_speed"));
    assert_eq!(extract_json_u64(&body, "applied_count"), Some(4), "{body}");
    assert_eq!(extract_json_u64(&body, "skipped_count"), Some(1), "{body}");
    // Existing down=150 (<300) is raised to 1000; existing valid up=30 (>=20) is preserved.
    assert!(body.contains("下行 1000 Mbps / 上行 30 Mbps"), "{body}");

    // On an empty sysroot, omitted bandwidth falls back to 1000 / 50 Mbps.
    let empty_dir = make_temp_dir("defaults_empty");
    let empty_resp =
        handle_setup_optimize(&post_req("{}"), Some(&empty_dir), &tx, &board, "req-def2");
    assert_eq!(empty_resp.status, 200);
    let empty_body = String::from_utf8(empty_resp.body).unwrap();
    assert!(empty_body.contains("下行 1000 Mbps / 上行 50 Mbps"), "{empty_body}");
    let _ = fs::remove_dir_all(&empty_dir);

    // 2. Nested JSON sub-object extraction isolates sibling keys accurately
    let sample = r#"{"wifi":{"woe_enabled":true,"ready":false},"offload":{"ready":true,"tcp_cc":"bbr"},"pon":{"state":"O5 (Operation)","rx_dbm":-9.12}}"#;
    let offload = extract_json_object_slice(sample, "offload").unwrap();
    assert_eq!(extract_json_bool(offload, "ready"), Some(true));
    let wifi = extract_json_object_slice(sample, "wifi").unwrap();
    assert_eq!(extract_json_bool(wifi, "woe_enabled"), Some(true));
    let pon = extract_json_object_slice(sample, "pon").unwrap();
    assert_eq!(normalize_o_state(&extract_json_string(pon, "state").unwrap()), "O5");
    assert!((extract_json_f64(pon, "rx_dbm").unwrap() - (-9.12)).abs() < 0.001);

    // 3. Canonical UCI section refs compute 0-based anonymous indices per stype
    let fw_path = dir.join("etc/config/fw_multi");
    fs::create_dir_all(fw_path.parent().unwrap()).unwrap();
    fs::write(
        &fw_path,
        "config rule\n\toption name 'r0'\nconfig defaults\n\toption flow_offloading '1'\nconfig zone 'wan'\n\toption name 'wan'\n",
    )
    .unwrap();
    let secs = parse_uci_file(&fw_path);
    assert_eq!(
        find_uci_section_ref(&secs, "firewall", "defaults", |_| true).as_deref(),
        Some("firewall.@defaults[0]")
    );
    assert_eq!(
        find_uci_section_ref(&secs, "firewall", "zone", |s| s.name == "wan").as_deref(),
        Some("firewall.wan")
    );

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn setup_completed_marker_tracks_optimize_and_dismiss() {
    let board = BoardCapabilities::g100s_17n3();

    // 1. Dismiss flow: starts false -> dismiss writes /etc/ferro-setup.done -> audit flips true
    let dir_dismiss = make_temp_dir("dismiss_flow");
    setup_bottlenecked_sysroot(&dir_dismiss);
    let tx_dismiss = dir_dismiss.join("tx");
    fs::create_dir_all(&tx_dismiss).unwrap();

    let audit_before = handle_setup_audit(Some(&dir_dismiss), &board);
    let body_before = String::from_utf8(audit_before.body).unwrap();
    assert_eq!(extract_json_bool(&body_before, "setup_completed"), Some(false), "{body_before}");
    assert!(!dir_dismiss.join("etc/ferro-setup.done").exists());

    let dismiss_resp = handle_setup_optimize(
        &post_req(r#"{"action":"dismiss"}"#),
        Some(&dir_dismiss),
        &tx_dismiss,
        &board,
        "req-dismiss",
    );
    assert_eq!(dismiss_resp.status, 200);
    let dismiss_body = String::from_utf8(dismiss_resp.body).unwrap();
    assert_eq!(extract_json_bool(&dismiss_body, "ok"), Some(true), "{dismiss_body}");
    assert_eq!(extract_json_bool(&dismiss_body, "setup_completed"), Some(true), "{dismiss_body}");
    assert!(dir_dismiss.join("etc/ferro-setup.done").is_file());

    let audit_after_dismiss = handle_setup_audit(Some(&dir_dismiss), &board);
    let body_after_dismiss = String::from_utf8(audit_after_dismiss.body).unwrap();
    assert_eq!(
        extract_json_bool(&body_after_dismiss, "setup_completed"),
        Some(true),
        "{body_after_dismiss}"
    );
    let _ = fs::remove_dir_all(&dir_dismiss);

    // 2. Full optimize flow: starts false -> successful optimize persists marker -> audit flips true
    let dir_opt = make_temp_dir("opt_done_flow");
    setup_bottlenecked_sysroot(&dir_opt);
    let tx_opt = dir_opt.join("tx");
    fs::create_dir_all(&tx_opt).unwrap();

    let audit_pre = handle_setup_audit(Some(&dir_opt), &board);
    let body_pre = String::from_utf8(audit_pre.body).unwrap();
    assert_eq!(extract_json_bool(&body_pre, "setup_completed"), Some(false), "{body_pre}");

    let opt_resp = handle_setup_optimize(
        &post_req(r#"{"profile":"max_speed","down_mbps":1000,"up_mbps":50}"#),
        Some(&dir_opt),
        &tx_opt,
        &board,
        "req-opt-done",
    );
    assert_eq!(opt_resp.status, 200);
    let opt_body = String::from_utf8(opt_resp.body).unwrap();
    assert_eq!(extract_json_bool(&opt_body, "ok"), Some(true), "{opt_body}");
    assert_eq!(extract_json_bool(&opt_body, "setup_completed"), Some(true), "{opt_body}");
    assert!(dir_opt.join("etc/ferro-setup.done").is_file());

    let audit_post = handle_setup_audit(Some(&dir_opt), &board);
    let body_post = String::from_utf8(audit_post.body).unwrap();
    assert_eq!(extract_json_bool(&body_post, "setup_completed"), Some(true), "{body_post}");

    // 3. Unknown / injected action must be rejected without writing marker
    let dir_bad = make_temp_dir("bad_action");
    let bad_resp = handle_setup_optimize(
        &post_req(r#"{"action":"dismiss;rm -rf /"}"#),
        Some(&dir_bad),
        &tx_opt,
        &board,
        "req-bad-act",
    );
    assert_eq!(bad_resp.status, 400);
    assert!(!dir_bad.join("etc/ferro-setup.done").exists());

    let _ = fs::remove_dir_all(&dir_opt);
    let _ = fs::remove_dir_all(&dir_bad);
}

#[test]
fn wifi_reload_plan_uses_full_dual_band_restart_never_partial_reload() {
    // Single-radio UCI change with MLO already enabled -> full dual-band down/up (protects 2.4G link0)
    assert_eq!(
        select_wifi_reload_plan(true, true, Some(true), true, true),
        WifiReloadPlan::FullDualBandRestart
    );
    // Degraded MLO (configured but inactive) -> full dual-band restart heals both links
    assert_eq!(
        select_wifi_reload_plan(true, true, Some(false), true, false),
        WifiReloadPlan::FullDualBandRestart
    );
    // Toggling MLO on/off with zte-wifi7 present -> delegate atomic merge/split to zte-wifi7
    assert_eq!(
        select_wifi_reload_plan(true, false, None, true, true),
        WifiReloadPlan::ToggleMlo(true)
    );
    assert_eq!(
        select_wifi_reload_plan(true, true, Some(true), false, false),
        WifiReloadPlan::ToggleMlo(false)
    );
    // Fallback without zte-wifi7 binary -> full dual-band restart when UCI changed
    assert_eq!(
        select_wifi_reload_plan(false, false, None, true, true),
        WifiReloadPlan::FullDualBandRestart
    );
    // Healthy MLO + zero UCI change -> no unnecessary wireless bounce
    assert_eq!(
        select_wifi_reload_plan(true, true, Some(true), true, false),
        WifiReloadPlan::None
    );
}

#[test]
fn issue27_epon_online_and_mlo_80211r_conflict_are_honestly_diagnosed() {
    // 1. 10G-EPON symmetric with EPON_LINK_UP MUST score optimal (NOT critical non-O5!)
    let mut cur = AuditCurrent {
        has_network_uci: true,
        has_firewall_uci: true,
        has_wireless_uci: true,
        has_sqm_uci: true,
        has_dhcp_uci: true,
        wan_proto: "pppoe".to_string(),
        wan_ipv4: "100.64.1.2".to_string(),
        pon_mode: "10gepon_sym".to_string(),
        pon_o_state: "EPON_LINK_UP".to_string(),
        pon_auth_status: "authenticated".to_string(),
        pon_service_ready: Some(true),
        pon_rx_dbm: Some(-18.5),
        ipv6_ready: true,
        down_mbps: 1000,
        up_mbps: 100,
        sqm_enabled: true,
        aql_mode: "auto".to_string(),
        tcp_cc: "bbr".to_string(),
        flow_offloading: true,
        flow_offloading_hw: true,
        synflood_protect: true,
        npu_ready: Some(true),
        woe_active: Some(true),
        packet_steering: 0,
        steering_flows: 0,
        cpu_governor: "performance".to_string(),
        cpu_max_khz: Some(1_200_000),
        wifi_ssid: "Ferro-7".to_string(),
        wifi_5g_radio: "radio1".to_string(),
        wifi_2g_radio: "radio0".to_string(),
        wifi_5g_htmode: "EHT160".to_string(),
        wifi_5g_channel: "36".to_string(),
        wifi_country: "CN".to_string(),
        wifi_mlo: false,
        wifi_mlo_active: Some(false),
        wifi_mlo_supported: Some(false),
        wifi_mlo_reason: "原热点启用了 802.11r，当前 MLO 无法保留快速漫游".to_string(),
        dns_servers: vec!["223.5.5.5".to_string()],
        dns_cachesize: 2000,
        rebind_protection: true,
        ..Default::default()
    };
    let report = evaluate_audit(&cur);
    let wan_chk = report.checks.iter().find(|c| c.id == "wan_pon").unwrap();
    assert_eq!(wan_chk.status, "optimal", "EPON_LINK_UP must be optimal: {wan_chk:?}");
    assert!(wan_chk.current.contains("EPON_LINK_UP"));

    // 2. MLO unsupported (802.11r conflict) MUST propagate reason verbatim and set auto_fixable=false!
    let mlo_chk = report.checks.iter().find(|c| c.id == "wifi_mlo_woe").unwrap();
    assert_eq!(mlo_chk.status, "warn");
    assert!(!mlo_chk.auto_fixable, "unsupported MLO must NOT be auto_fixable");
    assert!(
        mlo_chk.current.contains("802.11r"),
        "mlo reason must be surfaced verbatim: {}",
        mlo_chk.current
    );

    // 3. EPON online solely via auth_status="authenticated" or service_ready=true also passes
    cur.pon_o_state.clear();
    assert!(is_pon_online(&cur));
    cur.pon_auth_status.clear();
    assert!(is_pon_online(&cur));
    cur.pon_service_ready = Some(false);
    assert!(!is_pon_online(&cur));
}

#[test]
fn v405_four_hardware_alignment_fixes_audit_and_optimize() {
    let board = BoardCapabilities::g100s_17n3();

    // --- Fix ①: Dual-core HW IRQ isolation (`packet_steering=0`) is optimal (15 pts),
    //            manual software RPS (`packet_steering>=1`) is warn (11 pts), never critical!
    let base_opt = AuditCurrent {
        has_network_uci: true,
        has_firewall_uci: true,
        has_wireless_uci: true,
        has_sqm_uci: true,
        has_dhcp_uci: true,
        wan_proto: "pppoe".to_string(),
        wan_ipv4: "100.64.1.2".to_string(),
        pon_o_state: "O5".to_string(),
        pon_rx_dbm: Some(-12.0),
        ipv6_ready: true,
        down_mbps: 1000,
        up_mbps: 100,
        sqm_enabled: true,
        aql_mode: "auto".to_string(),
        tcp_cc: "bbr".to_string(),
        flow_offloading: true,
        flow_offloading_hw: true,
        synflood_protect: true,
        npu_ready: Some(true),
        woe_active: Some(true),
        packet_steering: 0,
        cpu_governor: "performance".to_string(),
        cpu_max_khz: Some(1_200_000),
        wifi_ssid: "Ferro7".to_string(),
        wifi_5g_htmode: "EHT160".to_string(),
        wifi_country: "HK".to_string(),
        wifi_mlo: true,
        wifi_mlo_active: Some(true),
        dns_cachesize: 2000,
        rebind_protection: true,
        ..Default::default()
    };
    let rep0 = evaluate_audit(&base_opt);
    assert_eq!(rep0.score, 100, "all 4 fixes optimal must reach 100: {rep0:?}");
    let ps0 = rep0.checks.iter().find(|c| c.id == "packet_steering").unwrap();
    assert_eq!(ps0.status, "optimal");
    assert_eq!(ps0.points, 15);
    assert_eq!(ps0.title, "双核硬件中断隔离与 CPU 调度");
    assert!(ps0.current.contains("packet_steering=0"));

    let mut rps_on = base_opt.clone();
    rps_on.packet_steering = 1;
    let rep_rps = evaluate_audit(&rps_on);
    let ps1 = rep_rps.checks.iter().find(|c| c.id == "packet_steering").unwrap();
    assert_eq!(ps1.status, "warn");
    assert_eq!(ps1.points, 11);

    let mut cpu_slow = base_opt.clone();
    cpu_slow.cpu_governor = "powersave".to_string();
    cpu_slow.cpu_max_khz = Some(688_128);
    let rep_slow = evaluate_audit(&cpu_slow);
    let ps_slow = rep_slow.checks.iter().find(|c| c.id == "packet_steering").unwrap();
    assert_eq!(ps_slow.status, "warn");
    assert_eq!(ps_slow.points, 8);

    // --- Fix ②: DNS cache >= 1500 (2000) + ipsec-gw split DNS is optimal (10 pts),
    //            and optimize uses 2000 & protects ipsec-gw split DNS from being overwritten!
    let dir = make_temp_dir("v405_ipsec_hk");
    setup_optimal_uci_sysroot(&dir);
    write_file(
        &dir,
        "/etc/config/wireless",
        "config wifi-device 'radio0'\n\toption band '2g'\n\toption country 'HK'\n\toption disabled '0'\n\n\
         config wifi-device 'radio1'\n\toption band '5g'\n\toption channel '36'\n\toption htmode 'EHT160'\n\toption country 'HK'\n\toption disabled '0'\n\n\
         config wifi-iface 'zte_mld0'\n\tlist device 'radio0'\n\tlist device 'radio1'\n\toption mode 'ap'\n\toption network 'lan'\n\toption mld 'zte-mld0'\n\toption ssid 'FerroHK'\n",
    );
    write_file(
        &dir,
        "/etc/config/dhcp",
        "config dnsmasq\n\toption cachesize '2000'\n\toption rebind_protection '0'\n\toption confdir '/etc/ipsec-gw/dnsmasq.d'\n",
    );
    write_file(&dir, "/etc/ipsec-gw/enabled", "1\n");
    let tx = dir.join("tx");
    fs::create_dir_all(&tx).unwrap();

    let audit_resp = handle_setup_audit(Some(&dir), &board);
    let audit_body = String::from_utf8(audit_resp.body).unwrap();
    assert_eq!(extract_json_bool(&audit_body, "ipsec_gw_dns_active"), Some(true), "{audit_body}");
    assert!(audit_body.contains("已启用分流 DNS + 精简省内存缓存"), "{audit_body}");
    assert!(audit_body.contains("高功率地区码 HK"), "{audit_body}");

    // Optimize with `dns_preset: "cn_fast"` must NOT overwrite ipsec-gw DNS and must preserve HK & packet_steering=0
    let opt_resp = handle_setup_optimize(
        &post_req(r#"{"profile":"max_speed","dns_preset":"cn_fast"}"#),
        Some(&dir),
        &tx,
        &board,
        "req-v405",
    );
    assert_eq!(opt_resp.status, 200);
    let opt_body = String::from_utf8(opt_resp.body).unwrap();
    assert!(opt_body.contains("packet_steering=0"), "must never revert to RPS=1: {opt_body}");
    assert!(!opt_body.contains("packet_steering=1"), "must never mention RPS=1: {opt_body}");
    assert!(opt_body.contains("2000 条"), "must set 2000 cachesize: {opt_body}");
    assert!(!opt_body.contains("8000"), "must not regress to 8000 cachesize: {opt_body}");
    assert!(opt_body.contains("保留原分流上游不覆盖"), "must protect ipsec-gw DNS: {opt_body}");
    assert!(opt_body.contains("保留高功率地区码 HK"), "must preserve HK country code: {opt_body}");

    // --- Fix ③: All high-power country codes (CN/HK/US/AU/SG/TW) score optimal; 00/empty scores warn
    for cc in ["CN", "HK", "US", "AU", "SG", "TW"] {
        let mut c = base_opt.clone();
        c.wifi_country = cc.to_string();
        let w_chk = evaluate_audit(&c)
            .checks
            .into_iter()
            .find(|x| x.id == "wifi_5g_bw")
            .unwrap();
        assert_eq!(w_chk.status, "optimal", "{cc} must be optimal");
        assert_eq!(w_chk.points, 15, "{cc} must get 15 pts");
    }
    let mut cc_00 = base_opt.clone();
    cc_00.wifi_country = "00".to_string();
    let w_00 = evaluate_audit(&cc_00)
        .checks
        .into_iter()
        .find(|x| x.id == "wifi_5g_bw")
        .unwrap();
    assert_eq!(w_00.status, "warn");
    assert_eq!(w_00.points, 10);

    // --- Fix ④: Pure-router mode (`pon.main.enabled='0'` + physical WAN `lan1`) scores optimal!
    let mut pure_router = base_opt.clone();
    pure_router.pon_disabled = true;
    pure_router.pon_o_state = "O1".to_string(); // even stale/unregistered PON state must be ignored
    pure_router.pon_rx_dbm = None;
    pure_router.wan_proto = "dhcp".to_string();
    pure_router.wan_device = "lan1".to_string();
    pure_router.wan_ipv4 = "192.168.1.50".to_string();
    let rep_pr = evaluate_audit(&pure_router);
    assert_eq!(rep_pr.score, 100, "pure-router mode with live WAN IPv4 must score 100: {rep_pr:?}");
    let wan_pr = rep_pr.checks.iter().find(|c| c.id == "wan_pon").unwrap();
    assert_eq!(wan_pr.status, "optimal");
    assert_eq!(wan_pr.points, 10);
    assert!(wan_pr.current.contains("纯路由模式：物理 WAN 已联网"), "{}", wan_pr.current);
    assert!(wan_pr.current.contains("lan1"), "{}", wan_pr.current);

    // Sysroot parse check for `pon.main.enabled='0'` + `network.wan.device='lan1'`
    write_file(&dir, "/etc/config/pon", "config pon 'main'\n\toption enabled '0'\n");
    write_file(
        &dir,
        "/etc/config/network",
        "config globals 'globals'\n\toption packet_steering '0'\n\n\
         config interface 'lan'\n\toption ipaddr '192.168.10.1'\n\toption ip6assign '60'\n\n\
         config interface 'wan'\n\toption proto 'static'\n\toption device 'lan1'\n\toption ipaddr '192.168.1.50'\n",
    );
    let pr_resp = handle_setup_audit(Some(&dir), &board);
    let pr_body = String::from_utf8(pr_resp.body).unwrap();
    assert_eq!(extract_json_bool(&pr_body, "pon_disabled"), Some(true), "{pr_body}");
    assert_eq!(extract_json_string(&pr_body, "wan_device").as_deref(), Some("lan1"), "{pr_body}");
    assert!(pr_body.contains("纯路由模式：物理 WAN 已联网"), "{pr_body}");

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn v420_p0_auto_channel_primary_wifi_scope_and_soc_offload_dual_path() {
    let board = BoardCapabilities::g100s_17n3();

    // 1. MT7993 channel="auto" resolution: NEVER skip auto/0/empty!
    assert_eq!(resolve_safe_fixed_channel("2g", "EHT40", "auto"), Some("6"));
    assert_eq!(resolve_safe_fixed_channel("2g", "EHT40", "0"), Some("6"));
    assert_eq!(resolve_safe_fixed_channel("2g", "EHT40", ""), Some("6"));
    assert_eq!(resolve_safe_fixed_channel("2g", "EHT40", "11"), None);
    assert_eq!(resolve_safe_fixed_channel("5g", "EHT160", "auto"), Some("36"));
    assert_eq!(resolve_safe_fixed_channel("5g", "EHT160", "0"), Some("36"));
    assert_eq!(resolve_safe_fixed_channel("5g", "EHT160", ""), Some("36"));
    assert_eq!(resolve_safe_fixed_channel("5g", "EHT160", "149"), Some("36"));
    assert_eq!(resolve_safe_fixed_channel("5g", "EHT160", "36"), None);
    assert_eq!(resolve_safe_fixed_channel("5g", "EHT80", "auto"), Some("149"));
    assert_eq!(resolve_safe_fixed_channel("5g", "EHT80", "0"), Some("149"));
    assert_eq!(resolve_safe_fixed_channel("5g", "EHT80", "149"), None);

    // Audit warns on `channel='auto'` and optimize resolves it to safe fixed channels.
    let dir = make_temp_dir("v420_p0");
    setup_optimal_uci_sysroot(&dir);
    write_file(
        &dir,
        "/etc/config/wireless",
        "config wifi-device 'radio0'\n\toption band '2g'\n\toption channel 'auto'\n\toption country 'CN'\n\toption disabled '0'\n\n\
         config wifi-device 'radio1'\n\toption band '5g'\n\toption channel 'auto'\n\toption htmode 'EHT160'\n\toption country 'CN'\n\toption disabled '0'\n\n\
         config wifi-iface 'zte_wifi7_mlo'\n\toption zte_owner 'zte-wifi7-v2'\n\toption ifname 'zte-mld0'\n\tlist device 'radio0'\n\tlist device 'radio1'\n\toption mode 'ap'\n\toption network 'lan'\n\toption mlo '1'\n\toption ssid 'MainWiFi'\n\toption encryption 'sae'\n\n\
         config wifi-iface 'iot_2g'\n\toption device 'radio0'\n\toption mode 'ap'\n\toption network 'lan'\n\toption ssid 'Home-IoT'\n\toption encryption 'psk2'\n\n\
         config wifi-iface 'office_5g'\n\toption device 'radio1'\n\toption mode 'ap'\n\toption network 'lan'\n\toption ssid 'Home-Office'\n\toption encryption 'psk2'\n\n\
         config wifi-iface 'guest_ap'\n\toption device 'radio1'\n\toption mode 'ap'\n\toption network 'lan'\n\toption isolate '1'\n\toption ssid 'Home-Guest'\n",
    );
    let audit_auto = handle_setup_audit(Some(&dir), &board);
    let auto_body = String::from_utf8(audit_auto.body).unwrap();
    assert!(auto_body.contains("channel") || auto_body.contains("auto"), "{auto_body}");
    assert!(auto_body.contains("建议固定为非 DFS 安全信道"), "{auto_body}");

    let tx = dir.join("tx");
    fs::create_dir_all(&tx).unwrap();
    let opt_auto = handle_setup_optimize(
        &post_req(r#"{"profile":"max_speed","wifi_optimize":true}"#),
        Some(&dir),
        &tx,
        &board,
        "req-auto",
    );
    assert_eq!(opt_auto.status, 200);
    let opt_body = String::from_utf8(opt_auto.body).unwrap();
    assert!(opt_body.contains("5GHz 信道已固定为安全非 DFS 信道 36"), "{opt_body}");
    assert!(opt_body.contains("2.4GHz 信道已固定为安全信道 6"), "{opt_body}");

    // 2. Primary Wi-Fi edit scope: MLO selects ONLY the single MLO AP (never IoT/Office/Guest!).
    let mlo_uci = parse_uci_file(&dir.join("etc/config/wireless"));
    let mlo_targets = select_primary_wifi_ap_refs(&mlo_uci, "radio1", "radio0").unwrap();
    assert_eq!(mlo_targets.len(), 1, "MLO must target only the MLO AP: {mlo_targets:?}");
    assert_eq!(mlo_targets[0].0, "wireless.zte_wifi7_mlo");

    // Non-MLO with separate 2.4G IoT SSID and unisolated Office SSID on LAN:
    // ONLY `default_radio1` ("Home") is modified — Home-IoT and Home-Office stay untouched!
    write_file(
        &dir,
        "/etc/config/wireless_nonmlo",
        "config wifi-iface 'default_radio0'\n\toption device 'radio0'\n\toption mode 'ap'\n\toption network 'lan'\n\toption ssid 'Home-IoT'\n\toption encryption 'psk2'\n\n\
         config wifi-iface 'default_radio1'\n\toption device 'radio1'\n\toption mode 'ap'\n\toption network 'lan'\n\toption ssid 'Home'\n\toption encryption 'sae-mixed'\n\n\
         config wifi-iface 'office_5g'\n\toption device 'radio1'\n\toption mode 'ap'\n\toption network 'lan'\n\toption ssid 'Home-Office'\n\toption encryption 'psk2'\n",
    );
    let nonmlo_uci = parse_uci_file(&dir.join("etc/config/wireless_nonmlo"));
    let nonmlo_targets = select_primary_wifi_ap_refs(&nonmlo_uci, "radio1", "radio0").unwrap();
    assert_eq!(
        nonmlo_targets.len(),
        1,
        "separate 2.4G IoT & Office SSIDs must NOT be overwritten: {nonmlo_targets:?}"
    );
    assert_eq!(nonmlo_targets[0].0, "wireless.default_radio1");

    // Non-MLO unified dual-band primary SSID ("Home" on both default_radio0 & default_radio1)
    // plus extra unisolated LAN AP ("Home-Office"): updates ONLY default_radio1 & default_radio0!
    write_file(
        &dir,
        "/etc/config/wireless_dual",
        "config wifi-iface 'default_radio0'\n\toption device 'radio0'\n\toption mode 'ap'\n\toption network 'lan'\n\toption ssid 'Home'\n\toption encryption 'sae-mixed'\n\n\
         config wifi-iface 'default_radio1'\n\toption device 'radio1'\n\toption mode 'ap'\n\toption network 'lan'\n\toption ssid 'Home'\n\toption encryption 'sae-mixed'\n\n\
         config wifi-iface 'office_5g'\n\toption device 'radio1'\n\toption mode 'ap'\n\toption network 'lan'\n\toption ssid 'Home-Office'\n\toption encryption 'psk2'\n",
    );
    let dual_uci = parse_uci_file(&dir.join("etc/config/wireless_dual"));
    let dual_targets = select_primary_wifi_ap_refs(&dual_uci, "radio1", "radio0").unwrap();
    let dual_refs: Vec<&str> = dual_targets.iter().map(|(r, _)| r.as_str()).collect();
    assert_eq!(dual_refs, vec!["wireless.default_radio1", "wireless.default_radio0"]);

    // Only guest/isolated AP present -> NEVER fall back to overwriting it!
    write_file(
        &dir,
        "/etc/config/wireless_guest_only",
        "config wifi-iface 'guest_ap'\n\toption device 'radio1'\n\toption mode 'ap'\n\toption network 'lan'\n\toption isolate '1'\n\toption ssid 'Guest'\n",
    );
    let guest_uci = parse_uci_file(&dir.join("etc/config/wireless_guest_only"));
    assert!(select_primary_wifi_ap_refs(&guest_uci, "radio1", "radio0").unwrap().is_empty());

    // 3. `offload_summary` dual-path probe: `/soc/` primary + legacy fallback.
    let soc_dir = make_temp_dir("v420_soc_only");
    write_file(
        &soc_dir,
        "/sys/devices/platform/soc/19000000.ethernet/offload_summary",
        "version=1 generation=9 ready=1 zcam_used=88 zcam_capacity=5120\n",
    );
    assert_eq!(parse_offload_summary_ready(Some(&soc_dir)), Some(true));

    let legacy_dir = make_temp_dir("v420_legacy_only");
    write_file(
        &legacy_dir,
        "/sys/devices/platform/19000000.ethernet/offload_summary",
        "version=1 generation=9 ready=1 zcam_used=12 zcam_capacity=5120\n",
    );
    assert_eq!(parse_offload_summary_ready(Some(&legacy_dir)), Some(true));

    // `/soc/` takes precedence over legacy path if both exist.
    write_file(
        &legacy_dir,
        "/sys/devices/platform/soc/19000000.ethernet/offload_summary",
        "version=1 generation=10 ready=0 zcam_used=0 zcam_capacity=5120\n",
    );
    assert_eq!(parse_offload_summary_ready(Some(&legacy_dir)), Some(false));

    let _ = fs::remove_dir_all(&dir);
    let _ = fs::remove_dir_all(&soc_dir);
    let _ = fs::remove_dir_all(&legacy_dir);
}

#[test]
fn issue36_setup_wizard_mlo_matches_engine_for_disabled_11r_and_multi_ap() {
    let board = BoardCapabilities::g100s_17n3();
    let dir = make_temp_dir("issue36_wizard_mlo");
    setup_optimal_uci_sysroot(&dir);

    // 1. Disabled default_radio0/1 with ieee80211r='1' MUST NOT trigger false MLO 11r conflict
    //    when active zmesh_ap_radio0/1 pair has ieee80211r='0'.
    write_file(
        &dir,
        "/etc/config/wireless",
        "config wifi-device 'radio0'\n\toption band '2g'\n\toption channel '6'\n\toption htmode 'EHT40'\n\toption country 'CN'\n\toption disabled '0'\n\n\
         config wifi-device 'radio1'\n\toption band '5g'\n\toption channel '36'\n\toption htmode 'EHT160'\n\toption country 'CN'\n\toption disabled '0'\n\n\
         config wifi-iface 'default_radio0'\n\toption device 'radio0'\n\toption mode 'ap'\n\toption network 'lan'\n\toption ssid 'Legacy2G'\n\toption ieee80211r '1'\n\toption disabled '1'\n\n\
         config wifi-iface 'default_radio1'\n\toption device 'radio1'\n\toption mode 'ap'\n\toption network 'lan'\n\toption ssid 'Legacy5G'\n\toption ieee80211r '1'\n\toption disabled '1'\n\n\
         config wifi-iface 'zmesh_ap_radio0'\n\toption device 'radio0'\n\toption mode 'ap'\n\toption network 'lan'\n\toption ssid 'FerroHome'\n\toption ieee80211r '0'\n\toption disabled '0'\n\n\
         config wifi-iface 'zmesh_ap_radio1'\n\toption device 'radio1'\n\toption mode 'ap'\n\toption network 'lan'\n\toption ssid 'FerroHome'\n\toption ieee80211r '0'\n\toption disabled '0'\n",
    );
    let resp_ok = handle_setup_audit(Some(&dir), &board);
    let body_ok = String::from_utf8(resp_ok.body).unwrap();
    assert_ne!(
        extract_json_bool(&body_ok, "wifi_mlo_supported"),
        Some(false),
        "disabled default_radio0/1 with 11r=1 must not mark MLO unsupported: {body_ok}"
    );
    assert_eq!(
        extract_json_string(&body_ok, "wifi_mlo_reason").as_deref(),
        Some(""),
        "must not emit stale 11r reason: {body_ok}"
    );

    // 2. Sunny's 6-section config (zmesh_ap_radio0/1 with 11r='1' + zmesh_ext1_radio0/1 enabled)
    //    MUST report multi-AP blocker matching engine.rs, NOT misleading 802.11r reason!
    write_file(
        &dir,
        "/etc/config/wireless",
        "config wifi-device 'radio0'\n\toption band '2g'\n\toption channel '6'\n\toption htmode 'EHT40'\n\toption country 'CN'\n\toption disabled '0'\n\n\
         config wifi-device 'radio1'\n\toption band '5g'\n\toption channel '36'\n\toption htmode 'EHT160'\n\toption country 'CN'\n\toption disabled '0'\n\n\
         config wifi-iface 'default_radio0'\n\toption device 'radio0'\n\toption mode 'ap'\n\toption network 'lan'\n\toption ssid 'Legacy2G'\n\toption ieee80211r '1'\n\toption disabled '1'\n\n\
         config wifi-iface 'default_radio1'\n\toption device 'radio1'\n\toption mode 'ap'\n\toption network 'lan'\n\toption ssid 'Legacy5G'\n\toption ieee80211r '1'\n\toption disabled '1'\n\n\
         config wifi-iface 'zmesh_ap_radio0'\n\toption device 'radio0'\n\toption mode 'ap'\n\toption network 'lan'\n\toption ssid 'FerroHome'\n\toption ieee80211r '1'\n\toption disabled '0'\n\n\
         config wifi-iface 'zmesh_ext1_radio0'\n\toption device 'radio0'\n\toption mode 'ap'\n\toption network 'lan'\n\toption ssid 'FerroIoT'\n\toption disabled '0'\n\n\
         config wifi-iface 'zmesh_ap_radio1'\n\toption device 'radio1'\n\toption mode 'ap'\n\toption network 'lan'\n\toption ssid 'FerroHome'\n\toption ieee80211r '1'\n\toption disabled '0'\n\n\
         config wifi-iface 'zmesh_ext1_radio1'\n\toption device 'radio1'\n\toption mode 'ap'\n\toption network 'lan'\n\toption ssid 'FerroIoT5G'\n\toption disabled '0'\n",
    );
    let resp_multi = handle_setup_audit(Some(&dir), &board);
    let body_multi = String::from_utf8(resp_multi.body).unwrap();
    assert_eq!(
        extract_json_bool(&body_multi, "wifi_mlo_supported"),
        Some(false),
        "{body_multi}"
    );
    assert_eq!(
        extract_json_string(&body_multi, "wifi_mlo_reason").as_deref(),
        Some("2.4 GHz 有多个运行热点，无法安全合并"),
        "{body_multi}"
    );

    // 3. Single active AP per band with ieee80211r='1' on zmesh_ap_radio0 reports 802.11r conflict.
    write_file(
        &dir,
        "/etc/config/wireless",
        "config wifi-device 'radio0'\n\toption band '2g'\n\toption channel '6'\n\toption htmode 'EHT40'\n\toption country 'CN'\n\toption disabled '0'\n\n\
         config wifi-device 'radio1'\n\toption band '5g'\n\toption channel '36'\n\toption htmode 'EHT160'\n\toption country 'CN'\n\toption disabled '0'\n\n\
         config wifi-iface 'zmesh_ap_radio0'\n\toption device 'radio0'\n\toption mode 'ap'\n\toption network 'lan'\n\toption ssid 'FerroHome'\n\toption ieee80211r '1'\n\toption disabled '0'\n\n\
         config wifi-iface 'zmesh_ap_radio1'\n\toption device 'radio1'\n\toption mode 'ap'\n\toption network 'lan'\n\toption ssid 'FerroHome'\n\toption ieee80211r '0'\n\toption disabled '0'\n",
    );
    let resp_11r = handle_setup_audit(Some(&dir), &board);
    let body_11r = String::from_utf8(resp_11r.body).unwrap();
    assert_eq!(
        extract_json_bool(&body_11r, "wifi_mlo_supported"),
        Some(false),
        "{body_11r}"
    );
    assert_eq!(
        extract_json_string(&body_11r, "wifi_mlo_reason").as_deref(),
        Some("原热点启用了 802.11r，当前 MLO 无法保留快速漫游"),
        "{body_11r}"
    );

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn audit_passthrough_exposes_full_wifi7_live_and_primary_ap_priority_matches_engine() {
    let board = BoardCapabilities::g100s_17n3();
    let mut cur = AuditCurrent::default();
    let raw_w7 = r#"{"ok":true,"error":"","mlo":{"supported":true,"configured":false,"managed":false,"active":false,"pending":true,"can_enable":true,"can_disable":false,"required_confirmations":["disable_80211r"],"snapshot_available":true,"credentials_changed":false,"restore_mode":"split","operation_id":"op-42","op_phase":"applying","op_result":"pending","last_error":"prev-err","warning":"dfs-wait","reason":"ok","ssid":"Home7"}}"#;
    cur.wifi7_live_json = Some(raw_w7.to_string());
    apply_wifi7_status_into_current(raw_w7, &mut cur);
    let mut w = JsonWriter::with_capacity(512);
    w.begin_obj();
    write_audit_mlo_fields(&mut w, &cur);
    w.end_obj();
    let body = w.into_string();
    assert_eq!(board.board_id, "g100s-17n3");
    assert!(body.contains(r#""wifi7_live":{"ok":true"#), "{body}");
    assert!(body.contains(r#""wifi_mlo_managed":false"#), "{body}");
    assert!(body.contains(r#""wifi_mlo_pending":true"#), "{body}");
    assert!(body.contains(r#""wifi_mlo_can_enable":true"#), "{body}");
    assert!(body.contains(r#""wifi_mlo_can_disable":false"#), "{body}");
    assert!(body.contains(r#""wifi_mlo_required_confirmations":["disable_80211r"]"#), "{body}");
    assert!(body.contains(r#""wifi_mlo_snapshot_available":true"#), "{body}");
    assert!(body.contains(r#""wifi_mlo_credentials_changed":false"#), "{body}");
    assert!(body.contains(r#""wifi_mlo_restore_mode":"split""#), "{body}");
    assert!(body.contains(r#""wifi_mlo_operation_id":"op-42""#), "{body}");
    assert!(body.contains(r#""wifi_mlo_op_phase":"applying""#), "{body}");
    assert!(body.contains(r#""wifi_mlo_op_result":"pending""#), "{body}");
    assert!(body.contains(r#""wifi_mlo_last_error":"prev-err""#), "{body}");
    assert!(body.contains(r#""wifi_mlo_warning":"dfs-wait""#), "{body}");

    // Primary AP selection prefers zte_primary over zmesh_ap_* over default_* and rejects ties
    let dir = make_temp_dir("pri_ap_align");
    write_file(
        &dir,
        "/etc/config/wireless",
        "config wifi-iface 'default_radio1'\n\toption device 'radio1'\n\toption mode 'ap'\n\toption network 'lan'\n\toption ssid 'Def'\n\
         config wifi-iface 'zmesh_ap_radio1'\n\toption device 'radio1'\n\toption mode 'ap'\n\toption network 'lan'\n\toption ssid 'Mesh'\n\
         config wifi-iface 'custom_pri'\n\toption device 'radio1'\n\toption mode 'ap'\n\toption network 'lan'\n\toption zte_primary '1'\n\toption ssid 'Pri'\n",
    );
    let uci = parse_uci_file(&dir.join("etc/config/wireless"));
    let refs = select_primary_wifi_ap_refs(&uci, "radio1", "radio0").unwrap();
    assert_eq!(refs.len(), 1);
    assert_eq!(refs[0].0, "wireless.custom_pri");

    // P1-09: managed=true, configured=false (broadcast paused) MUST still treat topology as ON so disabling splits MLO!
    let mut paused = AuditCurrent::default();
    paused.wifi_mlo = false;
    apply_wifi7_status_into_current(
        r#"{"ok":true,"error":"","mlo":{"supported":true,"configured":false,"managed":true,"active":false,"pending":false,"can_enable":false,"can_disable":true,"op_target":"disable"}}"#,
        &mut paused,
    );
    assert!(effective_mlo_topology_on(&paused));
    assert_eq!(paused.wifi_mlo_op_target, "disable");
    assert_eq!(
        select_wifi_reload_plan(true, effective_mlo_topology_on(&paused), Some(false), false, false),
        WifiReloadPlan::ToggleMlo(false)
    );

    // P1-10: tie ambiguity on one radio MUST return Err instead of silently modifying only the other band.
    write_file(
        &dir,
        "/etc/config/wireless_tie",
        "config wifi-iface 'ap_5a'\n\toption device 'radio1'\n\toption mode 'ap'\n\toption network 'lan'\n\toption ssid 'A'\n\
         config wifi-iface 'ap_5b'\n\toption device 'radio1'\n\toption mode 'ap'\n\toption network 'lan'\n\toption ssid 'B'\n\
         config wifi-iface 'default_radio0'\n\toption device 'radio0'\n\toption mode 'ap'\n\toption network 'lan'\n\toption ssid 'C'\n",
    );
    let tie_uci = parse_uci_file(&dir.join("etc/config/wireless_tie"));
    assert!(select_primary_wifi_ap_refs(&tie_uci, "radio1", "radio0").is_err());

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn codex_2b_11_paused_mlo_targets_only_managed_mld_with_sae_default() {
    let uci = crate::domains_net::parse_uci_str(
        "config wifi-device 'radio0'\n\toption band '2g'\n\toption channel '6'\n\toption htmode 'EHT40'\n\toption country 'CN'\n\toption disabled '0'\n\n\
         config wifi-device 'radio1'\n\toption band '5g'\n\toption channel '36'\n\toption htmode 'EHT160'\n\toption country 'CN'\n\toption disabled '0'\n\n\
         config wifi-device 'radio2'\n\toption band '5g'\n\toption channel '44'\n\toption htmode 'HE80'\n\toption country 'CN'\n\toption disabled '0'\n\n\
         config wifi-iface 'zte_wifi7_mlo'\n\toption zte_owner 'zte-wifi7-v2'\n\toption ifname 'zte-mld0'\n\tlist device 'radio0'\n\tlist device 'radio1'\n\tlist device 'radio2'\n\toption mode 'ap'\n\toption network 'lan'\n\toption mlo '1'\n\toption disabled '1'\n\toption ssid 'MainMLO'\n\toption encryption 'none'\n\n\
         config wifi-iface 'extra_lan_5g'\n\toption device 'radio1'\n\toption mode 'ap'\n\toption network 'lan'\n\toption ssid 'ExtraLAN'\n\toption encryption 'psk2'\n",
    );
    let plan = plan_wifi_optimize_ops(
        &uci,
        "radio1",
        "radio0",
        "EHT160",
        false,
        false,
        true,
        "CN",
        None,
        None,
        "NewMain7",
        "StrongPass123",
        None,
    )
    .expect("paused managed MLD must remain the sole primary target");

    assert!(plan
        .uci_sets
        .iter()
        .any(|(k, v, _)| k == "wireless.zte_wifi7_mlo.ssid" && v == "NewMain7"));
    assert!(plan
        .uci_sets
        .iter()
        .any(|(k, v, _)| k == "wireless.zte_wifi7_mlo.encryption" && v == "sae"));
    assert!(plan
        .uci_sets
        .iter()
        .any(|(k, v, sens)| k == "wireless.zte_wifi7_mlo.key" && v == "StrongPass123" && *sens));
    assert!(plan
        .uci_sets
        .iter()
        .any(|(k, v, _)| k == "wireless.radio2.htmode" && v == "EHT160"));
    assert!(
        !plan
            .uci_sets
            .iter()
            .any(|(k, _, _)| k.starts_with("wireless.extra_lan_5g.")),
        "must never modify ordinary extra LAN AP: {:?}",
        plan.uci_sets
    );

    // Non-MLO open primary AP still defaults to sae-mixed when setting a password.
    let non_mlo_uci = crate::domains_net::parse_uci_str(
        "config wifi-device 'radio1'\n\toption band '5g'\n\toption channel '36'\n\toption htmode 'EHT160'\n\toption country 'CN'\n\toption disabled '0'\n\n\
         config wifi-iface 'default_radio1'\n\toption device 'radio1'\n\toption mode 'ap'\n\toption network 'lan'\n\toption ssid 'Home5G'\n\toption encryption 'none'\n",
    );
    let non_mlo_plan = plan_wifi_optimize_ops(
        &non_mlo_uci,
        "radio1",
        "radio0",
        "EHT160",
        false,
        false,
        true,
        "CN",
        None,
        None,
        "",
        "StrongPass123",
        None,
    )
    .unwrap();
    assert!(non_mlo_plan
        .uci_sets
        .iter()
        .any(|(k, v, _)| k == "wireless.default_radio1.encryption" && v == "sae-mixed"));
}

#[test]
fn codex_2b_14_eht160_radio_optimize_runs_alongside_enable_mlo_toggle() {
    let uci = crate::domains_net::parse_uci_str(
        "config wifi-device 'radio0'\n\toption band '2g'\n\toption channel 'auto'\n\toption htmode 'HE40'\n\toption country '00'\n\toption disabled '0'\n\n\
         config wifi-device 'radio1'\n\toption band '5g'\n\toption channel '149'\n\toption htmode 'EHT80'\n\toption country '00'\n\toption disabled '0'\n\n\
         config wifi-iface 'default_radio0'\n\toption device 'radio0'\n\toption mode 'ap'\n\toption network 'lan'\n\toption ssid 'Home'\n\n\
         config wifi-iface 'default_radio1'\n\toption device 'radio1'\n\toption mode 'ap'\n\toption network 'lan'\n\toption ssid 'Home'\n",
    );
    let plan = plan_wifi_optimize_ops(
        &uci,
        "radio1",
        "radio0",
        "EHT80",
        false,
        false,
        false,
        "CN",
        Some("36"),
        Some("6"),
        "",
        "",
        Some(true),
    )
    .expect("radio optimization must execute before MLO enable toggle");

    assert!(plan.radio_uci_dirty);
    assert!(plan.uci_dirty);
    assert_eq!(plan.pinned_5g_ch, Some("36"));
    assert_eq!(plan.pinned_2g_ch, Some("6"));
    assert!(plan
        .uci_sets
        .iter()
        .any(|(k, v, _)| k == "wireless.radio1.htmode" && v == "EHT160"));
    assert!(plan
        .uci_sets
        .iter()
        .any(|(k, v, _)| k == "wireless.radio1.channel" && v == "36"));
    assert!(plan
        .uci_sets
        .iter()
        .any(|(k, v, _)| k == "wireless.radio1.country" && v == "CN"));
    assert!(plan
        .uci_sets
        .iter()
        .any(|(k, v, _)| k == "wireless.radio1.disabled" && v == "0"));
    assert!(plan
        .uci_sets
        .iter()
        .any(|(k, v, _)| k == "wireless.radio0.htmode" && v == "EHT40"));
    assert!(plan
        .uci_sets
        .iter()
        .any(|(k, v, _)| k == "wireless.radio0.channel" && v == "6"));
    assert!(
        !plan
            .uci_sets
            .iter()
            .any(|(k, _, _)| k.contains("default_radio")),
        "must not pre-mutate wifi-iface before zte-wifi7 set-mlo: {:?}",
        plan.uci_sets
    );

    // Editing SSID/key simultaneously with an MLO toggle is still rejected with zero edits.
    assert!(plan_wifi_optimize_ops(
        &uci,
        "radio1",
        "radio0",
        "EHT80",
        false,
        false,
        false,
        "CN",
        Some("36"),
        Some("6"),
        "NewSSID",
        "",
        Some(true),
    )
    .is_err());

    // Offline handler projection reflects both EHT160 radio optimization and MLO enable.
    let dir = make_temp_dir("codex_2b_14");
    setup_bottlenecked_sysroot(&dir);
    let tx = dir.join("tx");
    fs::create_dir_all(&tx).unwrap();
    let board = BoardCapabilities::g100s_17n3();
    let resp = handle_setup_optimize(
        &post_req(r#"{"profile":"max_speed","wifi_optimize":true,"wifi_mlo":true}"#),
        Some(&dir),
        &tx,
        &board,
        "req-2b14",
    );
    assert_eq!(resp.status, 200);
    let body = String::from_utf8(resp.body).unwrap();
    assert!(body.contains("EHT160"), "{body}");
    assert!(body.contains("Wi-Fi 7 MLO 已受理开启"), "{body}");
    assert!(body.contains("5GHz 信道已固定为安全非 DFS 信道 36"), "{body}");
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn bridge_mode_audit_skips_sqm_and_proxy_preserves_custom_dns() {
    // 1. Bridge mode Check 5 & Check 6 do not penalize missing PPPoE/SQM
    let cur = AuditCurrent {
        has_network_uci: true,
        has_firewall_uci: true,
        has_wireless_uci: true,
        has_sqm_uci: true,
        has_dhcp_uci: true,
        wan_mode_bridge: true,
        pon_o_state: "O5".to_string(),
        pon_rx_dbm: Some(-14.0),
        l2br_pon_active: 1,
        sqm_enabled: false,
        tcp_cc: "bbr".to_string(),
        flow_offloading: true,
        flow_offloading_hw: true,
        synflood_protect: true,
        npu_ready: Some(true),
        woe_active: Some(true),
        packet_steering: 0,
        cpu_governor: "performance".to_string(),
        cpu_max_khz: Some(1_200_000),
        wifi_5g_htmode: "EHT160".to_string(),
        wifi_5g_channel: "36".to_string(),
        wifi_country: "CN".to_string(),
        wifi_mlo: true,
        wifi_mlo_active: Some(true),
        dns_cachesize: 2000,
        rebind_protection: true,
        ..Default::default()
    };
    let rep = evaluate_audit(&cur);
    let sqm_chk = rep.checks.iter().find(|c| c.id == "sqm_qos").unwrap();
    let wan_chk = rep.checks.iter().find(|c| c.id == "wan_pon").unwrap();
    assert_eq!(sqm_chk.status, "optimal", "{sqm_chk:?}");
    assert_eq!(wan_chk.status, "optimal", "{wan_chk:?}");
    assert_eq!(rep.score, 100);

    // 2. Optimize in bridge mode skips enabling SQM, and active proxy core preserves custom DNS
    let dir = make_temp_dir("bridge_proxy_dns");
    setup_bottlenecked_sysroot(&dir);
    write_file(
        &dir,
        "/etc/config/network",
        "config globals 'globals'\n\toption packet_steering '0'\n\n\
         config interface 'wan_bridge'\n\toption disabled '0'\n\toption l2br_untagged '0'\n",
    );
    write_file(
        &dir,
        "/etc/config/sqm-npu",
        "config wan 'wan'\n\toption enabled '0'\n",
    );
    write_file(
        &dir,
        "/etc/config/dhcp",
        "config dnsmasq\n\toption cachesize '150'\n\toption rebind_protection '0'\n\tlist server '10.0.0.53'\n",
    );
    write_file(&dir, "/proc/999/comm", "mihomo\n");
    let tx = dir.join("tx");
    fs::create_dir_all(&tx).unwrap();
    let board = BoardCapabilities::g100s_17n3();
    let resp = handle_setup_optimize(
        &post_req(r#"{"profile":"max_speed","qos_optimize":true,"dns_optimize":true,"dns_preset":"cn_fast"}"#),
        Some(&dir),
        &tx,
        &board,
        "req-bridge-proxy",
    );
    assert_eq!(resp.status, 200);
    let body = String::from_utf8(resp.body).unwrap();
    assert!(body.contains("光猫桥接模式"), "{body}");
    assert!(body.contains("代理核心"), "{body}");
    assert!(!body.contains("223.5.5.5"), "must preserve custom DNS when proxy core active: {body}");
    let _ = fs::remove_dir_all(&dir);
}
