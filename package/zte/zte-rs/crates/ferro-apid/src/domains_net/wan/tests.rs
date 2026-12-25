// SPDX-License-Identifier: GPL-2.0-only
//! Unit tests for `domains_net::wan`.

use std::collections::BTreeMap;
use std::fs;

use zte_sqm_ctl::parse::parse_mac_str;

use crate::http::{extract_json_string, HttpRequest};
use crate::snapshot::BoardCapabilities;

use super::super::pon::{handle_wan_pon_get, handle_wan_pon_set};
use super::super::qos::{handle_traffic_qos_set, map_aql_mode_for_lowlat};
use super::super::shared::test_support::{make_req, resp_body, temp_dir};
use super::super::wireless::{handle_wireless_state_post, FULL_WIFI_RESTART_SEQUENCE};
use super::dial::handle_wan_dial_log;
use super::interfaces_get::{
    handle_wan_interfaces_get, handle_wan_ipv6, render_wan_interfaces_get, render_wan_ipv6,
};
use super::interfaces_set::{
    clear_stale_static_opts, handle_wan_interfaces_set, handle_wan_interfaces_set_with_sysroot,
    validate_interface_zone_transition,
};
use super::iptv::{
    handle_wan_iptv_get, handle_wan_iptv_set, resolve_iptv_laa_mac, resolve_iptv_uci_mode,
    resolve_non_pppoe_auth_type, rollback_iptv_cfg, select_migrated_pppoe_pass,
};
use super::ubus::parse_ubus_interface_dump;

#[test]
fn parse_ubus_interface_dump_extracts_uptime_pd_routes_and_dns() {
    let sample = r#"{
        "interface": [
            {
                "interface": "lan",
                "up": true,
                "uptime": 86420,
                "l3_device": "br-lan",
                "proto": "static",
                "device": "br-lan",
                "metric": 0,
                "ipv4-address": [{ "address": "192.168.100.1", "mask": 24 }],
                "ipv6-address": [{ "address": "fd12:3456:789a::1", "mask": 60 }],
                "ipv6-prefix-assignment": [{ "address": "240e:390:1122:3300::", "mask": 60 }]
            },
            {
                "interface": "wan",
                "up": true,
                "uptime": 12345,
                "l3_device": "pppoe-wan",
                "proto": "pppoe",
                "device": "pon.41",
                "metric": 10,
                "ipv4-address": [{ "address": "100.110.136.108", "mask": 32 }],
                "ipv6-prefix": [{ "address": "240e:390:1122:3300::", "mask": 56 }],
                "route": [
                    { "target": "0.0.0.0", "mask": 0, "nexthop": "100.110.0.1" }
                ],
                "dns-server": ["223.5.5.5", "119.29.29.29"]
            }
        ]
    }"#;

    let map = parse_ubus_interface_dump(sample);
    assert_eq!(map.len(), 2);
    let wan = map.get("wan").unwrap();
    assert!(wan.up);
    assert_eq!(wan.uptime, Some(12345));
    assert_eq!(wan.l3_device, "pppoe-wan");
    assert_eq!(wan.ipv4_addresses, vec!["100.110.136.108/32"]);
    assert_eq!(wan.ipv6_pd, vec!["240e:390:1122:3300::/56"]);
    assert_eq!(wan.gateway, "100.110.0.1");
    assert_eq!(wan.dns_servers, vec!["223.5.5.5", "119.29.29.29"]);
    let lan = map.get("lan").unwrap();
    assert_eq!(lan.uptime, Some(86420));
    assert_eq!(lan.ipv6_pd, vec!["240e:390:1122:3300::/60"]);
}

#[test]
fn wan_interfaces_get_emits_bridge_ports_zone_packets_devices_and_globals() {
    let dir = temp_dir("ifaces_get");
    let sys = dir.join("sys");
    fs::create_dir_all(sys.join("etc/config")).unwrap();
    fs::create_dir_all(sys.join("sys/class/net/br-lan/statistics")).unwrap();
    fs::create_dir_all(sys.join("sys/class/net/pppoe-wan/statistics")).unwrap();
    fs::create_dir_all(sys.join("sys/class/net/lan1")).unwrap();

    fs::write(
        sys.join("etc/config/network"),
        "config globals 'globals'\n\
         \toption ula_prefix 'fd40:1234:5678::/48'\n\
         \toption packet_steering '1'\n\
         \toption steering_flows '256'\n\
         config device\n\
         \toption name 'br-lan'\n\
         \toption type 'bridge'\n\
         \tlist ports 'lan1'\n\
         \tlist ports 'lan2'\n\
         \tlist ports 'lan5'\n\
         \tlist ports 'fttr0'\n\
         \toption igmp_snooping '1'\n\
         config interface 'lan'\n\
         \toption device 'br-lan'\n\
         \toption proto 'static'\n\
         \toption ipaddr '192.168.100.1'\n\
         \toption netmask '255.255.255.0'\n\
         config interface 'wan'\n\
         \toption device 'pon.41'\n\
         \toption proto 'pppoe'\n\
         \toption username 'ct10000'\n\
         \toption password 'TOP_SECRET_PPPOE'\n\
         \toption metric '10'\n",
    )
    .unwrap();
    fs::write(
        sys.join("etc/config/firewall"),
        "config zone\n\toption name 'lan'\n\tlist network 'lan'\n\
         config zone\n\toption name 'wan'\n\toption network 'wan wan6'\n",
    )
    .unwrap();
    fs::write(sys.join("sys/class/net/br-lan/operstate"), "up\n").unwrap();
    fs::write(sys.join("sys/class/net/br-lan/carrier"), "1\n").unwrap();
    fs::write(sys.join("sys/class/net/br-lan/address"), "00:11:22:33:44:55\n").unwrap();
    fs::write(sys.join("sys/class/net/br-lan/statistics/rx_bytes"), "10240\n").unwrap();
    fs::write(sys.join("sys/class/net/br-lan/statistics/tx_bytes"), "20480\n").unwrap();
    fs::write(sys.join("sys/class/net/br-lan/statistics/rx_packets"), "123\n").unwrap();
    fs::write(sys.join("sys/class/net/br-lan/statistics/tx_packets"), "456\n").unwrap();
    fs::write(sys.join("sys/class/net/lan1/operstate"), "up\n").unwrap();
    fs::write(sys.join("sys/class/net/lan1/speed"), "2500\n").unwrap();

    let board = BoardCapabilities::g100s_17n3();
    let resp = handle_wan_interfaces_get(Some(&sys), &board);
    assert_eq!(resp.status, 200);
    let body = resp_body(&resp);
    assert!(body.contains("\"bridge_ports\":[\"lan1\",\"lan2\",\"lan5\",\"fttr0\"]"), "{body}");
    assert!(body.contains("\"zone\":\"lan\""), "{body}");
    assert!(body.contains("\"zone\":\"wan\""), "{body}");
    assert!(body.contains("\"rx_packets\":123"), "{body}");
    assert!(body.contains("\"tx_packets\":456"), "{body}");
    assert!(body.contains("\"devices\":["), "{body}");
    assert!(body.contains("\"section\":\"@device[0]\""), "{body}");
    assert!(body.contains("\"speed_mbps\":2500"), "{body}");
    assert!(body.contains("\"ula_prefix\":\"fd40:1234:5678::/48\""), "{body}");
    assert!(body.contains("\"packet_steering\":\"1\""), "{body}");
    assert!(body.contains("\"zones\":[\"lan\",\"wan\"]"), "{body}");
    assert!(body.contains("\"has_password\":true"), "{body}");
    assert!(!body.contains("TOP_SECRET_PPPOE"), "PPPoE password leaked in GET!");

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn wan_interfaces_set_covers_all_eight_actions_and_guards() {
    let dir = temp_dir("ifaces_set");
    let board = BoardCapabilities::g100s_17n3();

    for act in ["restart", "stop", "start"] {
        let r = handle_wan_interfaces_set(
            &make_req(&format!("{{\"action\":\"{act}\",\"name\":\"wan\"}}")),
            &dir,
            &board,
            "req-1",
        );
        assert_eq!(r.status, 200, "act {act}: {}", resp_body(&r));
    }

    let create = handle_wan_interfaces_set(
        &make_req(
            "{\"action\":\"create\",\"name\":\"wan2\",\"proto\":\"pppoe\",\"device\":\"pon.42\",\
             \"vlan_id\":42,\"metric\":20,\"weight\":2,\"username\":\"u2\",\"password\":\"p2\",\
             \"dns\":\"223.5.5.5 119.29.29.29\",\"zone\":\"wan\"}",
        ),
        &dir,
        &board,
        "req-2",
    );
    assert_eq!(create.status, 200, "{}", resp_body(&create));
    let tsv = fs::read_to_string(dir.join("wan_interfaces.tsv")).unwrap();
    assert!(tsv.contains("wan2\tpppoe\tpon.42\t20\t2\t42\twan"), "{tsv}");
    assert!(!tsv.contains("p2"), "plaintext password must not be stored in TSV!");

    let dev = handle_wan_interfaces_set(
        &make_req(
            "{\"action\":\"save_device\",\"name\":\"br-lan\",\"type\":\"bridge\",\
             \"ports\":\"lan1 lan2 lan3 lan4 lan5\",\"mtu\":1500,\"igmp_snooping\":true}",
        ),
        &dir,
        &board,
        "req-3",
    );
    assert_eq!(dev.status, 200, "{}", resp_body(&dev));

    let glob = handle_wan_interfaces_set(
        &make_req(
            "{\"action\":\"save_globals\",\"ula_prefix\":\"fd11:2233:4455::/48\",\
             \"packet_steering\":\"1\",\"steering_flows\":\"128\"}",
        ),
        &dir,
        &board,
        "req-4",
    );
    assert_eq!(glob.status, 200, "{}", resp_body(&glob));

    // Protected management interface lan cannot be deleted
    let del_lan = handle_wan_interfaces_set(
        &make_req("{\"action\":\"delete\",\"name\":\"lan\"}"),
        &dir,
        &board,
        "req-5",
    );
    assert_eq!(del_lan.status, 409);

    let del_wan2 = handle_wan_interfaces_set(
        &make_req("{\"action\":\"delete\",\"name\":\"wan2\"}"),
        &dir,
        &board,
        "req-6",
    );
    assert_eq!(del_wan2.status, 200);

    // Injection attempt rejected
    let bad = handle_wan_interfaces_set(
        &make_req("{\"action\":\"restart\",\"name\":\"wan;rm -rf /\"}"),
        &dir,
        &board,
        "req-7",
    );
    assert_eq!(bad.status, 400);

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn pon_mac_clear_iptv_honest_offload_qos_kbps_and_wireless_ssids_crud() {
    let dir = temp_dir("pon_iptv_qos_wifi");
    let sys = dir.join("sys");
    let tx = dir.join("tx");
    fs::create_dir_all(sys.join("etc/config")).unwrap();
    fs::create_dir_all(&tx).unwrap();
    fs::write(
        sys.join("etc/config/pon"),
        "config pon 'main'\n\toption mode 'xgpon'\n\toption macaddr 'AA:BB:CC:DD:EE:FF'\n\toption oam_operator 'ctc'\n",
    )
    .unwrap();

    let board = BoardCapabilities::g100s_17n3();

    // 1. Clear PON cloned MAC with empty string + save operator & loid_password (no secret leak)
    let pon_set = handle_wan_pon_set(
        &make_req(
            "{\"mode\":\"xgpon\",\"loid\":\"100001\",\"loid_password\":\"SecretLoid!\",\
             \"macaddr\":\"\",\"operator\":\"cu\"}",
        ),
        &tx,
        &board,
        "p1",
    );
    assert_eq!(pon_set.status, 200, "{}", resp_body(&pon_set));
    let pon_tsv = fs::read_to_string(tx.join("pon_state.tsv")).unwrap();
    assert!(!pon_tsv.contains("SecretLoid!"), "loid_password leaked to TSV!");
    let pon_get = handle_wan_pon_get(Some(&sys), &tx, &board);
    let pon_body = resp_body(&pon_get);
    assert!(pon_body.contains("\"macaddr\":\"\""), "{pon_body}");
    assert!(pon_body.contains("\"operator\":\"cu\""), "{pon_body}");

    // 2. IPTV honest l2_mcast_offload (false when disabled, true when enabled + igmp_snooping)
    let iptv_def = handle_wan_iptv_get(Some(&sys), &tx, &board);
    assert!(resp_body(&iptv_def).contains("\"l2_mcast_offload\":false"));
    let iptv_set = handle_wan_iptv_set(
        &make_req(
            "{\"enabled\":true,\"preset\":\"ipoe_route\",\"vlan_id\":45,\"mcast_vlan\":51,\
             \"igmp_snooping\":true,\"msd_enabled\":true}",
        ),
        &tx,
        &board,
        "i1",
    );
    assert_eq!(iptv_set.status, 200);
    let iptv_after = resp_body(&handle_wan_iptv_get(Some(&sys), &tx, &board));
    assert!(iptv_after.contains("\"l2_mcast_offload\":true"), "{iptv_after}");
    assert!(iptv_after.contains("\"msd_enabled\":true"), "{iptv_after}");

    // 3. QoS bit/s -> kbps conversion & AQL mapping
    let qos_set = handle_traffic_qos_set(
        &make_req(
            "{\"enabled\":true,\"profile\":\"gaming\",\"upload_bit_s\":50000000,\
             \"download_bit_s\":500000000,\"autorate\":true,\"aql_mode\":\"lowlat\",\"tcp_cc\":\"bbr\"}",
        ),
        &tx,
        &board,
        "q1",
    );
    assert_eq!(qos_set.status, 200, "{}", resp_body(&qos_set));
    let qos_body = resp_body(&qos_set);
    assert!(qos_body.contains("\"upload_kbps\":50000"), "{qos_body}");
    assert!(qos_body.contains("\"download_kbps\":500000"), "{qos_body}");
    assert_eq!(map_aql_mode_for_lowlat("lowlat"), Some("gaming"));
    assert_eq!(map_aql_mode_for_lowlat("balanced"), Some("auto"));

    // 4. Wireless SSID create / save / delete + hidden/isolate echo in GET
    let w_create = handle_wireless_state_post(
        "ssids",
        &make_req(
            "{\"action\":\"create\",\"name\":\"guest_ap\",\"ssid\":\"Ferro-Guest\",\
             \"device\":\"radio1\",\"encryption\":\"sae-mixed\",\"key\":\"GuestPass123\",\
             \"hidden\":false,\"isolate\":true,\"guest\":true,\"network\":\"lan\"}",
        ),
        &tx,
        &board,
        "w1",
    );
    assert_eq!(w_create.status, 200, "{}", resp_body(&w_create));
    let w_tsv = fs::read_to_string(tx.join("wireless_ssids.tsv")).unwrap();
    assert!(!w_tsv.contains("GuestPass123"), "Wi-Fi key leaked to TSV!");

    let w_del = handle_wireless_state_post(
        "ssids",
        &make_req("{\"action\":\"delete\",\"name\":\"guest_ap\"}"),
        &tx,
        &board,
        "w2",
    );
    assert_eq!(w_del.status, 200, "{}", resp_body(&w_del));
    let w_mesh_scan = handle_wireless_state_post(
        "mesh",
        &make_req("{\"action\":\"scan\"}"),
        &tx,
        &board,
        "w3",
    );
    assert_eq!(w_mesh_scan.status, 200, "{}", resp_body(&w_mesh_scan));

    // 5. MLO dual-band full restart invariant (#833): always `down` then `up`, never partial `reload`
    assert_eq!(FULL_WIFI_RESTART_SEQUENCE, &["down", "up"]);
    assert!(!FULL_WIFI_RESTART_SEQUENCE.contains(&"reload"));

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn pppoe_dns_array_fields_ubus_errors_and_dial_log_redaction() {
    let dir = temp_dir("pppoe_diallog");
    let sys = dir.join("sys");
    let tx = dir.join("tx");
    fs::create_dir_all(sys.join("etc/config")).unwrap();
    fs::create_dir_all(sys.join("var/log")).unwrap();
    fs::create_dir_all(&tx).unwrap();
    fs::write(
        sys.join("etc/config/network"),
        "config interface 'wan'\n\
         \toption proto 'pppoe'\n\
         \toption device 'pon.41'\n\
         \toption ipv6 'auto'\n\
         \toption keepalive '5 5'\n\
         \toption ac 'BRAS-SH'\n\
         \toption pppd_options 'debug'\n\
         \toption mru '1480'\n",
    )
    .unwrap();
    fs::write(
        sys.join("var/log/messages"),
        "Dec 20 12:00:01 router kernel: unrelated dmesg line\n\
         Dec 20 12:00:02 router daemon.notice netifd: Interface 'wan' is setting up now\n\
         Dec 20 12:00:03 router daemon.info pppd[1234]: Sent PADI on pon.41 password=MyIspSecret123\n\
         Dec 20 12:00:04 router daemon.err pppd[1234]: PAP authentication failed secret:TopSecret99\n\
         Dec 20 12:00:05 router daemon.notice netifd: Interface 'wan2' is now down\n",
    )
    .unwrap();

    let board = BoardCapabilities::g100s_17n3();

    // 1. GET /api/wan/interfaces exposes PPPoE fields + pending + errors
    let iface_get = resp_body(&handle_wan_interfaces_get(Some(&sys), &board));
    assert!(iface_get.contains(r#""ipv6":"auto""#), "{iface_get}");
    assert!(iface_get.contains(r#""keepalive":"5 5""#), "{iface_get}");
    assert!(iface_get.contains(r#""ac":"BRAS-SH""#), "{iface_get}");
    assert!(iface_get.contains(r#""pppd_options":"debug""#), "{iface_get}");
    assert!(iface_get.contains(r#""mru":1480"#), "{iface_get}");
    assert!(iface_get.contains(r#""pending":false"#), "{iface_get}");
    assert!(iface_get.contains(r#""errors":[]"#), "{iface_get}");

    // 2. POST /api/wan/interfaces accepts DNS as JSON Array + PPPoE options + clears
    let save_arr = handle_wan_interfaces_set(
        &make_req(
            r#"{"action":"save","name":"wan","proto":"pppoe","device":"pon.41",
                "dns":["223.5.5.5","119.29.29.29"],"ipv6":"1","keepalive":"3 10",
                "ac":"AC1","pppd_options":"noipdefault","mru":1492}"#,
        ),
        &tx,
        &board,
        "if-arr",
    );
    assert_eq!(save_arr.status, 200, "{}", resp_body(&save_arr));

    // Reject shell injection in pppd_options
    let bad_pppd = handle_wan_interfaces_set(
        &make_req(r#"{"action":"save","name":"wan","proto":"pppoe","pppd_options":"debug;id"}"#),
        &tx,
        &board,
        "if-bad",
    );
    assert_eq!(bad_pppd.status, 400);

    // 3. parse_ubus_interface_dump parses pending + errors
    let ubus_raw = r#"{"interface":[{"interface":"wan","up":false,"pending":true,"proto":"pppoe","errors":[{"subsystem":"pppoe","code":"AUTH_FAILED"}]}]}"#;
    let parsed = parse_ubus_interface_dump(ubus_raw);
    let wan_st = parsed.get("wan").expect("wan entry");
    assert!(!wan_st.up);
    assert!(wan_st.pending);
    assert_eq!(wan_st.errors.len(), 1);
    assert_eq!(wan_st.errors[0].subsystem, "pppoe");
    assert_eq!(wan_st.errors[0].code, "AUTH_FAILED");

    // 4. GET /api/wan/dial-log filters dial lines & redacts passwords
    let dl_req = HttpRequest {
        method: "GET".to_string(),
        target: "/api/wan/dial-log?lines=50".to_string(),
        path: "/api/wan/dial-log".to_string(),
        query: "lines=50".to_string(),
        headers: BTreeMap::new(),
        body: Vec::new(),
    };
    let dl_body = resp_body(&handle_wan_dial_log(&dl_req, Some(&sys), &board));
    assert!(dl_body.contains(r#""count":4"#), "{dl_body}");
    assert!(dl_body.contains("Sent PADI"), "{dl_body}");
    assert!(dl_body.contains("[REDACTED]"), "{dl_body}");
    assert!(!dl_body.contains("MyIspSecret123"), "password leaked in dial log!");
    assert!(!dl_body.contains("TopSecret99"), "secret leaked in dial log!");
    assert!(!dl_body.contains("unrelated dmesg"), "non-dial line leaked!");

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn iptv_pppoe_auth_auto_laa_mac_secret_redaction_and_clear() {
    let dir = temp_dir("iptv_pppoe");
    let sys = dir.join("sys");
    let tx = dir.join("tx");
    fs::create_dir_all(sys.join("etc/config")).unwrap();
    fs::create_dir_all(sys.join("sys/class/net/pon")).unwrap();
    fs::create_dir_all(&tx).unwrap();
    fs::write(sys.join("sys/class/net/pon/address"), "10:22:33:44:55:66\n").unwrap();

    let board = BoardCapabilities::g100s_17n3();

    // Save IPTV authenticated PPPoE with blank laa_mac -> auto-generates conflict-free LAA MAC
    let save = handle_wan_iptv_set(
        &make_req(
            r#"{"enabled":true,"preset":"pppoe_auth","vlan_id":43,"mcast_vlan":51,
                "igmp_snooping":true,"pppoe_enabled":true,"pppoe_username":"itv_user01",
                "pppoe_password":"IptvSecret!99","laa_mac":""}"#,
        ),
        &tx,
        &board,
        "iptv-p1",
    );
    assert_eq!(save.status, 200, "{}", resp_body(&save));
    let sb = resp_body(&save);
    assert!(sb.contains(r#""pppoe_enabled":true"#), "{sb}");
    assert!(sb.contains(r#""has_pppoe_password":true"#), "{sb}");
    assert!(!sb.contains("IptvSecret!99"), "IPTV PPPoE password echoed!");

    let tsv = fs::read_to_string(tx.join("iptv_preset.tsv")).unwrap();
    assert!(!tsv.contains("IptvSecret!99"), "IPTV PPPoE password leaked to TSV!");

    let get_resp = resp_body(&handle_wan_iptv_get(Some(&sys), &tx, &board));
    assert!(get_resp.contains(r#""preset":"pppoe_auth""#), "{get_resp}");
    assert!(get_resp.contains(r#""pppoe_enabled":true"#), "{get_resp}");
    assert!(get_resp.contains(r#""pppoe_username":"itv_user01""#), "{get_resp}");
    assert!(get_resp.contains(r#""has_pppoe_password":true"#), "{get_resp}");
    assert!(!get_resp.contains("IptvSecret!99"), "IPTV PPPoE password leaked in GET!");
    let laa = extract_json_string(&get_resp, "laa_mac").unwrap();
    let bytes = parse_mac_str(&laa).expect("valid auto LAA MAC");
    assert_eq!(bytes[0] & 0x03, 0x02, "must be locally administered unicast MAC: {laa}");
    assert_ne!(laa.to_ascii_lowercase(), "10:22:33:44:55:66");

    // Clear password + reject malformed laa_mac
    let bad_mac = handle_wan_iptv_set(
        &make_req(r#"{"laa_mac":"not-a-mac"}"#),
        &tx,
        &board,
        "iptv-p2",
    );
    assert_eq!(bad_mac.status, 400);

    let clr = handle_wan_iptv_set(
        &make_req(r#"{"clear_pppoe_password":true}"#),
        &tx,
        &board,
        "iptv-p3",
    );
    assert_eq!(clr.status, 200);
    let after_clr = resp_body(&handle_wan_iptv_get(Some(&sys), &tx, &board));
    assert!(after_clr.contains(r#""has_pppoe_password":false"#), "{after_clr}");

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn sfp_combo_get_set_and_sysfs_parser_roundtrip() {
    let dir = temp_dir("sfp_combo");
    let sys = dir.join("sysroot");
    let tx = dir.join("tx");
    fs::create_dir_all(sys.join("etc/config")).unwrap();
    fs::create_dir_all(sys.join("sys/bus/spi/devices/spi1.0")).unwrap();
    fs::create_dir_all(&tx).unwrap();
    fs::write(
        sys.join("etc/config/network"),
        "config globals 'globals'\n\toption sfp_combo 'auto'\n",
    )
    .unwrap();
    fs::write(
        sys.join("sys/bus/spi/devices/spi1.0/sfp_combo"),
        "mode=auto active=sfp present=1 link=1 speed=2500\n",
    )
    .unwrap();

    let board = BoardCapabilities::g100p_17n6();
    let body = resp_body(&handle_wan_interfaces_get(Some(&sys), &board));
    assert!(body.contains(r#""sfp_combo":{"supported":true,"mode":"auto","saved_mode":"auto","active":"sfp","sfp_active":true,"present":true,"link":true,"speed_mbps":2500}"#), "{body}");

    // Valid mode stage + write helper against isolated sysroot
    let ok = handle_wan_interfaces_set(
        &make_req(r#"{"action":"set_sfp_combo","mode":"hsgmii"}"#),
        &tx,
        &board,
        "req-sfp-ok",
    );
    assert_eq!(ok.status, 200, "{}", resp_body(&ok));
    assert!(resp_body(&ok).contains(r#""mode":"hsgmii""#));

    let written = crate::live_hw::write_sfp_combo_mode(Some(&sys), "sfp1g").unwrap();
    assert_eq!(written.mode, "none"); // raw file now contains "sfp1g\n" without mode= prefix in mock
    assert_eq!(
        fs::read_to_string(sys.join("sys/bus/spi/devices/spi1.0/sfp_combo")).unwrap(),
        "sfp1g\n"
    );

    // Invalid mode rejected with 400
    let bad = handle_wan_interfaces_set(
        &make_req(r#"{"action":"set_sfp_combo","mode":"bogus;rm -rf /"}"#),
        &tx,
        &board,
        "req-sfp-bad",
    );
    assert_eq!(bad.status, 400, "{}", resp_body(&bad));

    // mode=none reports unsupported and refuses write
    fs::write(
        sys.join("sys/bus/spi/devices/spi1.0/sfp_combo"),
        "mode=none active=eth present=0 link=0 speed=0\n",
    )
    .unwrap();
    let none_st = crate::live_hw::read_sfp_combo_state(Some(&sys)).unwrap();
    assert!(!none_st.supported);
    assert!(crate::live_hw::write_sfp_combo_mode(Some(&sys), "auto").is_err());

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn v420_wan_iptv_real_uci_dial_log_name_and_interfaces_safety() {
    let dir = temp_dir("v420_wan_iptv");
    let sys = dir.join("sys");
    let tx = dir.join("tx");
    fs::create_dir_all(sys.join("etc/config")).unwrap();
    fs::create_dir_all(sys.join("var/log")).unwrap();
    fs::create_dir_all(&tx).unwrap();
    let board = BoardCapabilities::g100s_17n3();

    // 1. IPTV reads real `zte_msd` & `zte_omcproxy` + `lan_ports` + `zte_iptv` PPPoE fields
    fs::write(
        sys.join("etc/config/zte_iptv"),
        "config iptv 'main'\n\toption enabled '1'\n\toption mode 'ipoe_bridge'\n\tlist lan_ports 'lan2'\n\toption auth_type 'pppoe'\n\toption pppoe_user 'itv_real'\n\toption pppoe_pass 'RealSecret!'\n\toption macaddr '02:11:22:33:44:55'\n",
    )
    .unwrap();
    fs::write(sys.join("etc/config/zte_msd"), "config msd 'main'\n\toption enabled '1'\n").unwrap();
    fs::write(sys.join("etc/config/zte_omcproxy"), "config proxy 'main'\n\toption enabled '1'\n").unwrap();
    let iptv_b = resp_body(&handle_wan_iptv_get(Some(&sys), &tx, &board));
    assert!(iptv_b.contains(r#""msd_enabled":true"#), "{iptv_b}");
    assert!(iptv_b.contains(r#""omcproxy_enabled":true"#), "{iptv_b}");
    assert!(iptv_b.contains(r#""lan_ports":["lan2"]"#), "{iptv_b}");
    assert!(iptv_b.contains(r#""pppoe_username":"itv_real""#), "{iptv_b}");
    assert!(iptv_b.contains(r#""has_pppoe_password":true"#), "{iptv_b}");
    assert!(!iptv_b.contains("RealSecret!"), "IPTV secret leaked!");

    // Reject ipoe_bridge with explicit empty lan_ports when enabled
    let bad_iptv = handle_wan_iptv_set(
        &make_req(r#"{"enabled":true,"preset":"ipoe_bridge","lan_ports":[]}"#),
        &tx,
        &board,
        "iptv-bad",
    );
    assert_eq!(bad_iptv.status, 400);

    // Save lan_ports=["lan3"] succeeds
    let ok_iptv = handle_wan_iptv_set(
        &make_req(r#"{"enabled":true,"preset":"ipoe_bridge","lan_ports":["lan3"]}"#),
        &tx,
        &board,
        "iptv-ok",
    );
    assert_eq!(ok_iptv.status, 200, "{}", resp_body(&ok_iptv));
    assert!(resp_body(&ok_iptv).contains(r#""lan_ports":["lan3"]"#));

    // 2. Dial log supports `?name=wan` AND boundary-matches (excludes `wan2`)
    fs::write(
        sys.join("var/log/messages"),
        "Dec 21 10:00:01 router netifd: Interface 'wan' is setting up\n\
         Dec 21 10:00:02 router pppd[10]: pppoe-wan LCP up\n\
         Dec 21 10:00:03 router netifd: Interface 'wan2' is now down\n",
    )
    .unwrap();
    let dl_req = HttpRequest {
        method: "GET".to_string(),
        target: "/api/wan/dial-log?name=wan&lines=50".to_string(),
        path: "/api/wan/dial-log".to_string(),
        query: "name=wan&lines=50".to_string(),
        headers: BTreeMap::new(),
        body: Vec::new(),
    };
    let dl_b = resp_body(&handle_wan_dial_log(&dl_req, Some(&sys), &board));
    assert!(dl_b.contains(r#""count":2"#), "{dl_b}");
    assert!(dl_b.contains("pppoe-wan"), "{dl_b}");
    assert!(!dl_b.contains("wan2"), "boundary match failed: {dl_b}");

    // 3. Interfaces safety guards: empty PPPoE username, br-lan empty ports, guest->lan zone escalation
    let empty_pppoe = handle_wan_interfaces_set(
        &make_req(r#"{"action":"create","name":"wan3","proto":"pppoe","device":"pon.43","username":""}"#),
        &tx,
        &board,
        "if-pppoe-empty",
    );
    assert_eq!(empty_pppoe.status, 400);

    let empty_br = handle_wan_interfaces_set(
        &make_req(r#"{"action":"save_device","name":"br-lan","type":"bridge","ports":[]}"#),
        &tx,
        &board,
        "if-br-empty",
    );
    assert_eq!(empty_br.status, 409);
    assert!(resp_body(&empty_br).contains("BR_LAN_EMPTY_PORTS"));

    let zone_esc = handle_wan_interfaces_set(
        &make_req(r#"{"action":"save","name":"lan_guest","proto":"static","mtu":1480,"zone":"lan"}"#),
        &tx,
        &board,
        "if-zone-esc",
    );
    assert_eq!(zone_esc.status, 409);
    assert!(resp_body(&zone_esc).contains("ZONE_ESCALATION_BLOCKED"));

    let zone_esc_ok = handle_wan_interfaces_set(
        &make_req(r#"{"action":"save","name":"lan_guest","proto":"static","mtu":1480,"zone":"lan","confirm_zone_change":true}"#),
        &tx,
        &board,
        "if-zone-ok",
    );
    assert_eq!(zone_esc_ok.status, 200, "{}", resp_body(&zone_esc_ok));

    // 4. GET /api/wan/interfaces emits separated config_dns & runtime_dns
    fs::write(
        sys.join("etc/config/network"),
        "config interface 'wan'\n\toption proto 'dhcp'\n\toption device 'pon'\n",
    )
    .unwrap();
    let if_b = resp_body(&handle_wan_interfaces_get(Some(&sys), &board));
    assert!(if_b.contains(r#""config_dns":[]"#), "{if_b}");
    assert!(if_b.contains(r#""runtime_dns":[]"#), "{if_b}");

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn codex_2a_lan_zone_lock_and_managed_iface_guards() {
    let dir = temp_dir("codex_2a_wan");
    let sys = dir.join("sys");
    let tx = dir.join("tx");
    fs::create_dir_all(sys.join("etc/config")).unwrap();
    fs::create_dir_all(&tx).unwrap();
    fs::write(
        sys.join("etc/config/network"),
        "\
config device
\toption name 'br-lan'
\toption type 'bridge'
\tlist ports 'lan1'

config interface 'lan'
\toption device 'br-lan'
\toption proto 'static'
\toption ipaddr '192.168.10.1'

config interface 'zte_pon_wan'
\toption device 'pon'
\toption proto 'none'

config interface 'zx201_conduit'
\toption device 'eth0'
\toption proto 'none'

config interface 'wan_bridge'
\toption device 'br-wan-bridge'
\toption proto 'none'

config interface 'zte_iptv_main'
\toption device 'pon.45'
\toption proto 'none'
",
    )
    .unwrap();
    let board = BoardCapabilities::g100s_17n3();

    // 2A #1: moving lan out of lan zone or clearing it is blocked even with confirm_zone_change=true
    for payload in [
        r#"{"action":"save","name":"lan","proto":"static","zone":"wan","confirm_zone_change":true}"#,
        r#"{"action":"save","name":"lan","proto":"static","zone":""}"#,
        r#"{"action":"save","name":"lan","proto":"static","zone":null}"#,
        r#"{"action":"save","name":"lan","proto":"static","firewall_zone":""}"#,
        r#"{"action":"save","name":"lan","proto":"static","firewall_zone":null}"#,
    ] {
        let lan_zone = handle_wan_interfaces_set_with_sysroot(
            &make_req(payload),
            Some(&sys),
            &tx,
            &board,
            "lan-z",
        );
        assert_eq!(lan_zone.status, 409, "{payload}: {}", resp_body(&lan_zone));
        assert!(resp_body(&lan_zone).contains("PROTECTED_MGMT_IFACE"), "{payload}: {}", resp_body(&lan_zone));
    }
    let lan_omit = handle_wan_interfaces_set_with_sysroot(
        &make_req(r#"{"action":"save","name":"lan","proto":"static"}"#),
        Some(&sys),
        &tx,
        &board,
        "lan-omit",
    );
    assert_eq!(lan_omit.status, 200, "{}", resp_body(&lan_omit));
    assert!(validate_interface_zone_transition("lan", Some("lan"), Some("wan"), true).is_err());
    assert!(validate_interface_zone_transition("lan", Some("lan"), None, true).is_err());
    assert!(validate_interface_zone_transition("lan", Some("lan"), Some("lan"), false).is_ok());

    // IPv6 list carries `managed` flag so UI can hide edit buttons on zte_pon_*
    fs::write(
        sys.join("etc/config/network"),
        format!(
            "{}\nconfig interface 'zte_pon_wan6'\n\toption proto 'dhcpv6'\n\toption device 'pon.41'\n\
             config interface 'wan6'\n\toption proto 'dhcpv6'\n\toption device 'eth1'\n",
            fs::read_to_string(sys.join("etc/config/network")).unwrap()
        ),
    )
    .unwrap();
    let v6_b = resp_body(&handle_wan_ipv6(Some(&sys), &board));
    assert!(v6_b.contains(r#""name":"zte_pon_wan6","proto":"dhcpv6","reqprefix":"auto","ip6assign":"60","managed":true"#), "{v6_b}");
    assert!(v6_b.contains(r#""name":"wan6","proto":"dhcpv6","reqprefix":"auto","ip6assign":"60","managed":false"#), "{v6_b}");

    // 2A #2: GET exposes managed:true, protected:true for managed logical interfaces
    let get_b = resp_body(&handle_wan_interfaces_get(Some(&sys), &board));
    for name in ["zte_pon_wan", "zx201_conduit", "wan_bridge", "zte_iptv_main"] {
        let needle = format!(r#""name":"{name}""#);
        let idx = get_b.find(&needle).unwrap_or_else(|| panic!("missing {name}: {get_b}"));
        let end = get_b[idx..].find('}').map(|o| idx + o + 1).unwrap_or(get_b.len());
        let slice = &get_b[idx..end];
        assert!(
            slice.contains(r#""managed":true,"protected":true"#),
            "{name} should be managed+protected: {slice}"
        );
        for payload in [
            format!(r#"{{"action":"stop","name":"{name}"}}"#),
            format!(r#"{{"action":"save","name":"{name}","proto":"none"}}"#),
            format!(r#"{{"action":"delete","name":"{name}"}}"#),
        ] {
            let r = handle_wan_interfaces_set_with_sysroot(
                &make_req(&payload),
                Some(&sys),
                &tx,
                &board,
                "mgd",
            );
            assert_eq!(r.status, 409, "{payload}: {}", resp_body(&r));
            assert!(resp_body(&r).contains("PROTECTED_MGMT_IFACE"), "{}", resp_body(&r));
        }
    }

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn wan_6_merge_defaults_restart_guards_stale_static_and_iptv_fixes() {
    let dir = temp_dir("wan_iptv_fixes");
    let sys = dir.join("sys");
    let tx = dir.join("tx");
    fs::create_dir_all(sys.join("etc/config")).unwrap();
    fs::create_dir_all(sys.join("sys/class/net/br-iptv/brif/lan4")).unwrap();
    fs::create_dir_all(&tx).unwrap();
    let board = BoardCapabilities::g100s_17n3();

    fs::write(
        sys.join("etc/config/network"),
        "\
config device
\toption name 'br-lan'
\toption type 'bridge'
\tlist ports 'lan1'
\tlist ports 'lan3'

config interface 'lan'
\toption device 'br-lan'
\toption proto 'static'
\toption ipaddr '192.168.10.1'

config interface 'wan'
\toption device 'pon.41'
\toption proto 'pppoe'
\toption ipaddr '192.0.2.99'
\toption gateway '192.0.2.1'

config interface 'zx201_conduit'
\toption device 'eth0'
\toption proto 'none'

config interface 'wan_bridge'
\toption device 'br-wan-bridge'
\toption proto 'none'

config interface 'zte_pon_wan'
\toption device 'pon'
\toption proto 'none'
",
    )
    .unwrap();
    fs::write(
        sys.join("etc/config/firewall"),
        "config zone\n\toption name 'wan'\n\tlist network 'wan'\n",
    )
    .unwrap();

    // 1. Restart/redial blocked on critical/managed interfaces
    for name in ["zx201_conduit", "lan", "loopback", "wan_bridge", "zte_pon_wan"] {
        for act in ["restart", "redial"] {
            let r = handle_wan_interfaces_set_with_sysroot(
                &make_req(&format!(r#"{{"action":"{act}","name":"{name}"}}"#)),
                Some(&sys),
                &tx,
                &board,
                "guard",
            );
            assert_eq!(r.status, 409, "{act} {name}: {}", resp_body(&r));
            assert!(resp_body(&r).contains("PROTECTED_MGMT_IFACE"));
        }
    }

    // 2. Dynamic ubus-only `wan_6` merged in both interfaces_get and ipv6;
    //    non-static `wan` prefers ubus runtime IP/gateway; defaults are safe (0 / disabled).
    let ubus_dump = r#"{
        "interface": [
            {
                "interface": "wan",
                "up": true,
                "proto": "pppoe",
                "device": "pon.41",
                "l3_device": "pppoe-wan",
                "ipv4-address": [{ "address": "100.64.10.20", "mask": 32 }],
                "route": [{ "target": "0.0.0.0", "mask": 0, "nexthop": "100.64.0.1" }]
            },
            {
                "interface": "wan_6",
                "up": true,
                "proto": "dhcpv6",
                "device": "@wan",
                "l3_device": "pppoe-wan",
                "ipv6-address": [{ "address": "240e:390::1", "mask": 64 }],
                "ipv6-prefix": [{ "address": "240e:390:1234::", "mask": 60 }]
            }
        ]
    }"#;
    let ubus_map = parse_ubus_interface_dump(ubus_dump);
    let if_b = resp_body(&render_wan_interfaces_get(Some(&sys), &board, &ubus_map));
    assert!(if_b.contains(r#""packet_steering":"0""#), "{if_b}");
    assert!(if_b.contains(r#""ipaddr":"100.64.10.20""#), "runtime IP must beat stale UCI: {if_b}");
    assert!(if_b.contains(r#""gateway":"100.64.0.1""#), "runtime GW must beat stale UCI: {if_b}");
    assert!(if_b.contains(r#""name":"wan_6""#), "dynamic wan_6 missing: {if_b}");
    assert!(if_b.contains(r#""ipv6_pd":"240e:390:1234::/60""#), "{if_b}");
    assert!(if_b.contains(r#""dynamic":true"#), "{if_b}");
    assert!(if_b.contains(r#""zone":"wan""#), "wan_6 should inherit wan zone: {if_b}");

    let v6_b = resp_body(&render_wan_ipv6(Some(&sys), &board, &ubus_map));
    assert!(v6_b.contains(r#""ra_mode":"disabled""#), "{v6_b}");
    assert!(v6_b.contains(r#""dhcpv6_mode":"disabled""#), "{v6_b}");
    assert!(v6_b.contains(r#""name":"wan_6""#), "{v6_b}");
    assert!(v6_b.contains(r#""ipv6addr":"240e:390::1/64""#), "{v6_b}");
    assert!(v6_b.contains(r#""ipv6_pd":"240e:390:1234::/60""#), "{v6_b}");

    // 3. Clearing stale static options when switching away from static
    let mut doc = crate::wan_mode::UciDocument::parse(
        "config interface 'wan'\n\toption proto 'static'\n\toption ipaddr '1.2.3.4'\n\toption netmask '255.255.255.0'\n\toption gateway '1.2.3.1'\n",
    );
    clear_stale_static_opts(&mut doc.sections[0], "dhcp");
    assert!(doc.sections[0].get_option("ipaddr").is_none());
    assert!(doc.sections[0].get_option("netmask").is_none());
    assert!(doc.sections[0].get_option("gateway").is_none());

    // 4. IPTV fixes: auth_type never 'ipoe', mode preserved for pppoe, mcast_vlan=0 stays 0,
    //    available_lan_ports includes _pulled_ports and br-iptv ports, rollback restores file & deletes TSV.
    assert_eq!(resolve_non_pppoe_auth_type(None), "none");
    assert_eq!(resolve_non_pppoe_auth_type(Some("ipoe")), "none");
    for valid in ["ascii", "hex", "auth", "static_unauth"] {
        assert_eq!(resolve_non_pppoe_auth_type(Some(valid)), valid);
    }
    assert_eq!(resolve_iptv_uci_mode(Some("pppoe_auth"), Some("ipoe_bridge")), "ipoe_bridge");
    assert_eq!(resolve_iptv_uci_mode(Some("pppoe_auth"), None), "ipoe_wan_only");
    assert_eq!(resolve_iptv_uci_mode(Some("ipoe_route"), Some("ipoe_bridge")), "ipoe_route");

    let iptv_cfg = sys.join("etc/config/zte_iptv");
    let orig_iptv = "config iptv 'main'\n\toption enabled '1'\n\toption mode 'ipoe_bridge'\n\toption auth_type 'pppoe'\n\tlist _pulled_ports 'lan2'\n\tlist lan_ports 'lan2'\n";
    fs::write(&iptv_cfg, orig_iptv).unwrap();
    let iptv_b = resp_body(&handle_wan_iptv_get(Some(&sys), &tx, &board));
    assert!(iptv_b.contains(r#""preset":"ipoe_bridge""#), "must preserve UCI mode: {iptv_b}");
    assert!(iptv_b.contains(r#""mcast_vlan":0"#), "must not rebound absent mcast_vlan to 51: {iptv_b}");
    assert!(
        iptv_b.contains(r#""available_lan_ports":["lan1","lan2","lan3","lan4"]"#),
        "must merge br-lan + _pulled_ports + br-iptv: {iptv_b}"
    );

    // Non-pppoe GET emits auth_type="none" (never "ipoe") and keeps explicit mcast_vlan=0
    fs::write(
        &iptv_cfg,
        "config iptv 'main'\n\toption enabled '1'\n\toption mode 'ipoe_route'\n\toption auth_type 'ipoe'\n",
    )
    .unwrap();
    let iptv_non = resp_body(&handle_wan_iptv_get(Some(&sys), &tx, &board));
    assert!(iptv_non.contains(r#""auth_type":"none""#), "{iptv_non}");
    assert!(!iptv_non.contains(r#""auth_type":"ipoe""#), "{iptv_non}");
    let tsv = tx.join("iptv_preset.tsv");
    fs::write(&tsv, "mcast_vlan\t0\n").unwrap();
    assert!(resp_body(&handle_wan_iptv_get(Some(&sys), &tx, &board)).contains(r#""mcast_vlan":0"#));

    // Rollback restores original file and removes stale iptv_preset.tsv
    fs::write(&iptv_cfg, "config iptv 'main'\n\toption mode 'broken'\n").unwrap();
    rollback_iptv_cfg(&iptv_cfg, Some(orig_iptv), "zte_iptv", &tsv, false);
    assert_eq!(fs::read_to_string(&iptv_cfg).unwrap(), orig_iptv);
    assert!(!tsv.exists());

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn iptv_ipoe_ascii_hex_auth_static_bridge_renew_and_lease_status() {
    let dir = temp_dir("iptv_ipoe_full");
    let sys = dir.join("sys");
    let tx = dir.join("tx");
    fs::create_dir_all(sys.join("etc/config")).unwrap();
    fs::create_dir_all(sys.join("var/run/zte-iptv")).unwrap();
    fs::create_dir_all(&tx).unwrap();
    let board = BoardCapabilities::g100s_17n3();

    // 1. auth_type="ascii" + vendorid + hostname + clientid_clone_mac + sendopts array & string
    let ascii_set = handle_wan_iptv_set(
        &make_req(
            r#"{"enabled":true,"preset":"ipoe_route","auth_type":"ascii",
                "vendorid":"CTCIPTV","hostname":"iptv-stb","clientid":"01aabbccddeeff",
                "clientid_clone_mac":true,"reqopts":"1, 3, 6 121","strict_reqopts":true,
                "sendopts":["0x37:010306","60:435443"]}"#,
        ),
        &tx,
        &board,
        "ipoe-ascii",
    );
    assert_eq!(ascii_set.status, 200, "{}", resp_body(&ascii_set));
    let ascii_sb = resp_body(&ascii_set);
    assert!(ascii_sb.contains(r#""auth_type":"ascii""#), "{ascii_sb}");
    assert!(ascii_sb.contains(r#""pppoe_enabled":false"#), "{ascii_sb}");
    let ascii_get = resp_body(&handle_wan_iptv_get(Some(&sys), &tx, &board));
    assert!(ascii_get.contains(r#""auth_type":"ascii""#), "{ascii_get}");
    assert!(ascii_get.contains(r#""vendorid":"CTCIPTV""#), "{ascii_get}");
    assert!(ascii_get.contains(r#""hostname":"iptv-stb""#), "{ascii_get}");
    assert!(ascii_get.contains(r#""clientid":"01aabbccddeeff""#), "{ascii_get}");
    assert!(ascii_get.contains(r#""clientid_clone_mac":true"#), "{ascii_get}");
    assert!(ascii_get.contains(r#""reqopts":"1 3 6 121""#), "{ascii_get}");
    assert!(ascii_get.contains(r#""strict_reqopts":true"#), "{ascii_get}");
    assert!(
        ascii_get.contains(r#""sendopts":["0x37:010306","60:435443"]"#),
        "{ascii_get}"
    );
    // sendopts string fallback (newline/comma separated) + bad reqopts/sendopts rejection
    let sendopts_str = handle_wan_iptv_set(
        &make_req(r#"{"sendopts":"0x37:010306\n0x3c:4354"}"#),
        &tx,
        &board,
        "ipoe-sendopts-str",
    );
    assert_eq!(sendopts_str.status, 200, "{}", resp_body(&sendopts_str));
    assert!(
        resp_body(&handle_wan_iptv_get(Some(&sys), &tx, &board))
            .contains(r#""sendopts":["0x37:010306","0x3c:4354"]"#)
    );
    let bad_reqopts = handle_wan_iptv_set(
        &make_req(r#"{"reqopts":"1 3 abc;id"}"#),
        &tx,
        &board,
        "ipoe-bad-reqopts",
    );
    assert_eq!(bad_reqopts.status, 400);
    let bad_sendopts_type = handle_wan_iptv_set(
        &make_req(r#"{"sendopts":123}"#),
        &tx,
        &board,
        "ipoe-bad-sendopts",
    );
    assert_eq!(bad_sendopts_type.status, 400);

    // 2. auth_type="hex": valid prefixes accepted, invalid/odd/empty rejected
    let hex_ok = handle_wan_iptv_set(
        &make_req(
            r#"{"enabled":true,"preset":"ipoe_route","auth_type":"hex",
                "opt60_hex":"0x3c:43:54-43 49505456"}"#,
        ),
        &tx,
        &board,
        "ipoe-hex-ok",
    );
    assert_eq!(hex_ok.status, 200, "{}", resp_body(&hex_ok));
    assert!(
        resp_body(&handle_wan_iptv_get(Some(&sys), &tx, &board))
            .contains(r#""auth_type":"hex""#)
    );
    for bad_hex in [
        r#"{"opt60_hex":"0x3c:ZZ"}"#,
        r#"{"opt60_hex":"0x3c:123"}"#,
        r#"{"opt60_hex":"60:abc"}"#,
        r#"{"enabled":true,"preset":"ipoe_route","auth_type":"hex","opt60_hex":""}"#,
        r#"{"enabled":true,"preset":"ipoe_bridge","bridge_router_ipoe":true,"auth_type":"hex","opt60_hex":""}"#,
    ] {
        let r = handle_wan_iptv_set(&make_req(bad_hex), &tx, &board, "ipoe-hex-bad");
        assert_eq!(r.status, 400, "{bad_hex}: {}", resp_body(&r));
    }
    // Pure L2 bridge (bridge_router_ipoe=false) allows empty opt60_hex
    let bridge_pure = handle_wan_iptv_set(
        &make_req(
            r#"{"enabled":true,"preset":"ipoe_bridge","bridge_router_ipoe":false,
                "auth_type":"hex","opt60_hex":"","lan_ports":["lan3"]}"#,
        ),
        &tx,
        &board,
        "ipoe-hex-bridge-l2",
    );
    assert_eq!(bridge_pure.status, 200, "{}", resp_body(&bridge_pure));

    // 3. auth_type="auth": tlv_md5, auth_user, auth_pass never leaked in GET/POST/TSV, clear_auth_pass
    let auth_empty_user = handle_wan_iptv_set(
        &make_req(r#"{"enabled":true,"preset":"ipoe_route","auth_type":"auth","auth_user":""}"#),
        &tx,
        &board,
        "ipoe-auth-empty",
    );
    assert_eq!(auth_empty_user.status, 400);
    let auth_ok = handle_wan_iptv_set(
        &make_req(
            r#"{"enabled":true,"preset":"ipoe_route","auth_type":"auth","auth_algo":"tlv_md5",
                "auth_vendor":"ZTEIPTV","auth_user":"iptv_u1","auth_pass":"Opt60TopSecret!",
                "auth_template":"{vendor}|{user}|{md5_user_pass}"}"#,
        ),
        &tx,
        &board,
        "ipoe-auth-ok",
    );
    assert_eq!(auth_ok.status, 200, "{}", resp_body(&auth_ok));
    let auth_sb = resp_body(&auth_ok);
    assert!(auth_sb.contains(r#""auth_type":"auth""#), "{auth_sb}");
    assert!(auth_sb.contains(r#""has_auth_pass":true"#), "{auth_sb}");
    assert!(!auth_sb.contains("Opt60TopSecret!"), "auth_pass echoed in POST!");
    let tsv = fs::read_to_string(tx.join("iptv_preset.tsv")).unwrap();
    assert!(!tsv.contains("Opt60TopSecret!"), "auth_pass leaked to TSV!");
    let auth_get = resp_body(&handle_wan_iptv_get(Some(&sys), &tx, &board));
    assert!(auth_get.contains(r#""auth_type":"auth""#), "{auth_get}");
    assert!(auth_get.contains(r#""auth_algo":"tlv_md5""#), "{auth_get}");
    assert!(auth_get.contains(r#""auth_vendor":"ZTEIPTV""#), "{auth_get}");
    assert!(auth_get.contains(r#""auth_user":"iptv_u1""#), "{auth_get}");
    assert!(auth_get.contains(r#""has_auth_pass":true"#), "{auth_get}");
    assert!(
        auth_get.contains(r#""auth_template":"{vendor}|{user}|{md5_user_pass}""#),
        "{auth_get}"
    );
    assert!(!auth_get.contains("Opt60TopSecret!"), "auth_pass leaked in GET!");
    let auth_clr = handle_wan_iptv_set(
        &make_req(r#"{"clear_auth_pass":true}"#),
        &tx,
        &board,
        "ipoe-auth-clr",
    );
    assert_eq!(auth_clr.status, 200);
    assert!(
        resp_body(&handle_wan_iptv_get(Some(&sys), &tx, &board))
            .contains(r#""has_auth_pass":false"#)
    );
    let bad_algo = handle_wan_iptv_set(
        &make_req(r#"{"auth_algo":"sha999"}"#),
        &tx,
        &board,
        "ipoe-bad-algo",
    );
    assert_eq!(bad_algo.status, 400);

    // 4. auth_type="static_unauth": valid IPv4 & contiguous mask accepted, invalid rejected
    let static_ok = handle_wan_iptv_set(
        &make_req(
            r#"{"enabled":true,"preset":"ipoe_route","auth_type":"static_unauth",
                "static_ipaddr":"10.250.1.2","static_netmask":"255.255.255.252",
                "static_gateway":"10.250.1.1"}"#,
        ),
        &tx,
        &board,
        "ipoe-static-ok",
    );
    assert_eq!(static_ok.status, 200, "{}", resp_body(&static_ok));
    let static_get = resp_body(&handle_wan_iptv_get(Some(&sys), &tx, &board));
    assert!(static_get.contains(r#""auth_type":"static_unauth""#), "{static_get}");
    assert!(static_get.contains(r#""static_ipaddr":"10.250.1.2""#), "{static_get}");
    assert!(static_get.contains(r#""static_netmask":"255.255.255.252""#), "{static_get}");
    assert!(static_get.contains(r#""static_gateway":"10.250.1.1""#), "{static_get}");
    for bad_static in [
        r#"{"static_ipaddr":"999.1.1.1"}"#,
        r#"{"static_netmask":"255.0.255.0"}"#,
        r#"{"static_gateway":"not-an-ip"}"#,
    ] {
        let r = handle_wan_iptv_set(&make_req(bad_static), &tx, &board, "ipoe-static-bad");
        assert_eq!(r.status, 400, "{bad_static}: {}", resp_body(&r));
    }

    // 5. bridge_router_ipoe + sync_opt121_main + vlan_prio + mcast_prio + pppoe_service/mtu/mcast_mode
    let bridge_opts = handle_wan_iptv_set(
        &make_req(
            r#"{"enabled":true,"preset":"ipoe_bridge","lan_ports":["lan2"],
                "bridge_router_ipoe":true,"sync_opt121_main":true,
                "vlan_prio":"4","mcast_prio":5,"pppoe_service":"IPTV-SVC",
                "pppoe_mtu":1480,"pppoe_mcast_mode":"vlan"}"#,
        ),
        &tx,
        &board,
        "ipoe-bridge-opts",
    );
    assert_eq!(bridge_opts.status, 200, "{}", resp_body(&bridge_opts));
    assert!(resp_body(&bridge_opts).contains(r#""bridge_router_ipoe":true"#));
    let bridge_get = resp_body(&handle_wan_iptv_get(Some(&sys), &tx, &board));
    assert!(bridge_get.contains(r#""bridge_router_ipoe":true"#), "{bridge_get}");
    assert!(bridge_get.contains(r#""sync_opt121_main":true"#), "{bridge_get}");
    assert!(bridge_get.contains(r#""vlan_prio":"4""#), "{bridge_get}");
    assert!(bridge_get.contains(r#""mcast_prio":"5""#), "{bridge_get}");
    assert!(bridge_get.contains(r#""pppoe_service":"IPTV-SVC""#), "{bridge_get}");
    assert!(bridge_get.contains(r#""pppoe_mtu":"1480""#), "{bridge_get}");
    assert!(bridge_get.contains(r#""pppoe_mcast_mode":"vlan""#), "{bridge_get}");
    assert_eq!(
        handle_wan_iptv_set(&make_req(r#"{"vlan_prio":"8"}"#), &tx, &board, "bad-prio").status,
        400
    );
    assert_eq!(
        handle_wan_iptv_set(&make_req(r#"{"pppoe_mtu":"500"}"#), &tx, &board, "bad-mtu").status,
        400
    );
    assert_eq!(
        handle_wan_iptv_set(
            &make_req(r#"{"pppoe_mcast_mode":"bridge"}"#),
            &tx,
            &board,
            "bad-mm"
        )
        .status,
        400
    );

    // Explicit auth_type wins over preset="pppoe_auth"
    let precedence = handle_wan_iptv_set(
        &make_req(r#"{"preset":"pppoe_auth","auth_type":"ascii","vendorid":"OverrideCTC"}"#),
        &tx,
        &board,
        "ipoe-prec",
    );
    assert_eq!(precedence.status, 200, "{}", resp_body(&precedence));
    assert!(resp_body(&precedence).contains(r#""auth_type":"ascii""#));
    assert!(resp_body(&precedence).contains(r#""pppoe_enabled":false"#));

    // 6. action="renew" offline response
    let renew = handle_wan_iptv_set(
        &make_req(r#"{"action":"renew"}"#),
        &tx,
        &board,
        "ipoe-renew",
    );
    assert_eq!(renew.status, 200, "{}", resp_body(&renew));
    let rb = resp_body(&renew);
    assert!(rb.contains(r#""ok":true"#), "{rb}");
    assert!(rb.contains(r#""action":"renew""#), "{rb}");
    assert!(rb.contains(r#""applied_live":false"#), "{rb}");

    // 7. Live /var/run/zte-iptv/lease.env + opt121.routes parsing in GET /api/wan/iptv
    fs::write(
        sys.join("var/run/zte-iptv/lease.env"),
        "proto=dhcp\nl3_device=pon.45\nip=10.10.20.30\nmask=24\nrouter=10.10.20.1 10.10.20.2\n",
    )
    .unwrap();
    fs::write(
        sys.join("var/run/zte-iptv/opt121.routes"),
        "10.0.0.0/8 10.10.20.1\n\n172.16.0.0/12 10.10.20.1\n",
    )
    .unwrap();
    let live_get = resp_body(&handle_wan_iptv_get(Some(&sys), &tx, &board));
    assert!(live_get.contains(r#""ipoe_up":true"#), "{live_get}");
    assert!(live_get.contains(r#""ipoe_ip":"10.10.20.30""#), "{live_get}");
    assert!(live_get.contains(r#""ipoe_gw":"10.10.20.1""#), "{live_get}");
    assert!(live_get.contains(r#""ipoe_proto":"dhcp""#), "{live_get}");
    assert!(live_get.contains(r#""ipoe_dev":"pon.45""#), "{live_get}");
    assert!(live_get.contains(r#""opt121_routes":2"#), "{live_get}");

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn iptv_codex_polish_laa_mac_migration_and_enabled_mode_default() {
    let dir = temp_dir("iptv_codex_polish");
    let sys = dir.join("sys");
    let tx = dir.join("tx");
    fs::create_dir_all(sys.join("etc/config")).unwrap();
    fs::create_dir_all(&tx).unwrap();
    let board = BoardCapabilities::g100s_17n3();

    // 1. Partial PPPoE POST preserves existing MAC and uses live UCI vlan_id when missing
    assert_eq!(
        resolve_iptv_laa_mac(false, None, true, Some("02:de:ad:be:ef:01"), &board, 43),
        Ok(None)
    );
    let mac_v43 = resolve_iptv_laa_mac(false, None, true, None, &board, 43)
        .unwrap()
        .expect("derived MAC for vlan 43");
    let mac_v45 = resolve_iptv_laa_mac(false, None, true, None, &board, 45)
        .unwrap()
        .expect("derived MAC for vlan 45");
    assert_ne!(mac_v43, mac_v45);

    // 2. Legacy PPPoE password migration precedence & guards
    assert_eq!(
        select_migrated_pppoe_pass("pppoe", false, None, None, Some("uci_old"), Some("net_old")),
        Some("uci_old")
    );
    assert_eq!(
        select_migrated_pppoe_pass("pppoe", false, Some(""), Some(""), None, Some("net_old")),
        Some("net_old")
    );
    assert_eq!(
        select_migrated_pppoe_pass("pppoe", false, None, Some("curr"), Some("uci_old"), Some("net_old")),
        None
    );
    assert_eq!(
        select_migrated_pppoe_pass("pppoe", false, Some("new"), None, Some("uci_old"), Some("net_old")),
        None
    );
    assert_eq!(
        select_migrated_pppoe_pass("pppoe", true, None, None, Some("uci_old"), Some("net_old")),
        None
    );
    assert_eq!(
        select_migrated_pppoe_pass("none", false, None, None, Some("uci_old"), Some("net_old")),
        None
    );

    // 3. GET mode default matches apply.rs when enabled & mode missing, keeps ipoe_bridge when disabled
    let iptv_cfg = sys.join("etc/config/zte_iptv");
    fs::write(&iptv_cfg, "config iptv 'main'\n\toption enabled '1'\n\toption auth_type 'none'\n").unwrap();
    let en_get = resp_body(&handle_wan_iptv_get(Some(&sys), &tx, &board));
    assert!(en_get.contains(r#""preset":"ipoe_wan_only""#), "{en_get}");
    assert!(en_get.contains(r#""mode":"ipoe_wan_only""#), "{en_get}");

    fs::write(&iptv_cfg, "config iptv 'main'\n\toption enabled '0'\n\toption auth_type 'none'\n").unwrap();
    let dis_get = resp_body(&handle_wan_iptv_get(Some(&sys), &tx, &board));
    assert!(dis_get.contains(r#""preset":"ipoe_bridge""#), "{dis_get}");
    assert!(dis_get.contains(r#""mode":"ipoe_bridge""#), "{dis_get}");

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn wave3_interfaces_set_atomic_network_firewall_bundle_redirect_url_sfp_sysfs_and_class_b() {
    let dir = temp_dir("w3_ifaces_tx");
    let sys = dir.join("sys");
    let tx = dir.join("tx");
    fs::create_dir_all(sys.join("etc/config")).unwrap();
    fs::create_dir_all(sys.join("sys/bus/spi/devices/spi1.0")).unwrap();
    fs::create_dir_all(sys.join("sys/class/net/lan1")).unwrap();
    fs::create_dir_all(&tx).unwrap();

    let base_net = "\
config globals 'globals'
\toption packet_steering '0'

config device
\toption name 'br-lan'
\toption type 'bridge'
\tlist ports 'lan1'

config interface 'lan'
\toption device 'br-lan'
\toption proto 'static'
\toption ipaddr '192.168.10.1'
\toption netmask '255.255.255.0'

config interface 'wan'
\toption device 'pon.41'
\toption proto 'pppoe'
\toption username 'ct10000'
";
    let base_fw = "\
config defaults
\toption input 'REJECT'
\toption output 'ACCEPT'
\toption forward 'REJECT'

config zone
\toption name 'lan'
\tlist network 'lan'
\toption input 'ACCEPT'
\toption output 'ACCEPT'
\toption forward 'ACCEPT'

config zone
\toption name 'wan'
\tlist network 'wan'
\toption input 'REJECT'
\toption output 'ACCEPT'
\toption forward 'REJECT'
";
    let net_path = sys.join("etc/config/network");
    let fw_path = sys.join("etc/config/firewall");
    let sfp_path = sys.join("sys/bus/spi/devices/spi1.0/sfp_combo");
    fs::write(&net_path, base_net).unwrap();
    fs::write(&fw_path, base_fw).unwrap();
    fs::write(&sfp_path, "mode=auto active=eth present=1 link=1 speed=2500\n").unwrap();
    let board = BoardCapabilities::g100p_17n6();

    // 1. Class B save_globals -> updates /etc/config/network with ZERO /tmp/ferro-net-tx!
    let glob = handle_wan_interfaces_set_with_sysroot(
        &make_req(r#"{"action":"save_globals","packet_steering":"1","steering_flows":"128"}"#),
        Some(&sys),
        &tx,
        &board,
        "w3-glob",
    );
    assert_eq!(glob.status, 200, "{}", resp_body(&glob));
    assert!(!resp_body(&glob).contains(r#""confirm_required":true"#));
    assert!(!ferro_common::tx::tx_dir_path(Some(&sys)).exists());
    assert!(fs::read_to_string(&net_path).unwrap().contains("option packet_steering '1'"));

    // Reset baseline for Class A tests
    fs::write(&net_path, base_net).unwrap();

    // 2. Class A save on `lan` changing IP -> sets `redirect_url` & emits flat + nested `tx`!
    let mut lan_req = make_req(r#"{"action":"save","name":"lan","proto":"static","ipaddr":"192.168.50.1"}"#);
    lan_req.headers.insert("host".to_string(), "192.168.10.1:8080".to_string());
    let lan_resp = handle_wan_interfaces_set_with_sysroot(&lan_req, Some(&sys), &tx, &board, "w3-lan");
    assert_eq!(lan_resp.status, 200, "{}", resp_body(&lan_resp));
    let lb = resp_body(&lan_resp);
    assert!(lb.contains(r#""redirect_url":"http://192.168.50.1:8080/""#), "{lb}");
    assert!(lb.contains(r#""tx":{"id":""#), "{lb}");
    let lan_tx = extract_json_string(&lb, "tx_id").expect("lan tx_id");
    assert_eq!(
        handle_wan_interfaces_set_with_sysroot(
            &make_req(&format!(r#"{{"action":"rollback_tx","tx_id":"{lan_tx}"}}"#)),
            Some(&sys),
            &tx,
            &board,
            "w3-lan-rb"
        )
        .status,
        200
    );
    assert_eq!(fs::read_to_string(&net_path).unwrap(), base_net);

    // 3. Class A create WAN2 with zone='wan' -> atomically bundles BOTH network + firewall!
    let wan2 = handle_wan_interfaces_set_with_sysroot(
        &make_req(r#"{"action":"create","name":"wan2","proto":"dhcp","device":"lan5","zone":"wan"}"#),
        Some(&sys),
        &tx,
        &board,
        "w3-wan2",
    );
    assert_eq!(wan2.status, 200, "{}", resp_body(&wan2));
    let w2b = resp_body(&wan2);
    let w2_tx = extract_json_string(&w2b, "tx_id").expect("wan2 tx_id");
    assert!(w2b.contains(r#""confirm_required":true"#), "{w2b}");
    assert!(fs::read_to_string(&net_path).unwrap().contains("config interface 'wan2'"));
    assert!(fs::read_to_string(&fw_path).unwrap().contains("list network 'wan2'"));
    // Rollback atomically restores BOTH /etc/config/network AND /etc/config/firewall!
    assert_eq!(
        handle_wan_interfaces_set_with_sysroot(
            &make_req(&format!(r#"{{"action":"rollback_tx","tx_id":"{w2_tx}"}}"#)),
            Some(&sys),
            &tx,
            &board,
            "w3-wan2-rb"
        )
        .status,
        200
    );
    assert_eq!(fs::read_to_string(&net_path).unwrap(), base_net);
    assert_eq!(fs::read_to_string(&fw_path).unwrap(), base_fw);

    // 4. Class A set_sfp_combo -> updates network.globals.sfp_combo + sysfs, rollback restores BOTH!
    let sfp_resp = handle_wan_interfaces_set_with_sysroot(
        &make_req(r#"{"action":"set_sfp_combo","mode":"hsgmii"}"#),
        Some(&sys),
        &tx,
        &board,
        "w3-sfp",
    );
    assert_eq!(sfp_resp.status, 200, "{}", resp_body(&sfp_resp));
    let sb = resp_body(&sfp_resp);
    let sfp_tx = extract_json_string(&sb, "tx_id").expect("sfp tx_id");
    assert!(sb.contains(r#""confirm_required":true"#), "{sb}");
    assert!(fs::read_to_string(&net_path).unwrap().contains("option sfp_combo 'hsgmii'"));
    assert_eq!(fs::read_to_string(&sfp_path).unwrap().trim(), "hsgmii");
    assert_eq!(
        handle_wan_interfaces_set_with_sysroot(
            &make_req(&format!(r#"{{"action":"rollback_tx","tx_id":"{sfp_tx}"}}"#)),
            Some(&sys),
            &tx,
            &board,
            "w3-sfp-rb"
        )
        .status,
        200
    );
    assert_eq!(fs::read_to_string(&net_path).unwrap(), base_net);
    assert_eq!(fs::read_to_string(&sfp_path).unwrap().trim(), "auto");

    // 5. Pre-commit schema rejection (invalid LAN IP 0.0.0.0) -> 400 with 0 disk writes!
    let bad_lan = handle_wan_interfaces_set_with_sysroot(
        &make_req(r#"{"action":"save","name":"lan","proto":"static","ipaddr":"0.0.0.0"}"#),
        Some(&sys),
        &tx,
        &board,
        "w3-bad-lan",
    );
    assert_eq!(bad_lan.status, 400, "{}", resp_body(&bad_lan));
    assert_eq!(fs::read_to_string(&net_path).unwrap(), base_net);

    let _ = fs::remove_dir_all(&dir);
}
