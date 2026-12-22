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
use super::interfaces_get::{handle_wan_interfaces_get, handle_wan_ipv6};
use super::interfaces_set::{
    handle_wan_interfaces_set, handle_wan_interfaces_set_with_sysroot,
    validate_interface_zone_transition,
};
use super::iptv::{handle_wan_iptv_get, handle_wan_iptv_set};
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
config interface 'lan'
\toption device 'br-lan'
\toption proto 'static'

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
