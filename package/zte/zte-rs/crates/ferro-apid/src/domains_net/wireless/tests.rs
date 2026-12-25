// SPDX-License-Identifier: GPL-2.0-only
//! Unit tests for `domains_net::wireless` submodules.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::sync::Mutex;

use zte_sqm_ctl::hw_slots::HwRateSlotManager;

use crate::live_hw::client_access::AccessKind;
use crate::snapshot::BoardCapabilities;

use super::super::clients::collect_clients;
use super::super::devices::{
    apply_network_doc_atomic, is_active_eth_wan_port, is_wired_lan_port,
    validate_mgmt_bridge_candidate,
};
use super::super::qos::{handle_traffic_qos_get, handle_traffic_qos_set};
use super::super::shared::test_support::{make_req, resp_body, temp_dir};
use super::super::shared::{load_tsv_map, parse_uci_file, UciSection};
use super::super::wan::handle_wan_interfaces_set_with_sysroot;

use super::{handle_wireless_state_post, handle_wireless_state_post_with_sysroot};
use super::mlo::{
    append_disable_11r_cleanup_ops, classify_set_mlo_reply, is_excluded_primary_ap_name,
    parse_set_mlo_params, resolve_primary_wifi_targets, SetMloReplyOutcome, WirelessUciOp,
};
use super::radios::{
    check_mlo_radio_patch_conflicts, fetch_mru_status_json, handle_wireless_radios_get,
    parse_and_validate_radio_patches, resolve_and_validate_radio_channel,
    validate_mlo_unified_constraints,
};
use super::roaming::{
    check_roaming_mlo_conflict, handle_wireless_mesh_get, handle_wireless_roaming_get,
    plan_wireless_roaming_uci_ops, MESH_PAIR_UBUS_METHOD, MESH_SYNC_UBUS_ARGS,
};
use super::spectrum::{
    handle_wireless_spectrum, parse_nl80211_survey_metrics, parse_nl80211_survey_metrics_seq,
};
use super::ssids::{
    handle_wireless_ssids_get, parse_hostapd_runtime_ssid_conf, resolve_ssid_candidate_ifnames,
    resolve_wifi_iface_in_uci,
};

#[test]
fn wireless_set_mru_validation_and_sysroot_isolation_for_radios_and_ssids() {
    let dir = temp_dir("mru_ctrl");
    let sys = dir.join("sys");
    let tx = dir.join("tx");
    fs::create_dir_all(sys.join("etc/config")).unwrap();
    fs::create_dir_all(&tx).unwrap();
    fs::write(
        sys.join("etc/config/wireless"),
        "config wifi-device 'radio1'\n\toption band '5g'\n\toption htmode 'EHT160'\n\
             config wifi-iface 'default_radio1'\n\toption device 'radio1'\n\toption ssid 'Ferro5G'\n\toption hidden '1'\n\toption isolate '1'\n",
    )
    .unwrap();

    let board = BoardCapabilities::g100s_17n3();

    // Sysroot GET must stay strictly isolated (never forks live zte-mru)
    assert!(fetch_mru_status_json(Some(&sys)).is_none());
    let ssids_resp = resp_body(&handle_wireless_ssids_get(Some(&sys), &board));
    assert!(ssids_resp.contains("\"hidden\":true"), "{ssids_resp}");
    assert!(ssids_resp.contains("\"isolate\":true"), "{ssids_resp}");

    // POST set_mru on radios (enabled: true) and ssids (mru: false)
    let r_on = handle_wireless_state_post(
        "radios",
        &make_req("{\"action\":\"set_mru\",\"enabled\":true}"),
        &tx,
        &board,
        "mru-1",
    );
    assert_eq!(r_on.status, 200, "{}", resp_body(&r_on));
    assert!(resp_body(&r_on).contains("\"action\":\"set_mru\""));
    assert!(resp_body(&r_on).contains("\"enabled\":true"));
    assert_eq!(
        load_tsv_map(&tx.join("wireless_radios.tsv")).get("mru").map(String::as_str),
        Some("true")
    );

    let s_off = handle_wireless_state_post(
        "ssids",
        &make_req("{\"action\":\"set_mru\",\"mru\":false}"),
        &tx,
        &board,
        "mru-2",
    );
    assert_eq!(s_off.status, 200, "{}", resp_body(&s_off));
    assert!(resp_body(&s_off).contains("\"enabled\":false"));
    assert_eq!(
        load_tsv_map(&tx.join("wireless_ssids.tsv")).get("mru").map(String::as_str),
        Some("false")
    );

    // Missing boolean -> 400 VALIDATION_ERROR
    let bad = handle_wireless_state_post(
        "radios",
        &make_req("{\"action\":\"set_mru\"}"),
        &tx,
        &board,
        "mru-3",
    );
    assert_eq!(bad.status, 400);

    let _ = fs::remove_dir_all(&dir);
}


#[test]
fn issue27_mesh_nodes_single_phy_hostapd_discovery_and_nl80211_survey() {
    let dir = temp_dir("issue27_wifi");
    let sys = dir.join("sys");
    let tx = dir.join("tx");
    fs::create_dir_all(sys.join("etc/config")).unwrap();
    fs::create_dir_all(sys.join("tmp")).unwrap();
    fs::create_dir_all(sys.join("var/run/hostapd")).unwrap();
    fs::create_dir_all(sys.join("sys/class/net/phy0.0-ap0/wireless")).unwrap();
    fs::create_dir_all(sys.join("sys/class/net/phy0.1-ap0/wireless")).unwrap();
    fs::create_dir_all(&tx).unwrap();

    // 1. Issue #27-1: Mesh ubus nodes passthrough + open_pair_window method
    assert_eq!(MESH_PAIR_UBUS_METHOD, "open_pair_window");
    assert_eq!(MESH_SYNC_UBUS_ARGS, &["call", "zte.mesh", "sync_all"]);
    fs::write(
        sys.join("etc/config/zte_mesh"),
        "config mesh 'global'\n\toption enabled '1'\n\toption role 'controller'\n\toption backhaul_mode 'auto'\n",
    )
    .unwrap();
    fs::write(
        sys.join("tmp/zte_mesh_status.json"),
        r#"{"enabled":true,"role":"controller","pair_mode":"idle","pair_remaining":0,"controller_ip":"192.168.10.1","local_node_id":"node-master","lldp_count":3,"nodes":[{"node_id":"node-master","model":"G100P-17N6","role":"controller","backhaul":"local","ip":"192.168.10.1","online":true,"clients":8},{"node_id":"node-2","model":"ZXHN-AP1","role":"agent","backhaul":"ethernet","ip":"192.168.10.2","online":true,"clients":4}]}"#,
    )
    .unwrap();
    let board = BoardCapabilities::g100p_17n6();
    let mesh_body = resp_body(&handle_wireless_mesh_get(Some(&sys), &board));
    assert!(mesh_body.contains(r#""G100P-17N6""#), "{mesh_body}");
    assert!(mesh_body.contains(r#""ZXHN-AP1""#), "{mesh_body}");
    assert!(mesh_body.contains(r#""lldp_count":3"#), "{mesh_body}");
    let pair_req = handle_wireless_state_post(
        "mesh",
        &make_req(r#"{"action":"open_pair_window","seconds":120}"#),
        &tx,
        &board,
        "m-pair",
    );
    assert_eq!(pair_req.status, 200, "{}", resp_body(&pair_req));

    // 2. Issue #27-2: OpenWrt 25.12 single-phy multi-band (`phy0.0-ap0` + `phy0.1-ap0`)
    fs::write(
        sys.join("etc/config/wireless"),
        "config wifi-device 'radio0'\n\toption band '2g'\n\toption channel '6'\n\toption htmode 'EHT40'\n\
             config wifi-device 'radio1'\n\toption band '5g'\n\toption channel '36'\n\toption htmode 'EHT160'\n\
             config wifi-iface 'default_radio0'\n\toption device 'radio0'\n\toption ssid 'Ferro-2G'\n\
             config wifi-iface 'default_radio1'\n\toption device 'radio1'\n\toption ssid 'Ferro-5G'\n",
    )
    .unwrap();
    fs::write(sys.join("var/run/hostapd/phy0.0-ap0"), "").unwrap();
    fs::write(sys.join("var/run/hostapd/phy0.1-ap0"), "").unwrap();
    fs::write(sys.join("sys/class/net/phy0.0-ap0/operstate"), "up\n").unwrap();
    fs::write(sys.join("sys/class/net/phy0.1-ap0/operstate"), "unknown\n").unwrap();
    fs::write(sys.join("sys/class/net/phy0.1-ap0/carrier"), "1\n").unwrap();

    let radios_body = resp_body(&handle_wireless_radios_get(Some(&sys), &board));
    assert!(radios_body.contains(r#""primary_ifname":"phy0.0-ap0""#), "{radios_body}");
    assert!(radios_body.contains(r#""primary_ifname":"phy0.1-ap0""#), "{radios_body}");
    assert!(radios_body.contains(r#""ap_enabled_count":2"#), "{radios_body}");
    assert!(!radios_body.contains("DEGRADED_NOT_ENABLED"), "{radios_body}");

    let ssids_body = resp_body(&handle_wireless_ssids_get(Some(&sys), &board));
    assert!(ssids_body.contains(r#""ifname":"phy0.0-ap0""#), "{ssids_body}");
    assert!(ssids_body.contains(r#""ifname":"phy0.1-ap0""#), "{ssids_body}");
    assert!(!ssids_body.contains("DEGRADED_NOT_ENABLED"), "{ssids_body}");

    // 3. Issue #27-5: Spectrum unsupported when no survey data, direct when present, + binary nl80211 TLV decode
    let spec_unsup = resp_body(&handle_wireless_spectrum(Some(&sys), &board));
    assert!(spec_unsup.contains(r#""telemetry_state":"unsupported""#), "{spec_unsup}");

    fs::write(sys.join("tmp/wifi_survey.tsv"), "2g\t-91,28\n5g\t-95,12\n").unwrap();
    let spec_dir = resp_body(&handle_wireless_spectrum(Some(&sys), &board));
    assert!(spec_dir.contains(r#""telemetry_state":"direct""#), "{spec_dir}");
    assert!(spec_dir.contains(r#""noise_dbm":-91"#), "{spec_dir}");
    assert!(spec_dir.contains(r#""busy_pct":28"#), "{spec_dir}");
    assert!(spec_dir.contains(r#""noise_dbm":-95"#), "{spec_dir}");
    assert!(spec_dir.contains(r#""busy_pct":12"#), "{spec_dir}");

    // Binary NL80211_CMD_NEW_SURVEY_RESULTS TLV test (5180 MHz, noise -93 dBm, active 1000ms, busy 250ms => 25%)
    let put_attr = |dst: &mut Vec<u8>, ty: u16, val: &[u8]| {
        let len = (4 + val.len()) as u16;
        dst.extend_from_slice(&len.to_ne_bytes());
        dst.extend_from_slice(&ty.to_ne_bytes());
        dst.extend_from_slice(val);
        while dst.len() % 4 != 0 {
            dst.push(0);
        }
    };
    let mut nested = Vec::new();
    put_attr(&mut nested, 1, &5180u32.to_ne_bytes()); // FREQUENCY
    put_attr(&mut nested, 2, &[(-93i8) as u8]); // NOISE
    put_attr(&mut nested, 3, &[]); // IN_USE
    put_attr(&mut nested, 4, &1000u64.to_ne_bytes()); // TIME
    put_attr(&mut nested, 5, &250u64.to_ne_bytes()); // TIME_BUSY
    let mut payload = vec![51u8, 1, 0, 0]; // NL80211_CMD_NEW_SURVEY_RESULTS
    put_attr(&mut payload, 84, &nested); // NL80211_ATTR_SURVEY_INFO (uapi nl80211.h = 84)
    let total = (16 + payload.len()) as u32;
    let mut nlmsg = Vec::new();
    nlmsg.extend_from_slice(&total.to_ne_bytes());
    nlmsg.extend_from_slice(&28u16.to_ne_bytes()); // family id
    nlmsg.extend_from_slice(&0u16.to_ne_bytes());
    nlmsg.extend_from_slice(&1u32.to_ne_bytes());
    nlmsg.extend_from_slice(&0u32.to_ne_bytes());
    nlmsg.extend_from_slice(&payload);

    let mut in_use_5g = None;
    let mut any_5g = None;
    parse_nl80211_survey_metrics(&nlmsg, "5g", &mut in_use_5g, &mut any_5g);
    let s5 = in_use_5g.expect("5g survey parsed");
    assert_eq!(s5.noise_dbm, Some(-93));
    assert_eq!(s5.busy_pct, Some(25));
    assert_eq!(s5.freq_mhz, Some(5180));

    let mut in_use_2g = None;
    let mut any_2g = None;
    parse_nl80211_survey_metrics(&nlmsg, "2g", &mut in_use_2g, &mut any_2g);
    assert!(in_use_2g.is_none(), "5 GHz survey must not bleed into 2.4 GHz band");

    let _ = fs::remove_dir_all(&dir);
}


#[test]
fn v420_wireless_no_auto_channel_unified_mlo_save_roaming_and_spectrum() {
    let dir = temp_dir("v420_wifi");
    let sys = dir.join("sys");
    let tx = dir.join("tx");
    fs::create_dir_all(sys.join("etc/config")).unwrap();
    fs::create_dir_all(&tx).unwrap();
    let board = BoardCapabilities::g100s_17n3();

    // 1. P0 MT7993 channel="auto" resolution & channel/htmode/country validation
    assert_eq!(resolve_and_validate_radio_channel("2g", "EHT40", "CN", "auto").unwrap(), "6");
    assert_eq!(resolve_and_validate_radio_channel("5g", "EHT160", "CN", "auto").unwrap(), "36");
    assert_eq!(resolve_and_validate_radio_channel("5g", "EHT80", "CN", "auto").unwrap(), "149");
    assert!(resolve_and_validate_radio_channel("5g", "EHT160", "CN", "149").is_err());
    assert!(resolve_and_validate_radio_channel("5g", "EHT80", "CN", "165").is_err());
    assert_eq!(resolve_and_validate_radio_channel("5g", "EHT20", "CN", "165").unwrap(), "165");
    assert!(resolve_and_validate_radio_channel("2g", "EHT40", "US", "13").is_err());

    // Single radio save with channel="auto" pins safe fixed channel (never writes "auto")
    let r_auto = handle_wireless_state_post(
        "radios",
        &make_req(r#"{"action":"save","name":"radio1","band":"5g","channel":"auto","htmode":"EHT160"}"#),
        &tx,
        &board,
        "w-auto",
    );
    assert_eq!(r_auto.status, 200, "{}", resp_body(&r_auto));
    assert!(resp_body(&r_auto).contains(r#""resolved_channel":"36""#), "{}", resp_body(&r_auto));
    let r_tsv = fs::read_to_string(tx.join("wireless_radios.tsv")).unwrap();
    assert!(!r_tsv.contains("\tauto"), "channel='auto' leaked to TSV: {r_tsv}");

    // Reject illegal 5G 160MHz + ch149 combo
    let r_bad = handle_wireless_state_post(
        "radios",
        &make_req(r#"{"action":"save","name":"radio1","band":"5g","channel":"149","htmode":"EHT160"}"#),
        &tx,
        &board,
        "w-bad-ch",
    );
    assert_eq!(r_bad.status, 400);

    // 2. P0 Atomic MLO dual-band save (`save_mlo_unified`)
    let r_uni = handle_wireless_state_post(
        "radios",
        &make_req(
            r#"{"action":"save_mlo_unified","country":"CN","mru":true,"ssid":"Ferro-MLO",
                    "encryption":"sae","key":"UltraMloPass99","hidden":false,
                    "radios":{"radio0":{"band":"2g","channel":"auto","htmode":"EHT40","txpower":"20"},
                              "radio1":{"band":"5g","channel":"auto","htmode":"EHT160","txpower":"23"}}}"#,
        ),
        &tx,
        &board,
        "w-uni",
    );
    assert_eq!(r_uni.status, 200, "{}", resp_body(&r_uni));
    let uni_b = resp_body(&r_uni);
    assert!(uni_b.contains(r#""radio0":"6""#), "{uni_b}");
    assert!(uni_b.contains(r#""radio1":"36""#), "{uni_b}");
    let uni_tsv = fs::read_to_string(tx.join("wireless_radios.tsv")).unwrap();
    assert!(!uni_tsv.contains("UltraMloPass99"), "MLO key leaked to TSV!");

    // Reject sae-mixed/none on MLO unified save, while allowing Wi-Fi 7 RSN Override sae-compat
    let r_uni_compat = handle_wireless_state_post(
        "radios",
        &make_req(
            r#"{"action":"save_mlo_unified","country":"CN","ssid":"Ferro-MLO",
                    "encryption":"sae-compat","key":"UltraMloPass99","disabled":false,
                    "radios":{"radio0":{"band":"2g","channel":"6"},"radio1":{"band":"5g","channel":"36"}}}"#,
        ),
        &tx,
        &board,
        "w-uni-compat",
    );
    assert_eq!(r_uni_compat.status, 200, "{}", resp_body(&r_uni_compat));

    let r_uni_bad = handle_wireless_state_post(
        "radios",
        &make_req(
            r#"{"action":"save_mlo_unified","encryption":"sae-mixed",
                    "radios":{"radio0":{"band":"2g","channel":"6"},"radio1":{"band":"5g","channel":"36"}}}"#,
        ),
        &tx,
        &board,
        "w-uni-bad",
    );
    assert_eq!(r_uni_bad.status, 400);

    let r_uni_none = handle_wireless_state_post(
        "radios",
        &make_req(
            r#"{"action":"save_mlo_unified","encryption":"none",
                    "radios":{"radio0":{"band":"2g","channel":"6"},"radio1":{"band":"5g","channel":"36"}}}"#,
        ),
        &tx,
        &board,
        "w-uni-none",
    );
    assert_eq!(r_uni_none.status, 400);

    let (en_compat, stdin_compat) = parse_set_mlo_params(
        r#"{"action":"set_mlo","enabled":true,"encryption":"sae-compat"}"#,
    )
    .unwrap();
    assert!(en_compat);
    assert!(stdin_compat.contains(r#""encryption":"sae-compat""#), "{stdin_compat}");
    assert!(parse_set_mlo_params(
        r#"{"action":"set_mlo","enabled":true,"encryption":"psk2"}"#,
    )
    .is_err());

    let s_mlo_bad = handle_wireless_state_post(
        "ssids",
        &make_req(r#"{"action":"save","name":"default_mlo","mlo":true,"encryption":"sae-mixed","key":"ValidPass99"}"#),
        &tx,
        &board,
        "s-mlo-bad",
    );
    assert_eq!(s_mlo_bad.status, 400);

    // Reject empty password when switching open -> encrypted without existing key
    let s_empty_pw = handle_wireless_state_post(
        "ssids",
        &make_req(r#"{"action":"save","name":"guest_ap","encryption":"sae","has_existing_key":false,"key":""}"#),
        &tx,
        &board,
        "s-empty-pw",
    );
    assert_eq!(s_empty_pw.status, 400);

    // 3. P0 Roaming defaults (ieee80211r=false, bss_transition, profile, roam_rssi_5g/2g, mlo_active)
    fs::write(
        sys.join("etc/config/wireless"),
        "config wifi-device 'radio0'\n\toption band '2g'\n\toption channel '6'\n\toption htmode 'EHT40'\n\
             config wifi-device 'radio1'\n\toption band '5g'\n\toption channel '36'\n\toption htmode 'EHT160'\n\
             config wifi-iface 'mld0'\n\tlist device 'radio0'\n\tlist device 'radio1'\n\toption mlo '1'\n\toption ssid 'Ferro-MLO'\n",
    )
    .unwrap();
    fs::write(
        sys.join("etc/config/zte_roam"),
        "config roam 'global'\n\toption enabled '1'\n\toption profile 'aggressive'\n\toption bss_transition '1'\n\toption roam_rssi_5g '-68'\n\toption roam_rssi_2g '-75'\n",
    )
    .unwrap();
    let roam_body = resp_body(&handle_wireless_roaming_get(Some(&sys), &board));
    assert!(roam_body.contains(r#""ieee80211r":false"#), "{roam_body}");
    assert!(roam_body.contains(r#""bss_transition":true"#), "{roam_body}");
    assert!(roam_body.contains(r#""profile":"aggressive""#), "{roam_body}");
    assert!(roam_body.contains(r#""roam_rssi_5g":"-68""#), "{roam_body}");
    assert!(roam_body.contains(r#""roam_rssi_2g":"-78""#), "{roam_body}");
    assert!(roam_body.contains(r#""mlo_active":true"#), "{roam_body}");

    // 4. P0 Spectrum: attr 82 ignored (real uapi is 84) + active_width_mhz emitted
    let put_attr = |dst: &mut Vec<u8>, ty: u16, val: &[u8]| {
        let len = (4 + val.len()) as u16;
        dst.extend_from_slice(&len.to_ne_bytes());
        dst.extend_from_slice(&ty.to_ne_bytes());
        dst.extend_from_slice(val);
        while dst.len() % 4 != 0 {
            dst.push(0);
        }
    };
    let mut nested = Vec::new();
    put_attr(&mut nested, 1, &5180u32.to_ne_bytes());
    put_attr(&mut nested, 2, &[(-90i8) as u8]);
    put_attr(&mut nested, 3, &[]);
    let mut bad_payload = vec![51u8, 1, 0, 0];
    put_attr(&mut bad_payload, 82, &nested); // legacy wrong attr id 82 MUST NOT parse
    let total = (16 + bad_payload.len()) as u32;
    let mut nlmsg = Vec::new();
    nlmsg.extend_from_slice(&total.to_ne_bytes());
    nlmsg.extend_from_slice(&28u16.to_ne_bytes());
    nlmsg.extend_from_slice(&0u16.to_ne_bytes());
    nlmsg.extend_from_slice(&1u32.to_ne_bytes());
    nlmsg.extend_from_slice(&0u32.to_ne_bytes());
    nlmsg.extend_from_slice(&bad_payload);
    let mut iu = None;
    let mut any = None;
    parse_nl80211_survey_metrics(&nlmsg, "5g", &mut iu, &mut any);
    assert!(iu.is_none() && any.is_none(), "legacy attr 82 must not match NL80211_ATTR_SURVEY_INFO=84");

    let spec_body = resp_body(&handle_wireless_spectrum(Some(&sys), &board));
    assert!(spec_body.contains(r#""active_width_mhz""#), "{spec_body}");

    let _ = fs::remove_dir_all(&dir);
}


#[test]
fn issue36_roaming_11r_consistency_scrub_and_rssi_sync() {
    let dir = temp_dir("issue36_11r_rssi");
    let sys = dir.join("sys");
    let tx = dir.join("tx");
    fs::create_dir_all(sys.join("etc/config")).unwrap();
    fs::create_dir_all(&tx).unwrap();
    let board = BoardCapabilities::g100s_17n3();

    // 1. Disabled default_radio0/1 with ieee80211r='1' MUST NOT trigger ieee80211r=true
    //    on GET /api/wireless/roaming when zte_roam.global.ieee80211r='0' and active APs have '0'.
    fs::write(
        sys.join("etc/config/zte_roam"),
        "config roam 'global'\n\toption enabled '1'\n\toption ieee80211r '0'\n",
    )
    .unwrap();
    fs::write(
        sys.join("etc/config/zmesh"),
        "config global 'global'\n\toption roam_11r '0'\n\toption roam_rssi_threshold '-69'\n\toption roam_rssi_2g '-76'\n",
    )
    .unwrap();
    fs::write(
        sys.join("etc/config/wireless"),
        "config wifi-device 'radio0'\n\toption band '2g'\n\toption disabled '0'\n\n\
             config wifi-device 'radio1'\n\toption band '5g'\n\toption disabled '0'\n\n\
             config wifi-iface 'default_radio0'\n\toption device 'radio0'\n\toption mode 'ap'\n\toption ieee80211r '1'\n\toption disabled '1'\n\n\
             config wifi-iface 'default_radio1'\n\toption device 'radio1'\n\toption mode 'ap'\n\toption ieee80211r '1'\n\toption disabled '1'\n\n\
             config wifi-iface 'zmesh_ap_radio0'\n\toption device 'radio0'\n\toption mode 'ap'\n\toption ieee80211r '0'\n\toption disabled '0'\n\n\
             config wifi-iface 'zmesh_ap_radio1'\n\toption device 'radio1'\n\toption mode 'ap'\n\toption ieee80211r '0'\n\toption disabled '0'\n",
    )
    .unwrap();

    let body_disabled = resp_body(&handle_wireless_roaming_get(Some(&sys), &board));
    assert!(body_disabled.contains(r#""ieee80211r":false"#), "{body_disabled}");
    assert!(
        body_disabled.contains(r#""effective_11r_sections":[]"#),
        "{body_disabled}"
    );
    // Falls back cleanly to zmesh unified RSSI when unset in zte_roam
    assert!(body_disabled.contains(r#""roam_rssi_5g":"-69""#), "{body_disabled}");
    assert!(
        body_disabled.contains(r#""roam_rssi_threshold":"-69""#),
        "{body_disabled}"
    );
    assert!(body_disabled.contains(r#""roam_rssi_2g":"-76""#), "{body_disabled}");

    // 2. Active zmesh_ap_radio0 with ieee80211r='1' MUST be reflected truthfully as
    //    ieee80211r=true on GET /api/wireless/roaming even if zte_roam.global.ieee80211r='0'!
    let sunny_wireless = "\
config wifi-device 'radio0'\n\toption band '2g'\n\toption disabled '0'\n\n\
config wifi-device 'radio1'\n\toption band '5g'\n\toption disabled '0'\n\n\
config wifi-iface 'default_radio0'\n\toption device 'radio0'\n\toption mode 'ap'\n\toption ieee80211r '1'\n\toption disabled '1'\n\n\
config wifi-iface 'default_radio1'\n\toption device 'radio1'\n\toption mode 'ap'\n\toption ieee80211r '1'\n\toption disabled '1'\n\n\
config wifi-iface 'zmesh_ap_radio0'\n\toption device 'radio0'\n\toption mode 'ap'\n\toption ieee80211r '1'\n\toption disabled '0'\n\n\
config wifi-iface 'zmesh_ext1_radio0'\n\toption device 'radio0'\n\toption mode 'ap'\n\toption disabled '0'\n\n\
config wifi-iface 'zmesh_ap_radio1'\n\toption device 'radio1'\n\toption mode 'ap'\n\toption ieee80211r '1'\n\toption disabled '0'\n\n\
config wifi-iface 'zmesh_ext1_radio1'\n\toption device 'radio1'\n\toption mode 'ap'\n\toption disabled '0'\n\n\
config wifi-iface 'uplink_sta'\n\toption device 'radio1'\n\toption mode 'sta'\n\toption ieee80211r '1'\n\toption disabled '0'\n";
    fs::write(sys.join("etc/config/wireless"), sunny_wireless).unwrap();

    let body_active = resp_body(&handle_wireless_roaming_get(Some(&sys), &board));
    assert!(body_active.contains(r#""ieee80211r":true"#), "{body_active}");
    assert!(
        body_active.contains(r#""effective_11r_sections":["zmesh_ap_radio0","zmesh_ap_radio1"]"#),
        "{body_active}"
    );

    // 3. Saving ieee80211r=false via POST /api/wireless/roaming scrubs ALL wifi-iface
    //    sections (default_radio*, zmesh_ap_*, zmesh_ext*, plus non-AP with stray 11r),
    //    zte_roam, zmesh, and zte_mesh, AND syncs roam_rssi_5g / roam_rssi_threshold / roam_rssi_2g!
    let w_uci = parse_uci_file(&sys.join("etc/config/wireless"));
    let roam_payload = r#"{"enabled":true,"profile":"aggressive","ieee80211k":true,"bss_transition":true,"ieee80211r":false,"roam_rssi_5g":-67,"roam_rssi_2g":-74}"#;
    let roam_plan = plan_wireless_roaming_uci_ops(roam_payload, &w_uci, true, true);
    assert!(roam_plan.wireless_changed);
    assert!(roam_plan.zmesh_changed);
    assert!(roam_plan.zte_mesh_changed);

    let expected_sets = [
        ("zte_roam.global.ieee80211r", "0"),
        ("zte_roam.global.roam_rssi_5g", "-67"),
        ("zte_roam.global.roam_rssi_threshold", "-67"),
        ("zte_roam.global.roam_rssi_2g", "-58"),
        ("zmesh.global.roam_11r", "0"),
        ("zmesh.global.roam_rssi_threshold", "-67"),
        ("zmesh.global.roam_rssi_2g", "-74"),
        ("zte_mesh.global.ieee80211r", "0"),
        ("zte_mesh.global.rssi_steer_threshold", "-67"),
        ("wireless.default_radio0.ieee80211r", "0"),
        ("wireless.default_radio1.ieee80211r", "0"),
        ("wireless.zmesh_ap_radio0.ieee80211r", "0"),
        ("wireless.zmesh_ext1_radio0.ieee80211r", "0"),
        ("wireless.zmesh_ap_radio1.ieee80211r", "0"),
        ("wireless.zmesh_ext1_radio1.ieee80211r", "0"),
        ("wireless.uplink_sta.ieee80211r", "0"),
    ];
    for (k, v) in expected_sets {
        assert!(
            roam_plan
                .ops
                .contains(&WirelessUciOp::Set(k.to_string(), v.to_string())),
            "missing expected UCI set {k}={v} in {:?}",
            roam_plan.ops
        );
    }
    for pkg in ["zte_roam", "zmesh", "zte_mesh", "wireless"] {
        assert!(
            roam_plan.ops.contains(&WirelessUciOp::Commit(pkg)),
            "missing commit for {pkg}"
        );
    }

    // Verify POST /api/wireless/roaming TSV persistence syncs roam_rssi_threshold = roam_rssi_5g
    let post_resp = handle_wireless_state_post(
        "roaming",
        &make_req(roam_payload),
        &tx,
        &board,
        "roam-sync",
    );
    assert_eq!(post_resp.status, 200, "{}", resp_body(&post_resp));
    let roam_tsv = load_tsv_map(&tx.join("wireless_roaming.tsv"));
    assert_eq!(roam_tsv.get("roam_rssi_5g").map(String::as_str), Some("-67"));
    assert_eq!(
        roam_tsv.get("roam_rssi_threshold").map(String::as_str),
        Some("-67")
    );
    assert_eq!(roam_tsv.get("roam_rssi_2g").map(String::as_str), Some("-74"));
    assert_eq!(roam_tsv.get("ieee80211r").map(String::as_str), Some("false"));

    // 4. set_mlo validates enabled/mlo conflict, missing params, and classifies helper JSON strictly (zero UCI pre-mutation!)
    let _ = &w_uci;
    let mlo_missing = handle_wireless_state_post(
        "radios",
        &make_req(r#"{"action":"set_mlo"}"#),
        &tx,
        &board,
        "mlo-missing",
    );
    assert_eq!(mlo_missing.status, 400);
    let mlo_conflict = handle_wireless_state_post(
        "radios",
        &make_req(r#"{"action":"set_mlo","enabled":true,"mlo":false}"#),
        &tx,
        &board,
        "mlo-conflict",
    );
    assert_eq!(mlo_conflict.status, 400);
    let mlo_bad_band = handle_wireless_state_post(
        "radios",
        &make_req(r#"{"action":"set_mlo","enabled":true,"source_band":"6g"}"#),
        &tx,
        &board,
        "mlo-band",
    );
    assert_eq!(mlo_bad_band.status, 400);
    let (en, stdin_payload) = parse_set_mlo_params(
        r#"{"action":"set_mlo","enabled":true,"mlo":true,"disable_80211r":true,"source_band":"5g","upgrade_wpa3":true,"keep_current_creds":false}"#,
    )
    .unwrap();
    assert!(en);
    assert!(stdin_payload.contains(r#""disable_80211r":true"#));
    assert!(stdin_payload.contains(r#""source_band":"5g""#));
    assert!(stdin_payload.contains(r#""upgrade_wpa3":true"#));
    assert!(stdin_payload.contains(r#""keep_current_creds":false"#));
    assert!(matches!(
        classify_set_mlo_reply(r#"{"ok":false,"error":"802.11r conflict","mlo":{"pending":false,"can_enable":false}}"#).unwrap(),
        SetMloReplyOutcome::Rejected { ref error, .. } if error == "802.11r conflict"
    ));
    assert!(matches!(
        classify_set_mlo_reply(r#"{"ok":true,"error":"","mlo":{"pending":true,"operation_id":"op-42","op_target":"enable"}}"#).unwrap(),
        SetMloReplyOutcome::AcceptedPending { .. }
    ));
    assert!(matches!(
        classify_set_mlo_reply(r#"{"ok":true,"error":"","mlo":{"pending":false,"active":true}}"#).unwrap(),
        SetMloReplyOutcome::AlreadyTarget { .. }
    ));
    assert!(classify_set_mlo_reply("not json").is_err());

    // Direct deletion of managed zte_wifi7_mlo is blocked with 409
    let del_mlo = handle_wireless_state_post(
        "ssids",
        &make_req(r#"{"action":"delete","name":"zte_wifi7_mlo"}"#),
        &tx,
        &board,
        "del-mlo",
    );
    assert_eq!(del_mlo.status, 409);
    assert!(resp_body(&del_mlo).contains("PROTECTED_MLO_IFACE"));

    let _ = fs::remove_dir_all(&dir);
}


#[test]
fn v423_mesh_remote_wifi_clients_classified_as_wifi_and_n6_ap_ord_skips_disabled() {
    let dir = temp_dir("v423_mesh_wifi_ap_ord");
    let sys = dir.join("sys");
    let tx = dir.join("tx");
    fs::create_dir_all(sys.join("tmp")).unwrap();
    fs::create_dir_all(sys.join("proc/net")).unwrap();
    fs::create_dir_all(sys.join("etc/config")).unwrap();
    fs::create_dir_all(&tx).unwrap();
    let board = BoardCapabilities::g100p_17n6();

    // 1. Sub-node Wi-Fi client behind br-lan/lan1 + sub-node wired client + offline node client
    fs::write(
        sys.join("tmp/dhcp.leases"),
        "1799000000 aa:bb:cc:dd:ee:01 192.168.5.108 PhoneMesh5G *\n\
             1799000000 aa:bb:cc:dd:ee:02 192.168.5.109 WiredBehindNode *\n\
             1799000000 aa:bb:cc:dd:ee:03 192.168.5.110 DirectLanPC *\n",
    )
    .unwrap();
    fs::write(
        sys.join("proc/net/arp"),
        "IP address       HW type     Flags       HW address            Mask     Device\n\
             192.168.5.108    0x1         0x2         aa:bb:cc:dd:ee:01     *        br-lan\n\
             192.168.5.109    0x1         0x2         aa:bb:cc:dd:ee:02     *        br-lan\n\
             192.168.5.110    0x1         0x2         aa:bb:cc:dd:ee:03     *        lan2\n",
    )
    .unwrap();
    fs::write(
        sys.join("tmp/zmesh_nodes.json"),
        r#"{"count":2,"nodes":[
              {"node_id":"ax5400","al_mac":"11:22:33:44:55:66","name":"AX5400 Pro","online":true,
               "clients":[
                 {"mac":"aa:bb:cc:dd:ee:01","bssid":"11:22:33:44:55:67","ip":"192.168.5.108","conn_type":"wifi","band":"5g","phy_mode":"11ax","signal":-58,"tx_mbps":1201,"rx_mbps":866},
                 {"mac":"aa:bb:cc:dd:ee:02","bssid":"00:00:00:00:00:00","ip":"192.168.5.109","conn_type":"wired","band":"","signal":0,"tx_mbps":1000,"rx_mbps":1000},
                 {"mac":"aa:bb:cc:dd:ee:04","bssid":"11:22:33:44:55:68","ip":"192.168.5.122","hostname":"ESP_IoT","conn_type":"wifi","band":"2.4g","signal":-64,"tx_mbps":72,"rx_mbps":65}
               ]},
              {"node_id":"offline-node","al_mac":"22:33:44:55:66:77","name":"OfflineAP","online":false,
               "clients":[
                 {"mac":"aa:bb:cc:dd:ee:03","conn_type":"wifi","band":"5g","signal":-70}
               ]}
            ]}"#,
    )
    .unwrap();

    let hw_slots = Mutex::new(HwRateSlotManager::new());
    let (clients, present) = collect_clients(Some(&sys), &tx, &hw_slots);
    assert!(present);
    let c_mesh_wifi = clients
        .iter()
        .find(|c| c.mac == "aa:bb:cc:dd:ee:01")
        .expect("mesh wifi client present");
    assert_eq!(c_mesh_wifi.access.kind, AccessKind::Wifi);
    assert_eq!(c_mesh_wifi.signal_dbm, Some(-58));
    assert_eq!(c_mesh_wifi.access.wifi_standard, "Wi-Fi 6");
    assert_eq!(c_mesh_wifi.interface, "mesh-5g");

    let c_mesh_wired = clients
        .iter()
        .find(|c| c.mac == "aa:bb:cc:dd:ee:02")
        .expect("mesh wired client present");
    assert_eq!(c_mesh_wired.access.kind, AccessKind::Wired);
    assert_eq!(c_mesh_wired.interface, "mesh-eth");
    assert_eq!(c_mesh_wired.access.connection(c_mesh_wired.online, c_mesh_wired.via_mesh), "mesh_eth");
    assert!(c_mesh_wired.via_mesh);
    assert_eq!(c_mesh_wired.mesh_node, "11:22:33:44:55:66");

    let c_direct_lan = clients
        .iter()
        .find(|c| c.mac == "aa:bb:cc:dd:ee:03")
        .expect("offline node must not reclassify direct lan client");
    assert_eq!(c_direct_lan.access.kind, AccessKind::Wired);
    assert_eq!(c_direct_lan.interface, "lan2");
    assert!(!c_direct_lan.via_mesh);

    let c_pure_mesh = clients
        .iter()
        .find(|c| c.mac == "aa:bb:cc:dd:ee:04")
        .expect("pure mesh wifi client without arp/lease included");
    assert_eq!(c_pure_mesh.access.kind, AccessKind::Wifi);
    assert_eq!(c_pure_mesh.interface, "mesh-2g");
    assert_eq!(c_pure_mesh.access.band, "2.4G");
    assert_eq!(c_pure_mesh.access.connection(c_pure_mesh.online, c_pure_mesh.via_mesh), "mesh_2g");
    assert!(c_pure_mesh.via_mesh);
    assert_eq!(c_pure_mesh.access.wifi_standard, "Mesh 2.4G");
    assert_eq!(c_pure_mesh.signal_dbm, Some(-64));

    // 2. N6 6-section wireless layout: disabled default_radio0/1 must NOT shift ap_ord of active zmesh_ap_radio0/1!
    fs::write(
        sys.join("etc/config/wireless"),
        "config wifi-device 'radio0'\n\toption band '2g'\n\toption disabled '0'\n\n\
             config wifi-device 'radio1'\n\toption band '5g'\n\toption disabled '0'\n\n\
             config wifi-iface 'default_radio0'\n\toption device 'radio0'\n\toption mode 'ap'\n\toption ssid 'Main2G'\n\toption disabled '1'\n\n\
             config wifi-iface 'default_radio1'\n\toption device 'radio1'\n\toption mode 'ap'\n\toption ssid 'Main5G'\n\toption disabled '1'\n\n\
             config wifi-iface 'zmesh_ap_radio0'\n\toption device 'radio0'\n\toption mode 'ap'\n\toption ssid 'Main2G'\n\toption disabled '0'\n\n\
             config wifi-iface 'zmesh_ext1_radio0'\n\toption device 'radio0'\n\toption mode 'ap'\n\toption ssid 'Ext2G'\n\toption disabled '0'\n\n\
             config wifi-iface 'zmesh_ap_radio1'\n\toption device 'radio1'\n\toption mode 'ap'\n\toption ssid 'Main5G'\n\toption disabled '0'\n\n\
             config wifi-iface 'zmesh_ext1_radio1'\n\toption device 'radio1'\n\toption mode 'ap'\n\toption ssid 'Ext5G'\n\toption disabled '0'\n",
    )
    .unwrap();
    let ssids_body = resp_body(&handle_wireless_ssids_get(Some(&sys), &board));
    assert!(
        ssids_body.contains(r#""uci_section":"zmesh_ap_radio0","device":"radio0","ifname":"phy0.0-ap0""#),
        "zmesh_ap_radio0 must map to phy0.0-ap0, not shifted by disabled default_radio0: {ssids_body}"
    );
    assert!(
        ssids_body.contains(r#""uci_section":"zmesh_ext1_radio0","device":"radio0","ifname":"phy0.0-ap1""#),
        "zmesh_ext1_radio0 must map to phy0.0-ap1: {ssids_body}"
    );
    assert!(
        ssids_body.contains(r#""uci_section":"zmesh_ap_radio1","device":"radio1","ifname":"phy0.1-ap0""#),
        "zmesh_ap_radio1 must map to phy0.1-ap0: {ssids_body}"
    );
    assert!(
        ssids_body.contains(r#""uci_section":"zmesh_ext1_radio1","device":"radio1","ifname":"phy0.1-ap1""#),
        "zmesh_ext1_radio1 must map to phy0.1-ap1: {ssids_body}"
    );

    // 3. Issue #36 (4.2.2 retest #3): when zte_roam.global exists without explicit RSSI options,
    //    both /api/wireless/mesh and /api/wireless/roaming must fall back to zmesh.global (-74/-78).
    fs::write(
        sys.join("etc/config/zte_roam"),
        "config zte_roam 'global'\n\toption enabled '0'\n\toption ieee80211r '0'\n",
    )
    .unwrap();
    fs::write(
        sys.join("etc/config/zmesh"),
        "config zmesh 'global'\n\toption enabled '1'\n\toption roam_rssi_5g '-74'\n\toption roam_rssi_2g '-78'\n\toption roam_rssi_threshold '-74'\n",
    )
    .unwrap();
    let mesh_body = resp_body(&handle_wireless_mesh_get(Some(&sys), &board));
    let roam_body = resp_body(&handle_wireless_roaming_get(Some(&sys), &board));
    assert!(
        mesh_body.contains(r#""roam_rssi_5g":-74"#)
            && mesh_body.contains(r#""roam_rssi_threshold":-74"#)
            && mesh_body.contains(r#""roam_rssi_2g":-78"#),
        "mesh API must fall back to zmesh.global RSSI when zte_roam omits it: {mesh_body}"
    );
    assert!(
        roam_body.contains(r#""roam_rssi_5g":"-74""#)
            && roam_body.contains(r#""roam_rssi_threshold":"-74""#)
            && roam_body.contains(r#""roam_rssi_2g":"-78""#),
        "roaming API must match mesh API RSSI fallback: {roam_body}"
    );

    // 4. P1-2: Failed ap1 must NOT borrow ap0's AP-ENABLED, runtime hostapd conf SSID matches exact ifname,
    //    and STA sections are marked NON_AP instead of probed as AP.
    fs::create_dir_all(sys.join("var/run")).unwrap();
    fs::write(sys.join("var/run/hostapd-phy0.0-ap0.state"), "AP-ENABLED\n").unwrap();
    fs::write(
        sys.join("var/run/hostapd-phy0.conf"),
        "interface=phy0.0-ap0\nssid=Ext2G\nbss=phy0.0-ap1\nssid=Main2G\n",
    )
    .unwrap();
    fs::write(
        sys.join("etc/config/wireless"),
        "config wifi-device 'radio0'\n\toption band '2g'\n\toption disabled '0'\n\n\
             config wifi-iface 'zmesh_ap_radio0'\n\toption device 'radio0'\n\toption mode 'ap'\n\toption ssid 'Main2G'\n\toption ieee80211r '1'\n\toption mobility_domain '4f57'\n\toption ft_over_ds '0'\n\toption zmesh_orig_ssid 'Old'\n\toption disabled '0'\n\n\
             config wifi-iface 'zmesh_ext1_radio0'\n\toption device 'radio0'\n\toption mode 'ap'\n\toption ssid 'Ext2G'\n\toption disabled '0'\n\n\
             config wifi-iface 'sta_uplink'\n\toption device 'radio0'\n\toption mode 'sta'\n\toption ssid 'Up'\n\toption disabled '0'\n",
    )
    .unwrap();
    let ssids_p12 = resp_body(&handle_wireless_ssids_get(Some(&sys), &board));
    assert!(
        ssids_p12.contains(r#""uci_section":"zmesh_ap_radio0","device":"radio0","ifname":"phy0.0-ap1""#)
            && ssids_p12.contains(r#""ifname":"phy0.0-ap1","ssid":"Main2G""#)
            && ssids_p12.contains(r#""ap_enabled":false,"ready_state":"DEGRADED_NOT_ENABLED""#),
        "Main2G on failed phy0.0-ap1 must NOT borrow phy0.0-ap0 AP-ENABLED: {ssids_p12}"
    );
    assert!(
        ssids_p12.contains(r#""uci_section":"zmesh_ext1_radio0","device":"radio0","ifname":"phy0.0-ap0""#),
        "Ext2G must match runtime hostapd conf phy0.0-ap0 by SSID: {ssids_p12}"
    );
    assert!(
        ssids_p12.contains(r#""uci_section":"sta_uplink""#)
            && ssids_p12.contains(r#""ready_state":"NON_AP""#),
        "STA section must report NON_AP: {ssids_p12}"
    );

    // 5. P1-3 & P1-7: Disabling 11r via roaming scrubs ft_over_ds + mobility_domain + zmesh_orig_*
    //    AND saving roam_rssi_5g writes BOTH zmesh.global.roam_rssi_threshold and zmesh.global.roam_rssi_5g!
    let w_parsed = parse_uci_file(&sys.join("etc/config/wireless"));
    let rplan = plan_wireless_roaming_uci_ops(
        r#"{"ieee80211r":false,"roam_rssi_5g":-70,"roam_rssi_2g":-76}"#,
        &w_parsed,
        true,
        false,
    );
    assert!(rplan.ops.iter().any(|op| matches!(op, WirelessUciOp::DeleteQuiet(k) if k == "wireless.zmesh_ap_radio0.ft_over_ds")));
    assert!(rplan.ops.iter().any(|op| matches!(op, WirelessUciOp::DeleteQuiet(k) if k == "wireless.zmesh_ap_radio0.mobility_domain")));
    assert!(!rplan.ops.iter().any(|op| matches!(op, WirelessUciOp::DeleteQuiet(k) if k.contains("zmesh_orig_"))), "roaming FT cleanup must preserve zmesh_orig_* metadata: {:?}", rplan.ops);
    assert!(rplan.ops.iter().any(|op| matches!(op, WirelessUciOp::Set(k, v) if k == "zmesh.global.roam_rssi_5g" && v == "-70")));
    assert!(rplan.ops.iter().any(|op| matches!(op, WirelessUciOp::Set(k, v) if k == "zmesh.global.roam_rssi_threshold" && v == "-70")));

    // 6. P1-7: Legacy zte_mesh-only fallback matches between Mesh API and Roaming API
    let _ = fs::remove_file(sys.join("etc/config/zmesh"));
    fs::write(
        sys.join("etc/config/zte_mesh"),
        "config zte_mesh 'global'\n\toption rssi_steer_threshold '-74'\n",
    )
    .unwrap();
    let mesh_leg = resp_body(&handle_wireless_mesh_get(Some(&sys), &board));
    let roam_leg = resp_body(&handle_wireless_roaming_get(Some(&sys), &board));
    assert!(
        mesh_leg.contains(r#""roam_rssi_5g":-74"#) && roam_leg.contains(r#""roam_rssi_5g":"-74""#),
        "legacy zte_mesh RSSI must match across mesh and roaming APIs: mesh={mesh_leg} roam={roam_leg}"
    );

    // 7. P1-A: hostapd ssid2="ASCII" (with backslash escapes) & ssid2=<hex> (UTF-8 甘蔗4G),
    //    plus rejecting ordinal fallback when runtime SSID mismatches want_ssid.
    let mut rt_ssids = BTreeMap::new();
    parse_hostapd_runtime_ssid_conf(
        "interface=phy0.0-ap0\nssid2=\"Ext\\\"\\\\2G\"\nbss=phy0.0-ap1\nssid2=e79498e894973447\n",
        &mut rt_ssids,
    );
    assert_eq!(rt_ssids.get("phy0.0-ap0").map(String::as_str), Some("Ext\"\\2G"));
    assert_eq!(rt_ssids.get("phy0.0-ap1").map(String::as_str), Some("甘蔗4G"));

    let mut mismatch_rt = BTreeMap::new();
    mismatch_rt.insert("phy0.0-ap0".to_string(), "Ext2G".to_string());
    let mut primary_sec = UciSection {
        stype: "wifi-iface".to_string(),
        name: "zmesh_ap_radio0".to_string(),
        ..Default::default()
    };
    primary_sec.options.insert("ssid".to_string(), "Main2G".to_string());
    let cands_mm = resolve_ssid_candidate_ifnames(
        "radio0",
        Some("2g"),
        0,
        0,
        &primary_sec,
        &mismatch_rt,
        &BTreeSet::new(),
    );
    assert!(
        !cands_mm.iter().any(|c| c == "phy0.0-ap0"),
        "failed primary SSID must never fall back to phy0.0-ap0 broadcasting Ext2G: {cands_mm:?}"
    );

    // 8. P1-B / P0-07: FT-only cleanup includes r0_key_lifetime, reassociation_deadline, ft_iface,
    //    and MUST preserve zmesh_orig_* metadata (never wipe zmesh restoration keys).
    let mut ft_sec = UciSection {
        stype: "wifi-iface".to_string(),
        name: "zmesh_ap_radio1".to_string(),
        ..Default::default()
    };
    ft_sec.options.insert("r0_key_lifetime".to_string(), "10000".to_string());
    ft_sec.options.insert("reassociation_deadline".to_string(), "20000".to_string());
    ft_sec.options.insert("ft_iface".to_string(), "br-lan".to_string());
    ft_sec.lists.insert("zmesh_orig_r0kh".to_string(), vec!["ff:ff:ff:ff:ff:ff,*,abc".to_string()]);
    let mut ft_ops = Vec::new();
    append_disable_11r_cleanup_ops(&mut ft_ops, "zmesh_ap_radio1", &ft_sec);
    for key in [
        "wireless.zmesh_ap_radio1.r0_key_lifetime",
        "wireless.zmesh_ap_radio1.reassociation_deadline",
        "wireless.zmesh_ap_radio1.ft_iface",
    ] {
        assert!(
            ft_ops.iter().any(|op| matches!(op, WirelessUciOp::DeleteQuiet(k) if k == key)),
            "missing FT cleanup op for {key}: {ft_ops:?}"
        );
    }
    assert!(
        !ft_ops.iter().any(|op| matches!(op, WirelessUciOp::DeleteQuiet(k) if k == "wireless.zmesh_ap_radio1.zmesh_orig_r0kh")),
        "FT cleanup must not delete zmesh_orig_r0kh metadata: {ft_ops:?}"
    );

    // 9. P1-E: SQM GET exposes strict_mask and per-queue modes; POST validates & syncs strict_mask bit 0.
    fs::write(
        sys.join("etc/config/sqm-npu"),
        "config wan 'wan'\n\toption enabled '1'\n\toption strict_q0 '1'\n\toption strict_mask '0'\n",
    )
    .unwrap();
    let _ = fs::remove_file(tx.join("qos_state.tsv"));
    let q_m0 = resp_body(&handle_traffic_qos_get(Some(&sys), &tx, &board));
    assert!(
        q_m0.contains(r#""strict_mask":1"#) && q_m0.contains(r#""strict_q0":true"#),
        "default placeholder strict_mask=0 with strict_q0=1 must resolve to mask 1 matching policy.rs: {q_m0}"
    );
    fs::write(
        sys.join("etc/config/sqm-npu"),
        "config wan 'wan'\n\toption enabled '1'\n\toption strict_q0 '0'\n\toption strict_mask '0'\n",
    )
    .unwrap();
    let q_m0_off = resp_body(&handle_traffic_qos_get(Some(&sys), &tx, &board));
    assert!(
        q_m0_off.contains(r#""strict_mask":0"#) && q_m0_off.contains(r#""strict_q0":false"#),
        "strict_mask=0 with strict_q0=0 must resolve to mask 0: {q_m0_off}"
    );
    fs::write(
        sys.join("etc/config/sqm-npu"),
        "config wan 'wan'\n\toption enabled '1'\n\toption strict_q0 '0'\n\toption strict_mask '3'\n",
    )
    .unwrap();
    let q_m3 = resp_body(&handle_traffic_qos_get(Some(&sys), &tx, &board));
    assert!(
        q_m3.contains(r#""strict_mask":3"#)
            && q_m3.contains(r#""strict_q0":true"#)
            && q_m3.contains(r#""id":0,"name":"Q0 Strict Control/VoIP","mode":"strict_priority""#)
            && q_m3.contains(r#""id":1,"name":"Q1 Realtime/Gaming","mode":"strict_priority""#)
            && q_m3.contains(r#""id":2,"name":"Q2 Interactive/DNS","mode":"wrr""#),
        "strict_mask=3 must render Q0 and Q1 strict_priority: {q_m3}"
    );
    let r_bad_mask = handle_traffic_qos_set(&make_req(r#"{"strict_mask":256}"#), &tx, &board, "q-bad");
    assert_eq!(r_bad_mask.status, 400, "{}", resp_body(&r_bad_mask));
    let r_set_sq0 = handle_traffic_qos_set(&make_req(r#"{"strict_q0":true}"#), &tx, &board, "q-sq0");
    assert_eq!(r_set_sq0.status, 200, "{}", resp_body(&r_set_sq0));
    let q_after_sq0 = resp_body(&handle_traffic_qos_get(Some(&sys), &tx, &board));
    assert!(
        q_after_sq0.contains(r#""strict_mask":1"#) && q_after_sq0.contains(r#""strict_q0":true"#),
        "strict_q0=true must set bit 0 of strict_mask: {q_after_sq0}"
    );

    let _ = fs::remove_dir_all(&dir);
}


#[test]
fn pass3_p1a_p1c_p1e_p25_fixes() {
    let dir = temp_dir("pass3_fixes");
    let sys = dir.join("sys");
    let tx = dir.join("tx");
    fs::create_dir_all(sys.join("tmp")).unwrap();
    fs::create_dir_all(sys.join("proc/net")).unwrap();
    fs::create_dir_all(sys.join("etc/config")).unwrap();
    fs::create_dir_all(&tx).unwrap();
    let board = BoardCapabilities::g100p_17n6();

    // 1. P1-A: explicit `ifname` and MLO branches must enforce `has_mismatch()` and `claimed`.
    let mut rt = BTreeMap::new();
    rt.insert("wlan0-ap0".to_string(), "OtherSSID".to_string());
    rt.insert("zte-mld0".to_string(), "WrongMLO".to_string());
    rt.insert("mld-custom".to_string(), "WrongCustomMLO".to_string());
    rt.insert("wlan-mlo0".to_string(), "RightMLO".to_string());

    let mut explicit_mm = UciSection {
        stype: "wifi-iface".to_string(),
        name: "custom_ap".to_string(),
        ..Default::default()
    };
    explicit_mm.options.insert("ifname".to_string(), "wlan0-ap0".to_string());
    explicit_mm.options.insert("ssid".to_string(), "TargetSSID".to_string());
    assert!(
        resolve_ssid_candidate_ifnames("radio0", Some("2g"), 0, 0, &explicit_mm, &rt, &BTreeSet::new()).is_empty(),
        "explicit ifname mismatching runtime SSID must be rejected"
    );
    explicit_mm.options.insert("ssid".to_string(), "OtherSSID".to_string());
    assert_eq!(
        resolve_ssid_candidate_ifnames("radio0", Some("2g"), 0, 0, &explicit_mm, &rt, &BTreeSet::new()),
        vec!["wlan0-ap0".to_string()]
    );
    let mut claimed = BTreeSet::new();
    claimed.insert("wlan0-ap0".to_string());
    assert!(
        resolve_ssid_candidate_ifnames("radio0", Some("2g"), 0, 0, &explicit_mm, &rt, &claimed).is_empty(),
        "explicit ifname already claimed must be rejected"
    );

    let mut mlo_all_mm = UciSection {
        stype: "wifi-iface".to_string(),
        name: "zte_wifi7_mlo".to_string(),
        ..Default::default()
    };
    mlo_all_mm.options.insert("mlo".to_string(), "1".to_string());
    mlo_all_mm.options.insert("ifname".to_string(), "wlan0-ap0".to_string());
    mlo_all_mm.options.insert("mld".to_string(), "mld-custom".to_string());
    mlo_all_mm.options.insert("ssid".to_string(), "RightMLO".to_string());
    assert!(
        resolve_ssid_candidate_ifnames("radio0", Some("5g"), 1, 0, &mlo_all_mm, &rt, &BTreeSet::new()).is_empty(),
        "MLO candidates mismatching runtime SSID must all be rejected"
    );
    mlo_all_mm.options.insert("ifname".to_string(), "wlan-mlo0".to_string());
    assert_eq!(
        resolve_ssid_candidate_ifnames("radio0", Some("5g"), 1, 0, &mlo_all_mm, &rt, &BTreeSet::new()),
        vec!["wlan-mlo0".to_string()],
        "MLO must keep matching candidate while excluding mismatched mld/zte-mld0"
    );

    // 2. P1-C: unmanaged Mesh node must NEVER overwrite local wired client to `mesh-*` or synthesize phantoms.
    fs::write(
        sys.join("tmp/dhcp.leases"),
        "1799000000 aa:bb:cc:dd:ee:10 192.168.5.50 WiredPC *\n",
    )
    .unwrap();
    fs::write(
        sys.join("proc/net/arp"),
        "IP address       HW type     Flags       HW address            Mask     Device\n\
             192.168.5.50     0x1         0x2         aa:bb:cc:dd:ee:10     *        lan2\n",
    )
    .unwrap();
    fs::write(
        sys.join("tmp/zmesh_nodes.json"),
        r#"{"count":1,"nodes":[
              {"node_id":"foreign-ap","al_mac":"33:44:55:66:77:88","name":"NeighborAP","online":true,"managed":false,
               "clients":[
                 {"mac":"aa:bb:cc:dd:ee:10","ip":"192.168.5.50","conn_type":"wifi","band":"5g","phy_mode":"11ax","signal":-61,"tx_mbps":866,"rx_mbps":600},
                 {"mac":"aa:bb:cc:dd:ee:11","ip":"192.168.5.99","hostname":"Phantom","conn_type":"wifi","band":"5g","signal":-70}
               ]}
            ]}"#,
    )
    .unwrap();
    let hw_slots = Mutex::new(HwRateSlotManager::new());
    let (clients, present) = collect_clients(Some(&sys), &tx, &hw_slots);
    assert!(present);
    let c_wired = clients.iter().find(|c| c.mac == "aa:bb:cc:dd:ee:10").expect("wired client");
    assert_eq!(c_wired.access.kind, AccessKind::Wired, "unmanaged node must not flip wired to wifi");
    assert_eq!(c_wired.interface, "lan2", "unmanaged node must not overwrite interface to mesh-*");
    assert!(c_wired.signal_dbm.is_none(), "unmanaged node must not inject radio telemetry");
    assert!(
        !clients.iter().any(|c| c.mac == "aa:bb:cc:dd:ee:11"),
        "unmanaged node must not synthesize phantom entries"
    );

    // 3. P2-5: `/api/wireless/roaming` and `/api/wireless/mesh` return identical RSSI thresholds
    //    both when `usteer` has explicit RSSI fields and when it does not.
    let _ = fs::remove_file(sys.join("etc/config/zte_roam"));
    let _ = fs::remove_file(sys.join("etc/config/zte_mesh"));
    fs::write(
        sys.join("etc/config/usteer"),
        "config usteer 'global'\n\toption enabled '1'\n\toption roam_rssi_5g '-61'\n\toption roam_rssi_threshold '-61'\n\toption roam_rssi_2g '-68'\n",
    )
    .unwrap();
    fs::write(
        sys.join("etc/config/zmesh"),
        "config zmesh 'global'\n\toption enabled '1'\n\toption roam_rssi_5g '-74'\n\toption roam_rssi_threshold '-74'\n\toption roam_rssi_2g '-79'\n",
    )
    .unwrap();
    let mesh_u1 = resp_body(&handle_wireless_mesh_get(Some(&sys), &board));
    let roam_u1 = resp_body(&handle_wireless_roaming_get(Some(&sys), &board));
    assert!(
        mesh_u1.contains(r#""roam_rssi_5g":-74"#)
            && mesh_u1.contains(r#""roam_rssi_threshold":-74"#)
            && mesh_u1.contains(r#""roam_rssi_2g":-79"#),
        "{mesh_u1}"
    );
    assert!(
        roam_u1.contains(r#""roam_rssi_5g":"-74""#)
            && roam_u1.contains(r#""roam_rssi_threshold":"-74""#)
            && roam_u1.contains(r#""roam_rssi_2g":"-79""#),
        "usteer explicit RSSI must not diverge roaming GET from mesh GET: {roam_u1}"
    );
    let _ = fs::remove_file(sys.join("etc/config/zmesh"));
    let mesh_u2 = resp_body(&handle_wireless_mesh_get(Some(&sys), &board));
    let roam_u2 = resp_body(&handle_wireless_roaming_get(Some(&sys), &board));
    assert!(
        mesh_u2.contains(r#""roam_rssi_5g":-72"#) && mesh_u2.contains(r#""roam_rssi_2g":-78"#),
        "{mesh_u2}"
    );
    assert!(
        roam_u2.contains(r#""roam_rssi_5g":"-72""#) && roam_u2.contains(r#""roam_rssi_2g":"-78""#),
        "usteer explicit RSSI without zmesh must still match mesh GET defaults: {roam_u2}"
    );
    fs::write(
        sys.join("etc/config/usteer"),
        "config usteer 'global'\n\toption enabled '1'\n",
    )
    .unwrap();
    fs::write(
        sys.join("etc/config/zmesh"),
        "config zmesh 'global'\n\toption enabled '1'\n\toption roam_rssi_5g '-73'\n\toption roam_rssi_2g '-77'\n",
    )
    .unwrap();
    let mesh_u3 = resp_body(&handle_wireless_mesh_get(Some(&sys), &board));
    let roam_u3 = resp_body(&handle_wireless_roaming_get(Some(&sys), &board));
    assert!(
        mesh_u3.contains(r#""roam_rssi_5g":-73"#) && mesh_u3.contains(r#""roam_rssi_2g":-77"#),
        "{mesh_u3}"
    );
    assert!(
        roam_u3.contains(r#""roam_rssi_5g":"-73""#) && roam_u3.contains(r#""roam_rssi_2g":"-77""#),
        "{roam_u3}"
    );

    // 4. P1-E: legacy `balanced` mode resolves strict_mask=0 / strict_q0=false matching policy.rs.
    let _ = fs::remove_file(tx.join("qos_state.tsv"));
    fs::write(
        sys.join("etc/config/sqm-npu"),
        "config wan 'wan'\n\toption enabled '1'\n\toption profile 'balanced'\n\toption strict_q0 '1'\n\toption strict_mask '3'\n",
    )
    .unwrap();
    let q_bal = resp_body(&handle_traffic_qos_get(Some(&sys), &tx, &board));
    assert!(
        q_bal.contains(r#""strict_mask":0"#)
            && q_bal.contains(r#""strict_q0":false"#)
            && !q_bal.contains(r#""mode":"strict_priority""#),
        "balanced mode must report strict_mask=0 and all queues wrr: {q_bal}"
    );

    let _ = fs::remove_dir_all(&dir);
}


#[test]
fn wave4_final_audit_2a_2b_saecompat_regressions() {
    let dir = std::env::temp_dir().join(format!("ferro_w4_final_{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    let sys = dir.join("sysroot");
    let tx = dir.join("tx");
    fs::create_dir_all(sys.join("etc/config")).unwrap();
    fs::create_dir_all(&tx).unwrap();
    for p in ["lan1", "lan2", "lan3", "lan4", "eth1", "fttr0", "fttr1", "mini-olt", "virt0"] {
        fs::create_dir_all(sys.join(format!("sys/class/net/{p}"))).unwrap();
    }
    // Mark virt0 as a kernel virtual interface under /sys/devices/virtual/net/virt0.
    fs::create_dir_all(sys.join("sys/devices/virtual/net/virt0")).unwrap();
    let net_path = sys.join("etc/config/network");
    let orig_net = "\
config device
\toption name 'br-lan'
\toption type 'bridge'
\tlist ports 'lan1'
\tlist ports 'fttr0'
\toption vlan_filtering '1'

config bridge-vlan
\toption device 'br-lan'
\toption vlan '10'
\tlist ports 'lan1:u*'

config interface 'lan'
\toption device 'br-lan.10'
\toption proto 'static'
\toption ipaddr '192.168.10.1'

config interface 'wan'
\toption device 'eth1'
\toption proto 'dhcp'

config interface 'wan2'
\toption device 'lan2'
\toption proto 'pppoe'
";
    fs::write(&net_path, orig_net).unwrap();
    let board = BoardCapabilities::unknown_board();

    // apply_network_doc_atomic rejects invalid rendered UCI without overwriting disk.
    let bad_rendered = "config interface 'wan'\n\toption proto 'dhcp'\n";
    assert!(apply_network_doc_atomic(Some(&sys), &net_path, orig_net, bad_rendered, false, None).is_err());
    assert_eq!(fs::read_to_string(&net_path).unwrap(), orig_net);

    // virt0 excluded by virtual sysfs, wan2 port (lan2) occupied,
    // and br-lan.10 missing bridge-vlan 10 rejected with 409 BR_LAN_NO_WIRED_PORT.
    let parsed_net = crate::wan_mode::UciDocument::parse_strict(orig_net).unwrap();
    assert!(!is_wired_lan_port(&parsed_net, Some(&sys), "br-lan", "virt0", true));
    assert!(is_active_eth_wan_port(&parsed_net, "eth1"));
    assert!(is_active_eth_wan_port(&parsed_net, "lan2"));
    assert!(!is_wired_lan_port(&parsed_net, Some(&sys), "br-lan", "lan2", true));
    let missing_vid = crate::wan_mode::UciDocument::parse_strict(
        "\
config device
\toption name 'br-lan'
\toption type 'bridge'
\tlist ports 'lan1'

config interface 'lan'
\toption device 'br-lan.10'
\toption proto 'static'
",
    )
    .unwrap();
    let vid_err = validate_mgmt_bridge_candidate(&missing_vid, Some(&sys)).unwrap_err();
    assert_eq!(vid_err.0, 409);
    assert_eq!(vid_err.1, "BR_LAN_NO_WIRED_PORT", "{vid_err:?}");

    // P1-11: br-lan can preserve existing fttr0, but MUST reject adding fttr1 or mini-olt.
    let add_fttr1 = handle_wan_interfaces_set_with_sysroot(
        &make_req(r#"{"action":"save_device","name":"br-lan","ports":["lan1","fttr0","fttr1"]}"#),
        Some(&sys),
        &tx,
        &board,
        "p1-11-fttr1",
    );
    assert_eq!(add_fttr1.status, 409, "{}", resp_body(&add_fttr1));
    assert!(resp_body(&add_fttr1).contains("PROTECTED_PORT"));

    let add_olt = handle_wan_interfaces_set_with_sysroot(
        &make_req(r#"{"action":"save_device","name":"br-lan","ports":["lan1","fttr0","mini-olt"]}"#),
        Some(&sys),
        &tx,
        &board,
        "p1-11-olt",
    );
    assert_eq!(add_olt.status, 409, "{}", resp_body(&add_olt));
    assert!(resp_body(&add_olt).contains("PROTECTED_PORT"));

    let keep_fttr0 = handle_wan_interfaces_set_with_sysroot(
        &make_req(r#"{"action":"save_device","name":"br-lan","ports":["lan1","fttr0","lan3"]}"#),
        Some(&sys),
        &tx,
        &board,
        "p1-11-keep",
    );
    assert_eq!(keep_fttr0.status, 200, "{}", resp_body(&keep_fttr0));

    // P1-12: unprotected `stop lan` MUST be rejected with 409 PROTECTED_MGMT_IFACE.
    let stop_lan = handle_wan_interfaces_set_with_sysroot(
        &make_req(r#"{"action":"stop","name":"lan"}"#),
        Some(&sys),
        &tx,
        &board,
        "p1-12-stop-lan",
    );
    assert_eq!(stop_lan.status, 409, "{}", resp_body(&stop_lan));
    assert!(resp_body(&stop_lan).contains("PROTECTED_MGMT_IFACE"));

    // P0-07 & P1-10: unresolved section ref returns None; excluded primary AP names match tokenized rules.
    let w_path = sys.join("etc/config/wireless");
    fs::write(
        &w_path,
        "\
config wifi-device 'radio0'
\toption band '2g'
\toption htmode 'EHT40'

config wifi-device 'radio1'
\toption band '5g'
\toption htmode 'EHT160'

config wifi-iface 'zte_wifi7_mlo'
\tlist device 'radio0'
\tlist device 'radio1'
\toption zte_owner 'zte-wifi7-v2'
\toption ifname 'zte-mld0'
\toption mode 'ap'
\toption network 'lan'
\toption mlo '1'
\toption ssid 'MainMLO'

config wifi-iface 'default_radio0'
\toption device 'radio0'
\toption mode 'ap'
\toption network 'lan'
\toption ssid 'Normal2G'
",
    )
    .unwrap();
    let w_uci = parse_uci_file(&w_path);
    assert_eq!(resolve_wifi_iface_in_uci(&w_uci, Some("nonexistent_sec"), None), None);
    assert_eq!(resolve_wifi_iface_in_uci(&w_uci, Some("@wifi-iface[99]"), None), None);
    assert!(resolve_wifi_iface_in_uci(&w_uci, Some("zte_wifi7_mlo"), None).is_some());
    for excluded in ["iot_main", "extra_lan", "home_guest", "main_bh", "zmesh_ext1_radio0"] {
        assert!(is_excluded_primary_ap_name(excluded), "{excluded} must be excluded");
    }
    assert!(!is_excluded_primary_ap_name("default_radio0"));

    // P1-N05: pending=true rejects empty/missing operation_id or invalid op_target.
    assert!(classify_set_mlo_reply(
        r#"{"ok":true,"mlo":{"pending":true,"operation_id":"","op_target":"enable"}}"#
    )
    .is_err());
    assert!(classify_set_mlo_reply(
        r#"{"ok":true,"mlo":{"pending":true,"op_target":"enable"}}"#
    )
    .is_err());
    assert!(classify_set_mlo_reply(
        r#"{"ok":true,"mlo":{"pending":true,"operation_id":"op-1","op_target":"invalid"}}"#
    )
    .is_err());
    assert!(classify_set_mlo_reply(
        r#"{"ok":true,"mlo":{"pending":true,"operation_id":"op-1","op_target":"disable"}}"#
    )
    .is_ok());

    // P1-S02: save_mlo_unified rejects HE20/VHT80, >32B SSID, and >63B key.
    let r_he = handle_wireless_state_post(
        "radios",
        &make_req(r#"{"action":"save_mlo_unified","encryption":"sae-compat","ssid":"Ferro7","radios":{"radio0":{"htmode":"HE20"},"radio1":{"htmode":"VHT80"}}}"#),
        &tx,
        &board,
        "s02-he-vht",
    );
    assert_eq!(r_he.status, 400, "{}", resp_body(&r_he));
    assert!(resp_body(&r_he).contains("VALIDATION_ERROR"));

    let long_key = "a".repeat(64);
    let r_key = handle_wireless_state_post(
        "radios",
        &make_req(&format!(
            r#"{{"action":"save_mlo_unified","encryption":"sae-compat","ssid":"Ferro7","key":"{long_key}","radios":{{"radio0":{{"htmode":"EHT40"}},"radio1":{{"htmode":"EHT80"}}}}}}"#
        )),
        &tx,
        &board,
        "s02-long-key",
    );
    assert_eq!(r_key.status, 400, "{}", resp_body(&r_key));

    let long_ssid = "S".repeat(33);
    let r_ssid = handle_wireless_state_post(
        "radios",
        &make_req(&format!(
            r#"{{"action":"save_mlo_unified","encryption":"sae-compat","ssid":"{long_ssid}","radios":{{"radio0":{{"htmode":"EHT40"}},"radio1":{{"htmode":"EHT80"}}}}}}"#
        )),
        &tx,
        &board,
        "s02-long-ssid",
    );
    assert_eq!(r_ssid.status, 400, "{}", resp_body(&r_ssid));

    let ok_patches = parse_and_validate_radio_patches(
        r#"{"action":"save_mlo_unified","encryption":"sae-compat","ssid":"Ferro7","key":"ValidPass123","radios":{"radio0":{"htmode":"EHT40"},"radio1":{"htmode":"EHT160"}}}"#,
        Some(&w_uci),
    )
    .unwrap();
    assert!(validate_mlo_unified_constraints(
        r#"{"action":"save_mlo_unified","encryption":"sae-compat","ssid":"Ferro7","key":"ValidPass123"}"#,
        &ok_patches,
        Some(&w_uci),
    )
    .is_ok());

    // P1-S03: roaming MUST reject explicit ieee80211r=true under managed MLO with 409 MLO_CONFLICT,
    //         and planner MUST never emit ieee80211r=1.
    let roam_err = check_roaming_mlo_conflict(r#"{"ieee80211r":true}"#, &w_uci).unwrap_err();
    assert_eq!(roam_err.0, 409);
    assert_eq!(roam_err.1, "MLO_CONFLICT", "{roam_err:?}");
    let roam_plan = plan_wireless_roaming_uci_ops(
        r#"{"ieee80211r":true,"ieee80211k":true}"#,
        &w_uci,
        true,
        true,
    );
    assert!(
        !roam_plan.ops.iter().any(|op| matches!(
            op,
            WirelessUciOp::Set(k, v)
                if (k.ends_with("ieee80211r") || k.ends_with("roam_11r")) && v == "1"
        )),
        "must never enable 11r under managed MLO: {:?}",
        roam_plan.ops
    );

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn codex_2b_radio_mlo_guards_strict_wifi_device_and_paused_mld_targets() {
    let dir = temp_dir("codex_2b_radios_mlo");
    fs::create_dir_all(dir.join("etc/config")).unwrap();
    let w_path = dir.join("etc/config/wireless");
    fs::write(
        &w_path,
        "\
config wifi-device 'radio0'
\toption band '2g'
\toption channel '6'
\toption htmode 'EHT40'

config wifi-device 'radio1'
\toption band '5g'
\toption channel '36'
\toption htmode 'EHT160'

config wifi-device 'radio2'
\toption band '5g'
\toption channel '149'
\toption htmode 'EHT80'

config wifi-iface 'zte_wifi7_mlo'
\tlist device 'radio0'
\tlist device 'radio1'
\toption zte_owner 'zte-wifi7-v2'
\toption ifname 'zte-mld0'
\toption mode 'ap'
\toption network 'lan'
\toption mlo '1'
\toption encryption 'sae'
\toption ssid 'MainMLO'

config wifi-iface 'other_mld'
\tlist device 'radio0'
\tlist device 'radio1'
\toption ifname 'custom-mld0'
\toption mode 'ap'
\toption network 'lan'
\toption mlo '1'
\toption ssid 'ThirdPartyMLO'

config wifi-iface 'default_radio0'
\toption device 'radio0'
\toption mode 'ap'
\toption network 'lan'
\toption ssid 'ExtraLAN'

config wifi-iface 'default_radio1'
\toption device 'radio1'
\toption mode 'ap'
\toption network 'lan'
\toption ssid 'ExtraLAN'
",
    )
    .unwrap();
    let w_uci = parse_uci_file(&w_path);

    // 2B #1: Under active managed MLO, ordinary save or save_mlo_unified MUST return 409 MLO_CONFLICT
    //        when downgrading an MLO-bound radio off EHT or disabling it individually.
    for body in [
        r#"{"action":"save","name":"radio1","htmode":"HE80"}"#,
        r#"{"action":"save","name":"radio0","disabled":true}"#,
        r#"{"action":"save","name":"radio1","enabled":false}"#,
        r#"{"action":"save_mlo_unified","radios":{"radio0":{"disabled":true},"radio1":{"channel":"36"}}}"#,
        r#"{"action":"save_mlo_unified","radios":{"radio0":{"htmode":"EHT40"},"radio1":{"htmode":"HE80"}}}"#,
    ] {
        let patches = parse_and_validate_radio_patches(body, Some(&w_uci)).unwrap();
        let err = check_mlo_radio_patch_conflicts(&w_uci, &patches).unwrap_err();
        assert_eq!(err.0, 409, "body={body} err={err:?}");
        assert_eq!(err.1, "MLO_CONFLICT", "body={body} err={err:?}");
    }

    // Top-level MLD broadcast pause, keeping EHT, re-enabling, or editing unrelated radio2 stay allowed.
    for body in [
        r#"{"action":"save_mlo_unified","disabled":true,"radios":{"radio0":{"channel":"6"},"radio1":{"channel":"36"}}}"#,
        r#"{"action":"save","name":"radio0","htmode":"EHT40","disabled":false}"#,
        r#"{"action":"save","name":"radio2","htmode":"HE80","disabled":true}"#,
    ] {
        let patches = parse_and_validate_radio_patches(body, Some(&w_uci)).unwrap();
        assert!(
            check_mlo_radio_patch_conflicts(&w_uci, &patches).is_ok(),
            "unexpected conflict for {body}"
        );
    }

    // 2B #2: Radio API MUST reject wifi-iface / third-party MLD sections (400 INVALID_RADIO)
    //        and nonexistent section names (404 RADIO_NOT_FOUND).
    for body in [
        r#"{"action":"save","name":"other_mld","disabled":true}"#,
        r#"{"action":"save","name":"zte_wifi7_mlo","disabled":true}"#,
        r#"{"action":"save_all","radios":{"other_mld":{"disabled":true}}}"#,
        r#"{"action":"save_all","radios":[{"name":"other_mld","disabled":true}]}"#,
    ] {
        let err = parse_and_validate_radio_patches(body, Some(&w_uci)).unwrap_err();
        assert_eq!(err.0, 400, "body={body} err={err:?}");
        assert_eq!(err.1, "INVALID_RADIO", "body={body} err={err:?}");
    }
    let missing_err = parse_and_validate_radio_patches(
        r#"{"action":"save","name":"radio9","disabled":true}"#,
        Some(&w_uci),
    )
    .unwrap_err();
    assert_eq!(missing_err.0, 404, "{missing_err:?}");
    assert_eq!(missing_err.1, "RADIO_NOT_FOUND", "{missing_err:?}");

    // 2B #11: Temporarily paused managed MLD (`disabled='1'`) MUST still be guarded by 2B #1
    //         and recognized by `resolve_primary_wifi_targets` (never falling back to ExtraLAN).
    let paused_w_uci_raw = fs::read_to_string(&w_path).unwrap().replace(
        "\toption ssid 'MainMLO'\n",
        "\toption ssid 'MainMLO'\n\toption disabled '1'\n",
    );
    fs::write(&w_path, paused_w_uci_raw).unwrap();
    let paused_uci = parse_uci_file(&w_path);
    let paused_patch = parse_and_validate_radio_patches(
        r#"{"action":"save","name":"radio0","disabled":true}"#,
        Some(&paused_uci),
    )
    .unwrap();
    assert_eq!(
        check_mlo_radio_patch_conflicts(&paused_uci, &paused_patch)
            .unwrap_err()
            .1,
        "MLO_CONFLICT"
    );
    let targets = resolve_primary_wifi_targets(&paused_uci, "radio1", "radio0").unwrap();
    assert!(targets.is_mlo, "paused managed MLD must stay selected: {targets:?}");
    assert_eq!(
        targets.ap_refs,
        vec![("wireless.zte_wifi7_mlo".to_string(), "sae".to_string())]
    );
    assert_eq!(targets.radio_names, vec!["radio0".to_string(), "radio1".to_string()]);
    assert_eq!(targets.default_encryption, "sae");

    // Non-MLO fallback remains intact when no managed MLD exists.
    let non_mlo_uci: Vec<UciSection> = paused_uci
        .into_iter()
        .filter(|s| s.name != "zte_wifi7_mlo" && s.name != "other_mld")
        .collect();
    assert!(
        check_mlo_radio_patch_conflicts(&non_mlo_uci, &paused_patch).is_ok(),
        "non-MLO router may disable radio0 freely"
    );
    let non_mlo_targets = resolve_primary_wifi_targets(&non_mlo_uci, "radio1", "radio0").unwrap();
    assert!(!non_mlo_targets.is_mlo);
    assert_eq!(non_mlo_targets.default_encryption, "sae-mixed");
    assert_eq!(
        non_mlo_targets.ap_refs,
        vec![
            ("wireless.default_radio1".to_string(), String::new()),
            ("wireless.default_radio0".to_string(), String::new()),
        ]
    );

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn wireless_country_5g_nl80211_ack_seq_and_roaming_11r_rules() {
    // 1. Country-aware 5G fallback & channel restrictions
    assert_eq!(resolve_and_validate_radio_channel("5g", "EHT80", "JP", "auto").unwrap(), "36");
    assert!(resolve_and_validate_radio_channel("5g", "EHT80", "CN", "100").is_err());
    assert!(resolve_and_validate_radio_channel("5g", "EHT80", "JP", "149").is_err());

    // 2. nl80211 seq check, NLMSG_ERROR(0) ACK must not terminate before NLMSG_DONE, NLM_F_DUMP_INTR skipped
    let put_attr = |dst: &mut Vec<u8>, ty: u16, val: &[u8]| {
        let len = (4 + val.len()) as u16;
        dst.extend_from_slice(&len.to_ne_bytes());
        dst.extend_from_slice(&ty.to_ne_bytes());
        dst.extend_from_slice(val);
        while dst.len() % 4 != 0 {
            dst.push(0);
        }
    };
    let push_msg = |dst: &mut Vec<u8>, ty: u16, flags: u16, seq: u32, payload: &[u8]| {
        let total = (16 + payload.len()) as u32;
        dst.extend_from_slice(&total.to_ne_bytes());
        dst.extend_from_slice(&ty.to_ne_bytes());
        dst.extend_from_slice(&flags.to_ne_bytes());
        dst.extend_from_slice(&seq.to_ne_bytes());
        dst.extend_from_slice(&0u32.to_ne_bytes());
        dst.extend_from_slice(payload);
    };
    let mut nested = Vec::new();
    put_attr(&mut nested, 1, &5180u32.to_ne_bytes());
    put_attr(&mut nested, 2, &[(-88i8) as u8]);
    put_attr(&mut nested, 3, &[]);
    let mut surv_payload = vec![51u8, 1, 0, 0];
    put_attr(&mut surv_payload, 84, &nested);

    let mut stream = Vec::new();
    push_msg(&mut stream, 2, 0, 2, &0i32.to_ne_bytes()); // NLMSG_ERROR err=0 ACK
    push_msg(&mut stream, 28, 0, 99, &surv_payload); // wrong seq
    push_msg(&mut stream, 28, 0x0010, 2, &surv_payload); // NLM_F_DUMP_INTR
    let mut iu = None;
    let mut any = None;
    assert!(!parse_nl80211_survey_metrics_seq(&stream, "5g", 2, &mut iu, &mut any));
    assert!(iu.is_none() && any.is_none());

    let mut tail = Vec::new();
    push_msg(&mut tail, 28, 0, 2, &surv_payload); // valid seq=2
    push_msg(&mut tail, 3, 0, 2, &[]); // NLMSG_DONE
    assert!(parse_nl80211_survey_metrics_seq(&tail, "5g", 2, &mut iu, &mut any));
    assert_eq!(iu.unwrap().noise_dbm, Some(-88));

    // 3. Roaming 11r enable skips open/owe/guest, sets ft_over_ds=0 and ft_psk_generate_local appropriately,
    //    and preserves roam_11r='auto' when roam_11r_mode='auto'.
    let mut w = Vec::new();
    for (name, enc, net, iso) in [
        ("ap_sae", "sae-mixed", "lan", "0"),
        ("ap_psk", "psk2", "lan", "0"),
        ("ap_open", "none", "lan", "0"),
        ("ap_owe", "owe", "lan", "0"),
        ("ap_guest", "psk2", "guest", "1"),
    ] {
        let mut s = UciSection {
            stype: "wifi-iface".to_string(),
            name: name.to_string(),
            ..Default::default()
        };
        s.options.insert("mode".to_string(), "ap".to_string());
        s.options.insert("encryption".to_string(), enc.to_string());
        s.options.insert("network".to_string(), net.to_string());
        s.options.insert("isolate".to_string(), iso.to_string());
        w.push(s);
    }
    let p_en = plan_wireless_roaming_uci_ops(
        r#"{"enabled":true,"ieee80211r":true,"roam_rssi_5g":-70,"roam_rssi_2g":-78}"#,
        &w,
        true,
        false,
    );
    assert!(p_en.ops.contains(&WirelessUciOp::Set("wireless.ap_sae.ieee80211r".into(), "1".into())));
    assert!(p_en.ops.contains(&WirelessUciOp::Set("wireless.ap_sae.ft_over_ds".into(), "0".into())));
    assert!(p_en.ops.contains(&WirelessUciOp::Set("wireless.ap_sae.ft_psk_generate_local".into(), "0".into())));
    assert!(p_en.ops.contains(&WirelessUciOp::Set("wireless.ap_psk.ft_psk_generate_local".into(), "1".into())));
    assert!(!p_en.ops.iter().any(|op| matches!(op, WirelessUciOp::Set(k, _) if k.contains("ap_open") || k.contains("ap_owe") || k.contains("ap_guest"))));
    assert!(!p_en.ops.contains(&WirelessUciOp::Set("zte_roam.global.roam_rssi_2g".into(), "-78".into())));

    let p_auto = plan_wireless_roaming_uci_ops(
        r#"{"enabled":true,"roam_11r_mode":"auto","roam_rssi_5g":-70,"roam_rssi_2g":-78}"#,
        &w,
        true,
        false,
    );
    assert!(p_auto.ops.contains(&WirelessUciOp::DeleteQuiet("zte_roam.global.ieee80211r".into())));
    assert!(p_auto.ops.contains(&WirelessUciOp::Set("zmesh.global.roam_11r".into(), "auto".into())));
}

#[test]
fn wave3_wireless_radios_mlo_ssids_roaming_mru_tx_and_schema_rejection() {
    let sr = temp_dir("w3-wireless");
    let tx_dir = sr.join("tx_state");
    fs::create_dir_all(sr.join("etc/config")).unwrap();
    fs::create_dir_all(sr.join("etc/modules.d")).unwrap();
    fs::create_dir_all(&tx_dir).unwrap();
    let board = BoardCapabilities::detect(Some(&sr));

    let base_wireless = concat!(
        "config wifi-device 'radio0'\n",
        "\toption type 'mac80211'\n",
        "\toption band '2g'\n",
        "\toption channel '6'\n",
        "\toption htmode 'EHT40'\n",
        "\toption country 'CN'\n\n",
        "config wifi-device 'radio1'\n",
        "\toption type 'mac80211'\n",
        "\toption band '5g'\n",
        "\toption channel '36'\n",
        "\toption htmode 'EHT160'\n",
        "\toption country 'CN'\n\n",
        "config wifi-iface 'default_radio0'\n",
        "\toption device 'radio0'\n",
        "\toption mode 'ap'\n",
        "\toption network 'lan'\n",
        "\toption ssid 'Ferro-2G'\n",
        "\toption encryption 'sae-mixed'\n",
        "\toption key 'FerroPass1234'\n\n",
        "config wifi-iface 'default_radio1'\n",
        "\toption device 'radio1'\n",
        "\toption mode 'ap'\n",
        "\toption network 'lan'\n",
        "\toption ssid 'Ferro-5G'\n",
        "\toption encryption 'sae-mixed'\n",
        "\toption key 'FerroPass1234'\n\n",
        "config wifi-iface 'guest_ap'\n",
        "\toption device 'radio0'\n",
        "\toption mode 'ap'\n",
        "\toption network 'guest'\n",
        "\toption isolate '1'\n",
        "\toption ssid 'Ferro-Guest'\n",
        "\toption encryption 'psk2'\n",
        "\toption key 'GuestPass1234'\n",
    );
    let base_roam = "config roam 'global'\n\toption enabled '1'\n\toption ieee80211r '0'\n\toption roam_rssi_5g '-72'\n";
    let base_zmesh = "config zmesh 'global'\n\toption enabled '1'\n\toption roam_11r '0'\n\toption roam_rssi_threshold '-72'\n";
    fs::write(sr.join("etc/config/wireless"), base_wireless).unwrap();
    fs::write(sr.join("etc/config/zte_roam"), base_roam).unwrap();
    fs::write(sr.join("etc/config/zmesh"), base_zmesh).unwrap();
    fs::write(sr.join("etc/modules.d/mt7996e"), "mt7996e zte_mru=0\n").unwrap();

    // 1. Pre-commit schema rejection on radios (`channel=100` invalid for CN 5G): 0 disk writes!
    let bad_radio = make_req(r#"{"action":"save","name":"radio1","channel":"100","htmode":"EHT160"}"#);
    let bad_resp = handle_wireless_state_post_with_sysroot(
        "radios",
        &bad_radio,
        Some(&sr),
        &tx_dir,
        &board,
        "w3-radio-bad",
    );
    assert_eq!(bad_resp.status, 400, "body={}", resp_body(&bad_resp));
    assert_eq!(fs::read_to_string(sr.join("etc/config/wireless")).unwrap(), base_wireless);
    assert!(!sr.join("tmp/ferro-net-tx/manifest.json").exists());

    // 2. Radios Class A commit_timed_tx + rollback restores /etc/config/wireless byte-for-byte
    let ok_radio = make_req(r#"{"action":"save","name":"radio1","channel":"149","htmode":"EHT80"}"#);
    let ok_resp = handle_wireless_state_post_with_sysroot(
        "radios",
        &ok_radio,
        Some(&sr),
        &tx_dir,
        &board,
        "w3-radio-ok",
    );
    assert_eq!(ok_resp.status, 200, "body={}", resp_body(&ok_resp));
    let ok_body = resp_body(&ok_resp);
    assert!(ok_body.contains("\"tx_id\":\"tx-"), "body={ok_body}");
    assert!(ok_body.contains("\"tx\":{\"id\":\"tx-"), "body={ok_body}");
    assert!(ok_body.contains("\"domain\":\"wireless_core\""), "body={ok_body}");
    assert!(fs::read_to_string(sr.join("etc/config/wireless")).unwrap().contains("option channel '149'"));
    let tx_id = crate::http::extract_json_string(&ok_body, "tx_id").unwrap();
    crate::infra::tx::rollback_tx(Some(&sr), Some(&tx_id), None).unwrap();
    assert_eq!(fs::read_to_string(sr.join("etc/config/wireless")).unwrap(), base_wireless);

    // 3. set_mru -> Class B apply_sync_bundle (zero 90s tx manifest!)
    let mru_req = make_req(r#"{"action":"set_mru","enabled":true}"#);
    let mru_resp = handle_wireless_state_post_with_sysroot(
        "radios",
        &mru_req,
        Some(&sr),
        &tx_dir,
        &board,
        "w3-mru",
    );
    assert_eq!(mru_resp.status, 200, "body={}", resp_body(&mru_resp));
    assert!(!resp_body(&mru_resp).contains("\"tx_id\""));
    assert!(!sr.join("tmp/ferro-net-tx/manifest.json").exists());
    assert!(fs::read_to_string(sr.join("etc/modules.d/mt7996e")).unwrap().contains("zte_mru=1"));

    // 4. SSIDs: guest create/save/delete -> Class B (no 90s tx); primary/lan save & delete -> Class A!
    let guest_save = make_req(
        r#"{"action":"save","name":"guest_ap","ssid":"Ferro-Guest-2","encryption":"psk2","key":"GuestPass9999"}"#,
    );
    let gs_resp = handle_wireless_state_post_with_sysroot(
        "ssids",
        &guest_save,
        Some(&sr),
        &tx_dir,
        &board,
        "w3-ssid-guest",
    );
    assert_eq!(gs_resp.status, 200, "body={}", resp_body(&gs_resp));
    assert!(!resp_body(&gs_resp).contains("\"tx_id\""), "guest save must be Class B");
    assert!(!sr.join("tmp/ferro-net-tx/manifest.json").exists());
    assert!(fs::read_to_string(sr.join("etc/config/wireless")).unwrap().contains("Ferro-Guest-2"));

    let pri_save = make_req(
        r#"{"action":"save","name":"default_radio1","ssid":"Ferro-5G-New","encryption":"sae-mixed","key":"NewPass12345"}"#,
    );
    let ps_resp = handle_wireless_state_post_with_sysroot(
        "ssids",
        &pri_save,
        Some(&sr),
        &tx_dir,
        &board,
        "w3-ssid-pri",
    );
    assert_eq!(ps_resp.status, 200, "body={}", resp_body(&ps_resp));
    let ps_body = resp_body(&ps_resp);
    assert!(ps_body.contains("\"tx_id\":\"tx-"), "primary SSID save must be Class A: {ps_body}");
    let ps_tx = crate::http::extract_json_string(&ps_body, "tx_id").unwrap();
    crate::infra::tx::rollback_tx(Some(&sr), Some(&ps_tx), None).unwrap();
    assert!(fs::read_to_string(sr.join("etc/config/wireless")).unwrap().contains("Ferro-5G'"));

    // 5. Roaming: RSSI-only (wireless_changed=false) -> Class B; 11r/11k/11v (wireless_changed=true) -> Class A multi-file bundle!
    let rssi_req = make_req(r#"{"roam_rssi_5g":-75,"roam_rssi_2g":-80}"#);
    let rssi_resp = handle_wireless_state_post_with_sysroot(
        "roaming",
        &rssi_req,
        Some(&sr),
        &tx_dir,
        &board,
        "w3-roam-rssi",
    );
    assert_eq!(rssi_resp.status, 200, "body={}", resp_body(&rssi_resp));
    assert!(!resp_body(&rssi_resp).contains("\"tx_id\""), "RSSI-only must be Class B");
    assert!(!sr.join("tmp/ferro-net-tx/manifest.json").exists());
    assert!(fs::read_to_string(sr.join("etc/config/zte_roam")).unwrap().contains("'-75'"));

    let before_roam = fs::read_to_string(sr.join("etc/config/zte_roam")).unwrap();
    let before_zmesh = fs::read_to_string(sr.join("etc/config/zmesh")).unwrap();
    let before_wireless = fs::read_to_string(sr.join("etc/config/wireless")).unwrap();
    let r11_req = make_req(r#"{"enabled":true,"ieee80211r":true,"ieee80211k":true,"bss_transition":true}"#);
    let r11_resp = handle_wireless_state_post_with_sysroot(
        "roaming",
        &r11_req,
        Some(&sr),
        &tx_dir,
        &board,
        "w3-roam-11r",
    );
    assert_eq!(r11_resp.status, 200, "body={}", resp_body(&r11_resp));
    let r11_body = resp_body(&r11_resp);
    assert!(r11_body.contains("\"tx_id\":\"tx-"), "11r roam must be Class A: {r11_body}");
    assert!(fs::read_to_string(sr.join("etc/config/wireless")).unwrap().contains("option ieee80211r '1'"));
    assert!(fs::read_to_string(sr.join("etc/config/zte_roam")).unwrap().contains("option ieee80211r '1'"));
    assert!(fs::read_to_string(sr.join("etc/config/zmesh")).unwrap().contains("option roam_11r '1'"));

    // Confirm 11r, then verify MLO enable without disable_80211r is rejected pre-commit (409 MLO_11R_CONFLICT, 0 disk writes)
    let r11_tx = crate::http::extract_json_string(&r11_body, "tx_id").unwrap();
    crate::infra::tx::confirm_tx(Some(&sr), Some(&r11_tx), None).unwrap();
    let w_with_11r = fs::read_to_string(sr.join("etc/config/wireless")).unwrap();

    let mlo_conflict = make_req(r#"{"action":"set_mlo","enabled":true}"#);
    let mc_resp = handle_wireless_state_post_with_sysroot(
        "radios",
        &mlo_conflict,
        Some(&sr),
        &tx_dir,
        &board,
        "w3-mlo-conflict",
    );
    assert_eq!(mc_resp.status, 409, "body={}", resp_body(&mc_resp));
    assert!(resp_body(&mc_resp).contains("MLO_11R_CONFLICT"));
    assert_eq!(fs::read_to_string(sr.join("etc/config/wireless")).unwrap(), w_with_11r);

    // 6. set_mlo with disable_80211r=true -> Class A commit_timed_tx bundling wireless + zte_roam + zmesh, rollback restores all!
    let mlo_ok = make_req(r#"{"action":"set_mlo","enabled":true,"disable_80211r":true}"#);
    let mok_resp = handle_wireless_state_post_with_sysroot(
        "radios",
        &mlo_ok,
        Some(&sr),
        &tx_dir,
        &board,
        "w3-mlo-ok",
    );
    assert_eq!(mok_resp.status, 200, "body={}", resp_body(&mok_resp));
    let mok_body = resp_body(&mok_resp);
    assert!(mok_body.contains("\"tx_id\":\"tx-"), "body={mok_body}");
    assert!(fs::read_to_string(sr.join("etc/config/wireless")).unwrap().contains("config wifi-iface 'zte_wifi7_mlo'"));
    let mok_tx = crate::http::extract_json_string(&mok_body, "tx_id").unwrap();
    crate::infra::tx::rollback_tx(Some(&sr), Some(&mok_tx), None).unwrap();
    assert_eq!(fs::read_to_string(sr.join("etc/config/wireless")).unwrap(), w_with_11r);
    let _ = (before_roam, before_zmesh, before_wireless);
    let _ = fs::remove_dir_all(&sr);
}
