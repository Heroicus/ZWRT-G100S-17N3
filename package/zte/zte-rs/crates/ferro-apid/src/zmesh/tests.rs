// SPDX-License-Identifier: GPL-2.0-only
//! Unit tests for `zmesh` submodules.

use std::collections::BTreeMap;
use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::os::unix::net::UnixListener;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::thread;

use crate::domains_net::find_json_array_body;
use crate::http::{extract_json_string, HttpRequest};
use crate::snapshot::BoardCapabilities;

use super::actions::handle_wireless_mesh_post;
use super::creds::{
    cleanup_placeholder_ssid5_uci_with, decide_coherent_mesh_cred_update,
    is_placeholder_mesh_ssid, read_primary_wifi_credentials,
    read_primary_wifi_credentials_checked, read_primary_wifi_passphrase,
    write_primary_creds_to_zmesh_uci_with, CoherentCredDecision, PrimaryWifiCreds,
};
use super::service::{
    compute_user_disabled_update, should_stop_zmesh_agent_when_disabled, SavedMeshSettings,
    SkipLocalSyncGuard,
};
use super::topology::{handle_wireless_mesh_get, normalize_and_partition_nodes};

fn tmp_dir(tag: &str) -> PathBuf {
    let p = PathBuf::from(format!(
        "/tmp/ferro40_zmesh_{tag}_{}_{}",
        std::process::id(),
        zte_sys::libc_ffi::monotonic_ns()
    ));
    let _ = fs::remove_dir_all(&p);
    fs::create_dir_all(&p).unwrap();
    p
}

fn make_req(body: &str) -> HttpRequest {
    HttpRequest {
        method: "POST".to_string(),
        target: "/api/wireless/mesh".to_string(),
        path: "/api/wireless/mesh".to_string(),
        query: String::new(),
        headers: BTreeMap::new(),
        body: body.as_bytes().to_vec(),
    }
}

#[test]
fn zmesh_unix_rpc_roundtrip_node_partition_secret_redaction_and_actions() {
    let dir = tmp_dir("rpc");
    let sys = dir.join("sys");
    let tx = dir.join("tx");
    fs::create_dir_all(sys.join("etc/config")).unwrap();
    fs::create_dir_all(sys.join("etc/init.d")).unwrap();
    fs::create_dir_all(sys.join("var/run/zmesh")).unwrap();
    fs::create_dir_all(&tx).unwrap();

    fs::write(
        sys.join("etc/config/zmesh"),
        "config zmesh 'global'\n\
         \toption enabled '1'\n\
         \toption role 'controller'\n\
         \toption arch_mode 'zmesh_hybrid'\n\
         \toption backhaul_mode 'wired'\n\
         \toption blind_plug_wan '1'\n\
         \toption oem_direct_pair '1'\n\
         \toption wps_gate_1905 '1'\n\
         \toption ssid 'FerroHome'\n\
         \toption passphrase 'UltraSecretWifiKey99!'\n\
         \toption encryption 'sae-mixed'\n\
         \toption roam_11k '1'\n\
         \toption roam_11v '1'\n\
         \toption roam_11r '0'\n\
         \toption roam_rssi_threshold '-74'\n\
         \toption ubus_user 'admin'\n\
         \toption ubus_pass 'SuperSecretUbusPass!'\n",
    )
    .unwrap();
    fs::write(
        sys.join("etc/config/prplmesh"),
        "config prplmesh 'config'\n\toption enabled '0'\n",
    )
    .unwrap();
    fs::write(sys.join("etc/init.d/zmeshd"), "#!/bin/sh\n").unwrap();
    fs::write(sys.join("etc/init.d/prplmesh"), "#!/bin/sh\n").unwrap();

    let sock_path = sys.join("var/run/zmesh/zmeshd.sock");
    let listener = UnixListener::bind(&sock_path).unwrap();
    let captured: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
    let cap_clone = Arc::clone(&captured);

    let srv = thread::spawn(move || {
        // Serve 7 requests: status, nodes.list, modules.list, pair, sync, adopt, unbind
        for _ in 0..7 {
            let Ok((mut conn, _)) = listener.accept() else {
                break;
            };
            let mut rdr = BufReader::new(conn.try_clone().unwrap());
            let mut line = String::new();
            let _ = rdr.read_line(&mut line);
            cap_clone.lock().unwrap().push(line.clone());

            let resp = if line.contains("zmesh.status") {
                r#"{"jsonrpc":"2.0","id":1,"result":{"version":"1.1.0","role":"controller","al_mac":"aa:bb:cc:dd:ee:01","l2_active":true,"udp_active":false,"uptime_ms":42000,"nodes_total":2,"nodes_online":1,"pair_mode":"idle","pair_remaining":0,"ssid":"FerroHome","wsc_handshakes":3,"roam_events":1}}"#
            } else if line.contains("zmesh.nodes.list") {
                r#"{"jsonrpc":"2.0","id":1,"result":{"count":2,"nodes":[{"node_id":"fttr-1","al_mac":"11:22:33:44:55:66","name":"客厅光猫","vendor":"ZTE","model":"G1612-C","proto_id":"zte_oem","ip":"192.168.10.20","role":"agent","backhaul_type":"ethernet","hops":1,"link_rssi_dbm":0,"link_tx_mbps":1000,"link_rx_mbps":1000,"encrypted_ready":true,"need_re_pair":false,"tx_status":"","ssh_managed":false,"online":true,"ports":[{"slot":1,"up":true,"speed_mbps":1000}],"radios":[{"band":"5g","channel":36}],"clients":[{"mac":"de:ad:be:ef:00:01"}]},{"node_id":"qwrt-new","al_mac":"aa:11:22:33:44:55","name":"QWRT-AP","vendor":"OpenWrt","model":"AX6000","proto_id":"owrt_ubus","ip":"192.168.10.88","role":"agent","backhaul_type":"ethernet","hops":1,"link_rssi_dbm":0,"link_tx_mbps":2500,"link_rx_mbps":2500,"encrypted_ready":false,"need_re_pair":false,"tx_status":"","ssh_managed":false,"online":true,"ports":[],"radios":[],"clients":[]}]}}"#
            } else if line.contains("zmesh.modules.list") {
                r#"{"jsonrpc":"2.0","id":1,"result":{"abi_version":1,"modules":[{"id":"zte_oem","name":"ZTE OEM FTTR","vendor":"ZTE","enabled":true,"rx_matched":12,"tx_lowered":4},{"id":"owrt_ubus","name":"OpenWrt ubus","vendor":"OpenWrt","enabled":true,"rx_matched":5,"tx_lowered":1}]}}"#
            } else if line.contains("zmesh.pair") {
                r#"{"jsonrpc":"2.0","id":1,"result":{"ok":true,"pair_mode":"wps","pair_remaining":120}}"#
            } else if line.contains("zmesh.sync") {
                r#"{"jsonrpc":"2.0","id":1,"result":{"ok":true,"tx_id":7,"dispatched":1}}"#
            } else if line.contains("zmesh.nodes.adopt") {
                r#"{"jsonrpc":"2.0","id":1,"result":{"ok":true,"status":"adopting","al_mac":"aa:11:22:33:44:55","host":"192.168.10.88","proto_id":"owrt_ubus"}}"#
            } else if line.contains("zmesh.node.action") {
                r#"{"jsonrpc":"2.0","id":1,"result":{"ok":true,"al_mac":"11:22:33:44:55:66","action":"unbind","error":""}}"#
            } else {
                r#"{"jsonrpc":"2.0","id":1,"error":{"code":-32601,"message":"unknown"}}"#
            };
            let _ = writeln!(conn, "{resp}");
            let _ = conn.flush();
        }
    });

    let board = BoardCapabilities::g100s_17n3();
    let get_resp = handle_wireless_mesh_get(Some(&sys), &board);
    assert_eq!(get_resp.status, 200);
    let body = String::from_utf8_lossy(&get_resp.body);
    assert!(body.contains(r#""enabled":true"#), "{body}");
    assert!(body.contains(r#""running":true"#), "{body}");
    assert!(body.contains(r#""arch_mode":"zmesh_hybrid""#), "{body}");
    assert!(body.contains(r#""backhaul_mode":"wired""#), "{body}");
    assert!(body.contains(r#""ubus_user":"admin""#), "{body}");
    assert!(body.contains(r#""has_passphrase":true"#), "{body}");
    assert!(body.contains(r#""has_ubus_pass":true"#), "{body}");
    assert!(!body.contains("UltraSecretWifiKey99!"), "Wi-Fi passphrase leaked!");
    assert!(!body.contains("SuperSecretUbusPass!"), "ubus_pass leaked!");
    assert!(body.contains(r#""nodes_total":1"#), "{body}");
    assert!(body.contains(r#""nodes_online":1"#), "{body}");
    assert!(body.contains(r#""discovered_count":1"#), "{body}");
    assert!(body.contains(r#""model":"G1612-C""#), "{body}");
    assert!(body.contains(r#""protocol_label":"ZTE FTTR""#), "{body}");
    assert!(body.contains(r#""model":"AX6000""#), "{body}");
    assert!(body.contains(r#""protocol_label":"QWRT / OpenWrt""#), "{body}");

    // Action 1: open_pair_window
    let r_pair = handle_wireless_mesh_post(
        &make_req(r#"{"action":"open_pair_window"}"#),
        Some(&sys),
        &tx,
        &board,
        "zm-pair",
    );
    assert_eq!(r_pair.status, 200, "{}", String::from_utf8_lossy(&r_pair.body));
    assert!(String::from_utf8_lossy(&r_pair.body).contains(r#""pair_remaining":120"#));

    // Action 2: sync_all (must NOT send empty passphrase so zmeshd preserves its loaded secret)
    let r_sync = handle_wireless_mesh_post(
        &make_req(r#"{"action":"sync_all","ssid":"FerroHome"}"#),
        Some(&sys),
        &tx,
        &board,
        "zm-sync",
    );
    assert_eq!(r_sync.status, 200, "{}", String::from_utf8_lossy(&r_sync.body));
    assert!(String::from_utf8_lossy(&r_sync.body).contains(r#""dispatched":1"#));

    // Action 3: adopt over Unix socket (secret never persisted to wireless_mesh.tsv)
    let r_adopt = handle_wireless_mesh_post(
        &make_req(
            r#"{"action":"adopt","host":"192.168.10.88","proto":"owrt_ubus","username":"root","password":"NodeAdoptSecret!","al_mac":"aa:11:22:33:44:55"}"#,
        ),
        Some(&sys),
        &tx,
        &board,
        "zm-adopt",
    );
    assert_eq!(r_adopt.status, 200, "{}", String::from_utf8_lossy(&r_adopt.body));
    assert!(String::from_utf8_lossy(&r_adopt.body).contains(r#""al_mac":"aa:11:22:33:44:55""#));

    // Action 4: unpair -> zmesh.node.action unbind
    let r_unbind = handle_wireless_mesh_post(
        &make_req(r#"{"action":"unpair","al_mac":"11:22:33:44:55:66"}"#),
        Some(&sys),
        &tx,
        &board,
        "zm-unbind",
    );
    assert_eq!(r_unbind.status, 200, "{}", String::from_utf8_lossy(&r_unbind.body));

    // Validation guards
    assert_eq!(
        handle_wireless_mesh_post(
            &make_req(r#"{"action":"adopt","host":"bad host;rm"}"#),
            Some(&sys),
            &tx,
            &board,
            "zm-bad1"
        )
        .status,
        400
    );
    assert_eq!(
        handle_wireless_mesh_post(
            &make_req(r#"{"action":"unpair","al_mac":"not-a-mac"}"#),
            Some(&sys),
            &tx,
            &board,
            "zm-bad2"
        )
        .status,
        400
    );

    // Verify staging TSV never captured plaintext secrets
    let tsv = fs::read_to_string(tx.join("wireless_mesh.tsv")).unwrap_or_default();
    assert!(!tsv.contains("NodeAdoptSecret!"), "adopt password leaked to TSV!");
    assert!(!tsv.contains("UltraSecretWifiKey99!"), "passphrase leaked to TSV!");

    srv.join().unwrap();
    let reqs = captured.lock().unwrap();
    assert_eq!(reqs.len(), 7);
    assert!(
        !reqs[4].contains("passphrase"),
        "sync_all must omit passphrase when caller didn't pass one: {}",
        reqs[4]
    );
    assert!(reqs[5].contains(r#""method":"zmesh.nodes.adopt""#));
    assert!(reqs[6].contains(r#""action":"unbind""#));

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn v420_prplmesh_protection_node_rooms_and_adopt_all_discovered() {
    let dir = tmp_dir("v420_mesh");
    let sys = dir.join("sys");
    let tx = dir.join("tx");
    fs::create_dir_all(sys.join("etc/config")).unwrap();
    fs::create_dir_all(sys.join("var/run/zmesh")).unwrap();
    fs::create_dir_all(&tx).unwrap();

    // 1. prplMesh engine protection: NEVER switch arch_mode or run zmesh-only RPCs
    fs::write(
        sys.join("etc/config/zmesh"),
        "config zmesh 'global'\n\toption enabled '1'\n\toption arch_mode 'prplmesh'\n",
    )
    .unwrap();
    fs::write(
        sys.join("etc/config/wireless"),
        "config wifi-iface 'default_radio1'\n\toption device 'radio1'\n\toption mode 'ap'\n\toption network 'lan'\n\toption ssid 'MainRouter'\n\toption key 'MainWifiSecret88'\n",
    )
    .unwrap();
    assert_eq!(
        read_primary_wifi_passphrase(Some(&sys)).as_deref(),
        Some("MainWifiSecret88")
    );

    let board = BoardCapabilities::g100p_17n6();
    for forbidden in [
        r#"{"action":"sync_all"}"#,
        r#"{"action":"adopt","host":"192.168.10.2"}"#,
        r#"{"action":"adopt_all_discovered"}"#,
        r#"{"action":"unpair","al_mac":"11:22:33:44:55:66"}"#,
    ] {
        let r = handle_wireless_mesh_post(&make_req(forbidden), Some(&sys), &tx, &board, "prpl-guard");
        assert_eq!(r.status, 409, "{forbidden} -> {}", String::from_utf8_lossy(&r.body));
        assert!(String::from_utf8_lossy(&r.body).contains("ENGINE_ACTION_UNSUPPORTED"));
    }
    // set_node_room still works cleanly under prplMesh
    let r_room = handle_wireless_mesh_post(
        &make_req(r#"{"action":"set_node_room","al_mac":"11:22:33:44:55:66","room":"主卧"}"#),
        Some(&sys),
        &tx,
        &board,
        "room-1",
    );
    assert_eq!(r_room.status, 200, "{}", String::from_utf8_lossy(&r_room.body));
    assert!(String::from_utf8_lossy(&r_room.body).contains(r#""room":"主卧""#));

    // 2. Switch fixture to zmesh_hybrid + mock Unix socket to test room merge & adopt_all_discovered
    fs::write(
        sys.join("etc/config/zmesh"),
        "config zmesh 'global'\n\toption enabled '1'\n\toption arch_mode 'zmesh_hybrid'\n\toption ssid 'FerroHome'\n",
    )
    .unwrap();
    let sock_path = sys.join("var/run/zmesh/zmeshd.sock");
    let listener = UnixListener::bind(&sock_path).unwrap();
    let captured = Arc::new(Mutex::new(Vec::<String>::new()));
    let cap_srv = Arc::clone(&captured);
    let srv = std::thread::spawn(move || {
        let mut count = 0usize;
        while count < 6 {
            let (mut stream, _) = listener.accept().unwrap();
            let mut reader = BufReader::new(stream.try_clone().unwrap());
            let mut line = String::new();
            reader.read_line(&mut line).unwrap();
            cap_srv.lock().unwrap().push(line.clone());
            let reply = if line.contains("zmesh.status") {
                r#"{"id":1,"ok":true,"result":{"arch_mode":"zmesh_hybrid","role":"controller","nodes_total":1,"nodes_online":1}}"#
            } else if line.contains("zmesh.nodes.list") {
                r#"{"jsonrpc":"2.0","id":2,"result":{"count":3,"nodes":[{"node_id":"fttr-1","al_mac":"11:22:33:44:55:66","ip":"192.168.10.2","model":"G1612-C","role":"agent","online":true,"encrypted_ready":true,"ssh_managed":false,"proto_id":"zte_oem"},{"node_id":"disc-1","al_mac":"aa:bb:cc:dd:ee:01","ip":"192.168.10.31","model":"AX6000","role":"agent","online":true,"encrypted_ready":false,"ssh_managed":false,"proto_id":"owrt_ubus"},{"node_id":"disc-2","al_mac":"aa:bb:cc:dd:ee:02","ip":"192.168.10.32","model":"AX3000","role":"agent","online":true,"encrypted_ready":false,"ssh_managed":false,"proto_id":"owrt_ubus"}]}}"#
            } else if line.contains("zmesh.modules.list") {
                r#"{"id":3,"ok":true,"result":{"modules":[]}}"#
            } else if line.contains("zmesh.nodes.adopt") {
                r#"{"id":4,"ok":true,"result":{"adopted":true}}"#
            } else {
                r#"{"id":9,"ok":true,"result":{}}"#
            };
            stream.write_all(reply.as_bytes()).unwrap();
            stream.write_all(b"\n").unwrap();
            stream.flush().unwrap();
            count += 1;
        }
    });

    let get_resp = handle_wireless_mesh_get(Some(&sys), &board);
    assert_eq!(get_resp.status, 200);
    let gb = String::from_utf8_lossy(&get_resp.body);
    assert!(gb.contains(r#""room":"主卧""#), "{gb}");
    assert!(gb.contains(r#""node_rooms":{"11:22:33:44:55:66":"主卧"}"#), "{gb}");

    let batch = handle_wireless_mesh_post(
        &make_req(r#"{"action":"adopt_all_discovered"}"#),
        Some(&sys),
        &tx,
        &board,
        "batch-1",
    );
    assert_eq!(batch.status, 200, "{}", String::from_utf8_lossy(&batch.body));
    let bb = String::from_utf8_lossy(&batch.body);
    assert!(bb.contains(r#""attempted":2"#), "{bb}");
    assert!(bb.contains(r#""adopted":2"#), "{bb}");
    assert!(bb.contains(r#""failed":0"#), "{bb}");

    srv.join().unwrap();
    let reqs = captured.lock().unwrap();
    assert_eq!(reqs.len(), 6);
    assert!(reqs[4].contains(r#""method":"zmesh.nodes.adopt""#));
    assert!(reqs[5].contains(r#""method":"zmesh.nodes.adopt""#));

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn zmesh_r7_split_band_smart_connect_and_roam_11r_auto_compat() {
    let dir = tmp_dir("r7_compat");
    let sys = dir.join("sys");
    let tx = dir.join("tx");
    fs::create_dir_all(sys.join("etc/config")).unwrap();
    fs::create_dir_all(sys.join("var/run/zmesh")).unwrap();
    fs::create_dir_all(&tx).unwrap();

    fs::write(
        sys.join("etc/config/zmesh"),
        "config zmesh 'global'\n\
         \toption enabled '1'\n\
         \toption role 'controller'\n\
         \toption arch_mode 'zmesh_hybrid'\n\
         \toption smart_connect '0'\n\
         \toption fttr_auto_enroll '1'\n\
         \toption fttr_cascade '0'\n\
         \toption roam_11r 'auto'\n\
         \toption ssid 'FerroHome-2G'\n\
         \toption passphrase 'Secret2GPassword!'\n\
         \toption ssid_5g 'FerroHome-5G'\n\
         \toption encryption_5g 'sae-mixed'\n\
         \toption passphrase_5g 'Secret5GPassword!'\n",
    )
    .unwrap();

    let sock_path = sys.join("var/run/zmesh/zmeshd.sock");
    let listener = UnixListener::bind(&sock_path).unwrap();
    let captured = Arc::new(Mutex::new(Vec::<String>::new()));
    let cap_srv = Arc::clone(&captured);
    let srv = thread::spawn(move || {
        for _ in 0..4 {
            let Ok((mut conn, _)) = listener.accept() else {
                break;
            };
            let mut rdr = BufReader::new(conn.try_clone().unwrap());
            let mut line = String::new();
            let _ = rdr.read_line(&mut line);
            cap_srv.lock().unwrap().push(line.clone());
            let resp = if line.contains("zmesh.status") {
                r#"{"jsonrpc":"2.0","id":1,"result":{"version":"1.1.0","role":"controller","nodes_total":0,"nodes_online":0}}"#
            } else if line.contains("zmesh.nodes.list") {
                r#"{"jsonrpc":"2.0","id":1,"result":{"count":0,"nodes":[]}}"#
            } else if line.contains("zmesh.modules.list") {
                r#"{"jsonrpc":"2.0","id":1,"result":{"modules":[]}}"#
            } else if line.contains("zmesh.sync") {
                r#"{"jsonrpc":"2.0","id":1,"result":{"ok":true,"tx_id":9,"dispatched":1}}"#
            } else {
                r#"{"jsonrpc":"2.0","id":1,"result":{}}"#
            };
            let _ = writeln!(conn, "{resp}");
            let _ = conn.flush();
        }
    });

    let board = BoardCapabilities::g100s_17n3();
    let get_resp = handle_wireless_mesh_get(Some(&sys), &board);
    assert_eq!(get_resp.status, 200);
    let gb = String::from_utf8_lossy(&get_resp.body);
    assert!(gb.contains(r#""smart_connect":false"#), "{gb}");
    assert!(gb.contains(r#""roam_11r_mode":"auto""#), "{gb}");
    assert!(gb.contains(r#""ssid_5g":"FerroHome-5G""#), "{gb}");
    assert!(gb.contains(r#""has_passphrase_5g":true"#), "{gb}");
    assert!(!gb.contains("Secret5GPassword!"), "5G passphrase leaked!");

    // Open 5G split-band sync must send empty passphrase_5g and never leak 2G key or persist secrets
    let r_sync = handle_wireless_mesh_post(
        &make_req(
            r#"{"action":"sync_all","smart_connect":false,"ssid":"FerroHome-2G","ssid_5g":"FerroHome-5G-Open","encryption_5g":"none","passphrase_5g":"IgnoredBecauseOpen"}"#,
        ),
        Some(&sys),
        &tx,
        &board,
        "r7-sync",
    );
    assert_eq!(r_sync.status, 200, "{}", String::from_utf8_lossy(&r_sync.body));

    let tsv = fs::read_to_string(tx.join("wireless_mesh.tsv")).unwrap_or_default();
    assert!(!tsv.contains("IgnoredBecauseOpen"), "passphrase_5g leaked to TSV!");

    srv.join().unwrap();
    let reqs = captured.lock().unwrap();
    assert_eq!(reqs.len(), 4);
    assert!(reqs[3].contains(r#""smart_connect":false"#), "{}", reqs[3]);
    assert!(reqs[3].contains(r#""encryption_5g":"none""#), "{}", reqs[3]);
    assert!(reqs[3].contains(r#""passphrase_5g":"""#), "{}", reqs[3]);
    assert!(!reqs[3].contains("IgnoredBecauseOpen"), "{}", reqs[3]);

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn issue36_foreign_easymesh_controller_never_hijacks_managed_nodes_and_counts_stay_atomic() {
    let dir = tmp_dir("issue36_foreign_ctrl");
    let sys = dir.join("sys");
    fs::create_dir_all(sys.join("etc/config")).unwrap();
    fs::create_dir_all(sys.join("tmp")).unwrap();
    fs::write(
        sys.join("etc/config/zmesh"),
        "config zmesh 'global'\n\toption enabled '1'\n\toption role 'controller'\n\toption arch_mode 'zmesh_hybrid'\n",
    )
    .unwrap();

    // 1. Live fixture simulating G100P-17N6 real-device flap:
    //    - Local controller AL-MAC is aa:bb:cc:dd:ee:01
    //    - Foreign unmanaged EasyMesh-R1 (de:ad:be:ef:00:11) transiently claims role="controller"
    //    - Explicit managed=false peer and empty-ip/empty-mac unmanaged peer must also stay discovered
    fs::write(
        sys.join("tmp/zmesh_status.json"),
        r#"{"version":"1.1.0","role":"controller","al_mac":"aa:bb:cc:dd:ee:01","nodes_total":4,"nodes_online":4,"pair_mode":"idle","pair_remaining":0}"#,
    )
    .unwrap();
    fs::write(
        sys.join("tmp/zmesh_nodes.json"),
        r#"{"count":4,"nodes":[
            {"node_id":"em-r1","al_mac":"de:ad:be:ef:00:11","model":"EasyMesh-R1","proto_id":"easymesh","ip":"","role":"controller","encrypted_ready":false,"ssh_managed":false,"online":true},
            {"node_id":"em-r2","al_mac":"de:ad:be:ef:00:22","model":"EasyMesh-R1","proto_id":"easymesh","ip":"192.168.10.50","role":"agent","encrypted_ready":true,"ssh_managed":false,"managed":false,"online":true},
            {"node_id":"em-r3","al_mac":"","model":"EasyMesh-R1","proto_id":"easymesh","ip":"","role":"agent","encrypted_ready":false,"ssh_managed":false,"online":true},
            {"node_id":"em-r4","al_mac":"de:ad:be:ef:00:44","model":"AX6000","proto_id":"owrt_ubus","ip":"192.168.10.54","role":"agent","encrypted_ready":false,"ssh_managed":false,"online":true}
        ]}"#,
    )
    .unwrap();

    let board = BoardCapabilities::g100p_17n6();
    let resp = handle_wireless_mesh_get(Some(&sys), &board);
    assert_eq!(resp.status, 200);
    let body = String::from_utf8_lossy(&resp.body);
    assert!(body.contains(r#""nodes_total":0"#), "{body}");
    assert!(body.contains(r#""nodes_online":0"#), "{body}");
    assert!(body.contains(r#""discovered_count":4"#), "{body}");
    assert!(body.contains(r#""nodes":[]"#), "{body}");
    // Foreign peer must be normalized from controller -> agent so it never hijacks [主路由]
    let disc_body = find_json_array_body(&body, "discovered").expect("discovered array");
    assert!(disc_body.contains(r#""al_mac":"de:ad:be:ef:00:11""#), "{disc_body}");
    assert!(
        !disc_body.contains(r#""role":"controller""#),
        "foreign EasyMesh peer must not emit role=controller: {disc_body}"
    );

    // 2. When local controller itself appears with al_mac == local_al_mac, keep role="controller" & managed=true
    let rooms = BTreeMap::new();
    let part = normalize_and_partition_nodes(
        r#"{"nodes":[
            {"node_id":"local","al_mac":"AA:BB:CC:DD:EE:01","model":"G100P-17N6","proto_id":"easymesh","role":"controller","encrypted_ready":false,"ssh_managed":false,"online":true},
            {"node_id":"foreign","al_mac":"11:22:33:44:55:66","model":"EasyMesh-R1","proto_id":"easymesh","role":"controller","encrypted_ready":false,"ssh_managed":false,"online":true}
        ]}"#,
        &rooms,
        Some("aa:bb:cc:dd:ee:01"),
    );
    assert_eq!(part.managed_json.len(), 1);
    assert_eq!(part.online_managed, 1);
    assert_eq!(part.discovered_json.len(), 1);
    assert!(part.managed_json[0].contains(r#""role":"controller""#));
    assert!(part.discovered_json[0].contains(r#""role":"agent""#));
    assert!(part.discovered_json[0].contains(r#""managed":false"#));

    // 3. Atomic count guard: if zmesh_nodes.json is absent while zmesh_status.json reports nodes_total=4,
    //    GET /api/wireless/mesh MUST emit nodes_total=0 matching its empty nodes[] array.
    let _ = fs::remove_file(sys.join("tmp/zmesh_nodes.json"));
    let resp2 = handle_wireless_mesh_get(Some(&sys), &board);
    assert_eq!(resp2.status, 200);
    let body2 = String::from_utf8_lossy(&resp2.body);
    assert!(body2.contains(r#""nodes_total":0"#), "{body2}");
    assert!(body2.contains(r#""nodes_online":0"#), "{body2}");
    assert!(body2.contains(r#""discovered_count":0"#), "{body2}");
    assert!(body2.contains(r#""nodes":[]"#), "{body2}");

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn issue36_roam_rssi_unified_with_zte_roam_and_split_band_blank_psk_preservation() {
    let dir = tmp_dir("issue36_rssi_split");
    let sys = dir.join("sys");
    let tx = dir.join("tx");
    fs::create_dir_all(sys.join("etc/config")).unwrap();
    fs::create_dir_all(sys.join("var/run/zmesh")).unwrap();
    fs::create_dir_all(&tx).unwrap();

    let board = BoardCapabilities::g100p_17n6();

    // 1. Factory zte_roam (no explicit roam_rssi_5g/2g) + zmesh (-74/-78) ->
    //    MUST fall through to zmesh.global (-74 / -78) matching UCI & /api/wireless/roaming!
    fs::write(
        sys.join("etc/config/zmesh"),
        "config zmesh 'global'\n\
         \toption enabled '1'\n\
         \toption arch_mode 'zmesh_hybrid'\n\
         \toption roam_rssi_threshold '-74'\n\
         \toption roam_rssi_5g '-74'\n\
         \toption roam_rssi_2g '-78'\n\
         \toption smart_connect '0'\n\
         \toption fttr_auto_enroll '1'\n\
         \toption fttr_cascade '1'\n\
         \toption ssid 'Ferro-2G'\n\
         \toption passphrase 'Main2GSecret88'\n\
         \toption ssid_5g 'Ferro-5G'\n\
         \toption encryption_5g 'sae-mixed'\n\
         \toption passphrase_5g 'Main5GSecret99'\n",
    )
    .unwrap();
    fs::write(
        sys.join("etc/config/zte_roam"),
        "config roam 'global'\n\toption enabled '0'\n\toption profile 'balanced'\n",
    )
    .unwrap();

    let resp1 = handle_wireless_mesh_get(Some(&sys), &board);
    assert_eq!(resp1.status, 200);
    let b1 = String::from_utf8_lossy(&resp1.body);
    assert!(b1.contains(r#""roam_rssi_5g":-74"#), "{b1}");
    assert!(b1.contains(r#""roam_rssi_2g":-78"#), "{b1}");
    assert!(b1.contains(r#""roam_rssi_threshold":-74"#), "{b1}");
    assert!(b1.contains(r#""smart_connect":false"#), "{b1}");
    assert!(b1.contains(r#""fttr_auto_enroll":true"#), "{b1}");
    assert!(b1.contains(r#""fttr_cascade":true"#), "{b1}");
    assert!(b1.contains(r#""ssid_5g":"Ferro-5G""#), "{b1}");
    assert!(b1.contains(r#""encryption_5g":"sae-mixed""#), "{b1}");
    assert!(b1.contains(r#""has_passphrase_5g":true"#), "{b1}");
    assert!(!b1.contains("Main5GSecret99"), "5G passphrase leaked!");

    // 2. Explicit zte_roam.global 5G overrides zmesh.global; roam_rssi_2g stays on zmesh floor (-78)
    //    because zte_roam.global.roam_rssi_2g is usteer's 2.4G→5G upgrade ceiling.
    fs::write(
        sys.join("etc/config/zte_roam"),
        "config roam 'global'\n\toption enabled '1'\n\toption roam_rssi_5g '-69'\n\toption roam_rssi_2g '-58'\n",
    )
    .unwrap();
    let resp2 = handle_wireless_mesh_get(Some(&sys), &board);
    assert_eq!(resp2.status, 200);
    let b2 = String::from_utf8_lossy(&resp2.body);
    assert!(b2.contains(r#""roam_rssi_5g":-69"#), "{b2}");
    assert!(b2.contains(r#""roam_rssi_2g":-78"#), "{b2}");
    assert!(b2.contains(r#""roam_rssi_threshold":-69"#), "{b2}");

    // 3. POST save with roam_rssi_5g/2g + split-band blank passphrase_5g preserves secret & stages unified values
    let post_ok = handle_wireless_mesh_post(
        &make_req(
            r#"{"action":"save","smart_connect":false,"ssid":"Ferro-2G","encryption":"sae-mixed","passphrase":"","ssid_5g":"Ferro-5G-Split","encryption_5g":"sae-mixed","passphrase_5g":"","fttr_auto_enroll":true,"fttr_cascade":true,"roam_rssi_5g":-70,"roam_rssi_2g":-76}"#,
        ),
        Some(&sys),
        &tx,
        &board,
        "i36-save",
    );
    assert_eq!(post_ok.status, 200, "{}", String::from_utf8_lossy(&post_ok.body));
    let tsv = fs::read_to_string(tx.join("wireless_mesh.tsv")).unwrap_or_default();
    assert!(tsv.contains("smart_connect\tfalse"), "{tsv}");
    assert!(tsv.contains("ssid_5g\tFerro-5G-Split"), "{tsv}");
    assert!(tsv.contains("encryption_5g\tsae-mixed"), "{tsv}");
    assert!(tsv.contains("fttr_auto_enroll\ttrue"), "{tsv}");
    assert!(tsv.contains("fttr_cascade\ttrue"), "{tsv}");
    assert!(tsv.contains("roam_rssi_5g\t-70"), "{tsv}");
    assert!(tsv.contains("roam_rssi_threshold\t-70"), "{tsv}");
    assert!(tsv.contains("roam_rssi_2g\t-76"), "{tsv}");

    // 4. Short non-empty passphrase_5g with encrypted 5G is rejected with 400
    let post_bad = handle_wireless_mesh_post(
        &make_req(
            r#"{"action":"save","smart_connect":false,"ssid_5g":"Ferro-5G","encryption_5g":"sae-mixed","passphrase_5g":"1234"}"#,
        ),
        Some(&sys),
        &tx,
        &board,
        "i36-bad-psk5",
    );
    assert_eq!(post_bad.status, 400, "{}", String::from_utf8_lossy(&post_bad.body));

    // 5. sync_all with blank passphrase_5g and encrypted 5G MUST omit passphrase_5g in zmesh.sync RPC
    let sock_path = sys.join("var/run/zmesh/zmeshd.sock");
    let listener = UnixListener::bind(&sock_path).unwrap();
    let captured = Arc::new(Mutex::new(Vec::<String>::new()));
    let cap_srv = Arc::clone(&captured);
    let srv = thread::spawn(move || {
        if let Ok((mut conn, _)) = listener.accept() {
            let mut rdr = BufReader::new(conn.try_clone().unwrap());
            let mut line = String::new();
            let _ = rdr.read_line(&mut line);
            cap_srv.lock().unwrap().push(line);
            let _ = writeln!(
                conn,
                r#"{{"jsonrpc":"2.0","id":1,"result":{{"ok":true,"tx_id":11,"dispatched":1}}}}"#
            );
            let _ = conn.flush();
        }
    });
    let sync_keep = handle_wireless_mesh_post(
        &make_req(
            r#"{"action":"sync_all","smart_connect":false,"ssid":"Ferro-2G","passphrase":"","ssid_5g":"Ferro-5G","encryption_5g":"sae-mixed","passphrase_5g":""}"#,
        ),
        Some(&sys),
        &tx,
        &board,
        "i36-sync-keep",
    );
    assert_eq!(sync_keep.status, 200, "{}", String::from_utf8_lossy(&sync_keep.body));
    srv.join().unwrap();
    let reqs = captured.lock().unwrap();
    assert_eq!(reqs.len(), 1);
    assert!(reqs[0].contains(r#""smart_connect":false"#), "{}", reqs[0]);
    assert!(reqs[0].contains(r#""ssid_5g":"Ferro-5G""#), "{}", reqs[0]);
    assert!(reqs[0].contains(r#""encryption_5g":"sae-mixed""#), "{}", reqs[0]);
    assert!(
        !reqs[0].contains("passphrase_5g"),
        "blank passphrase_5g must be omitted so zmeshd keeps stored 5G key: {}",
        reqs[0]
    );
    assert!(
        !reqs[0].contains(r#""passphrase""#),
        "blank passphrase must be omitted so zmeshd keeps stored 2.4G key: {}",
        reqs[0]
    );

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn v43_coherent_creds_stale_clients_and_remote_only_sync() {
    let primary = PrimaryWifiCreds {
        ssid: "MainHome".to_string(),
        encryption: "sae-mixed".to_string(),
        key: "MainSecret99".to_string(),
        ssid_5g: Some("MainHome-5G".to_string()),
        encryption_5g: Some("sae-mixed".to_string()),
        key_5g: Some("Main5GSecret".to_string()),
        smart_connect: false,
    };

    // 1. Placeholder SSID + explicit password MUST be rejected
    assert!(decide_coherent_mesh_cred_update(
        "ZMesh",
        None,
        Some("ZMesh"),
        None,
        Some("UserPass123"),
        false,
        Some(&primary),
    )
    .is_err());
    assert!(decide_coherent_mesh_cred_update(
        "ZWRT",
        None,
        None,
        None,
        Some("UserPass123"),
        false,
        Some(&primary),
    )
    .is_err());

    // 2. Placeholder SSID with stale old password and no explicit SSID replaces ENTIRE tuple from primary
    assert_eq!(
        decide_coherent_mesh_cred_update(
            "ZMesh",
            Some("OldStaleKey99"),
            None,
            None,
            None,
            false,
            Some(&primary),
        )
        .unwrap(),
        CoherentCredDecision::ReplaceAllFromPrimary(primary.clone())
    );

    // 3. Switching from placeholder SSID to custom SSID without explicit passphrase MUST fail
    assert!(decide_coherent_mesh_cred_update(
        "ZMesh",
        Some("OldStaleKey99"),
        Some("CustomHome"),
        None,
        None,
        false,
        Some(&primary),
    )
    .is_err());

    // 4. Placeholder SSID with stale password and NO primary router drops orphaned secret
    assert_eq!(
        decide_coherent_mesh_cred_update("ZMesh", Some("OldStaleKey99"), None, None, None, false, None)
            .unwrap(),
        CoherentCredDecision::DropOrphanedSecretOnPlaceholder
    );

    // 5. clear_passphrase replaces entire tuple from primary (or rejects when unavailable)
    assert_eq!(
        decide_coherent_mesh_cred_update(
            "OldHome",
            Some("OldKey1234"),
            None,
            None,
            None,
            true,
            Some(&primary),
        )
        .unwrap(),
        CoherentCredDecision::ReplaceAllFromPrimary(primary.clone())
    );
    assert!(decide_coherent_mesh_cred_update(
        "OldHome",
        Some("OldKey1234"),
        None,
        None,
        None,
        true,
        None,
    )
    .is_err());

    // 6. Custom non-placeholder SSID update with blank password preserves existing coherent key
    assert_eq!(
        decide_coherent_mesh_cred_update(
            "OldHome",
            Some("OldKey1234"),
            Some("NewHome"),
            Some("sae"),
            Some(""),
            false,
            Some(&primary),
        )
        .unwrap(),
        CoherentCredDecision::KeepExistingAndApply {
            ssid: Some("NewHome".to_string()),
            encryption: Some("sae".to_string()),
            passphrase: None,
        }
    );

    // 7. Topology normalization filters stale clients (age_ms > 120000) and updates client_count
    let part = normalize_and_partition_nodes(
        r#"{"nodes":[
            {"node_id":"n1","al_mac":"11:22:33:44:55:66","role":"agent","online":true,"encrypted_ready":true,"clients":[
                {"mac":"aa:00:00:00:00:01","age_ms":120000,"signal":-55,"band":"5g"},
                {"mac":"aa:00:00:00:00:02","age_ms":120001,"signal":-42,"band":"5g"},
                {"mac":"aa:00:00:00:00:03","signal":-61,"band":"2g"}
            ]}
        ]}"#,
        &BTreeMap::new(),
        None,
    );
    assert_eq!(part.managed_json.len(), 1);
    let njson = &part.managed_json[0];
    assert!(njson.contains(r#""client_count":2"#), "{njson}");
    assert!(njson.contains("aa:00:00:00:00:01"), "{njson}");
    assert!(!njson.contains("aa:00:00:00:00:02"), "{njson}");
    assert!(njson.contains("aa:00:00:00:00:03"), "{njson}");

    // 8. POST rejects placeholder SSID + password and pure sync_all emits remote_only=true, sync_local=false
    let dir = tmp_dir("v43_remote_only");
    let sys = dir.join("sys");
    let tx = dir.join("tx");
    fs::create_dir_all(sys.join("etc/config")).unwrap();
    fs::create_dir_all(sys.join("var/run/zmesh")).unwrap();
    fs::create_dir_all(&tx).unwrap();
    fs::write(
        sys.join("etc/config/zmesh"),
        "config zmesh 'global'\n\toption enabled '1'\n\toption arch_mode 'zmesh_hybrid'\n",
    )
    .unwrap();
    let board = BoardCapabilities::g100s_17n3();
    let r_bad = handle_wireless_mesh_post(
        &make_req(r#"{"action":"save","ssid":"ZMesh","passphrase":"MySecretPassword1"}"#),
        Some(&sys),
        &tx,
        &board,
        "v43-bad",
    );
    assert_eq!(r_bad.status, 400, "{}", String::from_utf8_lossy(&r_bad.body));

    let sock_path = sys.join("var/run/zmesh/zmeshd.sock");
    let listener = UnixListener::bind(&sock_path).unwrap();
    let captured = Arc::new(Mutex::new(Vec::<String>::new()));
    let cap_srv = Arc::clone(&captured);
    let srv = thread::spawn(move || {
        if let Ok((mut conn, _)) = listener.accept() {
            let mut rdr = BufReader::new(conn.try_clone().unwrap());
            let mut line = String::new();
            let _ = rdr.read_line(&mut line);
            cap_srv.lock().unwrap().push(line);
            let _ = writeln!(
                conn,
                r#"{{"jsonrpc":"2.0","id":1,"result":{{"ok":true,"tx_id":12,"dispatched":1}}}}"#
            );
            let _ = conn.flush();
        }
    });
    let r_pure = handle_wireless_mesh_post(
        &make_req(r#"{"action":"sync_all"}"#),
        Some(&sys),
        &tx,
        &board,
        "v43-pure-sync",
    );
    assert_eq!(r_pure.status, 200, "{}", String::from_utf8_lossy(&r_pure.body));
    srv.join().unwrap();
    let reqs = captured.lock().unwrap();
    assert_eq!(reqs.len(), 1);
    assert!(reqs[0].contains(r#""remote_only":true"#), "{}", reqs[0]);
    assert!(reqs[0].contains(r#""sync_local":false"#), "{}", reqs[0]);
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn pass3_skip_guard_failure_and_cleanup() {
    let dir = tmp_dir("p3_skip_guard");
    // Parent is a regular file -> create_dir_all / open MUST fail
    let blocker = dir.join("not_a_dir");
    fs::write(&blocker, b"x").unwrap();
    let bad_marker = blocker.join("skip_local_sync");
    assert!(SkipLocalSyncGuard::acquire_at(&bad_marker).is_err());

    // Valid path -> marker created with 1\n (0600 on Unix) and removed on drop
    let good_marker = dir.join("run/skip_local_sync");
    {
        let _g = SkipLocalSyncGuard::acquire_at(&good_marker).expect("acquire must succeed");
        assert_eq!(fs::read_to_string(&good_marker).unwrap(), "1\n");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&good_marker).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }
    }
    assert!(!good_marker.exists(), "marker must be deleted on drop");
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn pass3_atomic_cred_tuple_rollback_on_partial_failure() {
    let creds = PrimaryWifiCreds {
        ssid: "RealHome".to_string(),
        encryption: "sae-mixed".to_string(),
        key: "SuperKey99".to_string(),
        ssid_5g: Some("RealHome-5G".to_string()),
        encryption_5g: Some("sae".to_string()),
        key_5g: Some("Super5GKey".to_string()),
        smart_connect: false,
    };

    // 1. Happy path writes full tuple and never reverts
    let ops = std::cell::RefCell::new(Vec::new());
    let mut reverted = false;
    let ok = write_primary_creds_to_zmesh_uci_with(
        &creds,
        |k, v| {
            ops.borrow_mut().push(format!("set {k}={v}"));
            Ok(())
        },
        |k| {
            ops.borrow_mut().push(format!("del {k}"));
            Ok(())
        },
        || {
            reverted = true;
            Ok(())
        },
    );
    assert!(ok.is_ok());
    assert!(!reverted);
    let ops = ops.into_inner();
    assert!(ops.iter().any(|o| o == "set zmesh.global.ssid=RealHome"));
    assert!(ops.iter().any(|o| o == "set zmesh.global.passphrase=SuperKey99"));
    assert!(ops.iter().any(|o| o == "set zmesh.global.ssid_5g=RealHome-5G"));
    assert!(ops.iter().any(|o| o == "del zmesh.global.key"));
    assert!(ops.iter().any(|o| o == "del zmesh.global.key_5g"));

    // 2. Failure on any set_kv or del_opt MUST return Err AND invoke revert("zmesh")
    for fail_key in [
        "zmesh.global.ssid",
        "zmesh.global.encryption",
        "zmesh.global.passphrase",
        "zmesh.global.key",
        "zmesh.global.ssid_5g",
        "zmesh.global.passphrase_5g",
    ] {
        let mut reverted_flag = false;
        let res = write_primary_creds_to_zmesh_uci_with(
            &creds,
            |k, _v| {
                if k == fail_key {
                    Err(format!("injected failure on {k}"))
                } else {
                    Ok(())
                }
            },
            |k| {
                if k == fail_key {
                    Err(format!("injected del failure on {k}"))
                } else {
                    Ok(())
                }
            },
            || {
                reverted_flag = true;
                Ok(())
            },
        );
        assert!(res.is_err(), "expected error when {fail_key} fails");
        assert!(reverted_flag, "expected revert when {fail_key} fails");
    }

    // 3. Placeholder 2.4G or 5G SSID rejected before any UCI write
    let bad_2g = PrimaryWifiCreds {
        ssid: " zmesh ".to_string(),
        ..creds.clone()
    };
    let bad_5g = PrimaryWifiCreds {
        ssid_5g: Some("zwrt".to_string()),
        ..creds
    };
    for bad in [&bad_2g, &bad_5g] {
        let touched = std::cell::Cell::new(false);
        let res = write_primary_creds_to_zmesh_uci_with(
            bad,
            |_, _| {
                touched.set(true);
                Ok(())
            },
            |_| {
                touched.set(true);
                Ok(())
            },
            || Ok(()),
        );
        assert!(res.is_err());
        assert!(!touched.get());
    }
}

#[test]
fn pass3_placeholder_ssid_checks_5g_case_insensitive_and_primary_inheritance() {
    for ph in ["", "   ", "ZMesh", "zmesh", " ZMESH ", "ZWRT", "zwrt", "\tZwRt\n"] {
        assert!(is_placeholder_mesh_ssid(ph), "expected placeholder: {ph:?}");
    }
    assert!(!is_placeholder_mesh_ssid("ZMesh-Home"));
    assert!(!is_placeholder_mesh_ssid("RealHome"));

    let dir = tmp_dir("p3_placeholder");
    let sys = dir.join("sys");
    let tx = dir.join("tx");
    fs::create_dir_all(sys.join("etc/config")).unwrap();
    fs::create_dir_all(&tx).unwrap();

    // 1. MLO with placeholder SSID is skipped in favor of real AP
    fs::write(
        sys.join("etc/config/wireless"),
        "config wifi-device 'radio0'\n\toption band '2g'\n\
         config wifi-device 'radio1'\n\toption band '5g'\n\
         config wifi-iface 'zte_wifi7_mlo'\n\toption mode 'ap'\n\toption mlo '1'\n\toption ssid 'zmesh'\n\toption key 'Secret12345'\n\
         config wifi-iface 'default_radio0'\n\toption device 'radio0'\n\toption mode 'ap'\n\toption network 'lan'\n\toption ssid 'RealHome'\n\toption encryption 'sae-mixed'\n\toption key 'RealSecret1'\n\
         config wifi-iface 'default_radio1'\n\toption device 'radio1'\n\toption mode 'ap'\n\toption network 'lan'\n\toption ssid ' ZWRT '\n\toption encryption 'sae-mixed'\n\toption key 'RealSecret2'\n",
    )
    .unwrap();
    let creds = read_primary_wifi_credentials(Some(&sys)).expect("should inherit real 2.4G AP");
    assert_eq!(creds.ssid, "RealHome");
    assert!(creds.smart_connect, "placeholder 5G SSID must not be inherited");
    assert_eq!(creds.ssid_5g, None);

    // 2. All APs with placeholder SSIDs -> None
    fs::write(
        sys.join("etc/config/wireless"),
        "config wifi-device 'radio0'\n\toption band '2g'\n\
         config wifi-device 'radio1'\n\toption band '5g'\n\
         config wifi-iface 'default_radio0'\n\toption device 'radio0'\n\toption mode 'ap'\n\toption ssid 'zmesh'\n\toption key 'Secret12345'\n\
         config wifi-iface 'default_radio1'\n\toption device 'radio1'\n\toption mode 'ap'\n\toption ssid 'zwrt'\n\toption key 'Secret12345'\n",
    )
    .unwrap();
    assert_eq!(read_primary_wifi_credentials(Some(&sys)), None);

    // 3. decide_coherent_mesh_cred_update rejects case-insensitive / trimmed placeholder SSID
    assert!(decide_coherent_mesh_cred_update(
        "RealHome",
        Some("OldSecret1"),
        Some(" zmesh "),
        None,
        None,
        false,
        None,
    )
    .is_err());
    assert!(decide_coherent_mesh_cred_update(
        "RealHome",
        Some("OldSecret1"),
        Some("zwrt"),
        None,
        Some("NewSecret1"),
        false,
        None,
    )
    .is_err());

    // 4. POST rejects case-insensitive placeholder ssid and ssid_5g on save and sync_all
    fs::write(
        sys.join("etc/config/zmesh"),
        "config zmesh 'global'\n\toption enabled '1'\n\toption arch_mode 'zmesh_hybrid'\n",
    )
    .unwrap();
    let board = BoardCapabilities::g100s_17n3();
    for body in [
        r#"{"action":"save","ssid":"zmesh","passphrase":"MySecretPassword1"}"#,
        r#"{"action":"save","ssid":" zwrt "}"#,
        r#"{"action":"save","ssid":"RealHome","ssid_5g":"ZMesh"}"#,
        r#"{"action":"save","ssid":"RealHome","ssid_5g":" zwrt "}"#,
        r#"{"action":"sync_all","ssid":"RealHome","ssid_5g":"zmesh"}"#,
        r#"{"action":"sync_all","ssid":"ZWRT","passphrase":"MySecretPassword1"}"#,
    ] {
        let resp = handle_wireless_mesh_post(&make_req(body), Some(&sys), &tx, &board, "p3-ph");
        assert_eq!(resp.status, 400, "{body} -> {}", String::from_utf8_lossy(&resp.body));
    }

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn pass3_p1f_standby_agent_save_does_not_stop_or_disable_agent() {
    // 1. Already disabled standby agent (enabled=0, role=agent, user_disabled=0) saving other settings
    let (wr1, ud1) = compute_user_disabled_update(false, false, None, None, "agent", false);
    assert_eq!(wr1, None);
    assert!(!ud1);
    assert!(!should_stop_zmesh_agent_when_disabled(&SavedMeshSettings {
        enabled: None,
        prev_enabled: false,
        user_disabled: ud1,
        arch_mode: "zmesh_hybrid".to_string(),
        role: "agent".to_string(),
        role_changed: false,
    }));

    // 2. Resubmitting unchanged enabled=false while already disabled standby agent
    let (wr2, ud2) =
        compute_user_disabled_update(false, false, Some(false), None, "agent", false);
    assert_eq!(wr2, None);
    assert!(!ud2);
    assert!(!should_stop_zmesh_agent_when_disabled(&SavedMeshSettings {
        enabled: Some(false),
        prev_enabled: false,
        user_disabled: ud2,
        arch_mode: "zmesh_hybrid".to_string(),
        role: "agent".to_string(),
        role_changed: false,
    }));

    // 3. Explicit 1 -> 0 transition on agent sets user_disabled=1 and stops/disables agent
    let (wr3, ud3) =
        compute_user_disabled_update(true, false, Some(false), None, "agent", false);
    assert_eq!(wr3, Some(true));
    assert!(ud3);
    assert!(should_stop_zmesh_agent_when_disabled(&SavedMeshSettings {
        enabled: Some(false),
        prev_enabled: true,
        user_disabled: ud3,
        arch_mode: "zmesh_hybrid".to_string(),
        role: "agent".to_string(),
        role_changed: false,
    }));

    // 4. Explicit user_disabled=true on standby agent sets user_disabled=1 and stops/disables agent
    let (wr4, ud4) =
        compute_user_disabled_update(false, false, Some(false), Some(true), "agent", false);
    assert_eq!(wr4, Some(true));
    assert!(ud4);
    assert!(should_stop_zmesh_agent_when_disabled(&SavedMeshSettings {
        enabled: Some(false),
        prev_enabled: false,
        user_disabled: ud4,
        arch_mode: "zmesh_hybrid".to_string(),
        role: "agent".to_string(),
        role_changed: false,
    }));

    // 5. Already explicitly disabled agent (user_disabled=1) stays stopped on unrelated save
    let (wr5, ud5) = compute_user_disabled_update(false, true, None, None, "agent", false);
    assert_eq!(wr5, None);
    assert!(ud5);
    assert!(should_stop_zmesh_agent_when_disabled(&SavedMeshSettings {
        enabled: None,
        prev_enabled: false,
        user_disabled: ud5,
        arch_mode: "zmesh_hybrid".to_string(),
        role: "agent".to_string(),
        role_changed: false,
    }));

    // 6. Role switch controller -> agent while enabled=0 clears user_disabled and leaves agent allowed
    let (wr6, ud6) = compute_user_disabled_update(false, true, None, None, "agent", true);
    assert_eq!(wr6, Some(false));
    assert!(!ud6);
    assert!(!should_stop_zmesh_agent_when_disabled(&SavedMeshSettings {
        enabled: None,
        prev_enabled: false,
        user_disabled: ud6,
        arch_mode: "zmesh_hybrid".to_string(),
        role: "agent".to_string(),
        role_changed: true,
    }));

    // 7. Re-enable clears user_disabled
    let (wr7, ud7) =
        compute_user_disabled_update(false, true, Some(true), None, "agent", false);
    assert_eq!(wr7, Some(false));
    assert!(!ud7);

    // 8. Controller with enabled=0 still stops zmesh-agent
    assert!(should_stop_zmesh_agent_when_disabled(&SavedMeshSettings {
        enabled: Some(false),
        prev_enabled: false,
        user_disabled: false,
        arch_mode: "zmesh_hybrid".to_string(),
        role: "controller".to_string(),
        role_changed: false,
    }));
}

#[test]
fn pass4_p0b_split_band_cleans_existing_placeholder_ssid5_atomically() {
    // 1. Split-band partial update with existing placeholder ssid_5g deletes full orphaned 5G tuple
    let mut dels = Vec::new();
    let cleaned = cleanup_placeholder_ssid5_uci_with(
        false,
        Some(" ZWRT "),
        None,
        None,
        None,
        |k| {
            dels.push(k.to_string());
            Ok(())
        },
    )
    .unwrap();
    assert!(cleaned);
    assert_eq!(
        dels,
        vec![
            "zmesh.global.ssid_5g",
            "zmesh.global.encryption_5g",
            "zmesh.global.passphrase_5g",
            "zmesh.global.key_5g",
        ]
    );

    // 2. Placeholder ssid_5g with explicit new encryption/passphrase only deletes ssid_5g
    let mut dels_keep_new = Vec::new();
    let cleaned2 = cleanup_placeholder_ssid5_uci_with(
        false,
        Some("ZMesh"),
        None,
        Some("sae"),
        Some("New5GSecret9"),
        |k| {
            dels_keep_new.push(k.to_string());
            Ok(())
        },
    )
    .unwrap();
    assert!(cleaned2);
    assert_eq!(dels_keep_new, vec!["zmesh.global.ssid_5g"]);

    // 3. Whitespace-only ssid_5g clears ssid_5g without wiping valid inherited 5G creds
    let mut dels_ws = Vec::new();
    let cleaned3 = cleanup_placeholder_ssid5_uci_with(
        false,
        Some("   "),
        None,
        None,
        None,
        |k| {
            dels_ws.push(k.to_string());
            Ok(())
        },
    )
    .unwrap();
    assert!(cleaned3);
    assert_eq!(dels_ws, vec!["zmesh.global.ssid_5g"]);

    // 4. Real ssid_5g, smart_connect=true, or explicit req_ssid5 leaves existing UCI untouched
    for (sc, ex, rq) in [
        (false, Some("RealHome-5G"), None),
        (true, Some("ZWRT"), None),
        (false, Some("ZWRT"), Some("NewHome-5G")),
    ] {
        let mut ops = Vec::new();
        let c = cleanup_placeholder_ssid5_uci_with(sc, ex, rq, None, None, |k| {
            ops.push(k.to_string());
            Ok(())
        })
        .unwrap();
        assert!(!c);
        assert!(ops.is_empty());
    }

    // 5. Any delete failure propagates Err so the caller triggers `uci revert zmesh`
    let err = cleanup_placeholder_ssid5_uci_with(
        false,
        Some("zmesh"),
        None,
        None,
        None,
        |k| {
            if k == "zmesh.global.passphrase_5g" {
                Err("injected delete failure".to_string())
            } else {
                Ok(())
            }
        },
    );
    assert!(err.is_err());
}

#[test]
fn wave4_p1_s01_zmesh_preserves_sae_compat_and_p1_10_ambiguity() {
    let dir = std::env::temp_dir().join(format!("ferro_w4_zmesh_{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    let sys = dir.join("sysroot");
    let tx = dir.join("tx");
    fs::create_dir_all(sys.join("etc/config")).unwrap();
    fs::create_dir_all(&tx).unwrap();
    let board = BoardCapabilities::unknown_board();

    // P1-S01: saving encryption=sae-compat and encryption_5g=sae-compat succeeds and is preserved.
    let resp = handle_wireless_mesh_post(
        &make_req(
            r#"{"action":"save","smart_connect":false,"ssid":"Ferro2G","encryption":"sae-compat","passphrase":"SecretPass88","ssid_5g":"Ferro5G","encryption_5g":"sae-compat","passphrase_5g":"SecretPass99"}"#,
        ),
        Some(&sys),
        &tx,
        &board,
        "s01-save-compat",
    );
    assert_eq!(resp.status, 200, "{}", String::from_utf8_lossy(&resp.body));
    let tsv = fs::read_to_string(tx.join("wireless_mesh.tsv")).unwrap();
    assert!(tsv.contains("encryption\tsae-compat"), "{tsv}");
    assert!(tsv.contains("encryption_5g\tsae-compat"), "{tsv}");

    // P1-S01: sync_all also accepts encryption=sae-compat and encryption_5g=sae-compat.
    let sync_resp = handle_wireless_mesh_post(
        &make_req(
            r#"{"action":"sync_all","smart_connect":false,"ssid":"Ferro2G","encryption":"sae-compat","passphrase":"SecretPass88","ssid_5g":"Ferro5G","encryption_5g":"sae-compat","passphrase_5g":"SecretPass99"}"#,
        ),
        Some(&sys),
        &tx,
        &board,
        "s01-sync-compat",
    );
    assert_eq!(sync_resp.status, 200, "{}", String::from_utf8_lossy(&sync_resp.body));

    // P1-10: read_primary_wifi_credentials_checked propagates ambiguity instead of falling back.
    fs::write(
        sys.join("etc/config/wireless"),
        "\
config wifi-device 'radio0'
\toption band '2g'

config wifi-device 'radio1'
\toption band '5g'

config wifi-iface 'ap_a'
\toption device 'radio0'
\toption mode 'ap'
\toption network 'lan'
\toption ssid 'HomeA'
\toption key 'SecretPass1'

config wifi-iface 'ap_b'
\toption device 'radio0'
\toption mode 'ap'
\toption network 'lan'
\toption ssid 'HomeB'
\toption key 'SecretPass2'

config wifi-iface 'default_radio1'
\toption device 'radio1'
\toption mode 'ap'
\toption network 'lan'
\toption ssid 'Home5G'
\toption key 'SecretPass3'
",
    )
    .unwrap();
    assert!(read_primary_wifi_credentials_checked(Some(&sys)).is_err());

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn codex_2b5_mesh_roam_11r_blocked_when_managed_mlo_active() {
    let dir = tmp_dir("codex_2b5_mlo");
    let sys = dir.join("sys");
    let tx = dir.join("tx");
    fs::create_dir_all(sys.join("etc/config")).unwrap();
    fs::create_dir_all(&tx).unwrap();
    fs::write(
        sys.join("etc/config/zmesh"),
        "config zmesh 'global'\n\toption enabled '1'\n\toption arch_mode 'zmesh_hybrid'\n",
    )
    .unwrap();
    fs::write(
        sys.join("etc/config/wireless"),
        "\
config wifi-device 'radio0'
\toption band '2g'

config wifi-device 'radio1'
\toption band '5g'

config wifi-iface 'zte_wifi7_mlo'
\toption zte_owner 'zte-wifi7-v2'
\toption ifname 'zte-mld0'
\toption mode 'ap'
\toption mlo '1'
\toption device 'radio1'
\toption ssid 'FerroMLO'
\toption encryption 'sae'
\toption key 'MloSecret99'
",
    )
    .unwrap();

    let board = BoardCapabilities::g100p_17n6();
    let tsv_path = tx.join("wireless_mesh.tsv");
    for body in [
        r#"{"action":"save","roam_11r":true}"#,
        r#"{"action":"save","roam_11r_mode":"1"}"#,
        r#"{"action":"save","roam_11r":"1"}"#,
        r#"{"action":"save","roam_11r":true,"roam_11r_mode":"auto"}"#,
        r#"{"action":"sync_all","roam_11r":true}"#,
    ] {
        let resp = handle_wireless_mesh_post(&make_req(body), Some(&sys), &tx, &board, "2b5-blk");
        assert_eq!(resp.status, 409, "{body} -> {}", String::from_utf8_lossy(&resp.body));
        assert!(
            String::from_utf8_lossy(&resp.body).contains("MLO_CONFLICT"),
            "{body} -> {}",
            String::from_utf8_lossy(&resp.body)
        );
        assert!(!tsv_path.exists(), "conflict must not write TSV for {body}");
    }

    for ok_body in [
        r#"{"action":"save","roam_11r_mode":"auto"}"#,
        r#"{"action":"save","roam_11r":false}"#,
        r#"{"action":"save","roam_11r_mode":"0"}"#,
    ] {
        let resp = handle_wireless_mesh_post(&make_req(ok_body), Some(&sys), &tx, &board, "2b5-ok");
        assert_eq!(resp.status, 200, "{ok_body} -> {}", String::from_utf8_lossy(&resp.body));
    }

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn codex_2b8_same_ssid_different_5g_encryption_preserved() {
    let dir = tmp_dir("codex_2b8_enc5");
    let sys = dir.join("sys");
    fs::create_dir_all(sys.join("etc/config")).unwrap();

    // 1. Same SSID, different encryption (2.4G sae-mixed vs 5G sae-compat) keeps split 5G tuple
    fs::write(
        sys.join("etc/config/wireless"),
        "\
config wifi-device 'radio0'
\toption band '2g'

config wifi-device 'radio1'
\toption band '5g'

config wifi-iface 'default_radio0'
\toption device 'radio0'
\toption mode 'ap'
\toption network 'lan'
\toption ssid 'FerroHome'
\toption encryption 'sae-mixed'
\toption key 'SharedSecret88'

config wifi-iface 'default_radio1'
\toption device 'radio1'
\toption mode 'ap'
\toption network 'lan'
\toption ssid 'FerroHome'
\toption encryption 'sae-compat'
\toption key 'SharedSecret88'
",
    )
    .unwrap();
    let creds = read_primary_wifi_credentials_checked(Some(&sys))
        .expect("no ambiguity")
        .expect("primary creds present");
    assert_eq!(creds.ssid, "FerroHome");
    assert_eq!(creds.encryption, "sae-mixed");
    assert_eq!(creds.key, "SharedSecret88");
    assert!(!creds.smart_connect);
    assert_eq!(creds.ssid_5g.as_deref(), Some("FerroHome"));
    assert_eq!(creds.encryption_5g.as_deref(), Some("sae-compat"));
    assert_eq!(creds.key_5g.as_deref(), Some("SharedSecret88"));

    let ops = std::cell::RefCell::new(Vec::new());
    write_primary_creds_to_zmesh_uci_with(
        &creds,
        |k, v| {
            ops.borrow_mut().push(format!("set {k}={v}"));
            Ok(())
        },
        |k| {
            ops.borrow_mut().push(format!("del {k}"));
            Ok(())
        },
        || Ok(()),
    )
    .unwrap();
    let ops = ops.into_inner();
    assert!(ops.iter().any(|o| o == "set zmesh.global.smart_connect=0"), "{ops:?}");
    assert!(ops.iter().any(|o| o == "set zmesh.global.ssid_5g=FerroHome"), "{ops:?}");
    assert!(
        ops.iter().any(|o| o == "set zmesh.global.encryption_5g=sae-compat"),
        "{ops:?}"
    );
    assert!(
        ops.iter().any(|o| o == "set zmesh.global.passphrase_5g=SharedSecret88"),
        "{ops:?}"
    );
    assert!(!ops.iter().any(|o| o == "del zmesh.global.encryption_5g"), "{ops:?}");

    // 2. Same SSID, same encryption, different 5G key also keeps split 5G tuple
    fs::write(
        sys.join("etc/config/wireless"),
        "\
config wifi-device 'radio0'
\toption band '2g'

config wifi-device 'radio1'
\toption band '5g'

config wifi-iface 'default_radio0'
\toption device 'radio0'
\toption mode 'ap'
\toption network 'lan'
\toption ssid 'FerroHome'
\toption encryption 'sae-mixed'
\toption key 'SharedSecret88'

config wifi-iface 'default_radio1'
\toption device 'radio1'
\toption mode 'ap'
\toption network 'lan'
\toption ssid 'FerroHome'
\toption encryption 'sae-mixed'
\toption key 'Only5GSecret99'
",
    )
    .unwrap();
    let creds_k = read_primary_wifi_credentials_checked(Some(&sys))
        .unwrap()
        .unwrap();
    assert!(!creds_k.smart_connect);
    assert_eq!(creds_k.ssid_5g.as_deref(), Some("FerroHome"));
    assert_eq!(creds_k.encryption_5g.as_deref(), Some("sae-mixed"));
    assert_eq!(creds_k.key_5g.as_deref(), Some("Only5GSecret99"));

    // 3. Same SSID, identical encryption and identical key stays smart_connect=true
    fs::write(
        sys.join("etc/config/wireless"),
        "\
config wifi-device 'radio0'
\toption band '2g'

config wifi-device 'radio1'
\toption band '5g'

config wifi-iface 'default_radio0'
\toption device 'radio0'
\toption mode 'ap'
\toption network 'lan'
\toption ssid 'FerroHome'
\toption encryption 'sae-mixed'
\toption key 'SharedSecret88'

config wifi-iface 'default_radio1'
\toption device 'radio1'
\toption mode 'ap'
\toption network 'lan'
\toption ssid 'FerroHome'
\toption encryption 'sae-mixed'
\toption key 'SharedSecret88'
",
    )
    .unwrap();
    let creds_same = read_primary_wifi_credentials_checked(Some(&sys))
        .unwrap()
        .unwrap();
    assert!(creds_same.smart_connect);
    assert_eq!(creds_same.ssid_5g, None);
    assert_eq!(creds_same.encryption_5g, None);
    assert_eq!(creds_same.key_5g, None);

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn polish2_paused_managed_mlo_creds_do_not_fall_back_to_extra_lan() {
    let dir = tmp_dir("polish2_paused_mlo");
    let sys = dir.join("sys");
    fs::create_dir_all(sys.join("etc/config")).unwrap();

    // 1. Paused managed MLO with valid creds is read directly instead of extra un-isolated LAN AP.
    fs::write(
        sys.join("etc/config/wireless"),
        "\
config wifi-device 'radio0'
\toption band '2g'

config wifi-device 'radio1'
\toption band '5g'

config wifi-iface 'zte_wifi7_mlo'
\toption zte_owner 'zte-wifi7-v2'
\toption ifname 'zte-mld0'
\tlist device 'radio0'
\tlist device 'radio1'
\toption mode 'ap'
\toption network 'lan'
\toption mlo '1'
\toption disabled '1'
\toption ssid 'PausedMLO'
\toption encryption 'sae'
\toption key 'MloSecret99'

config wifi-iface 'extra_lan'
\toption device 'radio0'
\toption mode 'ap'
\toption network 'lan'
\toption ssid 'ExtraLAN'
\toption encryption 'psk2'
\toption key 'ExtraSecret88'
",
    )
    .unwrap();
    let creds = read_primary_wifi_credentials_checked(Some(&sys))
        .expect("no ambiguity")
        .expect("should read paused managed MLO creds");
    assert_eq!(creds.ssid, "PausedMLO");
    assert_eq!(creds.encryption, "sae");
    assert_eq!(creds.key, "MloSecret99");
    assert!(creds.smart_connect);

    // 2. Paused managed MLO with placeholder SSID returns None instead of falling back to extra_lan.
    fs::write(
        sys.join("etc/config/wireless"),
        "\
config wifi-device 'radio0'
\toption band '2g'

config wifi-iface 'zte_wifi7_mlo'
\toption zte_owner 'zte-wifi7-v2'
\toption ifname 'zte-mld0'
\tlist device 'radio0'
\toption mode 'ap'
\toption network 'lan'
\toption mlo '1'
\toption disabled '1'
\toption ssid 'zmesh'
\toption key 'MloSecret99'

config wifi-iface 'extra_lan'
\toption device 'radio0'
\toption mode 'ap'
\toption network 'lan'
\toption ssid 'ExtraLAN'
\toption encryption 'psk2'
\toption key 'ExtraSecret88'
",
    )
    .unwrap();
    assert_eq!(read_primary_wifi_credentials_checked(Some(&sys)), Ok(None));

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn zmesh_agent_role_wsc_managed_light_state_int_and_suffix() {
    let dir = tmp_dir("agent_wsc_light");
    let sys = dir.join("sys");
    fs::create_dir_all(sys.join("etc/config")).unwrap();
    fs::create_dir_all(sys.join("tmp")).unwrap();
    fs::write(
        sys.join("etc/config/zmesh"),
        "config zmesh 'global'\n\toption enabled '1'\n\toption role 'agent'\n\toption arch_mode 'zmesh_hybrid'\n\toption essid_suffix '_5G'\n",
    )
    .unwrap();
    fs::write(
        sys.join("tmp/zmesh_status.json"),
        r#"{"version":"1.1.0","role":"agent","al_mac":"aa:bb:cc:dd:ee:02","nodes_total":2,"nodes_online":2}"#,
    )
    .unwrap();
    fs::write(
        sys.join("tmp/zmesh_nodes.json"),
        r#"{"count":2,"nodes":[
            {"node_id":"ctrl","al_mac":"aa:bb:cc:dd:ee:01","model":"G100P-17N6","proto_id":"easymesh","role":"controller","light_state":1,"wsc_m2_sent":true,"online":true},
            {"node_id":"oem","al_mac":"aa:bb:cc:dd:ee:03","model":"G1612-C","proto_id":"zte_oem","role":"agent","light_state":-1,"enrolled":true,"online":true}
        ]}"#,
    )
    .unwrap();
    let board = BoardCapabilities::g100p_17n6();
    let resp = handle_wireless_mesh_get(Some(&sys), &board);
    assert_eq!(resp.status, 200);
    let body = String::from_utf8_lossy(&resp.body);
    assert!(body.contains(r#""ssid_5g_suffix":"_5G""#), "{body}");
    assert!(body.contains(r#""nodes_total":2"#), "{body}");
    assert!(body.contains(r#""discovered_count":0"#), "{body}");
    assert!(body.contains(r#""role":"controller""#), "{body}");
    assert!(body.contains(r#""light_state":1"#), "{body}");
    assert!(body.contains(r#""light_state":-1"#), "{body}");
    assert!(body.contains(r#""wsc_m2_sent":true"#), "{body}");
    assert!(body.contains(r#""enrolled":true"#), "{body}");

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn parse_mesh_remote_clients_infers_band_handles_wired_and_prefers_managed() {
    let raw = r#"{"nodes":[
        {"node_id":"unmanaged","al_mac":"c0:51:5c:00:00:01","online":true,"managed":false,
         "clients":[
           {"mac":"aa:bb:cc:dd:ee:10","conn_type":"wifi","band":"5G","signal":-40}
         ]},
        {"node_id":"fttr-room","al_mac":"78:52:37:00:00:01","online":true,"managed":true,
         "radios":[
           {"ruid":"4d:41:50:32:34:47","bssid":"78:52:37:00:00:11","band":"5G","channel":0,"ssid":"Home2G"},
           {"ruid":"4d:41:50:35:47:4c","bssid":"78:52:37:00:00:12","band":"5G","channel":36,"ssid":"Home5G"}
         ],
         "clients":[
           {"mac":"aa:bb:cc:dd:ee:10","bssid":"78:52:37:00:00:11","conn_type":"wifi","band":"","signal":-65},
           {"mac":"aa:bb:cc:dd:ee:11","bssid":"e2:0d:5c:00:00:99","conn_type":"wifi","band":"","signal":0},
           {"mac":"aa:bb:cc:dd:ee:12","conn_type":"wired","port_label":"LAN3","tx_mbps":1000}
         ]}
    ]}"#;
    let map = super::topology::parse_mesh_remote_clients_json(raw);

    let c10 = map.get("aa:bb:cc:dd:ee:10").expect("managed wins over unmanaged");
    assert!(c10.managed_node);
    assert!(c10.is_wireless);
    assert_eq!(c10.band, "2.4G");
    assert_eq!(c10.node_al_mac, "78:52:37:00:00:01");
    assert_eq!(c10.bssid, "78:52:37:00:00:11");

    let c11 = map.get("aa:bb:cc:dd:ee:11").expect("unknown bssid stays empty band");
    assert!(c11.managed_node);
    assert!(c11.is_wireless);
    assert_eq!(c11.band, "");

    let c12 = map.get("aa:bb:cc:dd:ee:12").expect("wired behind mesh node included");
    assert!(c12.managed_node);
    assert!(!c12.is_wireless);
    assert_eq!(c12.port_label, "LAN3");
    assert_eq!(c12.node_al_mac, "78:52:37:00:00:01");

    // BUG 10: partition_nodes_list passes through parent_mac and backhaul_port
    let topo_raw = r#"{"nodes":[
        {"node_id":"sub-1","al_mac":"78:52:37:00:00:01","online":true,"enrolled":true,"managed":true,
         "backhaul_type":"wifi_4addr","parent_mac":"d8:b2:aa:00:00:01","backhaul_port":"lan1","hops":2}
    ]}"#;
    let part = super::topology::normalize_and_partition_nodes(
        topo_raw,
        &std::collections::BTreeMap::new(),
        None,
    );
    assert_eq!(part.managed_json.len(), 1);
    assert!(part.managed_json[0].contains(r#""parent_mac":"d8:b2:aa:00:00:01""#));
    assert!(part.managed_json[0].contains(r#""backhaul_port":"lan1""#));
}

#[test]
fn zmesh_enriches_node_ip_from_dhcp_arp_and_fttr_onu_uni_ports() {
    let dir = tmp_dir("enrich_ip_fttr_ports");
    let sys = dir.join("sys");
    fs::create_dir_all(sys.join("etc/config")).unwrap();
    fs::create_dir_all(sys.join("tmp")).unwrap();
    fs::create_dir_all(sys.join("proc/net")).unwrap();
    fs::create_dir_all(sys.join("sys/class/net/lan1")).unwrap();
    fs::create_dir_all(sys.join("sys/class/net/lan2")).unwrap();

    fs::write(
        sys.join("etc/config/zmesh"),
        "config zmesh 'global'\n\toption enabled '1'\n\toption role 'controller'\n\toption arch_mode 'zmesh_hybrid'\n",
    )
    .unwrap();
    fs::write(
        sys.join("etc/config/network"),
        "config interface 'lan'\n\toption device 'br-lan'\n\toption proto 'static'\n\toption ipaddr '192.168.10.1'\n",
    )
    .unwrap();
    fs::write(sys.join("sys/class/net/lan1/carrier"), "1\n").unwrap();
    fs::write(sys.join("sys/class/net/lan1/speed"), "2500\n").unwrap();
    fs::write(sys.join("sys/class/net/lan2/carrier"), "0\n").unwrap();
    fs::write(sys.join("sys/class/net/lan2/speed"), "-1\n").unwrap();

    // Exact live fixture from 192.168.10.1: FTTR sub-ONT ZXEN G2760 + non-FTTR peer + radio BSSID fallback
    fs::write(
        sys.join("tmp/zmesh_status.json"),
        r#"{"version":"1.1.0","role":"controller","al_mac":"aa:bb:cc:dd:ee:01","nodes_total":3,"nodes_online":3}"#,
    )
    .unwrap();
    fs::write(
        sys.join("tmp/zmesh_nodes.json"),
        r#"{"count":3,"nodes":[
            {"node_id":"fttr-g2760","al_mac":"90:b9:42:a6:d8:8e","gpon_sn":"0130090B942A6D88E","model":"ZXEN G2760","proto_id":"zte_oem","backhaul_type":"fttr","backhaul_port":"fttr0","ip":"","role":"agent","enrolled":true,"online":true,"ports":[],"clients":[{"mac":"ea:08:a1:c2:45:36","ip":"","hostname":"","conn_type":"wifi","band":"5G","signal":-51},{"mac":"aa:bb:cc:dd:ee:77","ip":"192.168.10.77","hostname":"KeepName","conn_type":"wifi","band":"2.4G","signal":-40}]},
            {"node_id":"eth-peer","al_mac":"aa:bb:cc:dd:ee:99","gpon_sn":"","model":"ZXEN G2760","proto_id":"owrt_ubus","backhaul_type":"ethernet","backhaul_port":"lan2","ip":"","role":"agent","ssh_managed":true,"online":true,"ports":[],"radios":[{"bssid":"aa:bb:cc:dd:ee:9a","band":"5g","channel":36}]},
            {"node_id":"bad-zero","al_mac":"11:22:33:44:55:00","model":"AP-Zero","proto_id":"easymesh","backhaul_type":"ethernet","backhaul_port":"lan3","ip":"0.0.0.0","role":"agent","wsc_m2_sent":true,"online":true,"ports":[]}
        ]}"#,
    )
    .unwrap();

    // 1. Enrich empty IP from /tmp/dhcp.leases + /proc/net/arp (ignoring 00:00:00:00:00:00 and 0.0.0.0)
    fs::write(
        sys.join("tmp/dhcp.leases"),
        "1798072756 90:B9:42:A6:D8:8E 192.168.10.211 FTTRSub_G2760 01:90:b9:42:a6:d8:8e\n\
         1798072756 ea:08:a1:c2:45:36 192.168.10.168 Mac 01:ea:08:a1:c2:45:36\n\
         1798072756 00:00:00:00:00:00 192.168.10.250 BadZeroMac *\n\
         1798072756 11:22:33:44:55:00 0.0.0.0 BadZeroIp *\n\
         1798072756 aa:bb:cc:dd:ee:9a 192.168.10.188 PeerBssid *\n",
    )
    .unwrap();
    fs::write(
        sys.join("proc/net/arp"),
        "IP address       HW type     Flags       HW address            Mask     Device\n\
         192.168.10.211   0x1         0x2         90:b9:42:a6:d8:8e     *        br-lan\n\
         192.168.10.251   0x1         0x0         00:00:00:00:00:00     *        br-lan\n\
         0.0.0.0          0x1         0x2         11:22:33:44:55:00     *        br-lan\n",
    )
    .unwrap();

    // 2. FTTR ONU UNI status (0/2 up): SN "3930423942A6D88E" decodes to "90b942a6d88e"
    fs::write(
        sys.join("tmp/zte-fttr-status.json"),
        r#"{"onus":[{"onu_id":0,"sn":"3930423942A6D88E","model":"ZXEN G2760","online":true,"unis":[
            {"port":1,"link":false,"speed_mbps":0,"max_speed_mbps":1000,"vlan_id":0},
            {"port":2,"link":false,"speed_mbps":0,"max_speed_mbps":1000,"vlan_id":0}
        ]}]}"#,
    )
    .unwrap();

    let board = BoardCapabilities::g100p_17n6();
    let resp1 = handle_wireless_mesh_get(Some(&sys), &board);
    assert_eq!(resp1.status, 200);
    let body1 = String::from_utf8_lossy(&resp1.body);

    // Root local IP and local Ethernet ports are exposed cleanly
    assert!(body1.contains(r#""local_ip":"192.168.10.1""#), "{body1}");
    assert!(body1.contains(r#""controller_ip":"192.168.10.1""#), "{body1}");
    assert!(body1.contains(r#""local_port_count":2"#), "{body1}");
    assert!(body1.contains(r#""local_ports_up":1"#), "{body1}");
    assert!(
        body1.contains(r#""local_ports":[{"name":"LAN1","port":1,"up":true,"speed_mbps":2500},{"name":"LAN2","port":2,"up":false,"speed_mbps":0}]"#),
        "{body1}"
    );

    let nodes_body1 = find_json_array_body(&body1, "nodes").expect("nodes array");
    let nodes1 = crate::domains_net::split_json_array_objects(nodes_body1);
    assert_eq!(nodes1.len(), 3, "{nodes_body1}");

    let fttr1 = nodes1
        .iter()
        .find(|n| n.contains(r#""node_id":"fttr-g2760""#))
        .expect("fttr node");
    assert!(fttr1.contains(r#""ip":"192.168.10.211""#), "{fttr1}");
    assert!(fttr1.contains(r#""port_count":2"#), "{fttr1}");
    assert!(fttr1.contains(r#""ports_up":0"#), "{fttr1}");
    assert!(
        fttr1.contains(r#""ports":[{"name":"LAN1","port":1,"up":false,"speed_mbps":0,"max_speed_mbps":1000,"vlan_id":0,"admin_locked":false,"duplex":"","speed_mode":"","rx_bytes":0,"tx_bytes":0,"rx_packets":0,"tx_packets":0,"crc_errors":0,"drop_events":0,"me_inst":0},{"name":"LAN2","port":2,"up":false,"speed_mbps":0,"max_speed_mbps":1000,"vlan_id":0,"admin_locked":false,"duplex":"","speed_mode":"","rx_bytes":0,"tx_bytes":0,"rx_packets":0,"tx_packets":0,"crc_errors":0,"drop_events":0,"me_inst":0}]"#),
        "{fttr1}"
    );

    // Non-FTTR peer gets IP via radio BSSID fallback, and MUST NOT be mis-assigned FTTR ports
    let peer1 = nodes1
        .iter()
        .find(|n| n.contains(r#""node_id":"eth-peer""#))
        .expect("non-fttr peer");
    assert!(peer1.contains(r#""ip":"192.168.10.188""#), "{peer1}");
    assert!(peer1.contains(r#""port_count":0"#), "{peer1}");
    assert!(peer1.contains(r#""ports_up":0"#), "{peer1}");
    assert!(peer1.contains(r#""ports":[]"#), "{peer1}");

    // Zero IP / zero MAC entries are ignored
    let zero1 = nodes1
        .iter()
        .find(|n| n.contains(r#""node_id":"bad-zero""#))
        .expect("bad-zero node");
    assert!(zero1.contains(r#""ip":"""#), "{zero1}");
    assert!(zero1.contains(r#""port_count":0"#), "{zero1}");

    // 3. Test 1/2 UNI up at 1000M AND reachable ARP overriding DHCP lease IP
    fs::write(
        sys.join("proc/net/arp"),
        "IP address       HW type     Flags       HW address            Mask     Device\n\
         192.168.10.212   0x1         0x2         90:b9:42:a6:d8:8e     *        br-lan\n",
    )
    .unwrap();
    fs::write(
        sys.join("tmp/zte-fttr-status.json"),
        r#"{"onus":[{"onu_id":0,"sn":"3930423942A6D88E","model":"ZXEN G2760","online":true,"unis":[
            {"port":1,"link":true,"speed_mbps":1000,"max_speed_mbps":1000,"vlan_id":10},
            {"port":2,"link":false,"speed_mbps":0,"max_speed_mbps":1000,"vlan_id":0}
        ]}]}"#,
    )
    .unwrap();

    let resp2 = handle_wireless_mesh_get(Some(&sys), &board);
    assert_eq!(resp2.status, 200);
    let body2 = String::from_utf8_lossy(&resp2.body);
    let nodes_body2 = find_json_array_body(&body2, "nodes").expect("nodes array");
    let nodes2 = crate::domains_net::split_json_array_objects(nodes_body2);
    let fttr2 = nodes2
        .iter()
        .find(|n| n.contains(r#""node_id":"fttr-g2760""#))
        .expect("fttr node");
    assert!(fttr2.contains(r#""ip":"192.168.10.212""#), "{fttr2}");
    assert!(fttr2.contains(r#""port_count":2"#), "{fttr2}");
    assert!(fttr2.contains(r#""ports_up":1"#), "{fttr2}");
    assert!(
        fttr2.contains(r#""ports":[{"name":"LAN1","port":1,"up":true,"speed_mbps":1000,"max_speed_mbps":1000,"vlan_id":10,"admin_locked":false,"duplex":"","speed_mode":"","rx_bytes":0,"tx_bytes":0,"rx_packets":0,"tx_packets":0,"crc_errors":0,"drop_events":0,"me_inst":0},{"name":"LAN2","port":2,"up":false,"speed_mbps":0,"max_speed_mbps":1000,"vlan_id":0,"admin_locked":false,"duplex":"","speed_mode":"","rx_bytes":0,"tx_bytes":0,"rx_packets":0,"tx_packets":0,"crc_errors":0,"drop_events":0,"me_inst":0}]"#),
        "{fttr2}"
    );
    assert!(
        fttr2.contains(r#""mac":"ea:08:a1:c2:45:36","ip":"192.168.10.168","hostname":"Mac""#),
        "expected enriched client ip/hostname in {fttr2}"
    );
    assert!(
        fttr2.contains(r#""mac":"aa:bb:cc:dd:ee:77","ip":"192.168.10.77","hostname":"KeepName""#),
        "expected existing client ip/hostname preserved in {fttr2}"
    );

    // 4. Test DHCP-only IP enrichment (no ARP entry) + lone non-FTTR node still never gets FTTR ports
    let _ = fs::remove_file(sys.join("proc/net/arp"));
    fs::write(
        sys.join("tmp/zmesh_nodes.json"),
        r#"{"count":2,"nodes":[
            {"node_id":"fttr-dhcp-only","al_mac":"90:b9:42:a6:d8:8e","gpon_sn":"0130090B942A6D88E","model":"ZXEN G2760","proto_id":"zte_oem","backhaul_port":"fttr0","ip":"","role":"agent","enrolled":true,"online":true,"ports":[]},
            {"node_id":"non-fttr-only","al_mac":"cc:dd:ee:ff:00:11","model":"ZXEN G2760","proto_id":"easymesh","backhaul_type":"ethernet","backhaul_port":"lan1","ip":"","role":"agent","wsc_m2_sent":true,"online":true,"ports":[]}
        ]}"#,
    )
    .unwrap();
    let resp3 = handle_wireless_mesh_get(Some(&sys), &board);
    assert_eq!(resp3.status, 200);
    let body3 = String::from_utf8_lossy(&resp3.body);
    let nodes_body3 = find_json_array_body(&body3, "nodes").expect("nodes array");
    let nodes3 = crate::domains_net::split_json_array_objects(nodes_body3);
    let fttr3 = nodes3
        .iter()
        .find(|n| n.contains(r#""node_id":"fttr-dhcp-only""#))
        .expect("fttr dhcp-only node");
    assert!(fttr3.contains(r#""ip":"192.168.10.211""#), "{fttr3}");
    assert!(fttr3.contains(r#""port_count":2"#), "{fttr3}");
    assert!(fttr3.contains(r#""ports_up":1"#), "{fttr3}");

    let non_fttr3 = nodes3
        .iter()
        .find(|n| n.contains(r#""node_id":"non-fttr-only""#))
        .expect("non-fttr node");
    assert!(non_fttr3.contains(r#""port_count":0"#), "{non_fttr3}");
    assert!(non_fttr3.contains(r#""ports_up":0"#), "{non_fttr3}");
    assert!(non_fttr3.contains(r#""ports":[]"#), "{non_fttr3}");

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn fttr_cross_join_full_telemetry_olt_rx_null_and_capabilities_elevation() {
    let dir = tmp_dir("fttr_full_telemetry");
    let sys = dir.join("sys");
    fs::create_dir_all(sys.join("etc/config")).unwrap();
    fs::create_dir_all(sys.join("tmp")).unwrap();
    fs::write(
        sys.join("etc/config/zmesh"),
        "config zmesh 'global'\n\toption enabled '1'\n\toption role 'controller'\n\toption arch_mode 'zmesh_hybrid'\n",
    )
    .unwrap();
    fs::write(
        sys.join("tmp/zmesh_status.json"),
        r#"{"version":"1.2.0","role":"controller","al_mac":"aa:bb:cc:dd:ee:01","nodes_total":3,"nodes_online":3}"#,
    )
    .unwrap();
    // FTTR node ALREADY has non-empty stub ports -> FTTR status MUST still load & cross-join!
    // Second node is zte_oem without FTTR match -> capabilities still elevated.
    // Third node is non-FTTR owrt_ubus -> capabilities untouched, no fttr_matched.
    fs::write(
        sys.join("tmp/zmesh_nodes.json"),
        r#"{"count":3,"nodes":[
            {"node_id":"fttr-1","al_mac":"90:b9:42:a6:d8:8e","gpon_sn":"0130090B942A6D88E","model":"ZXEN G2760","proto_id":"zte_oem","backhaul_type":"fttr","backhaul_port":"fttr0","fw_ver":"","hw_ver":"","role":"agent","enrolled":true,"online":true,"capabilities":{"led":true,"locate":false,"reboot":false,"radio_cfg":false,"radio_override":false,"ports":false,"steer":false,"kick":false},"ports":[{"name":"LAN1","port":1,"up":true,"speed_mbps":1000}]},
            {"node_id":"zte-unmatched","al_mac":"78:52:37:00:00:99","model":"G1612-C","proto_id":"zte_oem","backhaul_type":"ethernet","backhaul_port":"lan1","role":"agent","enrolled":true,"online":true,"capabilities":{"led":false,"locate":true,"reboot":false,"radio_cfg":false,"radio_override":false,"ports":false,"steer":false,"kick":false}},
            {"node_id":"owrt-peer","al_mac":"aa:11:22:33:44:55","model":"AX6000","proto_id":"owrt_ubus","backhaul_type":"ethernet","backhaul_port":"lan2","role":"agent","ssh_managed":true,"online":true,"capabilities":{"led":false,"locate":false,"reboot":true,"radio_cfg":false,"radio_override":false,"ports":false,"steer":false,"kick":false}}
        ]}"#,
    )
    .unwrap();
    fs::write(
        sys.join("tmp/zte-fttr-status.json"),
        r#"{"hw_ready":true,"onus":[{
            "onu_id":2,
            "sn":"3930423942A6D88E",
            "alias":"客厅从光猫",
            "model":"ZXEN G2760",
            "online":true,
            "blocked":false,
            "state":"O5",
            "distance_m":128.4,
            "onu_rx_dbm":-16.25,
            "onu_tx_dbm":2.35,
            "olt_rx_dbm":-40.0,
            "hw_ver":"V2.1",
            "fw_ver_active":"V6.0.10P1N1",
            "fw_ver_standby":"V6.0.10P1N0",
            "omcc_ver":"0xa0",
            "mib_me_count":142,
            "mib_vendor_me_count":19,
            "rate_limit_us_kbps":500000,
            "rate_limit_ds_kbps":1000000,
            "alarms":[{"me_class":11,"inst":257,"code":1,"name":"LOS"}],
            "unis":[
                {"port":1,"link":true,"speed_mbps":2500,"max_speed_mbps":2500,"vlan_id":100,"admin_locked":false,"duplex":"full","speed_mode":"auto","rx_bytes":987654,"tx_bytes":123456,"rx_packets":1000,"tx_packets":500,"crc_errors":2,"drop_events":1,"me_inst":257},
                {"port":2,"link":false,"speed_mbps":0,"max_speed_mbps":1000,"vlan_id":0,"admin_locked":true,"duplex":"half","speed_mode":"100m","rx_bytes":0,"tx_bytes":0,"rx_packets":0,"tx_packets":0,"crc_errors":0,"drop_events":0,"me_inst":258}
            ]
        }]}"#,
    )
    .unwrap();

    let board = BoardCapabilities::g100p_17n6();
    let resp = handle_wireless_mesh_get(Some(&sys), &board);
    assert_eq!(resp.status, 200);
    let body = String::from_utf8_lossy(&resp.body);
    let nodes_body = find_json_array_body(&body, "nodes").expect("nodes");
    let nodes = crate::domains_net::split_json_array_objects(nodes_body);
    assert_eq!(nodes.len(), 3);

    let fttr = nodes
        .iter()
        .find(|n| n.contains(r#""node_id":"fttr-1""#))
        .expect("fttr-1");
    assert!(fttr.contains(r#""fttr_matched":true"#), "{fttr}");
    assert!(fttr.contains(r#""onu_id":2"#), "{fttr}");
    assert!(fttr.contains(r#""fttr_alias":"客厅从光猫""#), "{fttr}");
    assert!(fttr.contains(r#""fttr_state":"O5""#), "{fttr}");
    assert!(fttr.contains(r#""fttr_blocked":false"#), "{fttr}");
    assert!(fttr.contains(r#""fw_ver":"V6.0.10P1N1""#), "{fttr}");
    assert!(fttr.contains(r#""hw_ver":"V2.1""#), "{fttr}");
    assert!(fttr.contains(r#""fw_ver_active":"V6.0.10P1N1""#), "{fttr}");
    assert!(fttr.contains(r#""fw_ver_standby":"V6.0.10P1N0""#), "{fttr}");
    assert!(fttr.contains(r#""omcc_ver":"0xa0""#), "{fttr}");
    assert!(fttr.contains(r#""distance_m":128.4"#), "{fttr}");
    assert!(fttr.contains(r#""onu_rx_dbm":-16.25"#), "{fttr}");
    assert!(fttr.contains(r#""onu_tx_dbm":2.35"#), "{fttr}");
    assert!(fttr.contains(r#""olt_rx_dbm":null"#), "-40.0 must map to null: {fttr}");
    assert!(fttr.contains(r#""mib_me_count":142"#), "{fttr}");
    assert!(fttr.contains(r#""mib_vendor_me_count":19"#), "{fttr}");
    assert!(fttr.contains(r#""rate_limit_us_kbps":500000"#), "{fttr}");
    assert!(fttr.contains(r#""rate_limit_ds_kbps":1000000"#), "{fttr}");
    assert!(
        fttr.contains(r#""alarms":[{"me_class":11,"inst":257,"code":1,"name":"LOS"}]"#),
        "{fttr}"
    );
    assert!(
        fttr.contains(r#""capabilities":{"led":true,"locate":false,"reboot":true,"radio_cfg":true,"radio_override":true,"upgrade":false,"firmware_upgrade":false,"ports":true,"steer":true,"kick":true,"fttr_control":true}"#),
        "{fttr}"
    );
    assert!(fttr.contains(r#""admin_locked":true"#), "{fttr}");
    assert!(fttr.contains(r#""duplex":"full""#), "{fttr}");
    assert!(fttr.contains(r#""speed_mode":"auto""#), "{fttr}");
    assert!(fttr.contains(r#""rx_bytes":987654"#), "{fttr}");
    assert!(fttr.contains(r#""tx_bytes":123456"#), "{fttr}");
    assert!(fttr.contains(r#""rx_packets":1000"#), "{fttr}");
    assert!(fttr.contains(r#""tx_packets":500"#), "{fttr}");
    assert!(fttr.contains(r#""crc_errors":2"#), "{fttr}");
    assert!(fttr.contains(r#""drop_events":1"#), "{fttr}");
    assert!(fttr.contains(r#""me_inst":257"#), "{fttr}");

    // Unmatched zte_oem still gets elevated capabilities (preserving locate:true)
    let zte_unmatched = nodes
        .iter()
        .find(|n| n.contains(r#""node_id":"zte-unmatched""#))
        .expect("zte-unmatched");
    assert!(!zte_unmatched.contains(r#""fttr_matched""#), "{zte_unmatched}");
    assert!(
        zte_unmatched.contains(r#""capabilities":{"led":false,"locate":true,"reboot":true,"radio_cfg":true,"radio_override":true,"upgrade":false,"firmware_upgrade":false,"ports":true,"steer":true,"kick":true,"fttr_control":true}"#),
        "{zte_unmatched}"
    );

    // Non-FTTR peer keeps original capabilities without fttr_control
    let owrt = nodes
        .iter()
        .find(|n| n.contains(r#""node_id":"owrt-peer""#))
        .expect("owrt-peer");
    assert!(!owrt.contains(r#""fttr_matched""#), "{owrt}");
    assert!(!owrt.contains(r#""fttr_control""#), "{owrt}");
    assert!(owrt.contains(r#""radio_cfg":false"#), "{owrt}");

    // Top-level olt_rx_supported:false forces olt_rx_dbm to null even when numeric value > -39.9
    fs::write(
        sys.join("tmp/zte-fttr-status.json"),
        r#"{"hw_ready":true,"olt_rx_supported":false,"onus":[{"onu_id":2,"sn":"3930423942A6D88E","online":true,"olt_rx_dbm":-18.5,"unis":[]}]}"#,
    )
    .unwrap();
    let resp2 = handle_wireless_mesh_get(Some(&sys), &board);
    let b2 = String::from_utf8_lossy(&resp2.body);
    let fttr_b2 = crate::domains_net::split_json_array_objects(
        find_json_array_body(&b2, "nodes").unwrap(),
    )
    .into_iter()
    .find(|n| n.contains(r#""node_id":"fttr-1""#))
    .unwrap();
    assert!(fttr_b2.contains(r#""olt_rx_dbm":null"#), "{fttr_b2}");

    // Valid olt_rx_dbm (> -39.9 and olt_rx_supported != false) is preserved
    fs::write(
        sys.join("tmp/zte-fttr-status.json"),
        r#"{"hw_ready":true,"olt_rx_supported":true,"onus":[{"onu_id":2,"sn":"3930423942A6D88E","online":true,"olt_rx_dbm":-19.25,"unis":[]}]}"#,
    )
    .unwrap();
    let resp3 = handle_wireless_mesh_get(Some(&sys), &board);
    let b3 = String::from_utf8_lossy(&resp3.body);
    let fttr_b3 = crate::domains_net::split_json_array_objects(
        find_json_array_body(&b3, "nodes").unwrap(),
    )
    .into_iter()
    .find(|n| n.contains(r#""node_id":"fttr-1""#))
    .unwrap();
    assert!(fttr_b3.contains(r#""olt_rx_dbm":-19.25"#), "{fttr_b3}");

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn parent_mac_hop1_managed_agent_fallback_and_guards() {
    let raw = r#"{"nodes":[
        {"node_id":"local-ctrl","al_mac":"aa:bb:cc:dd:ee:01","role":"controller","hops":0,"parent_mac":"","online":true},
        {"node_id":"hop1-empty","al_mac":"11:22:33:44:55:01","role":"agent","hops":1,"parent_mac":"","enrolled":true,"online":true},
        {"node_id":"hop2-empty","al_mac":"11:22:33:44:55:02","role":"agent","hops":2,"parent_mac":"","enrolled":true,"online":true},
        {"node_id":"hop1-explicit","al_mac":"11:22:33:44:55:03","role":"agent","hops":1,"parent_mac":"de:ad:be:ef:00:01","enrolled":true,"online":true},
        {"node_id":"hop1-unmanaged","al_mac":"11:22:33:44:55:04","role":"agent","hops":1,"parent_mac":"","managed":false,"online":true}
    ]}"#;
    let rooms = BTreeMap::new();
    let ctrl_part = super::topology::normalize_and_partition_nodes_for_role(
        raw,
        &rooms,
        Some("AA:BB:CC:DD:EE:01"),
        "controller",
    );
    let find_m = |id: &str| {
        ctrl_part
            .managed_json
            .iter()
            .find(|n| n.contains(&format!(r#""node_id":"{id}""#)))
            .cloned()
            .unwrap()
    };
    assert!(find_m("local-ctrl").contains(r#""parent_mac":"""#));
    assert!(find_m("hop1-empty").contains(r#""parent_mac":"aa:bb:cc:dd:ee:01""#));
    assert!(find_m("hop2-empty").contains(r#""parent_mac":"""#));
    assert!(find_m("hop1-explicit").contains(r#""parent_mac":"de:ad:be:ef:00:01""#));
    assert_eq!(ctrl_part.discovered_json.len(), 1);
    assert!(ctrl_part.discovered_json[0].contains(r#""parent_mac":"""#));

    // When local role is "agent", never fill parent_mac with local_al_mac
    let agent_part = super::topology::normalize_and_partition_nodes_for_role(
        raw,
        &rooms,
        Some("aa:bb:cc:dd:ee:02"),
        "agent",
    );
    let hop1_agent = agent_part
        .managed_json
        .iter()
        .find(|n| n.contains(r#""node_id":"hop1-empty""#))
        .unwrap();
    assert!(hop1_agent.contains(r#""parent_mac":"""#), "{hop1_agent}");
}

#[test]
fn zte_acd_multi_bss_and_advanced_mesh_config_get_post_and_validation() {
    let dir = tmp_dir("zte_acd_advanced_cfg");
    let sys = dir.join("sys");
    let tx = dir.join("tx");
    fs::create_dir_all(sys.join("etc/config")).unwrap();
    fs::create_dir_all(&tx).unwrap();

    // 1. Defaults when options omitted
    fs::write(
        sys.join("etc/config/zmesh"),
        "config zmesh 'global'\n\toption enabled '1'\n\toption arch_mode 'zmesh_hybrid'\n",
    )
    .unwrap();
    let board = BoardCapabilities::g100p_17n6();
    let r_def = handle_wireless_mesh_get(Some(&sys), &board);
    assert_eq!(r_def.status, 200);
    let b_def = String::from_utf8_lossy(&r_def.body);
    assert!(b_def.contains(r#""zte_acd":false"#), "{b_def}");
    assert!(b_def.contains(r#""guest_enabled":false"#), "{b_def}");
    assert!(b_def.contains(r#""guest_ssid":"""#), "{b_def}");
    assert!(b_def.contains(r#""has_guest_key":false"#), "{b_def}");
    assert!(b_def.contains(r#""iot_enabled":false"#), "{b_def}");
    assert!(b_def.contains(r#""iot_ssid":"""#), "{b_def}");
    assert!(b_def.contains(r#""has_iot_key":false"#), "{b_def}");
    assert!(b_def.contains(r#""hidden":false"#), "{b_def}");
    assert!(b_def.contains(r#""acl_mode":"disabled""#), "{b_def}");
    assert!(b_def.contains(r#""acl_macs":[]"#), "{b_def}");
    assert!(b_def.contains(r#""beacon_interval":100"#), "{b_def}");
    assert!(b_def.contains(r#""max_hop":4"#), "{b_def}");
    assert!(b_def.contains(r#""txpower_2g":0"#), "{b_def}");
    assert!(b_def.contains(r#""txpower_5g":0"#), "{b_def}");

    // 2. Populated UCI config: GET emits all fields and never leaks guest_key / iot_key
    fs::write(
        sys.join("etc/config/zmesh"),
        "config zmesh 'global'\n\
         \toption enabled '1'\n\
         \toption arch_mode 'zmesh_hybrid'\n\
         \toption zte_acd '1'\n\
         \toption guest_enabled '1'\n\
         \toption guest_ssid 'Ferro-Guest'\n\
         \toption guest_key 'GuestSecret99!'\n\
         \toption iot_enabled '1'\n\
         \toption iot_ssid 'Ferro-IoT'\n\
         \toption iot_key 'IoTSecret88!'\n\
         \toption hidden '1'\n\
         \toption acl_mode 'allow'\n\
         \tlist acl_mac 'AA:BB:CC:DD:EE:01'\n\
         \tlist acl_mac '11-22-33-44-55-66'\n\
         \toption beacon_interval '120'\n\
         \toption max_hop '3'\n\
         \toption txpower_2g '75'\n\
         \toption txpower_5g '100'\n",
    )
    .unwrap();
    let r_get = handle_wireless_mesh_get(Some(&sys), &board);
    assert_eq!(r_get.status, 200);
    let b_get = String::from_utf8_lossy(&r_get.body);
    assert!(b_get.contains(r#""zte_acd":true"#), "{b_get}");
    assert!(b_get.contains(r#""guest_enabled":true"#), "{b_get}");
    assert!(b_get.contains(r#""guest_ssid":"Ferro-Guest""#), "{b_get}");
    assert!(b_get.contains(r#""has_guest_key":true"#), "{b_get}");
    assert!(b_get.contains(r#""iot_enabled":true"#), "{b_get}");
    assert!(b_get.contains(r#""iot_ssid":"Ferro-IoT""#), "{b_get}");
    assert!(b_get.contains(r#""has_iot_key":true"#), "{b_get}");
    assert!(b_get.contains(r#""hidden":true"#), "{b_get}");
    assert!(b_get.contains(r#""acl_mode":"allow""#), "{b_get}");
    assert!(
        b_get.contains(r#""acl_macs":["aa:bb:cc:dd:ee:01","11:22:33:44:55:66"]"#),
        "{b_get}"
    );
    assert!(b_get.contains(r#""beacon_interval":120"#), "{b_get}");
    assert!(b_get.contains(r#""max_hop":3"#), "{b_get}");
    assert!(b_get.contains(r#""txpower_2g":75"#), "{b_get}");
    assert!(b_get.contains(r#""txpower_5g":100"#), "{b_get}");
    assert!(!b_get.contains("GuestSecret99!"), "guest_key leaked in GET!");
    assert!(!b_get.contains("IoTSecret88!"), "iot_key leaked in GET!");

    // 3. Valid POST save stages non-secret fields and NEVER echoes/persists guest_key / iot_key
    let r_ok = handle_wireless_mesh_post(
        &make_req(
            r#"{"action":"save","zte_acd":true,"guest_enabled":true,"guest_ssid":"MyGuest","guest_key":"TopSecretGuestKey1","iot_enabled":true,"iot_ssid":"MyIoT","iot_key":"TopSecretIoTKey2","hidden":true,"acl_mode":"deny","acl_macs":["AA-BB-CC-DD-EE-01","11:22:33:44:55:66"],"beacon_interval":200,"max_hop":6,"txpower_2g":60,"txpower_5g":85}"#,
        ),
        Some(&sys),
        &tx,
        &board,
        "acd-save-ok",
    );
    assert_eq!(r_ok.status, 200, "{}", String::from_utf8_lossy(&r_ok.body));
    let ok_body = String::from_utf8_lossy(&r_ok.body);
    assert!(!ok_body.contains("TopSecretGuestKey1"), "guest_key leaked in POST resp!");
    assert!(!ok_body.contains("TopSecretIoTKey2"), "iot_key leaked in POST resp!");
    let tsv = fs::read_to_string(tx.join("wireless_mesh.tsv")).unwrap();
    assert!(tsv.contains("zte_acd\ttrue"), "{tsv}");
    assert!(tsv.contains("guest_enabled\ttrue"), "{tsv}");
    assert!(tsv.contains("guest_ssid\tMyGuest"), "{tsv}");
    assert!(tsv.contains("iot_enabled\ttrue"), "{tsv}");
    assert!(tsv.contains("iot_ssid\tMyIoT"), "{tsv}");
    assert!(tsv.contains("hidden\ttrue"), "{tsv}");
    assert!(tsv.contains("acl_mode\tdeny"), "{tsv}");
    assert!(
        tsv.contains("acl_macs\taa:bb:cc:dd:ee:01,11:22:33:44:55:66"),
        "{tsv}"
    );
    assert!(tsv.contains("beacon_interval\t200"), "{tsv}");
    assert!(tsv.contains("max_hop\t6"), "{tsv}");
    assert!(tsv.contains("txpower_2g\t60"), "{tsv}");
    assert!(tsv.contains("txpower_5g\t85"), "{tsv}");
    assert!(!tsv.contains("TopSecretGuestKey1"), "guest_key leaked in TSV!");
    assert!(!tsv.contains("TopSecretIoTKey2"), "iot_key leaked in TSV!");

    // 4. Strict validation guards (all must reject with 400)
    for bad in [
        r#"{"action":"save","beacon_interval":19}"#,
        r#"{"action":"save","beacon_interval":1001}"#,
        r#"{"action":"save","beacon_interval":-10}"#,
        r#"{"action":"save","max_hop":0}"#,
        r#"{"action":"save","max_hop":9}"#,
        r#"{"action":"save","txpower_2g":101}"#,
        r#"{"action":"save","txpower_2g":-1}"#,
        r#"{"action":"save","txpower_5g":101}"#,
        r#"{"action":"save","acl_mode":"block_all"}"#,
        r#"{"action":"save","acl_macs":["not-a-mac"]}"#,
        r#"{"action":"save","acl_macs":["00:00:00:00:00:00"]}"#,
        r#"{"action":"save","acl_macs":["ff:ff:ff:ff:ff:ff"]}"#,
        r#"{"action":"save","guest_key":"short"}"#,
        r#"{"action":"save","iot_key":"1234567"}"#,
    ] {
        let r = handle_wireless_mesh_post(&make_req(bad), Some(&sys), &tx, &board, "acd-bad");
        assert_eq!(r.status, 400, "{bad} -> {}", String::from_utf8_lossy(&r.body));
    }

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn node_action_zmesh_rpc_validation_and_frames_dump() {
    let dir = tmp_dir("node_action_rpc_frames");
    let sys = dir.join("sys");
    let tx = dir.join("tx");
    fs::create_dir_all(sys.join("etc/config")).unwrap();
    fs::create_dir_all(sys.join("var/run/zmesh")).unwrap();
    fs::create_dir_all(&tx).unwrap();
    fs::write(
        sys.join("etc/config/zmesh"),
        "config zmesh 'global'\n\toption enabled '1'\n\toption arch_mode 'zmesh_hybrid'\n",
    )
    .unwrap();

    let sock_path = sys.join("var/run/zmesh/zmeshd.sock");
    let listener = UnixListener::bind(&sock_path).unwrap();
    let captured = Arc::new(Mutex::new(Vec::<String>::new()));
    let cap_srv = Arc::clone(&captured);
    let srv = thread::spawn(move || {
        for _ in 0..10 {
            let Ok((mut conn, _)) = listener.accept() else {
                break;
            };
            let mut rdr = BufReader::new(conn.try_clone().unwrap());
            let mut line = String::new();
            let _ = rdr.read_line(&mut line);
            cap_srv.lock().unwrap().push(line.clone());
            let resp = if line.contains("zmesh.debug.frames") {
                r#"{"jsonrpc":"2.0","id":1,"result":{"count":2,"frames":[{"ts_ms":1001,"dir":"rx","ethertype":"0x893a","msg_type":"0x000b","al_mac":"90:b9:42:a6:d8:8e","hex":"0000000b00010080"},{"ts_ms":1002,"dir":"tx","ethertype":"0x893a","msg_type":"0x8003","al_mac":"90:b9:42:a6:d8:8e","hex":"0000800300020080"}]}}"#
            } else {
                r#"{"jsonrpc":"2.0","id":1,"result":{"ok":true,"action":"dispatched"}}"#
            };
            let _ = writeln!(conn, "{resp}");
            let _ = conn.flush();
        }
    });

    let board = BoardCapabilities::g100p_17n6();

    // 1. Valid set_radio, channel_pref_query, map_policy, assoc_ctrl, steer, wireless_sync, led, frames_dump,
    //    plus UI aliases util_threshold_pct and validity_s
    let valid_reqs = [
        r#"{"action":"node_action","al_mac":"90:b9:42:a6:d8:8e","node_action":"set_radio","band":"5G","channel":36,"bw_mhz":80,"txpower":90}"#,
        r#"{"action":"node_action","al_mac":"90:b9:42:a6:d8:8e","node_action":"channel_pref_query","band":"5g"}"#,
        r#"{"action":"node_action","al_mac":"90:b9:42:a6:d8:8e","node_action":"map_policy","rssi_2g":-78,"rssi_5g":-70,"report_interval_s":30,"chan_util_thresh":80}"#,
        r#"{"action":"node_action","al_mac":"90:b9:42:a6:d8:8e","node_action":"assoc_ctrl","sta_mac":"ea:08:a1:c2:45:36","bssid":"90:b9:42:a6:d8:8f","block":true,"validity_sec":60}"#,
        r#"{"action":"node_action","al_mac":"90:b9:42:a6:d8:8e","node_action":"steer","sta_mac":"ea:08:a1:c2:45:36","dst_bssid":"aa:bb:cc:dd:ee:11","disassoc_imminent":true}"#,
        r#"{"action":"node_action","al_mac":"90:b9:42:a6:d8:8e","node_action":"wireless_sync"}"#,
        r#"{"action":"node_action","al_mac":"90:b9:42:a6:d8:8e","node_action":"led","enabled":false}"#,
        r#"{"action":"frames_dump","al_mac":"90:b9:42:a6:d8:8e"}"#,
        r#"{"action":"node_action","al_mac":"90:b9:42:a6:d8:8e","node_action":"map_policy","rssi_2g":-76,"rssi_5g":-72,"report_interval_s":30,"util_threshold_pct":75}"#,
        r#"{"action":"node_action","al_mac":"90:b9:42:a6:d8:8e","node_action":"assoc_ctrl","sta_mac":"ea:08:a1:c2:45:36","block":true,"validity_s":180}"#,
    ];
    for (idx, body) in valid_reqs.iter().enumerate() {
        let r = handle_wireless_mesh_post(&make_req(body), Some(&sys), &tx, &board, "na-ok");
        assert_eq!(
            r.status,
            200,
            "case {idx} ({body}) -> {}",
            String::from_utf8_lossy(&r.body)
        );
        if idx == 7 {
            let rb = String::from_utf8_lossy(&r.body);
            assert!(rb.contains(r#""count":2"#), "{rb}");
            assert!(rb.contains(r#""msg_type":"0x000b""#), "{rb}");
            assert!(rb.contains(r#""frames":[{"#), "{rb}");
        }
    }

    // 2. Strict validation rejects malformed inputs before touching the socket
    for bad in [
        r#"{"action":"node_action","al_mac":"90:b9:42:a6:d8:8e","node_action":"set_radio","band":"7g","channel":36}"#,
        r#"{"action":"node_action","al_mac":"90:b9:42:a6:d8:8e","node_action":"set_radio","band":"2g","channel":36}"#,
        r#"{"action":"node_action","al_mac":"90:b9:42:a6:d8:8e","node_action":"set_radio","band":"2g","bw_mhz":80}"#,
        r#"{"action":"node_action","al_mac":"90:b9:42:a6:d8:8e","node_action":"set_radio","band":"5g","txpower":101}"#,
        r#"{"action":"node_action","al_mac":"90:b9:42:a6:d8:8e","node_action":"map_policy","rssi_5g":10}"#,
        r#"{"action":"node_action","al_mac":"90:b9:42:a6:d8:8e","node_action":"map_policy","report_interval_s":300}"#,
        r#"{"action":"node_action","al_mac":"90:b9:42:a6:d8:8e","node_action":"map_policy","chan_util_thresh":256}"#,
        r#"{"action":"node_action","al_mac":"90:b9:42:a6:d8:8e","node_action":"assoc_ctrl","sta_mac":"ea:08:a1:c2:45:36"}"#,
        r#"{"action":"node_action","al_mac":"90:b9:42:a6:d8:8e","node_action":"assoc_ctrl","sta_mac":"bad-mac","block":true}"#,
        r#"{"action":"node_action","al_mac":"90:b9:42:a6:d8:8e","node_action":"assoc_ctrl","sta_mac":"ea:08:a1:c2:45:36","block":true,"validity_sec":70000}"#,
        r#"{"action":"node_action","al_mac":"90:b9:42:a6:d8:8e","node_action":"steer","sta_mac":"ea:08:a1:c2:45:36"}"#,
        r#"{"action":"node_action","al_mac":"90:b9:42:a6:d8:8e","node_action":"steer","sta_mac":"ea:08:a1:c2:45:36","dst_bssid":"aa:bb:cc:dd:ee:11","disassoc_imminent":"yes"}"#,
        r#"{"action":"frames_dump","al_mac":"not-a-mac"}"#,
    ] {
        let r = handle_wireless_mesh_post(&make_req(bad), Some(&sys), &tx, &board, "na-bad");
        assert_eq!(r.status, 400, "{bad} -> {}", String::from_utf8_lossy(&r.body));
    }

    srv.join().unwrap();
    let reqs = captured.lock().unwrap();
    assert_eq!(reqs.len(), 10);
    assert!(reqs[0].contains(r#""action":"set_radio""#), "{}", reqs[0]);
    assert!(reqs[0].contains(r#""band":"5g""#), "{}", reqs[0]);
    assert!(reqs[0].contains(r#""channel":36"#), "{}", reqs[0]);
    assert!(reqs[0].contains(r#""bw_mhz":80"#), "{}", reqs[0]);
    assert!(reqs[0].contains(r#""txpower":90"#), "{}", reqs[0]);
    assert!(reqs[1].contains(r#""action":"channel_pref_query""#), "{}", reqs[1]);
    assert!(reqs[2].contains(r#""action":"map_policy""#), "{}", reqs[2]);
    assert!(reqs[2].contains(r#""rssi_2g":-78"#), "{}", reqs[2]);
    assert!(reqs[2].contains(r#""rssi_5g":-70"#), "{}", reqs[2]);
    assert!(reqs[2].contains(r#""report_interval_s":30"#), "{}", reqs[2]);
    assert!(reqs[2].contains(r#""chan_util_thresh":80"#), "{}", reqs[2]);
    assert!(reqs[3].contains(r#""action":"assoc_ctrl""#), "{}", reqs[3]);
    assert!(reqs[3].contains(r#""block":true"#), "{}", reqs[3]);
    assert!(reqs[3].contains(r#""validity_sec":60"#), "{}", reqs[3]);
    assert!(reqs[4].contains(r#""action":"steer""#), "{}", reqs[4]);
    assert!(reqs[4].contains(r#""dst_bssid":"aa:bb:cc:dd:ee:11""#), "{}", reqs[4]);
    assert!(reqs[4].contains(r#""disassoc_imminent":true"#), "{}", reqs[4]);
    assert!(reqs[5].contains(r#""action":"wireless_sync""#), "{}", reqs[5]);
    assert!(reqs[6].contains(r#""action":"led_off""#), "{}", reqs[6]);
    assert!(reqs[7].contains(r#""method":"zmesh.debug.frames""#), "{}", reqs[7]);
    assert!(reqs[7].contains(r#""al_mac":"90:b9:42:a6:d8:8e""#), "{}", reqs[7]);
    assert!(reqs[8].contains(r#""chan_util_thresh":75"#), "{}", reqs[8]);
    assert!(reqs[9].contains(r#""validity_sec":180"#), "{}", reqs[9]);

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn fttr_node_action_routing_and_non_fttr_reboot_fallback() {
    let dir = tmp_dir("fttr_node_action_routing");
    let sys = dir.join("sys");
    let tx = dir.join("tx");
    fs::create_dir_all(sys.join("etc/config")).unwrap();
    fs::create_dir_all(sys.join("tmp")).unwrap();
    fs::create_dir_all(sys.join("var/run/zmesh")).unwrap();
    fs::create_dir_all(&tx).unwrap();

    fs::write(
        sys.join("etc/config/zmesh"),
        "config zmesh 'global'\n\toption enabled '1'\n\toption arch_mode 'zmesh_hybrid'\n",
    )
    .unwrap();
    fs::write(
        sys.join("tmp/zte-fttr-status.json"),
        r#"{"hw_ready":true,"onus":[{"onu_id":3,"sn":"3930423942A6D88E","model":"ZXEN G2760","online":true,"unis":[]}]}"#,
    )
    .unwrap();

    // Mock zmeshd socket serves nodes.list (for non-FTTR lookup) + node.action reboot fallback
    let sock_path = sys.join("var/run/zmesh/zmeshd.sock");
    let listener = UnixListener::bind(&sock_path).unwrap();
    let captured_rpc = Arc::new(Mutex::new(Vec::<String>::new()));
    let cap_srv = Arc::clone(&captured_rpc);
    let srv = thread::spawn(move || {
        // Expect 3 RPC calls:
        // 1. zmesh.nodes.list during non-FTTR reboot ONU lookup
        // 2. zmesh.node.action reboot fallback for non-FTTR node
        // 3. zmesh.nodes.list during non-FTTR isolate ONU lookup (which returns 404)
        for _ in 0..3 {
            let Ok((mut conn, _)) = listener.accept() else {
                break;
            };
            let mut rdr = BufReader::new(conn.try_clone().unwrap());
            let mut line = String::new();
            let _ = rdr.read_line(&mut line);
            cap_srv.lock().unwrap().push(line.clone());
            let resp = if line.contains("zmesh.nodes.list") {
                r#"{"jsonrpc":"2.0","id":1,"result":{"count":2,"nodes":[
                    {"node_id":"fttr-3","al_mac":"90:b9:42:a6:d8:8e","gpon_sn":"0130090B942A6D88E","proto_id":"zte_oem","backhaul_type":"fttr","backhaul_port":"fttr0","online":true},
                    {"node_id":"owrt-1","al_mac":"aa:bb:cc:dd:ee:99","proto_id":"owrt_ubus","backhaul_type":"ethernet","backhaul_port":"lan2","online":true}
                ]}}"#
            } else {
                r#"{"jsonrpc":"2.0","id":1,"result":{"ok":true,"al_mac":"aa:bb:cc:dd:ee:99","action":"reboot"}}"#
            };
            let _ = writeln!(conn, "{resp}");
            let _ = conn.flush();
        }
    });

    let board = BoardCapabilities::g100p_17n6();

    // 1. All FTTR actions resolved by al_mac -> routed to zte.fttr (NOT zmeshd.sock!)
    let fttr_cases = [
        (
            r#"{"action":"node_action","al_mac":"90:b9:42:a6:d8:8e","node_action":"reboot"}"#,
            "omci_reboot",
            3u64,
        ),
        (
            r#"{"action":"node_action","al_mac":"90:b9:42:a6:d8:8e","node_action":"re_register"}"#,
            "reboot_onu",
            3u64,
        ),
        (
            r#"{"action":"node_action","al_mac":"90:b9:42:a6:d8:8e","node_action":"isolate"}"#,
            "isolate_onu",
            3u64,
        ),
        (
            r#"{"action":"node_action","al_mac":"90:b9:42:a6:d8:8e","node_action":"unisolate"}"#,
            "unisolate_onu",
            3u64,
        ),
        (
            r#"{"action":"node_action","al_mac":"90:b9:42:a6:d8:8e","node_action":"mib_reset"}"#,
            "mib_reset",
            3u64,
        ),
        (
            r#"{"action":"node_action","al_mac":"90:b9:42:a6:d8:8e","node_action":"mib_upload_ro"}"#,
            "mib_upload_ro",
            3u64,
        ),
        (
            r#"{"action":"node_action","al_mac":"90:b9:42:a6:d8:8e","node_action":"refresh_alarms"}"#,
            "refresh_alarms",
            3u64,
        ),
        (
            r#"{"action":"node_action","al_mac":"90:b9:42:a6:d8:8e","node_action":"uni_admin","port":1,"admin_locked":true}"#,
            "uni_admin",
            3u64,
        ),
        (
            r#"{"action":"node_action","al_mac":"90:b9:42:a6:d8:8e","node_action":"uni_config","port":2,"speed_mode":"1000m","duplex":"full","vlan_id":20}"#,
            "uni_config",
            3u64,
        ),
        (
            r#"{"action":"node_action","al_mac":"90:b9:42:a6:d8:8e","node_action":"onu_rate_limit","us_kbps":200000,"ds_kbps":500000}"#,
            "onu_rate_limit",
            3u64,
        ),
        // Explicit onu_id overrides lookup
        (
            r#"{"action":"node_action","al_mac":"90:b9:42:a6:d8:8e","node_action":"refresh_alarms","onu_id":7}"#,
            "refresh_alarms",
            7u64,
        ),
    ];

    for (body, expected_cmd, expected_oid) in fttr_cases {
        let r = handle_wireless_mesh_post(&make_req(body), Some(&sys), &tx, &board, "fttr-act");
        assert_eq!(r.status, 200, "{body} -> {}", String::from_utf8_lossy(&r.body));
        let rb = String::from_utf8_lossy(&r.body);
        assert!(rb.contains(r#""via":"zte.fttr""#), "{rb}");
        assert!(rb.contains(&format!(r#""cmd":"{expected_cmd}""#)), "{rb}");
        assert!(rb.contains(&format!(r#""onu_id":{expected_oid}"#)), "{rb}");
    }

    // Verify exact logged ubus payloads matching zte_fttrd.c act_policy
    let log = fs::read_to_string(sys.join("tmp/zte-fttr-actions.log")).unwrap();
    let lines: Vec<&str> = log.lines().collect();
    assert_eq!(lines.len(), fttr_cases.len(), "{log}");
    assert_eq!(lines[0], r#"{"cmd":"omci_reboot","onu_id":3}"#);
    assert_eq!(lines[1], r#"{"cmd":"reboot_onu","onu_id":3}"#);
    assert_eq!(lines[7], r#"{"cmd":"uni_admin","onu_id":3,"port":1,"enable":false}"#);
    assert_eq!(
        lines[8],
        r#"{"cmd":"uni_config","onu_id":3,"port":2,"speed_mode":"1000f","vlan_id":20}"#
    );
    assert_eq!(
        lines[9],
        r#"{"cmd":"onu_rate_limit","onu_id":3,"rate_us_kbps":200000,"rate_ds_kbps":500000}"#
    );
    assert_eq!(lines[10], r#"{"cmd":"refresh_alarms","onu_id":7}"#);

    // 2. Non-FTTR node `reboot` falls back cleanly to `zmesh.node.action` JSON-RPC
    let r_fallback = handle_wireless_mesh_post(
        &make_req(r#"{"action":"node_action","al_mac":"aa:bb:cc:dd:ee:99","node_action":"reboot"}"#),
        Some(&sys),
        &tx,
        &board,
        "non-fttr-reboot",
    );
    assert_eq!(
        r_fallback.status,
        200,
        "{}",
        String::from_utf8_lossy(&r_fallback.body)
    );
    assert!(
        !String::from_utf8_lossy(&r_fallback.body).contains(r#""via":"zte.fttr""#),
        "{}",
        String::from_utf8_lossy(&r_fallback.body)
    );

    // 3. Pure FTTR action on non-FTTR node without explicit onu_id returns 404 FTTR_ONU_NOT_FOUND
    let r_nf = handle_wireless_mesh_post(
        &make_req(r#"{"action":"node_action","al_mac":"aa:bb:cc:dd:ee:99","node_action":"isolate"}"#),
        Some(&sys),
        &tx,
        &board,
        "non-fttr-isolate",
    );
    assert_eq!(r_nf.status, 404, "{}", String::from_utf8_lossy(&r_nf.body));
    assert!(String::from_utf8_lossy(&r_nf.body).contains("FTTR_ONU_NOT_FOUND"));

    // 4. FTTR action parameter validation guards (400)
    for bad in [
        r#"{"action":"node_action","al_mac":"90:b9:42:a6:d8:8e","node_action":"uni_admin","port":0,"admin_locked":true}"#,
        r#"{"action":"node_action","al_mac":"90:b9:42:a6:d8:8e","node_action":"uni_admin","port":1}"#,
        r#"{"action":"node_action","al_mac":"90:b9:42:a6:d8:8e","node_action":"uni_config","port":1}"#,
        r#"{"action":"node_action","al_mac":"90:b9:42:a6:d8:8e","node_action":"uni_config","port":1,"duplex":"invalid"}"#,
        r#"{"action":"node_action","al_mac":"90:b9:42:a6:d8:8e","node_action":"uni_config","port":1,"vlan_id":5000}"#,
        r#"{"action":"node_action","al_mac":"90:b9:42:a6:d8:8e","node_action":"onu_rate_limit"}"#,
        r#"{"action":"node_action","al_mac":"90:b9:42:a6:d8:8e","node_action":"onu_rate_limit","us_kbps":-5}"#,
    ] {
        let r = handle_wireless_mesh_post(&make_req(bad), Some(&sys), &tx, &board, "fttr-bad");
        assert_eq!(r.status, 400, "{bad} -> {}", String::from_utf8_lossy(&r.body));
    }

    srv.join().unwrap();
    let rpcs = captured_rpc.lock().unwrap();
    assert_eq!(rpcs.len(), 3, "{rpcs:?}");
    assert!(rpcs[0].contains(r#""method":"zmesh.nodes.list""#));
    assert!(rpcs[1].contains(r#""method":"zmesh.node.action""#));
    assert!(rpcs[1].contains(r#""al_mac":"aa:bb:cc:dd:ee:99""#));
    assert!(rpcs[1].contains(r#""action":"reboot""#));
    assert!(rpcs[2].contains(r#""method":"zmesh.nodes.list""#));

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn pr543_get_live_radio_state_nulls_overrides_mesh_off_and_613ff709_clients() {
    let dir = tmp_dir("pr543_get");
    let sys = dir.join("sysroot");
    fs::create_dir_all(sys.join("etc/config")).unwrap();
    fs::create_dir_all(sys.join("tmp")).unwrap();
    fs::create_dir_all(sys.join("proc/net")).unwrap();

    fs::write(
        sys.join("etc/config/zmesh"),
        concat!(
            "config zmesh 'global'\n",
            "\toption enabled '1'\n",
            "\toption arch_mode 'zmesh_hybrid'\n",
            "\toption role 'controller'\n",
            "\toption ssid 'FerroHome'\n",
            "\toption backhaul_policy 'wired'\n",
            "\toption band_2g_disabled '1'\n",
            "\toption band_5g_disabled '0'\n\n",
            "config node 'node_aabbccddeeff'\n",
            "\toption al_mac 'aa:bb:cc:dd:ee:ff'\n",
            "\toption band_5g_channel '36'\n",
            "\toption band_5g_htmode 'HE80'\n",
            "\toption band_5g_txpower '18'\n",
        ),
    )
    .unwrap();

    // 613ff709 enrichment fixtures: DHCP lease + ARP entry for remote client
    fs::write(
        sys.join("tmp/dhcp.leases"),
        "1799999999 11:22:33:44:55:66 192.168.1.88 Pixel-9-Pro *\n",
    )
    .unwrap();
    fs::write(
        sys.join("proc/net/arp"),
        "IP address HW type Flags HW address Mask Device\n192.168.1.88 0x1 0x2 11:22:33:44:55:66 * br-lan\n",
    )
    .unwrap();

    fs::write(
        sys.join("tmp/zmesh_status.json"),
        r#"{"version":"1.1.0","role":"controller","al_mac":"02:5a:4d:00:00:01","ssid":"FerroHome","l2_active":true}"#,
    )
    .unwrap();
    fs::write(
        sys.join("tmp/zmesh_nodes.json"),
        r#"{"count":1,"nodes":[{"node_id":"aa:bb:cc:dd:ee:ff","al_mac":"aa:bb:cc:dd:ee:ff","name":"Bedroom-AP","vendor":"ZWRT","model":"AX3000","proto_id":"zmesh_ext","role":"agent","backhaul_type":"ethernet","hops":1,"managed":true,"online":true,"wsc_m2_sent":true,"capabilities":{"radio_cfg":true,"radio_override":true,"reboot":true,"led":true},"ports":[],"radios":[{"ruid":"aa:bb:cc:dd:ee:01","bssid":"aa:bb:cc:dd:ee:01","band":"2.4G","subband":"2g","live":true,"up":false,"channel":6,"bw_mhz":20,"htmode":"HE20","txpower":17,"power_level":"","txpower_label":"","chan_util_pct":12,"sta_count":0,"disabled":true,"ssid":"FerroHome","cfg_channel":6,"cfg_htmode":"HE20","cfg_txpower":17,"cfg_state":"applied","cfg_error":"","supported_channels":["auto","1","6","11"],"supported_htmodes":["HT20","HE20","HE40"]},{"ruid":"aa:bb:cc:dd:ee:02","bssid":"aa:bb:cc:dd:ee:02","band":"5G","subband":"5g","live":false,"up":false,"channel":null,"bw_mhz":null,"htmode":null,"txpower":null,"power_level":"","txpower_label":"","chan_util_pct":null,"sta_count":null,"disabled":false,"ssid":"FerroHome","cfg_state":"pending","cfg_error":"caps"}],"clients":[{"mac":"11:22:33:44:55:66","bssid":"aa:bb:cc:dd:ee:02","ip":"","hostname":"","conn_type":"wifi","band":"5G","signal":-58,"tx_mbps":866,"rx_mbps":720,"online_sec":42,"roam_count":0,"age_ms":1000}]}]}"#,
    )
    .unwrap();

    let board = BoardCapabilities::detect(Some(&sys));
    let resp = handle_wireless_mesh_get(Some(&sys), &board);
    assert_eq!(resp.status, 200);
    let body = String::from_utf8_lossy(&resp.body);

    // Top-level PR #543 fields
    assert!(body.contains(r#""band_2g_disabled":true"#), "{body}");
    assert!(body.contains(r#""band_5g_disabled":false"#), "{body}");
    assert!(body.contains(r#""backhaul_policy":"wired""#), "{body}");
    assert!(body.contains(r#""node_radio_overrides":{"aa:bb:cc:dd:ee:ff":{"5g":{"channel":"36","htmode":"HE80","txpower":18,"power_level":null,"disabled":null}}}"#), "{body}");

    // Radio live state, null preservation, mesh_off, and requested override
    assert!(body.contains(r#""subband":"2g""#), "{body}");
    assert!(body.contains(r#""mesh_off":true"#), "{body}");
    assert!(body.contains(r#""supported_channels":["auto","1","6","11"]"#), "{body}");
    assert!(body.contains(r#""supported_htmodes":["HT20","HE20","HE40"]"#), "{body}");
    assert!(body.contains(r#""channel":null,"bw_mhz":null,"htmode":null,"txpower":null"#), "{body}");
    assert!(body.contains(r#""cfg_state":"pending","cfg_error":"caps""#), "{body}");
    assert!(body.contains(r#""mesh_off":false,"requested":{"channel":"36","htmode":"HE80","txpower":18,"power_level":null,"disabled":null}"#), "{body}");

    // 613ff709 remote client DHCP/ARP IP & hostname enrichment strictly preserved
    assert!(body.contains(r#""ip":"192.168.1.88""#), "{body}");
    assert!(body.contains(r#""hostname":"Pixel-9-Pro""#), "{body}");

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn pr543_switch_bands_class_a_tx_rollback_guards_and_direct_dispatch() {
    let dir = tmp_dir("pr543_switch_bands");
    let sys = dir.join("sysroot");
    let tx = dir.join("tx");
    fs::create_dir_all(sys.join("etc/config")).unwrap();
    fs::create_dir_all(sys.join("var/run/zmesh")).unwrap();
    fs::create_dir_all(&tx).unwrap();
    let board = BoardCapabilities::detect(Some(&sys));

    // 1. Wireless backhaul guard: reject 5G off when enabled + backhaul_policy=wireless
    let zmesh_wbh = concat!(
        "config zmesh 'global'\n",
        "\toption enabled '1'\n",
        "\toption arch_mode 'zmesh_hybrid'\n",
        "\toption role 'controller'\n",
        "\toption ssid 'FerroHome'\n",
        "\toption backhaul_policy 'wireless'\n",
    );
    let orig_wireless = concat!(
        "config wifi-device 'radio0'\n",
        "\toption band '2g'\n",
        "\toption channel '6'\n",
        "\toption htmode 'EHT40'\n",
        "\toption disabled '0'\n\n",
        "config wifi-device 'radio1'\n",
        "\toption band '5g'\n",
        "\toption channel '36'\n",
        "\toption htmode 'EHT160'\n",
        "\toption disabled '0'\n",
    );
    fs::write(sys.join("etc/config/zmesh"), zmesh_wbh).unwrap();
    fs::write(sys.join("etc/config/wireless"), orig_wireless).unwrap();

    let bad_5g = handle_wireless_mesh_post(
        &make_req(r#"{"action":"switch_bands","band":"5g","disabled":true}"#),
        Some(&sys),
        &tx,
        &board,
        "sb-wbh",
    );
    assert_eq!(bad_5g.status, 400, "{}", String::from_utf8_lossy(&bad_5g.body));
    assert_eq!(fs::read_to_string(sys.join("etc/config/zmesh")).unwrap(), zmesh_wbh);

    // 2. Managed MLO conflict guard (409 MLO_CONFLICT)
    let zmesh_wired = concat!(
        "config zmesh 'global'\n",
        "\toption enabled '1'\n",
        "\toption arch_mode 'zmesh_hybrid'\n",
        "\toption role 'controller'\n",
        "\toption ssid 'FerroHome'\n",
        "\toption backhaul_policy 'wired'\n",
    );
    let mlo_wireless = format!(
        "{orig_wireless}\nconfig wifi-iface 'zte_wifi7_mlo'\n\toption zte_owner 'zte-wifi7-v2'\n\toption ifname 'zte-mld0'\n\toption mode 'ap'\n\toption mlo '1'\n\toption disabled '0'\n\tlist device 'radio0'\n\tlist device 'radio1'\n"
    );
    fs::write(sys.join("etc/config/zmesh"), zmesh_wired).unwrap();
    fs::write(sys.join("etc/config/wireless"), &mlo_wireless).unwrap();

    let mlo_err = handle_wireless_mesh_post(
        &make_req(r#"{"action":"switch_bands","band_5g_disabled":true}"#),
        Some(&sys),
        &tx,
        &board,
        "sb-mlo",
    );
    assert_eq!(mlo_err.status, 409, "{}", String::from_utf8_lossy(&mlo_err.body));
    assert!(String::from_utf8_lossy(&mlo_err.body).contains("MLO_CONFLICT"));

    // 3. Normal Class A switch_bands + direct dispatch to wired owrt_ubus + warning for wifi_4addr peer
    fs::write(sys.join("etc/config/wireless"), orig_wireless).unwrap();
    let sock_path = sys.join("var/run/zmesh/zmeshd.sock");
    let listener = UnixListener::bind(&sock_path).unwrap();
    let captured = Arc::new(Mutex::new(Vec::<String>::new()));
    let cap_c = Arc::clone(&captured);
    let srv = thread::spawn(move || {
        for _ in 0..2 {
            let (mut stream, _) = listener.accept().unwrap();
            let mut line = String::new();
            let mut r = BufReader::new(&stream);
            r.read_line(&mut line).unwrap();
            cap_c.lock().unwrap().push(line.clone());
            let resp = if line.contains("zmesh.nodes.list") {
                "{\"jsonrpc\":\"2.0\",\"result\":{\"count\":3,\"nodes\":[{\"al_mac\":\"aa:bb:cc:00:00:01\",\"name\":\"Wired-OWRT\",\"proto_id\":\"owrt_ubus\",\"backhaul_type\":\"ethernet\",\"online\":true,\"capabilities\":{\"radio_cfg\":true}},{\"al_mac\":\"aa:bb:cc:00:00:02\",\"name\":\"Wireless-Sat\",\"proto_id\":\"owrt_ubus\",\"backhaul_type\":\"wifi_4addr\",\"online\":true,\"capabilities\":{\"radio_cfg\":true}},{\"al_mac\":\"aa:bb:cc:00:00:03\",\"name\":\"Ext-Agent\",\"proto_id\":\"zmesh_ext\",\"backhaul_type\":\"ethernet\",\"online\":true,\"capabilities\":{\"radio_cfg\":true}}]}}\n"
            } else {
                "{\"jsonrpc\":\"2.0\",\"result\":{\"ok\":true,\"al_mac\":\"aa:bb:cc:00:00:01\",\"action\":\"radio_cfg\",\"error\":\"\"}}\n"
            };
            stream.write_all(resp.as_bytes()).unwrap();
        }
    });

    let ok_resp = handle_wireless_mesh_post(
        &make_req(r#"{"action":"switch_bands","band_2g_disabled":true}"#),
        Some(&sys),
        &tx,
        &board,
        "sb-ok",
    );
    srv.join().unwrap();

    assert_eq!(ok_resp.status, 200, "{}", String::from_utf8_lossy(&ok_resp.body));
    let ok_body = String::from_utf8_lossy(&ok_resp.body);
    assert!(ok_body.contains(r#""tx_id":"tx-"#), "must be Class A tx: {ok_body}");
    assert!(ok_body.contains(r#""band_2g_disabled":true"#), "{ok_body}");
    assert!(ok_body.contains(r#""band_5g_disabled":false"#), "{ok_body}");
    assert!(ok_body.contains(r#""bands_switched":["2g"]"#), "{ok_body}");
    assert!(ok_body.contains(r#""remote_dispatched":1"#), "{ok_body}");
    assert!(ok_body.contains("Wireless-Sat"), "must warn about skipped non-wired peer: {ok_body}");

    let rpcs = captured.lock().unwrap();
    assert_eq!(rpcs.len(), 2, "{rpcs:?}");
    assert!(rpcs[1].contains(r#""al_mac":"aa:bb:cc:00:00:01""#), "{:?}", rpcs[1]);
    assert!(rpcs[1].contains(r#""disabled":true"#), "{:?}", rpcs[1]);

    // Verify both UCI files were updated and Class A rollback restores BOTH atomically
    let zm_after = fs::read_to_string(sys.join("etc/config/zmesh")).unwrap();
    let wl_after = fs::read_to_string(sys.join("etc/config/wireless")).unwrap();
    assert!(zm_after.contains("option band_2g_disabled '1'"), "{zm_after}");
    assert!(wl_after.contains("option disabled '1'"), "{wl_after}");

    let tx_id = extract_json_string(&ok_body, "tx_id").unwrap();
    crate::infra::tx::rollback_tx(Some(&sys), Some(&tx_id), None).unwrap();
    assert_eq!(fs::read_to_string(sys.join("etc/config/zmesh")).unwrap(), zmesh_wired);
    assert_eq!(fs::read_to_string(sys.join("etc/config/wireless")).unwrap(), orig_wireless);

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn pr543_set_node_radio_remote_class_b_rollback_and_local_class_a() {
    let dir = tmp_dir("pr543_node_radio");
    let sys = dir.join("sysroot");
    let tx = dir.join("tx");
    fs::create_dir_all(sys.join("etc/config")).unwrap();
    fs::create_dir_all(sys.join("var/run/zmesh")).unwrap();
    fs::create_dir_all(&tx).unwrap();
    let board = BoardCapabilities::detect(Some(&sys));

    let orig_zmesh = concat!(
        "config zmesh 'global'\n",
        "\toption enabled '1'\n",
        "\toption arch_mode 'zmesh_hybrid'\n",
        "\toption role 'controller'\n",
        "\toption ssid 'FerroHome'\n",
    );
    let orig_wireless = concat!(
        "config wifi-device 'radio0'\n",
        "\toption band '2g'\n",
        "\toption channel '6'\n",
        "\toption htmode 'EHT40'\n",
        "\toption disabled '0'\n\n",
        "config wifi-device 'radio1'\n",
        "\toption band '5g'\n",
        "\toption channel '36'\n",
        "\toption htmode 'EHT80'\n",
        "\toption disabled '0'\n",
    );
    fs::write(sys.join("etc/config/zmesh"), orig_zmesh).unwrap();
    fs::write(sys.join("etc/config/wireless"), orig_wireless).unwrap();

    // 1. Validation: 2.4G ch14 + HE40 rejected (400)
    let bad_ch14 = handle_wireless_mesh_post(
        &make_req(r#"{"action":"set_node_radio","al_mac":"aa:bb:cc:dd:ee:01","band":"2g","channel":14,"htmode":"HE40"}"#),
        Some(&sys),
        &tx,
        &board,
        "nr-ch14",
    );
    assert_eq!(bad_ch14.status, 400, "{}", String::from_utf8_lossy(&bad_ch14.body));

    // Mock UDS server for:
    //  a) wireless backhaul disable guard (status + nodes.list)
    //  b) remote Class B success (status + nodes.list + node.action ok)
    //  c) remote RPC refusal -> UCI rollback (status + nodes.list + node.action fail)
    //  d) local controller Class A (status)
    let sock_path = sys.join("var/run/zmesh/zmeshd.sock");
    let listener = UnixListener::bind(&sock_path).unwrap();
    let captured = Arc::new(Mutex::new(Vec::<String>::new()));
    let cap_c = Arc::clone(&captured);
    let srv = thread::spawn(move || {
        let mut action_calls = 0usize;
        for _ in 0..9 {
            let (mut stream, _) = listener.accept().unwrap();
            let mut line = String::new();
            let mut r = BufReader::new(&stream);
            r.read_line(&mut line).unwrap();
            cap_c.lock().unwrap().push(line.clone());
            let resp = if line.contains("zmesh.status") {
                "{\"jsonrpc\":\"2.0\",\"result\":{\"al_mac\":\"02:5a:4d:00:00:01\",\"role\":\"controller\"}}\n"
            } else if line.contains("zmesh.nodes.list") {
                "{\"jsonrpc\":\"2.0\",\"result\":{\"count\":2,\"nodes\":[{\"al_mac\":\"aa:bb:cc:dd:ee:01\",\"name\":\"Wired-Ext\",\"proto_id\":\"zmesh_ext\",\"backhaul_type\":\"ethernet\",\"online\":true},{\"al_mac\":\"aa:bb:cc:dd:ee:02\",\"name\":\"Wireless-Ext\",\"proto_id\":\"zmesh_ext\",\"backhaul_type\":\"wifi_4addr\",\"online\":true}]}}\n"
            } else {
                action_calls += 1;
                if action_calls == 1 {
                    "{\"jsonrpc\":\"2.0\",\"result\":{\"ok\":true,\"al_mac\":\"aa:bb:cc:dd:ee:01\",\"action\":\"radio_cfg\",\"error\":\"\",\"queued\":true,\"online\":true}}\n"
                } else {
                    "{\"jsonrpc\":\"2.0\",\"result\":{\"ok\":false,\"al_mac\":\"aa:bb:cc:dd:ee:01\",\"action\":\"radio_cfg\",\"error\":\"channel not supported\"}}\n"
                }
            };
            stream.write_all(resp.as_bytes()).unwrap();
        }
    });

    // 2. Remote non-wired backhaul disable rejected (400, zero writes)
    let wbh_dis = handle_wireless_mesh_post(
        &make_req(r#"{"action":"set_node_radio","al_mac":"aa:bb:cc:dd:ee:02","band":"5g","disabled":true}"#),
        Some(&sys),
        &tx,
        &board,
        "nr-wbh",
    );
    assert_eq!(wbh_dis.status, 400, "{}", String::from_utf8_lossy(&wbh_dis.body));
    assert_eq!(fs::read_to_string(sys.join("etc/config/zmesh")).unwrap(), orig_zmesh);

    // 3. Remote Class B success (NO 90s tx manifest, persists node section, sends replace=true)
    let rem_ok = handle_wireless_mesh_post(
        &make_req(r#"{"action":"set_node_radio","al_mac":"aa:bb:cc:dd:ee:01","band":"5g","channel":44,"htmode":"HE80","txpower":18}"#),
        Some(&sys),
        &tx,
        &board,
        "nr-rem-ok",
    );
    assert_eq!(rem_ok.status, 200, "{}", String::from_utf8_lossy(&rem_ok.body));
    let rem_body = String::from_utf8_lossy(&rem_ok.body);
    assert!(!rem_body.contains(r#""tx_id""#), "remote op must be Class B: {rem_body}");
    assert!(!sys.join("tmp/ferro-net-tx/manifest.json").exists());
    assert!(rem_body.contains(r#""is_local":false"#), "{rem_body}");
    assert!(rem_body.contains(r#""queued":true"#), "{rem_body}");
    assert!(rem_body.contains(r#""online":true"#), "{rem_body}");
    assert!(rem_body.contains(r#""remote_dispatched":true"#), "{rem_body}");
    let after_rem_ok = fs::read_to_string(sys.join("etc/config/zmesh")).unwrap();
    assert!(after_rem_ok.contains("config node 'node_aabbccddee01'"), "{after_rem_ok}");
    assert!(after_rem_ok.contains("option band_5g_channel '44'"), "{after_rem_ok}");
    assert!(after_rem_ok.contains("option band_5g_htmode 'HE80'"), "{after_rem_ok}");
    assert!(after_rem_ok.contains("option band_5g_txpower '18'"), "{after_rem_ok}");

    // 4. Remote RPC refusal rolls back /etc/config/zmesh byte-for-byte
    let rem_fail = handle_wireless_mesh_post(
        &make_req(r#"{"action":"set_node_radio","al_mac":"aa:bb:cc:dd:ee:01","band":"5g","channel":165,"htmode":"HE160"}"#),
        Some(&sys),
        &tx,
        &board,
        "nr-rem-fail",
    );
    assert_eq!(rem_fail.status, 400, "{}", String::from_utf8_lossy(&rem_fail.body));
    assert!(String::from_utf8_lossy(&rem_fail.body).contains("channel not supported"));
    assert_eq!(fs::read_to_string(sys.join("etc/config/zmesh")).unwrap(), after_rem_ok);

    // 5. Local controller target -> Class A commit_timed_tx bundling zmesh + wireless; rollback restores both!
    let loc_ok = handle_wireless_mesh_post(
        &make_req(r#"{"action":"set_node_radio","al_mac":"02:5a:4d:00:00:01","band":"5g","channel":44,"htmode":"EHT160","txpower":20}"#),
        Some(&sys),
        &tx,
        &board,
        "nr-loc-ok",
    );
    srv.join().unwrap();

    assert_eq!(loc_ok.status, 200, "{}", String::from_utf8_lossy(&loc_ok.body));
    let loc_body = String::from_utf8_lossy(&loc_ok.body);
    assert!(loc_body.contains(r#""is_local":true"#), "{loc_body}");
    assert!(loc_body.contains(r#""tx_id":"tx-"#), "local controller radio must be Class A: {loc_body}");
    let wl_after = fs::read_to_string(sys.join("etc/config/wireless")).unwrap();
    assert!(wl_after.contains("option channel '44'"), "{wl_after}");
    assert!(wl_after.contains("option htmode 'EHT160'"), "{wl_after}");
    assert!(wl_after.contains("option txpower '20'"), "{wl_after}");

    let tx_id = extract_json_string(&loc_body, "tx_id").unwrap();
    crate::infra::tx::rollback_tx(Some(&sys), Some(&tx_id), None).unwrap();
    assert_eq!(fs::read_to_string(sys.join("etc/config/zmesh")).unwrap(), after_rem_ok);
    assert_eq!(fs::read_to_string(sys.join("etc/config/wireless")).unwrap(), orig_wireless);

    let rpcs = captured.lock().unwrap();
    assert!(rpcs.iter().any(|r| r.contains(r#""action":"radio_cfg""#) && r.contains(r#""replace":true"#)), "{rpcs:?}");

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn pr543_sync_single_node_and_node_action_radio_cfg_5gh_power_level() {
    let dir = tmp_dir("pr543_sync_act");
    let sys = dir.join("sysroot");
    let tx = dir.join("tx");
    fs::create_dir_all(sys.join("var/run/zmesh")).unwrap();
    fs::create_dir_all(&tx).unwrap();
    let board = BoardCapabilities::detect(Some(&sys));

    let sock_path = sys.join("var/run/zmesh/zmeshd.sock");
    let listener = UnixListener::bind(&sock_path).unwrap();
    let captured = Arc::new(Mutex::new(Vec::<String>::new()));
    let cap_c = Arc::clone(&captured);
    let srv = thread::spawn(move || {
        for _ in 0..2 {
            let (mut stream, _) = listener.accept().unwrap();
            let mut line = String::new();
            let mut r = BufReader::new(&stream);
            r.read_line(&mut line).unwrap();
            cap_c.lock().unwrap().push(line.clone());
            let resp = if line.contains("zmesh.sync") {
                "{\"jsonrpc\":\"2.0\",\"result\":{\"ok\":true,\"tx_id\":9,\"dispatched\":0,\"queued\":1,\"failed\":0,\"not_admitted\":0}}\n"
            } else {
                "{\"jsonrpc\":\"2.0\",\"result\":{\"ok\":true,\"al_mac\":\"aa:bb:cc:dd:ee:05\",\"action\":\"radio_cfg\",\"error\":\"\",\"queued\":true,\"online\":false}}\n"
            };
            stream.write_all(resp.as_bytes()).unwrap();
        }
    });

    // 1. Single-node sync with al_mac
    let sync_r = handle_wireless_mesh_post(
        &make_req(r#"{"action":"sync","al_mac":"aa:bb:cc:dd:ee:05"}"#),
        Some(&sys),
        &tx,
        &board,
        "sync-one",
    );
    assert_eq!(sync_r.status, 200, "{}", String::from_utf8_lossy(&sync_r.body));
    let sync_b = String::from_utf8_lossy(&sync_r.body);
    assert!(sync_b.contains(r#""queued":1"#), "{sync_b}");
    assert!(sync_b.contains(r#""failed":0"#), "{sync_b}");
    assert!(sync_b.contains(r#""not_admitted":0"#), "{sync_b}");

    // 2. Direct node_action radio_cfg with 5gh + channel:"auto" + power_level:"middle" + replace:true
    let act_r = handle_wireless_mesh_post(
        &make_req(r#"{"action":"node_action","al_mac":"aa:bb:cc:dd:ee:05","node_action":"radio_cfg","band":"5gh","channel":"auto","power_level":"middle","replace":true}"#),
        Some(&sys),
        &tx,
        &board,
        "act-5gh",
    );
    assert_eq!(act_r.status, 200, "{}", String::from_utf8_lossy(&act_r.body));
    let act_b = String::from_utf8_lossy(&act_r.body);
    assert!(act_b.contains(r#""queued":true"#), "{act_b}");
    assert!(act_b.contains(r#""online":false"#), "{act_b}");

    srv.join().unwrap();
    let rpcs = captured.lock().unwrap();
    assert_eq!(rpcs.len(), 2, "{rpcs:?}");
    assert!(rpcs[0].contains(r#""al_mac":"aa:bb:cc:dd:ee:05""#), "{:?}", rpcs[0]);
    assert!(rpcs[1].contains(r#""band":"5gh""#), "{:?}", rpcs[1]);
    assert!(rpcs[1].contains(r#""channel":"auto""#), "{:?}", rpcs[1]);
    assert!(rpcs[1].contains(r#""power_level":"middle""#), "{:?}", rpcs[1]);
    assert!(rpcs[1].contains(r#""replace":true"#), "{:?}", rpcs[1]);

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn defer_local_wifi_to_sync_helper_and_class_a_orig_json_rollback() {
    use super::actions::{
        should_defer_local_wifi_to_sync, should_defer_local_wifi_to_sync_at,
        snapshot_deferred_local_wifi_files, validate_zmesh_and_wireless_bundle,
        LOCAL_WIFI_ORIG_JSON_PATH,
    };
    use crate::infra::tx::{commit_timed_tx, rollback_tx, ReloadHook, TxBundle, TxFileChange};

    let dir = tmp_dir("defer_local_wifi_sync");
    let sys = dir.join("sysroot");
    let script = dir.join("sync-local-wifi");
    fs::create_dir_all(sys.join("etc/config")).unwrap();
    fs::create_dir_all(sys.join("etc/zmesh")).unwrap();
    fs::write(&script, "#!/usr/bin/env ucode\n").unwrap();

    // 1. Truth table for should_defer_local_wifi_to_sync(_at)
    assert!(should_defer_local_wifi_to_sync_at(
        true,
        &script,
        true,
        "controller",
        "FerroHome"
    ));
    assert!(should_defer_local_wifi_to_sync_at(
        true,
        &script,
        true,
        "auto",
        "FerroHome"
    ));
    assert!(!should_defer_local_wifi_to_sync_at(
        false,
        &script,
        true,
        "controller",
        "FerroHome"
    ));
    assert!(!should_defer_local_wifi_to_sync_at(
        true,
        &dir.join("missing-sync-script"),
        true,
        "controller",
        "FerroHome"
    ));
    assert!(!should_defer_local_wifi_to_sync_at(
        true,
        &script,
        false,
        "controller",
        "FerroHome"
    ));
    assert!(!should_defer_local_wifi_to_sync_at(
        true,
        &script,
        true,
        "agent",
        "FerroHome"
    ));
    for bad_ssid in ["", "   ", "ZMesh", "zmesh", "ZWRT", "zwrt"] {
        assert!(
            !should_defer_local_wifi_to_sync_at(true, &script, true, "controller", bad_ssid),
            "placeholder SSID {bad_ssid:?} must not defer"
        );
    }
    // Host-side default path check (live_host=false always false on non-live hosts)
    assert!(!should_defer_local_wifi_to_sync(
        false,
        true,
        "controller",
        "FerroHome"
    ));

    // 2. Class A deferred bundle snapshots /etc/config/wireless unchanged + existing local_wifi_orig.json;
    //    simulated sync-local-wifi writes are atomically rolled back to pre-tx baselines!
    let orig_zmesh = concat!(
        "config zmesh 'global'\n",
        "\toption enabled '1'\n",
        "\toption arch_mode 'zmesh_hybrid'\n",
        "\toption role 'controller'\n",
        "\toption ssid 'FerroHome'\n",
    );
    let new_zmesh = concat!(
        "config zmesh 'global'\n",
        "\toption enabled '1'\n",
        "\toption arch_mode 'zmesh_hybrid'\n",
        "\toption role 'controller'\n",
        "\toption ssid 'FerroHome'\n\n",
        "config node 'node_025a4d000001'\n",
        "\toption al_mac '02:5a:4d:00:00:01'\n",
        "\toption band_5g_channel '36'\n",
        "\toption band_5g_htmode 'HE160'\n",
    );
    let orig_wireless = concat!(
        "config wifi-device 'radio1'\n",
        "\toption band '5g'\n",
        "\toption channel '149'\n",
        "\toption htmode 'HE80'\n",
        "\toption disabled '0'\n",
    );
    let pre_orig_json = r#"{"version":2,"sections":{"radio0":{"orig":{"channel":"6"},"applied":{"channel":"1"}}}}"#;
    fs::write(sys.join("etc/config/zmesh"), orig_zmesh).unwrap();
    fs::write(sys.join("etc/config/wireless"), orig_wireless).unwrap();
    let orig_json_path = sys.join(LOCAL_WIFI_ORIG_JSON_PATH.trim_start_matches('/'));
    fs::write(&orig_json_path, pre_orig_json).unwrap();

    let bundle = snapshot_deferred_local_wifi_files(
        Some(&sys),
        TxBundle::new("wireless_core")
            .with_file(TxFileChange::uci(
                "zmesh",
                "/etc/config/zmesh",
                new_zmesh,
                0o600,
            ))
            .with_hook(ReloadHook::Zmesh)
            .with_hook(ReloadHook::Wireless)
            .with_min_confirm_ms(0),
    );
    let mut wireless_at_reload = String::new();
    let mut orig_json_at_reload = String::new();
    let tx_res = commit_timed_tx(
        Some(&sys),
        &bundle,
        validate_zmesh_and_wireless_bundle,
        || {
            // Before sync-local-wifi runs, wireless & local_wifi_orig.json MUST remain untouched!
            wireless_at_reload = fs::read_to_string(sys.join("etc/config/wireless")).unwrap();
            orig_json_at_reload = fs::read_to_string(&orig_json_path).unwrap();
            // Simulate sync-local-wifi applying the override and recording orig_state v2
            fs::write(
                sys.join("etc/config/wireless"),
                concat!(
                    "config wifi-device 'radio1'\n",
                    "\toption band '5g'\n",
                    "\toption channel '36'\n",
                    "\toption htmode 'HE160'\n",
                    "\toption disabled '0'\n",
                ),
            )
            .unwrap();
            fs::write(
                &orig_json_path,
                r#"{"version":2,"sections":{"radio0":{"orig":{"channel":"6"},"applied":{"channel":"1"}},"radio1":{"orig":{"channel":"149","htmode":"HE80"},"applied":{"channel":"36","htmode":"HE160"}}}}"#,
            )
            .unwrap();
            Ok(())
        },
    )
    .unwrap();
    assert_eq!(wireless_at_reload, orig_wireless);
    assert_eq!(orig_json_at_reload, pre_orig_json);

    rollback_tx(Some(&sys), Some(&tx_res.tx_id), None).unwrap();
    assert_eq!(fs::read_to_string(sys.join("etc/config/zmesh")).unwrap(), orig_zmesh);
    assert_eq!(fs::read_to_string(sys.join("etc/config/wireless")).unwrap(), orig_wireless);
    assert_eq!(fs::read_to_string(&orig_json_path).unwrap(), pre_orig_json);

    // 3. When local_wifi_orig.json did NOT exist pre-tx, rollback deletes the file created by sync-local-wifi!
    fs::remove_file(&orig_json_path).unwrap();
    let bundle2 = snapshot_deferred_local_wifi_files(
        Some(&sys),
        TxBundle::new("wireless_core")
            .with_file(TxFileChange::uci(
                "zmesh",
                "/etc/config/zmesh",
                new_zmesh,
                0o600,
            ))
            .with_hook(ReloadHook::Zmesh)
            .with_hook(ReloadHook::Wireless)
            .with_min_confirm_ms(0),
    );
    let tx_res2 = commit_timed_tx(
        Some(&sys),
        &bundle2,
        validate_zmesh_and_wireless_bundle,
        || {
            assert!(!orig_json_path.exists());
            fs::write(
                &orig_json_path,
                r#"{"version":2,"sections":{"radio1":{"orig":{"channel":"149"},"applied":{"channel":"36"}}}}"#,
            )
            .unwrap();
            Ok(())
        },
    )
    .unwrap();
    assert!(orig_json_path.exists());
    rollback_tx(Some(&sys), Some(&tx_res2.tx_id), None).unwrap();
    assert!(
        !orig_json_path.exists(),
        "rollback must delete newly created local_wifi_orig.json"
    );
    assert_eq!(fs::read_to_string(sys.join("etc/config/wireless")).unwrap(), orig_wireless);

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn set_node_radio_local_fallback_replace_true_resets_omitted_fields_and_respects_mlo_and_global_off() {
    let dir = tmp_dir("local_radio_replace_reset");
    let sys = dir.join("sysroot");
    let tx = dir.join("tx");
    fs::create_dir_all(sys.join("etc/config")).unwrap();
    fs::create_dir_all(sys.join("var/run/zmesh")).unwrap();
    fs::create_dir_all(&tx).unwrap();
    let board = BoardCapabilities::detect(Some(&sys));

    let zmesh_with_ov = concat!(
        "config zmesh 'global'\n",
        "\toption enabled '1'\n",
        "\toption arch_mode 'zmesh_hybrid'\n",
        "\toption role 'controller'\n",
        "\toption ssid 'FerroHome'\n\n",
        "config node 'node_025a4d000001'\n",
        "\toption al_mac '02:5a:4d:00:00:01'\n",
        "\toption band_5g_channel '36'\n",
        "\toption band_5g_htmode 'HE160'\n",
        "\toption band_5g_txpower '15'\n",
        "\toption band_5g_disabled '1'\n",
    );
    let wireless_stuck = concat!(
        "config wifi-device 'radio0'\n",
        "\toption band '2g'\n",
        "\toption channel '6'\n",
        "\toption htmode 'HE40'\n",
        "\toption disabled '0'\n\n",
        "config wifi-device 'radio1'\n",
        "\toption band '5g'\n",
        "\toption channel '36'\n",
        "\toption htmode 'HE160'\n",
        "\toption txpower '15'\n",
        "\toption disabled '1'\n",
    );
    fs::write(sys.join("etc/config/zmesh"), zmesh_with_ov).unwrap();
    fs::write(sys.join("etc/config/wireless"), wireless_stuck).unwrap();

    // 1. Offline fallback replace:true with all fields omitted resets radio1 cleanly
    let r1 = handle_wireless_mesh_post(
        &make_req(r#"{"action":"set_node_radio","al_mac":"02:5a:4d:00:00:01","is_local":true,"band":"5g","replace":true}"#),
        Some(&sys),
        &tx,
        &board,
        "rep-1",
    );
    assert_eq!(r1.status, 200, "{}", String::from_utf8_lossy(&r1.body));
    let zm1 = fs::read_to_string(sys.join("etc/config/zmesh")).unwrap();
    assert!(!zm1.contains("band_5g_"), "node overrides must be cleared: {zm1}");
    let wl1 = fs::read_to_string(sys.join("etc/config/wireless")).unwrap();
    let r1_sec = wl1.split("config wifi-device 'radio1'").nth(1).unwrap();
    assert!(r1_sec.contains("option channel 'auto'"), "{r1_sec}");
    assert!(!r1_sec.contains("option htmode"), "htmode must be deleted: {r1_sec}");
    assert!(!r1_sec.contains("option txpower"), "txpower must be deleted: {r1_sec}");
    assert!(r1_sec.contains("option disabled '0'"), "{r1_sec}");
    let tx1 = extract_json_string(&String::from_utf8_lossy(&r1.body), "tx_id").unwrap();
    crate::infra::tx::confirm_tx(Some(&sys), Some(&tx1), None).unwrap();

    // 2. When band_5g_disabled='1' globally, replace:true without disabled must NOT re-enable radio1
    let zmesh_global_5g_off = concat!(
        "config zmesh 'global'\n",
        "\toption enabled '1'\n",
        "\toption arch_mode 'zmesh_hybrid'\n",
        "\toption role 'controller'\n",
        "\toption ssid 'FerroHome'\n",
        "\toption band_5g_disabled '1'\n",
    );
    fs::write(sys.join("etc/config/zmesh"), zmesh_global_5g_off).unwrap();
    fs::write(sys.join("etc/config/wireless"), wireless_stuck).unwrap();
    let r2 = handle_wireless_mesh_post(
        &make_req(r#"{"action":"set_node_radio","al_mac":"02:5a:4d:00:00:01","is_local":true,"band":"5g","replace":true}"#),
        Some(&sys),
        &tx,
        &board,
        "rep-2",
    );
    assert_eq!(r2.status, 200, "{}", String::from_utf8_lossy(&r2.body));
    let wl2 = fs::read_to_string(sys.join("etc/config/wireless")).unwrap();
    let r2_sec = wl2.split("config wifi-device 'radio1'").nth(1).unwrap();
    assert!(r2_sec.contains("option channel 'auto'"), "{r2_sec}");
    assert!(!r2_sec.contains("option htmode"), "{r2_sec}");
    assert!(!r2_sec.contains("option txpower"), "{r2_sec}");
    assert!(
        r2_sec.contains("option disabled '1'"),
        "globally disabled 5g band must stay disabled=1: {r2_sec}"
    );
    let tx2 = extract_json_string(&String::from_utf8_lossy(&r2.body), "tx_id").unwrap();
    crate::infra::tx::confirm_tx(Some(&sys), Some(&tx2), None).unwrap();

    // 3. When active Wi-Fi 7 MLO owns radio1, replace:true must NOT force channel='auto'
    //    or delete EHT htmode (so validate_wireless_uci passes), while still deleting txpower!
    let wireless_mlo = concat!(
        "config wifi-device 'radio0'\n",
        "\toption band '2g'\n",
        "\toption channel '6'\n",
        "\toption htmode 'EHT40'\n",
        "\toption disabled '0'\n\n",
        "config wifi-device 'radio1'\n",
        "\toption band '5g'\n",
        "\toption channel '36'\n",
        "\toption htmode 'EHT160'\n",
        "\toption txpower '15'\n",
        "\toption disabled '0'\n\n",
        "config wifi-iface 'zte_wifi7_mlo'\n",
        "\toption zte_owner 'zte-wifi7-v2'\n",
        "\toption ifname 'zte-mld0'\n",
        "\toption mode 'ap'\n",
        "\toption mlo '1'\n",
        "\toption disabled '0'\n",
        "\tlist device 'radio0'\n",
        "\tlist device 'radio1'\n",
    );
    fs::write(sys.join("etc/config/zmesh"), zmesh_with_ov).unwrap();
    fs::write(sys.join("etc/config/wireless"), wireless_mlo).unwrap();
    let r3 = handle_wireless_mesh_post(
        &make_req(r#"{"action":"set_node_radio","al_mac":"02:5a:4d:00:00:01","is_local":true,"band":"5g","replace":true}"#),
        Some(&sys),
        &tx,
        &board,
        "rep-3",
    );
    assert_eq!(r3.status, 200, "{}", String::from_utf8_lossy(&r3.body));
    let wl3 = fs::read_to_string(sys.join("etc/config/wireless")).unwrap();
    let r3_sec = wl3
        .split("config wifi-device 'radio1'")
        .nth(1)
        .unwrap()
        .split("config wifi-iface")
        .next()
        .unwrap();
    assert!(r3_sec.contains("option channel '36'"), "MLO must not reset channel to auto: {r3_sec}");
    assert!(r3_sec.contains("option htmode 'EHT160'"), "MLO must preserve EHT htmode: {r3_sec}");
    assert!(!r3_sec.contains("option txpower"), "txpower must still be deleted: {r3_sec}");
    assert!(r3_sec.contains("option disabled '0'"), "{r3_sec}");

    let _ = fs::remove_dir_all(&dir);
}
