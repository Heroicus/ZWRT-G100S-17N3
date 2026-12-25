// SPDX-License-Identifier: GPL-2.0-only
//! Comprehensive unit & offline fixture tests for `zte-iptv`
//! (omcproxy IGMPv2/v3 & RFC 3810 MLDv2, msd HTTP/RTP/FCC/RTSP/RingBuffer,
//! and ctl Option60/MD5/ports/CIDR/JSON/flock).

use std::fs;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::sync::Mutex;

use crate::ctl::domain::{
    ascii_to_hex, build_option60_payload_hex, derive_iptv_pppoe_mac_from, format_dns_csv,
    ipcalc_v4, is_candidate_lan_port, is_valid_json_object, md5_hex, merge_port_specs,
    normalize_hex_str, order_lan_ports, parse_msd_port, parse_table_id, parse_ubus_wan_status,
    plan_lan_port_partition, resolve_bridge_port_specs, resolve_clientid_hex, sanitize_reqopts,
    validate_macaddr, validate_unicast_mac, validate_vlan_id, Opt60Config, PortPlanOutcome,
};
use crate::ctl::status::build_status_json;
use crate::ctl::sys_ops::{FlockGuard, LOCK_FILE};
use crate::ctl::{
    format_apply_json, format_error_json, format_preview_opt60_json, format_restored_json,
    parse_ctl_command, CtlCommand,
};
use crate::msd::proto::{
    encode_fcc_request, encode_fcc_term, ep_make_token, ep_token_gen, ep_token_kind, ep_token_slot,
    extract_query_param, extract_sdp_control_uri, parse_fcc_rtcp, parse_http_request,
    parse_ip_port, parse_msd_args, parse_port_strict, parse_rtsp_response, parse_rtsp_url,
    round_pow2, strip_rtp_payload, EpKind, FccRtcpMsg, HttpParsedRoute, RingBuffer,
};
use crate::net_ffi::{
    cmsg_len, cmsg_space, group_req, if_set, ifaddrs, ifreq, in6_pktinfo, in_pktinfo, itimerspec,
    mf6cctl, mfcctl, mif6ctl, mmsghdr, sioc_sg_req, sockaddr_storage, vifctl,
};
use crate::omcproxy::proto::{
    encode_igmp_query, encode_mldv2_query, encode_qqic, inet_cksum_be, is_proxyable_v4_group,
    is_proxyable_v6_group, parse_igmp_packet, parse_mld_packet, parse_omc_args, parse_v6_scope,
    IgmpAction, IgmpPacketEvent, MldAction, MldPacketEvent, OmcCliError, IPV4_ROUTER_ALERT_OPT,
    IPV6_HBH_ROUTER_ALERT_MLD,
};

static ENV_LOCK: Mutex<()> = Mutex::new(());

/* ==================== 1. Linux ABI Layout Tests ==================== */

#[test]
fn test_linux_mroute_abi_sizes() {
    assert_eq!(std::mem::size_of::<vifctl>(), 16);
    assert_eq!(std::mem::size_of::<mfcctl>(), 60);
    assert_eq!(std::mem::size_of::<sioc_sg_req>(), 32);
    assert_eq!(std::mem::size_of::<mif6ctl>(), 12);
    assert_eq!(std::mem::size_of::<if_set>(), 32);
    assert_eq!(std::mem::size_of::<mf6cctl>(), 92);
    assert_eq!(std::mem::size_of::<sockaddr_storage>(), 128);
    assert_eq!(std::mem::size_of::<group_req>(), 136);
    assert_eq!(std::mem::size_of::<in_pktinfo>(), 12);
    assert_eq!(std::mem::size_of::<in6_pktinfo>(), 20);
    assert_eq!(std::mem::size_of::<ifreq>(), 40);
    assert_eq!(std::mem::size_of::<mmsghdr>(), 64);
    assert_eq!(std::mem::size_of::<itimerspec>(), 32);
    assert_eq!(std::mem::size_of::<ifaddrs>(), 56);
    assert_eq!(cmsg_len(std::mem::size_of::<in6_pktinfo>()), 36);
    assert_eq!(cmsg_space(std::mem::size_of::<in6_pktinfo>()), 40);
}

/* ==================== 2. omcproxy IGMPv2/v3 & RFC 3810 MLDv2 Tests ==================== */

#[test]
fn test_omcproxy_igmp_query_encoding_and_checksum() {
    // IGMPv2 General Query (8 bytes)
    let (pkt2, len2) = encode_igmp_query(Ipv4Addr::UNSPECIFIED, 100, true, 2, 60);
    assert_eq!(len2, 8);
    assert_eq!(pkt2[0], 0x11);
    assert_eq!(pkt2[1], 100);
    assert_eq!(&pkt2[4..8], &[0, 0, 0, 0]);
    // Recomputing Internet checksum over valid packet yields 0x0000
    assert_eq!(inet_cksum_be(&pkt2[..len2]), [0x00, 0x00]);

    // IGMPv3 General Query (12 bytes)
    let (pkt3, len3) = encode_igmp_query(Ipv4Addr::UNSPECIFIED, 100, false, 2, 60);
    assert_eq!(len3, 12);
    assert_eq!(pkt3[0], 0x11);
    assert_eq!(pkt3[1], 100);
    assert_eq!(pkt3[8], 2);  // QRV
    assert_eq!(pkt3[9], 60); // QQIC
    assert_eq!(pkt3[10], 0);
    assert_eq!(pkt3[11], 0);
    assert_eq!(inet_cksum_be(&pkt3[..len3]), [0x00, 0x00]);

    // IGMPv3 Group-Specific Query with high query_interval clamped to 125
    let grp = Ipv4Addr::new(239, 3, 1, 1);
    let (pkt_gs, len_gs) = encode_igmp_query(grp, 10, false, 9, 300);
    assert_eq!(len_gs, 12);
    assert_eq!(&pkt_gs[4..8], &[239, 3, 1, 1]);
    assert_eq!(pkt_gs[8], 7);   // clamped QRV
    assert_eq!(pkt_gs[9], 125); // clamped QQIC
    assert_eq!(inet_cksum_be(&pkt_gs[..len_gs]), [0x00, 0x00]);

    // IPv4 Router Alert option bytes (RFC 2113)
    assert_eq!(IPV4_ROUTER_ALERT_OPT, [0x94, 0x04, 0x00, 0x00]);
}

#[test]
fn test_omcproxy_mldv2_rfc3810_query_and_router_alert() {
    // RFC 3810 §6.2 Hop-by-Hop Router Alert option (MLD=0)
    assert_eq!(IPV6_HBH_ROUTER_ALERT_MLD, [0, 0, 5, 2, 0, 0, 1, 0]);

    // RFC 3810 MLDv2 General Query (28 bytes)
    let pkt = encode_mldv2_query(Ipv6Addr::UNSPECIFIED, 10000, 2, 60);
    assert_eq!(pkt.len(), 28);
    assert_eq!(pkt[0], 130); // MLD_LISTENER_QUERY
    assert_eq!(pkt[1], 0);
    assert_eq!(u16::from_be_bytes([pkt[4], pkt[5]]), 10000);
    assert_eq!(&pkt[8..24], &[0u8; 16]);
    assert_eq!(pkt[24], 2);  // QRV
    assert_eq!(pkt[25], 60); // QQIC
    assert_eq!(&pkt[26..28], &[0, 0]);

    // Max resp code clamp >= 32768 -> 32767
    let grp = "ff0e::1:2:3".parse::<Ipv6Addr>().unwrap();
    let pkt_gs = encode_mldv2_query(grp, 50000, 0, 256);
    assert_eq!(u16::from_be_bytes([pkt_gs[4], pkt_gs[5]]), 32767);
    assert_eq!(&pkt_gs[8..24], &grp.octets());
    assert_eq!(pkt_gs[24], 2); // robustness < 1 defaults to 2
    // QQIC for 256: val=256>>3=32 -> exp=1, val=16 -> 0x80 | 0x10 | 0x00 = 0x90
    assert_eq!(pkt_gs[25], 0x90);
    assert_eq!(encode_qqic(0), 1);
    assert_eq!(encode_qqic(127), 127);
    assert_eq!(encode_qqic(128), 0x80);
    assert_eq!(encode_qqic(40000), 0xff);
}

#[test]
fn test_omcproxy_igmp_and_mld_packet_parsing() {
    // 1. IGMPv2 Membership Report inside 24-byte IPv4 header (with 4B Router Alert option, IHL=6)
    let mut ip_v2 = vec![0u8; 24 + 8];
    ip_v2[0] = 0x46; // v4, IHL=6 (24B)
    ip_v2[9] = 2;    // IPPROTO_IGMP
    ip_v2[24] = 0x16; // IGMPv2 Report
    ip_v2[28..32].copy_from_slice(&[239, 3, 1, 10]);
    assert_eq!(
        parse_igmp_packet(&ip_v2),
        Some(IgmpPacketEvent::Membership(vec![IgmpAction::Join(
            Ipv4Addr::new(239, 3, 1, 10)
        )]))
    );

    // 2. IGMPv3 Report with 3 records: TO_EX (join), TO_IN({}) (leave), BLOCK_OLD_SOURCES (ignored)
    let mut ip_v3 = vec![0u8; 20 + 8 + 8 + 8 + 12];
    ip_v3[0] = 0x45;
    ip_v3[9] = 2;
    let igmp = &mut ip_v3[20..];
    igmp[0] = 0x22; // IGMPv3 Report
    igmp[6..8].copy_from_slice(&3u16.to_be_bytes());
    // Record 1: CHANGE_TO_EXCLUDE (4), aux=0, nsrc=0, grp=239.3.1.1
    igmp[8] = 4;
    igmp[12..16].copy_from_slice(&[239, 3, 1, 1]);
    // Record 2: CHANGE_TO_INCLUDE (3), aux=0, nsrc=0, grp=239.3.1.2 (leave!)
    igmp[16] = 3;
    igmp[20..24].copy_from_slice(&[239, 3, 1, 2]);
    // Record 3: BLOCK_OLD_SOURCES (6), aux=0, nsrc=1, grp=239.3.1.3 + 1 src (ignored)
    igmp[24] = 6;
    igmp[26..28].copy_from_slice(&1u16.to_be_bytes());
    igmp[28..32].copy_from_slice(&[239, 3, 1, 3]);
    igmp[32..36].copy_from_slice(&[10, 0, 0, 1]);

    assert_eq!(
        parse_igmp_packet(&ip_v3),
        Some(IgmpPacketEvent::Membership(vec![
            IgmpAction::Join(Ipv4Addr::new(239, 3, 1, 1)),
            IgmpAction::Leave(Ipv4Addr::new(239, 3, 1, 2)),
        ]))
    );

    // 3. Kernel ipmr IGMPMSG_NOCACHE upcall (proto == 0)
    let mut nocache4 = [0u8; 20];
    nocache4[8] = 1; // IGMPMSG_NOCACHE
    nocache4[9] = 0; // im_mbz (proto == 0)
    nocache4[10] = 0; // vif 0
    nocache4[12..16].copy_from_slice(&[10, 10, 1, 2]);
    nocache4[16..20].copy_from_slice(&[239, 3, 1, 1]);
    assert_eq!(
        parse_igmp_packet(&nocache4),
        Some(IgmpPacketEvent::KernelNocache {
            vif: 0,
            src: Ipv4Addr::new(10, 10, 1, 2),
            dst: Ipv4Addr::new(239, 3, 1, 1),
        })
    );

    // 4. MLDv2 Report (RFC 3810) with 2 records: TO_EX (join) + TO_IN({}) (leave)
    let g1: Ipv6Addr = "ff0e::101".parse().unwrap();
    let g2: Ipv6Addr = "ff0e::102".parse().unwrap();
    let mut mld2 = vec![0u8; 8 + 20 + 20];
    mld2[0] = 143; // MLD2_LISTENER_REPORT
    mld2[6..8].copy_from_slice(&2u16.to_be_bytes());
    mld2[8] = 4; // TO_EX
    mld2[12..28].copy_from_slice(&g1.octets());
    mld2[28] = 3; // TO_IN, nsrc=0
    mld2[32..48].copy_from_slice(&g2.octets());
    assert_eq!(
        parse_mld_packet(&mld2),
        Some(MldPacketEvent::Membership(vec![
            MldAction::Join(g1),
            MldAction::Leave(g2),
        ]))
    );

    // 5. Kernel mrt6msg MRT6MSG_NOCACHE upcall
    let src6: Ipv6Addr = "2001:db8::1".parse().unwrap();
    let mut mrt6 = [0u8; 40];
    mrt6[0] = 0;
    mrt6[1] = 1; // MRT6MSG_NOCACHE
    mrt6[2..4].copy_from_slice(&0u16.to_ne_bytes());
    mrt6[8..24].copy_from_slice(&src6.octets());
    mrt6[24..40].copy_from_slice(&g1.octets());
    assert_eq!(
        parse_mld_packet(&mrt6),
        Some(MldPacketEvent::KernelNocache {
            mif: 0,
            src: src6,
            dst: g1,
        })
    );
}

#[test]
fn test_omcproxy_group_filters_and_cli() {
    assert!(!is_proxyable_v4_group(Ipv4Addr::new(192, 168, 1, 1)));
    assert!(!is_proxyable_v4_group(Ipv4Addr::new(224, 0, 0, 1)));
    assert!(!is_proxyable_v4_group(Ipv4Addr::new(224, 0, 0, 22)));
    assert!(!is_proxyable_v4_group(Ipv4Addr::new(239, 255, 255, 250))); // SSDP
    assert!(is_proxyable_v4_group(Ipv4Addr::new(239, 3, 1, 1)));

    assert!(!is_proxyable_v6_group("ff0e::1".parse().unwrap(), 0));
    assert!(!is_proxyable_v6_group("ff02::1".parse().unwrap(), 0x05));
    assert!(!is_proxyable_v6_group("ff05::c".parse().unwrap(), 0x05)); // SSDP v6
    assert!(is_proxyable_v6_group("ff05::100".parse().unwrap(), 0x05));
    assert!(is_proxyable_v6_group("ff0e::100".parse().unwrap(), 0x0e));

    assert_eq!(parse_v6_scope("none"), 0);
    assert_eq!(parse_v6_scope("site"), 0x05);
    assert_eq!(parse_v6_scope("organization"), 0x08);
    assert_eq!(parse_v6_scope("global"), 0x0e);

    let args: Vec<String> = ["-u", "pon.45", "-d", "br-lan", "-d", "br-iptv", "-L2", "-q", "5", "-r", "9", "-6", "site"]
        .iter()
        .map(|s| s.to_string())
        .collect();
    let cfg = parse_omc_args(&args).unwrap();
    assert_eq!(cfg.up_name, "pon.45");
    assert_eq!(cfg.down_names, vec!["br-lan", "br-iptv"]);
    assert!(cfg.quickleave);
    assert!(cfg.force_igmpv2);
    assert_eq!(cfg.query_interval, 10); // clamped from 5
    assert_eq!(cfg.robustness, 7);      // clamped from 9
    assert_eq!(cfg.ipv6_min_scope, 0x05);

    assert_eq!(
        parse_omc_args(&["-u".to_string(), "pon.45".to_string()]).unwrap_err(),
        OmcCliError::MissingInterfaces
    );
    assert_eq!(
        parse_omc_args(&["-h".to_string()]).unwrap_err(),
        OmcCliError::Usage
    );
}

/* ==================== 3. msd RingBuffer, RTP, FCC, HTTP & RTSP Tests ==================== */

#[test]
fn test_msd_ring_buffer_bounded_wraparound_and_ts_align() {
    assert_eq!(round_pow2(1000), 65536);
    assert_eq!(round_pow2(2048 * 1024), 2048 * 1024);
    assert_eq!(round_pow2(3000 * 1024), 4096 * 1024);

    let mut ring = RingBuffer::new(65536);
    assert_eq!(ring.len(), 65536);

    // Advance near the end of ring so TS packets wrap across boundary
    let filler = vec![0xaa; 65500];
    ring.write_bytes(&filler);
    assert_eq!(ring.write_pos, 65500);

    // Write 17 garbage bytes + 2 MPEG-TS 188-byte packets starting with 0x47
    let mut stream = vec![0x11; 17];
    let mut ts1 = vec![0x22; 188];
    ts1[0] = 0x47;
    let mut ts2 = vec![0x33; 188];
    ts2[0] = 0x47;
    stream.extend_from_slice(&ts1);
    stream.extend_from_slice(&ts2);
    ring.write_bytes(&stream);
    assert_eq!(ring.len(), 65536); // Strictly bounded! Never grows!

    let mut rpos = 65500u64;
    ring.align_precache_ts(&mut rpos);
    assert_eq!(rpos, 65500 + 17);

    let (s1, s2) = ring.readable_slices(rpos, 376);
    assert_eq!(s1.len() + s2.len(), 376);
    let mut combined = Vec::new();
    combined.extend_from_slice(s1);
    combined.extend_from_slice(s2);
    assert_eq!(combined[0], 0x47);
    assert_eq!(combined[188], 0x47);

    // Oversized write (> ring_size) keeps trailing ring_size bytes without reallocating
    let huge = vec![0x5a; 100_000];
    ring.write_bytes(&huge);
    assert_eq!(ring.len(), 65536);
}

#[test]
fn test_msd_rtp_header_depacketizer() {
    // 1. Raw MPEG-TS (7 * 188 = 1316 bytes) -> header_len = 0, seq = None
    let mut ts = vec![0u8; 7 * 188];
    for i in 0..7 {
        ts[i * 188] = 0x47;
    }
    let r_ts = strip_rtp_payload(&ts);
    assert_eq!(r_ts.header_len, 0);
    assert_eq!(r_ts.seq, None);

    // 2. Standard 12-byte RTP v2 wrapping 188-byte TS payload
    let mut rtp = vec![0u8; 12 + 188];
    rtp[0] = 0x80; // V=2
    rtp[1] = 33;   // PT=MP2T
    rtp[2..4].copy_from_slice(&0x1234u16.to_be_bytes());
    rtp[12] = 0x47;
    let r_std = strip_rtp_payload(&rtp);
    assert_eq!(r_std.header_len, 12);
    assert_eq!(r_std.seq, Some(0x1234));

    // 3. RTP v2 with 2 CSRCs (8B) + 1-word extension (8B) + valid padding
    let mut rtp_ext = vec![0u8; 12 + 8 + 8 + 188 + 4];
    rtp_ext[0] = 0x80 | 0x20 | 0x10 | 0x02; // V=2, P=1, X=1, CC=2
    rtp_ext[2..4].copy_from_slice(&42u16.to_be_bytes());
    rtp_ext[20 + 2..20 + 4].copy_from_slice(&1u16.to_be_bytes()); // ext_words = 1 (4B payload)
    let end = rtp_ext.len() - 1;
    rtp_ext[end] = 4; // pad_len = 4
    let r_ext = strip_rtp_payload(&rtp_ext);
    assert_eq!(r_ext.header_len, 28);
    assert_eq!(r_ext.seq, Some(42));

    // 4. Malformed RTP (pad_len == 0 when P bit set) -> dropped (header_len == len)
    rtp_ext[end] = 0;
    let r_bad = strip_rtp_payload(&rtp_ext);
    assert_eq!(r_bad.header_len, rtp_ext.len());
    assert_eq!(r_bad.seq, None);
}

#[test]
fn test_msd_fcc_rtcp_and_http_rtsp_parsing() {
    let mcast = Ipv4Addr::new(239, 3, 1, 1);
    let req_pkt = encode_fcc_request(mcast, 8000, 32100);
    assert_eq!(req_pkt[0], 0x82);
    assert_eq!(req_pkt[1], 205);
    assert_eq!(req_pkt[3], 9);
    assert_eq!(&req_pkt[8..12], &[239, 3, 1, 1]);
    assert_eq!(u16::from_be_bytes([req_pkt[16], req_pkt[17]]), 32100);
    assert_eq!(u16::from_be_bytes([req_pkt[18], req_pkt[19]]), 8000);

    let term_pkt = encode_fcc_term(mcast, true, 0xabcd);
    assert_eq!(term_pkt[0], 0x85);
    assert_eq!(term_pkt[12], 0);
    assert_eq!(u16::from_be_bytes([term_pkt[14], term_pkt[15]]), 0xabcd);

    // 36-byte FMT=3 response (action=2 accept unicast burst)
    let mut r36 = [0u8; 36];
    r36[0] = 0x83;
    r36[1] = 205;
    r36[12] = 0; // result OK
    r36[13] = 2; // action accept
    r36[14..16].copy_from_slice(&8027u16.to_be_bytes());
    r36[16..18].copy_from_slice(&18000u16.to_be_bytes());
    r36[20..24].copy_from_slice(&[10, 255, 1, 10]);
    r36[24..28].copy_from_slice(&30u32.to_be_bytes());
    assert_eq!(
        parse_fcc_rtcp(&r36),
        Some(FccRtcpMsg::Response36 {
            result: 0,
            action: 2,
            sig_port: 8027,
            media_port: 18000,
            server_ip: Ipv4Addr::new(10, 255, 1, 10),
            valid_time: 30,
            speed: 0,
            speed_after_sync: 0,
        })
    );

    // FMT=4 Sync Notify
    let mut r4 = [0u8; 12];
    r4[0] = 0x84;
    r4[1] = 205;
    assert_eq!(parse_fcc_rtcp(&r4), Some(FccRtcpMsg::SyncNotify));

    // HTTP parsing & routing
    assert_eq!(parse_port_strict("4022"), Some(4022));
    assert_eq!(parse_port_strict("0"), None);
    assert_eq!(parse_port_strict("70000"), None);
    assert_eq!(
        parse_ip_port("@239.3.1.1:8000"),
        Some((Ipv4Addr::new(239, 3, 1, 1), 8000))
    );
    assert_eq!(extract_query_param("fcc=10.1.1.1:8027&token=abc", "token"), Some("abc"));

    let route1 = parse_http_request(
        "GET /rtp/239.3.1.1:8000?fcc=10.1.1.1:8027&r2h-token=sec HTTP/1.1\r\n\r\n",
        "sec",
        None,
        true,
    )
    .unwrap();
    assert_eq!(
        route1,
        HttpParsedRoute::Multicast {
            mcast_addr: Ipv4Addr::new(239, 3, 1, 1),
            mcast_port: 8000,
            fcc_addr: Some(Ipv4Addr::new(10, 1, 1, 1)),
            fcc_port: 8027,
            explicit_fcc_route: false,
            is_head: false,
        }
    );

    // Token mismatch -> 403
    let err403 = parse_http_request("GET /status.json HTTP/1.1\r\n\r\n", "sec", None, true).unwrap_err();
    assert_eq!(err403.code, 403);

    // Non-multicast IP -> 400
    let err400 = parse_http_request("GET /udp/192.168.1.1:8000 HTTP/1.1\r\n\r\n", "", None, true).unwrap_err();
    assert_eq!(err400.code, 400);

    // /fcc/<srv>/<mcast> route
    let route_fcc = parse_http_request(
        "GET /fcc/10.2.2.2:8027/239.4.5.6:9000 HTTP/1.1\r\n\r\n",
        "",
        None,
        true,
    )
    .unwrap();
    assert_eq!(
        route_fcc,
        HttpParsedRoute::Multicast {
            mcast_addr: Ipv4Addr::new(239, 4, 5, 6),
            mcast_port: 9000,
            fcc_addr: Some(Ipv4Addr::new(10, 2, 2, 2)),
            fcc_port: 8027,
            explicit_fcc_route: true,
            is_head: false,
        }
    );

    // RTSP URL, response, SDP a=control
    let rtsp_u = parse_rtsp_url("10.10.20.30/PLTV/88888888/224/3221225/10000100000000060000000000000001.smil?playseek=20260101").unwrap();
    assert_eq!(rtsp_u.host, "10.10.20.30");
    assert_eq!(rtsp_u.port, 554);
    assert!(rtsp_u.uri.starts_with("rtsp://10.10.20.30:554/PLTV/"));

    let raw_resp = b"RTSP/1.0 200 OK\r\nCSeq: 2\r\nSession: 12345678;timeout=60\r\nContent-Length: 24\r\n\r\nv=0\r\na=control:trackID=1";
    let parsed_r = parse_rtsp_response(raw_resp).unwrap();
    assert_eq!(parsed_r.status_code, 200);
    assert_eq!(parsed_r.session_id.as_deref(), Some("12345678"));
    let sdp = std::str::from_utf8(&raw_resp[parsed_r.header_len..parsed_r.total_len]).unwrap();
    assert_eq!(
        extract_sdp_control_uri(sdp, "rtsp://10.10.20.30:554/live?x=1").as_deref(),
        Some("rtsp://10.10.20.30:554/live/trackID=1")
    );

    // Epoll generation token round-trip
    let tok = ep_make_token(EpKind::HubFccRtp, 42, 0x123456789a);
    assert_eq!(ep_token_kind(tok), Some(EpKind::HubFccRtp));
    assert_eq!(ep_token_slot(tok), 42);
    assert_eq!(ep_token_gen(tok), 0x123456789a);

    // MSD CLI flags
    let msd_args: Vec<String> = ["-b", "192.168.1.1", "-p", "4022", "-m", "pon.45", "-g", "pon.43", "-R", "3000", "-P", "9999", "-D", "-N"]
        .iter()
        .map(|s| s.to_string())
        .collect();
    let mcfg = parse_msd_args(&msd_args).unwrap();
    assert_eq!(mcfg.bind_ip, "192.168.1.1");
    assert_eq!(mcfg.mcast_ifname, "pon.45");
    assert_eq!(mcfg.igmp_ifname, "pon.43");
    assert_eq!(mcfg.ring_bytes, 4096 * 1024);     // rounded up to pow2
    assert_eq!(mcfg.precache_bytes, 2048 * 1024); // capped at ring_bytes / 2
    assert!(mcfg.drop_slow);
    assert!(!mcfg.enable_fcc);
}

/* ==================== 4. zte-iptv-ctl Domain, MD5, Option60 & JSON Tests ==================== */

#[test]
fn test_ctl_rfc1321_md5_vectors() {
    assert_eq!(md5_hex(b""), "d41d8cd98f00b204e9800998ecf8427e");
    assert_eq!(md5_hex(b"a"), "0cc175b9c0f1b6a831c399e269772661");
    assert_eq!(md5_hex(b"abc"), "900150983cd24fb0d6963f7d28e17f72");
    assert_eq!(md5_hex(b"message digest"), "f96b697d7cb7938d525a2f31aaf161d0");
    assert_eq!(
        md5_hex(b"abcdefghijklmnopqrstuvwxyz"),
        "c3fcd3d76192e4007dfb496cca67e13b"
    );
}

#[test]
fn test_ctl_opt60_and_hex_normalization() {
    assert_eq!(ascii_to_hex("CTCIPTV"), "43544349505456");
    assert_eq!(
        normalize_hex_str("  0x3c:43:54:43-49 50:54:56  ").as_deref(),
        Some("43544349505456")
    );
    assert_eq!(normalize_hex_str("60:AABBCC").as_deref(), Some("aabbcc"));
    assert_eq!(normalize_hex_str("0x123"), None); // odd length rejected
    assert_eq!(normalize_hex_str("0xzzzz"), None);

    // TLV MD5 mode
    let cfg_tlv = Opt60Config {
        auth_type: "auth".to_string(),
        auth_algo: "tlv_md5".to_string(),
        auth_vendor: "CTC".to_string(),
        auth_user: "u1".to_string(),
        auth_pass: "p1".to_string(),
        ..Default::default()
    };
    let expected_md5 = md5_hex(b"u1p1");
    assert_eq!(
        build_option60_payload_hex(&cfg_tlv).unwrap(),
        Some(format!("435443010275310210{expected_md5}"))
    );

    // Template mode with {mac_raw} and {ts}
    let cfg_tpl = Opt60Config {
        auth_type: "auth".to_string(),
        auth_algo: "plain".to_string(),
        auth_vendor: "CTCIPTV".to_string(),
        auth_user: "user".to_string(),
        auth_pass: "pass".to_string(),
        auth_template: "{vendor}|{user}|{mac_raw}|{ts}".to_string(),
        eff_mac_upper: "AA:BB:CC:DD:EE:FF".to_string(),
        timestamp_sec: 1700000000,
        ..Default::default()
    };
    assert_eq!(
        build_option60_payload_hex(&cfg_tpl).unwrap(),
        Some(ascii_to_hex("CTCIPTV|user|aabbccddeeff|1700000000"))
    );

    assert_eq!(
        resolve_clientid_hex("", true, "AA:BB:CC:DD:EE:FF").as_deref(),
        Some("01aabbccddeeff")
    );
    assert_eq!(sanitize_reqopts("1, 3, 6, foo, 121"), "1 3 6 121");
    assert_eq!(format_dns_csv("202.96.128.86, 202.96.128.166"), "202.96.128.86,202.96.128.166");
}

#[test]
fn test_ctl_ports_validation_and_ipcalc() {
    assert!(is_candidate_lan_port("lan1"));
    assert!(is_candidate_lan_port("eth1"));
    assert!(!is_candidate_lan_port("br-lan"));
    assert!(!is_candidate_lan_port("pon"));
    assert!(!is_candidate_lan_port("pon.45"));
    assert!(!is_candidate_lan_port("wlan0"));
    assert!(!is_candidate_lan_port("lo"));

    let ordered = order_lan_ports(&[
        "lan4".into(),
        "eth2".into(),
        "lan1".into(),
        "lan4".into(),
        "lan2".into(),
    ]);
    assert_eq!(ordered, vec!["lan1", "lan2", "lan4", "eth2"]);

    // Preserve :t/:u VLAN suffixes across port merges
    let merged = merge_port_specs(
        &["lan1:u".into(), "lan2".into(), "pon.45".into()],
        &["lan3:t".into(), "lan1".into()],
    );
    assert_eq!(merged, vec!["lan1:u", "lan2", "lan3:t"]);
    let resolved = resolve_bridge_port_specs(
        &["lan1".into(), "lan3".into()],
        &["lan1:u".into()],
        &merged,
    );
    assert_eq!(resolved, vec!["lan1:u", "lan3:t"]);

    // Anti-lockout protection: cannot pull all ports from br-lan
    let pool = vec!["lan1".into(), "lan2".into()];
    assert!(plan_lan_port_partition("ipoe_bridge", false, "pon", &pool, &pool).is_err());

    // Pure bridge with 0 ports -> DisableNoPorts
    assert_eq!(
        plan_lan_port_partition("ipoe_bridge", false, "pon", &pool, &[]).unwrap(),
        PortPlanOutcome::DisableNoPorts
    );

    // ipoe_route with 0 ports -> auto-downgrade to ipoe_wan_only
    assert_eq!(
        plan_lan_port_partition("ipoe_route", false, "pon", &pool, &[]).unwrap(),
        PortPlanOutcome::Proceed {
            effective_mode: "ipoe_wan_only".into(),
            sel_ports: vec![],
            remain_ports: pool.clone(),
            downgraded_wan_only: true,
        }
    );

    // DSA reserved VID rejection (59..62)
    assert!(validate_vlan_id("60", &[59, 60, 61, 62], false).is_err());
    assert_eq!(validate_vlan_id("45", &[59, 60, 61, 62], false).unwrap(), 45);
    assert!(validate_vlan_id("0", &[], false).is_err());
    assert!(validate_vlan_id("4095", &[], false).is_err());

    // MAC validation
    assert!(validate_macaddr("AA:bb:CC:11:22:33"));
    assert!(!validate_macaddr("AA:bb:CC:11:22"));
    assert!(!validate_macaddr("GG:00:00:00:00:00"));

    // ipcalc_v4
    assert_eq!(
        ipcalc_v4("192.168.88.1", "255.255.255.0"),
        Some((Ipv4Addr::new(192, 168, 88, 0), 24))
    );
    assert_eq!(
        ipcalc_v4("10.254.253.2", "255.255.255.252"),
        Some((Ipv4Addr::new(10, 254, 253, 0), 30))
    );
    assert_eq!(ipcalc_v4("192.168.1.1", "255.0.255.0"), None);
    assert_eq!(parse_table_id(Some("108")), 108);
    assert_eq!(parse_table_id(Some("999")), 108);
    assert_eq!(parse_msd_port(Some("4022")), 4022);
    assert_eq!(parse_msd_port(Some("bad")), 4022);
}

#[test]
fn test_ctl_commands_ubus_and_json_helpers() {
    assert_eq!(
        parse_ctl_command(&["zte-iptv-ctl".into()]).unwrap(),
        CtlCommand::Status
    );
    assert_eq!(
        parse_ctl_command(&["/usr/sbin/zte-iptv-ctl".into(), "apply".into()]).unwrap(),
        CtlCommand::Apply
    );
    assert_eq!(
        parse_ctl_command(&["zte-iptv-ctl".into(), "stop".into()]).unwrap(),
        CtlCommand::Disable
    );
    assert_eq!(
        parse_ctl_command(&["zte-iptv-ctl".into(), "disable-all".into()]).unwrap(),
        CtlCommand::DisableAll
    );
    assert_eq!(
        parse_ctl_command(&["zte-iptv-ctl".into(), "preview-opt60".into()]).unwrap(),
        CtlCommand::PreviewOpt60
    );
    assert!(parse_ctl_command(&["zte-iptv-ctl".into(), "bogus".into()]).is_err());

    let ubus_sample = r#"{"up":true,"pending":false,"l3_device":"pon.45","uptime":321,"ipv4-address":[{"address":"10.12.34.56","mask":24}]}"#;
    let st = parse_ubus_wan_status(ubus_sample).unwrap();
    assert!(st.up);
    assert!(!st.pending);
    assert_eq!(st.device, "pon.45");
    assert_eq!(st.uptime, 321);
    assert_eq!(st.ipaddr, "10.12.34.56");
    assert_eq!(st.mask, "24");

    assert!(is_valid_json_object(ubus_sample));
    assert!(!is_valid_json_object("{broken"));
    assert!(!is_valid_json_object("{\"a\":1}{\"b\":2}"));

    assert_eq!(format_error_json("err \"quoted\"\nline"), r#"{"ok":false,"error":"err \"quoted\"\nline"}"#);
    assert_eq!(
        format_apply_json("applied", &["lan3".into()]),
        r#"{"ok":true,"action":"applied","restored_ports":["lan3"]}"#
    );
    assert_eq!(
        format_restored_json(&["lan3".into(), "lan4".into()]),
        r#"{"ok":true,"restored_ports":["lan3","lan4"]}"#
    );
    assert_eq!(
        format_preview_opt60_json("435443"),
        r#"{"ok":true,"opt60_hex":"435443"}"#
    );
}

#[test]
fn test_ctl_status_json_fixture_and_flock() {
    let _guard = ENV_LOCK.lock().unwrap();
    let root = std::env::temp_dir().join(format!(
        "zte_iptv_test_{}_{}",
        std::process::id(),
        zte_sys::libc_ffi::monotonic_ns()
    ));
    let _ = fs::remove_dir_all(&root);

    // Populate offline OpenWrt sysroot fixture
    fs::create_dir_all(root.join("etc/config")).unwrap();
    fs::create_dir_all(root.join("sys/class/net/lan1")).unwrap();
    fs::create_dir_all(root.join("sys/class/net/lan2")).unwrap();
    fs::create_dir_all(root.join("sys/class/net/lan3")).unwrap();
    fs::create_dir_all(root.join("sys/class/net/pon")).unwrap();
    fs::create_dir_all(root.join("sys/class/net/br-iptv/bridge")).unwrap();
    fs::create_dir_all(root.join("sys/class/net/br-iptv/brif/pon.45")).unwrap();
    fs::create_dir_all(root.join("sys/class/net/br-iptv/brif/lan3")).unwrap();
    fs::create_dir_all(root.join("sys/bus/mdio_bus/drivers/rtl8372n/mdio:0")).unwrap();
    fs::create_dir_all(root.join("var/run/zte-iptv")).unwrap();

    fs::write(
        root.join("etc/config/network"),
        "config device\n\
         \toption name 'br-lan'\n\
         \toption type 'bridge'\n\
         \tlist ports 'lan1'\n\
         \tlist ports 'lan2'\n\
         \n\
         config interface 'lan'\n\
         \toption device 'br-lan'\n\
         \toption ipaddr '192.168.1.1/24'\n\
         \n\
         config device 'zte_iptv_br'\n\
         \toption name 'br-iptv'\n\
         \toption type 'bridge'\n\
         \tlist ports 'pon.45'\n\
         \tlist ports 'lan3'\n",
    )
    .unwrap();

    fs::write(
        root.join("etc/config/zte_iptv"),
        "config iptv 'main'\n\
         \toption enabled '1'\n\
         \toption mode 'ipoe_bridge'\n\
         \toption vlan_id '45'\n\
         \toption mcast_vlan '85'\n\
         \toption bridge_igmp_snooping '0'\n\
         \toption bridge_router_ipoe '0'\n\
         \toption auth_type 'ascii'\n\
         \toption vendorid 'CTCIPTV'\n\
         \tlist _pulled_ports 'lan3'\n",
    )
    .unwrap();

    fs::write(
        root.join("etc/config/zte_omcproxy"),
        "config omcproxy 'main'\n\toption enabled '1'\n\toption uplink 'auto'\n\toption downlink 'lan'\n",
    )
    .unwrap();
    fs::write(
        root.join("etc/config/zte_msd"),
        "config msd 'main'\n\toption enabled '1'\n\toption port '4022'\n\toption profile '4k_stable'\n",
    )
    .unwrap();

    fs::write(root.join("sys/class/net/lan1/operstate"), "up\n").unwrap();
    fs::write(root.join("sys/class/net/lan1/carrier"), "1\n").unwrap();
    fs::write(root.join("sys/class/net/lan1/speed"), "2500\n").unwrap();
    fs::write(root.join("sys/class/net/lan1/duplex"), "full\n").unwrap();
    fs::write(root.join("sys/class/net/br-iptv/operstate"), "up\n").unwrap();
    fs::write(root.join("sys/class/net/br-iptv/carrier"), "1\n").unwrap();
    fs::write(root.join("sys/class/net/br-iptv/bridge/multicast_snooping"), "0\n").unwrap();
    fs::write(root.join("sys/class/net/br-iptv/bridge/multicast_querier"), "0\n").unwrap();

    std::env::set_var("ZTE_SYSROOT", &root);
    std::env::remove_var("ZTE_UCI_USE_CLI");

    let json = build_status_json();
    assert!(is_valid_json_object(&json), "Invalid JSON: {json}");
    assert!(json.contains(r#""ok":true"#));
    assert!(json.contains(r#""enabled":true"#));
    assert!(json.contains(r#""active":true"#));
    assert!(json.contains(r#""mode":"ipoe_bridge""#));
    assert!(json.contains(r#""bridge_igmp_snooping":false"#));
    assert!(json.contains(r#""reserved_vids":[59,60,61,62]"#));
    assert!(json.contains(r#""section":"@device[0]""#));
    assert!(json.contains(r#""current_ports":["lan1","lan2"]"#));
    assert!(json.contains(r#""pulled_ports":["lan3"]"#));
    assert!(json.contains(r#""igmp_snooping":0,"multicast_querier":0"#));
    assert!(json.contains(r#""speed":2500,"duplex":"full""#));
    assert!(json.contains(r#""url_lan":"http://192.168.1.1:4022""#));

    // Verify shared /var/lock/zte-iptv.flock acquisition & release
    {
        let _lock = FlockGuard::acquire().expect("should acquire flock");
        assert!(root.join(LOCK_FILE.trim_start_matches('/')).exists());
    }
    // Can re-acquire immediately after drop
    {
        let _lock2 = FlockGuard::acquire().expect("should re-acquire flock after drop");
    }

    std::env::remove_var("ZTE_SYSROOT");
    let _ = fs::remove_dir_all(&root);
}

/* ==================== 5. Extended Protocol, CMSG, Status & Entry-Point Tests ==================== */

#[test]
fn test_net_ffi_cmsg_pktinfo_parsing() {
    use crate::net_ffi::{cmsg_align, parse_cmsg_ifindex, IPPROTO_IP};
    use zte_sys::libc_ffi::{cmsghdr, IPPROTO_IPV6, IPV6_PKTINFO, IP_PKTINFO};

    // Synthetic IPv4 IP_PKTINFO cmsg
    let mut cbuf4 = [0u8; 64];
    let cm4 = cmsghdr {
        cmsg_len: cmsg_len(std::mem::size_of::<in_pktinfo>()),
        cmsg_level: IPPROTO_IP,
        cmsg_type: IP_PKTINFO,
    };
    let pi4 = in_pktinfo {
        ipi_ifindex: 7,
        ..Default::default()
    };
    unsafe {
        std::ptr::write(cbuf4.as_mut_ptr().cast::<cmsghdr>(), cm4);
        let doff = cmsg_align(std::mem::size_of::<cmsghdr>());
        std::ptr::write_unaligned(cbuf4.as_mut_ptr().add(doff).cast::<in_pktinfo>(), pi4);
    }
    assert_eq!(
        parse_cmsg_ifindex(&cbuf4, cmsg_space(std::mem::size_of::<in_pktinfo>()), IPPROTO_IP, IP_PKTINFO),
        7
    );

    // Synthetic IPv6 IPV6_PKTINFO cmsg
    let mut cbuf6 = [0u8; 64];
    let cm6 = cmsghdr {
        cmsg_len: cmsg_len(std::mem::size_of::<in6_pktinfo>()),
        cmsg_level: IPPROTO_IPV6,
        cmsg_type: IPV6_PKTINFO,
    };
    let pi6 = in6_pktinfo {
        ipi6_ifindex: 12,
        ..Default::default()
    };
    unsafe {
        std::ptr::write(cbuf6.as_mut_ptr().cast::<cmsghdr>(), cm6);
        let doff = cmsg_align(std::mem::size_of::<cmsghdr>());
        std::ptr::write_unaligned(cbuf6.as_mut_ptr().add(doff).cast::<in6_pktinfo>(), pi6);
    }
    assert_eq!(
        parse_cmsg_ifindex(
            &cbuf6,
            cmsg_space(std::mem::size_of::<in6_pktinfo>()),
            IPPROTO_IPV6,
            IPV6_PKTINFO
        ),
        12
    );
}

#[test]
fn test_omcproxy_and_msd_status_json_rendering() {
    use crate::msd::http::{render_status_payload, ClientMode, HttpClient};
    use crate::msd::hub::ChannelHub;
    use crate::msd::proto::{FccState, MsdConfig};
    use crate::omcproxy::mroute::{DownlinkIface, OmcRuntime};
    use crate::omcproxy::proto::OmcConfig;

    // 1. omcproxy status JSON
    let mut ocfg = OmcConfig::default();
    ocfg.up_name = "pon.45".into();
    ocfg.down_names = vec!["br-lan".into()];
    ocfg.quickleave = true;
    ocfg.ipv6_min_scope = 0x05;
    ocfg.status_path.clear();

    let downs = vec![DownlinkIface {
        name: "br-lan".into(),
        ifindex: 5,
        vif4: 1,
        mif6: 1,
        addr4: Ipv4Addr::new(192, 168, 1, 1),
        addr6_ll: Some("fe80::1".parse().unwrap()),
    }];
    let mut ort = OmcRuntime::new(ocfg, 3, downs);
    ort.groups4[0].used = true;
    ort.groups4[0].grp = Ipv4Addr::new(239, 3, 1, 1);
    ort.groups4[0].down_mask = 1;
    ort.groups6[0].used = true;
    ort.groups6[0].grp = "ff0e::101".parse().unwrap();
    ort.groups6[0].down_mask = 1;
    ort.mfcs4[0].used = true;
    ort.mfcs4[0].src = Ipv4Addr::new(10, 1, 2, 3);
    ort.mfcs4[0].grp = Ipv4Addr::new(239, 3, 1, 1);

    let ojson = ort.render_status_json();
    assert!(is_valid_json_object(&ojson), "Bad omcproxy JSON: {ojson}");
    assert!(ojson.contains(r#""uplink":"pon.45""#));
    assert!(ojson.contains(r#""downlinks":["br-lan"]"#));
    assert!(ojson.contains(r#""igmp_version":3"#));
    assert!(ojson.contains(r#""quickleave":true"#));
    assert!(ojson.contains(r#""ipv6_enabled":true"#));
    assert!(ojson.contains(r#""group":"239.3.1.1""#));
    assert!(ojson.contains(r#""group":"ff0e::101""#));
    assert!(ojson.contains(r#""active_groups":2"#));
    assert!(ojson.contains(r#""active_routes":1"#));

    // 2. msd status JSON + HTML
    let mut mcfg = MsdConfig::default();
    mcfg.mcast_ifname = "pon.85".into();
    mcfg.igmp_ifname = "pon.45".into();
    mcfg.ucast_ifname = "pon.45".into();
    mcfg.bind_port = 4022;

    let mut hub = ChannelHub::new(0, Ipv4Addr::new(239, 3, 1, 1), 8000, None, 0, 65536);
    hub.fcc_st = FccState::McastActive;
    hub.bitrate_kbps = 12500;
    hub.total_bytes = 2_097_152;
    hub.attach_client(0);

    let mut cli = HttpClient::new(0, -1, Ipv4Addr::new(192, 168, 1, 50), 0, 1);
    cli.mode = ClientMode::HubStream;
    cli.req_label = "239.3.1.1:8000".into();
    cli.bytes_sent = 1_048_576;

    let hubs = vec![Some(hub)];
    let clients = vec![Some(cli)];
    let mjson = render_status_payload(&mcfg, 0, 1, &hubs, &clients, false);
    assert!(is_valid_json_object(&mjson), "Bad msd JSON: {mjson}");
    assert!(mjson.contains(r#""mcast_iface":"pon.85""#));
    assert!(mjson.contains(r#""igmp_iface":"pon.45""#));
    assert!(mjson.contains(r#""active_channels":1"#));
    assert!(mjson.contains(r#""active_clients":1"#));
    assert!(mjson.contains(r#""total_kbps":12500"#));
    assert!(mjson.contains(r#""group":"239.3.1.1:8000""#));
    assert!(mjson.contains(r#""ip":"192.168.1.50""#));

    let mhtml = render_status_payload(&mcfg, 0, 1, &hubs, &clients, true);
    assert!(mhtml.contains("<!doctype html>"));
    assert!(mhtml.contains("239.3.1.1:8000"));
    assert!(mhtml.contains("12.50 Mbps"));
}

#[test]
fn test_ctl_ipoe_route_lease_fixture_and_entrypoints() {
    let _guard = ENV_LOCK.lock().unwrap();
    let root = std::env::temp_dir().join(format!(
        "zte_iptv_route_test_{}_{}",
        std::process::id(),
        zte_sys::libc_ffi::monotonic_ns()
    ));
    let _ = fs::remove_dir_all(&root);

    fs::create_dir_all(root.join("etc/config")).unwrap();
    fs::create_dir_all(root.join("var/run/zte-iptv")).unwrap();
    fs::create_dir_all(root.join("sys/class/net/pon")).unwrap();

    fs::write(
        root.join("etc/config/network"),
        "config device\n\toption name 'br-lan'\n\tlist ports 'lan1'\n\tlist ports 'lan2'\n\
         config interface 'lan'\n\toption device 'br-lan'\n\toption ipaddr '192.168.1.1'\n\
         config interface 'zte_iptv_wan'\n\toption proto 'dhcp'\n\toption device 'pon.45'\n\
         \tlist sendopts '0x3c:43544349505456'\n",
    )
    .unwrap();
    fs::write(
        root.join("etc/config/zte_iptv"),
        "config iptv 'main'\n\
         \toption enabled '1'\n\
         \toption mode 'ipoe_route'\n\
         \toption vlan_id '45'\n\
         \toption auth_type 'hex'\n\
         \toption opt60_hex '0x3c:43544349505456'\n\
         \toption lan_ipaddr '192.168.88.1'\n",
    )
    .unwrap();
    fs::write(
        root.join("var/run/zte-iptv/lease.env"),
        "l3_device=pon.45\nip=10.10.20.30\nmask=24\nrouter=10.10.20.1\ndns=202.96.128.86 202.96.128.166\nlease=43200\n",
    )
    .unwrap();
    fs::write(
        root.join("var/run/zte-iptv/opt121.routes"),
        "10.0.0.0/8 10.10.20.1\n172.16.0.0/12 10.10.20.1\n",
    )
    .unwrap();

    std::env::set_var("ZTE_SYSROOT", &root);
    std::env::remove_var("ZTE_UCI_USE_CLI");

    let json = build_status_json();
    assert!(is_valid_json_object(&json));
    assert!(json.contains(r#""mode":"ipoe_route""#));
    assert!(json.contains(r#""up":true"#));
    assert!(json.contains(r#""ipaddr":"10.10.20.30""#));
    assert!(json.contains(r#""gateway":"10.10.20.1""#));
    assert!(json.contains(r#""dns":["202.96.128.86","202.96.128.166"]"#));
    assert!(json.contains(r#""lease":43200"#));
    assert!(json.contains(r#""opt121_count":2"#));
    assert!(json.contains(r#""opt60_hex":"43544349505456""#));
    assert!(json.contains(r#""opt60_active_hex":"43544349505456""#));

    // Verify public applet entry points handle C-style argv[0] cleanly
    assert_eq!(
        crate::main_zte_iptv_ctl(&["zte-iptv-ctl".into(), "preview-opt60".into()]),
        0
    );
    assert_eq!(
        crate::main_zte_iptv_ctl(&["zte-iptv-ctl".into(), "status".into()]),
        0
    );
    assert_eq!(
        crate::main_zte_iptv_ctl(&["zte-iptv-ctl".into(), "invalid-cmd".into()]),
        1
    );
    assert_eq!(
        crate::main_zte_iptv_omcproxy(&["zte-iptv-omcproxy".into(), "-h".into()]),
        1
    );
    assert_eq!(
        crate::main_zte_iptv_msd(&["zte-iptv-msd".into(), "-h".into()]),
        1
    );

    std::env::remove_var("ZTE_SYSROOT");
    let _ = fs::remove_dir_all(&root);
}

#[test]
fn test_ctl_pppoe_mac_derivation_ubus_parse_and_status() {
    // 1. Unicast MAC guard (rejects all-zero, broadcast, multicast bit)
    assert!(validate_unicast_mac("a4:2b:8c:11:22:33"));
    assert!(!validate_unicast_mac("00:00:00:00:00:00"));
    assert!(!validate_unicast_mac("ff:ff:ff:ff:ff:ff"));
    assert!(!validate_unicast_mac("01:00:5e:00:00:01"));
    assert!(!validate_unicast_mac("33:33:00:00:00:01"));

    // 2. Deterministic LAA MAC derivation matches 21ebdb71 formula
    let derived = derive_iptv_pppoe_mac_from(Some("A4:2B:8C:11:22:33"), 45);
    // nb0 = (0xa4 | 2) & 0xfe = 0xa6; nb5 = (0x33 + 45 + 1) & 0xff = 0x61
    assert_eq!(derived, "a6:2b:8c:11:22:61");
    assert!(validate_unicast_mac(&derived));
    assert_ne!(derived, "a4:2b:8c:11:22:33");
    // Fallback when parent MAC unavailable or invalid
    assert_eq!(derive_iptv_pppoe_mac_from(None, 45), "02:5a:54:45:00:2d");
    assert_eq!(
        derive_iptv_pppoe_mac_from(Some("00:00:00:00:00:00"), 0x012b),
        "02:5a:54:45:01:2b"
    );

    // 3. ubus PPPoE JSON parsing (proto + ptp peer + IPv4-only dns-server)
    let raw_ubus = r#"{"up":true,"pending":false,"proto":"pppoe","l3_device":"pppoe-zte_iptv_wan","uptime":321,"ipv4-address":[{"address":"10.22.33.44","mask":32,"ptp":"10.22.33.1"}],"dns-server":["2001:db8::53","202.96.128.86","202.96.128.166"]}"#;
    let st = parse_ubus_wan_status(raw_ubus).expect("valid ubus pppoe status");
    assert!(st.up);
    assert_eq!(st.proto, "pppoe");
    assert_eq!(st.device, "pppoe-zte_iptv_wan");
    assert_eq!(st.ipaddr, "10.22.33.44");
    assert_eq!(st.mask, "32");
    assert_eq!(st.ptp, "10.22.33.1");
    assert_eq!(st.dns, vec!["202.96.128.86", "202.96.128.166"]);

    // 4. Offline sysroot status JSON emits proto="pppoe" from lease.env
    let _guard = ENV_LOCK.lock().unwrap();
    let root = std::env::temp_dir().join(format!(
        "zte_iptv_pppoe_test_{}_{}",
        std::process::id(),
        zte_sys::libc_ffi::monotonic_ns()
    ));
    let _ = fs::remove_dir_all(&root);
    fs::create_dir_all(root.join("etc/config")).unwrap();
    fs::create_dir_all(root.join("var/run/zte-iptv")).unwrap();
    fs::create_dir_all(root.join("sys/class/net/pon")).unwrap();
    fs::write(
        root.join("etc/config/network"),
        "config device\n\toption name 'br-lan'\n\tlist ports 'lan1'\n\
         config interface 'zte_iptv_wan'\n\toption proto 'pppoe'\n\toption device 'pon.45'\n",
    )
    .unwrap();
    fs::write(
        root.join("etc/config/zte_iptv"),
        "config iptv 'main'\n\toption enabled '1'\n\toption mode 'ipoe_wan_only'\n\toption vlan_id '45'\n\toption auth_type 'pppoe'\n",
    )
    .unwrap();
    fs::write(
        root.join("var/run/zte-iptv/lease.env"),
        "proto=pppoe\nl3_device=pppoe-zte_iptv_wan\nip=10.22.33.44\nmask=32\nrouter=10.22.33.1\ndns=202.96.128.86\n",
    )
    .unwrap();
    std::env::set_var("ZTE_SYSROOT", &root);
    std::env::remove_var("ZTE_UCI_USE_CLI");

    let json = build_status_json();
    assert!(is_valid_json_object(&json));
    assert!(json.contains(r#""auth_type":"pppoe""#), "{json}");
    assert!(json.contains(r#""proto":"pppoe""#), "{json}");
    assert!(json.contains(r#""device":"pppoe-zte_iptv_wan""#), "{json}");
    assert!(json.contains(r#""gateway":"10.22.33.1""#), "{json}");

    std::env::remove_var("ZTE_SYSROOT");
    let _ = fs::remove_dir_all(&root);
}

#[test]
fn test_omcproxy_asymmetric_igmp_uplink_and_vlan_mtu() {
    use crate::ctl::apply::iptv_vlan_dev_uci_kvs;
    use crate::omcproxy::mroute::{DownlinkIface, OmcRuntime};

    // 1. CLI parsing: -g optional, sets igmp_up_name; missing arg -> Usage
    let args_asym: Vec<String> = ["-u", "pon.51", "-g", "pon.45", "-d", "br-lan"]
        .iter()
        .map(|s| s.to_string())
        .collect();
    let cfg = parse_omc_args(&args_asym).unwrap();
    assert_eq!(cfg.up_name, "pon.51");
    assert_eq!(cfg.igmp_up_name, "pon.45");
    assert_eq!(cfg.down_names, vec!["br-lan"]);

    let args_missing_g: Vec<String> = ["-u", "pon.51", "-d", "br-lan", "-g"]
        .iter()
        .map(|s| s.to_string())
        .collect();
    assert_eq!(parse_omc_args(&args_missing_g).unwrap_err(), OmcCliError::Usage);

    let args_default: Vec<String> = ["-u", "pon.45", "-d", "br-lan"]
        .iter()
        .map(|s| s.to_string())
        .collect();
    let cfg_def = parse_omc_args(&args_default).unwrap();
    assert_eq!(cfg_def.igmp_up_name, "");

    // 2. Status JSON exposes igmp_uplink (defaults to uplink when omitted)
    let downs = vec![DownlinkIface {
        name: "br-lan".into(),
        ifindex: 5,
        vif4: 1,
        mif6: 1,
        addr4: Ipv4Addr::new(192, 168, 1, 1),
        addr6_ll: None,
    }];
    let mut rt_def = OmcRuntime::new(cfg_def, 3, downs.clone());
    assert_eq!(rt_def.up_ifindex, 3);
    assert_eq!(rt_def.igmp_up_ifindex, 3);
    assert_eq!(rt_def.effective_igmp_up_name(), "pon.45");
    let json_def = rt_def.render_status_json();
    assert!(is_valid_json_object(&json_def), "{json_def}");
    assert!(json_def.contains(r#""uplink":"pon.45","igmp_uplink":"pon.45""#), "{json_def}");

    let mut rt_asym = OmcRuntime::new(cfg, 4, downs);
    rt_asym.igmp_up_ifindex = 3;
    assert_eq!(rt_asym.up_ifindex, 4);
    assert_eq!(rt_asym.igmp_up_ifindex, 3);
    assert_eq!(rt_asym.effective_igmp_up_name(), "pon.45");
    let json_asym = rt_asym.render_status_json();
    assert!(is_valid_json_object(&json_asym), "{json_asym}");
    assert!(json_asym.contains(r#""uplink":"pon.51","igmp_uplink":"pon.45""#), "{json_asym}");

    // 3. IPTV 802.1Q VLAN subinterfaces explicitly set mtu=1500 (Ref #293)
    let wan_kvs = iptv_vlan_dev_uci_kvs("zte_iptv_wan_dev", "pon", 45, "pon.45");
    assert!(wan_kvs.iter().any(|kv| kv == "network.zte_iptv_wan_dev.mtu=1500"));
    assert!(wan_kvs.iter().any(|kv| kv == "network.zte_iptv_wan_dev.name=pon.45"));
    assert!(wan_kvs.iter().any(|kv| kv == "network.zte_iptv_wan_dev.vid=45"));

    let mcast_kvs = iptv_vlan_dev_uci_kvs("zte_iptv_mcast_dev", "pon", 51, "pon.51");
    assert!(mcast_kvs.iter().any(|kv| kv == "network.zte_iptv_mcast_dev.mtu=1500"));
    assert!(mcast_kvs.iter().any(|kv| kv == "network.zte_iptv_mcast_dev.name=pon.51"));
    assert!(mcast_kvs.iter().any(|kv| kv == "network.zte_iptv_mcast_dev.vid=51"));
}

/* ==================== 6. Wave 2 Consolidation & Regression Test Matrix ==================== */

use crate::ctl::apply::apply_config_with;
use crate::ctl::daemon_init::{
    is_public_wan_dev, msd_init_prepare_with, msd_init_stop_with, msd_init_triggers,
    omc_init_prepare_with, omc_init_stop_with, omc_init_triggers, resolve_msd_bind_ip,
    DaemonInitAction, PrepareOutcome, UbusIfaceInfo,
};
use crate::ctl::domain::{
    is_safe_main_opt121_route, is_valid_netdev_name, parse_bind_cpu_cli, parse_bind_cpu_uci,
    parse_classless_routes, plan_dhcp_routes, resolve_force_igmp_version,
    sanitize_and_truncate_utf8, update_dhcp_option_6, ClasslessRoute,
};
use crate::ctl::hooks::{
    hook_iface_with, hook_net_with, hook_udhcpc_with, sync_iptv_dhcp_dns_option, IfaceHookEnv,
    NetHookEnv, UdhcpcHookEnv,
};
use crate::ctl::sys_ops::{
    reconcile_iptv_sysctls, seed_runtime_table_guard_with, RouteBackend, SysctlReconcileOpts,
    MSD_LEGACY_NFT_IN, MSD_NFT_IN, MSD_RUNTIME_CFG, OMC_LEGACY_NFT_FWD, OMC_LEGACY_NFT_IN,
    OMC_NFT_FWD, OMC_NFT_IN, OMC_RUNTIME_CFG,
};
use crate::msd::http::format_http_error_response;
use crate::msd::proto::{format_msd_state, MsdConfig};
use crate::omcproxy::mroute::{DownlinkIface, OmcRuntime};
use crate::omcproxy::proto::{format_omc_state, OmcConfig};

#[derive(Default)]
struct MockRouteBackend {
    ops: Vec<Vec<String>>,
    table108_guard_resident: bool,
    table108_ever_flushed: bool,
    table108_dropped_guard_window: bool,
}

impl RouteBackend for MockRouteBackend {
    fn ip4_route(&mut self, args: &[&str]) -> bool {
        let row: Vec<String> = args.iter().map(|s| s.to_string()).collect();
        let is_t108 = args.windows(2).any(|w| w == ["table", "108"]);
        if is_t108 {
            if args.first().copied() == Some("flush") {
                self.table108_ever_flushed = true;
                self.table108_guard_resident = false;
            } else if args.starts_with(&["replace", "unreachable", "default", "metric", "65535"]) {
                self.table108_guard_resident = true;
            } else if args.first().copied() == Some("del") && !self.table108_guard_resident {
                // Deleting routes from Table 108 while the unreachable guard is NOT resident!
                self.table108_dropped_guard_window = true;
            }
        }
        self.ops.push(row);
        true
    }
}

impl MockRouteBackend {
    fn joined_ops(&self) -> Vec<String> {
        self.ops.iter().map(|r| r.join(" ")).collect()
    }
}

fn new_test_sysroot(tag: &str) -> std::path::PathBuf {
    let root = std::env::temp_dir().join(format!(
        "zte_iptv_w2_{tag}_{}_{}",
        std::process::id(),
        zte_sys::libc_ffi::monotonic_ns()
    ));
    let _ = fs::remove_dir_all(&root);
    fs::create_dir_all(root.join("etc/config")).unwrap();
    root
}

/* ---- Group 1: Option 121/249 & Main-Table Guard ---- */

#[test]
fn test_w2_g1_opt121_249_rfc3442_and_main_table_guard() {
    let forbidden = vec![
        (Ipv4Addr::new(192, 168, 1, 0), 24),   // br-lan
        (Ipv4Addr::new(192, 168, 88, 0), 24),  // br-iptv
        (Ipv4Addr::new(10, 200, 0, 0), 16),    // VPN (wg0/xfrm0)
    ];

    // 1. RFC 3442 §3: when Option 121 carries valid routes, Option 3 `router` MUST be ignored.
    //    Also test on-link first route (0.0.0.0) + 2nd-line GW fallback!
    let plan1 = plan_dhcp_routes(
        Some(Ipv4Addr::new(10, 10, 20, 30)),
        Some("255.255.255.0"),
        "10.10.20.254", // Option 3 router MUST be ignored!
        "10.10.0.0/16 0.0.0.0 10.100.0.0/16 10.255.0.1",
        "172.16.0.0/12 10.255.0.2",
        true,
        &forbidden,
    );
    assert_eq!(plan1.option3_default_gw, None, "RFC 3442 §3 must ignore Option 3");
    assert_eq!(
        plan1.fallback_default_gw,
        Some(Ipv4Addr::new(10, 255, 0, 1)),
        "must skip on-link 0.0.0.0 in line 1 and pick 2nd-line GW fallback"
    );
    assert_eq!(plan1.classless_routes.len(), 3);
    // Off-subnet GWs must be queued for main /32 host routes
    assert_eq!(
        plan1.main_gw_hosts,
        vec![Ipv4Addr::new(10, 255, 0, 1), Ipv4Addr::new(10, 255, 0, 2)]
    );
    assert_eq!(plan1.main_routes.len(), 3);

    // 2. Explicit 0.0.0.0/0 in Option 121 -> NO duplicate metric-500 fallback default!
    let plan_def = plan_dhcp_routes(
        Some(Ipv4Addr::new(10, 10, 20, 30)),
        Some("255.255.255.0"),
        "10.10.20.254",
        "0.0.0.0/0 10.10.20.1 10.100.0.0/16 10.10.20.1",
        "",
        true,
        &forbidden,
    );
    assert_eq!(plan_def.option3_default_gw, None);
    assert_eq!(
        plan_def.fallback_default_gw, None,
        "explicit 0.0.0.0/0 must not produce duplicate metric-500 fallback"
    );
    assert_eq!(plan_def.effective_router, "10.10.20.1");
    // 0.0.0.0/0 must NEVER leak into main!
    assert_eq!(plan_def.main_routes.len(), 1);
    assert_eq!(plan_def.main_routes[0].cidr(), "10.100.0.0/16");

    // 3. Main-table hijack & reserved range exclusions
    assert!(!is_safe_main_opt121_route(Ipv4Addr::new(0, 0, 0, 0), 0, &forbidden));
    assert!(!is_safe_main_opt121_route(Ipv4Addr::new(10, 0, 0, 0), 7, &forbidden));
    assert!(!is_safe_main_opt121_route(Ipv4Addr::new(0, 0, 0, 0), 8, &forbidden));
    assert!(!is_safe_main_opt121_route(Ipv4Addr::new(127, 0, 0, 0), 8, &forbidden));
    assert!(!is_safe_main_opt121_route(Ipv4Addr::new(127, 0, 0, 1), 32, &forbidden));
    assert!(!is_safe_main_opt121_route(Ipv4Addr::new(169, 254, 0, 0), 16, &forbidden));
    assert!(!is_safe_main_opt121_route(Ipv4Addr::new(169, 254, 5, 0), 24, &forbidden));
    assert!(!is_safe_main_opt121_route(Ipv4Addr::new(224, 0, 0, 0), 4, &forbidden));
    assert!(!is_safe_main_opt121_route(Ipv4Addr::new(239, 3, 1, 0), 24, &forbidden));
    assert!(!is_safe_main_opt121_route(Ipv4Addr::new(240, 0, 0, 0), 4, &forbidden));
    assert!(!is_safe_main_opt121_route(Ipv4Addr::new(255, 255, 255, 255), 32, &forbidden));
    // LAN / IPTV / VPN overlaps (more specific, exact, and supernet!)
    assert!(!is_safe_main_opt121_route(Ipv4Addr::new(192, 168, 1, 128), 25, &forbidden));
    assert!(!is_safe_main_opt121_route(Ipv4Addr::new(192, 168, 0, 0), 16, &forbidden));
    assert!(!is_safe_main_opt121_route(Ipv4Addr::new(192, 168, 88, 0), 24, &forbidden));
    assert!(!is_safe_main_opt121_route(Ipv4Addr::new(10, 200, 1, 0), 24, &forbidden));
    // Safe IPTV route
    assert!(is_safe_main_opt121_route(Ipv4Addr::new(10, 100, 0, 0), 16, &forbidden));

    // Gateway targeting br-lan must also block main sync!
    let plan_bad_gw = plan_dhcp_routes(
        Some(Ipv4Addr::new(10, 10, 20, 30)),
        Some("255.255.255.0"),
        "",
        "10.100.0.0/16 192.168.1.1",
        "",
        true,
        &forbidden,
    );
    assert!(plan_bad_gw.main_routes.is_empty());
    assert!(plan_bad_gw.main_gw_hosts.is_empty());

    // 4. Fuzz / shell-injection tokens rejected cleanly
    let fuzz = "; $(id) * 10.0.0.0/33 10.1.1.1 999.0.0.1/24 10.1.1.1 10.50.0.0/16 239.0.0.1 10.60.0.0/16 10.60.0.1 bad/cidr ;rm";
    let parsed = parse_classless_routes(fuzz, 128);
    assert_eq!(
        parsed,
        vec![ClasslessRoute {
            network: Ipv4Addr::new(10, 60, 0, 0),
            prefix: 16,
            gateway: Some(Ipv4Addr::new(10, 60, 0, 1)),
        }]
    );
}

/* ---- Group 2: Table 108 Leak-Guard State Machine ---- */

#[test]
fn test_w2_g2_table108_leak_guard_state_machine() {
    let _guard = ENV_LOCK.lock().unwrap();
    let root = new_test_sysroot("g2_t108");
    fs::create_dir_all(root.join("sys/class/net/br-iptv")).unwrap();
    fs::create_dir_all(root.join("sys/class/net/pon.45")).unwrap();
    fs::write(
        root.join("etc/config/zte_iptv"),
        "config iptv 'main'\n\
         \toption enabled '1'\n\
         \toption mode 'ipoe_route'\n\
         \toption vlan_id '45'\n\
         \toption ip4table '108'\n\
         \toption lan_ipaddr '192.168.88.1'\n\
         \toption lan_netmask '255.255.255.0'\n\
         \toption sync_opt121_main '1'\n",
    )
    .unwrap();
    fs::write(
        root.join("etc/config/network"),
        "config interface 'lan'\n\toption device 'br-lan'\n\toption ipaddr '192.168.1.1/24'\n",
    )
    .unwrap();

    std::env::set_var("ZTE_SYSROOT", &root);
    std::env::remove_var("ZTE_UCI_USE_CLI");

    // A. udhcpc bound -> renew diffs dropped Option 121 & replaced GW /32 -> deconfig keeps guard!
    let mut mock = MockRouteBackend::default();
    let env_bound = UdhcpcHookEnv {
        uci_interface: "zte_iptv_wan".into(),
        dev: "pon.45".into(),
        ip: "10.10.20.30".into(),
        subnet: "255.255.255.0".into(),
        mask: "24".into(),
        router: "10.10.20.254".into(), // ignored by RFC 3442 §3
        staticroutes: "10.100.0.0/16 10.255.0.1 172.16.0.0/12 10.255.0.1".into(),
        msstaticroutes: String::new(),
        dns: "202.96.128.86".into(),
        serverid: "10.10.20.1".into(),
        lease: "3600".into(),
        extra_forbidden_subnets: vec![],
    };
    assert_eq!(hook_udhcpc_with("bound", &env_bound, &mut mock), 0);
    assert!(mock.table108_guard_resident);
    assert!(!mock.table108_ever_flushed);
    assert!(!mock.table108_dropped_guard_window);

    let ops_bound = mock.joined_ops();
    // Off-subnet GW /32 MUST be installed into main BEFORE main prefix route!
    let main_gw_pos = ops_bound
        .iter()
        .position(|s| s == "replace 10.255.0.1/32 dev pon.45 scope link src 10.10.20.30 metric 208")
        .expect("off-subnet GW /32 in main");
    let main_dst_pos = ops_bound
        .iter()
        .position(|s| s == "replace 10.100.0.0/16 via 10.255.0.1 dev pon.45 src 10.10.20.30 metric 208")
        .expect("main opt121 route");
    assert!(main_gw_pos < main_dst_pos);

    // Renew: drop 172.16.0.0/12 and change GW from 10.255.0.1 -> 10.255.0.2
    mock.ops.clear();
    let mut env_renew = env_bound.clone();
    env_renew.staticroutes = "10.100.0.0/16 10.255.0.2".into();
    assert_eq!(hook_udhcpc_with("renew", &env_renew, &mut mock), 0);
    let ops_renew = mock.joined_ops();
    assert!(
        ops_renew.iter().any(|s| s == "del 172.16.0.0/12 via 10.255.0.1 dev pon.45 table 108"),
        "renew must prune dropped Option 121 route: {ops_renew:?}"
    );
    assert!(
        ops_renew.iter().any(|s| s == "del 10.255.0.1/32 dev pon.45 scope link table 108"),
        "renew must prune replaced GW /32: {ops_renew:?}"
    );
    assert!(
        ops_renew.iter().any(|s| s == "del 10.255.0.1/32 dev pon.45 metric 208"),
        "renew must prune replaced main GW /32: {ops_renew:?}"
    );

    // Deconfig: MUST keep unreachable guard resident and NEVER flush Table 108!
    mock.ops.clear();
    assert_eq!(hook_udhcpc_with("deconfig", &env_renew, &mut mock), 0);
    assert!(mock.table108_guard_resident);
    assert!(
        !mock.table108_ever_flushed,
        "deconfig while enabled must NEVER flush Table 108"
    );
    assert!(!mock.table108_dropped_guard_window);
    let ops_deconf = mock.joined_ops();
    let guard_idx = ops_deconf
        .iter()
        .position(|s| s == "replace unreachable default metric 65535 table 108")
        .expect("deconfig ensures unreachable guard");
    let first_t108_del = ops_deconf
        .iter()
        .position(|s| s.starts_with("del ") && s.ends_with("table 108"))
        .expect("deconfig deletes tracked dynamic routes");
    assert!(guard_idx < first_t108_del);

    // B. enabled=0 short-circuits bound & renew (zero route mutations!)
    fs::write(
        root.join("etc/config/zte_iptv"),
        "config iptv 'main'\n\toption enabled '0'\n\toption ip4table '108'\n",
    )
    .unwrap();
    mock.ops.clear();
    assert_eq!(hook_udhcpc_with("bound", &env_bound, &mut mock), 0);
    assert_eq!(hook_udhcpc_with("renew", &env_bound, &mut mock), 0);
    assert!(mock.ops.is_empty(), "enabled=0 must short-circuit bound/renew");
    assert!(!root.join("var/run/zte-iptv/lease.env").exists());

    // C. PPPoE ifup -> ifdown order: replace unreachable BEFORE del default + del peer/32!
    fs::write(
        root.join("etc/config/zte_iptv"),
        "config iptv 'main'\n\toption enabled '1'\n\toption mode 'ipoe_wan_only'\n\toption auth_type 'pppoe'\n\toption ip4table '108'\n",
    )
    .unwrap();
    let mut mock_ppp = MockRouteBackend::default();
    let ppp_up = IfaceHookEnv {
        action: "ifup".into(),
        interface: "zte_iptv_wan".into(),
        device: "pppoe-zte_iptv_wan".into(),
        ubus_wan_json_override: Some(
            r#"{"up":true,"proto":"pppoe","l3_device":"pppoe-zte_iptv_wan","ipv4-address":[{"address":"10.22.33.44","mask":32,"ptp":"10.22.33.1"}],"dns-server":["202.96.128.86"]}"#.into(),
        ),
    };
    assert_eq!(hook_iface_with(&ppp_up, &mut mock_ppp), 0);
    mock_ppp.ops.clear();
    mock_ppp.table108_guard_resident = false; // simulate fresh process verifying strict ordering
    let ppp_down = IfaceHookEnv {
        action: "ifdown".into(),
        interface: "zte_iptv_wan".into(),
        device: "pppoe-zte_iptv_wan".into(),
        ubus_wan_json_override: None,
    };
    assert_eq!(hook_iface_with(&ppp_down, &mut mock_ppp), 0);
    assert!(!mock_ppp.table108_dropped_guard_window);
    let ops_pd = mock_ppp.joined_ops();
    let p_guard = ops_pd
        .iter()
        .position(|s| s == "replace unreachable default metric 65535 table 108")
        .expect("pppoe ifdown guard");
    let p_del_def = ops_pd
        .iter()
        .position(|s| s.starts_with("del default ") && s.ends_with("table 108"))
        .expect("pppoe ifdown del default");
    let p_del_peer = ops_pd
        .iter()
        .position(|s| s == "del 10.22.33.1/32 dev pppoe-zte_iptv_wan scope link table 108")
        .expect("pppoe ifdown del peer/32");
    assert!(p_guard < p_del_def && p_del_def < p_del_peer);

    // D. static_unauth ifup -> ifdown order + ipoe_bridge+bridge_router_ipoe=1 guard seeding!
    fs::write(
        root.join("etc/config/zte_iptv"),
        "config iptv 'main'\n\toption enabled '1'\n\toption mode 'ipoe_bridge'\n\toption bridge_router_ipoe '1'\n\toption auth_type 'static_unauth'\n\toption static_ipaddr '10.254.253.2'\n\toption static_netmask '255.255.255.0'\n\toption static_gateway '10.254.253.1'\n\toption ip4table '108'\n",
    )
    .unwrap();
    fs::write(
        root.join("etc/config/network"),
        "config interface 'zte_iptv_wan'\n\toption proto 'static'\n\toption device 'br-iptv'\n\toption ipaddr '10.254.253.2'\n\toption netmask '255.255.255.0'\n\toption gateway '10.254.253.1'\n",
    )
    .unwrap();
    let mut mock_st = MockRouteBackend::default();
    seed_runtime_table_guard_with(
        108,
        "ipoe_bridge",
        true,
        "",
        "",
        "br-iptv",
        "static_unauth",
        &mut mock_st,
    );
    let st_seed_ops = mock_st.joined_ops();
    assert!(
        st_seed_ops.iter().any(|s| s == "replace 10.254.253.0/24 dev br-iptv scope link src 10.254.253.2 table 108"),
        "ipoe_bridge+bridge_router_ipoe=1 must seed static_unauth on br-iptv: {st_seed_ops:?}"
    );
    // Verify status.rs reports mask "24" (not hardcoded "30") for static_unauth 255.255.255.0!
    let st_json = build_status_json();
    assert!(st_json.contains(r#""mask":"24""#), "status.rs must compute static_unauth mask dynamically: {st_json}");

    // static_unauth ifup -> ifdown
    mock_st.ops.clear();
    let st_up = IfaceHookEnv {
        action: "ifup".into(),
        interface: "zte_iptv_wan".into(),
        device: "br-iptv".into(),
        ubus_wan_json_override: None,
    };
    assert_eq!(hook_iface_with(&st_up, &mut mock_st), 0);
    mock_st.ops.clear();
    mock_st.table108_guard_resident = false;
    let st_down = IfaceHookEnv {
        action: "ifdown".into(),
        interface: "zte_iptv_wan".into(),
        device: "br-iptv".into(),
        ubus_wan_json_override: None,
    };
    assert_eq!(hook_iface_with(&st_down, &mut mock_st), 0);
    assert!(!mock_st.table108_dropped_guard_window);
    let ops_sd = mock_st.joined_ops();
    assert!(ops_sd.iter().any(|s| s == "del default via 10.254.253.1 dev br-iptv table 108"));
    assert!(ops_sd.iter().any(|s| s == "del 10.254.253.1/32 dev br-iptv scope link table 108"));
    assert!(ops_sd.iter().any(|s| s == "del 10.254.253.0/24 dev br-iptv scope link table 108"));

    std::env::remove_var("ZTE_SYSROOT");
    let _ = fs::remove_dir_all(&root);
}

/* ---- Group 3: DHCP Option Preservation ---- */

#[test]
fn test_w2_g3_dhcp_option_preservation_and_ipv4_dns_validation() {
    // Pure helper checks
    let existing = vec![
        "43,010203".to_string(),
        "6,1.1.1.1".to_string(),
        "121,10.0.0.0/8,10.10.20.1".to_string(),
        "125,00000de9".to_string(),
    ];
    let updated = update_dhcp_option_6(&existing, Some("6,202.96.128.86,202.96.128.166")).unwrap();
    assert_eq!(
        updated,
        vec![
            "43,010203",
            "121,10.0.0.0/8,10.10.20.1",
            "125,00000de9",
            "6,202.96.128.86,202.96.128.166",
        ]
    );
    // Clean / no-op when already identical
    assert_eq!(
        update_dhcp_option_6(&updated, Some("6,202.96.128.86,202.96.128.166")),
        None
    );

    // End-to-end offline sysroot test for both hook-udhcpc and hook-iface
    let _guard = ENV_LOCK.lock().unwrap();
    let root = new_test_sysroot("g3_dhcp");
    fs::create_dir_all(root.join("sys/class/net/pon.45")).unwrap();
    fs::write(
        root.join("etc/config/zte_iptv"),
        "config iptv 'main'\n\
         \toption enabled '1'\n\
         \toption mode 'ipoe_route'\n\
         \toption dhcp_enable '1'\n\
         \toption pass_iptv_dns '1'\n\
         \toption ip4table '108'\n",
    )
    .unwrap();
    fs::write(
        root.join("etc/config/dhcp"),
        "config dhcp 'zte_iptv_lan'\n\
         \toption interface 'zte_iptv_lan'\n\
         \tlist dhcp_option '43,010203'\n\
         \tlist dhcp_option '6,10.0.0.1'\n\
         \tlist dhcp_option '121,10.0.0.0/8,10.10.20.1'\n\
         \tlist dhcp_option '125,00000de9'\n",
    )
    .unwrap();

    std::env::set_var("ZTE_SYSROOT", &root);
    std::env::remove_var("ZTE_UCI_USE_CLI");

    // 1. hook-udhcpc bound with mixed valid + malicious/IPv6/invalid DNS tokens
    let mut mock = MockRouteBackend::default();
    let env = UdhcpcHookEnv {
        uci_interface: "zte_iptv_wan".into(),
        dev: "pon.45".into(),
        ip: "10.10.20.30".into(),
        subnet: "255.255.255.0".into(),
        mask: "24".into(),
        router: "10.10.20.1".into(),
        staticroutes: String::new(),
        msstaticroutes: String::new(),
        dns: "2001:db8::53 0.0.0.0 202.96.128.86 bad;rm 224.0.0.1 202.96.128.166".into(),
        serverid: "10.10.20.1".into(),
        lease: "3600".into(),
        extra_forbidden_subnets: vec![],
    };
    assert_eq!(hook_udhcpc_with("bound", &env, &mut mock), 0);

    let dhcp_pkg = ferro_common::uci::UciPackage::load(&root, "dhcp").unwrap();
    let opts = dhcp_pkg.get_list("zte_iptv_lan", "dhcp_option");
    assert_eq!(
        opts,
        vec![
            "43,010203",
            "121,10.0.0.0/8,10.10.20.1",
            "125,00000de9",
            "6,202.96.128.86,202.96.128.166",
        ]
    );
    // Idempotent second call returns false (no dnsmasq reload!)
    assert!(!sync_iptv_dhcp_dns_option("202.96.128.86 202.96.128.166"));

    // 2. hook-iface PPPoE ifup updates ONLY 6,* and preserves 43/121/125
    fs::write(
        root.join("etc/config/zte_iptv"),
        "config iptv 'main'\n\
         \toption enabled '1'\n\
         \toption mode 'ipoe_route'\n\
         \toption auth_type 'pppoe'\n\
         \toption dhcp_enable '1'\n\
         \toption pass_iptv_dns '1'\n\
         \toption ip4table '108'\n",
    )
    .unwrap();
    let ppp_env = IfaceHookEnv {
        action: "ifup".into(),
        interface: "zte_iptv_wan".into(),
        device: "pppoe-zte_iptv_wan".into(),
        ubus_wan_json_override: Some(
            r#"{"up":true,"proto":"pppoe","l3_device":"pppoe-zte_iptv_wan","ipv4-address":[{"address":"10.22.33.44","mask":32,"ptp":"10.22.33.1"}],"dns-server":["fe80::1","114.114.114.114","bad-token"]}"#.into(),
        ),
    };
    assert_eq!(hook_iface_with(&ppp_env, &mut mock), 0);
    let dhcp_pkg2 = ferro_common::uci::UciPackage::load(&root, "dhcp").unwrap();
    assert_eq!(
        dhcp_pkg2.get_list("zte_iptv_lan", "dhcp_option"),
        vec![
            "43,010203",
            "121,10.0.0.0/8,10.10.20.1",
            "125,00000de9",
            "6,114.114.114.114",
        ]
    );

    std::env::remove_var("ZTE_SYSROOT");
    let _ = fs::remove_dir_all(&root);
}

/* ---- Group 4: Daemon Init, Public-WAN Guard & nftables Diffing ---- */

#[test]
fn test_w2_g4_daemon_init_public_wan_guard_and_nft_diffing() {
    // 1. Strict netdev name validation
    assert!(is_valid_netdev_name("pon.45"));
    assert!(is_valid_netdev_name("br-iptv"));
    assert!(is_valid_netdev_name("pppoe-zte_iptv_")); // 15 chars
    assert!(!is_valid_netdev_name(""));
    assert!(!is_valid_netdev_name("."));
    assert!(!is_valid_netdev_name(".."));
    assert!(!is_valid_netdev_name("a..b"));
    assert!(!is_valid_netdev_name("a/b"));
    assert!(!is_valid_netdev_name("eth\"0"));
    assert!(!is_valid_netdev_name("eth'0"));
    assert!(!is_valid_netdev_name("eth 0"));
    assert!(!is_valid_netdev_name("-eth0"));
    assert!(!is_valid_netdev_name("0123456789abcdef")); // 16 chars (>15)

    let _guard = ENV_LOCK.lock().unwrap();
    let root = new_test_sysroot("g4_init");
    for d in [
        "pon.45", "pon.51", "br-lan", "eth1.100", "eth2", "wan", "wan6", "wan2", "wan_eth",
        "pppoe-fiber",
    ] {
        fs::create_dir_all(root.join(format!("sys/class/net/{d}"))).unwrap();
    }
    fs::create_dir_all(root.join("proc/net")).unwrap();
    fs::write(
        root.join("proc/net/route"),
        "Iface\tDestination\tGateway\tFlags\tRefCnt\tUse\tMetric\tMask\tMTU\tWindow\tIRTT\n\
         pppoe-fiber\t00000000\t0101010A\t0003\t0\t0\t0\t00000000\t0\t0\t0\n\
         br-lan\t0001A8C0\t00000000\t0001\t0\t0\t0\t00FFFFFF\t0\t0\t0\n",
    )
    .unwrap();
    fs::write(
        root.join("etc/config/network"),
        "config interface 'lan'\n\toption device 'br-lan'\n\toption ipaddr '192.168.1.1/24'\n\
         config interface 'wan'\n\toption device 'pon.41'\n\
         config interface 'wan2'\n\toption device 'eth1.100'\n\
         config interface 'isp_alt'\n\toption device 'eth2'\n\
         config interface 'zte_iptv_wan'\n\toption device 'pon.45'\n\
         config interface 'zte_iptv_mcast'\n\toption device 'pon.51'\n",
    )
    .unwrap();
    fs::write(
        root.join("etc/config/firewall"),
        "config zone\n\toption name 'wan'\n\tlist network 'wan'\n\tlist network 'isp_alt'\n",
    )
    .unwrap();
    fs::write(
        root.join("etc/config/zte_iptv"),
        "config iptv 'main'\n\toption enabled '1'\n\toption mode 'ipoe_wan_only'\n\toption vlan_id '45'\n",
    )
    .unwrap();
    fs::write(
        root.join("etc/config/zte_omcproxy"),
        "config omcproxy 'main'\n\toption enabled '0'\n\toption uplink 'auto'\n\tlist downlink 'lan'\n",
    )
    .unwrap();
    fs::write(
        root.join("etc/config/zte_msd"),
        "config msd 'main'\n\toption enabled '0'\n\toption port '4022'\n",
    )
    .unwrap();

    std::env::set_var("ZTE_SYSROOT", &root);
    std::env::remove_var("ZTE_UCI_USE_CLI");

    // 2. triggers outputs EMPTY when disabled (ZERO network reload trigger!)
    assert_eq!(omc_init_triggers(), "");
    assert_eq!(msd_init_triggers(), "");

    // 3. is_public_wan_dev catches wan, wan6, wan2, wan_eth, wan2 device, wan-zone dev, default-route dev
    let ubus = vec![UbusIfaceInfo {
        interface: "wan".into(),
        device: "pon.41".into(),
        l3_device: "pppoe-wan".into(),
    }];
    for blocked in [
        "wan",
        "wan6",
        "wan2",
        "wan_eth",
        "eth1.100",
        "eth2",
        "pppoe-fiber",
        "pppoe-wan",
    ] {
        assert!(
            is_public_wan_dev(None, blocked, &ubus),
            "{blocked} must be blocked as public WAN"
        );
    }
    assert!(!is_public_wan_dev(Some("zte_iptv_wan"), "pon.45", &ubus));
    assert!(!is_public_wan_dev(Some("zte_iptv_mcast"), "pon.51", &ubus));

    // 4. MSD blocks public WAN across ALL 3 roles (mdev, idev, udev)!
    fs::write(
        root.join("etc/config/zte_msd"),
        "config msd 'main'\n\
         \toption enabled '1'\n\
         \toption mcast_iface 'eth1.100'\n\
         \toption igmp_iface 'wan_eth'\n\
         \toption ucast_iface 'pppoe-fiber'\n\
         \toption enable_fcc '1'\n",
    )
    .unwrap();
    let msd_trig = msd_init_triggers();
    assert!(msd_trig.contains("cfg:network\n"));
    assert!(msd_trig.contains("if:eth1.100\n"));
    assert!(msd_trig.contains("if:wan_eth\n"));
    assert!(msd_trig.contains("if:pppoe-fiber\n"));

    let mut fw4_reloads = 0usize;
    let res_blocked = msd_init_prepare_with(&ubus, &mut || fw4_reloads += 1).unwrap();
    assert_eq!(res_blocked, PrepareOutcome::Standby);
    assert!(!root.join(MSD_NFT_IN.trim_start_matches('/')).exists());

    // 5. MSD valid prepare + legacy cleanup + content-diffed nftables + runtime.cfg round-trip!
    let legacy_msd = root.join(MSD_LEGACY_NFT_IN.trim_start_matches('/'));
    fs::create_dir_all(legacy_msd.parent().unwrap()).unwrap();
    fs::write(&legacy_msd, "stale\n").unwrap();
    fs::write(
        root.join("etc/config/zte_msd"),
        "config msd 'main'\n\
         \toption enabled '1'\n\
         \toption port '4022'\n\
         \toption bind_scope 'lan'\n\
         \toption mcast_iface 'pon.51'\n\
         \toption igmp_iface 'pon.45'\n\
         \toption ucast_iface 'pon.45'\n\
         \toption enable_fcc '1'\n\
         \toption bind_cpu 'cpu1'\n\
         \toption token 'sec123'\n",
    )
    .unwrap();
    fw4_reloads = 0;
    let res_ok = msd_init_prepare_with(&ubus, &mut || fw4_reloads += 1).unwrap();
    assert_eq!(
        res_ok,
        PrepareOutcome::Ready {
            netdevs: vec!["pon.51".into(), "pon.45".into()]
        }
    );
    assert_eq!(fw4_reloads, 1, "first prepare writes .nft and reloads fw4 once");
    assert!(!legacy_msd.exists(), "legacy chain-prepend hook must be removed");
    let msd_nft = fs::read_to_string(root.join(MSD_NFT_IN.trim_start_matches('/'))).unwrap();
    assert!(msd_nft.contains("udp dport 32000-51999"), "FCC range must match hub.rs: {msd_nft}");

    // Second identical prepare -> ZERO fw4 reloads!
    let _ = msd_init_prepare_with(&ubus, &mut || fw4_reloads += 1).unwrap();
    assert_eq!(fw4_reloads, 1, "unchanged .nft must NOT trigger fw4 reload");

    // Round-trip MSD runtime.cfg via `--from-state`!
    let msd_cfg_path = root.join(MSD_RUNTIME_CFG.trim_start_matches('/'));
    let parsed_msd = parse_msd_args(&[
        "--from-state".into(),
        msd_cfg_path.to_string_lossy().into_owned(),
    ])
    .expect("msd --from-state round-trip");
    assert_eq!(parsed_msd.bind_ip, "192.168.1.1");
    assert_eq!(parsed_msd.bind_port, 4022);
    assert_eq!(parsed_msd.mcast_ifname, "pon.51");
    assert_eq!(parsed_msd.igmp_ifname, "pon.45");
    assert_eq!(parsed_msd.ucast_ifname, "pon.45");
    assert_eq!(parsed_msd.bind_cpu, 1);
    assert_eq!(parsed_msd.token, "sec123");

    // Stop runs fw4 reload iff a file was deleted; 2nd stop -> 0 reloads!
    assert_eq!(msd_init_stop_with(&mut || fw4_reloads += 1), 0);
    assert_eq!(fw4_reloads, 2);
    assert_eq!(msd_init_stop_with(&mut || fw4_reloads += 1), 0);
    assert_eq!(fw4_reloads, 2, "stop on already-clean state must NOT reload fw4");

    // 6. OMCProxy prepare + legacy cleanup + content-diffed nftables + runtime.cfg round-trip!
    for lp in [OMC_LEGACY_NFT_IN, OMC_LEGACY_NFT_FWD] {
        let p = root.join(lp.trim_start_matches('/'));
        fs::create_dir_all(p.parent().unwrap()).unwrap();
        fs::write(&p, "stale\n").unwrap();
    }
    fs::write(
        root.join("etc/config/zte_omcproxy"),
        "config omcproxy 'main'\n\
         \toption enabled '1'\n\
         \toption uplink 'zte_iptv_mcast'\n\
         \toption igmp_uplink 'zte_iptv_wan'\n\
         \tlist downlink 'lan'\n\
         \toption igmp_version '2'\n\
         \toption quickleave '1'\n\
         \toption query_interval '45'\n\
         \toption robustness '3'\n\
         \toption ipv6_scope 'site'\n",
    )
    .unwrap();
    let mut omc_fw4 = 0usize;
    let omc_res = omc_init_prepare_with(&ubus, &mut || omc_fw4 += 1).unwrap();
    assert_eq!(
        omc_res,
        PrepareOutcome::Ready {
            netdevs: vec!["pon.51".into(), "pon.45".into(), "br-lan".into()]
        }
    );
    assert_eq!(omc_fw4, 1);
    assert!(!root.join(OMC_LEGACY_NFT_IN.trim_start_matches('/')).exists());
    assert!(!root.join(OMC_LEGACY_NFT_FWD.trim_start_matches('/')).exists());
    let omc_in = fs::read_to_string(root.join(OMC_NFT_IN.trim_start_matches('/'))).unwrap();
    let omc_fwd = fs::read_to_string(root.join(OMC_NFT_FWD.trim_start_matches('/'))).unwrap();
    assert!(omc_in.contains("allow asymmetric IGMP uplink"));
    assert!(omc_fwd.contains("meta nfproto ipv6"));
    // Second identical prepare -> 0 extra fw4 reloads
    let _ = omc_init_prepare_with(&ubus, &mut || omc_fw4 += 1).unwrap();
    assert_eq!(omc_fw4, 1);

    let omc_cfg_path = root.join(OMC_RUNTIME_CFG.trim_start_matches('/'));
    let parsed_omc = parse_omc_args(&[
        "--from-state".into(),
        omc_cfg_path.to_string_lossy().into_owned(),
    ])
    .expect("omc --from-state round-trip");
    assert_eq!(parsed_omc.up_name, "pon.51");
    assert_eq!(parsed_omc.igmp_up_name, "pon.45");
    assert_eq!(parsed_omc.down_names, vec!["br-lan"]);
    assert!(parsed_omc.quickleave);
    assert!(parsed_omc.force_igmpv2);
    assert_eq!(parsed_omc.query_interval, 45);
    assert_eq!(parsed_omc.robustness, 3);
    assert_eq!(parsed_omc.ipv6_min_scope, 0x05);

    assert_eq!(omc_init_stop_with(&mut || omc_fw4 += 1), 0);
    assert_eq!(omc_fw4, 2);
    assert_eq!(omc_init_stop_with(&mut || omc_fw4 += 1), 0);
    assert_eq!(omc_fw4, 2);

    std::env::remove_var("ZTE_SYSROOT");
    let _ = fs::remove_dir_all(&root);
}

/* ---- Group 5: Sysctl & Bridge Reconciliation ---- */

#[test]
fn test_w2_g5_sysctl_and_bridge_reconciliation() {
    // 1. Single force_igmp_version precedence rule
    assert_eq!(resolve_force_igmp_version(true, "2", true, "0"), 2);
    assert_eq!(resolve_force_igmp_version(true, "2", true, "3"), 2);
    assert_eq!(resolve_force_igmp_version(true, "3", true, "2"), 2);
    assert_eq!(resolve_force_igmp_version(false, "2", true, "0"), 0);
    assert_eq!(resolve_force_igmp_version(false, "2", true, "3"), 3);

    let _guard = ENV_LOCK.lock().unwrap();
    let root = new_test_sysroot("g5_sysctl");

    // Seed procfs rp_filter & force_igmp_version files (including sentinel default/rp_filter = 1!)
    for d in ["default", "all", "pon.45", "pon.51", "br-iptv", "br-lan", "pppoe-zte_iptv_wan"] {
        let dir = root.join(format!("proc/sys/net/ipv4/conf/{d}"));
        fs::create_dir_all(&dir).unwrap();
        fs::write(dir.join("rp_filter"), "1\n").unwrap();
        fs::write(dir.join("force_igmp_version"), "2\n").unwrap();
    }
    fs::create_dir_all(root.join("sys/class/net/pon")).unwrap();
    fs::create_dir_all(root.join("sys/class/net/pon.45")).unwrap();
    fs::create_dir_all(root.join("sys/class/net/pon.51")).unwrap();
    fs::create_dir_all(root.join("sys/class/net/br-lan/bridge")).unwrap();
    fs::create_dir_all(root.join("sys/class/net/br-iptv/bridge")).unwrap();
    fs::create_dir_all(root.join("sys/class/net/br-iptv/brif/pon.45")).unwrap();
    fs::create_dir_all(root.join("sys/class/net/br-iptv/brif/pon.51")).unwrap();
    fs::write(root.join("sys/class/net/br-iptv/bridge/multicast_snooping"), "0\n").unwrap();
    fs::write(root.join("sys/class/net/br-iptv/bridge/multicast_querier"), "1\n").unwrap();
    fs::write(root.join("sys/class/net/br-iptv/brif/pon.51/unicast_flood"), "1\n").unwrap();
    fs::write(root.join("sys/class/net/br-iptv/brif/pon.51/learning"), "1\n").unwrap();
    fs::write(root.join("sys/class/net/br-iptv/brif/pon.45/multicast_router"), "1\n").unwrap();
    fs::write(root.join("sys/class/net/br-lan/bridge/multicast_snooping"), "0\n").unwrap();
    fs::write(root.join("sys/class/net/br-lan/bridge/multicast_querier"), "1\n").unwrap();

    fs::write(
        root.join("etc/config/network"),
        "config device\n\toption name 'br-lan'\n\toption type 'bridge'\n\tlist ports 'lan1'\n\tlist ports 'lan2'\n\
         config interface 'lan'\n\toption device 'br-lan'\n\toption ipaddr '192.168.1.1/24'\n\
         config device 'zte_iptv_wan_dev'\n\toption name 'pon.45'\n\
         config device 'zte_iptv_mcast_dev'\n\toption name 'pon.51'\n\
         config interface 'zte_iptv_wan'\n\toption device 'pon.45'\n\toption ip4table '108'\n\
         config interface 'zte_iptv_lan'\n\toption device 'br-iptv'\n",
    )
    .unwrap();
    fs::write(
        root.join("etc/config/zte_iptv"),
        "config iptv 'main'\n\
         \toption enabled '1'\n\
         \toption mode 'ipoe_bridge'\n\
         \toption vlan_id '45'\n\
         \toption mcast_vlan '51'\n\
         \toption auth_type 'pppoe'\n\
         \toption bridge_igmp_snooping '0'\n\
         \toption bridge_router_ipoe '1'\n",
    )
    .unwrap();
    fs::write(
        root.join("etc/config/zte_omcproxy"),
        "config omcproxy 'main'\n\
         \toption enabled '1'\n\
         \toption uplink 'pon.51'\n\
         \tlist downlink 'br-lan'\n\
         \tlist downlink 'br-iptv'\n\
         \toption snooping_guard '1'\n\
         \toption igmp_version '2'\n",
    )
    .unwrap();

    std::env::set_var("ZTE_SYSROOT", &root);
    std::env::remove_var("ZTE_UCI_USE_CLI");

    // A. rp_filter never touches default/rp_filter, clears all/rp_filter, covers pppoe + mcast_subif;
    //    omcproxy snooping_guard=1 does NOT clobber ipoe_bridge bridge_igmp_snooping=0!
    reconcile_iptv_sysctls(&SysctlReconcileOpts {
        extra_rp_devs: &["pon.45", "pon.51", "br-lan"],
        igmp_devs: &["pon.45", "pon.51"],
        omc_down_bridges: &["br-lan", "br-iptv"],
        omc_snooping_guard: true,
        apply_bridge_flags: true,
    });

    assert_eq!(
        fs::read_to_string(root.join("proc/sys/net/ipv4/conf/default/rp_filter")).unwrap().trim(),
        "1",
        "default/rp_filter must NEVER be overwritten!"
    );
    assert_eq!(
        fs::read_to_string(root.join("proc/sys/net/ipv4/conf/all/rp_filter")).unwrap().trim(),
        "0",
        "all/rp_filter must be cleared when IPTV active"
    );
    for d in ["pon.45", "pon.51", "br-iptv", "pppoe-zte_iptv_wan"] {
        assert_eq!(
            fs::read_to_string(root.join(format!("proc/sys/net/ipv4/conf/{d}/rp_filter")))
                .unwrap()
                .trim(),
            "0",
            "{d}/rp_filter must be 0"
        );
    }
    assert_eq!(
        fs::read_to_string(root.join("sys/class/net/br-iptv/bridge/multicast_snooping"))
            .unwrap()
            .trim(),
        "0",
        "ipoe_bridge bridge_igmp_snooping=0 must NEVER be overridden by omcproxy!"
    );
    assert_eq!(
        fs::read_to_string(root.join("sys/class/net/br-lan/bridge/multicast_snooping"))
            .unwrap()
            .trim(),
        "1",
        "br-lan snooping_guard=1 must still apply"
    );
    assert_eq!(
        fs::read_to_string(root.join("sys/class/net/br-iptv/bridge/multicast_querier"))
            .unwrap()
            .trim(),
        "0"
    );

    // B. hook-net restores flags on BOTH br-iptv add AND subif add (plus msd igmp_version=0 reset!)
    fs::write(root.join("sys/class/net/br-iptv/brif/pon.51/learning"), "1\n").unwrap();
    fs::write(root.join("sys/class/net/br-iptv/brif/pon.51/unicast_flood"), "1\n").unwrap();
    fs::write(root.join("proc/sys/net/ipv4/conf/pon.51/rp_filter"), "1\n").unwrap();
    assert_eq!(
        hook_net_with(&NetHookEnv {
            action: "add".into(),
            dev: "pon.51".into(),
        }),
        0
    );
    assert_eq!(
        fs::read_to_string(root.join("sys/class/net/br-iptv/brif/pon.51/learning")).unwrap().trim(),
        "0"
    );
    assert_eq!(
        fs::read_to_string(root.join("sys/class/net/br-iptv/brif/pon.51/unicast_flood"))
            .unwrap()
            .trim(),
        "0"
    );
    assert_eq!(
        fs::read_to_string(root.join("proc/sys/net/ipv4/conf/pon.51/rp_filter")).unwrap().trim(),
        "0"
    );

    // br-iptv recreate in ipoe_route mode with omcproxy on zte_iptv_lan -> multicast_querier=0 (no UCI fight!)
    fs::write(
        root.join("etc/config/zte_iptv"),
        "config iptv 'main'\n\
         \toption enabled '1'\n\
         \toption mode 'ipoe_route'\n\
         \toption vlan_id '45'\n\
         \toption ip4table '109'\n\
         \toption lan_ipaddr '192.168.88.1'\n\
         \toption lan_netmask '255.255.255.0'\n\
         \tlist lan_ports 'lan2'\n",
    )
    .unwrap();
    fs::write(
        root.join("etc/config/zte_omcproxy"),
        "config omcproxy 'main'\n\toption enabled '1'\n\tlist downlink 'zte_iptv_lan'\n",
    )
    .unwrap();
    let mut mock_apply = MockRouteBackend::default();
    let res = apply_config_with(false, &mut mock_apply).expect("apply ipoe_route via UciPackage");
    assert_eq!(res.action, "applied");
    // Verify old table 108 was flushed when ip4table changed 108 -> 109!
    assert!(
        mock_apply.joined_ops().iter().any(|s| s == "flush table 108"),
        "changing ip4table 108->109 must flush old table 108: {:?}",
        mock_apply.joined_ops()
    );
    // Verify UCI network.zte_iptv_br.multicast_querier == '0' when omcproxy manages br-iptv!
    let net_after = ferro_common::uci::UciPackage::load(&root, "network").unwrap();
    assert_eq!(
        net_after.get("zte_iptv_br", "multicast_querier"),
        Some("0"),
        "apply must set UCI multicast_querier=0 when omcproxy active on br-iptv"
    );
    // And hook-net on br-iptv add keeps multicast_querier=0!
    fs::write(root.join("sys/class/net/br-iptv/bridge/multicast_querier"), "1\n").unwrap();
    assert_eq!(
        hook_net_with(&NetHookEnv {
            action: "add".into(),
            dev: "br-iptv".into(),
        }),
        0
    );
    assert_eq!(
        fs::read_to_string(root.join("sys/class/net/br-iptv/bridge/multicast_querier"))
            .unwrap()
            .trim(),
        "0"
    );

    std::env::remove_var("ZTE_SYSROOT");
    let _ = fs::remove_dir_all(&root);
}

/* ---- Group 6: Daemon Regression Tests ---- */

#[test]
fn test_w2_g6_daemon_regressions_http_crlf_mfcs6_bind_cpu_and_bind_scope() {
    // 1. set_http_error emits strict CRLF status line (NO bare \n before \r\n!)
    let resp = format_http_error_response(403, "Forbidden (Invalid Token)\n");
    let (status_line, rest) = resp.split_once("\r\n").expect("CRLF status line");
    assert_eq!(status_line, "HTTP/1.1 403 Forbidden (Invalid Token)");
    assert!(!status_line.contains('\n'), "status line must contain zero bare LF");
    assert!(rest.contains("Content-Length: 26\r\n"));
    assert!(rest.ends_with("\r\n\r\nForbidden (Invalid Token)\n"));

    let resp_404 = format_http_error_response(404, "Not Found\n");
    assert!(resp_404.starts_with("HTTP/1.1 404 Not Found\r\n"));
    #[cfg(target_os = "linux")]
    {
        let mut cli = crate::msd::http::HttpClient::new(0, -1, Ipv4Addr::new(192, 168, 1, 50), 0, 1);
        cli.set_http_error(-1, 404, "Not Found\n");
        let cli_resp = String::from_utf8(cli.hdr_buf.clone()).unwrap();
        assert!(cli_resp.starts_with("HTTP/1.1 404 Not Found\r\n"));
    }

    // 2. IPv6 mfcs6 300s idle expiry
    let mut ocfg = OmcConfig::default();
    ocfg.up_name = "pon.45".into();
    ocfg.down_names = vec!["br-lan".into()];
    ocfg.status_path.clear();
    let downs = vec![DownlinkIface {
        name: "br-lan".into(),
        ifindex: 5,
        vif4: 1,
        mif6: 1,
        addr4: Ipv4Addr::new(192, 168, 1, 1),
        addr6_ll: Some("fe80::1".parse().unwrap()),
    }];
    let mut ort = OmcRuntime::new(ocfg, 3, downs);
    ort.mfcs6[0].used = true;
    ort.mfcs6[0].src = "2001:db8::1".parse().unwrap();
    ort.mfcs6[0].grp = "ff0e::101".parse().unwrap();
    ort.mfcs6[0].last_active_sec = 100;
    ort.expire_idle_mfcs_v6(400);
    assert!(ort.mfcs6[0].used, "entry at exact 300s boundary remains active");
    ort.expire_idle_mfcs_v6(401);
    assert!(!ort.mfcs6[0].used, "entry idle >300s must be expired");

    // 3. bind_cpu parses cpu0/cpu1/1 properly; CLI `-C cpu1` sets bind_cpu=1
    assert_eq!(parse_bind_cpu_cli("cpu0"), 0);
    assert_eq!(parse_bind_cpu_cli("cpu1"), 1);
    assert_eq!(parse_bind_cpu_cli("1"), 1);
    assert_eq!(parse_bind_cpu_cli("0"), 0);
    assert_eq!(parse_bind_cpu_cli("-1"), -1);
    assert_eq!(parse_bind_cpu_cli("bogus"), -1);
    assert_eq!(parse_bind_cpu_uci("0"), -1);
    assert_eq!(parse_bind_cpu_uci(""), -1);
    assert_eq!(parse_bind_cpu_uci("cpu0"), 0);
    assert_eq!(parse_bind_cpu_uci("cpu1"), 1);
    assert_eq!(parse_bind_cpu_uci("1"), 1);

    let mcfg_cpu = parse_msd_args(&["-C".into(), "cpu1".into()]).unwrap();
    assert_eq!(mcfg_cpu.bind_cpu, 1);

    // 4. bind_scope=lan & -b invalid fail closed instead of 0.0.0.0 fallback!
    assert!(parse_msd_args(&["-b".into(), "192.168.1.1 10.0.0.1".into()]).is_err());
    assert!(parse_msd_args(&["-b".into(), "not-an-ip".into()]).is_err());

    let _guard = ENV_LOCK.lock().unwrap();
    let root = new_test_sysroot("g6_bind");
    fs::write(
        root.join("etc/config/network"),
        "config interface 'lan'\n\toption ipaddr '192.168.1.1/24 10.0.0.1/24'\n",
    )
    .unwrap();
    std::env::set_var("ZTE_SYSROOT", &root);
    std::env::remove_var("ZTE_UCI_USE_CLI");
    assert!(
        resolve_msd_bind_ip("lan").is_err(),
        "multi-IP lan_ip must fail closed under bind_scope=lan"
    );
    fs::write(
        root.join("etc/config/network"),
        "config interface 'lan'\n\toption ipaddr 'invalid-ip'\n",
    )
    .unwrap();
    assert!(
        resolve_msd_bind_ip("lan").is_err(),
        "invalid lan_ip must fail closed under bind_scope=lan"
    );
    std::env::remove_var("ZTE_SYSROOT");
    let _ = fs::remove_dir_all(&root);

    // 5. New CtlCommand subcommands + state format round-trips
    assert_eq!(
        parse_ctl_command(&["zte-iptv-ctl".into(), "hook-iface".into()]).unwrap(),
        CtlCommand::HookIface
    );
    assert_eq!(
        parse_ctl_command(&["zte-iptv-ctl".into(), "hook-net".into()]).unwrap(),
        CtlCommand::HookNet
    );
    assert_eq!(
        parse_ctl_command(&["zte-iptv-ctl".into(), "hook-udhcpc".into(), "bound".into()]).unwrap(),
        CtlCommand::HookUdhcpc("bound".into())
    );
    assert_eq!(
        parse_ctl_command(&["zte-iptv-ctl".into(), "omc-init".into(), "prepare".into()]).unwrap(),
        CtlCommand::OmcInit(DaemonInitAction::Prepare)
    );
    assert_eq!(
        parse_ctl_command(&["zte-iptv-ctl".into(), "msd-init".into(), "triggers".into()]).unwrap(),
        CtlCommand::MsdInit(DaemonInitAction::Triggers)
    );
    let state_txt = format_msd_state(&MsdConfig::default());
    assert!(state_txt.contains("bind_ip=0.0.0.0\n"));
    let omc_txt = format_omc_state(&OmcConfig {
        up_name: "pon.45".into(),
        down_names: vec!["br-lan".into()],
        ..Default::default()
    });
    assert!(omc_txt.contains("up=pon.45\n"));
}

/* ---- Group 7: Carbon Hostile-Audit Regression Tests (#1307 P1 Fixes) ---- */

#[test]
fn test_w2_g7_utf8_truncation_safety_and_runtime_cfg_crlf_injection() {
    use crate::msd::proto::parse_msd_state_str;

    // 1. Multi-byte UTF-8 straddling exact byte limits (15, 95, 127, 511) must NEVER panic!
    let utf8_95 = format!("{}中", "a".repeat(94)); // '中' spans bytes 94..97 (straddles 95!)
    let trunc_95 = sanitize_and_truncate_utf8(&utf8_95, 95);
    assert_eq!(trunc_95.len(), 94);
    assert_eq!(trunc_95, "a".repeat(94));

    let utf8_511 = format!("rtsp://10.0.0.1:554/{}汉", "p".repeat(490)); // spans byte 511!
    assert!(utf8_511.len() > 511);
    let parsed_url = parse_rtsp_url(&utf8_511).expect("parse_rtsp_url must not panic on UTF-8");
    assert!(parsed_url.uri.len() <= 511);
    assert!(!parsed_url.uri.contains('\r') && !parsed_url.uri.contains('\n'));

    // Upstream RTSP server sending UTF-8 Location (>511B) & Session (>127B) headers
    let loc_hdr = format!("rtsp://10.1.2.3:554/{}字", "x".repeat(490));
    let sess_hdr = format!("{}秒", "s".repeat(126)); // straddles byte 127!
    let rtsp_raw = format!(
        "RTSP/1.0 302 Moved\r\nLocation: {loc_hdr}\r\nSession: {sess_hdr};timeout=60\r\nContent-Length: 0\r\n\r\n"
    );
    let rtsp_resp = parse_rtsp_response(rtsp_raw.as_bytes()).expect("UTF-8 RTSP headers");
    assert!(rtsp_resp.location.as_ref().unwrap().len() <= 511);
    assert!(rtsp_resp.session_id.as_ref().unwrap().len() <= 127);

    // CLI args with multi-byte UTF-8 straddling byte 15 & byte 95 must never panic
    let utf8_15 = format!("{}网", "e".repeat(14)); // straddles 15!
    let ocfg = parse_omc_args(&["-u".into(), utf8_15.clone(), "-d".into(), utf8_15.clone()])
        .expect("omcproxy CLI UTF-8 must not panic");
    assert_eq!(ocfg.up_name.len(), 14);

    let mcfg_cli = parse_msd_args(&[
        "-m".into(),
        utf8_15,
        "-U".into(),
        utf8_95.clone(),
        "-k".into(),
        utf8_95,
    ])
    .expect("msd CLI UTF-8 must not panic");
    assert_eq!(mcfg_cli.mcast_ifname.len(), 14);
    assert_eq!(mcfg_cli.rtsp_ua.len(), 94);
    assert_eq!(mcfg_cli.token.len(), 94);

    // 2. CRLF / newline injection in rtsp_ua & token MUST be stripped before writing runtime.cfg
    //    so attacker cannot inject `bind_ip=0.0.0.0` or extra RTSP headers!
    let mut injected = MsdConfig::default();
    injected.bind_ip = "192.168.1.1".into();
    injected.rtsp_ua = "Lavf/60\r\nX-Injected: 1\nbind_ip=0.0.0.0".into();
    injected.token = "tok\nbind_ip=0.0.0.0\r\nport=1".into();
    let state_text = format_msd_state(&injected);
    assert!(!state_text.contains("\nbind_ip=0.0.0.0"), "newline must not inject runtime.cfg keys: {state_text}");
    assert!(!state_text.contains("X-Injected: 1\n"));
    let roundtrip = parse_msd_state_str(&state_text).expect("sanitized state must parse");
    assert_eq!(roundtrip.bind_ip, "192.168.1.1");
    assert!(!roundtrip.rtsp_ua.contains('\r') && !roundtrip.rtsp_ua.contains('\n'));
    assert!(!roundtrip.token.contains('\r') && !roundtrip.token.contains('\n'));

    // Also test UTF-8 straddling byte 95 directly in parse_msd_state_str
    let utf8_state = format!("bind_ip=192.168.1.1\nrtsp_ua={}中\ntoken={}中\n", "a".repeat(94), "b".repeat(94));
    let parsed_utf8 = parse_msd_state_str(&utf8_state).expect("parse_msd_state_str UTF-8");
    assert_eq!(parsed_utf8.rtsp_ua.len(), 94);
    assert_eq!(parsed_utf8.token.len(), 94);
}

#[test]
fn test_w2_g7_udhcpc_renew_onlink_to_gatewayed_no_wildcard_del_clobber() {
    let _guard = ENV_LOCK.lock().unwrap();
    let root = new_test_sysroot("g7_renew_onlink");
    fs::create_dir_all(root.join("sys/class/net/br-iptv")).unwrap();
    fs::create_dir_all(root.join("sys/class/net/pon.45")).unwrap();
    fs::write(
        root.join("etc/config/zte_iptv"),
        "config iptv 'main'\n\
         \toption enabled '1'\n\
         \toption mode 'ipoe_route'\n\
         \toption vlan_id '45'\n\
         \toption ip4table '108'\n\
         \toption lan_ipaddr '192.168.88.1'\n\
         \toption lan_netmask '255.255.255.0'\n\
         \toption sync_opt121_main '1'\n",
    )
    .unwrap();
    fs::write(
        root.join("etc/config/network"),
        "config interface 'lan'\n\toption device 'br-lan'\n\toption ipaddr '192.168.1.1/24'\n",
    )
    .unwrap();

    std::env::set_var("ZTE_SYSROOT", &root);
    std::env::remove_var("ZTE_UCI_USE_CLI");

    // 1. Initial bound: 10.10.0.0/16 is ON-LINK (0.0.0.0), plus 172.16.0.0/12 via 10.20.0.1
    let mut mock = MockRouteBackend::default();
    let env_bound = UdhcpcHookEnv {
        uci_interface: "zte_iptv_wan".into(),
        dev: "pon.45".into(),
        ip: "10.10.20.30".into(),
        subnet: "255.255.255.0".into(),
        mask: "24".into(),
        router: String::new(),
        staticroutes: "10.10.0.0/16 0.0.0.0 172.16.0.0/12 10.20.0.1".into(),
        msstaticroutes: String::new(),
        dns: String::new(),
        serverid: "10.10.20.1".into(),
        lease: "3600".into(),
        extra_forbidden_subnets: vec![],
    };
    assert_eq!(hook_udhcpc_with("bound", &env_bound, &mut mock), 0);

    // 2. Renew: 10.10.0.0/16 transitions ON-LINK (0.0.0.0) -> GATEWAYED (via 10.20.0.1),
    //    and 172.16.0.0/12 is dropped.
    mock.ops.clear();
    let mut env_renew = env_bound.clone();
    env_renew.staticroutes = "10.10.0.0/16 10.20.0.1".into();
    assert_eq!(hook_udhcpc_with("renew", &env_renew, &mut mock), 0);

    let ops = mock.joined_ops();
    // Newly replaced route MUST be installed in both Table 108 and main
    assert!(
        ops.iter().any(|s| s == "replace 10.10.0.0/16 via 10.20.0.1 dev pon.45 src 10.10.20.30 table 108"),
        "expected Table 108 replace: {ops:?}"
    );
    assert!(
        ops.iter().any(|s| s == "replace 10.10.0.0/16 via 10.20.0.1 dev pon.45 src 10.10.20.30 metric 208"),
        "expected main replace: {ops:?}"
    );
    // CRITICAL: ZERO post-replace `del 10.10.0.0/16` commands (wildcard del would clobber it!)
    assert!(
        !ops.iter().any(|s| s.starts_with("del 10.10.0.0/16 ")),
        "MUST NOT emit post-replace del for transitioned 10.10.0.0/16: {ops:?}"
    );
    // Meanwhile, genuinely dropped 172.16.0.0/12 MUST still be pruned in both Table 108 & main!
    assert!(
        ops.iter().any(|s| s == "del 172.16.0.0/12 via 10.20.0.1 dev pon.45 table 108"),
        "dropped 172.16.0.0/12 must be pruned from Table 108: {ops:?}"
    );
    assert!(
        ops.iter().any(|s| s == "del 172.16.0.0/12 via 10.20.0.1 dev pon.45 metric 208"),
        "dropped 172.16.0.0/12 must be pruned from main: {ops:?}"
    );

    // 3. Also verify 0.0.0.0/0 -> Option 3 `default` transition (canonicalized dst, metric 0)
    //    emits zero post-replace `del 0.0.0.0/0` clobber!
    let mut env_def_opt121 = env_bound.clone();
    env_def_opt121.staticroutes = "0.0.0.0/0 10.20.0.1".into();
    assert_eq!(hook_udhcpc_with("renew", &env_def_opt121, &mut mock), 0);

    mock.ops.clear();
    let mut env_def_opt3 = env_bound.clone();
    env_def_opt3.staticroutes.clear();
    env_def_opt3.router = "10.20.0.2".into();
    assert_eq!(hook_udhcpc_with("renew", &env_def_opt3, &mut mock), 0);
    let ops_def = mock.joined_ops();
    assert!(
        ops_def.iter().any(|s| s == "replace default via 10.20.0.2 dev pon.45 src 10.10.20.30 table 108"),
        "expected default replace: {ops_def:?}"
    );
    assert!(
        !ops_def.iter().any(|s| s.starts_with("del 0.0.0.0/0 ") || s.starts_with("del default ")),
        "0.0.0.0/0 -> default at metric 0 must not clobber newly replaced default: {ops_def:?}"
    );

    std::env::remove_var("ZTE_SYSROOT");
    let _ = fs::remove_dir_all(&root);
}
