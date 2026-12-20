// SPDX-License-Identifier: GPL-2.0-only
//! FerroOS 4.0 deterministic control-plane API daemon library (`ferro-apid`).
//!
//! Zero external crates, zero AI / zero MCP:
//! - HTTP/1.1 over Unix Domain Socket (`UnixListener`)
//! - `HttpOnly; SameSite=Strict; Secure` cookie auth + Origin/Host & CSRF write guard
//! - WHATWG EventSource SSE bus (`/api/v2/stream`) with `Last-Event-ID` & slow-client isolation
//! - Unified TTL-shared truth snapshot with strict `hw=0` anti-fake-green-light guard
//! - Five-dimensional deterministic execution receipts (`Receipt5D`)
//! - Unattended 1 Hz RAM-only 128B blackbox recorder integration (`zwrt-flight`)

pub mod auth;
pub mod crypto;
pub mod http;
pub mod receipt;
pub mod server;
pub mod snapshot;
pub mod sse;

pub use auth::{
    extract_cookie, has_forbidden_query_token, validate_same_origin, AuthConfig, AuthEngine,
    AuthError, SessionRecord, CSRF_HEADER_NAME, SESSION_COOKIE_NAME,
};
pub use crypto::{
    bytes_to_hex, ct_eq, hash_password_salted, hmac_sha256, random_bytes_32, random_hex_token,
    sha256, verify_password_salted,
};
pub use http::{extract_json_string, HttpRequest, HttpResponse, MAX_BODY_BYTES, MAX_HEADER_BYTES};
pub use receipt::{DimStatus, EvidenceLevel, ExecutionStage, Freshness, Receipt5D, SupportLevel};
pub use server::{ApidConfig, ApidHandle, ApidServer, DEFAULT_UNIX_SOCK_PATH};
pub use snapshot::{
    scan_conntrack_bounded, BoardCapabilities, ConntrackScan, SharedSnapshotCache, TruthSnapshot,
    DEFAULT_CONNTRACK_SCAN_CAP, DEFAULT_SNAPSHOT_TTL_MS, MAX_HW_RATE_SLOTS,
};
pub use sse::{
    format_sse_frame, SseBus, SseCloseReason, SseEvent, SseRecv, SseSubscribeError,
    SseSubscription, DEFAULT_CLIENT_QUEUE_CAP, DEFAULT_MAX_SSE_CLIENTS, DEFAULT_SSE_RETRY_MS,
};

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::io::{BufRead, BufReader, Read, Write};
    use std::os::unix::net::UnixStream;
    use std::path::{Path, PathBuf};
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Arc;
    use std::thread;
    use std::time::{Duration, Instant};

    fn make_test_dir(tag: &str) -> PathBuf {
        // Keep socket path short (<104 chars for macOS/Linux sun_path limit)
        let p = PathBuf::from(format!("/tmp/fa4_{}_{}", std::process::id(), tag));
        let _ = fs::remove_dir_all(&p);
        fs::create_dir_all(&p).unwrap();
        p
    }

    fn setup_sysroot(root: &Path, compat: &str, conntrack: &str, zcam_ready: bool) {
        fs::create_dir_all(root.join("proc/device-tree")).unwrap();
        fs::create_dir_all(root.join("proc/net")).unwrap();
        fs::create_dir_all(root.join("proc/sys/kernel/random")).unwrap();
        fs::create_dir_all(root.join("sys/devices/platform/19000000.ethernet")).unwrap();
        fs::create_dir_all(root.join("sys/block/zram0")).unwrap();

        fs::write(
            root.join("proc/device-tree/compatible"),
            format!("{compat}\0zte,zx279133\0"),
        )
        .unwrap();
        fs::write(
            root.join("proc/meminfo"),
            "MemTotal:        405504 kB\nMemAvailable:    256000 kB\n",
        )
        .unwrap();
        fs::write(root.join("sys/block/zram0/mm_stat"), "8192000 2048000 4194304 0 0 0 0\n")
            .unwrap();
        fs::write(
            root.join("sys/devices/platform/19000000.ethernet/offload_summary"),
            format!(
                "version=1 generation=4 ready={} zcam_used=42 zcam_capacity=5120 error=0\n",
                if zcam_ready { 1 } else { 0 }
            ),
        )
        .unwrap();
        fs::write(root.join("proc/net/nf_conntrack"), conntrack).unwrap();
        fs::write(
            root.join("proc/net/netstat"),
            "TcpExt: SyncookiesSent TCPOFOQueue\nTcpExt: 0 120\n",
        )
        .unwrap();
        fs::write(
            root.join("proc/sys/kernel/random/boot_id"),
            "11111111-2222-3333-4444-555555555555\n",
        )
        .unwrap();
    }

    fn send_raw_uds(sock: &Path, req: &str) -> String {
        let mut s = UnixStream::connect(sock).expect("connect uds");
        s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        s.set_write_timeout(Some(Duration::from_secs(5))).unwrap();
        s.write_all(req.as_bytes()).unwrap();
        s.flush().unwrap();
        let mut resp = String::new();
        s.read_to_string(&mut resp).unwrap();
        resp
    }

    fn parse_cookie_and_csrf(login_resp: &str) -> (String, String) {
        let cookie_line = login_resp
            .lines()
            .find(|l| l.to_ascii_lowercase().starts_with("set-cookie:"))
            .expect("Set-Cookie header present");
        let val = cookie_line.split_once(':').unwrap().1.trim();
        let sid_kv = val.split(';').next().unwrap().trim().to_string();
        let body = login_resp.split_once("\r\n\r\n").unwrap().1;
        let csrf = extract_json_string(body, "csrf_token").expect("csrf_token in login body");
        (sid_kv, csrf)
    }

    fn login_helper(sock: &Path, password: &str) -> (String, String, String) {
        let body = format!("{{\"username\":\"root\",\"password\":\"{password}\"}}");
        let req = format!(
            "POST /api/v2/auth/login HTTP/1.1\r\n\
             Host: 192.168.100.1\r\n\
             Origin: https://192.168.100.1\r\n\
             X-Forwarded-Proto: https\r\n\
             X-Forwarded-Host: 192.168.100.1\r\n\
             Content-Type: application/json\r\n\
             Content-Length: {}\r\n\r\n{}",
            body.len(),
            body
        );
        let resp = send_raw_uds(sock, &req);
        assert!(resp.starts_with("HTTP/1.1 200 OK"), "login failed: {resp}");
        let (cookie, csrf) = parse_cookie_and_csrf(&resp);
        (resp, cookie, csrf)
    }

    #[test]
    fn crypto_sha256_and_hmac_match_nist_vectors() {
        let digest = sha256(b"abc");
        assert_eq!(
            bytes_to_hex(&digest),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        // RFC 4231 Test Case 2: key = "Jefe", data = "what do ya want for nothing?"
        let mac = hmac_sha256(b"Jefe", b"what do ya want for nothing?");
        assert_eq!(
            bytes_to_hex(&mac),
            "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"
        );
    }

    #[test]
    fn receipt_5d_enforces_weakest_dimension_and_prevents_fake_green() {
        let all_ok = Receipt5D {
            config_saved: DimStatus::Ok,
            runtime_applied: DimStatus::Ok,
            hw_programmed: DimStatus::Ok,
            evidence_verified: DimStatus::Ok,
            rollback_ready: DimStatus::Ok,
            stage: ExecutionStage::Proven,
            evidence: EvidenceLevel::Direct,
            freshness: Freshness::Fresh,
            support: SupportLevel::Supported,
            summary: "verified".to_string(),
        };
        assert_eq!(all_ok.top_level_status(), DimStatus::Ok);
        assert!(all_ok.is_green());

        // Single Unknown evidence_verified destroys green status
        let mut unknown_ev = all_ok.clone();
        unknown_ev.evidence_verified = DimStatus::Unknown;
        assert_eq!(unknown_ev.top_level_status(), DimStatus::Unknown);
        assert!(!unknown_ev.is_green());

        // Direct + Experimental must render Experimental, NOT Ok (GPT §4.4 precedence)
        let mut exp = all_ok.clone();
        exp.support = SupportLevel::Experimental;
        assert_eq!(exp.top_level_status(), DimStatus::Experimental);
        assert!(!exp.is_green());

        // Unsupported outranks Failed and everything else
        let mut unsup = all_ok.clone();
        unsup.hw_programmed = DimStatus::Failed;
        unsup.support = SupportLevel::Unsupported;
        assert_eq!(unsup.top_level_status(), DimStatus::Unsupported);
    }

    #[test]
    fn truth_snapshot_hw_zero_never_fabricates_100_percent_or_green() {
        let dir = make_test_dir("hw0");
        let ct = "ipv4 2 tcp 6 59 ESTABLISHED [OFFLOAD]\n\
                  ipv4 2 tcp 6 59 ESTABLISHED [OFFLOAD]\n\
                  ipv4 2 udp 17 29 [OFFLOAD]\n";
        setup_sysroot(&dir, "zte,g100s-17n3", ct, true);

        let snap = TruthSnapshot::collect(Some(&dir), 1, 2000, 1000);
        assert!(snap.conntrack.complete);
        assert_eq!(snap.conntrack.total, 3);
        assert_eq!(snap.conntrack.hw_offload, 0);
        assert_eq!(snap.conntrack.sw_offload, 3);
        assert_eq!(snap.hw_offload_pct, Some(0.0));
        assert_eq!(snap.byte_offload_pct, None);
        assert!(!snap.offload_receipt.is_green());
        assert_eq!(snap.offload_receipt.top_level_status(), DimStatus::Degraded);

        let json = snap.to_json(0, snap.sampled_at_ms);
        assert!(json.contains("\"hw_offload_pct\":0.00"));
        assert!(json.contains("\"byte_offload_pct\":null"));
        assert!(json.contains("\"is_green\":false"));

        // Truncated conntrack must yield Unknown (null), never a partial ratio
        let trunc = TruthSnapshot::collect(Some(&dir), 2, 2000, 2);
        assert!(!trunc.conntrack.complete);
        assert_eq!(trunc.hw_offload_pct, None);
        assert_eq!(trunc.evidence_state, EvidenceLevel::Unknown);
        assert!(!trunc.offload_receipt.is_green());

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn e2e_uds_four_concurrent_sse_parallel_rest_csrf_logout_slow_client_and_restart() {
        let dir = make_test_dir("e2e");
        let sysroot = dir.join("sys");
        let sock = dir.join("apid.sock");
        let ct = "ipv4 2 tcp 6 59 ESTABLISHED [OFFLOAD] [HW_OFFLOAD]\n\
                  ipv4 2 tcp 6 59 ESTABLISHED [OFFLOAD]\n";
        setup_sysroot(&sysroot, "zte,g100p-17n6", ct, true);

        let cfg = ApidConfig {
            socket_path: sock.clone(),
            sysroot: Some(sysroot.clone()),
            auth: AuthConfig::with_password("root", "S3cretFerro!"),
            snapshot_ttl_ms: 5000,
            conntrack_scan_cap: 1024,
            blackbox_interval_ms: 40,
            sse_heartbeat_ms: 500,
            max_sse_clients: 8,
            sse_client_queue: 6,
            boot_id: "test-boot-e2e".to_string(),
        };

        let handle = ApidServer::start(cfg.clone()).expect("start ferro-apid");

        // Wait briefly so unattended 1 Hz blackbox collects frames even with 0 SSE viewers
        thread::sleep(Duration::from_millis(140));
        assert!(
            handle.blackbox_len() >= 2,
            "unattended blackbox must sample with 0 viewers"
        );
        assert_eq!(handle.blackbox_nand_writes(), 0);

        // 1. Unauthenticated healthz works; protected overview requires cookie; /api/v2/mcp is 404
        let health = send_raw_uds(&sock, "GET /api/v2/healthz HTTP/1.1\r\nHost: router\r\n\r\n");
        assert!(health.starts_with("HTTP/1.1 200 OK"));
        assert!(health.contains("\"service\":\"ferro-apid\""));

        let unauth_ov = send_raw_uds(&sock, "GET /api/v2/overview HTTP/1.1\r\nHost: router\r\n\r\n");
        assert!(unauth_ov.starts_with("HTTP/1.1 401 "));

        // Query-string token auth MUST be rejected with 401 query_token_forbidden
        let query_tok = send_raw_uds(
            &sock,
            "GET /api/v2/stream?token=leaked123 HTTP/1.1\r\nHost: router\r\n\r\n",
        );
        assert!(query_tok.starts_with("HTTP/1.1 401 "));
        assert!(query_tok.contains("query_token_forbidden"));

        // 2. Login issues HttpOnly; SameSite=Strict; Secure cookie + CSRF token
        let (login_resp, cookie_a, csrf_a) = login_helper(&sock, "S3cretFerro!");
        assert!(login_resp.contains("HttpOnly"));
        assert!(login_resp.contains("SameSite=Strict"));
        assert!(login_resp.contains("Secure"));

        // Second independent user session for slow-client isolation / logout isolation
        let (_login_b, cookie_b, _csrf_b) = login_helper(&sock, "S3cretFerro!");

        // Zero AI / MCP route verification
        let mcp_404 = send_raw_uds(
            &sock,
            &format!("GET /api/v2/mcp HTTP/1.1\r\nHost: 192.168.100.1\r\nCookie: {cookie_a}\r\n\r\n"),
        );
        assert!(mcp_404.starts_with("HTTP/1.1 404 "));

        // 3. CSRF / Origin / Replay write guards
        let body_freeze = "{\"reason\":\"test_guard\"}";
        // Missing CSRF -> 403
        let no_csrf = send_raw_uds(
            &sock,
            &format!(
                "POST /api/v2/blackbox/freeze HTTP/1.1\r\nHost: 192.168.100.1\r\nOrigin: https://192.168.100.1\r\nCookie: {cookie_a}\r\nContent-Length: {}\r\n\r\n{}",
                body_freeze.len(),
                body_freeze
            ),
        );
        assert!(no_csrf.starts_with("HTTP/1.1 403 "));
        assert!(no_csrf.contains("csrf_invalid"));

        // Cross-origin -> 403
        let bad_origin = send_raw_uds(
            &sock,
            &format!(
                "POST /api/v2/blackbox/freeze HTTP/1.1\r\nHost: 192.168.100.1\r\nOrigin: https://evil.example\r\nCookie: {cookie_a}\r\nX-Ferro-CSRF: {csrf_a}\r\nContent-Length: {}\r\n\r\n{}",
                body_freeze.len(),
                body_freeze
            ),
        );
        assert!(bad_origin.starts_with("HTTP/1.1 403 "));
        assert!(bad_origin.contains("origin_mismatch"));

        // Replay-mode header -> 409 Conflict
        let replay_write = send_raw_uds(
            &sock,
            &format!(
                "POST /api/v2/blackbox/freeze HTTP/1.1\r\nHost: 192.168.100.1\r\nOrigin: https://192.168.100.1\r\nCookie: {cookie_a}\r\nX-Ferro-CSRF: {csrf_a}\r\nX-Ferro-View-Mode: replay\r\nContent-Length: {}\r\n\r\n{}",
                body_freeze.len(),
                body_freeze
            ),
        );
        assert!(replay_write.starts_with("HTTP/1.1 409 "));
        assert!(replay_write.contains("replay_mode_read_only"));

        // Valid write with CSRF + same-origin succeeds
        let ok_freeze = send_raw_uds(
            &sock,
            &format!(
                "POST /api/v2/blackbox/freeze HTTP/1.1\r\nHost: 192.168.100.1\r\nOrigin: https://192.168.100.1\r\nCookie: {cookie_a}\r\nX-Ferro-CSRF: {csrf_a}\r\nContent-Length: {}\r\n\r\n{}",
                body_freeze.len(),
                body_freeze
            ),
        );
        assert!(ok_freeze.starts_with("HTTP/1.1 200 OK"), "freeze failed: {ok_freeze}");

        // 4. Capabilities honesty for 17N6 (FTTR Unsupported, USB D-22 Unsupported, 32-slot reject_default)
        let caps = send_raw_uds(
            &sock,
            &format!("GET /api/v2/capabilities HTTP/1.1\r\nHost: 192.168.100.1\r\nCookie: {cookie_a}\r\n\r\n"),
        );
        assert!(caps.starts_with("HTTP/1.1 200 OK"));
        assert!(caps.contains("\"board_id\":\"zte,g100p-17n6\""));
        assert!(caps.contains("\"slot_33_policy\":\"reject_default\""));
        assert!(caps.contains("\"smac0_occupied_by_lan5\""));
        assert!(caps.contains("\"fttr_uni56\":{\"support\":\"unsupported\""));

        // 5. Open 4 CONCURRENT SSE streams (3 on session A, 1 on session B)
        let received_count = Arc::new(AtomicUsize::new(0));
        let mut sse_threads = Vec::new();
        for idx in 0..4usize {
            let sock_c = sock.clone();
            let ck = if idx < 3 {
                cookie_a.clone()
            } else {
                cookie_b.clone()
            };
            let counter = Arc::clone(&received_count);
            sse_threads.push(thread::spawn(move || {
                let mut s = UnixStream::connect(&sock_c).expect("sse connect");
                s.set_read_timeout(Some(Duration::from_secs(4))).unwrap();
                let req = format!(
                    "GET /api/v2/stream HTTP/1.1\r\nHost: 192.168.100.1\r\nAccept: text/event-stream\r\nCookie: {ck}\r\n\r\n"
                );
                s.write_all(req.as_bytes()).unwrap();
                s.flush().unwrap();

                let mut reader = BufReader::new(s);
                let mut line = String::new();
                // Read HTTP response headers
                let mut got_200 = false;
                loop {
                    line.clear();
                    let n = reader.read_line(&mut line).unwrap_or(0);
                    if n == 0 || line == "\r\n" {
                        break;
                    }
                    if line.starts_with("HTTP/1.1 200 OK") {
                        got_200 = true;
                    }
                }
                assert!(got_200, "SSE stream {idx} did not get 200 OK");

                let mut saw_custom = false;
                let mut closed_reason = String::new();
                loop {
                    line.clear();
                    match reader.read_line(&mut line) {
                        Ok(0) => break,
                        Ok(_) => {
                            if line.contains("custom_ping") {
                                saw_custom = true;
                                counter.fetch_add(1, Ordering::AcqRel);
                            }
                            if line.contains("session_revoked") {
                                closed_reason = "session_revoked".to_string();
                            } else if line.contains("server_shutdown") {
                                closed_reason = "server_shutdown".to_string();
                            }
                        }
                        Err(_) => break,
                    }
                }
                (idx, saw_custom, closed_reason)
            }));
        }

        // Wait until all 4 SSE streams are subscribed
        let deadline = Instant::now() + Duration::from_secs(3);
        while handle.active_sse_clients() < 4 && Instant::now() < deadline {
            thread::sleep(Duration::from_millis(15));
        }
        assert_eq!(handle.active_sse_clients(), 4, "all 4 SSE clients must be active");

        // 6. While 4 SSE streams are live, parallel REST calls MUST succeed immediately & share snapshot cache!
        let rest_start = Instant::now();
        let mut rest_threads = Vec::new();
        for _ in 0..4 {
            let sock_c = sock.clone();
            let ck = cookie_a.clone();
            rest_threads.push(thread::spawn(move || {
                let r = send_raw_uds(
                    &sock_c,
                    &format!("GET /api/v2/overview HTTP/1.1\r\nHost: 192.168.100.1\r\nCookie: {ck}\r\n\r\n"),
                );
                assert!(r.starts_with("HTTP/1.1 200 OK"));
                assert!(r.contains("\"hw_offload_pct\":50.00"));
            }));
        }
        for t in rest_threads {
            t.join().unwrap();
        }
        assert!(
            rest_start.elapsed() < Duration::from_secs(2),
            "parallel REST must not be blocked by 4 SSE streams"
        );
        assert_eq!(
            handle.snapshot_sample_count(),
            1,
            "shared TTL cache must serve concurrent overview requests from 1 scan"
        );
        assert!(handle.snapshot_cache_hits() >= 3);

        // Broadcast custom event to all 4 SSE subscribers
        let ev_id = handle.publish_event("custom_ping", "{\"ok\":true}".to_string());
        let deadline2 = Instant::now() + Duration::from_secs(2);
        while received_count.load(Ordering::Acquire) < 4 && Instant::now() < deadline2 {
            thread::sleep(Duration::from_millis(15));
        }
        assert_eq!(received_count.load(Ordering::Acquire), 4);

        // 7. Last-Event-ID resume verification: publish another event, then connect with Last-Event-ID=ev_id
        let _ev2 = handle.publish_event("missed_after_ping", "{\"n\":2}".to_string());
        {
            let mut s = UnixStream::connect(&sock).unwrap();
            s.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
            let req = format!(
                "GET /api/v2/stream HTTP/1.1\r\nHost: 192.168.100.1\r\nCookie: {cookie_b}\r\nLast-Event-ID: {ev_id}\r\n\r\n"
            );
            s.write_all(req.as_bytes()).unwrap();
            s.flush().unwrap();
            let mut reader = BufReader::new(s);
            let mut buf = String::new();
            let mut found_missed = false;
            for _ in 0..30 {
                buf.clear();
                if reader.read_line(&mut buf).unwrap_or(0) == 0 {
                    break;
                }
                if buf.contains("missed_after_ping") {
                    found_missed = true;
                    break;
                }
            }
            assert!(found_missed, "Last-Event-ID must replay missed event");
        }

        // 8. Logout session A -> MUST immediately disconnect the 3 SSE streams bound to session A,
        // while keeping session B's SSE stream alive!
        let logout_resp = send_raw_uds(
            &sock,
            &format!(
                "POST /api/v2/auth/logout HTTP/1.1\r\nHost: 192.168.100.1\r\nOrigin: https://192.168.100.1\r\nCookie: {cookie_a}\r\nX-Ferro-CSRF: {csrf_a}\r\nContent-Length: 0\r\n\r\n"
            ),
        );
        assert!(logout_resp.starts_with("HTTP/1.1 200 OK"));
        assert!(logout_resp.contains("\"disconnected_sse\":3"));

        // Verify session A cookie is now immediately rejected
        let after_logout = send_raw_uds(
            &sock,
            &format!("GET /api/v2/overview HTTP/1.1\r\nHost: 192.168.100.1\r\nCookie: {cookie_a}\r\n\r\n"),
        );
        assert!(after_logout.starts_with("HTTP/1.1 401 "));

        // 9. Graceful stop & clean restart on the SAME socket path
        handle.stop();
        for t in sse_threads {
            let (idx, saw_custom, reason) = t.join().unwrap();
            assert!(saw_custom, "SSE client {idx} missed custom_ping");
            if idx < 3 {
                assert_eq!(reason, "session_revoked");
            } else {
                assert_eq!(reason, "server_shutdown");
            }
        }

        // Restart daemon on the same socket path and confirm immediate recovery
        let handle2 = ApidServer::start(cfg).expect("restart ferro-apid cleanly");
        let h2 = send_raw_uds(&sock, "GET /api/v2/healthz HTTP/1.1\r\nHost: router\r\n\r\n");
        assert!(h2.starts_with("HTTP/1.1 200 OK"));
        handle2.stop();

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn sse_bus_isolates_slow_client_without_blocking_healthy_subscribers() {
        let bus = Arc::new(SseBus::new(4, 3));
        let slow = bus.subscribe("sess-slow".to_string(), None).unwrap();
        let fast = bus.subscribe("sess-fast".to_string(), None).unwrap();

        // Publish 10 events while `slow` never drains its 3-slot queue,
        // and `fast` drains promptly in parallel.
        let fast_handle = thread::spawn(move || {
            let mut got = Vec::new();
            for _ in 0..10 {
                match fast.recv_timeout(Duration::from_secs(2)) {
                    SseRecv::Event(ev) => got.push(ev.id),
                    other => panic!("healthy subscriber failed: {other:?}"),
                }
            }
            got
        });

        for i in 0..10u64 {
            bus.publish("tick", format!("{{\"i\":{i}}}"));
            thread::sleep(Duration::from_millis(5));
        }

        let got = fast_handle.join().unwrap();
        assert_eq!(got.len(), 10);
        // Slow client must have been cleanly evicted with SlowClientOverflow
        assert_eq!(
            slow.recv_timeout(Duration::from_millis(50)),
            SseRecv::Closed(SseCloseReason::SlowClientOverflow)
        );
    }

    #[test]
    fn e2e_uds_blackbox_frames_and_binary_export_roundtrip() {
        let dir = make_test_dir("bb_e2e");
        let sysroot = dir.join("sys");
        let sock = dir.join("apid.sock");
        setup_sysroot(&sysroot, "zte,g100s-17n3", "", true);

        let cfg = ApidConfig {
            socket_path: sock.clone(),
            sysroot: Some(sysroot.clone()),
            auth: AuthConfig::with_password("root", "Pass123!"),
            blackbox_interval_ms: 30,
            ..ApidConfig::default()
        };
        let handle = ApidServer::start(cfg).unwrap();
        thread::sleep(Duration::from_millis(120));

        let (_resp, cookie, _csrf) = login_helper(&sock, "Pass123!");
        let frames_resp = send_raw_uds(
            &sock,
            &format!("GET /api/v2/blackbox/frames?limit=10 HTTP/1.1\r\nHost: 192.168.100.1\r\nCookie: {cookie}\r\n\r\n"),
        );
        assert!(frames_resp.starts_with("HTTP/1.1 200 OK"));
        assert!(frames_resp.contains("\"frame_bytes\":128"));
        assert!(frames_resp.contains("\"nand_writes\":0"));
        assert!(frames_resp.contains("\"ram_only_invariant\":true"));

        // Binary export endpoint returns exact F4BB header + 128B CRC-verified frames
        let mut s = UnixStream::connect(&sock).unwrap();
        s.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
        let req = format!("GET /api/v2/blackbox/export HTTP/1.1\r\nHost: 192.168.100.1\r\nCookie: {cookie}\r\n\r\n");
        s.write_all(req.as_bytes()).unwrap();
        s.flush().unwrap();
        let mut raw_bytes = Vec::new();
        s.read_to_end(&mut raw_bytes).unwrap();
        let split = raw_bytes
            .windows(4)
            .position(|w| w == b"\r\n\r\n")
            .expect("HTTP header separator");
        let header_str = std::str::from_utf8(&raw_bytes[..split]).unwrap();
        assert!(header_str.starts_with("HTTP/1.1 200 OK"));
        let payload = &raw_bytes[split + 4..];
        let decoded = zwrt_flight::BlackboxEngine::decode_binary_export(payload)
            .expect("valid F4BB binary export over UDS");
        assert!(decoded.len() >= 2);
        assert!(decoded.iter().all(|f| f.verify_crc()));

        handle.stop();
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn board_capabilities_honesty_across_all_three_boards() {
        let g100s = BoardCapabilities::g100s_17n3();
        assert_eq!(g100s.tcf_pool_mib, 18);
        assert_eq!(g100s.usb_wan_d22, SupportLevel::Unsupported);
        assert_eq!(g100s.fttr_uni56, SupportLevel::Experimental);
        assert!(!g100s.fttr_vlan_aware_tx);
        assert!(!g100s.fttr_live_onu_verified);
        assert_eq!(g100s.hw_rate_slots_max, 32);

        let g100p_256 = BoardCapabilities::g100p_17n3_256m();
        assert_eq!(g100p_256.tcf_pool_mib, 0);
        assert!(g100p_256.nand_read_only_guard);
        assert_eq!(g100p_256.usb_wan_d22, SupportLevel::Unsupported);

        let g100p_n6 = BoardCapabilities::g100p_17n6();
        assert_eq!(g100p_n6.tcf_pool_mib, 0);
        assert_eq!(g100p_n6.board_maturity, SupportLevel::Experimental);
        assert_eq!(g100p_n6.fttr_uni56, SupportLevel::Unsupported);
        assert_eq!(g100p_n6.usb_wan_d22, SupportLevel::Unsupported);
    }

    #[test]
    fn auth_origin_port_normalization_and_session_expiry() {
        assert!(validate_same_origin(
            Some("192.168.100.1"),
            Some("https://192.168.100.1:443"),
            None,
            true
        )
        .is_ok());
        assert!(validate_same_origin(
            Some("192.168.100.1:80"),
            None,
            Some("http://192.168.100.1/overview"),
            true
        )
        .is_ok());
        assert_eq!(
            validate_same_origin(
                Some("192.168.100.1"),
                Some("https://attacker.invalid"),
                None,
                true
            ),
            Err(AuthError::OriginMismatch)
        );

        let mut cfg = AuthConfig::with_password("root", "pw");
        cfg.session_ttl_secs = 60;
        let auth = AuthEngine::new(cfg);
        let sess = auth.login("root", "pw", 1000).unwrap();
        let hdr = format!("{}={}", SESSION_COOKIE_NAME, sess.session_id);
        assert!(auth.validate_cookie(Some(&hdr), 1059).is_ok());
        assert_eq!(
            auth.validate_cookie(Some(&hdr), 1060),
            Err(AuthError::InvalidOrExpiredSession)
        );
    }
}
