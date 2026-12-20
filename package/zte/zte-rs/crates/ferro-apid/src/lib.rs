// SPDX-License-Identifier: GPL-2.0-only
//! FerroOS 4.0 deterministic control-plane API daemon library (`ferro-apid`).
//!
//! Zero external crates, zero AI / zero MCP:
//! - HTTP/1.1 over Unix Domain Socket (`UnixListener`) with TOCTOU-free `0o660` bind
//! - Blocking `accept()` + Condvar-paced 1 Hz blackbox loop (zero busy-wait wakeups)
//! - `HttpOnly; SameSite=Strict; Secure` cookie auth + `/etc/shadow` verification
//!   + exact-scheme Origin/Host & CSRF write guard
//! - WHATWG EventSource SSE bus (`/api/v2/stream`) aligned 1:1 with `events.yaml`
//! - Unified TTL-shared truth snapshot with strict `hw=0` anti-fake-green-light guard
//! - Flat five-dimensional deterministic execution receipts (`Receipt5D`)
//! - Real backend wiring to `zwrt-txcfg`, `zte-sqm-ctl`, `zte-npu-ctl`, `zwrt-fw`,
//!   `zwrt-netd`, `zte-ota`, `zte-hal`, and `zwrt-flight`

pub mod auth;
pub mod backend;
pub mod crypto;
pub mod http;
pub mod receipt;
pub mod server;
pub mod snapshot;
pub mod sse;

pub use auth::{
    extract_cookie, has_forbidden_query_token, lookup_shadow_hash, parse_url_origin,
    validate_same_origin, verify_stored_hash, AuthConfig, AuthEngine, AuthError,
    CredentialSource, SessionRecord, CSRF_HEADER_NAME, DEFAULT_SHADOW_PATH, SESSION_COOKIE_NAME,
};
pub use backend::run_cli;
pub use crypto::{
    bytes_to_hex, ct_eq, hash_password_salted, hmac_sha256, random_bytes_32, random_hex_token,
    sha256, verify_password_salted,
};
pub use http::{
    extract_json_bool, extract_json_string, extract_json_u64, next_request_id, HttpRequest,
    HttpResponse, MAX_BODY_BYTES, MAX_HEADER_BYTES,
};
pub use receipt::{
    EvidenceLevel, ExecutionStage, Freshness, HealthStatus, HwProgrammed, Receipt5D, SupportLevel,
    TopStatus,
};
pub use server::{ApidConfig, ApidHandle, ApidServer, DEFAULT_UNIX_SOCK_PATH};
pub use snapshot::{
    scan_conntrack_bounded, BoardCapabilities, ConntrackScan, SharedSnapshotCache, TruthSnapshot,
    DEFAULT_CONNTRACK_SCAN_CAP, DEFAULT_SNAPSHOT_TTL_MS, MAX_HW_RATE_SLOTS,
};
pub use sse::{
    format_sse_frame, SseBus, SseCloseReason, SseEvent, SseRecv, SseSubscribeError,
    SseSubscription, DEFAULT_CLIENT_QUEUE_CAP, DEFAULT_MAX_SSE_CLIENTS, DEFAULT_SSE_RETRY_MS,
    SSE_HEARTBEAT_WIRE,
};

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::io::{self, BufRead, BufReader, Read, Write};
    use std::os::unix::fs::PermissionsExt;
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
        fs::create_dir_all(root.join("proc/device-tree/soc/ethernet@19000000/ge-ports/port@0"))
            .unwrap();
        fs::create_dir_all(root.join("proc/net")).unwrap();
        fs::create_dir_all(root.join("proc/sys/kernel/random")).unwrap();
        fs::create_dir_all(root.join("sys/devices/platform/19000000.ethernet")).unwrap();
        fs::create_dir_all(root.join("sys/block/zram0")).unwrap();
        fs::create_dir_all(root.join("etc/zwrt")).unwrap();

        fs::write(
            root.join("proc/device-tree/compatible"),
            format!("{compat}\0zte,zx279133\0"),
        )
        .unwrap();
        fs::write(
            root.join("proc/device-tree/soc/ethernet@19000000/zte,direct-multi-port"),
            b"",
        )
        .unwrap();
        fs::write(
            root.join("proc/device-tree/soc/ethernet@19000000/ge-ports/port@0/reg"),
            0u32.to_be_bytes(),
        )
        .unwrap();
        fs::write(
            root.join("proc/device-tree/soc/ethernet@19000000/ge-ports/port@0/label"),
            b"lan5\0",
        )
        .unwrap();

        let mtd = if compat.contains("17n6") {
            "dev: size erasesize name\nmtd6: 01000000 00040000 \"kernel\"\nmtd7: 1d000000 00040000 \"ubi\"\n"
        } else if compat.contains("256m") {
            "dev: size erasesize name\nmtd4: 01000000 00020000 \"kernel\"\nmtd5: 0d500000 00020000 \"ubi\"\n"
        } else {
            "dev: size erasesize name\nmtd4: 01000000 00020000 \"kernel\"\nmtd5: 1d000000 00020000 \"ubi\"\n"
        };
        fs::write(root.join("proc/mtd"), mtd).unwrap();

        fs::write(
            root.join("proc/meminfo"),
            "MemTotal:        405504 kB\nMemAvailable:    256000 kB\n",
        )
        .unwrap();
        fs::write(
            root.join("sys/block/zram0/mm_stat"),
            "8192000 2048000 4194304 0 0 0 0\n",
        )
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

    fn post_authed(sock: &Path, path: &str, cookie: &str, csrf: &str, body: &str) -> String {
        let req = format!(
            "POST {path} HTTP/1.1\r\n\
             Host: 192.168.100.1\r\n\
             Origin: https://192.168.100.1\r\n\
             X-Forwarded-Proto: https\r\n\
             Cookie: {cookie}\r\n\
             X-Ferro-CSRF: {csrf}\r\n\
             Content-Type: application/json\r\n\
             Content-Length: {}\r\n\r\n{}",
            body.len(),
            body
        );
        send_raw_uds(sock, &req)
    }

    fn get_authed(sock: &Path, path: &str, cookie: &str) -> String {
        let req = format!(
            "GET {path} HTTP/1.1\r\nHost: 192.168.100.1\r\nCookie: {cookie}\r\n\r\n"
        );
        send_raw_uds(sock, &req)
    }

    #[test]
    fn crypto_sha256_and_hmac_match_nist_vectors() {
        let digest = sha256(b"abc");
        assert_eq!(
            bytes_to_hex(&digest),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        let mac = hmac_sha256(b"Jefe", b"what do ya want for nothing?");
        assert_eq!(
            bytes_to_hex(&mac),
            "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"
        );
    }

    #[test]
    fn receipt_5d_flat_schema_enforces_9_level_precedence_and_prevents_fake_green() {
        let all_ok = Receipt5D {
            config_saved: true,
            runtime_applied: true,
            hw_programmed: HwProgrammed::True,
            evidence_verified: EvidenceLevel::Direct,
            rollback_ready: true,
            stage: ExecutionStage::Proven,
            health: HealthStatus::Healthy,
            evidence: EvidenceLevel::Direct,
            freshness: Freshness::Fresh,
            support: SupportLevel::Supported,
            sampled_mono_ms: 1000,
            ttl_ms: 2000,
            summary: "verified".to_string(),
        };
        assert_eq!(all_ok.top_status(), TopStatus::Direct);
        assert!(all_ok.is_green());

        let mut w = zte_sys::json::JsonWriter::with_capacity(512);
        all_ok.write_json(&mut w);
        let j = w.into_string();
        // Flat openapi.yaml schema check (no nested "dimensions")
        assert!(j.contains("\"config_saved\":true"));
        assert!(j.contains("\"runtime_applied\":true"));
        assert!(j.contains("\"hw_programmed\":\"true\""));
        assert!(j.contains("\"evidence_verified\":\"direct\""));
        assert!(j.contains("\"rollback_ready\":true"));
        assert!(j.contains("\"top_status\":\"Direct\""));
        assert!(j.contains("\"stage\":\"Proven\""));
        assert!(j.contains("\"health\":\"Healthy\""));
        assert!(j.contains("\"evidence\":\"Direct\""));
        assert!(j.contains("\"freshness\":\"Fresh\""));
        assert!(j.contains("\"support\":\"Supported\""));
        assert!(!j.contains("\"dimensions\""));

        // Single Unknown evidence_verified destroys green status
        let mut unknown_ev = all_ok.clone();
        unknown_ev.evidence_verified = EvidenceLevel::Unknown;
        assert_eq!(unknown_ev.top_status(), TopStatus::Unknown);
        assert!(!unknown_ev.is_green());

        // Direct + Experimental must render Experimental, NOT Direct (receipts.yaml §4.4)
        let mut exp = all_ok.clone();
        exp.support = SupportLevel::Experimental;
        assert_eq!(exp.top_status(), TopStatus::Experimental);
        assert!(!exp.is_green());

        // Unsupported outranks Failed and everything else
        let mut unsup = all_ok.clone();
        unsup.health = HealthStatus::Failed;
        unsup.support = SupportLevel::Unsupported;
        assert_eq!(unsup.top_status(), TopStatus::Unsupported);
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
        assert_eq!(snap.offload_receipt.top_status(), TopStatus::Degraded);

        let json = snap.to_json(0, snap.sampled_at_ms);
        assert!(json.contains("\"hw_offload_pct\":0.00"));
        assert!(json.contains("\"byte_offload_pct\":null"));
        assert!(json.contains("\"top_status\":\"Degraded\""));
        assert!(json.contains("\"is_green\":false"));
        assert!(json.contains("\"board_id\":\"g100s-17n3\""));
        assert!(json.contains("\"compatible\":\"zte,g100s-17n3\""));

        // Truncated conntrack must yield Unknown (null), never a partial ratio
        let trunc = TruthSnapshot::collect(Some(&dir), 2, 2000, 2);
        assert!(!trunc.conntrack.complete);
        assert_eq!(trunc.hw_offload_pct, None);
        assert_eq!(trunc.evidence_state, EvidenceLevel::Unknown);
        assert!(!trunc.offload_receipt.is_green());

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn http_parser_blocks_transfer_encoding_and_duplicate_content_length_smuggling() {
        // 1. Transfer-Encoding: chunked MUST be rejected with 501
        let mut te_req = io::Cursor::new(
            b"POST /api/v2/tx/commit HTTP/1.1\r\nHost: 192.168.100.1\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n".as_slice(),
        );
        match http::read_http_request(&mut te_req) {
            Err(http::ReadHttpError::Http(501, "VALIDATION_ERROR", _)) => {}
            other => panic!("expected 501 for Transfer-Encoding, got {other:?}"),
        }

        // 2. Duplicate conflicting Content-Length MUST be rejected with 400
        let mut cl_dup = io::Cursor::new(
            b"POST /api/v2/auth/login HTTP/1.1\r\nHost: 192.168.100.1\r\nContent-Length: 2\r\nContent-Length: 10\r\n\r\n{}".as_slice(),
        );
        match http::read_http_request(&mut cl_dup) {
            Err(http::ReadHttpError::Http(400, "VALIDATION_ERROR", _)) => {}
            other => panic!("expected 400 for duplicate Content-Length, got {other:?}"),
        }

        // 3. Duplicate identical Content-Length MUST also be rejected with 400
        let mut cl_same = io::Cursor::new(
            b"POST /api/v2/auth/login HTTP/1.1\r\nHost: 192.168.100.1\r\nContent-Length: 2\r\nContent-Length: 2\r\n\r\n{}".as_slice(),
        );
        match http::read_http_request(&mut cl_same) {
            Err(http::ReadHttpError::Http(400, "VALIDATION_ERROR", _)) => {}
            other => panic!("expected 400 for repeated Content-Length, got {other:?}"),
        }
    }

    #[test]
    fn auth_enforces_exact_scheme_same_origin_and_zero_hardcoded_prod_password() {
        // HTTPS expected: https://host:443 matches Host: host
        assert!(validate_same_origin(
            Some("192.168.100.1"),
            true,
            Some("https://192.168.100.1:443"),
            None,
            true
        )
        .is_ok());

        // HTTPS expected: http:// downgrade MUST be rejected (even with :443!)
        assert_eq!(
            validate_same_origin(
                Some("192.168.100.1"),
                true,
                Some("http://192.168.100.1"),
                None,
                true
            ),
            Err(AuthError::OriginMismatch)
        );
        assert_eq!(
            validate_same_origin(
                Some("192.168.100.1"),
                true,
                Some("http://192.168.100.1:443"),
                None,
                true
            ),
            Err(AuthError::OriginMismatch)
        );

        // HTTP expected: http://host matches Host: host:80, rejects https:// and port :443
        assert!(validate_same_origin(
            Some("192.168.100.1:80"),
            false,
            None,
            Some("http://192.168.100.1/overview"),
            true
        )
        .is_ok());
        assert_eq!(
            validate_same_origin(
                Some("192.168.100.1:80"),
                false,
                Some("http://192.168.100.1:443"),
                None,
                true
            ),
            Err(AuthError::OriginMismatch)
        );

        // Production default MUST use /etc/shadow (zero hardcoded password) and fail closed on missing/locked shadow
        let dir = make_test_dir("shadow");
        let missing_shadow = dir.join("nonexistent_shadow");
        let auth_missing = AuthEngine::new(AuthConfig::from_shadow("root", missing_shadow));
        assert_eq!(
            auth_missing.login("root", "ferro-initial-change-me", 1000),
            Err(AuthError::InvalidCredentials)
        );
        assert_eq!(
            auth_missing.login("root", "", 1000),
            Err(AuthError::InvalidCredentials)
        );

        // Locked or empty shadow entries fail closed; valid $sha256$ entry succeeds
        let shadow_file = dir.join("shadow");
        fs::write(&shadow_file, "root:!:19000:0:99999:7:::\n").unwrap();
        let auth_shadow = AuthEngine::new(AuthConfig::from_shadow("root", shadow_file.clone()));
        assert!(auth_shadow.login("root", "anything", 1000).is_err());

        fs::write(&shadow_file, "root::19000:0:99999:7:::\n").unwrap();
        assert!(auth_shadow.login("root", "", 1000).is_err());

        let h = hash_password_salted("RealAdminPass#40", "salt1234abcd5678");
        fs::write(&shadow_file, format!("root:{h}:19000:0:99999:7:::\n")).unwrap();
        let sess = auth_shadow
            .login("root", "RealAdminPass#40", 1000)
            .expect("valid shadow hash must authenticate");
        assert_eq!(sess.username, "root");
        assert!(auth_shadow.login("root", "WrongPass", 1000).is_err());

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn e2e_uds_four_concurrent_sse_parallel_rest_csrf_logout_ota_probe_and_restart() {
        let dir = make_test_dir("e2e");
        let sysroot = dir.join("sys");
        let sock_dir = dir.join("run");
        let sock = sock_dir.join("apid.sock");
        let ct = "ipv4 2 tcp 6 59 ESTABLISHED [OFFLOAD] [HW_OFFLOAD]\n\
                  ipv4 2 tcp 6 59 ESTABLISHED [OFFLOAD]\n";
        setup_sysroot(&sysroot, "zte,g100p-17n6", ct, true);

        let cfg = ApidConfig {
            socket_path: sock.clone(),
            sysroot: Some(sysroot.clone()),
            tx_state_dir: None,
            tx_config_path: None,
            auth: AuthConfig::for_test_only("root", "S3cretFerro!"),
            snapshot_ttl_ms: 5000,
            conntrack_scan_cap: 1024,
            blackbox_interval_ms: 40,
            sse_heartbeat_ms: 250,
            max_sse_clients: 8,
            sse_client_queue: 6,
            boot_id: "test-boot-e2e".to_string(),
        };

        let handle = ApidServer::start(cfg.clone()).expect("start ferro-apid");

        // Verify TOCTOU-free UDS & parent permissions (0o660 socket, 0o750 parent, zero world bits)
        let sock_mode = fs::metadata(&sock).unwrap().permissions().mode() & 0o777;
        let dir_mode = fs::metadata(&sock_dir).unwrap().permissions().mode() & 0o777;
        assert_eq!(sock_mode & 0o007, 0, "UDS socket must have zero world permissions: {sock_mode:o}");
        assert_eq!(dir_mode & 0o007, 0, "UDS parent dir must have zero world permissions: {dir_mode:o}");

        // Wait briefly so unattended 1 Hz blackbox collects frames even with 0 SSE viewers
        thread::sleep(Duration::from_millis(140));
        assert!(
            handle.blackbox_len() >= 2,
            "unattended blackbox must sample with 0 viewers"
        );
        assert_eq!(handle.blackbox_nand_writes(), 0);

        // 1. Unauthenticated healthz verified directly by REAL `zte_ota::probe_ferro_apid_uds`!
        let ota_probe = zte_ota::probe_ferro_apid_uds(&sock, "test-boot-e2e")
            .expect("zte-ota ControlPlaneHealthProbe must verify ferro-apid /api/v2/healthz");
        assert!(ota_probe.healthy);
        assert!(ota_probe.control_plane_ready);
        assert_eq!(ota_probe.head_valid, Some(true));

        let unauth_ov = send_raw_uds(&sock, "GET /api/v2/overview HTTP/1.1\r\nHost: router\r\n\r\n");
        assert!(unauth_ov.starts_with("HTTP/1.1 401 "));
        assert!(unauth_ov.contains("\"code\":\"UNAUTHORIZED\""));
        assert!(unauth_ov.contains("\"request_id\":\"req-"));

        // Query-string token auth MUST be rejected with 401 UNAUTHORIZED + query_token_forbidden
        let query_tok = send_raw_uds(
            &sock,
            "GET /api/v2/stream?token=leaked123 HTTP/1.1\r\nHost: router\r\n\r\n",
        );
        assert!(query_tok.starts_with("HTTP/1.1 401 "));
        assert!(query_tok.contains("\"code\":\"UNAUTHORIZED\""));
        assert!(query_tok.contains("query_token_forbidden"));

        // 2. Login issues HttpOnly; SameSite=Strict; Secure cookie + CSRF token
        let (login_resp, cookie_a, csrf_a) = login_helper(&sock, "S3cretFerro!");
        assert!(login_resp.contains("HttpOnly"));
        assert!(login_resp.contains("SameSite=Strict"));
        assert!(login_resp.contains("Secure"));

        // Downgrade login with http:// Origin under secure_cookie=true MUST be rejected (403 ORIGIN_MISMATCH)
        let downgrade_body = "{\"username\":\"root\",\"password\":\"S3cretFerro!\"}";
        let downgrade_login = send_raw_uds(
            &sock,
            &format!(
                "POST /api/v2/auth/login HTTP/1.1\r\nHost: 192.168.100.1\r\nOrigin: http://192.168.100.1\r\nX-Forwarded-Proto: https\r\nContent-Length: {}\r\n\r\n{}",
                downgrade_body.len(),
                downgrade_body
            ),
        );
        assert!(downgrade_login.starts_with("HTTP/1.1 403 "));
        assert!(downgrade_login.contains("\"code\":\"ORIGIN_MISMATCH\""));

        let (_login_b, cookie_b, _csrf_b) = login_helper(&sock, "S3cretFerro!");

        // Zero AI / MCP route verification
        let mcp_404 = get_authed(&sock, "/api/v2/mcp", &cookie_a);
        assert!(mcp_404.starts_with("HTTP/1.1 404 "));
        assert!(mcp_404.contains("\"code\":\"NOT_FOUND\""));

        // 3. CSRF / Origin / Replay write guards with canonical UPPER_SNAKE_CASE codes
        let body_freeze = "{\"reason\":\"test_guard\"}";
        let no_csrf = send_raw_uds(
            &sock,
            &format!(
                "POST /api/v2/blackbox/freeze HTTP/1.1\r\nHost: 192.168.100.1\r\nOrigin: https://192.168.100.1\r\nCookie: {cookie_a}\r\nContent-Length: {}\r\n\r\n{}",
                body_freeze.len(),
                body_freeze
            ),
        );
        assert!(no_csrf.starts_with("HTTP/1.1 403 "));
        assert!(no_csrf.contains("\"code\":\"CSRF_VALIDATION_FAILED\""));

        let bad_origin = send_raw_uds(
            &sock,
            &format!(
                "POST /api/v2/blackbox/freeze HTTP/1.1\r\nHost: 192.168.100.1\r\nOrigin: https://evil.example\r\nCookie: {cookie_a}\r\nX-Ferro-CSRF: {csrf_a}\r\nContent-Length: {}\r\n\r\n{}",
                body_freeze.len(),
                body_freeze
            ),
        );
        assert!(bad_origin.starts_with("HTTP/1.1 403 "));
        assert!(bad_origin.contains("\"code\":\"ORIGIN_MISMATCH\""));

        let replay_write = send_raw_uds(
            &sock,
            &format!(
                "POST /api/v2/blackbox/freeze HTTP/1.1\r\nHost: 192.168.100.1\r\nOrigin: https://192.168.100.1\r\nCookie: {cookie_a}\r\nX-Ferro-CSRF: {csrf_a}\r\nX-Ferro-View-Mode: replay\r\nContent-Length: {}\r\n\r\n{}",
                body_freeze.len(),
                body_freeze
            ),
        );
        assert!(replay_write.starts_with("HTTP/1.1 409 "));
        assert!(replay_write.contains("\"code\":\"REPLAY_READ_ONLY\""));

        let ok_freeze = post_authed(&sock, "/api/v2/blackbox/freeze", &cookie_a, &csrf_a, body_freeze);
        assert!(ok_freeze.starts_with("HTTP/1.1 200 OK"), "freeze failed: {ok_freeze}");

        // 4. Capabilities honesty for 17N6: dual board_id + compatible + FTTR Unsupported + USB D-22 Unsupported
        let caps = get_authed(&sock, "/api/v2/capabilities", &cookie_a);
        assert!(caps.starts_with("HTTP/1.1 200 OK"));
        assert!(caps.contains("\"board_id\":\"g100p-17n6\""));
        assert!(caps.contains("\"compatible\":\"zte,g100p-17n6\""));
        assert!(caps.contains("\"slot_33_policy\":\"reject_default\""));
        assert!(caps.contains("\"smac0_occupied_by_lan5\""));
        assert!(caps.contains("\"fttr_uni56\":{\"support\":\"Unsupported\""));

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

                let mut saw_retry_2000 = false;
                let mut saw_custom = false;
                let mut saw_auth_revoked = false;
                let mut closed_reason = String::new();
                loop {
                    line.clear();
                    match reader.read_line(&mut line) {
                        Ok(0) => break,
                        Ok(_) => {
                            if line.trim() == "retry: 2000" {
                                saw_retry_2000 = true;
                            }
                            if line.contains("custom.ping") {
                                saw_custom = true;
                                counter.fetch_add(1, Ordering::AcqRel);
                            }
                            if line.trim() == "event: auth.revoked" {
                                saw_auth_revoked = true;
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
                (idx, saw_retry_2000, saw_custom, saw_auth_revoked, closed_reason)
            }));
        }

        let deadline = Instant::now() + Duration::from_secs(3);
        while handle.active_sse_clients() < 4 && Instant::now() < deadline {
            thread::sleep(Duration::from_millis(15));
        }
        assert_eq!(handle.active_sse_clients(), 4, "all 4 SSE clients must be active");

        // 6. Parallel REST while 4 SSE streams are live + shared TTL snapshot cache
        let rest_start = Instant::now();
        let mut rest_threads = Vec::new();
        for _ in 0..4 {
            let sock_c = sock.clone();
            let ck = cookie_a.clone();
            rest_threads.push(thread::spawn(move || {
                let r = get_authed(&sock_c, "/api/v2/overview", &ck);
                assert!(r.starts_with("HTTP/1.1 200 OK"));
                assert!(r.contains("\"hw_offload_pct\":50.00"));
            }));
        }
        for t in rest_threads {
            t.join().unwrap();
        }
        assert!(rest_start.elapsed() < Duration::from_secs(2));
        assert_eq!(handle.snapshot_sample_count(), 1);
        assert!(handle.snapshot_cache_hits() >= 3);

        let ev_id = handle.publish_event("custom.ping", "{\"ok\":true}".to_string());
        let deadline2 = Instant::now() + Duration::from_secs(2);
        while received_count.load(Ordering::Acquire) < 4 && Instant::now() < deadline2 {
            thread::sleep(Duration::from_millis(15));
        }
        assert_eq!(received_count.load(Ordering::Acquire), 4);

        // 7. Last-Event-ID resume verification
        let _ev2 = handle.publish_event("custom.resumed", "{\"n\":2}".to_string());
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
                if buf.contains("custom.resumed") {
                    found_missed = true;
                    break;
                }
            }
            assert!(found_missed, "Last-Event-ID must replay missed event");
        }

        // 8. Logout session A -> immediately emits `event: auth.revoked` & drops its 3 SSE streams
        let logout_resp = post_authed(&sock, "/api/v2/auth/logout", &cookie_a, &csrf_a, "");
        assert!(logout_resp.starts_with("HTTP/1.1 200 OK"));
        assert!(logout_resp.contains("\"disconnected_sse\":3"));

        let after_logout = get_authed(&sock, "/api/v2/overview", &cookie_a);
        assert!(after_logout.starts_with("HTTP/1.1 401 "));

        // 9. Graceful stop & clean restart on the SAME socket path (instant Condvar + blocking accept wakeup)
        let stop_start = Instant::now();
        handle.stop();
        assert!(
            stop_start.elapsed() < Duration::from_secs(1),
            "blocking accept + Condvar blackbox loop must shut down cleanly without waiting full interval"
        );
        for t in sse_threads {
            let (idx, saw_retry, saw_custom, saw_revoked, reason) = t.join().unwrap();
            assert!(saw_retry, "SSE client {idx} missing retry: 2000");
            assert!(saw_custom, "SSE client {idx} missed custom.ping");
            if idx < 3 {
                assert!(saw_revoked, "revoked session {idx} must receive event: auth.revoked");
                assert_eq!(reason, "session_revoked");
            } else {
                assert_eq!(reason, "server_shutdown");
            }
        }

        let handle2 = ApidServer::start(cfg).expect("restart ferro-apid cleanly");
        let h2 = send_raw_uds(&sock, "GET /api/v2/healthz HTTP/1.1\r\nHost: router\r\n\r\n");
        assert!(h2.starts_with("HTTP/1.1 200 OK"));
        handle2.stop();

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn e2e_real_workspace_txcfg_32slots_wan_fttr_ota_integration() {
        let dir = make_test_dir("w2_int");
        let sysroot = dir.join("sys");
        let sock = dir.join("apid.sock");
        setup_sysroot(&sysroot, "zte,g100p-17n6", "", true);

        let cfg = ApidConfig {
            socket_path: sock.clone(),
            sysroot: Some(sysroot.clone()),
            tx_state_dir: None,
            tx_config_path: None,
            auth: AuthConfig::for_test_only("root", "Wave2Pass!"),
            blackbox_interval_ms: 500,
            ..ApidConfig::default()
        };
        let handle = ApidServer::start(cfg).unwrap();
        let (_resp, cookie, csrf) = login_helper(&sock, "Wave2Pass!");

        // 1. Real `zwrt-txcfg`: diff -> commit -> confirm -> healthz reports real config_gen=1
        let diff_resp = post_authed(
            &sock,
            "/api/v2/tx/diff",
            &cookie,
            &csrf,
            "{\"hostname\":\"Ferro-Wave2\"}",
        );
        assert!(diff_resp.starts_with("HTTP/1.1 200 OK"), "diff: {diff_resp}");
        assert!(diff_resp.contains("\"preflight_ok\":true"));

        // External sandbox mutation via declarative tx/diff MUST be rejected (409 TX_CONFLICT)
        let ext_resp = post_authed(
            &sock,
            "/api/v2/tx/diff",
            &cookie,
            &csrf,
            "{\"external_sandbox_app\":\"mihomo\"}",
        );
        assert!(ext_resp.starts_with("HTTP/1.1 409 "), "ext_resp: {ext_resp}");
        assert!(ext_resp.contains("\"code\":\"TX_CONFLICT\""));

        let commit_resp = post_authed(
            &sock,
            "/api/v2/tx/commit",
            &cookie,
            &csrf,
            "{\"hostname\":\"Ferro-Wave2\"}",
        );
        assert!(commit_resp.starts_with("HTTP/1.1 200 OK"), "commit: {commit_resp}");
        assert!(commit_resp.contains("\"generation\":1"));
        assert!(commit_resp.contains("\"top_status\":\"Experimental\"")); // 17N6 board_maturity=Experimental

        let confirm_resp = post_authed(&sock, "/api/v2/tx/confirm", &cookie, &csrf, "{}");
        assert!(confirm_resp.starts_with("HTTP/1.1 200 OK"), "confirm: {confirm_resp}");
        assert!(confirm_resp.contains("\"phase\":\"confirmed\""));

        let health_after = send_raw_uds(&sock, "GET /api/v2/healthz HTTP/1.1\r\nHost: router\r\n\r\n");
        assert!(health_after.contains("\"config_gen\":1"));
        assert!(health_after.contains("\"head_valid\":true"));

        // Out-of-band external tamper of active config.toml -> 409 EXTERNAL_DRIFT_DETECTED!
        let active_cfg = sysroot.join("etc/zwrt/config.toml");
        let mut raw_cfg = fs::read_to_string(&active_cfg).unwrap();
        raw_cfg.push_str("\n# external script edit\n");
        fs::write(&active_cfg, raw_cfg).unwrap();

        let drift_get = get_authed(&sock, "/api/v2/tx/drift", &cookie);
        assert!(drift_get.starts_with("HTTP/1.1 200 OK"));
        assert!(drift_get.contains("\"has_drift\":true"));

        let drift_blocked = post_authed(
            &sock,
            "/api/v2/tx/commit",
            &cookie,
            &csrf,
            "{\"hostname\":\"ShouldBlock\"}",
        );
        assert!(drift_blocked.starts_with("HTTP/1.1 409 "), "drift: {drift_blocked}");
        assert!(drift_blocked.contains("\"code\":\"EXTERNAL_DRIFT_DETECTED\""));

        // Adopt external drift -> gen=2
        let resolved = post_authed(
            &sock,
            "/api/v2/tx/drift-resolve",
            &cookie,
            &csrf,
            "{\"action\":\"import\"}",
        );
        assert!(resolved.starts_with("HTTP/1.1 200 OK"), "resolve: {resolved}");
        assert!(resolved.contains("\"generation\":2"));

        // 2. Real `zte-sqm-ctl` 32-slot HW rate-limit manager: 33rd unique MAC -> 409 HARDWARE_SLOTS_EXHAUSTED
        for idx in 1u8..=32u8 {
            let body = format!(
                "{{\"mac\":\"02:00:00:00:00:{idx:02x}\",\"upload_bit_s\":10000000,\"download_bit_s\":50000000,\"online\":{}}}",
                if idx <= 20 { "true" } else { "false" }
            );
            let r = post_authed(&sock, "/api/v2/traffic/limits", &cookie, &csrf, &body);
            assert!(r.starts_with("HTTP/1.1 200 OK"), "slot {idx} failed: {r}");
        }

        // 33rd distinct MAC MUST return 409 HARDWARE_SLOTS_EXHAUSTED with exact SlotAllocationErrorDetails
        let slot33 = post_authed(
            &sock,
            "/api/v2/traffic/limits",
            &cookie,
            &csrf,
            "{\"mac\":\"02:00:00:00:00:21\",\"upload_bit_s\":10000000,\"download_bit_s\":50000000}",
        );
        assert!(slot33.starts_with("HTTP/1.1 409 "), "slot33: {slot33}");
        assert!(slot33.contains("\"code\":\"HARDWARE_SLOTS_EXHAUSTED\""));
        assert!(slot33.contains("\"used\":32"));
        assert!(slot33.contains("\"max\":32"));
        assert!(slot33.contains("\"online\":20"));
        assert!(slot33.contains("\"offline\":12"));
        assert!(slot33.contains("\"default_action\":\"reject_no_evict_no_silent_fallback\""));

        // Updating an already-allocated MAC succeeds even at 32/32
        let update_existing = post_authed(
            &sock,
            "/api/v2/clients/02:00:00:00:00:01/action",
            &cookie,
            &csrf,
            "{\"upload_bit_s\":20000000,\"download_bit_s\":80000000}",
        );
        assert!(update_existing.starts_with("HTTP/1.1 200 OK"), "update: {update_existing}");
        assert!(update_existing.contains("\"action\":\"updated_existing\""));

        // Explicit release frees 1 slot -> 33rd MAC now succeeds
        let del_req = format!(
            "DELETE /api/v2/traffic/limits?mac=02:00:00:00:00:20 HTTP/1.1\r\n\
             Host: 192.168.100.1\r\nOrigin: https://192.168.100.1\r\nX-Forwarded-Proto: https\r\n\
             Cookie: {cookie}\r\nX-Ferro-CSRF: {csrf}\r\nContent-Length: 0\r\n\r\n"
        );
        let del_resp = send_raw_uds(&sock, &del_req);
        assert!(del_resp.starts_with("HTTP/1.1 200 OK"));
        assert!(del_resp.contains("\"released\":true"));

        let slot33_now = post_authed(
            &sock,
            "/api/v2/traffic/limits",
            &cookie,
            &csrf,
            "{\"mac\":\"02:00:00:00:00:21\",\"upload_bit_s\":10000000,\"download_bit_s\":50000000}",
        );
        assert!(slot33_now.starts_with("HTTP/1.1 200 OK"));

        // 3. Real `zwrt-fw` PolicyMetadataContract
        let routing = get_authed(&sock, "/api/v2/traffic/routing", &cookie);
        assert!(routing.starts_with("HTTP/1.1 200 OK"));
        assert!(routing.contains("\"ct_mark_exclusive_sqm\":true"));

        // 4. Real `zte-npu-ctl` Multi-WAN + USB-WAN D-22 + FTTR laser guard on 17N6
        let mw = get_authed(&sock, "/api/v2/wan/multiwan", &cookie);
        assert!(mw.starts_with("HTTP/1.1 200 OK"));
        assert!(mw.contains("\"multiwan_fwmark_mask\":\"0x000000ff\""));
        assert!(mw.contains("\"unsupported_smac0_in_use\""));

        let fttr_laser = post_authed(&sock, "/api/v2/wireless/fttr/laser", &cookie, &csrf, "{}");
        assert!(fttr_laser.starts_with("HTTP/1.1 409 "), "fttr_laser: {fttr_laser}");
        assert!(fttr_laser.contains("\"code\":\"BOARD_CAPABILITY_UNSUPPORTED\""));

        // 5. Real `zte-ota` single-UBI status & transit .itb rejection
        let ota_st = get_authed(&sock, "/api/v2/system/ota", &cookie);
        assert!(ota_st.starts_with("HTTP/1.1 200 OK"));
        assert!(ota_st.contains("\"flash_topology\":\"single_ubi_no_rescue\""));
        assert!(ota_st.contains("\"supports_automatic_slot_rollback\":false"));
        assert!(ota_st.contains("\"compat_version\":\"2.0\""));

        let ota_transit = post_authed(
            &sock,
            "/api/v2/system/ota/apply",
            &cookie,
            &csrf,
            "{\"filename\":\"zwrt-g100p-17n6-transit.itb\"}",
        );
        assert!(ota_transit.starts_with("HTTP/1.1 409 "), "transit: {ota_transit}");
        assert!(ota_transit.contains("\"code\":\"INVALID_ARTIFACT_TYPE\""));

        handle.stop();
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn sse_bus_aligns_events_yaml_defaults_and_isolates_slow_client() {
        assert_eq!(DEFAULT_SSE_RETRY_MS, 2000);
        assert_eq!(DEFAULT_CLIENT_QUEUE_CAP, 64);
        assert_eq!(DEFAULT_MAX_SSE_CLIENTS, 4);
        assert_eq!(SSE_HEARTBEAT_WIRE, ": heartbeat\n\n");

        let bus = Arc::new(SseBus::new(4, 3));
        let slow = bus.subscribe("sess-slow".to_string(), None).unwrap();
        let fast = bus.subscribe("sess-fast".to_string(), None).unwrap();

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
            bus.publish("hud.delta", format!("{{\"i\":{i}}}"));
            thread::sleep(Duration::from_millis(5));
        }

        let got = fast_handle.join().unwrap();
        assert_eq!(got.len(), 10);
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
            auth: AuthConfig::for_test_only("root", "Pass123!"),
            blackbox_interval_ms: 30,
            ..ApidConfig::default()
        };
        let handle = ApidServer::start(cfg).unwrap();
        thread::sleep(Duration::from_millis(120));

        let (_resp, cookie, _csrf) = login_helper(&sock, "Pass123!");
        let frames_resp = get_authed(&sock, "/api/v2/blackbox/frames?limit=10", &cookie);
        assert!(frames_resp.starts_with("HTTP/1.1 200 OK"));
        assert!(frames_resp.contains("\"frame_bytes\":128"));
        assert!(frames_resp.contains("\"nand_writes\":0"));
        assert!(frames_resp.contains("\"ram_only_invariant\":true"));

        let mut s = UnixStream::connect(&sock).unwrap();
        s.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
        let req = format!(
            "GET /api/v2/blackbox/export HTTP/1.1\r\nHost: 192.168.100.1\r\nCookie: {cookie}\r\n\r\n"
        );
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
    fn board_capabilities_honesty_and_cli_check_config() {
        let g100s = BoardCapabilities::g100s_17n3();
        assert_eq!(g100s.board_id, "g100s-17n3");
        assert_eq!(g100s.compatible, "zte,g100s-17n3");
        assert_eq!(g100s.tcf_pool_mib, 18);
        assert_eq!(g100s.usb_wan_d22, SupportLevel::Unsupported);
        assert_eq!(g100s.fttr_uni56, SupportLevel::Experimental);
        assert!(!g100s.fttr_vlan_aware_tx);
        assert!(!g100s.fttr_live_onu_verified);
        assert_eq!(g100s.hw_rate_slots_max, 32);

        let g100p_256 = BoardCapabilities::g100p_17n3_256m();
        assert_eq!(g100p_256.board_id, "g100p-17n3-256m");
        assert_eq!(g100p_256.compatible, "zte,g100p-17n3-256m");
        assert_eq!(g100p_256.tcf_pool_mib, 0);
        assert!(g100p_256.nand_read_only_guard);
        assert_eq!(g100p_256.usb_wan_d22, SupportLevel::Unsupported);

        let g100p_n6 = BoardCapabilities::g100p_17n6();
        assert_eq!(g100p_n6.board_id, "g100p-17n6");
        assert_eq!(g100p_n6.compatible, "zte,g100p-17n6");
        assert_eq!(g100p_n6.tcf_pool_mib, 0);
        assert_eq!(g100p_n6.board_maturity, SupportLevel::Experimental);
        assert_eq!(g100p_n6.fttr_uni56, SupportLevel::Unsupported);
        assert_eq!(g100p_n6.usb_wan_d22, SupportLevel::Unsupported);

        assert_eq!(run_cli(&["ferro-apid".into(), "--help".into()]), 0);
        assert_eq!(run_cli(&["ferro-apid".into(), "--version".into()]), 0);
        assert_eq!(run_cli(&["ferro-apid".into(), "--check-config".into()]), 0);
        assert_eq!(run_cli(&["ferro-apid".into(), "--bogus".into()]), 2);
    }
}
