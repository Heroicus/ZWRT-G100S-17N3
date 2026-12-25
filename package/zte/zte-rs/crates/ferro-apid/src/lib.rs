// SPDX-License-Identifier: GPL-2.0-only
//! FerroOS 4.0 deterministic control-plane API daemon library (`ferro-apid`).
//!
//! Zero external crates, zero AI / zero MCP:
//! - HTTP/1.1 over Unix Domain Socket (`UnixListener`) with TOCTOU-free `0o660` bind
//! - Blocking `accept()` + Condvar-paced 1 Hz blackbox loop (zero busy-wait wakeups)
//! - `HttpOnly; SameSite=Strict; Secure` cookie auth + `/etc/shadow` verification
//!   + exact-scheme Origin/Host & CSRF write guard
//! - WHATWG EventSource SSE bus (`/api/stream`) aligned 1:1 with `events.yaml`
//! - Unified TTL-shared truth snapshot with strict `hw=0` anti-fake-green-light guard
//! - Flat five-dimensional deterministic execution receipts (`Receipt5D`)
//! - Real backend wiring to OpenWrt native `/etc/config/*` (UCI) & `ferro-net-tx`,
//!   `zte-sqm-ctl`, `zte-npu-ctl`, `zwrt-fw`, `zwrt-netd`, `zte-ota`, `zte-hal`, and `zwrt-flight`

pub mod app_store;
pub mod auth;
pub mod backend;
pub mod crypto;
pub mod ddnsto;
pub mod device_id;
pub mod domains_net;
pub mod domains_ops;
pub mod gateway_opt;
pub mod http;
pub mod ikuai_ctrl;
pub(crate) mod infra;
pub mod ipsec_gw;
pub mod live_hw;
pub mod mwan_isp;
pub mod pkg_mgr;
pub mod receipt;
pub mod server;
pub mod setup_wizard;
pub mod snapshot;
pub mod socat;
pub mod sse;
pub mod storage_ksmbd;
pub mod traffic_stats;
pub mod wan_mode;
pub mod wireguard;
pub mod zmesh;

pub use auth::{
    extract_cookie, has_forbidden_query_token, lookup_shadow_hash, parse_url_origin,
    validate_same_origin, validate_same_origin_with_proxy, verify_stored_hash, AuthConfig,
    AuthEngine, AuthError, CredentialSource, SessionRecord, CSRF_HEADER_NAME, DEFAULT_SHADOW_PATH,
    SESSION_COOKIE_NAME,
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
pub use server::{
    ApidConfig, ApidHandle, ApidServer, DEFAULT_READY_MARKER_PATH, DEFAULT_STATE_DIR,
    DEFAULT_UNIX_SOCK_PATH,
};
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
            "POST /api/auth/login HTTP/1.1\r\n\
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
            b"POST /api/tx/confirm HTTP/1.1\r\nHost: 192.168.100.1\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n".as_slice(),
        );
        match http::read_http_request(&mut te_req) {
            Err(http::ReadHttpError::Http(501, "VALIDATION_ERROR", _)) => {}
            other => panic!("expected 501 for Transfer-Encoding, got {other:?}"),
        }

        // 2. Duplicate conflicting Content-Length MUST be rejected with 400
        let mut cl_dup = io::Cursor::new(
            b"POST /api/auth/login HTTP/1.1\r\nHost: 192.168.100.1\r\nContent-Length: 2\r\nContent-Length: 10\r\n\r\n{}".as_slice(),
        );
        match http::read_http_request(&mut cl_dup) {
            Err(http::ReadHttpError::Http(400, "VALIDATION_ERROR", _)) => {}
            other => panic!("expected 400 for duplicate Content-Length, got {other:?}"),
        }

        // 3. Duplicate identical Content-Length MUST also be rejected with 400
        let mut cl_same = io::Cursor::new(
            b"POST /api/auth/login HTTP/1.1\r\nHost: 192.168.100.1\r\nContent-Length: 2\r\nContent-Length: 2\r\n\r\n{}".as_slice(),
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

        // TLS-terminating reverse proxy & DDNSTO Host-rewrite matrix (`validate_same_origin_with_proxy`):
        // 1. HTTPS proxy preserving Host (:443 & non-standard :8443 stripped from Host)
        assert!(validate_same_origin_with_proxy(
            Some("rtr.example.com"),
            None,
            false,
            Some("https://rtr.example.com"),
            None,
            None,
            false,
            true
        )
        .is_ok());
        assert!(validate_same_origin_with_proxy(
            Some("rtr.example.com"),
            None,
            false,
            Some("https://rtr.example.com:8443"),
            None,
            None,
            false,
            true
        )
        .is_ok());
        // 2. Trusted proxy rewriting Host -> 127.0.0.1 with X-Forwarded-Host
        assert!(validate_same_origin_with_proxy(
            Some("127.0.0.1"),
            Some("my-rtr.kooldns.cn, 10.0.0.1"),
            false,
            Some("https://my-rtr.kooldns.cn"),
            None,
            None,
            true,
            true
        )
        .is_ok());
        // Untrusted public peer (allow_proxy_host=false) MUST ignore X-Forwarded-Host
        assert_eq!(
            validate_same_origin_with_proxy(
                Some("127.0.0.1"),
                Some("my-rtr.kooldns.cn"),
                false,
                Some("https://my-rtr.kooldns.cn"),
                None,
                None,
                false,
                true
            ),
            Err(AuthError::OriginMismatch)
        );
        // 3. Trusted proxy rewriting Host -> 127.0.0.1 without X-Forwarded-Host + Sec-Fetch-Site: same-origin
        assert!(validate_same_origin_with_proxy(
            Some("127.0.0.1"),
            None,
            false,
            Some("https://my-rtr.kooldns.cn"),
            Some("https://my-rtr.kooldns.cn/ferro/"),
            Some("same-origin"),
            true,
            true
        )
        .is_ok());
        // Mismatched Referer origin breaks Iron Rule 3 fallback
        assert_eq!(
            validate_same_origin_with_proxy(
                Some("127.0.0.1"),
                None,
                false,
                Some("https://my-rtr.kooldns.cn"),
                Some("https://evil.com/phish"),
                Some("same-origin"),
                true,
                true
            ),
            Err(AuthError::OriginMismatch)
        );
        // 4. Cross-site / same-site / missing Sec-Fetch-Site strictly rejected
        for sfs in [Some("cross-site"), Some("same-site"), Some("none"), None] {
            assert_eq!(
                validate_same_origin_with_proxy(
                    Some("127.0.0.1"),
                    None,
                    false,
                    Some("https://evil.com"),
                    None,
                    sfs,
                    true,
                    true
                ),
                Err(AuthError::OriginMismatch)
            );
        }
        // 5. Scheme downgrade (expected_https=true + http://) strictly rejected even with Sec-Fetch-Site: same-origin
        assert_eq!(
            validate_same_origin_with_proxy(
                Some("192.168.100.1"),
                Some("192.168.100.1"),
                true,
                Some("http://192.168.100.1"),
                Some("http://192.168.100.1/ferro/"),
                Some("same-origin"),
                true,
                true
            ),
            Err(AuthError::OriginMismatch)
        );

        // Production default MUST use /etc/shadow (zero hardcoded password) and fail closed on missing/locked shadow
        let dir = make_test_dir("shadow");
        let missing_shadow = dir.join("nonexistent_shadow");
        let auth_missing = AuthEngine::new(AuthConfig::from_shadow("root", missing_shadow));
        assert!(!auth_missing.is_password_empty());
        assert_eq!(
            auth_missing.login("root", "ferro-initial-change-me", 1000),
            Err(AuthError::InvalidCredentials)
        );
        assert_eq!(
            auth_missing.login("root", "", 1000),
            Err(AuthError::InvalidCredentials)
        );

        // Locked entries (!, *, !$...) and missing user MUST fail closed; verify_stored_hash stays fail-closed on ""
        assert!(!verify_stored_hash("", ""));
        let shadow_file = dir.join("shadow");
        let auth_shadow = AuthEngine::new(AuthConfig::from_shadow("root", shadow_file.clone()));

        fs::write(&shadow_file, "daemon:*:0:0:99999:7:::\n").unwrap();
        assert!(!auth_shadow.is_password_empty());
        assert_eq!(auth_shadow.login("root", "", 1000), Err(AuthError::InvalidCredentials));

        for locked in [
            "root:!:19000:0:99999:7:::\n",
            "root:*:19000:0:99999:7:::\n",
            "root:!$sha256$salt1234abcd5678$0000:19000:0:99999:7:::\n",
        ] {
            fs::write(&shadow_file, locked).unwrap();
            assert!(!auth_shadow.is_password_empty());
            assert_eq!(auth_shadow.login("root", "", 1000), Err(AuthError::InvalidCredentials));
            assert_eq!(
                auth_shadow.login("root", "anything", 1000),
                Err(AuthError::InvalidCredentials)
            );
        }

        // OpenWrt fresh flash (`root::...`): is_password_empty() == true, allows ONLY "" login,
        // rejects non-empty wrong password, and transitions cleanly via set_password().
        fs::write(
            &shadow_file,
            "root::19000:0:99999:7:::\ndaemon:*:0:0:99999:7:::\n",
        )
        .unwrap();
        assert!(auth_shadow.is_password_empty());
        assert_eq!(
            auth_shadow.login("root", "wrong-guess", 1000),
            Err(AuthError::InvalidCredentials)
        );
        let empty_sess = auth_shadow
            .login("root", "", 1000)
            .expect("fresh-flash empty root:: must allow empty-password login");
        assert_eq!(empty_sess.username, "root");
        assert!(!empty_sess.csrf_token.is_empty());

        // Validation guards in set_password (must never echo plaintext secrets in error strings).
        for bad in ["", "123", "bad\nsecret", "bad\rsecret", "bad\0secret"] {
            let err = auth_shadow.set_password(bad).unwrap_err();
            assert!(!err.contains("secret"), "error leaked secret: {err}");
        }
        assert!(auth_shadow.set_password(&"x".repeat(129)).is_err());

        // Setting a real password atomically rewrites test shadow with 0600, preserves other
        // lines/fields, clears is_password_empty(), rejects old "", and accepts new password.
        auth_shadow
            .set_password("RealAdminPass#40")
            .expect("set_password must update custom test shadow file");
        assert!(!auth_shadow.is_password_empty());
        let mode = fs::metadata(&shadow_file).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
        let shadow_after = fs::read_to_string(&shadow_file).unwrap();
        assert!(shadow_after.contains(":19000:0:99999:7:::"));
        assert!(shadow_after.contains("daemon:*:0:0:99999:7:::"));
        assert!(!shadow_after.contains("RealAdminPass#40"));
        assert_eq!(
            auth_shadow.login("root", "", 1001),
            Err(AuthError::InvalidCredentials)
        );
        assert_eq!(
            auth_shadow.login("root", "WrongPass", 1001),
            Err(AuthError::InvalidCredentials)
        );
        let sess = auth_shadow
            .login("root", "RealAdminPass#40", 1001)
            .expect("newly set shadow password must authenticate");
        assert_eq!(sess.username, "root");

        // In-memory SaltedHash supports set_password; Unconfigured rejects fail-closed.
        let auth_mem = AuthEngine::new(AuthConfig::for_test_only("root", "InitPass#1"));
        assert!(!auth_mem.is_password_empty());
        auth_mem.set_password("Rotated#40").expect("in-memory password rotation");
        assert!(!auth_mem.verify_credentials("root", "InitPass#1"));
        assert!(auth_mem.verify_credentials("root", "Rotated#40"));

        let auth_unconf = AuthEngine::new(AuthConfig {
            credential_source: CredentialSource::Unconfigured,
            ..AuthConfig::default()
        });
        assert!(!auth_unconf.is_password_empty());
        assert!(auth_unconf.set_password("ValidPass#40").is_err());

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
            auth: AuthConfig::for_test_only("root", "S3cretFerro!"),
            snapshot_ttl_ms: 5000,
            conntrack_scan_cap: 1024,
            blackbox_interval_ms: 40,
            sse_heartbeat_ms: 250,
            max_sse_clients: 8,
            sse_client_queue: 6,
            boot_id: "test-boot-e2e".to_string(),
            ..ApidConfig::default()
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
            .expect("zte-ota ControlPlaneHealthProbe must verify ferro-apid /api/healthz");
        assert!(ota_probe.healthy);
        assert!(ota_probe.control_plane_ready);
        assert_eq!(ota_probe.head_valid, Some(true));

        let unauth_ov = send_raw_uds(&sock, "GET /api/overview HTTP/1.1\r\nHost: router\r\n\r\n");
        assert!(unauth_ov.starts_with("HTTP/1.1 401 "));
        assert!(unauth_ov.contains("\"code\":\"UNAUTHORIZED\""));
        assert!(unauth_ov.contains("\"request_id\":\"req-"));

        // Query-string token auth MUST be rejected with 401 QUERY_TOKEN_FORBIDDEN (openapi.yaml)
        let query_tok = send_raw_uds(
            &sock,
            "GET /api/stream?token=leaked123 HTTP/1.1\r\nHost: router\r\n\r\n",
        );
        assert!(query_tok.starts_with("HTTP/1.1 401 "));
        assert!(query_tok.contains("\"code\":\"QUERY_TOKEN_FORBIDDEN\""));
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
                "POST /api/auth/login HTTP/1.1\r\nHost: 192.168.100.1\r\nOrigin: http://192.168.100.1\r\nX-Forwarded-Proto: https\r\nContent-Length: {}\r\n\r\n{}",
                downgrade_body.len(),
                downgrade_body
            ),
        );
        assert!(downgrade_login.starts_with("HTTP/1.1 403 "));
        assert!(downgrade_login.contains("\"code\":\"ORIGIN_MISMATCH\""));

        let (_login_b, cookie_b, _csrf_b) = login_helper(&sock, "S3cretFerro!");

        // Zero AI / MCP route verification
        let mcp_404 = get_authed(&sock, "/api/mcp", &cookie_a);
        assert!(mcp_404.starts_with("HTTP/1.1 404 "));
        assert!(mcp_404.contains("\"code\":\"NOT_FOUND\""));

        // 3. CSRF / Origin / Replay write guards with canonical UPPER_SNAKE_CASE codes
        let body_freeze = "{\"reason\":\"test_guard\"}";
        let no_csrf = send_raw_uds(
            &sock,
            &format!(
                "POST /api/blackbox/freeze HTTP/1.1\r\nHost: 192.168.100.1\r\nOrigin: https://192.168.100.1\r\nCookie: {cookie_a}\r\nContent-Length: {}\r\n\r\n{}",
                body_freeze.len(),
                body_freeze
            ),
        );
        assert!(no_csrf.starts_with("HTTP/1.1 403 "));
        assert!(no_csrf.contains("\"code\":\"CSRF_VALIDATION_FAILED\""));

        let bad_origin = send_raw_uds(
            &sock,
            &format!(
                "POST /api/blackbox/freeze HTTP/1.1\r\nHost: 192.168.100.1\r\nOrigin: https://evil.example\r\nCookie: {cookie_a}\r\nX-Ferro-CSRF: {csrf_a}\r\nContent-Length: {}\r\n\r\n{}",
                body_freeze.len(),
                body_freeze
            ),
        );
        assert!(bad_origin.starts_with("HTTP/1.1 403 "));
        assert!(bad_origin.contains("\"code\":\"ORIGIN_MISMATCH\""));

        let replay_write = send_raw_uds(
            &sock,
            &format!(
                "POST /api/blackbox/freeze HTTP/1.1\r\nHost: 192.168.100.1\r\nOrigin: https://192.168.100.1\r\nCookie: {cookie_a}\r\nX-Ferro-CSRF: {csrf_a}\r\nX-Ferro-View-Mode: replay\r\nContent-Length: {}\r\n\r\n{}",
                body_freeze.len(),
                body_freeze
            ),
        );
        assert!(replay_write.starts_with("HTTP/1.1 409 "));
        assert!(replay_write.contains("\"code\":\"REPLAY_READ_ONLY\""));

        let ok_freeze = post_authed(&sock, "/api/blackbox/freeze", &cookie_a, &csrf_a, body_freeze);
        assert!(ok_freeze.starts_with("HTTP/1.1 200 OK"), "freeze failed: {ok_freeze}");

        // 4. Capabilities honesty for 17N6 without zte,companion-fttr (older DTB):
        //    dual board_id + compatible + OpenAPI string enums report fttr_uni56=Unsupported
        let caps = get_authed(&sock, "/api/capabilities", &cookie_a);
        assert!(caps.starts_with("HTTP/1.1 200 OK"));
        assert!(caps.contains("\"board_id\":\"g100p-17n6\""));
        assert!(caps.contains("\"compatible\":\"zte,g100p-17n6\""));
        assert!(caps.contains("\"slot_33_policy\":\"reject_default\""));
        assert!(caps.contains("\"smac0_occupied_by_lan5\""));
        assert!(caps.contains("\"fttr_uni56\":\"Unsupported\""));
        assert!(caps.contains("\"usb_wan_d22\":\"Unsupported\""));
        assert!(caps.contains("\"receipt\":{"));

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
                    "GET /api/stream HTTP/1.1\r\nHost: 192.168.100.1\r\nAccept: text/event-stream\r\nCookie: {ck}\r\n\r\n"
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
                let r = get_authed(&sock_c, "/api/overview", &ck);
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
                "GET /api/stream HTTP/1.1\r\nHost: 192.168.100.1\r\nCookie: {cookie_b}\r\nLast-Event-ID: {ev_id}\r\n\r\n"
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
        let logout_resp = post_authed(&sock, "/api/auth/logout", &cookie_a, &csrf_a, "");
        assert!(logout_resp.starts_with("HTTP/1.1 200 OK"));
        assert!(logout_resp.contains("\"disconnected_sse\":3"));

        let after_logout = get_authed(&sock, "/api/overview", &cookie_a);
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
        let h2 = send_raw_uds(&sock, "GET /api/healthz HTTP/1.1\r\nHost: router\r\n\r\n");
        assert!(h2.starts_with("HTTP/1.1 200 OK"));
        // Explicit backward-compatibility check: legacy `/api/v2/healthz` transparently routes to `/api/healthz`.
        let h2_legacy = send_raw_uds(&sock, "GET /api/v2/healthz HTTP/1.1\r\nHost: router\r\n\r\n");
        assert!(
            h2_legacy.starts_with("HTTP/1.1 200 OK"),
            "legacy /api/v2/healthz compat must return 200 OK: {h2_legacy}"
        );
        handle2.stop();

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn e2e_real_workspace_net_tx_32slots_wan_fttr_ota_integration() {
        let dir = make_test_dir("w2_int");
        let sysroot = dir.join("sys");
        let sock = dir.join("apid.sock");
        setup_sysroot(&sysroot, "zte,g100p-17n6", "", true);
        let etc_cfg = sysroot.join("etc/config");
        fs::create_dir_all(&etc_cfg).unwrap();
        let net_path = etc_cfg.join("network");
        let net_baseline = "config device\n\toption name 'br-lan'\n\toption type 'bridge'\n\tlist ports 'lan1'\n\nconfig interface 'lan'\n\toption device 'br-lan'\n\toption proto 'static'\n\toption ipaddr '192.168.10.1'\n\nconfig interface 'wan'\n\toption proto 'pppoe'\n\toption username 'isp_u'\n\toption password 'SuperSecretPppoe99!'\n";
        fs::write(&net_path, net_baseline).unwrap();
        fs::write(
            etc_cfg.join("wireless"),
            "config wifi-iface 'default_radio0'\n\toption ssid 'FerroTest'\n\toption key 'WifiSecretKey#88'\n",
        )
        .unwrap();

        let cfg = ApidConfig {
            socket_path: sock.clone(),
            sysroot: Some(sysroot.clone()),
            tx_state_dir: None,
            auth: AuthConfig::for_test_only("root", "Wave2Pass!"),
            blackbox_interval_ms: 500,
            ..ApidConfig::default()
        };
        let handle = ApidServer::start(cfg).unwrap();
        let (_resp, cookie, csrf) = login_helper(&sock, "Wave2Pass!");

        // 1. Native `ferro-net-tx` status/confirm/rollback + native `/api/system/backup` & `/api/tx/ledger`
        let st_idle = get_authed(&sock, "/api/tx/status", &cookie);
        assert!(st_idle.starts_with("HTTP/1.1 200 OK"), "tx status: {st_idle}");
        assert!(st_idle.contains("\"tx_kind\":\"net_tx\""), "{st_idle}");
        assert!(st_idle.contains("\"status\":\"idle\""), "{st_idle}");
        assert!(st_idle.contains("\"pending\":false"), "{st_idle}");
        assert!(st_idle.contains("\"confirmation_required\":false"), "{st_idle}");
        assert!(st_idle.contains("\"head_generation\":0"), "{st_idle}");
        assert!(st_idle.contains("\"drift_detected\":false"), "{st_idle}");

        let backup = get_authed(&sock, "/api/system/backup", &cookie);
        assert!(backup.starts_with("HTTP/1.1 200 OK"), "backup: {backup}");
        assert!(backup.contains("\"config_source\":\"native_uci\""), "{backup}");
        assert!(backup.contains("\"backup_format\":\"openwrt_tar_gz\""), "{backup}");
        assert!(backup.contains("\"secrets_redacted\":true"), "{backup}");
        assert!(!backup.contains("SuperSecretPppoe99!"), "PPPoE secret leaked: {backup}");
        assert!(!backup.contains("WifiSecretKey#88"), "Wi-Fi key leaked: {backup}");

        let ledger = get_authed(&sock, "/api/tx/ledger", &cookie);
        assert!(ledger.starts_with("HTTP/1.1 200 OK"), "ledger: {ledger}");
        assert!(ledger.contains("\"config_source\":\"native_uci\""), "{ledger}");

        // Deprecated TOML tx/artifact routes MUST return 404 NOT_FOUND
        for dead_post in ["/api/tx/diff", "/api/tx/commit"] {
            let r = post_authed(&sock, dead_post, &cookie, &csrf, "{}");
            assert!(r.starts_with("HTTP/1.1 404 "), "{dead_post}: {r}");
        }
        let dead_ff = get_authed(&sock, "/api/artifacts/ferrofile", &cookie);
        assert!(dead_ff.starts_with("HTTP/1.1 404 "), "ferrofile: {dead_ff}");

        // Pending `ferro-net-tx` -> status reports pending -> rollback restores baseline
        let tx1 = crate::wan_mode::begin_net_tx(Some(&sysroot), &net_path, net_baseline, false).unwrap();
        fs::write(&net_path, net_baseline.replace("lan1", "lan2")).unwrap();

        let st_pend = get_authed(&sock, "/api/tx/status", &cookie);
        assert!(st_pend.starts_with("HTTP/1.1 200 OK"), "{st_pend}");
        assert!(st_pend.contains(&tx1.tx_id), "{st_pend}");
        assert!(st_pend.contains("\"pending\":true"), "{st_pend}");
        assert!(st_pend.contains("\"confirmation_required\":true"), "{st_pend}");

        let rb_resp = post_authed(
            &sock,
            "/api/tx/rollback",
            &cookie,
            &csrf,
            &format!("{{\"tx_id\":\"{}\"}}", tx1.tx_id),
        );
        assert!(rb_resp.starts_with("HTTP/1.1 200 OK"), "rollback: {rb_resp}");
        assert!(rb_resp.contains("\"rolled_back\":true"), "{rb_resp}");
        assert_eq!(fs::read_to_string(&net_path).unwrap(), net_baseline);

        // Second `ferro-net-tx` -> confirm clears pending state cleanly
        let tx2 = crate::wan_mode::begin_net_tx(Some(&sysroot), &net_path, net_baseline, false).unwrap();
        let confirm_resp = post_authed(
            &sock,
            "/api/tx/confirm",
            &cookie,
            &csrf,
            &format!("{{\"tx_id\":\"{}\"}}", tx2.tx_id),
        );
        assert!(confirm_resp.starts_with("HTTP/1.1 200 OK"), "confirm: {confirm_resp}");
        assert!(confirm_resp.contains("\"phase\":\"confirmed\""), "{confirm_resp}");
        assert!(confirm_resp.contains("\"confirmed\":true"), "{confirm_resp}");

        let health_after = send_raw_uds(&sock, "GET /api/healthz HTTP/1.1\r\nHost: router\r\n\r\n");
        assert!(health_after.contains("\"config_gen\":0"), "{health_after}");
        assert!(health_after.contains("\"head_valid\":true"), "{health_after}");
        assert!(health_after.contains("\"tx_phase\":\"idle\""), "{health_after}");

        // 2. Real `zte-sqm-ctl` 32-slot HW rate-limit manager: 33rd unique MAC -> 409 HARDWARE_SLOTS_EXHAUSTED
        for idx in 1u8..=32u8 {
            let body = format!(
                "{{\"mac\":\"02:00:00:00:00:{idx:02x}\",\"upload_bit_s\":10000000,\"download_bit_s\":50000000,\"online\":{}}}",
                if idx <= 20 { "true" } else { "false" }
            );
            let r = post_authed(&sock, "/api/traffic/limits", &cookie, &csrf, &body);
            assert!(r.starts_with("HTTP/1.1 200 OK"), "slot {idx} failed: {r}");
        }

        // 33rd distinct MAC MUST return 409 HARDWARE_SLOTS_EXHAUSTED with exact SlotAllocationErrorDetails
        let slot33 = post_authed(
            &sock,
            "/api/traffic/limits",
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
            "/api/clients/02:00:00:00:00:01/action",
            &cookie,
            &csrf,
            "{\"upload_bit_s\":20000000,\"download_bit_s\":80000000}",
        );
        assert!(update_existing.starts_with("HTTP/1.1 200 OK"), "update: {update_existing}");
        assert!(update_existing.contains("\"action\":\"updated_existing\""));

        // Explicit release frees 1 slot -> 33rd MAC now succeeds
        let del_req = format!(
            "DELETE /api/traffic/limits?mac=02:00:00:00:00:20 HTTP/1.1\r\n\
             Host: 192.168.100.1\r\nOrigin: https://192.168.100.1\r\nX-Forwarded-Proto: https\r\n\
             Cookie: {cookie}\r\nX-Ferro-CSRF: {csrf}\r\nContent-Length: 0\r\n\r\n"
        );
        let del_resp = send_raw_uds(&sock, &del_req);
        assert!(del_resp.starts_with("HTTP/1.1 200 OK"));
        assert!(del_resp.contains("\"released\":true"));

        let slot33_now = post_authed(
            &sock,
            "/api/traffic/limits",
            &cookie,
            &csrf,
            "{\"mac\":\"02:00:00:00:00:21\",\"upload_bit_s\":10000000,\"download_bit_s\":50000000}",
        );
        assert!(slot33_now.starts_with("HTTP/1.1 200 OK"));

        // 3. Real `zwrt-fw` PolicyMetadataContract
        let routing = get_authed(&sock, "/api/traffic/routing", &cookie);
        assert!(routing.starts_with("HTTP/1.1 200 OK"));
        assert!(routing.contains("\"ct_mark_exclusive_sqm\":true"));

        // 4. Real `zte-npu-ctl` Multi-WAN + USB-WAN D-22 + FTTR laser guard on 17N6
        let mw = get_authed(&sock, "/api/wan/multiwan", &cookie);
        assert!(mw.starts_with("HTTP/1.1 200 OK"));
        assert!(mw.contains("\"multiwan_fwmark_mask\":\"0x000000ff\""));
        assert!(mw.contains("\"unsupported_smac0_in_use\""));

        let fttr_laser = post_authed(&sock, "/api/wireless/fttr/laser", &cookie, &csrf, "{}");
        assert!(fttr_laser.starts_with("HTTP/1.1 409 "), "fttr_laser: {fttr_laser}");
        assert!(fttr_laser.contains("\"code\":\"BOARD_CAPABILITY_UNSUPPORTED\""));

        // 5. Real `zte-ota` single-UBI status & transit .itb rejection
        let ota_st = get_authed(&sock, "/api/system/ota", &cookie);
        assert!(ota_st.starts_with("HTTP/1.1 200 OK"));
        assert!(ota_st.contains("\"flash_topology\":\"single_ubi_no_rescue\""));
        assert!(ota_st.contains("\"supports_automatic_slot_rollback\":false"));
        assert!(ota_st.contains("\"compat_version\":\"2.0\""));

        let ota_transit = post_authed(
            &sock,
            "/api/system/ota/apply",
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
        let frames_resp = get_authed(&sock, "/api/blackbox/frames?limit=10", &cookie);
        assert!(frames_resp.starts_with("HTTP/1.1 200 OK"));
        assert!(frames_resp.contains("\"frame_bytes\":128"));
        assert!(frames_resp.contains("\"nand_writes\":0"));
        assert!(frames_resp.contains("\"ram_only_invariant\":true"));

        let mut s = UnixStream::connect(&sock).unwrap();
        s.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
        let req = format!(
            "GET /api/blackbox/export HTTP/1.1\r\nHost: 192.168.100.1\r\nCookie: {cookie}\r\n\r\n"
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
        assert_eq!(g100p_n6.fttr_uni56, SupportLevel::Experimental);
        assert!(!g100p_n6.fttr_vlan_aware_tx);
        assert!(g100p_n6.fttr_matrix.is_supported());
        assert_eq!(g100p_n6.usb_wan_d22, SupportLevel::Unsupported);

        // Runtime DTB probing on g100p-17n6: WITH zte,companion-fttr -> ExperimentalUni56/supported=true,
        // WITHOUT zte,companion-fttr -> Unsupported/supported=false
        let n6_dt_dir = make_test_dir("n6_dt_fttr");
        setup_sysroot(&n6_dt_dir, "zte,g100p-17n6", "", true);
        let n6_no_fttr = BoardCapabilities::detect(Some(&n6_dt_dir));
        assert_eq!(n6_no_fttr.fttr_uni56, SupportLevel::Unsupported);
        assert!(!n6_no_fttr.fttr_matrix.is_supported());
        let mut w_off = zte_sys::json::JsonWriter::with_capacity(2048);
        n6_no_fttr.write_json(&mut w_off);
        let j_off = w_off.into_string();
        assert!(j_off.contains("\"fttr_uni56\":\"Unsupported\""), "{j_off}");
        assert!(j_off.contains("\"supported\":false"), "{j_off}");

        fs::write(
            n6_dt_dir.join("proc/device-tree/soc/ethernet@19000000/zte,companion-fttr"),
            b"",
        )
        .unwrap();
        let n6_with_fttr = BoardCapabilities::detect(Some(&n6_dt_dir));
        assert_eq!(n6_with_fttr.fttr_uni56, SupportLevel::Experimental);
        assert!(n6_with_fttr.fttr_matrix.is_supported());
        let mut w_on = zte_sys::json::JsonWriter::with_capacity(2048);
        n6_with_fttr.write_json(&mut w_on);
        let j_on = w_on.into_string();
        assert!(j_on.contains("\"fttr_uni56\":\"Experimental\""), "{j_on}");
        assert!(
            j_on.contains("\"support_tier\":\"experimental_uni56\""),
            "{j_on}"
        );
        assert!(j_on.contains("\"supported\":true"), "{j_on}");
        let _ = fs::remove_dir_all(&n6_dt_dir);

        assert_eq!(run_cli(&["ferro-apid".into(), "--help".into()]), 0);
        assert_eq!(run_cli(&["ferro-apid".into(), "--version".into()]), 0);
        assert_eq!(run_cli(&["ferro-apid".into(), "--check-config".into()]), 0);
        assert_eq!(
            run_cli(&[
                "ferro-apid".into(),
                "--allow-http".into(),
                "--check-config".into()
            ]),
            0
        );
        assert_eq!(run_cli(&["ferro-apid".into(), "--bogus".into()]), 2);
    }

    #[test]
    fn e2e_wave3_control_plane_ready_marker_and_ethernet_wan_pon_null() {
        let dir = make_test_dir("w3_p1_6");
        let sysroot = dir.join("sys");
        let sock = dir.join("apid.sock");
        setup_sysroot(&sysroot, "zte,g100s-17n3", "", true);
        // Simulate Ethernet-only WAN device: /sys/class/net/br-lan exists, NO pon netdev & NO pon DTB!
        fs::create_dir_all(sysroot.join("sys/class/net/br-lan")).unwrap();
        fs::create_dir_all(sysroot.join("sys/class/net/eth0")).unwrap();

        let cfg = ApidConfig {
            socket_path: sock.clone(),
            sysroot: Some(sysroot.clone()),
            auth: AuthConfig::for_test_only("root", "BootConfirm!"),
            blackbox_interval_ms: 500,
            boot_id: "w3-eth-boot-999".to_string(),
            ..ApidConfig::default()
        };
        let handle = ApidServer::start(cfg).unwrap();
        let marker = handle.ready_marker_path().to_path_buf();
        assert!(marker.exists(), "control-plane.ready marker must exist immediately after start");

        // 1. REAL zte-ota local control-plane marker probe MUST pass!
        let marker_probe = zte_ota::probe_local_control_plane_marker(&marker, "w3-eth-boot-999")
            .expect("zte_ota::probe_local_control_plane_marker must succeed");
        assert!(marker_probe.healthy);
        assert!(marker_probe.control_plane_ready);
        assert_eq!(marker_probe.management_lan_ready, Some(true));
        assert_eq!(
            marker_probe.pon_interface_ready, None,
            "Ethernet-only WAN board MUST emit pon_interface_ready: null, never false"
        );

        // 2. REAL zte-ota UDS /api/healthz probe MUST also report pon_interface_ready: null & healthy!
        let uds_probe = zte_ota::probe_ferro_apid_uds(&sock, "w3-eth-boot-999")
            .expect("zte_ota::probe_ferro_apid_uds must succeed on Ethernet-only WAN");
        assert!(uds_probe.healthy);
        assert_eq!(uds_probe.management_lan_ready, Some(true));
        assert_eq!(uds_probe.pon_interface_ready, None);

        let raw_hz = send_raw_uds(&sock, "GET /api/healthz HTTP/1.1\r\nHost: router\r\n\r\n");
        assert!(raw_hz.contains("\"pon_interface_ready\":null"), "raw_hz: {raw_hz}");

        // 3. Shutdown MUST remove control-plane.ready cleanly!
        handle.stop();
        assert!(!marker.exists(), "control-plane.ready must be removed on stop");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn e2e_wave3_native_backup_redaction_net_tx_and_atomic_sse() {
        let dir = make_test_dir("w3_vault_sse");
        let sysroot = dir.join("sys");
        let sock = dir.join("apid.sock");
        setup_sysroot(&sysroot, "zte,g100s-17n3", "", true);
        let etc_cfg = sysroot.join("etc/config");
        fs::create_dir_all(&etc_cfg).unwrap();
        fs::write(
            etc_cfg.join("network"),
            "config interface 'wan'\n\toption proto 'pppoe'\n\toption password 'SuperSecretPppoe99!'\n",
        )
        .unwrap();
        fs::write(
            etc_cfg.join("wireless"),
            "config wifi-iface 'default_radio0'\n\toption ssid 'Ferro-W3'\n\toption key 'WifiSecretKey#88'\n",
        )
        .unwrap();

        let cfg = ApidConfig {
            socket_path: sock.clone(),
            sysroot: Some(sysroot.clone()),
            auth: AuthConfig::for_test_only("root", "VaultPass#40"),
            blackbox_interval_ms: 500,
            max_sse_clients: 2,
            sse_client_queue: 8,
            ..ApidConfig::default()
        };
        let handle = ApidServer::start(cfg).unwrap();
        let (_resp, cookie, _csrf) = login_helper(&sock, "VaultPass#40");

        // 1. Native `/api/system/backup` reads `/etc/config/*` directly with zero plaintext secret leak
        let backup = get_authed(&sock, "/api/system/backup", &cookie);
        assert!(backup.starts_with("HTTP/1.1 200 OK"), "backup: {backup}");
        assert!(backup.contains("\"config_source\":\"native_uci\""), "{backup}");
        assert!(backup.contains("\"secrets_redacted\":true"), "{backup}");
        assert!(backup.contains("\"package_count\":2"), "{backup}");
        assert!(!backup.contains("SuperSecretPppoe99!"));
        assert!(!backup.contains("WifiSecretKey#88"));

        // 2. Native `/api/tx/ledger` & `/api/tx/status` reflect native UCI + `ferro-net-tx`
        let ledger = get_authed(&sock, "/api/tx/ledger", &cookie);
        assert!(ledger.starts_with("HTTP/1.1 200 OK"), "ledger: {ledger}");
        assert!(ledger.contains("\"config_source\":\"native_uci\""), "{ledger}");
        assert!(ledger.contains("\"live_config_sha256\":"), "{ledger}");

        let tx_st = get_authed(&sock, "/api/tx/status", &cookie);
        assert!(tx_st.starts_with("HTTP/1.1 200 OK"), "tx_st: {tx_st}");
        assert!(tx_st.contains("\"tx_kind\":\"net_tx\""), "{tx_st}");
        assert!(tx_st.contains("\"pending\":false"), "{tx_st}");

        // 3. Atomic SSE publish_with_id: 8 concurrent publishers -> data.seq == id: ALWAYS!
        let bus = Arc::new(SseBus::new(4, 256));
        let sub = bus.subscribe("s1".into(), None).unwrap();
        let mut threads = Vec::new();
        for t in 0..8usize {
            let b = Arc::clone(&bus);
            threads.push(thread::spawn(move || {
                for i in 0..10usize {
                    b.publish_with_id("hud.delta", |seq| format!("{{\"seq\":{seq},\"t\":{t},\"i\":{i}}}"));
                }
            }));
        }
        for th in threads {
            th.join().unwrap();
        }
        let mut prev_id = 0u64;
        for _ in 0..80 {
            match sub.recv_timeout(Duration::from_secs(1)) {
                SseRecv::Event(ev) => {
                    assert!(ev.id > prev_id, "SSE event ids must be strictly increasing");
                    prev_id = ev.id;
                    let data_seq = extract_json_u64(&ev.data, "seq").unwrap();
                    assert_eq!(ev.id, data_seq, "SSE wire id: must equal data.seq atomically!");
                }
                other => panic!("unexpected SSE recv: {other:?}"),
            }
        }
        // Eviction Last-Event-ID must emit pure-dot `stream.resync` (zero underscores)
        for _ in 0..300 {
            bus.publish("hud.delta", "{\"x\":1}".into());
        }
        let resync_sub = bus.subscribe("s2".into(), Some(1)).unwrap();
        match resync_sub.recv_timeout(Duration::from_secs(1)) {
            SseRecv::Event(ev) => assert_eq!(ev.event, "stream.resync"),
            other => panic!("expected stream.resync, got {other:?}"),
        }

        // 5. Blackbox JSON export includes top-level board_id & compatible (OpenAPI BlackboxJsonExport)
        let bb_json = get_authed(&sock, "/api/blackbox/frames?limit=5", &cookie);
        assert!(bb_json.starts_with("HTTP/1.1 200 OK"));
        assert!(bb_json.contains("\"board_id\":\"g100s-17n3\""));
        assert!(bb_json.contains("\"compatible\":\"zte,g100s-17n3\""));

        // 5. Overview includes top-level board_id, compatible, config_gen, receipt
        let ov = get_authed(&sock, "/api/overview", &cookie);
        assert!(ov.starts_with("HTTP/1.1 200 OK"));
        assert!(ov.contains("\"board_id\":\"g100s-17n3\""));
        assert!(ov.contains("\"config_gen\":0"));
        assert!(ov.contains("\"receipt\":{"));

        handle.stop();
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn e2e_wave3_full_openwrt_domains_and_issue24_issue25_honesty() {
        let dir = make_test_dir("w3_domains");
        let sysroot = dir.join("sys");
        let sock = dir.join("apid.sock");
        let ct = "ipv4 2 tcp 6 59 ESTABLISHED src=192.168.100.20 dst=1.1.1.1 sport=51000 dport=443 packets=12 bytes=2048 [OFFLOAD] [HW_OFFLOAD]\n";
        setup_sysroot(&sysroot, "zte,g100s-17n3", ct, true);

        // Populate realistic OpenWrt /etc/config/* and runtime files in sysroot
        fs::create_dir_all(sysroot.join("etc/config")).unwrap();
        fs::create_dir_all(sysroot.join("etc/dropbear")).unwrap();
        fs::create_dir_all(sysroot.join("etc/init.d")).unwrap();
        fs::create_dir_all(sysroot.join("etc/crontabs")).unwrap();
        fs::create_dir_all(sysroot.join("var/run")).unwrap();
        fs::create_dir_all(sysroot.join("tmp")).unwrap();
        fs::create_dir_all(sysroot.join("lib/apk/db")).unwrap();

        fs::write(
            sysroot.join("tmp/dhcp.leases"),
            "1735000000 02:11:22:33:44:55 192.168.100.20 workstation *\n",
        )
        .unwrap();
        fs::write(
            sysroot.join("proc/net/arp"),
            "IP address HW type Flags HW address Mask Device\n192.168.100.20 0x1 0x2 02:11:22:33:44:55 * br-lan\n",
        )
        .unwrap();
        fs::write(
            sysroot.join("etc/config/wireless"),
            "config wifi-device 'radio0'\n\toption band '2g'\n\toption channel '6'\n\toption htmode 'EHT40'\n\
             config wifi-iface 'default_radio0'\n\toption device 'radio0'\n\toption ifname 'phy0-ap0'\n\toption ssid 'Ferro2G'\n\
             config wifi-device 'radio1'\n\toption band '5g'\n\toption channel '36'\n\toption htmode 'EHT160'\n\
             config wifi-iface 'default_radio1'\n\toption device 'radio1'\n\toption ifname 'phy1-ap0'\n\toption ssid 'Ferro5G'\n",
        )
        .unwrap();
        // Issue #24: phy0-ap0 is AP-ENABLED, phy1-ap0 is NOT -> must honestly report DEGRADED_NOT_ENABLED!
        fs::write(sysroot.join("var/run/hostapd-phy0-ap0.state"), "AP-ENABLED\n").unwrap();
        fs::write(
            sysroot.join("etc/config/network"),
            "config interface 'lan'\n\toption device 'br-lan'\n\toption ipaddr '192.168.100.1'\n\
             config interface 'wan'\n\toption proto 'pppoe'\n\toption device 'eth0'\n\
             config interface 'wg0'\n\toption proto 'wireguard'\n\toption listen_port '51820'\n\toption private_key 'SUPER_SECRET_WG_PRIVKEY'\n",
        )
        .unwrap();
        fs::write(
            sysroot.join("etc/config/firewall"),
            "config defaults\n\toption flow_offloading '1'\n\toption flow_offloading_hw '1'\n\
             config zone\n\toption name 'lan'\n\toption input 'ACCEPT'\n",
        )
        .unwrap();
        fs::write(
            sysroot.join("etc/dropbear/authorized_keys"),
            "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAITestKeyMaterialForFerroOS40 admin@lab\n",
        )
        .unwrap();
        fs::write(sysroot.join("etc/init.d/ferro-apid"), "#!/bin/sh\n").unwrap();
        fs::write(sysroot.join("etc/init.d/dnsmasq"), "#!/bin/sh\n").unwrap();
        fs::write(
            sysroot.join("lib/apk/db/installed"),
            "P:zte-core\nV:4.0.0-r1\nT:FerroOS 4.0 Control Plane\n\n",
        )
        .unwrap();

        let cfg = ApidConfig {
            socket_path: sock.clone(),
            sysroot: Some(sysroot.clone()),
            auth: AuthConfig::for_test_only("root", "DomainPass!"),
            blackbox_interval_ms: 500,
            ..ApidConfig::default()
        };
        let handle = ApidServer::start(cfg).unwrap();
        let (_resp, cookie, csrf) = login_helper(&sock, "DomainPass!");

        // Clients joined from dhcp + arp + conntrack
        let clients = get_authed(&sock, "/api/clients", &cookie);
        assert!(clients.starts_with("HTTP/1.1 200 OK"), "clients: {clients}");
        assert!(clients.contains("\"02:11:22:33:44:55\""));
        assert!(clients.contains("\"workstation\""));
        assert!(clients.contains("\"hw_offload_conns\":1"));

        // Issue #24: Wireless radios report phy0-ap0 AP-ENABLED and phy1-ap0 DEGRADED_NOT_ENABLED
        let radios = get_authed(&sock, "/api/wireless/radios", &cookie);
        assert!(radios.starts_with("HTTP/1.1 200 OK"), "radios: {radios}");
        assert!(radios.contains("\"ready_state\":\"AP-ENABLED\""));
        assert!(radios.contains("\"ready_state\":\"DEGRADED_NOT_ENABLED\""));
        assert!(radios.contains("\"health\":\"Degraded\""));

        // Issue #25: Traffic app override POST + GET + DELETE
        let ov_set = post_authed(
            &sock,
            "/api/traffic/apps/override",
            &cookie,
            &csrf,
            "{\"app_id\":\"5002\",\"action\":\"ignore\",\"reason\":\"issue_25_false_positive\"}",
        );
        assert!(ov_set.starts_with("HTTP/1.1 200 OK"), "ov_set: {ov_set}");
        let apps = get_authed(&sock, "/api/traffic/apps", &cookie);
        assert!(apps.contains("\"app_id\":\"5002\""));
        assert!(apps.contains("\"heavy_software_dpi_enabled\":false"));

        // Security: IPsec INV-03 separation + WireGuard private_key redaction + SSH fingerprint
        let ipsec = get_authed(&sock, "/api/security/ipsec", &cookie);
        assert!(ipsec.contains("\"sec_crypto_offload\":\"Supported\""));
        assert!(ipsec.contains("\"forwarding_path\":\"cpu_kernel_xfrm\""));
        assert!(ipsec.contains("\"end_to_end_hw_bypass\":false"));

        let wg = get_authed(&sock, "/api/security/wireguard", &cookie);
        assert!(wg.contains("\"***REDACTED***\""));
        assert!(!wg.contains("SUPER_SECRET_WG_PRIVKEY"));

        let access = get_authed(&sock, "/api/security/access", &cookie);
        assert!(access.contains("\"fingerprint\":\"SHA256:"));

        // System: CPU OPP 1200 MHz ceiling + protected core service AUTHORITY_VIOLATION + APK inventory
        let sys_gen = get_authed(&sock, "/api/system/general", &cookie);
        assert!(sys_gen.contains("\"cpu_opp_max_mhz\":1200"));

        let stop_core = post_authed(&sock, "/api/system/services/ferro-apid/stop", &cookie, &csrf, "{}");
        assert!(stop_core.starts_with("HTTP/1.1 409 "), "stop_core: {stop_core}");
        assert!(stop_core.contains("\"code\":\"AUTHORITY_VIOLATION\""));

        let pkgs = get_authed(&sock, "/api/system/packages", &cookie);
        assert!(pkgs.contains("\"zte-core\""));

        // Smoke-check all major GET routes return 200 OK with flat Receipt5D
        for path in [
            "/api/overview/connections",
            "/api/wan/pon",
            "/api/wan/interfaces",
            "/api/wan/ipv6",
            "/api/wan/iptv",
            "/api/wan/tunnels",
            "/api/clients/policy",
            "/api/clients/groups",
            "/api/traffic/qos",
            "/api/traffic/lowlat",
            "/api/wireless/ssids",
            "/api/wireless/mesh",
            "/api/wireless/roaming",
            "/api/wireless/spectrum",
            "/api/security/firewall",
            "/api/security/nat",
            "/api/security/rules",
            "/api/security/ipsets",
            "/api/security/nftables",
            "/api/security/sessions",
            "/api/security/upnp",
            "/api/services/lan",
            "/api/services/dhcp",
            "/api/services/dns",
            "/api/services/routes",
            "/api/services/netports",
            "/api/services/ddns",
            "/api/services/storage",
            "/api/services/tools",
            "/api/services/files",
            "/api/lab/ab",
            "/api/lab/hwdiag",
            "/api/flight/events",
            "/api/tx/ledger",
            "/api/system/services",
            "/api/system/cron",
            "/api/system/processes",
            "/api/system/logs",
            "/api/system/dmesg",
        ] {
            let r = get_authed(&sock, path, &cookie);
            assert!(r.starts_with("HTTP/1.1 200 OK"), "route {path} failed: {r}");
            assert!(r.contains("\"receipt\":{"), "route {path} missing receipt: {r}");
            assert!(r.contains("\"board_id\":\"g100s-17n3\""), "route {path} missing board_id");
        }

        // Tools run -> Task GET -> Task cancel lifecycle
        let run_resp = post_authed(
            &sock,
            "/api/services/tools/run",
            &cookie,
            &csrf,
            "{\"tool\":\"ping\",\"target\":\"223.5.5.5\",\"duration_s\":10}",
        );
        assert!(run_resp.starts_with("HTTP/1.1 202 "), "run_resp: {run_resp}");
        let body = run_resp.split_once("\r\n\r\n").unwrap().1;
        let tid = extract_json_string(body, "task_id").unwrap();
        let t_get = get_authed(&sock, &format!("/api/tasks/{tid}"), &cookie);
        assert!(t_get.starts_with("HTTP/1.1 200 OK"));
        let t_can = post_authed(&sock, &format!("/api/tasks/{tid}/cancel"), &cookie, &csrf, "{}");
        assert!(t_can.contains("\"status\":\"cancelled\""));

        handle.stop();
        let _ = fs::remove_dir_all(&dir);
    }
}
