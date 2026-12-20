// SPDX-License-Identifier: GPL-2.0-only
//! Concurrent HTTP/1.1-over-UDS server, unattended 1 Hz blackbox sampler loop,
//! WHATWG SSE stream broadcaster, and deterministic REST router for `ferro-apid`.

use std::fs;
use std::io::{self, Write};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::Duration;

use zte_sys::json::JsonWriter;
use zte_sys::libc_ffi::{monotonic_ms, realtime_sec};
use zwrt_flight::{sample_unattended_o1, BlackboxEngine, UnattendedPaths};

use crate::auth::{
    has_forbidden_query_token, validate_same_origin, AuthConfig, AuthEngine, AuthError,
    CSRF_HEADER_NAME,
};
use crate::http::{extract_json_string, read_http_request, HttpRequest, HttpResponse, ReadHttpError};
use crate::snapshot::{
    BoardCapabilities, SharedSnapshotCache, DEFAULT_CONNTRACK_SCAN_CAP, DEFAULT_SNAPSHOT_TTL_MS,
};
use crate::sse::{
    format_sse_frame, SseBus, SseCloseReason, SseRecv, DEFAULT_CLIENT_QUEUE_CAP,
    DEFAULT_MAX_SSE_CLIENTS, DEFAULT_SSE_RETRY_MS,
};

pub const DEFAULT_UNIX_SOCK_PATH: &str = "/run/ferro/apid.sock";
const MAX_CONCURRENT_CONNS: usize = 32;

#[derive(Clone, Debug)]
pub struct ApidConfig {
    pub socket_path: PathBuf,
    pub sysroot: Option<PathBuf>,
    pub auth: AuthConfig,
    pub snapshot_ttl_ms: u64,
    pub conntrack_scan_cap: usize,
    pub blackbox_interval_ms: u64,
    pub sse_heartbeat_ms: u64,
    pub max_sse_clients: usize,
    pub sse_client_queue: usize,
    pub boot_id: String,
}

impl Default for ApidConfig {
    fn default() -> Self {
        Self {
            socket_path: PathBuf::from(DEFAULT_UNIX_SOCK_PATH),
            sysroot: None,
            auth: AuthConfig::default(),
            snapshot_ttl_ms: DEFAULT_SNAPSHOT_TTL_MS,
            conntrack_scan_cap: DEFAULT_CONNTRACK_SCAN_CAP,
            blackbox_interval_ms: 1000,
            sse_heartbeat_ms: 15_000,
            max_sse_clients: DEFAULT_MAX_SSE_CLIENTS,
            sse_client_queue: DEFAULT_CLIENT_QUEUE_CAP,
            boot_id: read_boot_id(None),
        }
    }
}

fn read_boot_id(sysroot: Option<&Path>) -> String {
    let p = match sysroot {
        Some(r) => r.join("proc/sys/kernel/random/boot_id"),
        None => PathBuf::from("/proc/sys/kernel/random/boot_id"),
    };
    fs::read_to_string(p)
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| format!("ferro-boot-{}", std::process::id()))
}

struct SharedState {
    cfg: ApidConfig,
    auth: AuthEngine,
    sse: Arc<SseBus>,
    snapshots: SharedSnapshotCache,
    blackbox: Mutex<BlackboxEngine>,
    stop: AtomicBool,
    active_conns: AtomicUsize,
}

/// Running handle for a bound `ApidServer`.
pub struct ApidHandle {
    socket_path: PathBuf,
    shared: Arc<SharedState>,
    accept_thread: Option<JoinHandle<()>>,
    sampler_thread: Option<JoinHandle<()>>,
}

impl ApidHandle {
    pub fn socket_path(&self) -> &Path {
        &self.socket_path
    }

    pub fn active_sse_clients(&self) -> usize {
        self.shared.sse.active_clients()
    }

    pub fn publish_event(&self, event: &str, data_json: String) -> u64 {
        self.shared.sse.publish(event, data_json)
    }

    pub fn snapshot_sample_count(&self) -> u64 {
        self.shared.snapshots.sample_count()
    }

    pub fn snapshot_cache_hits(&self) -> u64 {
        self.shared.snapshots.cache_hits()
    }

    pub fn blackbox_len(&self) -> usize {
        self.shared.blackbox.lock().unwrap().ring().len()
    }

    pub fn blackbox_nand_writes(&self) -> u64 {
        self.shared.blackbox.lock().unwrap().nand_writes()
    }

    /// Gracefully stop the daemon, wake all SSE connections, and remove the UDS file.
    pub fn stop(mut self) {
        self.shutdown_inner();
    }

    fn shutdown_inner(&mut self) {
        if self.shared.stop.swap(true, Ordering::SeqCst) {
            return;
        }
        self.shared.sse.shutdown_all();
        // Wake blocking/nonblocking accept loop promptly
        let _ = UnixStream::connect(&self.socket_path);
        if let Some(h) = self.accept_thread.take() {
            let _ = h.join();
        }
        if let Some(h) = self.sampler_thread.take() {
            let _ = h.join();
        }
        let _ = fs::remove_file(&self.socket_path);
    }
}

impl Drop for ApidHandle {
    fn drop(&mut self) {
        self.shutdown_inner();
    }
}

pub struct ApidServer;

impl ApidServer {
    /// Bind the Unix Domain Socket and spawn the accept loop + unattended 1 Hz blackbox thread.
    pub fn start(cfg: ApidConfig) -> io::Result<ApidHandle> {
        if let Some(parent) = cfg.socket_path.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent)?;
            }
        }
        if cfg.socket_path.exists() {
            let _ = fs::remove_file(&cfg.socket_path);
        }

        let listener = UnixListener::bind(&cfg.socket_path)?;
        let _ = fs::set_permissions(&cfg.socket_path, fs::Permissions::from_mode(0o660));
        listener.set_nonblocking(true)?;

        let sse = Arc::new(SseBus::new(cfg.max_sse_clients, cfg.sse_client_queue));
        let snapshots = SharedSnapshotCache::new(
            cfg.sysroot.clone(),
            cfg.snapshot_ttl_ms,
            cfg.conntrack_scan_cap,
        );
        let auth = AuthEngine::new(cfg.auth.clone());

        let shared = Arc::new(SharedState {
            cfg: cfg.clone(),
            auth,
            sse,
            snapshots,
            blackbox: Mutex::new(BlackboxEngine::new()),
            stop: AtomicBool::new(false),
            active_conns: AtomicUsize::new(0),
        });

        // 1. Unattended 1 Hz RAM-only Blackbox background sampler
        let sampler_shared = Arc::clone(&shared);
        let sampler_thread = thread::Builder::new()
            .name("ferro-bb-1hz".to_string())
            .spawn(move || run_unattended_blackbox_loop(sampler_shared))?;

        // 2. HTTP/1.1-over-UDS accept loop
        let accept_shared = Arc::clone(&shared);
        let accept_thread = thread::Builder::new()
            .name("ferro-uds-acc".to_string())
            .spawn(move || run_accept_loop(listener, accept_shared))?;

        Ok(ApidHandle {
            socket_path: cfg.socket_path,
            shared,
            accept_thread: Some(accept_thread),
            sampler_thread: Some(sampler_thread),
        })
    }
}

fn run_unattended_blackbox_loop(shared: Arc<SharedState>) {
    let bb_paths = match shared.cfg.sysroot.as_deref() {
        Some(root) => UnattendedPaths::from_root(root),
        None => UnattendedPaths::default(),
    };
    let interval = Duration::from_millis(shared.cfg.blackbox_interval_ms.max(10));
    let step = Duration::from_millis(10);

    while !shared.stop.load(Ordering::Acquire) {
        let active_viewers = shared.sse.active_clients();
        let raw = sample_unattended_o1(&bb_paths, 1, 1);
        let frame = {
            let mut bb = shared.blackbox.lock().unwrap();
            bb.record_raw(raw, active_viewers)
        };
        if active_viewers > 0 {
            let mut w = JsonWriter::with_capacity(256);
            frame.write_json(&mut w);
            shared.sse.publish("blackbox_tick", w.into_string());
        }

        let mut slept = Duration::ZERO;
        while slept < interval && !shared.stop.load(Ordering::Acquire) {
            let nap = (interval - slept).min(step);
            thread::sleep(nap);
            slept += nap;
        }
    }
}

fn run_accept_loop(listener: UnixListener, shared: Arc<SharedState>) {
    while !shared.stop.load(Ordering::Acquire) {
        match listener.accept() {
            Ok((stream, _addr)) => {
                if shared.stop.load(Ordering::Acquire) {
                    break;
                }
                let prev = shared.active_conns.fetch_add(1, Ordering::AcqRel);
                if prev >= MAX_CONCURRENT_CONNS {
                    shared.active_conns.fetch_sub(1, Ordering::AcqRel);
                    let mut s = stream;
                    let _ = s.set_nonblocking(false);
                    let resp = HttpResponse::error_json(
                        503,
                        "too_many_connections",
                        "ferro-apid concurrent connection limit reached",
                    );
                    let _ = resp.write_to(&mut s);
                    continue;
                }
                let conn_shared = Arc::clone(&shared);
                let _ = thread::Builder::new()
                    .name("ferro-uds-conn".to_string())
                    .spawn(move || {
                        handle_connection(stream, &conn_shared);
                        conn_shared.active_conns.fetch_sub(1, Ordering::AcqRel);
                    });
            }
            Err(ref e) if e.kind() == io::ErrorKind::WouldBlock => {
                thread::sleep(Duration::from_millis(5));
            }
            Err(_) => {
                if shared.stop.load(Ordering::Acquire) {
                    break;
                }
                thread::sleep(Duration::from_millis(10));
            }
        }
    }
}

fn handle_connection(mut stream: UnixStream, shared: &Arc<SharedState>) {
    let _ = stream.set_nonblocking(false);
    let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(5)));

    let req = match read_http_request(&mut stream) {
        Ok(r) => r,
        Err(ReadHttpError::Http(code, msg)) => {
            let _ = HttpResponse::error_json(code, "bad_request", msg).write_to(&mut stream);
            return;
        }
        Err(ReadHttpError::Io(_)) => return,
    };

    // Strict global ban on URL query tokens across all endpoints (especially SSE)
    if has_forbidden_query_token(&req.target) {
        let _ = HttpResponse::error_json(
            AuthError::QueryTokenForbidden.status_code(),
            AuthError::QueryTokenForbidden.code_str(),
            "URL query tokens are forbidden; authenticate via HttpOnly session cookie",
        )
        .write_to(&mut stream);
        return;
    }

    // SSE long-lived streaming endpoint
    if req.method == "GET" && req.path == "/api/v2/stream" {
        handle_sse_stream(stream, &req, shared);
        return;
    }

    let resp = dispatch_rest(&req, shared);
    let _ = resp.write_to(&mut stream);
}

fn handle_sse_stream(mut stream: UnixStream, req: &HttpRequest, shared: &Arc<SharedState>) {
    let now_sec = realtime_sec();
    let session_id = if shared.auth.config().require_auth {
        match shared.auth.validate_cookie(req.header("cookie"), now_sec) {
            Ok(rec) => rec.session_id,
            Err(err) => {
                let _ = HttpResponse::error_json(
                    err.status_code(),
                    err.code_str(),
                    "valid session cookie required for /api/v2/stream",
                )
                .write_to(&mut stream);
                return;
            }
        }
    } else {
        "anonymous".to_string()
    };

    let last_event_id = req
        .header("last-event-id")
        .and_then(|v| v.trim().parse::<u64>().ok());

    let sub = match shared.sse.subscribe(session_id, last_event_id) {
        Ok(s) => s,
        Err(_) => {
            let _ = HttpResponse::error_json(
                503,
                "sse_capacity_reached",
                "maximum concurrent SSE clients reached",
            )
            .write_to(&mut stream);
            return;
        }
    };

    // Short write timeout ensures stalled slow sockets never hang this thread
    let _ = stream.set_write_timeout(Some(Duration::from_secs(2)));
    let prelude = format!(
        "HTTP/1.1 200 OK\r\n\
         Content-Type: text/event-stream; charset=utf-8\r\n\
         Cache-Control: no-cache, no-transform\r\n\
         Connection: close\r\n\
         X-Accel-Buffering: no\r\n\
         \r\n\
         retry: {}\n\n",
        DEFAULT_SSE_RETRY_MS
    );
    if stream.write_all(prelude.as_bytes()).is_err() || stream.flush().is_err() {
        return;
    }

    let heartbeat = Duration::from_millis(shared.cfg.sse_heartbeat_ms.max(50));
    loop {
        if shared.stop.load(Ordering::Acquire) {
            break;
        }
        match sub.recv_timeout(heartbeat) {
            SseRecv::Event(ev) => {
                let frame = format_sse_frame(&ev);
                if stream.write_all(frame.as_bytes()).is_err() || stream.flush().is_err() {
                    break;
                }
            }
            SseRecv::Heartbeat => {
                let ping = format!(": keepalive {}\n\n", monotonic_ms());
                if stream.write_all(ping.as_bytes()).is_err() || stream.flush().is_err() {
                    break;
                }
            }
            SseRecv::Closed(reason) => {
                let reason_str = match reason {
                    SseCloseReason::SlowClientOverflow => "slow_client_overflow",
                    SseCloseReason::SessionRevoked => "session_revoked",
                    SseCloseReason::ServerShutdown => "server_shutdown",
                };
                let bye = format!(
                    "event: stream_closed\ndata: {{\"reason\":\"{}\"}}\n\n",
                    reason_str
                );
                let _ = stream.write_all(bye.as_bytes());
                let _ = stream.flush();
                break;
            }
        }
    }
}

fn dispatch_rest(req: &HttpRequest, shared: &Arc<SharedState>) -> HttpResponse {
    let now_sec = realtime_sec();
    let now_ms = monotonic_ms();
    let https = req.is_forwarded_https();

    // 1. Unauthenticated liveness/readiness probe (used by P0-09 zte-ota ControlPlaneHealthProbe)
    if req.method == "GET" && (req.path == "/api/v2/healthz" || req.path == "/api/v2/health") {
        let bb_len = shared.blackbox.lock().unwrap().ring().len();
        let mut w = JsonWriter::with_capacity(256);
        w.begin_obj();
        w.kv_str("status", "ok");
        w.kv_str("service", "ferro-apid");
        w.kv_str("boot_id", &shared.cfg.boot_id);
        w.kv_u64("uptime_ms", now_ms);
        w.kv_u64("active_sse_clients", shared.sse.active_clients() as u64);
        w.kv_u64("blackbox_frames", bb_len as u64);
        w.end_obj();
        return HttpResponse::json(200, w.into_string());
    }

    // 2. Authentication endpoints
    if req.method == "POST" && req.path == "/api/v2/auth/login" {
        if let Err(err) = validate_same_origin(
            req.effective_host(),
            req.header("origin"),
            req.header("referer"),
            false,
        ) {
            return HttpResponse::error_json(
                err.status_code(),
                err.code_str(),
                "cross-origin login rejected",
            );
        }
        let body_str = std::str::from_utf8(&req.body).unwrap_or("");
        let user = extract_json_string(body_str, "username").unwrap_or_default();
        let pass = extract_json_string(body_str, "password").unwrap_or_default();
        return match shared.auth.login(&user, &pass, now_sec) {
            Ok(session) => {
                let cookie = shared.auth.format_set_cookie(&session, https);
                let mut w = JsonWriter::with_capacity(256);
                w.begin_obj();
                w.kv_bool("authenticated", true);
                w.kv_str("username", &session.username);
                w.kv_str("csrf_token", &session.csrf_token);
                w.kv_u64("expires_at_sec", session.expires_at_sec);
                w.end_obj();
                HttpResponse::json(200, w.into_string()).with_header("Set-Cookie", cookie)
            }
            Err(err) => HttpResponse::error_json(
                err.status_code(),
                err.code_str(),
                "invalid username or password",
            ),
        };
    }

    if req.method == "GET" && req.path == "/api/v2/auth/status" {
        let mut w = JsonWriter::with_capacity(256);
        w.begin_obj();
        w.kv_bool("require_auth", shared.auth.config().require_auth);
        match shared.auth.validate_cookie(req.header("cookie"), now_sec) {
            Ok(session) => {
                w.kv_bool("authenticated", true);
                w.kv_str("username", &session.username);
                w.kv_str("csrf_token", &session.csrf_token);
                w.kv_u64("expires_at_sec", session.expires_at_sec);
            }
            Err(_) => {
                w.kv_bool("authenticated", false);
            }
        }
        w.end_obj();
        return HttpResponse::json(200, w.into_string());
    }

    // 3. Enforce session authentication for all protected /api/v2/* routes
    let session_opt = if shared.auth.config().require_auth {
        match shared.auth.validate_cookie(req.header("cookie"), now_sec) {
            Ok(s) => Some(s),
            Err(err) => {
                return HttpResponse::error_json(
                    err.status_code(),
                    err.code_str(),
                    "authentication required",
                );
            }
        }
    } else {
        shared.auth.validate_cookie(req.header("cookie"), now_sec).ok()
    };

    // 4. Enforce Origin/Host + CSRF + replay-mode read-only guard on all mutating methods
    let is_mutating = matches!(req.method.as_str(), "POST" | "PUT" | "PATCH" | "DELETE");
    if is_mutating {
        if let Some(ref session) = session_opt {
            if let Err(err) = shared.auth.validate_write_guard(
                session,
                req.effective_host(),
                req.header("origin"),
                req.header("referer"),
                req.header(CSRF_HEADER_NAME),
                req.header("x-ferro-view-mode"),
            ) {
                return HttpResponse::error_json(
                    err.status_code(),
                    err.code_str(),
                    "write request blocked by Origin/CSRF/replay guard",
                );
            }
        } else if shared.auth.config().require_auth {
            return HttpResponse::error_json(401, "missing_session", "session required");
        }
    }

    // 5. Logout (revokes session AND immediately terminates all SSE streams for that session)
    if req.method == "POST" && req.path == "/api/v2/auth/logout" {
        let mut disconnected_sse = 0usize;
        if let Some(ref session) = session_opt {
            shared.auth.revoke_session(&session.session_id);
            disconnected_sse = shared.sse.disconnect_session(&session.session_id);
        }
        let clear = shared.auth.format_clear_cookie(https);
        let mut w = JsonWriter::with_capacity(128);
        w.begin_obj();
        w.kv_bool("logged_out", true);
        w.kv_u64("disconnected_sse", disconnected_sse as u64);
        w.end_obj();
        return HttpResponse::json(200, w.into_string()).with_header("Set-Cookie", clear);
    }

    // 6. Core deterministic truth & blackbox endpoints
    match (req.method.as_str(), req.path.as_str()) {
        ("GET", "/api/v2/overview") | ("GET", "/api/v2/xray") => {
            let (snap, hits) = shared.snapshots.get_or_refresh();
            HttpResponse::json(200, snap.to_json(hits, now_ms))
        }
        ("GET", "/api/v2/capabilities") => {
            let caps = BoardCapabilities::detect(shared.snapshots.sysroot());
            let mut w = JsonWriter::with_capacity(512);
            caps.write_json(&mut w);
            HttpResponse::json(200, w.into_string())
        }
        ("GET", "/api/v2/blackbox/frames") | ("GET", "/api/v2/flight/timeline") => {
            let since_seq = req
                .query_param("since_seq")
                .and_then(|v| v.parse::<u64>().ok())
                .unwrap_or(0);
            let limit = req
                .query_param("limit")
                .and_then(|v| v.parse::<usize>().ok())
                .unwrap_or(120)
                .min(1024);
            let json = shared
                .blackbox
                .lock()
                .unwrap()
                .export_json(since_seq, limit);
            HttpResponse::json(200, json)
        }
        ("POST", "/api/v2/blackbox/freeze") | ("POST", "/api/v2/flight/freeze") => {
            let body_str = std::str::from_utf8(&req.body).unwrap_or("");
            let reason = extract_json_string(body_str, "reason")
                .unwrap_or_else(|| "manual_freeze".to_string());
            let meta = shared.blackbox.lock().unwrap().trigger_freeze(&reason, 60);
            let mut w = JsonWriter::with_capacity(256);
            w.begin_obj();
            w.kv_u64("freeze_id", meta.freeze_id);
            w.kv_str("reason", &meta.reason);
            w.kv_u64("trigger_seq", meta.trigger_seq);
            w.kv_u64("pre_trigger_count", meta.pre_trigger_count as u64);
            w.kv_u64("post_trigger_count", meta.post_trigger_count as u64);
            w.kv_bool("active", meta.active);
            w.end_obj();
            HttpResponse::json(200, w.into_string())
        }
        ("GET", "/api/v2/blackbox/export") => {
            let bytes = shared.blackbox.lock().unwrap().export_binary();
            HttpResponse::binary(200, bytes)
        }
        _ => HttpResponse::error_json(404, "not_found", "endpoint not registered"),
    }
}
