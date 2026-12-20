// SPDX-License-Identifier: GPL-2.0-only
//! Concurrent HTTP/1.1-over-UDS server, event-driven zero-busy-wait accept loop,
//! Condvar-paced 1 Hz RAM-only blackbox recorder, WHATWG SSE stream broadcaster,
//! and real workspace-backed deterministic REST router for `ferro-apid`.

use std::fs;
use std::io::{self, Write};
use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::thread::{self, JoinHandle};
use std::time::Duration;

use zte_sqm_ctl::hw_slots::HwRateSlotManager;
use zte_sys::json::JsonWriter;
use zte_sys::libc_ffi::{monotonic_ms, realtime_sec, umask};
use zwrt_flight::{sample_unattended_o1, BlackboxEngine, UnattendedPaths};

use crate::auth::{
    has_forbidden_query_token, validate_same_origin, AuthConfig, AuthEngine, AuthError,
    CSRF_HEADER_NAME,
};
use crate::backend::{
    handle_fttr_laser, handle_fttr_status, handle_ota_apply_guard, handle_ota_status,
    handle_policy_metadata, handle_traffic_limits_delete, handle_traffic_limits_get,
    handle_traffic_limits_set, handle_tx_commit, handle_tx_confirm, handle_tx_diff,
    handle_tx_drift, handle_tx_drift_resolve, handle_tx_recover, handle_tx_rollback,
    handle_tx_status, handle_wan_flush, handle_wan_multiwan, init_hw_slot_manager, read_tx_health,
};
use crate::http::{
    extract_json_string, next_request_id, read_http_request, HttpRequest, HttpResponse,
    ReadHttpError,
};
use crate::receipt::EvidenceLevel;
use crate::snapshot::{
    resolve_in_sysroot, BoardCapabilities, SharedSnapshotCache, DEFAULT_CONNTRACK_SCAN_CAP,
    DEFAULT_SNAPSHOT_TTL_MS,
};
use crate::sse::{
    format_sse_frame, SseBus, SseCloseReason, SseRecv, DEFAULT_CLIENT_QUEUE_CAP,
    DEFAULT_MAX_SSE_CLIENTS, DEFAULT_SSE_RETRY_MS, SSE_HEARTBEAT_WIRE,
};

pub const DEFAULT_UNIX_SOCK_PATH: &str = "/run/ferro/apid.sock";
const MAX_CONCURRENT_CONNS: usize = 32;
const WORKER_STACK_BYTES: usize = 256 * 1024;

/// Process-wide mutex serializing `umask(0o117)` around `UnixListener::bind()` to eliminate
/// UDS permission TOCTOU without racing concurrent test daemon startups.
static UMASK_LOCK: Mutex<()> = Mutex::new(());

#[derive(Clone, Debug)]
pub struct ApidConfig {
    pub socket_path: PathBuf,
    pub sysroot: Option<PathBuf>,
    pub tx_state_dir: Option<PathBuf>,
    pub tx_config_path: Option<PathBuf>,
    pub auth: AuthConfig,
    pub snapshot_ttl_ms: u64,
    pub conntrack_scan_cap: usize,
    pub blackbox_interval_ms: u64,
    pub sse_heartbeat_ms: u64,
    pub max_sse_clients: usize,
    pub sse_client_queue: usize,
    pub boot_id: String,
}

impl ApidConfig {
    pub fn resolved_tx_state_dir(&self) -> PathBuf {
        if let Some(ref d) = self.tx_state_dir {
            d.clone()
        } else {
            resolve_in_sysroot(self.sysroot.as_deref(), zwrt_txcfg::DEFAULT_STATE_DIR)
        }
    }

    pub fn resolved_tx_config_path(&self) -> PathBuf {
        if let Some(ref p) = self.tx_config_path {
            p.clone()
        } else {
            resolve_in_sysroot(self.sysroot.as_deref(), zwrt_txcfg::DEFAULT_CONFIG_PATH)
        }
    }
}

impl Default for ApidConfig {
    fn default() -> Self {
        Self {
            socket_path: PathBuf::from(DEFAULT_UNIX_SOCK_PATH),
            sysroot: None,
            tx_state_dir: None,
            tx_config_path: None,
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

fn should_tighten_parent_dir(parent: &Path) -> bool {
    !matches!(
        parent.to_str(),
        Some("/" | "/tmp" | "/var/tmp" | "/run" | "/var/run")
    )
}

struct SharedState {
    cfg: ApidConfig,
    tx_state_dir: PathBuf,
    tx_config_path: PathBuf,
    auth: AuthEngine,
    sse: Arc<SseBus>,
    snapshots: SharedSnapshotCache,
    blackbox: Mutex<BlackboxEngine>,
    hw_slots: Mutex<HwRateSlotManager>,
    stop: AtomicBool,
    stop_signal: (Mutex<bool>, Condvar),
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

    pub fn active_conns(&self) -> usize {
        self.shared.active_conns.load(Ordering::Acquire)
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

    /// Gracefully stop the daemon, wake all SSE connections and blocking threads, and remove UDS.
    pub fn stop(mut self) {
        self.shutdown_inner();
    }

    fn shutdown_inner(&mut self) {
        if self.shared.stop.swap(true, Ordering::SeqCst) {
            return;
        }
        // Wake Condvar-paced 1 Hz blackbox loop immediately (zero polling delay)
        {
            let (lock, cvar) = &self.shared.stop_signal;
            let mut stopped = lock.lock().unwrap();
            *stopped = true;
            cvar.notify_all();
        }
        self.shared.sse.shutdown_all();
        // Wake blocking UnixListener::accept() immediately via self-connect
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
    /// Bind the Unix Domain Socket atomically under `umask(0o117)` (`0o660`, parent `0o750`)
    /// and spawn the blocking accept loop + Condvar-paced 1 Hz blackbox sampler.
    pub fn start(cfg: ApidConfig) -> io::Result<ApidHandle> {
        if let Some(parent) = cfg.socket_path.parent() {
            if !parent.as_os_str().is_empty() {
                if !parent.exists() {
                    fs::DirBuilder::new()
                        .recursive(true)
                        .mode(0o750)
                        .create(parent)?;
                }
                if should_tighten_parent_dir(parent) {
                    let _ = fs::set_permissions(parent, fs::Permissions::from_mode(0o750));
                }
            }
        }
        if cfg.socket_path.exists() {
            let _ = fs::remove_file(&cfg.socket_path);
        }

        // Atomic TOCTOU-free UDS bind: socket inode is born 0o660 (never world-accessible).
        let listener = {
            let _guard = UMASK_LOCK.lock().unwrap();
            let old = unsafe { umask(0o117) };
            let bound = UnixListener::bind(&cfg.socket_path);
            unsafe { umask(old) };
            bound?
        };
        let _ = fs::set_permissions(&cfg.socket_path, fs::Permissions::from_mode(0o660));
        // Strictly blocking accept() -> 0.00 Hz idle CPU wakeups!
        listener.set_nonblocking(false)?;

        let tx_state_dir = cfg.resolved_tx_state_dir();
        let tx_config_path = cfg.resolved_tx_config_path();
        let sse = Arc::new(SseBus::new(cfg.max_sse_clients, cfg.sse_client_queue));
        let snapshots = SharedSnapshotCache::new(
            cfg.sysroot.clone(),
            cfg.snapshot_ttl_ms,
            cfg.conntrack_scan_cap,
        );
        let auth = AuthEngine::new(cfg.auth.clone());
        let hw_slots = init_hw_slot_manager(cfg.sysroot.as_deref());

        let shared = Arc::new(SharedState {
            cfg: cfg.clone(),
            tx_state_dir,
            tx_config_path,
            auth,
            sse,
            snapshots,
            blackbox: Mutex::new(BlackboxEngine::new()),
            hw_slots: Mutex::new(hw_slots),
            stop: AtomicBool::new(false),
            stop_signal: (Mutex::new(false), Condvar::new()),
            active_conns: AtomicUsize::new(0),
        });

        // 1. Unattended 1 Hz RAM-only Blackbox background sampler (Condvar-paced, 1 wakeup/sec)
        let sampler_shared = Arc::clone(&shared);
        let sampler_thread = thread::Builder::new()
            .name("ferro-bb-1hz".to_string())
            .stack_size(WORKER_STACK_BYTES)
            .spawn(move || run_unattended_blackbox_loop(sampler_shared))?;

        // 2. Blocking HTTP/1.1-over-UDS accept loop (0 idle wakeups/sec)
        let accept_shared = Arc::clone(&shared);
        let accept_thread = thread::Builder::new()
            .name("ferro-uds-acc".to_string())
            .stack_size(WORKER_STACK_BYTES)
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
    let board_caps = BoardCapabilities::detect(shared.cfg.sysroot.as_deref());
    let cap_rev_u16 = board_caps.capability_rev_u16();
    let cap_rev_str = board_caps.capability_rev_str();

    let (lock, cvar) = &shared.stop_signal;
    let mut stopped = lock.lock().unwrap();
    while !*stopped && !shared.stop.load(Ordering::Acquire) {
        drop(stopped);

        let active_viewers = shared.sse.active_clients();
        let (_, config_gen, _) = read_tx_health(&shared.tx_state_dir, &shared.tx_config_path);
        let raw = sample_unattended_o1(
            &bb_paths,
            config_gen.min(u32::MAX as u64) as u32,
            cap_rev_u16 as u32,
        );
        let frame = {
            let mut bb = shared.blackbox.lock().unwrap();
            bb.record_raw(raw, active_viewers)
        };
        if active_viewers > 0 {
            let mut frame_json = JsonWriter::with_capacity(256);
            frame.write_json(&mut frame_json);
            let mut w = JsonWriter::with_capacity(384);
            w.begin_obj();
            w.kv_u64("seq", shared.sse.next_event_id());
            w.kv_u64("mono_ms", monotonic_ms());
            w.kv_u64("config_gen", config_gen);
            w.kv_str("capability_rev", &cap_rev_str);
            w.kv_str("evidence_state", EvidenceLevel::Direct.as_str());
            w.kv_u64("ttl_ms", 2000);
            w.kv_str("kind", "frame_1hz");
            w.kv_str("severity", "info");
            w.kv_raw("frame", &frame_json.into_string());
            w.end_obj();
            shared.sse.publish("blackbox.event", w.into_string());
        }

        stopped = lock.lock().unwrap();
        if *stopped || shared.stop.load(Ordering::Acquire) {
            break;
        }
        let (guard, _) = cvar.wait_timeout(stopped, interval).unwrap();
        stopped = guard;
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
                    let _ = s.set_write_timeout(Some(Duration::from_secs(1)));
                    let req_id = next_request_id();
                    let resp = HttpResponse::error_json_reason(
                        503,
                        "RESOURCE_GUARD_REJECTED",
                        "ferro-apid concurrent connection limit reached",
                        &req_id,
                        "too_many_connections",
                    );
                    let _ = resp.write_to(&mut s);
                    continue;
                }

                // Clone handle before spawn so spawn failure still returns 503 cleanly
                // AND decrements `active_conns` with zero counter leak.
                let fallback_stream = stream.try_clone().ok();
                let conn_shared = Arc::clone(&shared);
                if thread::Builder::new()
                    .name("ferro-uds-conn".to_string())
                    .stack_size(WORKER_STACK_BYTES)
                    .spawn(move || {
                        handle_connection(stream, &conn_shared);
                        conn_shared.active_conns.fetch_sub(1, Ordering::AcqRel);
                    })
                    .is_err()
                {
                    shared.active_conns.fetch_sub(1, Ordering::AcqRel);
                    if let Some(mut fs) = fallback_stream {
                        let _ = fs.set_nonblocking(false);
                        let _ = fs.set_write_timeout(Some(Duration::from_secs(1)));
                        let req_id = next_request_id();
                        let resp = HttpResponse::error_json_reason(
                            503,
                            "RESOURCE_GUARD_REJECTED",
                            "failed to allocate worker thread for request",
                            &req_id,
                            "thread_spawn_failed",
                        );
                        let _ = resp.write_to(&mut fs);
                    }
                }
            }
            Err(ref e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(_) => {
                if shared.stop.load(Ordering::Acquire) {
                    break;
                }
                // Back off gently on transient EMFILE / ENFILE without busy-spinning
                let (lock, cvar) = &shared.stop_signal;
                let guard = lock.lock().unwrap();
                if *guard {
                    break;
                }
                let _ = cvar.wait_timeout(guard, Duration::from_millis(50));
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
        Err(ReadHttpError::Http(status, code, msg)) => {
            let req_id = next_request_id();
            let _ = HttpResponse::error_json(status, code, msg, &req_id).write_to(&mut stream);
            return;
        }
        Err(ReadHttpError::Io(_)) => return,
    };

    let req_id = req.request_id();

    // Strict global ban on URL query tokens across all endpoints (especially SSE)
    if has_forbidden_query_token(&req.target) {
        let _ = HttpResponse::error_json_reason(
            AuthError::QueryTokenForbidden.status_code(),
            AuthError::QueryTokenForbidden.code_str(),
            "URL query tokens are forbidden; authenticate via HttpOnly session cookie",
            &req_id,
            AuthError::QueryTokenForbidden.reason_str(),
        )
        .write_to(&mut stream);
        return;
    }

    // SSE long-lived streaming endpoint
    if req.method == "GET" && req.path == "/api/v2/stream" {
        handle_sse_stream(stream, &req, &req_id, shared);
        return;
    }

    let resp = dispatch_rest(&req, &req_id, shared);
    let _ = resp.write_to(&mut stream);
}

fn handle_sse_stream(
    mut stream: UnixStream,
    req: &HttpRequest,
    req_id: &str,
    shared: &Arc<SharedState>,
) {
    let now_sec = realtime_sec();
    let session_id = if shared.auth.config().require_auth {
        match shared.auth.validate_cookie(req.header("cookie"), now_sec) {
            Ok(rec) => rec.session_id,
            Err(err) => {
                let _ = HttpResponse::error_json_reason(
                    err.status_code(),
                    err.code_str(),
                    "valid session cookie required for /api/v2/stream",
                    req_id,
                    err.reason_str(),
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
            let _ = HttpResponse::error_json_reason(
                503,
                "RESOURCE_GUARD_REJECTED",
                "maximum concurrent SSE clients reached",
                req_id,
                "sse_capacity_reached",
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
                if stream.write_all(SSE_HEARTBEAT_WIRE.as_bytes()).is_err()
                    || stream.flush().is_err()
                {
                    break;
                }
            }
            SseRecv::Closed(reason) => {
                // Per `events.yaml`: session revocation MUST immediately emit `event: auth.revoked`
                let bye = match reason {
                    SseCloseReason::SessionRevoked => {
                        "event: auth.revoked\ndata: {\"reason\":\"session_revoked\"}\n\n"
                    }
                    SseCloseReason::SlowClientOverflow => {
                        "event: stream.closed\ndata: {\"reason\":\"slow_client_overflow\"}\n\n"
                    }
                    SseCloseReason::ServerShutdown => {
                        "event: stream.closed\ndata: {\"reason\":\"server_shutdown\"}\n\n"
                    }
                };
                let _ = stream.write_all(bye.as_bytes());
                let _ = stream.flush();
                break;
            }
        }
    }
}

fn probe_netdev_ready(sysroot: Option<&Path>, ifname: &str) -> Option<bool> {
    let net_dir = resolve_in_sysroot(sysroot, "/sys/class/net");
    if !net_dir.is_dir() {
        return None;
    }
    Some(net_dir.join(ifname).exists())
}

fn dispatch_rest(req: &HttpRequest, req_id: &str, shared: &Arc<SharedState>) -> HttpResponse {
    let now_sec = realtime_sec();
    let now_ms = monotonic_ms();
    let forwarded_https = req.is_forwarded_https();
    let expected_https = forwarded_https || shared.auth.config().secure_cookie;

    // 1. Unauthenticated liveness/readiness probe (consumed by P0-09 `zte-ota` ControlPlaneHealthProbe)
    if req.method == "GET" && (req.path == "/api/v2/healthz" || req.path == "/api/v2/health") {
        let bb_len = shared.blackbox.lock().unwrap().ring().len();
        let board = BoardCapabilities::detect(shared.snapshots.sysroot());
        let (head_valid, config_gen, tx_phase) =
            read_tx_health(&shared.tx_state_dir, &shared.tx_config_path);
        let lan_ready = probe_netdev_ready(shared.snapshots.sysroot(), "br-lan");
        let pon_ready = probe_netdev_ready(shared.snapshots.sysroot(), "pon");

        let mut w = JsonWriter::with_capacity(512);
        w.begin_obj();
        w.kv_str("status", if head_valid { "ok" } else { "degraded" });
        w.kv_bool("ok", head_valid);
        w.kv_str("service", "ferro-apid");
        w.kv_str("boot_id", &shared.cfg.boot_id);
        w.kv_str("board_id", &board.board_id);
        w.kv_str("compatible", &board.compatible);
        w.kv_bool("control_plane_ready", true);
        w.kv_bool("head_valid", head_valid);
        w.kv_u64("config_gen", config_gen);
        w.kv_str("tx_phase", &tx_phase);
        match lan_ready {
            Some(v) => w.kv_bool("management_lan_ready", v),
            None => w.kv_null("management_lan_ready"),
        }
        match pon_ready {
            Some(v) => w.kv_bool("pon_interface_ready", v),
            None => w.kv_null("pon_interface_ready"),
        }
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
            expected_https,
            req.header("origin"),
            req.header("referer"),
            false,
        ) {
            return HttpResponse::error_json_reason(
                err.status_code(),
                err.code_str(),
                "cross-origin or scheme-downgrade login rejected",
                req_id,
                err.reason_str(),
            );
        }
        let body_str = std::str::from_utf8(&req.body).unwrap_or("");
        let user = extract_json_string(body_str, "username").unwrap_or_default();
        let pass = extract_json_string(body_str, "password").unwrap_or_default();
        return match shared.auth.login(&user, &pass, now_sec) {
            Ok(session) => {
                let cookie = shared.auth.format_set_cookie(&session, forwarded_https);
                let mut w = JsonWriter::with_capacity(256);
                w.begin_obj();
                w.kv_bool("authenticated", true);
                w.kv_str("username", &session.username);
                w.kv_str("csrf_token", &session.csrf_token);
                w.kv_u64("expires_at_sec", session.expires_at_sec);
                w.end_obj();
                HttpResponse::json(200, w.into_string()).with_header("Set-Cookie", cookie)
            }
            Err(err) => HttpResponse::error_json_reason(
                err.status_code(),
                err.code_str(),
                "invalid username or password",
                req_id,
                err.reason_str(),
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
                return HttpResponse::error_json_reason(
                    err.status_code(),
                    err.code_str(),
                    "authentication required",
                    req_id,
                    err.reason_str(),
                );
            }
        }
    } else {
        shared.auth.validate_cookie(req.header("cookie"), now_sec).ok()
    };

    // 4. Enforce exact-scheme Origin/Host + CSRF + replay-mode read-only guard on all mutating methods
    let is_mutating = matches!(req.method.as_str(), "POST" | "PUT" | "PATCH" | "DELETE");
    if is_mutating {
        if let Some(ref session) = session_opt {
            if let Err(err) = shared.auth.validate_write_guard(
                session,
                req.effective_host(),
                expected_https,
                req.header("origin"),
                req.header("referer"),
                req.header(CSRF_HEADER_NAME),
                req.header("x-ferro-view-mode"),
            ) {
                return HttpResponse::error_json_reason(
                    err.status_code(),
                    err.code_str(),
                    "write request blocked by Origin/CSRF/replay guard",
                    req_id,
                    err.reason_str(),
                );
            }
        } else if shared.auth.config().require_auth {
            return HttpResponse::error_json_reason(
                401,
                "UNAUTHORIZED",
                "session required",
                req_id,
                "missing_session",
            );
        }
    }

    // 5. Logout (revokes session AND immediately terminates all SSE streams with `auth.revoked`)
    if req.method == "POST" && req.path == "/api/v2/auth/logout" {
        let mut disconnected_sse = 0usize;
        if let Some(ref session) = session_opt {
            shared.auth.revoke_session(&session.session_id);
            disconnected_sse = shared.sse.disconnect_session(&session.session_id);
        }
        let clear = shared.auth.format_clear_cookie(forwarded_https);
        let mut w = JsonWriter::with_capacity(128);
        w.begin_obj();
        w.kv_bool("logged_out", true);
        w.kv_u64("disconnected_sse", disconnected_sse as u64);
        w.end_obj();
        return HttpResponse::json(200, w.into_string()).with_header("Set-Cookie", clear);
    }

    // 6. Dynamic path route: POST /api/v2/clients/{mac}/action
    if req.method == "POST" {
        if let Some(rest) = req.path.strip_prefix("/api/v2/clients/") {
            if let Some(mac_seg) = rest.strip_suffix("/action") {
                if !mac_seg.is_empty() && !mac_seg.contains('/') {
                    let board = BoardCapabilities::detect(shared.snapshots.sysroot());
                    return handle_traffic_limits_set(
                        req,
                        &shared.hw_slots,
                        &board,
                        Some(mac_seg),
                        req_id,
                    );
                }
            }
        }
    }

    // 7. Deterministic control-plane & real workspace-crate endpoints
    let sysroot = shared.snapshots.sysroot();
    match (req.method.as_str(), req.path.as_str()) {
        ("GET", "/api/v2/overview") | ("GET", "/api/v2/xray") => {
            let (snap, hits) = shared.snapshots.get_or_refresh();
            HttpResponse::json(200, snap.to_json(hits, now_ms))
        }
        ("GET", "/api/v2/capabilities") => {
            let caps = BoardCapabilities::detect(sysroot);
            let mut w = JsonWriter::with_capacity(1024);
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
            if req.query_param("format") == Some("json") {
                let json = shared.blackbox.lock().unwrap().export_json(0, 1024);
                HttpResponse::json(200, json)
            } else {
                let bytes = shared.blackbox.lock().unwrap().export_binary();
                HttpResponse::binary(200, bytes)
            }
        }
        // --- Transactional Config (`zwrt-txcfg`) ---
        ("GET", "/api/v2/tx/status") => {
            handle_tx_status(&shared.tx_state_dir, &shared.tx_config_path, req_id)
        }
        ("POST", "/api/v2/tx/diff") | ("POST", "/api/v2/tx/preview") => {
            handle_tx_diff(req, &shared.tx_state_dir, &shared.tx_config_path, req_id)
        }
        ("POST", "/api/v2/tx/commit") => {
            let board = BoardCapabilities::detect(sysroot);
            handle_tx_commit(
                req,
                &shared.tx_state_dir,
                &shared.tx_config_path,
                &shared.sse,
                &board,
                req_id,
            )
        }
        ("POST", "/api/v2/tx/confirm") => {
            let board = BoardCapabilities::detect(sysroot);
            handle_tx_confirm(&shared.tx_state_dir, &shared.sse, &board, req_id)
        }
        ("POST", "/api/v2/tx/rollback") => {
            let board = BoardCapabilities::detect(sysroot);
            handle_tx_rollback(req, &shared.tx_state_dir, &shared.sse, &board, req_id)
        }
        ("POST", "/api/v2/tx/recover") => handle_tx_recover(&shared.tx_state_dir, req_id),
        ("GET", "/api/v2/tx/drift") => {
            handle_tx_drift(&shared.tx_state_dir, &shared.tx_config_path, req_id)
        }
        ("POST", "/api/v2/tx/drift-resolve") => {
            handle_tx_drift_resolve(req, &shared.tx_state_dir, &shared.tx_config_path, req_id)
        }
        // --- 32-Slot HW Rate Limits (`zte-sqm-ctl`) ---
        ("GET", "/api/v2/traffic/limits") => handle_traffic_limits_get(&shared.hw_slots),
        ("POST", "/api/v2/traffic/limits") => {
            let board = BoardCapabilities::detect(sysroot);
            handle_traffic_limits_set(req, &shared.hw_slots, &board, None, req_id)
        }
        ("DELETE", "/api/v2/traffic/limits") => {
            handle_traffic_limits_delete(req, &shared.hw_slots, req_id)
        }
        // --- Policy Metadata Contract (`zwrt-fw`) ---
        ("GET", "/api/v2/traffic/routing") | ("GET", "/api/v2/security/firewall") => {
            let (_, gen, _) = read_tx_health(&shared.tx_state_dir, &shared.tx_config_path);
            handle_policy_metadata(gen)
        }
        // --- Multi-WAN & Patch 749 (`zte-npu-ctl` + `zwrt-netd`) ---
        ("GET", "/api/v2/wan/multiwan") | ("GET", "/api/v2/wan/lines") => {
            handle_wan_multiwan(sysroot)
        }
        ("POST", "/api/v2/wan/flush") | ("POST", "/api/v2/wan/multiwan/redial") => {
            let board = BoardCapabilities::detect(sysroot);
            handle_wan_flush(req, sysroot, &board, req_id)
        }
        // --- FTTR Truth Matrix & Laser Safety (`zte-npu-ctl::fttr`) ---
        ("GET", "/api/v2/wireless/fttr") => handle_fttr_status(sysroot),
        ("POST", "/api/v2/wireless/fttr/laser") => {
            let board = BoardCapabilities::detect(sysroot);
            handle_fttr_laser(sysroot, &board, req_id)
        }
        // --- Single-UBI OTA Status & Guard (`zte-ota`) ---
        ("GET", "/api/v2/system/ota") | ("GET", "/api/v2/ota/status") => {
            let board = BoardCapabilities::detect(sysroot);
            handle_ota_status(sysroot, &board)
        }
        ("POST", "/api/v2/system/ota/apply") => {
            let board = BoardCapabilities::detect(sysroot);
            handle_ota_apply_guard(req, sysroot, &board, req_id)
        }
        _ => HttpResponse::error_json(404, "NOT_FOUND", "endpoint not registered", req_id),
    }
}
