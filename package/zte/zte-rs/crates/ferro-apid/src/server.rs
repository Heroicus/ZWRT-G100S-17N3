// SPDX-License-Identifier: GPL-2.0-only
//! Concurrent HTTP/1.1-over-UDS server, event-driven zero-busy-wait accept loop,
//! Condvar-paced 1 Hz RAM-only blackbox recorder, WHATWG SSE stream broadcaster,
//! atomic `/run/ferro/control-plane.ready` anti-brick marker, and full OpenAPI v2
//! deterministic REST router for `ferro-apid`.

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
use zwrt_txcfg::write_file_atomic;

use crate::auth::{
    has_forbidden_query_token, validate_same_origin, AuthConfig, AuthEngine, AuthError,
    CSRF_HEADER_NAME,
};
use crate::backend::{
    handle_fttr_laser_req, handle_fttr_status, handle_ota_apply_guard, handle_ota_status_req,
    handle_policy_metadata, handle_traffic_limits_delete, handle_traffic_limits_get,
    handle_traffic_limits_set, handle_tx_commit, handle_tx_confirm, handle_tx_diff,
    handle_tx_drift, handle_tx_drift_resolve, handle_tx_recover, handle_tx_rollback,
    handle_tx_status, handle_wan_flush, handle_wan_multiwan, handle_wan_multiwan_redial,
    init_hw_slot_manager, read_tx_health,
};
use crate::domains_net::{
    build_clients_list_json, handle_client_action, handle_client_detail, handle_client_woe,
    handle_clients_groups, handle_clients_list, handle_clients_policy, handle_overview_connections,
    handle_traffic_apps_get, handle_traffic_apps_override, handle_traffic_lowlat,
    handle_traffic_qos_get, handle_traffic_qos_set, handle_traffic_routing_set,
    handle_wan_dial_log, handle_wan_interfaces_get, handle_wan_interfaces_set,
    handle_wan_iptv_get, handle_wan_iptv_set, handle_wan_ipv6, handle_wan_pon_get,
    handle_wan_pon_set, handle_wan_tunnels, handle_wireless_mesh_get, handle_wireless_radios_get,
    handle_wireless_roaming_get, handle_wireless_spectrum, handle_wireless_ssids_get,
    handle_wireless_state_post, has_pon_hardware_node,
};
use crate::domains_ops::{
    handle_artifacts_export, handle_flight_events, handle_lab_ab_get, handle_lab_ab_post,
    handle_lab_experiment_abort, handle_lab_hwdiag, handle_security_access_get,
    handle_security_access_post, handle_security_firewall_get, handle_security_firewall_post,
    handle_security_ipsec_get, handle_security_ipsec_post, handle_security_ipsets,
    handle_security_nat_get, handle_security_nat_post, handle_security_nftables,
    handle_security_pd0_reclaim, handle_security_rules_get, handle_security_rules_mut,
    handle_security_session_revoke, handle_security_sessions_get, handle_services_ddns_get,
    handle_services_ddns_post, handle_services_dhcp_get, handle_services_dhcp_post,
    handle_services_dns_get, handle_services_dns_post, handle_services_files, handle_services_lan,
    handle_services_netports, handle_services_routes_get, handle_services_routes_post,
    handle_services_tools_get, handle_services_tools_run, handle_system_cron_get,
    handle_system_cron_post, handle_system_general_get, handle_system_general_post,
    handle_system_logs, handle_system_ota_flash, handle_system_ota_upload,
    handle_system_ota_upload_clear, handle_system_power_action, handle_system_processes,
    handle_system_service_action, handle_system_services_get, handle_task_cancel, handle_task_get,
    handle_tx_ledger, handle_upnp_get, handle_upnp_post,
};
use crate::http::{
    extract_json_string, next_request_id, read_http_request, HttpRequest, HttpResponse,
    ReadHttpError,
};
use crate::receipt::EvidenceLevel;
use crate::setup_wizard::{handle_setup_audit, handle_setup_optimize};
use crate::snapshot::{
    resolve_in_sysroot, BoardCapabilities, SharedSnapshotCache, DEFAULT_CONNTRACK_SCAN_CAP,
    DEFAULT_SNAPSHOT_TTL_MS,
};
use crate::sse::{
    format_sse_frame, SseBus, SseCloseReason, SseRecv, DEFAULT_CLIENT_QUEUE_CAP,
    DEFAULT_MAX_SSE_CLIENTS, DEFAULT_SSE_RETRY_MS, SSE_HEARTBEAT_WIRE,
};

pub const DEFAULT_UNIX_SOCK_PATH: &str = "/run/ferro/apid.sock";
pub const DEFAULT_READY_MARKER_PATH: &str = "/run/ferro/control-plane.ready";
const MAX_CONCURRENT_CONNS: usize = 32;
const WORKER_STACK_BYTES: usize = 256 * 1024;
const OVERVIEW_SSE_INTERVAL_MS: u64 = 3_000;
const CLIENTS_SSE_INTERVAL_MS: u64 = 6_000;

/// Build the canonical `/api/v2/overview` JSON payload shared identically by REST
/// (`GET /api/v2/overview`, `GET /api/v2/xray`) and SSE (`event: overview.delta`).
/// All live hardware collectors invoked when `sysroot.is_none()` are 100% zero-fork in-process.
fn build_overview_payload_json(
    shared: &SharedState,
    sysroot: Option<&Path>,
    now_ms: u64,
) -> String {
    let (_, config_gen, _) = read_tx_health(&shared.tx_state_dir, &shared.tx_config_path);
    let (snap, hits) = shared.snapshots.get_or_refresh();
    let mut body = snap.to_json_with_gen(hits, now_ms, config_gen);
    if sysroot.is_none() && body.ends_with('}') {
        let mut extras = String::new();
        if let Some(home_json) = crate::live_hw::fetch_pon_home_json(sysroot) {
            extras.push_str(",\"home\":");
            extras.push_str(&home_json);
        }
        if let Some(npu_json) = crate::live_hw::fetch_npu_status_json(sysroot) {
            extras.push_str(",\"npu_live\":");
            extras.push_str(&npu_json);
        }
        if let Some(wifi7_json) = crate::live_hw::fetch_wifi7_status_json(sysroot) {
            extras.push_str(",\"wifi7_live\":");
            extras.push_str(&wifi7_json);
        }
        if let Some(lowlat_json) = crate::live_hw::fetch_lowlat_status_json(sysroot) {
            extras.push_str(",\"lowlat_live\":");
            extras.push_str(&lowlat_json);
        }
        if let Some(sqm_json) = crate::live_hw::fetch_sqm_status_json(sysroot) {
            extras.push_str(",\"sqm_live\":");
            extras.push_str(&sqm_json);
        }
        if let Some(hist_json) = crate::live_hw::export_wan_history_json(sysroot) {
            extras.push_str(",\"traffic_history\":");
            extras.push_str(&hist_json);
        }
        if !extras.is_empty() {
            body.pop();
            body.push_str(&extras);
            body.push('}');
        }
    }
    body
}

/// FNV-1a 64-bit hash over a JSON payload ignoring purely volatile timestamp/cache counters
/// so SSE delta push skips redundant frames when no real telemetry field changed.
fn hash_json_ignoring_volatile_ts(s: &str) -> u64 {
    const VOLATILE_KEYS: &[&str] = &[
        "\"mono_ms\":",
        "\"ts_ms\":",
        "\"age_ms\":",
        "\"shared_cache_hits\":",
        "\"rpc_us\":",
        "\"sampled_mono_ms\":",
        "\"sampled_at_ms\":",
    ];
    let bytes = s.as_bytes();
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'"' {
            let mut matched_len = 0usize;
            for key in VOLATILE_KEYS {
                if s[i..].starts_with(key) {
                    matched_len = key.len();
                    break;
                }
            }
            if matched_len > 0 {
                i += matched_len;
                while i < bytes.len()
                    && (bytes[i].is_ascii_digit()
                        || bytes[i] == b'.'
                        || bytes[i] == b'-'
                        || bytes[i].is_ascii_whitespace())
                {
                    i += 1;
                }
                continue;
            }
        }
        h ^= bytes[i] as u64;
        h = h.wrapping_mul(0x0000_0100_0000_01b3);
        i += 1;
    }
    h
}

/// Format an immediate bootstrap SSE event frame sent only to a newly connected stream
/// (does not enqueue into existing clients' queues).
fn format_bootstrap_sse_frame(event: &str, data: &str, bus_head_id: u64) -> String {
    let mut out = String::with_capacity(event.len() + data.len() + 48);
    if bus_head_id > 0 {
        out.push_str("id: ");
        out.push_str(&bus_head_id.to_string());
        out.push('\n');
    }
    out.push_str("event: ");
    out.push_str(event);
    out.push('\n');
    for line in data.split('\n') {
        let clean = line.strip_suffix('\r').unwrap_or(line);
        out.push_str("data: ");
        out.push_str(clean);
        out.push('\n');
    }
    out.push('\n');
    out
}

/// Process-wide mutex serializing `umask(0o117)` around `UnixListener::bind()` to eliminate
/// UDS permission TOCTOU without racing concurrent test daemon startups.
static UMASK_LOCK: Mutex<()> = Mutex::new(());

#[derive(Clone, Debug)]
pub struct ApidConfig {
    pub socket_path: PathBuf,
    pub ready_marker_path: Option<PathBuf>,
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

    /// Resolve the anti-brick readiness marker consumed by `g100s-boot-confirm` / `zte-ota`.
    pub fn resolved_ready_marker_path(&self) -> PathBuf {
        if let Some(ref p) = self.ready_marker_path {
            return p.clone();
        }
        if let Some(ref root) = self.sysroot {
            return resolve_in_sysroot(Some(root.as_path()), DEFAULT_READY_MARKER_PATH);
        }
        if let Some(parent) = self.socket_path.parent() {
            if !parent.as_os_str().is_empty() {
                return parent.join("control-plane.ready");
            }
        }
        PathBuf::from(DEFAULT_READY_MARKER_PATH)
    }
}

impl Default for ApidConfig {
    fn default() -> Self {
        Self {
            socket_path: PathBuf::from(DEFAULT_UNIX_SOCK_PATH),
            ready_marker_path: None,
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

/// Build the canonical healthz JSON payload shared by `GET /api/v2/healthz` AND
/// `/run/ferro/control-plane.ready` so `zte_ota::probe_ferro_apid_uds` and
/// `zte_ota::probe_local_control_plane_marker` evaluate identical authoritative facts.
fn build_healthz_payload(
    sysroot: Option<&Path>,
    tx_state_dir: &Path,
    tx_config_path: &Path,
    boot_id: &str,
    active_sse_clients: usize,
    blackbox_frames: usize,
    now_ms: u64,
) -> String {
    let board = BoardCapabilities::detect(sysroot);
    let (head_valid, config_gen, tx_phase) = read_tx_health(tx_state_dir, tx_config_path);
    let lan_ready = probe_netdev_ready(sysroot, "br-lan");
    // Anti-brick P1 #6: Ethernet-only WAN devices have NO PON DTB node and NO `pon` netdev;
    // return `null` (not `false`) so `zte-ota::evaluate_healthz_payload` never trips RAM rescue!
    let pon_ready = probe_pon_ready(sysroot);

    let mut w = JsonWriter::with_capacity(512);
    w.begin_obj();
    w.kv_str("status", if head_valid { "ok" } else { "degraded" });
    w.kv_bool("ok", head_valid);
    w.kv_str("service", "ferro-apid");
    w.kv_str("boot_id", boot_id);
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
    w.kv_u64("active_sse_clients", active_sse_clients as u64);
    w.kv_u64("blackbox_frames", blackbox_frames as u64);
    w.end_obj();
    w.into_string()
}

/// Inject top-level `"board_id"` and `"compatible"` into a JSON object string emitted by `zwrt-flight`
/// so `/api/v2/blackbox/frames`, `/api/v2/flight/timeline`, and `/api/v2/blackbox/export?format=json`
/// match `openapi.yaml#BlackboxJsonExport` strictly without modifying `zwrt-flight`.
fn inject_board_into_json_obj(raw_json: String, board: &BoardCapabilities) -> String {
    let trimmed = raw_json.trim_start();
    if let Some(rest) = trimmed.strip_prefix('{') {
        let mut prefix = JsonWriter::with_capacity(128);
        prefix.begin_obj();
        prefix.kv_str("board_id", &board.board_id);
        prefix.kv_str("compatible", &board.compatible);
        let p = prefix.into_string(); // `{"board_id":"...","compatible":"..."` (unclosed)
        if rest.trim_start().starts_with('}') {
            format!("{p}}}")
        } else {
            format!("{p},{rest}")
        }
    } else {
        raw_json
    }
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
    ready_marker_path: PathBuf,
    shared: Arc<SharedState>,
    accept_thread: Option<JoinHandle<()>>,
    sampler_thread: Option<JoinHandle<()>>,
}

impl ApidHandle {
    pub fn socket_path(&self) -> &Path {
        &self.socket_path
    }

    pub fn ready_marker_path(&self) -> &Path {
        &self.ready_marker_path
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

    /// Gracefully stop the daemon, wake all SSE connections and blocking threads,
    /// and remove both the UDS socket and `/run/ferro/control-plane.ready` marker.
    pub fn stop(mut self) {
        self.shutdown_inner();
    }

    fn shutdown_inner(&mut self) {
        if self.shared.stop.swap(true, Ordering::SeqCst) {
            return;
        }
        // Remove readiness marker immediately so probes see shutdown cleanly
        let _ = fs::remove_file(&self.ready_marker_path);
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
    /// Bind the Unix Domain Socket atomically under `umask(0o117)` (`0o660`, parent `0o750`),
    /// spawn the blocking accept loop + Condvar-paced 1 Hz blackbox sampler, and atomically
    /// write `/run/ferro/control-plane.ready` for `g100s-boot-confirm` / `zte-ota`.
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

        // Atomic TOCTOU-free UDS bind: `umask(0o007)` strips all world bits (`o=---`) at inode
        // creation without clearing directory `+x` bits for concurrent threads, then tightens to 0o660.
        let listener = {
            let _guard = UMASK_LOCK.lock().unwrap();
            let old = unsafe { umask(0o007) };
            let bound = UnixListener::bind(&cfg.socket_path);
            unsafe { umask(old) };
            bound?
        };
        let _ = fs::set_permissions(&cfg.socket_path, fs::Permissions::from_mode(0o660));
        // Strictly blocking accept() -> 0.00 Hz idle CPU wakeups!
        listener.set_nonblocking(false)?;

        let tx_state_dir = cfg.resolved_tx_state_dir();
        let tx_config_path = cfg.resolved_tx_config_path();
        let ready_marker_path = cfg.resolved_ready_marker_path();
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
            tx_state_dir: tx_state_dir.clone(),
            tx_config_path: tx_config_path.clone(),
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

        // 3. Anti-brick P1 #6: atomically publish `/run/ferro/control-plane.ready` after UDS bind
        // and worker threads are live, using the exact healthz JSON payload consumed by `zte-ota`.
        if let Some(parent) = ready_marker_path.parent() {
            if !parent.as_os_str().is_empty() && !parent.exists() {
                let _ = fs::DirBuilder::new()
                    .recursive(true)
                    .mode(0o750)
                    .create(parent);
            }
        }
        let marker_payload = build_healthz_payload(
            cfg.sysroot.as_deref(),
            &tx_state_dir,
            &tx_config_path,
            &cfg.boot_id,
            0,
            0,
            monotonic_ms(),
        );
        if write_file_atomic(&ready_marker_path, &marker_payload).is_ok() {
            let _ = fs::set_permissions(&ready_marker_path, fs::Permissions::from_mode(0o644));
        }

        Ok(ApidHandle {
            socket_path: cfg.socket_path,
            ready_marker_path,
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
    let mut prev_viewers: usize = 0;
    let mut last_overview_ms: u64 = 0;
    let mut last_overview_hash: u64 = 0;
    let mut last_clients_ms: u64 = 0;
    let mut last_clients_hash: u64 = 0;
    let mut stopped = lock.lock().unwrap();
    while !*stopped && !shared.stop.load(Ordering::Acquire) {
        drop(stopped);

        let active_viewers = shared.sse.active_clients();
        let sysroot = shared.snapshots.sysroot();
        crate::live_hw::sample_wan_throughput_tick(sysroot);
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
        if active_viewers == 0 {
            // Unattended 0-viewer invariant: strictly ZERO overview/clients sampling,
            // ZERO SHM viewer heartbeat touch, ZERO SSE publish.
            prev_viewers = 0;
            last_overview_ms = 0;
            last_clients_ms = 0;
        } else {
            let mut frame_json = JsonWriter::with_capacity(256);
            frame.write_json(&mut frame_json);
            let frame_raw = frame_json.into_string();
            let now_ms = monotonic_ms();
            // Atomic sequence assignment: `data.seq` and SSE wire `id:` are guaranteed identical.
            shared.sse.publish_with_id("blackbox.event", |seq| {
                let mut w = JsonWriter::with_capacity(384);
                w.begin_obj();
                w.kv_u64("seq", seq);
                w.kv_u64("mono_ms", now_ms);
                w.kv_u64("config_gen", config_gen);
                w.kv_str("capability_rev", &cap_rev_str);
                w.kv_str("evidence_state", EvidenceLevel::Direct.as_str());
                w.kv_u64("ttl_ms", 2000);
                w.kv_str("kind", "frame_1hz");
                w.kv_str("severity", "info");
                w.kv_raw("frame", &frame_raw);
                w.end_obj();
                w.into_string()
            });

            if prev_viewers == 0 {
                // Newly connected streams already received immediate bootstrap frames in
                // `handle_sse_stream`; start periodic 3s/6s delta cadences from this tick.
                last_overview_ms = now_ms;
                last_clients_ms = now_ms;
            }
            prev_viewers = active_viewers;

            if now_ms.saturating_sub(last_overview_ms) >= OVERVIEW_SSE_INTERVAL_MS {
                let payload = build_overview_payload_json(&shared, sysroot, now_ms);
                let h = hash_json_ignoring_volatile_ts(&payload);
                if h != last_overview_hash {
                    shared.sse.publish("overview.delta", payload);
                    last_overview_hash = h;
                }
                last_overview_ms = now_ms;
            }

            if now_ms.saturating_sub(last_clients_ms) >= CLIENTS_SSE_INTERVAL_MS {
                let payload = build_clients_list_json(
                    sysroot,
                    &shared.tx_state_dir,
                    &shared.hw_slots,
                    &board_caps,
                );
                let h = hash_json_ignoring_volatile_ts(&payload);
                if h != last_clients_hash {
                    shared.sse.publish("clients.delta", payload);
                    last_clients_hash = h;
                }
                last_clients_ms = now_ms;
            }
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
                "SSE_CAPACITY_REACHED",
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

    // Immediate zero-fork bootstrap push for fresh EventSource sessions (skip on Last-Event-ID
    // resume so replayed missed events are delivered first without delay).
    if last_event_id.is_none() {
        let sysroot = shared.snapshots.sysroot();
        let board = BoardCapabilities::detect(sysroot);
        let head_id = shared.sse.next_event_id().saturating_sub(1);
        let ov_payload = build_overview_payload_json(shared, sysroot, monotonic_ms());
        let ov_frame = format_bootstrap_sse_frame("overview.delta", &ov_payload, head_id);
        if stream.write_all(ov_frame.as_bytes()).is_err() || stream.flush().is_err() {
            return;
        }
        let cl_payload =
            build_clients_list_json(sysroot, &shared.tx_state_dir, &shared.hw_slots, &board);
        let cl_frame = format_bootstrap_sse_frame("clients.delta", &cl_payload, head_id);
        if stream.write_all(cl_frame.as_bytes()).is_err() || stream.flush().is_err() {
            return;
        }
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

/// Probe PON readiness strictly on PON-capable devices; Ethernet-only WAN boards return `None`
/// (`null`) so `zte_ota::evaluate_healthz_payload` never misclassifies missing `pon` netdev as fault.
fn probe_pon_ready(sysroot: Option<&Path>) -> Option<bool> {
    if !has_pon_hardware_node(sysroot) {
        return None;
    }
    probe_netdev_ready(sysroot, "pon")
}

fn dispatch_rest(req: &HttpRequest, req_id: &str, shared: &Arc<SharedState>) -> HttpResponse {
    let now_sec = realtime_sec();
    let now_ms = monotonic_ms();
    let forwarded_https = req.is_forwarded_https();
    let expected_https = forwarded_https || shared.auth.config().secure_cookie;
    let sysroot = shared.snapshots.sysroot();

    // 1. Unauthenticated liveness/readiness probe (consumed by P0-09 `zte-ota` ControlPlaneHealthProbe)
    if req.method == "GET" && (req.path == "/api/v2/healthz" || req.path == "/api/v2/health") {
        let bb_len = shared.blackbox.lock().unwrap().ring().len();
        let payload = build_healthz_payload(
            sysroot,
            &shared.tx_state_dir,
            &shared.tx_config_path,
            &shared.cfg.boot_id,
            shared.sse.active_clients(),
            bb_len,
            now_ms,
        );
        return HttpResponse::json(200, payload);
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
                w.kv_bool("password_empty", shared.auth.is_password_empty());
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

    if req.method == "GET"
        && (req.path == "/api/v2/auth/status" || req.path == "/api/v2/auth/session")
    {
        let password_empty = shared.auth.is_password_empty();
        let mut w = JsonWriter::with_capacity(256);
        w.begin_obj();
        w.kv_bool("require_auth", shared.auth.config().require_auth);
        w.kv_bool("password_empty", password_empty);
        match shared.auth.validate_cookie(req.header("cookie"), now_sec) {
            Ok(session) => {
                w.kv_bool("authenticated", true);
                w.kv_str("username", &session.username);
                w.kv_str("csrf_token", &session.csrf_token);
                w.kv_u64("expires_at_sec", session.expires_at_sec);
            }
            Err(_) => {
                w.kv_bool("authenticated", false);
                w.kv_str("username", &shared.auth.config().username);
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

    // 5b. Set / change admin password (requires valid session + Origin + CSRF + non-replay)
    if req.method == "POST" && req.path == "/api/v2/auth/password" {
        let body_str = std::str::from_utf8(&req.body).unwrap_or("");
        let new_password = extract_json_string(body_str, "new_password").unwrap_or_default();
        let current_password =
            extract_json_string(body_str, "current_password").unwrap_or_default();
        let active_user = session_opt
            .as_ref()
            .map(|s| s.username.as_str())
            .unwrap_or_else(|| shared.auth.config().username.as_str());

        if !shared.auth.is_password_empty()
            && !shared.auth.verify_credentials(active_user, &current_password)
        {
            return HttpResponse::error_json_reason(
                403,
                "INVALID_CURRENT_PASSWORD",
                "current password is incorrect",
                req_id,
                "invalid_current_password",
            );
        }
        return match shared.auth.set_password(&new_password) {
            Ok(()) => {
                let mut w = JsonWriter::with_capacity(96);
                w.begin_obj();
                w.kv_bool("ok", true);
                w.kv_bool("password_empty", shared.auth.is_password_empty());
                w.end_obj();
                HttpResponse::json(200, w.into_string())
            }
            Err(msg) => {
                let is_validation = msg.contains("must")
                    || msg.contains("empty")
                    || msg.contains("forbidden control");
                HttpResponse::error_json(
                    if is_validation { 400 } else { 500 },
                    if is_validation {
                        "VALIDATION_ERROR"
                    } else {
                        "PASSWORD_UPDATE_FAILED"
                    },
                    &msg,
                    req_id,
                )
            }
        };
    }

    let board = BoardCapabilities::detect(sysroot);

    // 6. Dynamic parameterized routes
    if let Some(rest) = req.path.strip_prefix("/api/v2/clients/") {
        if req.method == "POST" {
            if let Some(mac_seg) = rest.strip_suffix("/action") {
                if !mac_seg.is_empty() && !mac_seg.contains('/') {
                    return handle_client_action(
                        mac_seg,
                        req,
                        &shared.tx_state_dir,
                        &shared.hw_slots,
                        &board,
                        req_id,
                    );
                }
            }
        } else if req.method == "GET" {
            if let Some(mac_seg) = rest.strip_suffix("/detail") {
                if !mac_seg.is_empty() && !mac_seg.contains('/') {
                    return handle_client_detail(
                        mac_seg,
                        sysroot,
                        &shared.tx_state_dir,
                        &shared.hw_slots,
                        &board,
                        req_id,
                    );
                }
            }
            if let Some(mac_seg) = rest.strip_suffix("/woe") {
                if !mac_seg.is_empty() && !mac_seg.contains('/') {
                    return handle_client_woe(mac_seg, sysroot, &board, req_id);
                }
            }
        }
    }

    if req.method == "DELETE" {
        if let Some(sid) = req.path.strip_prefix("/api/v2/security/sessions/") {
            if !sid.is_empty() && !sid.contains('/') {
                return handle_security_session_revoke(
                    sid,
                    &shared.auth,
                    &shared.sse,
                    &board,
                    req_id,
                );
            }
        }
    }

    if req.method == "POST" {
        if let Some(rest) = req.path.strip_prefix("/api/v2/system/services/") {
            if let Some((svc, action)) = rest.split_once('/') {
                if !svc.is_empty() && !action.is_empty() && !action.contains('/') {
                    return handle_system_service_action(svc, action, sysroot, &board, req_id);
                }
            }
        }
        if let Some(rest) = req.path.strip_prefix("/api/v2/lab/experiments/") {
            if let Some(exp_id) = rest.strip_suffix("/abort") {
                if !exp_id.is_empty() && !exp_id.contains('/') {
                    return handle_lab_experiment_abort(
                        exp_id,
                        &shared.tx_state_dir,
                        &board,
                        req_id,
                    );
                }
            }
        }
        if let Some(rest) = req.path.strip_prefix("/api/v2/tasks/") {
            if let Some(task_id) = rest.strip_suffix("/cancel") {
                if !task_id.is_empty() && !task_id.contains('/') {
                    return handle_task_cancel(task_id, &shared.tx_state_dir, &board, req_id);
                }
            }
        }
    }

    if req.method == "GET" {
        if let Some(task_id) = req.path.strip_prefix("/api/v2/tasks/") {
            if !task_id.is_empty() && !task_id.contains('/') {
                return handle_task_get(task_id, &shared.tx_state_dir, &board, req_id);
            }
        }
    }

    // 7. Full OpenAPI v2 deterministic static routes
    match (req.method.as_str(), req.path.as_str()) {
        // --- Overview & Capabilities & Blackbox/Flight ---
        ("GET", "/api/v2/overview") | ("GET", "/api/v2/xray") => {
            HttpResponse::json(200, build_overview_payload_json(shared, sysroot, now_ms))
        }
        ("GET", "/api/v2/overview/radar") => {
            HttpResponse::json(200, crate::live_hw::fetch_latency_radar_json(sysroot))
        }
        ("GET", "/api/v2/overview/connections") => {
            handle_overview_connections(req, sysroot, &board)
        }
        ("GET", "/api/v2/capabilities") => {
            let mut w = JsonWriter::with_capacity(1024);
            board.write_json(&mut w);
            HttpResponse::json(200, w.into_string())
        }
        ("GET", "/api/v2/blackbox/frames")
        | ("GET", "/api/v2/flight/timeline")
        | ("GET", "/api/v2/flight/window") => {
            let since_seq = req
                .query_param("since_seq")
                .and_then(|v| v.parse::<u64>().ok())
                .unwrap_or(0);
            let limit = req
                .query_param("limit")
                .and_then(|v| v.parse::<usize>().ok())
                .unwrap_or(120)
                .min(1024);
            let raw = shared
                .blackbox
                .lock()
                .unwrap()
                .export_json(since_seq, limit);
            HttpResponse::json(200, inject_board_into_json_obj(raw, &board))
        }
        ("GET", "/api/v2/flight/events") => handle_flight_events(&shared.blackbox, &board),
        ("POST", "/api/v2/blackbox/freeze")
        | ("POST", "/api/v2/flight/freeze")
        | ("POST", "/api/v2/flight/plan") => {
            let body_str = std::str::from_utf8(&req.body).unwrap_or("");
            let reason = extract_json_string(body_str, "reason")
                .unwrap_or_else(|| "manual_freeze".to_string());
            let meta = shared.blackbox.lock().unwrap().trigger_freeze(&reason, 60);
            let mut w = JsonWriter::with_capacity(256);
            w.begin_obj();
            w.kv_str("board_id", &board.board_id);
            w.kv_str("compatible", &board.compatible);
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
                let raw = shared.blackbox.lock().unwrap().export_json(0, 1024);
                HttpResponse::json(200, inject_board_into_json_obj(raw, &board))
            } else {
                let bytes = shared.blackbox.lock().unwrap().export_binary();
                HttpResponse::binary(200, bytes)
            }
        }

        // --- Transactional Config & Artifacts (`zwrt-txcfg`) ---
        ("GET", "/api/v2/tx/status") => {
            handle_tx_status(&shared.tx_state_dir, &shared.tx_config_path, req_id)
        }
        ("POST", "/api/v2/tx/diff") | ("POST", "/api/v2/tx/preview") => {
            handle_tx_diff(req, &shared.tx_state_dir, &shared.tx_config_path, &board, req_id)
        }
        ("POST", "/api/v2/tx/commit") => handle_tx_commit(
            req,
            &shared.tx_state_dir,
            &shared.tx_config_path,
            &shared.sse,
            &board,
            req_id,
        ),
        ("POST", "/api/v2/tx/confirm") => {
            handle_tx_confirm(&shared.tx_state_dir, &shared.sse, &board, req_id)
        }
        ("POST", "/api/v2/tx/rollback") => {
            handle_tx_rollback(req, &shared.tx_state_dir, &shared.sse, &board, req_id)
        }
        ("POST", "/api/v2/tx/recover") => handle_tx_recover(&shared.tx_state_dir, &board, req_id),
        ("GET", "/api/v2/tx/drift") => {
            handle_tx_drift(&shared.tx_state_dir, &shared.tx_config_path, req_id)
        }
        ("POST", "/api/v2/tx/drift-resolve") => {
            handle_tx_drift_resolve(req, &shared.tx_state_dir, &shared.tx_config_path, req_id)
        }
        ("GET", "/api/v2/tx/ledger") | ("GET", "/api/v2/tx/import-report") => {
            handle_tx_ledger(&shared.tx_state_dir, &shared.tx_config_path, &board)
        }
        ("GET", "/api/v2/artifacts/ferrofile") | ("GET", "/api/v2/system/backup") => {
            handle_artifacts_export(false, &shared.tx_config_path, &board)
        }
        ("GET", "/api/v2/system/backup/archive") => {
            crate::domains_ops::handle_system_backup_archive(&board, req_id)
        }
        ("POST", "/api/v2/system/backup/restore") => {
            crate::domains_ops::handle_system_backup_restore(req, &board, req_id)
        }
        ("GET", "/api/v2/artifacts/ferroprofile") => {
            handle_artifacts_export(true, &shared.tx_config_path, &board)
        }
        ("POST", "/api/v2/artifacts/recovery")
        | ("POST", "/api/v2/artifacts/migrate-plan")
        | ("POST", "/api/v2/system/backup") => {
            handle_tx_diff(req, &shared.tx_state_dir, &shared.tx_config_path, &board, req_id)
        }

        // --- M2 WAN (`zte-npu-ctl` + `zwrt-netd` + OpenWrt UCI) ---
        ("GET", "/api/v2/wan/multiwan") | ("GET", "/api/v2/wan/lines") => {
            handle_wan_multiwan(sysroot, &board)
        }
        ("POST", "/api/v2/wan/multiwan") => {
            handle_wan_interfaces_set(req, &shared.tx_state_dir, &board, req_id)
        }
        ("POST", "/api/v2/wan/flush") => handle_wan_flush(req, sysroot, &board, req_id),
        ("POST", "/api/v2/wan/multiwan/redial") => {
            handle_wan_multiwan_redial(req, sysroot, &shared.tx_state_dir, &board, req_id)
        }
        ("GET", "/api/v2/wan/dial-log") => handle_wan_dial_log(req, sysroot, &board),
        ("GET", "/api/v2/wan/mode") => crate::wan_mode::handle_wan_mode_get(sysroot, &board),
        ("POST", "/api/v2/wan/mode") => {
            crate::wan_mode::handle_wan_mode_post(req, sysroot, &board, req_id)
        }
        ("GET", "/api/v2/wan/pon") => handle_wan_pon_get(sysroot, &shared.tx_state_dir, &board),
        ("POST", "/api/v2/wan/pon") => {
            handle_wan_pon_set(req, &shared.tx_state_dir, &board, req_id)
        }
        ("GET", "/api/v2/wan/interfaces") => handle_wan_interfaces_get(sysroot, &board),
        ("POST", "/api/v2/wan/interfaces") => {
            handle_wan_interfaces_set(req, &shared.tx_state_dir, &board, req_id)
        }
        ("GET", "/api/v2/wan/ipv6") => handle_wan_ipv6(sysroot, &board),
        ("GET", "/api/v2/wan/iptv") => handle_wan_iptv_get(sysroot, &shared.tx_state_dir, &board),
        ("POST", "/api/v2/wan/iptv") => {
            handle_wan_iptv_set(req, &shared.tx_state_dir, &board, req_id)
        }
        ("GET", "/api/v2/wan/tunnels") => handle_wan_tunnels(sysroot, &board),

        // --- M3 Clients ---
        ("GET", "/api/v2/clients") | ("GET", "/api/v2/clients/list") => {
            handle_clients_list(sysroot, &shared.tx_state_dir, &shared.hw_slots, &board)
        }
        ("GET", "/api/v2/clients/policy") => handle_clients_policy(sysroot, &board),
        ("GET", "/api/v2/clients/groups") => handle_clients_groups(sysroot, &board),

        // --- M4 Traffic (32-Slot HW Rate Limits, QoS, Apps Override, Lowlat, Routing) ---
        ("GET", "/api/v2/traffic/limits") => handle_traffic_limits_get(&shared.hw_slots, &board),
        ("POST", "/api/v2/traffic/limits") => {
            handle_traffic_limits_set(req, &shared.hw_slots, &board, None, req_id)
        }
        ("DELETE", "/api/v2/traffic/limits") => {
            handle_traffic_limits_delete(req, &shared.hw_slots, req_id)
        }
        ("GET", "/api/v2/traffic/routing") => {
            let (_, gen, _) = read_tx_health(&shared.tx_state_dir, &shared.tx_config_path);
            handle_policy_metadata(gen, &board)
        }
        ("POST", "/api/v2/traffic/routing") => {
            handle_traffic_routing_set(req, &shared.tx_state_dir, &board, req_id)
        }
        ("GET", "/api/v2/traffic/qos") => {
            handle_traffic_qos_get(sysroot, &shared.tx_state_dir, &board)
        }
        ("POST", "/api/v2/traffic/qos") => {
            handle_traffic_qos_set(req, &shared.tx_state_dir, &board, req_id)
        }
        ("GET", "/api/v2/traffic/apps") => {
            handle_traffic_apps_get(sysroot, &shared.tx_state_dir, &board)
        }
        ("POST", "/api/v2/traffic/apps/override") => {
            handle_traffic_apps_override(req, &shared.tx_state_dir, &board, false, req_id)
        }
        ("DELETE", "/api/v2/traffic/apps/override") => {
            handle_traffic_apps_override(req, &shared.tx_state_dir, &board, true, req_id)
        }
        ("GET", "/api/v2/traffic/lowlat") => handle_traffic_lowlat(sysroot, &board),

        // --- M5 Wireless & FTTR ---
        ("GET", "/api/v2/wireless/radios") | ("GET", "/api/v2/wireless/wifi7") => {
            handle_wireless_radios_get(sysroot, &board)
        }
        ("POST", "/api/v2/wireless/radios") | ("POST", "/api/v2/wireless/radios/reload") => {
            handle_wireless_state_post("radios", req, &shared.tx_state_dir, &board, req_id)
        }
        ("GET", "/api/v2/wireless/ssids") => handle_wireless_ssids_get(sysroot, &board),
        ("POST", "/api/v2/wireless/ssids") => {
            handle_wireless_state_post("ssids", req, &shared.tx_state_dir, &board, req_id)
        }
        ("GET", "/api/v2/wireless/mesh") => handle_wireless_mesh_get(sysroot, &board),
        ("POST", "/api/v2/wireless/mesh") => {
            handle_wireless_state_post("mesh", req, &shared.tx_state_dir, &board, req_id)
        }
        ("GET", "/api/v2/wireless/roaming") | ("GET", "/api/v2/wireless/roam") => {
            handle_wireless_roaming_get(sysroot, &board)
        }
        ("POST", "/api/v2/wireless/roaming") => {
            handle_wireless_state_post("roaming", req, &shared.tx_state_dir, &board, req_id)
        }
        ("GET", "/api/v2/wireless/spectrum") => handle_wireless_spectrum(sysroot, &board),
        ("GET", "/api/v2/wireless/fttr") => handle_fttr_status(sysroot, &board),
        ("POST", "/api/v2/wireless/fttr/laser") => handle_fttr_laser_req(req, sysroot, &board, req_id),

        // --- M6 Security & VPN ---
        ("GET", "/api/v2/security/firewall") => {
            let (_, gen, _) = read_tx_health(&shared.tx_state_dir, &shared.tx_config_path);
            handle_security_firewall_get(sysroot, gen, &board)
        }
        ("POST", "/api/v2/security/firewall") => {
            handle_security_firewall_post(req, &shared.tx_state_dir, &board, req_id)
        }
        ("GET", "/api/v2/security/nat") => {
            handle_security_nat_get(sysroot, &shared.tx_state_dir, &board)
        }
        ("POST", "/api/v2/security/nat") => {
            handle_security_nat_post(req, &shared.tx_state_dir, &board, req_id)
        }
        ("GET", "/api/v2/security/rules") => {
            handle_security_rules_get(sysroot, &shared.tx_state_dir, &board)
        }
        ("POST", "/api/v2/security/rules") => {
            handle_security_rules_mut(req, &shared.tx_state_dir, &board, false, req_id)
        }
        ("DELETE", "/api/v2/security/rules") => {
            handle_security_rules_mut(req, &shared.tx_state_dir, &board, true, req_id)
        }
        ("GET", "/api/v2/security/ipsets") => handle_security_ipsets(sysroot, &board),
        ("GET", "/api/v2/security/nftables") => {
            let (_, gen, _) = read_tx_health(&shared.tx_state_dir, &shared.tx_config_path);
            handle_security_nftables(sysroot, gen, &board)
        }
        ("GET", "/api/v2/security/ipsec") | ("GET", "/api/v2/security/vpn") => {
            handle_security_ipsec_get(sysroot, &shared.tx_state_dir, &board)
        }
        ("POST", "/api/v2/security/ipsec") => {
            handle_security_ipsec_post(req, &shared.tx_state_dir, &board, req_id)
        }
        ("GET", "/api/v2/security/ipsec-gw") => {
            crate::ipsec_gw::handle_security_ipsec_gw_get(sysroot, &board)
        }
        ("POST", "/api/v2/security/ipsec-gw") => {
            crate::ipsec_gw::handle_security_ipsec_gw_post(req, sysroot, &board, req_id)
        }
        ("POST", "/api/v2/security/vpn/pd0-reclaim") => {
            handle_security_pd0_reclaim(&shared.tx_state_dir, &board, req_id)
        }
        ("GET", "/api/v2/security/wireguard") => {
            crate::wireguard::handle_security_wireguard_get(sysroot, &board)
        }
        ("POST", "/api/v2/security/wireguard") => {
            crate::wireguard::handle_security_wireguard_post(req, sysroot, &board, req_id)
        }
        ("GET", "/api/v2/security/ddnsto") => {
            crate::ddnsto::handle_security_ddnsto_get(sysroot, &board)
        }
        ("POST", "/api/v2/security/ddnsto") => {
            crate::ddnsto::handle_security_ddnsto_post(req, sysroot, &board, req_id)
        }
        ("GET", "/api/v2/security/ddnsto/logs") => {
            crate::ddnsto::handle_security_ddnsto_logs(sysroot, &board)
        }
        ("GET", "/api/v2/security/access") | ("GET", "/api/v2/security/ssh") => {
            handle_security_access_get(sysroot, &shared.auth, &board)
        }
        ("POST", "/api/v2/security/access") | ("POST", "/api/v2/security/ssh") => {
            handle_security_access_post(req, sysroot, &board, req_id)
        }
        ("GET", "/api/v2/security/sessions") => handle_security_sessions_get(
            &shared.auth,
            now_sec,
            session_opt.as_ref().map(|s| s.session_id.as_str()),
            &board,
        ),
        ("GET", "/api/v2/security/upnp") | ("GET", "/api/v2/services/upnp") => {
            handle_upnp_get(sysroot, &shared.tx_state_dir, &board)
        }
        ("POST", "/api/v2/services/upnp") => {
            handle_upnp_post(req, &shared.tx_state_dir, &board, req_id)
        }

        // --- M7 Services & Storage ---
        ("GET", "/api/v2/services/lan") => handle_services_lan(sysroot, &board),
        ("GET", "/api/v2/services/dhcp") => {
            handle_services_dhcp_get(sysroot, &shared.tx_state_dir, &board)
        }
        ("POST", "/api/v2/services/dhcp") => {
            handle_services_dhcp_post(req, &shared.tx_state_dir, &board, req_id)
        }
        ("GET", "/api/v2/services/dns") => {
            handle_services_dns_get(sysroot, &shared.tx_state_dir, &board)
        }
        ("POST", "/api/v2/services/dns") => {
            handle_services_dns_post(req, &shared.tx_state_dir, &board, req_id)
        }
        ("GET", "/api/v2/services/routes") => {
            handle_services_routes_get(sysroot, &shared.tx_state_dir, &board)
        }
        ("POST", "/api/v2/services/routes") => {
            handle_services_routes_post(req, &shared.tx_state_dir, &board, req_id)
        }
        ("GET", "/api/v2/services/devices") | ("GET", "/api/v2/services/netports") => {
            handle_services_netports(sysroot, &board)
        }
        ("GET", "/api/v2/services/ddns") | ("GET", "/api/v2/services/apps") => {
            handle_services_ddns_get(sysroot, &board)
        }
        ("POST", "/api/v2/services/ddns") => {
            handle_services_ddns_post(req, &shared.tx_state_dir, &board, req_id)
        }
        ("GET", "/api/v2/services/storage")
        | ("GET", "/api/v2/storage/disks")
        | ("GET", "/api/v2/storage/mounts")
        | ("GET", "/api/v2/storage/cifs")
        | ("GET", "/api/v2/storage/smart")
        | ("GET", "/api/v2/storage/raid") => {
            crate::storage_ksmbd::handle_services_storage_get(sysroot, &board)
        }
        ("POST", "/api/v2/services/storage") | ("POST", "/api/v2/storage/tasks") => {
            crate::storage_ksmbd::handle_services_storage_post(req, sysroot, &board, req_id)
        }
        ("GET", "/api/v2/services/filetransfer") => {
            crate::storage_ksmbd::handle_services_filetransfer_get(req, sysroot, &board, req_id)
        }
        ("POST", "/api/v2/services/filetransfer") => {
            crate::storage_ksmbd::handle_services_filetransfer_post(req, sysroot, &board, req_id)
        }
        ("GET", "/api/v2/services/tools") | ("GET", "/api/v2/services/ttyd") => {
            handle_services_tools_get(sysroot, &shared.tx_state_dir, &board)
        }
        ("POST", "/api/v2/services/tools")
        | ("POST", "/api/v2/services/tools/run")
        | ("POST", "/api/v2/services/wol") => {
            handle_services_tools_run(req, &shared.tx_state_dir, &board, req_id)
        }
        ("GET", "/api/v2/services/files") => handle_services_files(sysroot, &board),

        // --- M8 Ferro Lab (Statistical Non-AI Experiments & HW Diagnostics) ---
        ("GET", "/api/v2/lab/ab")
        | ("GET", "/api/v2/lab/experiments")
        | ("GET", "/api/v2/lab/probe")
        | ("GET", "/api/v2/lab/verdicts") => handle_lab_ab_get(&shared.tx_state_dir, &board),
        ("POST", "/api/v2/lab/ab") | ("POST", "/api/v2/lab/probe/report") => {
            handle_lab_ab_post(req, &shared.tx_state_dir, &board, req_id)
        }
        ("GET", "/api/v2/lab/hwdiag") => {
            handle_lab_hwdiag(sysroot, &shared.hw_slots, &shared.snapshots, &board)
        }

        // --- M9 System Maintenance & Single-UBI OTA (`zte-ota`) ---
        ("GET", "/api/v2/system/setup/audit") => handle_setup_audit(sysroot, &board),
        ("POST", "/api/v2/system/setup/optimize") => {
            handle_setup_optimize(req, sysroot, &shared.tx_state_dir, &board, req_id)
        }
        ("GET", "/api/v2/system/general")
        | ("GET", "/api/v2/system/setup")
        | ("GET", "/api/v2/system/resources")
        | ("GET", "/api/v2/system/maintenance") => handle_system_general_get(sysroot, &board),
        ("POST", "/api/v2/system/general") => {
            handle_system_general_post(req, &shared.tx_state_dir, &board, req_id)
        }
        ("GET", "/api/v2/system/services") => handle_system_services_get(sysroot, &board),
        ("POST", "/api/v2/system/services") => {
            handle_system_general_post(req, &shared.tx_state_dir, &board, req_id)
        }
        ("GET", "/api/v2/system/cron") => handle_system_cron_get(sysroot, &board),
        ("POST", "/api/v2/system/cron") => {
            handle_system_cron_post(req, sysroot, &board, req_id)
        }
        ("GET", "/api/v2/system/processes") => handle_system_processes(sysroot, &board),
        ("POST", "/api/v2/system/processes") => {
            handle_services_tools_run(req, &shared.tx_state_dir, &board, req_id)
        }
        ("GET", "/api/v2/system/logs") => handle_system_logs(sysroot, false, &board),
        ("POST", "/api/v2/system/logs") => {
            handle_services_tools_run(req, &shared.tx_state_dir, &board, req_id)
        }
        ("GET", "/api/v2/system/dmesg") => handle_system_logs(sysroot, true, &board),
        ("GET", "/api/v2/system/packages")
        | ("GET", "/api/v2/system/repos")
        | ("GET", "/api/v2/system/compat")
        | ("GET", "/api/v2/system/extensions") => {
            crate::pkg_mgr::handle_system_packages_get(sysroot, &board)
        }
        ("POST", "/api/v2/system/packages") | ("POST", "/api/v2/system/extensions") => {
            crate::pkg_mgr::handle_system_packages_post(req, sysroot, &board, req_id)
        }
        ("POST", "/api/v2/system/reboot") => {
            handle_system_power_action("reboot", req, &board, req_id)
        }
        ("POST", "/api/v2/system/factory-reset") => {
            handle_system_power_action("factory-reset", req, &board, req_id)
        }
        ("GET", "/api/v2/system/ota") | ("GET", "/api/v2/ota/status") => {
            handle_ota_status_req(req, sysroot, &board)
        }
        ("POST", "/api/v2/system/ota/apply") => handle_ota_apply_guard(req, sysroot, &board, req_id),
        ("POST", "/api/v2/system/ota/upload") => handle_system_ota_upload(req, &board, req_id),
        ("DELETE", "/api/v2/system/ota/upload") => handle_system_ota_upload_clear(req_id),
        ("POST", "/api/v2/system/ota/flash") => handle_system_ota_flash(req, &board, req_id),

        _ => HttpResponse::error_json(404, "NOT_FOUND", "endpoint not registered", req_id),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{BufRead, BufReader};

    #[test]
    fn sse_dedup_hash_ignores_volatile_timestamps_and_detects_real_changes() {
        let a = r#"{"board_id":"g100s-17n3","mono_ms":1000,"age_ms":0,"shared_cache_hits":1,"home":{"ts_ms":1000,"rpc_us":420,"wan":{"rx_bps":50000}}}"#;
        let b = r#"{"board_id":"g100s-17n3","mono_ms":4000,"age_ms":3000,"shared_cache_hits":9,"home":{"ts_ms":4000,"rpc_us":510,"wan":{"rx_bps":50000}}}"#;
        let c = r#"{"board_id":"g100s-17n3","mono_ms":4000,"age_ms":3000,"shared_cache_hits":9,"home":{"ts_ms":4000,"rpc_us":510,"wan":{"rx_bps":88000}}}"#;
        assert_eq!(
            hash_json_ignoring_volatile_ts(a),
            hash_json_ignoring_volatile_ts(b)
        );
        assert_ne!(
            hash_json_ignoring_volatile_ts(b),
            hash_json_ignoring_volatile_ts(c)
        );
    }

    #[test]
    fn sse_zero_viewers_never_samples_overview_and_connect_delivers_bootstrap_deltas() {
        let dir = PathBuf::from(format!("/tmp/fa4_sse_push_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let sys = dir.join("sys");
        fs::create_dir_all(sys.join("proc/device-tree")).unwrap();
        fs::create_dir_all(sys.join("proc/net")).unwrap();
        fs::create_dir_all(sys.join("proc/sys/kernel/random")).unwrap();
        fs::create_dir_all(sys.join("tmp")).unwrap();
        fs::write(sys.join("proc/device-tree/compatible"), b"zte,g100s-17n3\0").unwrap();
        fs::write(sys.join("proc/sys/kernel/random/boot_id"), "boot-sse-test\n").unwrap();
        fs::write(
            sys.join("proc/meminfo"),
            "MemTotal:        405504 kB\nMemAvailable:    256000 kB\n",
        )
        .unwrap();
        fs::write(
            sys.join("tmp/dhcp.leases"),
            "1735000000 02:aa:bb:cc:dd:ee 192.168.10.22 iphone *\n",
        )
        .unwrap();
        fs::write(
            sys.join("proc/net/arp"),
            "IP address HW type Flags HW address Mask Device\n192.168.10.22 0x1 0x2 02:aa:bb:cc:dd:ee * br-lan\n",
        )
        .unwrap();

        let sock = dir.join("apid.sock");
        let cfg = ApidConfig {
            socket_path: sock.clone(),
            sysroot: Some(sys.clone()),
            auth: AuthConfig::for_test_only("root", "SsePushPass!"),
            blackbox_interval_ms: 30,
            sse_heartbeat_ms: 500,
            ..ApidConfig::default()
        };
        let handle = ApidServer::start(cfg).expect("start server");

        // 1. With 0 SSE viewers, multiple background ticks MUST NOT trigger overview snapshot sampling!
        thread::sleep(Duration::from_millis(120));
        assert_eq!(handle.active_sse_clients(), 0);
        assert_eq!(
            handle.snapshot_sample_count(),
            0,
            "0-viewer unattended loop must never sample overview/clients"
        );

        // 2. Login and connect 1 SSE viewer -> immediately receives overview.delta & clients.delta!
        let login_body = "{\"username\":\"root\",\"password\":\"SsePushPass!\"}";
        let login_req = format!(
            "POST /api/v2/auth/login HTTP/1.1\r\nHost: 192.168.10.1\r\nOrigin: https://192.168.10.1\r\nX-Forwarded-Proto: https\r\nContent-Length: {}\r\n\r\n{}",
            login_body.len(),
            login_body
        );
        let mut ls = UnixStream::connect(&sock).unwrap();
        ls.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
        ls.write_all(login_req.as_bytes()).unwrap();
        let mut lresp = String::new();
        std::io::Read::read_to_string(&mut ls, &mut lresp).unwrap();
        let cookie = lresp
            .lines()
            .find(|l| l.to_ascii_lowercase().starts_with("set-cookie:"))
            .unwrap()
            .split_once(':')
            .unwrap()
            .1
            .trim()
            .split(';')
            .next()
            .unwrap()
            .trim()
            .to_string();

        let mut s = UnixStream::connect(&sock).unwrap();
        s.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
        let req = format!(
            "GET /api/v2/stream HTTP/1.1\r\nHost: 192.168.10.1\r\nAccept: text/event-stream\r\nCookie: {cookie}\r\n\r\n"
        );
        s.write_all(req.as_bytes()).unwrap();
        s.flush().unwrap();

        let mut reader = BufReader::new(s);
        let mut current_event = String::new();
        let mut saw_overview = false;
        let mut saw_clients = false;
        let mut line = String::new();
        for _ in 0..40 {
            line.clear();
            if reader.read_line(&mut line).unwrap_or(0) == 0 {
                break;
            }
            let t = line.trim();
            if let Some(ev) = t.strip_prefix("event: ") {
                current_event = ev.to_string();
            } else if let Some(data) = t.strip_prefix("data: ") {
                if current_event == "overview.delta" && data.contains("\"board_id\":\"g100s-17n3\"")
                {
                    saw_overview = true;
                } else if current_event == "clients.delta"
                    && data.contains("\"02:aa:bb:cc:dd:ee\"")
                    && data.contains("\"counts\":{")
                {
                    saw_clients = true;
                }
            }
            if saw_overview && saw_clients {
                break;
            }
        }
        assert!(saw_overview, "SSE must push immediate overview.delta");
        assert!(saw_clients, "SSE must push immediate clients.delta");
        assert_eq!(handle.snapshot_sample_count(), 1);

        handle.stop();
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn empty_password_onboarding_and_wan_redial_diallog_routes_over_uds() {
        let dir = PathBuf::from(format!("/tmp/fa4_onboard_uds_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let sys = dir.join("sys");
        fs::create_dir_all(sys.join("proc/device-tree")).unwrap();
        fs::create_dir_all(sys.join("proc/sys/kernel/random")).unwrap();
        fs::create_dir_all(sys.join("var/log")).unwrap();
        fs::create_dir_all(sys.join("etc/config")).unwrap();
        fs::write(sys.join("proc/device-tree/compatible"), b"zte,g100s-17n3\0").unwrap();
        fs::write(sys.join("proc/sys/kernel/random/boot_id"), "boot-onboard\n").unwrap();
        fs::write(
            sys.join("var/log/messages"),
            "Dec 20 12:00:01 r pppd[9]: LCP up password=HiddenPass!\n",
        )
        .unwrap();
        let shadow_path = dir.join("shadow");
        fs::write(&shadow_path, "root::19000:0:99999:7:::\n").unwrap();

        let sock = dir.join("apid.sock");
        let cfg = ApidConfig {
            socket_path: sock.clone(),
            sysroot: Some(sys.clone()),
            auth: AuthConfig::from_shadow("root", shadow_path.clone()),
            blackbox_interval_ms: 100,
            ..ApidConfig::default()
        };
        let handle = ApidServer::start(cfg).expect("start server");

        let send = |raw_req: &str| -> String {
            let mut s = UnixStream::connect(&sock).unwrap();
            s.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
            s.write_all(raw_req.as_bytes()).unwrap();
            let mut resp = String::new();
            std::io::Read::read_to_string(&mut s, &mut resp).unwrap();
            resp
        };

        // 1. Unauthenticated /api/v2/auth/status & /api/v2/auth/session report password_empty: true
        for ep in ["/api/v2/auth/status", "/api/v2/auth/session"] {
            let r = send(&format!("GET {ep} HTTP/1.1\r\nHost: 192.168.10.1\r\n\r\n"));
            assert!(r.starts_with("HTTP/1.1 200 OK"), "{r}");
            assert!(r.contains(r#""password_empty":true"#), "{r}");
            assert!(r.contains(r#""authenticated":false"#), "{r}");
            assert!(r.contains(r#""username":"root""#), "{r}");
        }

        // 2. Non-empty wrong password rejected even when shadow hash is empty
        let bad_body = r#"{"username":"root","password":"wrong"}"#;
        let bad_login = send(&format!(
            "POST /api/v2/auth/login HTTP/1.1\r\nHost: 192.168.10.1\r\nOrigin: https://192.168.10.1\r\nX-Forwarded-Proto: https\r\nContent-Length: {}\r\n\r\n{}",
            bad_body.len(),
            bad_body
        ));
        assert!(bad_login.starts_with("HTTP/1.1 401"), "{bad_login}");

        // 3. Empty password login succeeds and returns password_empty: true + cookie + csrf
        let ok_body = r#"{"username":"root","password":""}"#;
        let ok_login = send(&format!(
            "POST /api/v2/auth/login HTTP/1.1\r\nHost: 192.168.10.1\r\nOrigin: https://192.168.10.1\r\nX-Forwarded-Proto: https\r\nContent-Length: {}\r\n\r\n{}",
            ok_body.len(),
            ok_body
        ));
        assert!(ok_login.starts_with("HTTP/1.1 200 OK"), "{ok_login}");
        assert!(ok_login.contains(r#""password_empty":true"#), "{ok_login}");
        let cookie = ok_login
            .lines()
            .find(|l| l.to_ascii_lowercase().starts_with("set-cookie:"))
            .unwrap()
            .split_once(':')
            .unwrap()
            .1
            .trim()
            .split(';')
            .next()
            .unwrap()
            .trim()
            .to_string();
        let csrf = extract_json_string(&ok_login, "csrf_token").unwrap();

        // 4. POST /api/v2/auth/password without CSRF rejected (403)
        let pw_body = r#"{"new_password":"FerroAdmin2026!","current_password":""}"#;
        let no_csrf = send(&format!(
            "POST /api/v2/auth/password HTTP/1.1\r\nHost: 192.168.10.1\r\nOrigin: https://192.168.10.1\r\nX-Forwarded-Proto: https\r\nCookie: {cookie}\r\nContent-Length: {}\r\n\r\n{}",
            pw_body.len(),
            pw_body
        ));
        assert!(no_csrf.starts_with("HTTP/1.1 403"), "{no_csrf}");

        // 5. POST /api/v2/auth/password with CSRF succeeds, sets shadow hash, keeps session alive, never echoes password
        let set_pw = send(&format!(
            "POST /api/v2/auth/password HTTP/1.1\r\nHost: 192.168.10.1\r\nOrigin: https://192.168.10.1\r\nX-Forwarded-Proto: https\r\nCookie: {cookie}\r\nX-Ferro-CSRF: {csrf}\r\nContent-Length: {}\r\n\r\n{}",
            pw_body.len(),
            pw_body
        ));
        assert!(set_pw.starts_with("HTTP/1.1 200 OK"), "{set_pw}");
        assert!(set_pw.contains(r#""ok":true"#), "{set_pw}");
        assert!(set_pw.contains(r#""password_empty":false"#), "{set_pw}");
        assert!(!set_pw.contains("FerroAdmin2026!"), "plaintext password echoed!");

        // 6. Existing session still works for /api/v2/wan/dial-log & /api/v2/wan/multiwan/redial
        let dl = send(&format!(
            "GET /api/v2/wan/dial-log HTTP/1.1\r\nHost: 192.168.10.1\r\nCookie: {cookie}\r\n\r\n"
        ));
        assert!(dl.starts_with("HTTP/1.1 200 OK"), "{dl}");
        assert!(dl.contains("[REDACTED]"), "{dl}");
        assert!(!dl.contains("HiddenPass!"));

        let rd_body = r#"{"logical_wan":"wan"}"#;
        let rd = send(&format!(
            "POST /api/v2/wan/multiwan/redial HTTP/1.1\r\nHost: 192.168.10.1\r\nOrigin: https://192.168.10.1\r\nX-Forwarded-Proto: https\r\nCookie: {cookie}\r\nX-Ferro-CSRF: {csrf}\r\nContent-Length: {}\r\n\r\n{}",
            rd_body.len(),
            rd_body
        ));
        assert!(rd.starts_with("HTTP/1.1 200 OK"), "{rd}");
        assert!(rd.contains(r#""redial_ok":true"#), "{rd}");

        let wm = send(&format!(
            "GET /api/v2/wan/mode HTTP/1.1\r\nHost: 192.168.10.1\r\nCookie: {cookie}\r\n\r\n"
        ));
        assert!(wm.starts_with("HTTP/1.1 200 OK"), "{wm}");
        assert!(wm.contains(r#""mode":"router""#), "{wm}");

        let dd = send(&format!(
            "GET /api/v2/security/ddnsto HTTP/1.1\r\nHost: 192.168.10.1\r\nCookie: {cookie}\r\n\r\n"
        ));
        assert!(dd.starts_with("HTTP/1.1 200 OK"), "{dd}");
        assert!(dd.contains(r#""installed":false"#), "{dd}");

        let igw = send(&format!(
            "GET /api/v2/security/ipsec-gw HTTP/1.1\r\nHost: 192.168.10.1\r\nCookie: {cookie}\r\n\r\n"
        ));
        assert!(igw.starts_with("HTTP/1.1 200 OK"), "{igw}");
        assert!(igw.contains(r#""installed":false"#), "{igw}");

        for ep in [
            "/api/v2/services/storage",
            "/api/v2/services/filetransfer",
            "/api/v2/system/packages",
            "/api/v2/system/extensions",
            "/api/v2/security/wireguard",
        ] {
            let r = send(&format!(
                "GET {ep} HTTP/1.1\r\nHost: 192.168.10.1\r\nCookie: {cookie}\r\n\r\n"
            ));
            assert!(r.starts_with("HTTP/1.1 200 OK"), "{ep}: {r}");
        }

        // 7. Old empty password login is now rejected; new password succeeds; subsequent password change requires current_password
        let empty_again = send(&format!(
            "POST /api/v2/auth/login HTTP/1.1\r\nHost: 192.168.10.1\r\nOrigin: https://192.168.10.1\r\nX-Forwarded-Proto: https\r\nContent-Length: {}\r\n\r\n{}",
            ok_body.len(),
            ok_body
        ));
        assert!(empty_again.starts_with("HTTP/1.1 401"), "{empty_again}");

        let wrong_cur = r#"{"new_password":"NextPass2027!","current_password":"bad"}"#;
        let ch_bad = send(&format!(
            "POST /api/v2/auth/password HTTP/1.1\r\nHost: 192.168.10.1\r\nOrigin: https://192.168.10.1\r\nX-Forwarded-Proto: https\r\nCookie: {cookie}\r\nX-Ferro-CSRF: {csrf}\r\nContent-Length: {}\r\n\r\n{}",
            wrong_cur.len(),
            wrong_cur
        ));
        assert!(ch_bad.starts_with("HTTP/1.1 403"), "{ch_bad}");

        let new_login_body = r#"{"username":"root","password":"FerroAdmin2026!"}"#;
        let new_login = send(&format!(
            "POST /api/v2/auth/login HTTP/1.1\r\nHost: 192.168.10.1\r\nOrigin: https://192.168.10.1\r\nX-Forwarded-Proto: https\r\nContent-Length: {}\r\n\r\n{}",
            new_login_body.len(),
            new_login_body
        ));
        assert!(new_login.starts_with("HTTP/1.1 200 OK"), "{new_login}");
        assert!(new_login.contains(r#""password_empty":false"#), "{new_login}");

        handle.stop();
        let _ = fs::remove_dir_all(&dir);
    }
}
