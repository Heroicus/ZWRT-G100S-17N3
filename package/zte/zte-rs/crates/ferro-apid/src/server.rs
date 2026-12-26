// SPDX-License-Identifier: GPL-2.0-only
//! Concurrent HTTP/1.1 server over UDS and optional dual-stack TCP (`[::]:80`),
//! zero-recompression `/www/ferro/` static file hosting, event-driven zero-busy-wait
//! accept loops, Condvar-paced 1 Hz RAM-only blackbox recorder, WHATWG SSE stream
//! broadcaster, atomic `/run/ferro/control-plane.ready` anti-brick marker, and full
//! deterministic `/api/...` REST router (with transparent `/api/v2/...` compatibility).

use std::ffi::OsString;
use std::fs;
use std::io::{self, Read, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, TcpListener, TcpStream};
use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
use std::os::unix::io::AsRawFd;
#[cfg(target_os = "linux")]
use std::os::unix::io::FromRawFd;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, UNIX_EPOCH};

use zte_sqm_ctl::hw_slots::HwRateSlotManager;
use zte_sys::json::JsonWriter;
use zte_sys::libc_ffi::{
    monotonic_ms, poll, pollfd, realtime_sec, umask, EINTR, POLLERR, POLLHUP, POLLIN,
};
use zwrt_flight::{sample_unattended_o1, BlackboxEngine, UnattendedPaths};

use crate::auth::{
    has_forbidden_query_token, validate_same_origin_with_proxy, AuthConfig, AuthEngine, AuthError,
    CSRF_HEADER_NAME,
};
use crate::backend::{
    handle_fttr_laser_req, handle_fttr_mib_get, handle_fttr_onu_action, handle_fttr_status,
    handle_ota_apply_guard, handle_ota_status_req, handle_policy_metadata,
    handle_traffic_limits_delete, handle_traffic_limits_get, handle_traffic_limits_set,
    handle_tx_confirm, handle_tx_rollback, handle_tx_status, handle_wan_flush,
    handle_wan_multiwan, handle_wan_multiwan_redial, init_hw_slot_manager,
    publish_tx_state_event_full, read_tx_health,
};
use crate::domains_net::{
    build_clients_list_json, handle_client_action, handle_client_detail, handle_client_woe,
    handle_clients_groups, handle_clients_groups_post, handle_clients_list, handle_clients_policy,
    handle_overview_connections, handle_traffic_apps_get, handle_traffic_apps_override,
    handle_traffic_lowlat, handle_traffic_qos_get, handle_traffic_qos_set,
    handle_traffic_routing_set, handle_wan_dial_log, handle_wan_interfaces_get,
    handle_wan_iptv_get, handle_wan_iptv_set, handle_wan_ipv6,
    handle_wan_pon_get, handle_wan_pon_set_with_sysroot, handle_wan_tunnels, handle_wireless_mesh_get,
    handle_wireless_radios_get, handle_wireless_roaming_get, handle_wireless_spectrum,
    handle_wireless_ssids_get, handle_wireless_state_post_with_sysroot, has_pon_hardware_node,
};
use crate::domains_ops::{
    handle_flight_events, handle_lab_ab_get, handle_lab_ab_post,
    handle_lab_experiment_abort, handle_lab_hwdiag, handle_security_access_get,
    handle_security_access_post, handle_security_firewall_get, handle_security_firewall_post,
    handle_security_ipsec_get, handle_security_ipsec_post, handle_security_ipsets,
    handle_security_nat_get, handle_security_nat_post, handle_security_nftables,
    handle_security_pd0_reclaim, handle_security_rules_get, handle_security_rules_mut,
    handle_security_session_revoke, handle_security_sessions_get, handle_services_ddns_get,
    handle_services_ddns_post, handle_services_dhcp_get, handle_services_dhcp_post,
    handle_services_dns_get, handle_services_dns_post, handle_services_files, handle_services_lan,
    handle_services_netports, handle_services_routes_get, handle_services_routes_post,
    handle_services_tools_get, handle_services_tools_run, handle_system_backup_status,
    handle_system_cron_get, handle_system_cron_post, handle_system_general_get,
    handle_system_general_post, handle_system_logs, handle_system_ota_flash,
    handle_system_ota_upload, handle_system_ota_upload_clear, handle_system_power_action,
    handle_system_processes, handle_system_service_action, handle_system_services_get,
    handle_task_cancel, handle_task_get, handle_tx_ledger, handle_upnp_get, handle_upnp_post,
};
use crate::http::{
    extract_json_bool, extract_json_string, extract_json_u64, next_request_id, normalize_api_path,
    read_http_request, HttpRequest, HttpResponse, ReadHttpError,
};
use crate::infra::sys::write_file_atomic;
use crate::receipt::EvidenceLevel;
use crate::setup_wizard::{handle_setup_audit, handle_setup_optimize};
use crate::snapshot::{
    resolve_in_sysroot, BoardCapabilities, SharedSnapshotCache, DEFAULT_CONNTRACK_SCAN_CAP,
    DEFAULT_SNAPSHOT_TTL_MS,
};
use crate::sse::{
    format_sse_frame, format_topics_list, parse_topics_csv, parse_topics_json, SseBus,
    SseCloseReason, SseRecv, TopicMask, DEFAULT_CLIENT_QUEUE_CAP, DEFAULT_MAX_SSE_CLIENTS,
    DEFAULT_SSE_RETRY_MS, SSE_HEARTBEAT_WIRE, TOPIC_ACCESS, TOPIC_APPS, TOPIC_APP_STORE,
    TOPIC_CLIENTS, TOPIC_CLIENTS_POLICY, TOPIC_CONNECTIONS, TOPIC_DDNS, TOPIC_DEFAULT_LEGACY,
    TOPIC_DHCP, TOPIC_DMESG, TOPIC_DNS, TOPIC_FIREWALL, TOPIC_FTTR, TOPIC_HISTORY, TOPIC_HWDIAG,
    TOPIC_INTERFACES, TOPIC_IPTV, TOPIC_LAN, TOPIC_LOGS, TOPIC_MESH, TOPIC_MULTIWAN, TOPIC_NAT,
    TOPIC_OVERVIEW, TOPIC_PON, TOPIC_PORTAL, TOPIC_PPPOE, TOPIC_PROCESSES, TOPIC_PROXY, TOPIC_QOS,
    TOPIC_RADIOS, TOPIC_ROAMING, TOPIC_STORAGE, TOPIC_SYS_BACKUP, TOPIC_SYS_GENERAL,
    TOPIC_SYS_SERVICES, TOPIC_TOOLS, TOPIC_UPNP, TOPIC_VPN, TOPIC_WIREGUARD,
};

pub const DEFAULT_UNIX_SOCK_PATH: &str = "/run/ferro/apid.sock";
pub const DEFAULT_READY_MARKER_PATH: &str = "/run/ferro/control-plane.ready";
pub const DEFAULT_STATE_DIR: &str = "/run/zwrt/tx";
pub const DEFAULT_WWW_ROOT: &str = "/www";
const MAX_CONCURRENT_CONNS: usize = 32;
const WORKER_STACK_BYTES: usize = 128 * 1024;
const SHORT_TASK_STACK_BYTES: usize = 64 * 1024;
const OVERVIEW_SSE_INTERVAL_MS: u64 = 3_000;
const CLIENTS_SSE_INTERVAL_MS: u64 = 4_000;
const MAX_STATIC_FILE_BYTES: u64 = 16 * 1024 * 1024;

/// Build the canonical `/api/overview` JSON payload shared identically by REST
/// (`GET /api/overview`, `GET /api/xray`) and SSE (`event: overview.delta`).
/// All live hardware collectors invoked when `sysroot.is_none()` are 100% zero-fork in-process.
fn build_overview_payload_json(
    shared: &SharedState,
    sysroot: Option<&Path>,
    now_ms: u64,
) -> String {
    let (_, config_gen, _) = read_tx_health(sysroot);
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
            let (live_apps_json, live_apps_warming) =
                crate::live_hw::export_live_apps_json(sysroot, now_ms);
            extras.push_str(",\"live_apps\":");
            extras.push_str(&live_apps_json);
            extras.push_str(",\"live_apps_warming\":");
            extras.push_str(if live_apps_warming { "true" } else { "false" });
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
        "\"ts_sec\":",
        "\"ts\":",
        "\"uptime_sec\":",
        "\"uptime\":",
        "\"age_ms\":",
        "\"shared_cache_hits\":",
        "\"rpc_us\":",
        "\"sampled_mono_ms\":",
        "\"sampled_at_ms\":",
        "\"sample_seq\":",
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
                while i < bytes.len() && bytes[i].is_ascii_whitespace() {
                    i += 1;
                }
                if i < bytes.len() && bytes[i] == b'"' {
                    i += 1;
                    while i < bytes.len() {
                        if bytes[i] == b'\\' && i + 1 < bytes.len() {
                            i += 2;
                            continue;
                        }
                        if bytes[i] == b'"' {
                            i += 1;
                            break;
                        }
                        i += 1;
                    }
                } else {
                    while i < bytes.len()
                        && (bytes[i].is_ascii_digit()
                            || bytes[i] == b'.'
                            || bytes[i] == b'-'
                            || bytes[i].is_ascii_whitespace())
                    {
                        i += 1;
                    }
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
    pub listen_http: Option<String>,
    pub www_root: PathBuf,
    pub ready_marker_path: Option<PathBuf>,
    pub sysroot: Option<PathBuf>,
    pub tx_state_dir: Option<PathBuf>,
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
            resolve_in_sysroot(self.sysroot.as_deref(), DEFAULT_STATE_DIR)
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
            listen_http: None,
            www_root: PathBuf::from(DEFAULT_WWW_ROOT),
            ready_marker_path: None,
            sysroot: None,
            tx_state_dir: None,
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

/// Build the canonical healthz JSON payload shared by `GET /api/healthz` AND
/// `/run/ferro/control-plane.ready` so `zte_ota::probe_ferro_apid_uds` and
/// `zte_ota::probe_local_control_plane_marker` evaluate identical authoritative facts.
fn build_healthz_payload(
    sysroot: Option<&Path>,
    boot_id: &str,
    active_sse_clients: usize,
    blackbox_frames: usize,
    now_ms: u64,
) -> String {
    let board = BoardCapabilities::detect(sysroot);
    let (head_valid, config_gen, tx_phase) = read_tx_health(sysroot);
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
/// so `/api/blackbox/frames`, `/api/flight/timeline`, and `/api/blackbox/export?format=json`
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
    auth: AuthEngine,
    sse: Arc<SseBus>,
    snapshots: SharedSnapshotCache,
    blackbox: Mutex<BlackboxEngine>,
    hw_slots: Mutex<HwRateSlotManager>,
    stop: AtomicBool,
    stop_signal: (Mutex<bool>, Condvar),
    active_conns: AtomicUsize,
    dev_id_running: AtomicBool,
}

/// Running handle for a bound `ApidServer`.
pub struct ApidHandle {
    socket_path: PathBuf,
    socket_identity: Option<(u64, u64)>,
    tcp_local_addr: Option<SocketAddr>,
    ready_marker_path: PathBuf,
    ready_marker_identity: Option<(u64, u64)>,
    shared: Arc<SharedState>,
    accept_thread: Option<JoinHandle<()>>,
    sampler_thread: Option<JoinHandle<()>>,
    sse_pub_thread: Option<JoinHandle<()>>,
    mwan_watcher_thread: Option<JoinHandle<()>>,
}

fn path_dev_ino(path: &Path) -> Option<(u64, u64)> {
    use std::os::unix::fs::MetadataExt;
    fs::symlink_metadata(path).ok().map(|m| (m.dev(), m.ino()))
}

fn remove_file_if_same_inode(path: &Path, expected: Option<(u64, u64)>) -> bool {
    let Some(want) = expected else {
        return false;
    };
    if path_dev_ino(path) == Some(want) {
        fs::remove_file(path).is_ok()
    } else {
        false
    }
}

impl ApidHandle {
    pub fn socket_path(&self) -> &Path {
        &self.socket_path
    }

    pub fn tcp_local_addr(&self) -> Option<SocketAddr> {
        self.tcp_local_addr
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
        // Remove readiness marker ONLY if it still has our recorded `(st_dev, st_ino)` so a
        // concurrently started replacement `ferro-apid` during `procd` `stop; start;` keeps
        // its live readiness marker intact.
        remove_file_if_same_inode(&self.ready_marker_path, self.ready_marker_identity);
        // Wake event-driven Multi-WAN RTNETLINK/prober watcher immediately
        crate::mwan_isp::wake_mwan_watcher();
        // Wake Condvar-paced 1 Hz blackbox loop immediately (zero polling delay)
        {
            let (lock, cvar) = &self.shared.stop_signal;
            let mut stopped = lock.lock().unwrap();
            *stopped = true;
            cvar.notify_all();
        }
        self.shared.sse.shutdown_all();
        // Wake blocking UnixListener::accept() ONLY when the on-disk socket is still ours;
        // if a replacement daemon already replaced the socket path, avoid connecting to it
        // or hanging on join.
        let socket_still_ours = self.socket_identity.is_some()
            && path_dev_ino(&self.socket_path) == self.socket_identity;
        if socket_still_ours {
            let _ = UnixStream::connect(&self.socket_path);
        }
        // Wake blocking TcpListener::accept() immediately via loopback connect
        if let Some(addr) = self.tcp_local_addr {
            let wake_addr = match addr.ip() {
                IpAddr::V4(ip) if ip.is_unspecified() => {
                    SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), addr.port())
                }
                IpAddr::V6(ip) if ip.is_unspecified() => {
                    SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), addr.port())
                }
                _ => addr,
            };
            if TcpStream::connect_timeout(&wake_addr, Duration::from_millis(200)).is_err()
                && matches!(addr.ip(), IpAddr::V6(ip) if ip.is_unspecified())
            {
                let v4_wake = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), addr.port());
                let _ = TcpStream::connect_timeout(&v4_wake, Duration::from_millis(200));
            }
        }
        if let Some(h) = self.accept_thread.take() {
            if socket_still_ours || self.tcp_local_addr.is_some() {
                let _ = h.join();
            }
        }
        if let Some(h) = self.sampler_thread.take() {
            let _ = h.join();
        }
        if let Some(h) = self.sse_pub_thread.take() {
            let _ = h.join();
        }
        if let Some(h) = self.mwan_watcher_thread.take() {
            let _ = h.join();
        }
        crate::traffic_stats::flush_on_shutdown(self.shared.snapshots.sysroot());
        // Remove UDS socket ONLY if `(st_dev, st_ino)` still matches our bound socket so
        // an exiting old daemon NEVER unlinks a replacement `ferro-apid`'s live `/run/ferro/apid.sock`.
        remove_file_if_same_inode(&self.socket_path, self.socket_identity);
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
        let socket_identity = path_dev_ino(&cfg.socket_path);
        // Non-blocking listener multiplexed via single `poll([uds_fd, tcp_fd], -1)` thread
        // (0.00 Hz idle CPU wakeups; accepted client sockets are immediately restored to blocking!).
        listener.set_nonblocking(true)?;

        // Bind optional native HTTP TCP listener (dual-stack `[::]:80` with IPv4 fallback)
        // before spawning worker threads so bind errors clean up cleanly without orphaned threads.
        let tcp_bound = match cfg.listen_http.as_deref() {
            Some(addr) => match bind_http_listener(addr) {
                Ok(tl) => {
                    if let Err(err) = tl.set_nonblocking(true) {
                        remove_file_if_same_inode(&cfg.socket_path, socket_identity);
                        return Err(err);
                    }
                    let local = tl.local_addr().ok();
                    Some((tl, local))
                }
                Err(err) => {
                    remove_file_if_same_inode(&cfg.socket_path, socket_identity);
                    return Err(err);
                }
            },
            None => None,
        };

        let tx_state_dir = cfg.resolved_tx_state_dir();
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
            auth,
            sse,
            snapshots,
            blackbox: Mutex::new(BlackboxEngine::new()),
            hw_slots: Mutex::new(hw_slots),
            stop: AtomicBool::new(false),
            stop_signal: (Mutex::new(false), Condvar::new()),
            active_conns: AtomicUsize::new(0),
            dev_id_running: AtomicBool::new(false),
        });

        // 1. Unattended 1 Hz RAM-only Blackbox background sampler (Condvar-paced, 1 wakeup/sec;
        //    also triggers short-lived 64 KiB LAN device discovery sweep every 120 ticks on live HW).
        let sampler_shared = Arc::clone(&shared);
        let sampler_thread = thread::Builder::new()
            .name("ferro-bb-1hz".to_string())
            .stack_size(WORKER_STACK_BYTES)
            .spawn(move || run_unattended_blackbox_loop(sampler_shared))?;

        // 1a. On-demand route-scoped SSE topic publisher (0 viewers / 0 topics -> 0 wakeups, 0% CPU)
        let sse_pub_shared = Arc::clone(&shared);
        let sse_pub_thread = thread::Builder::new()
            .name("ferro-sse-pub".to_string())
            .stack_size(WORKER_STACK_BYTES)
            .spawn(move || run_on_demand_sse_publisher(sse_pub_shared))?;

        // 1b. Live-only event-driven Multi-WAN RTNETLINK watcher + active L3 prober
        //     (0.00 Hz idle wakeups when Multi-WAN disabled or <2 WANs!)
        let mwan_watcher_thread = if shared.cfg.sysroot.is_none() {
            let mwan_shared = Arc::clone(&shared);
            thread::Builder::new()
                .name("ferro-mwan-mon".to_string())
                .stack_size(WORKER_STACK_BYTES)
                .spawn(move || {
                    crate::mwan_isp::run_mwan_watcher_loop(|| {
                        mwan_shared.stop.load(Ordering::Acquire)
                    });
                })
                .ok()
        } else {
            None
        };

        // 2. Unified `poll([uds_fd, tcp_fd])` HTTP/1.1 accept loop (1 thread instead of 2; 0 idle wakeups/sec)
        let (tcp_listener_opt, tcp_local_addr) = match tcp_bound {
            Some((tl, local)) => (Some(tl), local),
            None => (None, None),
        };
        let accept_shared = Arc::clone(&shared);
        let accept_thread = thread::Builder::new()
            .name("ferro-acc".to_string())
            .stack_size(WORKER_STACK_BYTES)
            .spawn(move || run_unified_accept_loop(listener, tcp_listener_opt, accept_shared))?;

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
            &cfg.boot_id,
            0,
            0,
            monotonic_ms(),
        );
        let ready_marker_identity = if write_file_atomic(&ready_marker_path, &marker_payload).is_ok()
        {
            let _ = fs::set_permissions(&ready_marker_path, fs::Permissions::from_mode(0o644));
            path_dev_ino(&ready_marker_path)
        } else {
            None
        };

        Ok(ApidHandle {
            socket_path: cfg.socket_path,
            socket_identity,
            tcp_local_addr,
            ready_marker_path,
            ready_marker_identity,
            shared,
            accept_thread: Some(accept_thread),
            sampler_thread: Some(sampler_thread),
            sse_pub_thread: Some(sse_pub_thread),
            mwan_watcher_thread,
        })
    }
}

struct ResetAtomicBoolOnDrop<'a>(&'a AtomicBool);

impl Drop for ResetAtomicBoolOnDrop<'_> {
    fn drop(&mut self) {
        self.0.store(false, Ordering::Release);
    }
}

fn maybe_spawn_ephemeral_device_discovery(shared: &Arc<SharedState>, live_ticks: u64) {
    let init_delay = crate::device_id::DEVICE_DISCOVERY_INITIAL_DELAY_SECS;
    let period = crate::device_id::DEVICE_DISCOVERY_INTERVAL_SECS.max(1);
    let due = live_ticks == init_delay
        || (live_ticks > init_delay && (live_ticks - init_delay) % period == 0);
    if !due || shared.stop.load(Ordering::Acquire) {
        return;
    }
    if shared
        .dev_id_running
        .compare_exchange(false, true, Ordering::AcqRel, Ordering::Relaxed)
        .is_err()
    {
        return;
    }
    let disc_shared = Arc::clone(shared);
    if thread::Builder::new()
        .name("ferro-dev-id".to_string())
        .stack_size(SHORT_TASK_STACK_BYTES)
        .spawn(move || {
            let _guard = ResetAtomicBoolOnDrop(&disc_shared.dev_id_running);
            if !disc_shared.stop.load(Ordering::Relaxed) {
                crate::device_id::run_device_discovery_cycle(&disc_shared.stop);
            }
        })
        .is_err()
    {
        shared.dev_id_running.store(false, Ordering::Release);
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

    // One-shot boot restore for user-enabled v4.2.0 policies/services (zero-op when default OFF or under sysroot tests)
    if shared.cfg.sysroot.is_none() {
        crate::mwan_isp::restore_on_boot(None);
        crate::ikuai_ctrl::restore_on_boot(None);
        crate::gateway_opt::restore_on_boot(None);
        crate::app_store::restore_on_boot(None);
    }

    let (lock, cvar) = &shared.stop_signal;
    let mut last_tx_sig: Option<(String, String)> = None;
    let mut live_ticks: u64 = 0;
    let mut stopped = lock.lock().unwrap();
    while !*stopped && !shared.stop.load(Ordering::Acquire) {
        drop(stopped);

        let active_viewers = shared.sse.active_clients();
        let sysroot = shared.snapshots.sysroot();
        if sysroot.is_none() {
            live_ticks = live_ticks.saturating_add(1);
            maybe_spawn_ephemeral_device_discovery(&shared, live_ticks);
        }
        crate::live_hw::sample_wan_throughput_tick(sysroot);
        crate::traffic_stats::sample_tick(sysroot);
        crate::ikuai_ctrl::schedule_tick(sysroot);
        let (_, config_gen, _) = read_tx_health(sysroot);
        let mut raw = sample_unattended_o1(
            &bb_paths,
            config_gen.min(u32::MAX as u64) as u32,
            cap_rev_u16 as u32,
        );
        if sysroot.is_none() {
            // O(1) tmpfs generation-counter check (`/run/ferro/reconcile-apps.gen`, plus legacy
            // `.trigger` fallback) to reconcile newly restored APK apps, kmods, mwan3, connlimit,
            // PPPoE server, tailscale, and proxy/NPU offload after `ferro-pkg-restore` completes.
            let _ = crate::app_store::spawn_reconcile_if_triggered(None);
            crate::app_store::expire_mihomo_upload();
            // Strictly O(1), zero-fork, zero-SHM-viewer-touch live enrichment so the 17-min
            // unattended flight recorder captures real CPU/temp/mem/WAN/ZCAM fields.
            crate::live_hw::enrich_blackbox_raw_o1(&mut raw);
            raw.hw_rate_slots_used = Some(shared.hw_slots.lock().unwrap().counts().used as u16);
            let freeze_active = shared.blackbox.lock().unwrap().freeze().is_active();
            if active_viewers > 0 || freeze_active {
                let (snap, _) = shared.snapshots.get_or_refresh();
                raw.conntrack = Some(zwrt_flight::ConntrackObservation {
                    complete: snap.conntrack.complete,
                    total: snap.conntrack.total as u32,
                    hw_offload: snap.conntrack.hw_offload as u32,
                    sw_offload: snap.conntrack.sw_offload as u32,
                });
            } else if let Ok(s) = fs::read_to_string("/proc/sys/net/netfilter/nf_conntrack_count") {
                if let Ok(total) = s.trim().parse::<u32>() {
                    raw.conntrack = Some(zwrt_flight::ConntrackObservation {
                        complete: true,
                        total,
                        hw_offload: 0,
                        sw_offload: 0,
                    });
                }
            }
        }
        let frame = {
            let mut bb = shared.blackbox.lock().unwrap();
            bb.record_raw(raw, active_viewers)
        };
        if active_viewers == 0 {
            // Unattended 0-viewer invariant: strictly ZERO SHM viewer heartbeat touch,
            // ZERO SSE publish.
            last_tx_sig = None;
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

            let ledger = crate::infra::tx::tx_ledger(sysroot);
            let st = ledger.current;
            if st.pending {
                publish_tx_state_event_full(
                    &shared.sse,
                    &st.tx_kind,
                    &st.tx_id,
                    &st.phase,
                    0,
                    None,
                    st.deadline_remaining_s,
                    st.rollback_timeout_s,
                    false,
                    &st.domains,
                    st.redirect_url.as_deref(),
                    st.detail.as_deref(),
                    &cap_rev_str,
                );
                last_tx_sig = Some((st.tx_id, st.phase));
            } else if let Some(outcome) = ledger.last_outcome {
                let sig = (outcome.tx_id.clone(), outcome.phase.as_str().to_string());
                if last_tx_sig.as_ref() != Some(&sig) {
                    publish_tx_state_event_full(
                        &shared.sse,
                        "net_tx",
                        &outcome.tx_id,
                        outcome.phase.as_str(),
                        0,
                        None,
                        0,
                        st.rollback_timeout_s,
                        false,
                        &outcome.domains,
                        None,
                        (!outcome.detail.is_empty()).then_some(outcome.detail.as_str()),
                        &cap_rev_str,
                    );
                    last_tx_sig = Some(sig);
                }
            } else if let Some((prev_id, prev_phase)) = last_tx_sig.take() {
                if prev_phase == "pending_confirm" {
                    publish_tx_state_event_full(
                        &shared.sse,
                        "net_tx",
                        &prev_id,
                        "idle",
                        0,
                        None,
                        0,
                        st.rollback_timeout_s,
                        false,
                        &[],
                        None,
                        None,
                        &cap_rev_str,
                    );
                }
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

fn synthetic_get_req(path: &str, query: &str) -> HttpRequest {
    HttpRequest {
        method: "GET".to_string(),
        target: if query.is_empty() {
            path.to_string()
        } else {
            format!("{path}?{query}")
        },
        path: path.to_string(),
        query: query.to_string(),
        headers: std::collections::BTreeMap::new(),
        body: Vec::new(),
    }
}

fn response_ok_json(resp: HttpResponse) -> Option<String> {
    if resp.status == 200 {
        String::from_utf8(resp.body).ok()
    } else {
        None
    }
}

struct SseTopicSpec {
    bit: TopicMask,
    event: &'static str,
    interval_ms: u64,
}

const SSE_TOPIC_SPECS: &[SseTopicSpec] = &[
    SseTopicSpec { bit: TOPIC_OVERVIEW, event: "overview.delta", interval_ms: OVERVIEW_SSE_INTERVAL_MS },
    SseTopicSpec { bit: TOPIC_CLIENTS, event: "clients.delta", interval_ms: CLIENTS_SSE_INTERVAL_MS },
    SseTopicSpec { bit: TOPIC_CONNECTIONS, event: "connections.delta", interval_ms: 3_000 },
    SseTopicSpec { bit: TOPIC_PON, event: "pon.delta", interval_ms: 4_000 },
    SseTopicSpec { bit: TOPIC_INTERFACES, event: "interfaces.delta", interval_ms: 5_000 },
    SseTopicSpec { bit: TOPIC_MULTIWAN, event: "multiwan.delta", interval_ms: 5_000 },
    SseTopicSpec { bit: TOPIC_IPTV, event: "iptv.delta", interval_ms: 5_000 },
    SseTopicSpec { bit: TOPIC_RADIOS, event: "radios.delta", interval_ms: 4_000 },
    SseTopicSpec { bit: TOPIC_ROAMING, event: "roaming.delta", interval_ms: 5_000 },
    SseTopicSpec { bit: TOPIC_MESH, event: "mesh.delta", interval_ms: 4_000 },
    SseTopicSpec { bit: TOPIC_FTTR, event: "fttr.delta", interval_ms: 4_000 },
    SseTopicSpec { bit: TOPIC_QOS, event: "qos.delta", interval_ms: 3_000 },
    SseTopicSpec { bit: TOPIC_APPS, event: "apps.delta", interval_ms: 4_000 },
    SseTopicSpec { bit: TOPIC_HISTORY, event: "history.delta", interval_ms: 10_000 },
    SseTopicSpec { bit: TOPIC_PROXY, event: "proxy.delta", interval_ms: 4_000 },
    SseTopicSpec { bit: TOPIC_WIREGUARD, event: "wireguard.delta", interval_ms: 4_000 },
    SseTopicSpec { bit: TOPIC_VPN, event: "vpn.delta", interval_ms: 4_000 },
    SseTopicSpec { bit: TOPIC_FIREWALL, event: "firewall.delta", interval_ms: 6_000 },
    SseTopicSpec { bit: TOPIC_NAT, event: "nat.delta", interval_ms: 6_000 },
    SseTopicSpec { bit: TOPIC_ACCESS, event: "access.delta", interval_ms: 5_000 },
    SseTopicSpec { bit: TOPIC_DHCP, event: "dhcp.delta", interval_ms: 5_000 },
    SseTopicSpec { bit: TOPIC_DNS, event: "dns.delta", interval_ms: 5_000 },
    SseTopicSpec { bit: TOPIC_LAN, event: "lan.delta", interval_ms: 5_000 },
    SseTopicSpec { bit: TOPIC_PORTAL, event: "portal.delta", interval_ms: 5_000 },
    SseTopicSpec { bit: TOPIC_PPPOE, event: "pppoe.delta", interval_ms: 5_000 },
    SseTopicSpec { bit: TOPIC_DDNS, event: "ddns.delta", interval_ms: 6_000 },
    SseTopicSpec { bit: TOPIC_UPNP, event: "upnp.delta", interval_ms: 6_000 },
    SseTopicSpec { bit: TOPIC_STORAGE, event: "storage.delta", interval_ms: 5_000 },
    SseTopicSpec { bit: TOPIC_TOOLS, event: "tools.delta", interval_ms: 6_000 },
    SseTopicSpec { bit: TOPIC_SYS_GENERAL, event: "sys_general.delta", interval_ms: 5_000 },
    SseTopicSpec { bit: TOPIC_APP_STORE, event: "app_store.delta", interval_ms: 5_000 },
    SseTopicSpec { bit: TOPIC_SYS_SERVICES, event: "sys_services.delta", interval_ms: 4_000 },
    SseTopicSpec { bit: TOPIC_LOGS, event: "logs.delta", interval_ms: 2_000 },
    SseTopicSpec { bit: TOPIC_DMESG, event: "dmesg.delta", interval_ms: 3_000 },
    SseTopicSpec { bit: TOPIC_PROCESSES, event: "processes.delta", interval_ms: 3_000 },
    SseTopicSpec { bit: TOPIC_SYS_BACKUP, event: "sys_backup.delta", interval_ms: 6_000 },
    SseTopicSpec { bit: TOPIC_HWDIAG, event: "hwdiag.delta", interval_ms: 3_000 },
    SseTopicSpec { bit: TOPIC_CLIENTS_POLICY, event: "clients_policy.delta", interval_ms: 5_000 },
];

fn sample_topic_payload(
    bit: TopicMask,
    shared: &Arc<SharedState>,
    sysroot: Option<&Path>,
    board: &BoardCapabilities,
    now_ms: u64,
) -> Option<String> {
    match bit {
        TOPIC_OVERVIEW => Some(build_overview_payload_json(shared, sysroot, now_ms)),
        TOPIC_CLIENTS => Some(build_clients_list_json(
            sysroot,
            &shared.tx_state_dir,
            &shared.hw_slots,
            board,
        )),
        TOPIC_CONNECTIONS => {
            let req = synthetic_get_req("/api/overview/connections", "limit=200");
            response_ok_json(handle_overview_connections(&req, sysroot, board))
        }
        TOPIC_PON => response_ok_json(handle_wan_pon_get(sysroot, &shared.tx_state_dir, board)),
        TOPIC_INTERFACES => response_ok_json(handle_wan_interfaces_get(sysroot, board)),
        TOPIC_MULTIWAN => response_ok_json(handle_wan_multiwan(sysroot, board)),
        TOPIC_IPTV => response_ok_json(handle_wan_iptv_get(sysroot, &shared.tx_state_dir, board)),
        TOPIC_RADIOS => response_ok_json(handle_wireless_radios_get(sysroot, board)),
        TOPIC_ROAMING => response_ok_json(handle_wireless_roaming_get(sysroot, board)),
        TOPIC_MESH => response_ok_json(handle_wireless_mesh_get(sysroot, board)),
        TOPIC_FTTR => response_ok_json(handle_fttr_status(sysroot, board)),
        TOPIC_QOS => response_ok_json(handle_traffic_qos_get(
            sysroot,
            &shared.tx_state_dir,
            board,
        )),
        TOPIC_APPS => response_ok_json(handle_traffic_apps_get(
            sysroot,
            &shared.tx_state_dir,
            board,
        )),
        TOPIC_HISTORY => {
            let req = synthetic_get_req("/api/traffic/history", "range=24h");
            response_ok_json(crate::traffic_stats::handle_traffic_history_get(
                &req, sysroot, board,
            ))
        }
        TOPIC_PROXY => response_ok_json(crate::ipsec_gw::handle_security_ipsec_gw_get(sysroot, board)),
        TOPIC_WIREGUARD => response_ok_json(crate::wireguard::handle_security_wireguard_get(sysroot, board)),
        TOPIC_VPN => response_ok_json(handle_security_ipsec_get(
            sysroot,
            &shared.tx_state_dir,
            board,
        )),
        TOPIC_FIREWALL => {
            let (_, gen, _) = read_tx_health(sysroot);
            response_ok_json(handle_security_firewall_get(sysroot, gen, board))
        }
        TOPIC_NAT => response_ok_json(handle_security_nat_get(
            sysroot,
            &shared.tx_state_dir,
            board,
        )),
        TOPIC_ACCESS => response_ok_json(handle_security_sessions_get(
            &shared.auth,
            realtime_sec(),
            None,
            board,
        )),
        TOPIC_DHCP => response_ok_json(handle_services_dhcp_get(
            sysroot,
            &shared.tx_state_dir,
            board,
        )),
        TOPIC_DNS => response_ok_json(handle_services_dns_get(
            sysroot,
            &shared.tx_state_dir,
            board,
        )),
        TOPIC_LAN => response_ok_json(handle_services_lan(sysroot, board)),
        TOPIC_PORTAL => response_ok_json(crate::gateway_opt::handle_portal_admin_get(sysroot, board)),
        TOPIC_PPPOE => response_ok_json(crate::gateway_opt::handle_pppoe_server_get(sysroot, board)),
        TOPIC_DDNS => response_ok_json(handle_services_ddns_get(sysroot, board)),
        TOPIC_UPNP => response_ok_json(handle_upnp_get(sysroot, &shared.tx_state_dir, board)),
        TOPIC_STORAGE => response_ok_json(crate::storage_ksmbd::handle_services_storage_get(
            sysroot, board,
        )),
        TOPIC_TOOLS => response_ok_json(handle_services_tools_get(
            sysroot,
            &shared.tx_state_dir,
            board,
        )),
        TOPIC_SYS_GENERAL => response_ok_json(handle_system_general_get(sysroot, board)),
        TOPIC_APP_STORE => {
            let req = synthetic_get_req("/api/system/app-config", "app=all");
            response_ok_json(crate::app_store::handle_app_config_get(&req, sysroot, board))
        }
        TOPIC_SYS_SERVICES => response_ok_json(handle_system_services_get(sysroot, board)),
        TOPIC_LOGS => response_ok_json(handle_system_logs(sysroot, false, board)),
        TOPIC_DMESG => response_ok_json(handle_system_logs(sysroot, true, board)),
        TOPIC_PROCESSES => response_ok_json(handle_system_processes(sysroot, board)),
        TOPIC_SYS_BACKUP => response_ok_json(handle_system_backup_status(sysroot, board)),
        TOPIC_HWDIAG => response_ok_json(handle_lab_hwdiag(
            sysroot,
            &shared.hw_slots,
            &shared.snapshots,
            board,
        )),
        TOPIC_CLIENTS_POLICY => response_ok_json(crate::ikuai_ctrl::handle_ikuai_get(sysroot, board)),
        _ => None,
    }
}

/// On-demand route-scoped SSE topic publisher:
/// - Sleeps indefinitely with 0 wakeups and 0% CPU when `active_topics_mask == 0`.
/// - Samples ONLY topics currently subscribed by at least one live viewer.
/// - Deduplicates every topic via FNV-1a content hash so unchanged payloads emit 0 bytes.
fn run_on_demand_sse_publisher(shared: Arc<SharedState>) {
    let board_caps = BoardCapabilities::detect(shared.cfg.sysroot.as_deref());
    let mut topic_gen: u64 = 0;
    let mut prev_mask: TopicMask = 0;
    let mut last_ms = [0u64; 38];
    let mut last_hash = [0u64; 38];
    let mut next_wait = Duration::from_millis(1000);

    loop {
        if shared.stop.load(Ordering::Acquire) {
            break;
        }
        let (active_mask, force_mask, is_shutdown) =
            shared.sse.wait_for_topic_wakeup(&mut topic_gen, next_wait);
        if is_shutdown || shared.stop.load(Ordering::Acquire) {
            break;
        }

        let now_ms = monotonic_ms();
        let sysroot = shared.snapshots.sysroot();
        let mut min_remaining_ms = u64::MAX;

        for (i, spec) in SSE_TOPIC_SPECS.iter().enumerate() {
            let is_active = (active_mask & spec.bit) != 0;
            let was_active = (prev_mask & spec.bit) != 0;
            if !is_active {
                if was_active {
                    last_ms[i] = 0;
                    last_hash[i] = 0;
                }
                continue;
            }
            let forced = (force_mask & spec.bit) != 0;
            if !was_active && !forced {
                // Newly opened view already performed its initial REST GET (or bootstrap push);
                // start periodic cadence cleanly from now instead of double-sampling at t=0.
                last_ms[i] = now_ms;
                last_hash[i] = 0;
                min_remaining_ms = min_remaining_ms.min(spec.interval_ms);
                continue;
            }
            let elapsed = now_ms.saturating_sub(last_ms[i]);
            if forced || elapsed >= spec.interval_ms {
                if let Some(payload) =
                    sample_topic_payload(spec.bit, &shared, sysroot, &board_caps, now_ms)
                {
                    let h = hash_json_ignoring_volatile_ts(&payload);
                    if forced || h != last_hash[i] {
                        shared.sse.publish(spec.event, payload);
                        last_hash[i] = h;
                    }
                }
                last_ms[i] = monotonic_ms();
                min_remaining_ms = min_remaining_ms.min(spec.interval_ms);
            } else {
                min_remaining_ms = min_remaining_ms.min(spec.interval_ms.saturating_sub(elapsed));
            }
        }

        prev_mask = active_mask;
        next_wait = if active_mask == 0 || min_remaining_ms == u64::MAX {
            Duration::from_millis(1000)
        } else {
            Duration::from_millis(min_remaining_ms.clamp(200, 10_000))
        };
    }
}

fn is_trusted_proxy_ipv4(ip: Ipv4Addr) -> bool {
    let [a, b, _, _] = ip.octets();
    a == 127
        || a == 10
        || (a == 172 && (16..=31).contains(&b))
        || (a == 192 && b == 168)
        || (a == 100 && (64..=127).contains(&b))
}

fn is_trusted_proxy_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_trusted_proxy_ipv4(v4),
        IpAddr::V6(v6) => {
            if v6.is_loopback() {
                return true;
            }
            if let Some(v4) = v6.to_ipv4_mapped() {
                return is_trusted_proxy_ipv4(v4);
            }
            let seg0 = v6.segments()[0];
            // fc00::/7 (ULA) or fe80::/10 (link-local)
            (seg0 & 0xfe00) == 0xfc00 || (seg0 & 0xffc0) == 0xfe80
        }
    }
}

enum ConnStream {
    Uds(UnixStream),
    Tcp(TcpStream),
}

impl ConnStream {
    fn is_direct_tcp(&self) -> bool {
        matches!(self, Self::Tcp(_))
    }

    fn is_trusted_proxy_peer(&self) -> bool {
        match self {
            Self::Uds(_) => true,
            Self::Tcp(s) => s
                .peer_addr()
                .map(|a| is_trusted_proxy_ip(a.ip()))
                .unwrap_or(false),
        }
    }

    fn peer_ip_string(&self) -> Option<String> {
        match self {
            Self::Uds(_) => None,
            Self::Tcp(s) => s.peer_addr().ok().map(|a| match a.ip() {
                IpAddr::V4(v4) => v4.to_string(),
                IpAddr::V6(v6) => v6
                    .to_ipv4_mapped()
                    .map(|v4| v4.to_string())
                    .unwrap_or_else(|| v6.to_string()),
            }),
        }
    }

    fn set_nonblocking(&self, nb: bool) -> io::Result<()> {
        match self {
            Self::Uds(s) => s.set_nonblocking(nb),
            Self::Tcp(s) => s.set_nonblocking(nb),
        }
    }

    fn set_read_timeout(&self, dur: Option<Duration>) -> io::Result<()> {
        match self {
            Self::Uds(s) => s.set_read_timeout(dur),
            Self::Tcp(s) => s.set_read_timeout(dur),
        }
    }

    fn set_write_timeout(&self, dur: Option<Duration>) -> io::Result<()> {
        match self {
            Self::Uds(s) => s.set_write_timeout(dur),
            Self::Tcp(s) => s.set_write_timeout(dur),
        }
    }
}

impl Read for ConnStream {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        match self {
            Self::Uds(s) => s.read(buf),
            Self::Tcp(s) => s.read(buf),
        }
    }
}

impl Write for ConnStream {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        match self {
            Self::Uds(s) => s.write(buf),
            Self::Tcp(s) => s.write(buf),
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        match self {
            Self::Uds(s) => s.flush(),
            Self::Tcp(s) => s.flush(),
        }
    }
}

#[cfg(target_os = "linux")]
fn bind_dual_stack_v6_any(port: u16) -> io::Result<TcpListener> {
    use std::mem::size_of;
    use std::os::raw::{c_int, c_void};
    use zte_sys::libc_ffi::{
        bind, close, in6_addr, listen, setsockopt, sockaddr_in6, socket, socklen_t, AF_INET6,
        IPPROTO_IPV6, IPV6_V6ONLY, SOCK_CLOEXEC, SOCK_STREAM, SOL_SOCKET, SO_REUSEADDR,
    };

    let fd = unsafe { socket(AF_INET6, SOCK_STREAM | SOCK_CLOEXEC, 0) };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    let one: c_int = 1;
    if unsafe {
        setsockopt(
            fd,
            SOL_SOCKET,
            SO_REUSEADDR,
            (&one as *const c_int).cast::<c_void>(),
            size_of::<c_int>() as socklen_t,
        )
    } < 0
    {
        let err = io::Error::last_os_error();
        unsafe {
            close(fd);
        }
        return Err(err);
    }
    let zero: c_int = 0;
    if unsafe {
        setsockopt(
            fd,
            IPPROTO_IPV6,
            IPV6_V6ONLY,
            (&zero as *const c_int).cast::<c_void>(),
            size_of::<c_int>() as socklen_t,
        )
    } < 0
    {
        let err = io::Error::last_os_error();
        unsafe {
            close(fd);
        }
        return Err(err);
    }

    let sa = sockaddr_in6 {
        sin6_family: AF_INET6 as u16,
        sin6_port: port.to_be(),
        sin6_flowinfo: 0,
        sin6_addr: in6_addr { s6_addr: [0u8; 16] },
        sin6_scope_id: 0,
    };
    if unsafe {
        bind(
            fd,
            (&sa as *const sockaddr_in6).cast::<c_void>(),
            size_of::<sockaddr_in6>() as socklen_t,
        )
    } < 0
    {
        let err = io::Error::last_os_error();
        unsafe {
            close(fd);
        }
        return Err(err);
    }
    if unsafe { listen(fd, 128) } < 0 {
        let err = io::Error::last_os_error();
        unsafe {
            close(fd);
        }
        return Err(err);
    }
    Ok(unsafe { TcpListener::from_raw_fd(fd) })
}

#[cfg(not(target_os = "linux"))]
fn bind_dual_stack_v6_any(port: u16) -> io::Result<TcpListener> {
    TcpListener::bind(SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), port))
}

fn try_bind_http_listener_once(sock_addr: SocketAddr) -> io::Result<TcpListener> {
    if let SocketAddr::V6(v6) = sock_addr {
        if v6.ip().is_unspecified() {
            match bind_dual_stack_v6_any(v6.port()) {
                Ok(l) => {
                    l.set_nonblocking(false)?;
                    return Ok(l);
                }
                Err(e) if e.kind() == io::ErrorKind::AddrInUse => {
                    return Err(e);
                }
                Err(_) => {
                    let v4 = SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), v6.port());
                    let l = TcpListener::bind(v4)?;
                    l.set_nonblocking(false)?;
                    return Ok(l);
                }
            }
        }
    }

    let l = TcpListener::bind(sock_addr)?;
    l.set_nonblocking(false)?;
    Ok(l)
}

fn bind_http_listener(addr: &str) -> io::Result<TcpListener> {
    let sock_addr: SocketAddr = addr.parse().map_err(|e| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("invalid --listen-http address '{addr}': {e}"),
        )
    })?;

    // Bounded retry (20 x 100ms) while old `ferro-apid` or `uhttpd` finishes releasing `:80`.
    const MAX_RETRIES: usize = 20;
    for attempt in 0..=MAX_RETRIES {
        match try_bind_http_listener_once(sock_addr) {
            Ok(l) => return Ok(l),
            Err(e) if e.kind() == io::ErrorKind::AddrInUse && attempt < MAX_RETRIES => {
                thread::sleep(Duration::from_millis(100));
            }
            Err(e) => return Err(e),
        }
    }
    unreachable!()
}

fn dispatch_accepted_uds(stream: UnixStream, shared: &Arc<SharedState>) {
    // CRITICAL: restore accepted stream to blocking mode immediately (BSD/macOS inherits
    // O_NONBLOCK from non-blocking listening sockets; downstream HTTP I/O expects blocking + timeouts).
    let _ = stream.set_nonblocking(false);
    if shared.stop.load(Ordering::Acquire) {
        return;
    }
    let prev = shared.active_conns.fetch_add(1, Ordering::AcqRel);
    if prev >= MAX_CONCURRENT_CONNS {
        shared.active_conns.fetch_sub(1, Ordering::AcqRel);
        let mut s = stream;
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
        return;
    }

    let fallback_stream = stream.try_clone().ok();
    let conn_shared = Arc::clone(shared);
    if thread::Builder::new()
        .name("ferro-uds-conn".to_string())
        .stack_size(WORKER_STACK_BYTES)
        .spawn(move || {
            handle_connection(ConnStream::Uds(stream), &conn_shared);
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

fn dispatch_accepted_tcp(stream: TcpStream, shared: &Arc<SharedState>) {
    // CRITICAL: restore accepted stream to blocking mode immediately before downstream HTTP timeouts.
    let _ = stream.set_nonblocking(false);
    if shared.stop.load(Ordering::Acquire) {
        return;
    }
    let _ = stream.set_nodelay(true);
    let prev = shared.active_conns.fetch_add(1, Ordering::AcqRel);
    if prev >= MAX_CONCURRENT_CONNS {
        shared.active_conns.fetch_sub(1, Ordering::AcqRel);
        let mut s = stream;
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
        return;
    }

    let fallback_stream = stream.try_clone().ok();
    let conn_shared = Arc::clone(shared);
    if thread::Builder::new()
        .name("ferro-tcp-conn".to_string())
        .stack_size(WORKER_STACK_BYTES)
        .spawn(move || {
            handle_connection(ConnStream::Tcp(stream), &conn_shared);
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

fn backoff_on_transient_accept_err(shared: &Arc<SharedState>) -> bool {
    if shared.stop.load(Ordering::Acquire) {
        return true;
    }
    let (lock, cvar) = &shared.stop_signal;
    let guard = lock.lock().unwrap();
    if *guard {
        return true;
    }
    let _ = cvar.wait_timeout(guard, Duration::from_millis(50));
    shared.stop.load(Ordering::Acquire)
}

fn run_unified_accept_loop(
    uds_listener: UnixListener,
    tcp_listener: Option<TcpListener>,
    shared: Arc<SharedState>,
) {
    let uds_fd = uds_listener.as_raw_fd();
    let tcp_fd = tcp_listener.as_ref().map(|l| l.as_raw_fd());

    while !shared.stop.load(Ordering::Acquire) {
        let mut pfds = [
            pollfd {
                fd: uds_fd,
                events: POLLIN,
                revents: 0,
            },
            pollfd {
                fd: tcp_fd.unwrap_or(-1),
                events: POLLIN,
                revents: 0,
            },
        ];
        let nfds: std::os::raw::c_ulong = if tcp_fd.is_some() { 2 } else { 1 };
        let rc = unsafe { poll(pfds.as_mut_ptr(), nfds, -1) };
        if shared.stop.load(Ordering::Acquire) {
            break;
        }
        if rc < 0 {
            if io::Error::last_os_error().raw_os_error() == Some(EINTR) {
                continue;
            }
            if backoff_on_transient_accept_err(&shared) {
                break;
            }
            continue;
        }

        if (pfds[0].revents & (POLLIN | POLLERR | POLLHUP)) != 0 {
            loop {
                match uds_listener.accept() {
                    Ok((stream, _addr)) => {
                        if shared.stop.load(Ordering::Acquire) {
                            return;
                        }
                        dispatch_accepted_uds(stream, &shared);
                    }
                    Err(ref e) if e.kind() == io::ErrorKind::WouldBlock => break,
                    Err(ref e) if e.kind() == io::ErrorKind::Interrupted => continue,
                    Err(_) => {
                        if backoff_on_transient_accept_err(&shared) {
                            return;
                        }
                        break;
                    }
                }
            }
        }

        if nfds == 2 && (pfds[1].revents & (POLLIN | POLLERR | POLLHUP)) != 0 {
            if let Some(ref tl) = tcp_listener {
                loop {
                    match tl.accept() {
                        Ok((stream, _peer)) => {
                            if shared.stop.load(Ordering::Acquire) {
                                return;
                            }
                            dispatch_accepted_tcp(stream, &shared);
                        }
                        Err(ref e) if e.kind() == io::ErrorKind::WouldBlock => break,
                        Err(ref e) if e.kind() == io::ErrorKind::Interrupted => continue,
                        Err(_) => {
                            if backoff_on_transient_accept_err(&shared) {
                                return;
                            }
                            break;
                        }
                    }
                }
            }
        }
    }
}

fn accepts_gzip(header: Option<&str>) -> bool {
    let Some(val) = header else {
        return false;
    };
    for part in val.split(',') {
        let mut iter = part.split(';');
        let coding = iter.next().unwrap_or("").trim();
        if !coding.eq_ignore_ascii_case("gzip") {
            continue;
        }
        let mut q_zero = false;
        for param in iter {
            let p = param.trim();
            if let Some(qval) = p.strip_prefix("q=").or_else(|| p.strip_prefix("Q=")) {
                if let Ok(q) = qval.trim().parse::<f32>() {
                    if q <= 0.0 {
                        q_zero = true;
                    }
                }
            }
        }
        if !q_zero {
            return true;
        }
    }
    false
}

fn mime_type_for_path(rel_path: &str) -> &'static str {
    let ext = rel_path
        .rsplit('.')
        .next()
        .map(|s| s.to_ascii_lowercase())
        .unwrap_or_default();
    match ext.as_str() {
        "html" | "htm" => "text/html; charset=utf-8",
        "js" | "mjs" => "application/javascript; charset=utf-8",
        "css" => "text/css; charset=utf-8",
        "json" => "application/json; charset=utf-8",
        "svg" => "image/svg+xml",
        "webp" => "image/webp",
        "png" => "image/png",
        "jpg" | "jpeg" => "image/jpeg",
        "gif" => "image/gif",
        "ico" => "image/x-icon",
        "woff2" => "font/woff2",
        "woff" => "font/woff",
        "txt" => "text/plain; charset=utf-8",
        "gz" => "application/gzip",
        _ => "application/octet-stream",
    }
}

fn ferro_redirect_location(target: &str) -> String {
    if let Some((_, raw_q)) = target.split_once('?') {
        if !raw_q.is_empty() && !raw_q.bytes().any(|b| b < 0x20 || b == 0x7f) {
            return format!("/ferro/?{raw_q}");
        }
    }
    "/ferro/".to_string()
}

fn compute_static_etag(meta: &fs::Metadata, is_gzip: bool) -> String {
    let (mtime_s, mtime_ns) = meta
        .modified()
        .ok()
        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
        .map(|d| (d.as_secs(), d.subsec_nanos()))
        .unwrap_or((0, 0));
    if is_gzip {
        format!("W/\"{}-{}-{}-gz\"", meta.len(), mtime_s, mtime_ns)
    } else {
        format!("W/\"{}-{}-{}\"", meta.len(), mtime_s, mtime_ns)
    }
}

fn etag_opaque(tag: &str) -> Option<&str> {
    let t = tag.trim();
    let t = t
        .strip_prefix("W/")
        .or_else(|| t.strip_prefix("w/"))
        .unwrap_or(t)
        .trim();
    t.strip_prefix('"')?.strip_suffix('"')
}

fn if_none_match_matches(header: Option<&str>, current_etag: &str) -> bool {
    let Some(val) = header else {
        return false;
    };
    let Some(cur_opaque) = etag_opaque(current_etag) else {
        return false;
    };
    for part in val.split(',') {
        let trimmed = part.trim();
        if trimmed == "*" {
            return true;
        }
        if let Some(cand) = etag_opaque(trimmed) {
            if cand == cur_opaque {
                return true;
            }
        }
    }
    false
}

fn read_static_file_response(
    req: &HttpRequest,
    canon_file: &Path,
    content_type: &'static str,
    is_html: bool,
    is_gzip: bool,
    req_id: &str,
) -> HttpResponse {
    let meta = match fs::metadata(canon_file) {
        Ok(m) if m.is_file() => m,
        _ => return HttpResponse::error_json(404, "NOT_FOUND", "resource not found", req_id),
    };
    if meta.len() > MAX_STATIC_FILE_BYTES {
        return HttpResponse::error_json(413, "PAYLOAD_TOO_LARGE", "static file exceeds limit", req_id);
    }
    let has_version_query = req
        .query_param("v")
        .map(|v| !v.trim().is_empty())
        .unwrap_or(false);
    let cache_ctrl = if !is_html && has_version_query {
        "public, max-age=31536000, immutable"
    } else {
        "no-cache"
    };
    let etag = compute_static_etag(&meta, is_gzip);
    if if_none_match_matches(req.header("if-none-match"), &etag) {
        return HttpResponse::binary_with_type(304, content_type, Vec::new())
            .with_header("ETag", etag)
            .with_header("Cache-Control", cache_ctrl)
            .with_header("Vary", "Accept-Encoding")
            .with_header("X-Content-Type-Options", "nosniff");
    }
    let bytes = match fs::read(canon_file) {
        Ok(b) => b,
        Err(_) => return HttpResponse::error_json(404, "NOT_FOUND", "resource not found", req_id),
    };
    let mut resp = HttpResponse::binary_with_type(200, content_type, bytes)
        .with_header("ETag", etag)
        .with_header("Cache-Control", cache_ctrl)
        .with_header("Vary", "Accept-Encoding")
        .with_header("X-Content-Type-Options", "nosniff");
    if is_gzip {
        resp = resp.with_header("Content-Encoding", "gzip");
    }
    resp
}

/// Hardened zero-recompression static file server for `/www/ferro/`.
/// Enforces canonical containment inside `<www_root>/ferro`, blocks `..`, hidden files,
/// backslash/NUL/percent-encoded traversal, directory reads, and symlink escapes.
fn serve_static_www(req: &HttpRequest, www_root: &Path, req_id: &str) -> HttpResponse {
    if req.method != "GET" && req.method != "HEAD" {
        return HttpResponse::error_json(
            405,
            "METHOD_NOT_ALLOWED",
            "static resources only accept GET or HEAD",
            req_id,
        )
        .with_header("Allow", "GET, HEAD");
    }

    if req.path == "/" || req.path == "/index.html" || req.path == "/ferro" {
        return HttpResponse::redirect(302, &ferro_redirect_location(&req.target));
    }

    let Some(rel_raw) = req.path.strip_prefix("/ferro/") else {
        return HttpResponse::error_json(404, "NOT_FOUND", "resource not found", req_id);
    };

    if rel_raw
        .bytes()
        .any(|b| b == b'\\' || b == 0 || b < 0x20 || b == 0x7f)
    {
        return HttpResponse::error_json_reason(
            403,
            "FORBIDDEN",
            "invalid characters in static path",
            req_id,
            "static_path_traversal",
        );
    }
    let lower = rel_raw.to_ascii_lowercase();
    if lower.contains("%2e")
        || lower.contains("%2f")
        || lower.contains("%5c")
        || lower.contains("%00")
    {
        return HttpResponse::error_json_reason(
            403,
            "FORBIDDEN",
            "encoded path traversal sequence rejected",
            req_id,
            "static_path_traversal",
        );
    }

    let rel = if rel_raw.is_empty() {
        "index.html"
    } else {
        rel_raw
    };
    for seg in rel.split('/') {
        if seg.is_empty() {
            return HttpResponse::error_json(404, "NOT_FOUND", "resource not found", req_id);
        }
        if seg == "." || seg == ".." || seg.starts_with('.') {
            return HttpResponse::error_json_reason(
                403,
                "FORBIDDEN",
                "hidden or parent path segment rejected",
                req_id,
                "static_path_traversal",
            );
        }
    }

    let ferro_root = www_root.join("ferro");
    let Ok(canon_root) = fs::canonicalize(&ferro_root) else {
        return HttpResponse::error_json(404, "NOT_FOUND", "static root unavailable", req_id);
    };

    let raw_target = canon_root.join(rel);
    let content_type = mime_type_for_path(rel);
    let is_html = rel.ends_with(".html") || rel.ends_with(".htm");

    // Zero-recompression pre-compressed `.gz` negotiation when client accepts gzip
    if !rel.ends_with(".gz") && accepts_gzip(req.header("accept-encoding")) {
        let mut gz_os = OsString::from(raw_target.as_os_str());
        gz_os.push(".gz");
        let gz_target = PathBuf::from(gz_os);
        if fs::symlink_metadata(&gz_target).is_ok() {
            if let Ok(canon_gz) = fs::canonicalize(&gz_target) {
                if !canon_gz.starts_with(&canon_root) {
                    return HttpResponse::error_json_reason(
                        403,
                        "FORBIDDEN",
                        "symlink escape outside /www/ferro rejected",
                        req_id,
                        "static_symlink_escape",
                    );
                }
                if canon_gz.is_file() {
                    return read_static_file_response(
                        req,
                        &canon_gz,
                        content_type,
                        is_html,
                        true,
                        req_id,
                    );
                }
            }
        }
    }

    let canon = match fs::canonicalize(&raw_target) {
        Ok(p) => p,
        Err(_) => return HttpResponse::error_json(404, "NOT_FOUND", "resource not found", req_id),
    };
    if !canon.starts_with(&canon_root) {
        return HttpResponse::error_json_reason(
            403,
            "FORBIDDEN",
            "symlink escape outside /www/ferro rejected",
            req_id,
            "static_symlink_escape",
        );
    }
    if !canon.is_file() {
        return HttpResponse::error_json(404, "NOT_FOUND", "resource not found", req_id);
    }
    read_static_file_response(req, &canon, content_type, is_html, false, req_id)
}

/// Streaming wrapper around `ConnStream` that inspects only the HTTP request line
/// and immediately grants a generous 60s read timeout (and 30s write timeout) for
/// large multipart/binary upload endpoints (`/api/services/filetransfer`,
/// `/api/system/ota/upload`, `/api/system/backup/restore`) while keeping the strict
/// 5s default timeout for all normal requests.
struct UploadTimeoutReader<'a> {
    stream: &'a mut ConnStream,
    head_buf: Vec<u8>,
    decided: bool,
}

impl<'a> UploadTimeoutReader<'a> {
    fn new(stream: &'a mut ConnStream) -> Self {
        Self {
            stream,
            head_buf: Vec::with_capacity(128),
            decided: false,
        }
    }

    fn maybe_extend_timeout(&mut self) {
        if self.decided {
            return;
        }
        if let Some(pos) = self.head_buf.windows(2).position(|w| w == b"\r\n") {
            self.decided = true;
            if let Ok(req_line) = std::str::from_utf8(&self.head_buf[..pos]) {
                let mut parts = req_line.split_ascii_whitespace();
                let method = parts.next().unwrap_or("");
                let raw_target = parts.next().unwrap_or("");
                let raw_path = raw_target.split('?').next().unwrap_or(raw_target);
                let norm_path = normalize_api_path(raw_path);
                if method == "POST"
                    && matches!(
                        norm_path.as_str(),
                        "/api/services/filetransfer"
                            | "/api/system/ota/upload"
                            | "/api/system/app-config/mihomo-upload"
                            | "/api/system/backup/restore"
                            | "/api/system/packages/upload"
                    )
                {
                    let _ = self.stream.set_read_timeout(Some(Duration::from_secs(60)));
                    let _ = self.stream.set_write_timeout(Some(Duration::from_secs(30)));
                }
            }
            self.head_buf.clear();
            self.head_buf.shrink_to_fit();
        } else if self.head_buf.len() >= 512 {
            self.decided = true;
            self.head_buf.clear();
            self.head_buf.shrink_to_fit();
        }
    }
}

impl<'a> Read for UploadTimeoutReader<'a> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let n = self.stream.read(buf)?;
        if !self.decided && n > 0 {
            let take = n.min(512usize.saturating_sub(self.head_buf.len()));
            self.head_buf.extend_from_slice(&buf[..take]);
            self.maybe_extend_timeout();
        }
        Ok(n)
    }
}

fn handle_connection(mut stream: ConnStream, shared: &Arc<SharedState>) {
    let _ = stream.set_nonblocking(false);
    let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(5)));

    let req_res = {
        let mut reader = UploadTimeoutReader::new(&mut stream);
        read_http_request(&mut reader)
    };
    let mut req = match req_res {
        Ok(r) => r,
        Err(ReadHttpError::Http(status, code, msg)) => {
            let req_id = next_request_id();
            let _ = HttpResponse::error_json(status, code, msg, &req_id).write_to(&mut stream);
            return;
        }
        Err(ReadHttpError::Io(_)) => return,
    };

    let trusted_proxy_peer = stream.is_trusted_proxy_peer();
    let direct_peer_ip = stream.peer_ip_string();
    let trusted_forwarded_ip = if trusted_proxy_peer && !stream.is_direct_tcp() {
        req.header("x-real-ip")
            .or_else(|| req.header("x-forwarded-for").and_then(|v| v.split(',').next()))
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
    } else {
        None
    };
    let client_peer_ip = direct_peer_ip.or(trusted_forwarded_ip);
    let trusted_forwarded_host = if trusted_proxy_peer {
        req.header("x-forwarded-host")
            .and_then(|v| v.split(',').next())
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
    } else {
        None
    };

    if stream.is_direct_tcp() {
        // Security Red Line #1: direct TCP peers MUST NEVER spoof reverse-proxy headers
        // (especially X-Forwarded-Proto -> Secure cookie or X-Forwarded-For / X-Real-IP).
        // Trusted local/LAN proxy X-Forwarded-Host is captured separately above for
        // same-origin validation only and never alters `forwarded_https` or `Host`.
        req.headers.remove("x-forwarded-for");
        req.headers.remove("x-forwarded-proto");
        req.headers.remove("x-forwarded-host");
        req.headers.remove("x-real-ip");
    }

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

    // 1-line transparent legacy `/api/v2/...` -> canonical `/api/...` compatibility
    req.path = normalize_api_path(&req.path);

    // Public Captive Portal guest endpoints (unauthenticated by design; default OFF)
    if (req.path == "/portal" || req.path == "/portal/")
        && (req.method == "GET" || req.method == "HEAD")
    {
        let resp = crate::gateway_opt::handle_portal_public_page(shared.snapshots.sysroot());
        let _ = if req.method == "HEAD" {
            resp.write_head_to(&mut stream)
        } else {
            resp.write_to(&mut stream)
        };
        return;
    }
    if req.path == "/api/portal/auth" && req.method == "POST" {
        let resp = crate::gateway_opt::handle_portal_public_auth(
            &req,
            client_peer_ip.as_deref(),
            shared.snapshots.sysroot(),
        );
        let _ = resp.write_to(&mut stream);
        return;
    }

    // Captive Portal CNA redirect: when Portal is enabled and a direct plain-HTTP client
    // hits any foreign Host (not router LAN IP / hostname / localhost / 127.0.0.1),
    // return 302 Found -> http://<lan_ip>/portal so phone/laptop CNA popup triggers cleanly.
    if stream.is_direct_tcp() && !req.is_forwarded_https() {
        if let Some(loc) = crate::gateway_opt::portal_captive_redirect_target_with_peer(
            &req,
            client_peer_ip.as_deref(),
            shared.snapshots.sysroot(),
        ) {
            let resp = HttpResponse::redirect(302, &loc)
                .with_header("Cache-Control", "no-store, no-cache");
            let _ = if req.method == "HEAD" {
                resp.write_head_to(&mut stream)
            } else {
                resp.write_to(&mut stream)
            };
            return;
        }
    }

    // Grant generous write timeout for large archive / file downloads
    if req.method == "GET"
        && matches!(
            req.path.as_str(),
            "/api/services/filetransfer" | "/api/system/backup/archive"
        )
    {
        let _ = stream.set_write_timeout(Some(Duration::from_secs(60)));
    }

    // Non-API requests serve hardened `/www/ferro/` static assets (enabling native HTTP :80)
    if !req.path.starts_with("/api/") && req.path != "/api" {
        let resp = serve_static_www(&req, &shared.cfg.www_root, &req_id);
        let _ = if req.method == "HEAD" {
            resp.write_head_to(&mut stream)
        } else {
            resp.write_to(&mut stream)
        };
        return;
    }

    // SSE long-lived streaming endpoint (over both UDS and direct TCP)
    if req.method == "GET" && req.path == "/api/stream" {
        let _ = stream.set_read_timeout(None);
        handle_sse_stream(stream, &req, &req_id, shared);
        return;
    }

    let resp = dispatch_rest(
        &req,
        &req_id,
        shared,
        trusted_forwarded_host.as_deref(),
        trusted_proxy_peer,
        client_peer_ip.as_deref(),
    );
    let _ = if req.method == "HEAD" {
        resp.write_head_to(&mut stream)
    } else {
        resp.write_to(&mut stream)
    };
}

fn handle_sse_stream(
    mut stream: ConnStream,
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
                    "valid session cookie required for /api/stream",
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

    let topics_param = req.query_param("topics");
    let topics_mask = match topics_param {
        Some(raw) => parse_topics_csv(raw),
        None => TOPIC_DEFAULT_LEGACY,
    };

    let sub = match shared
        .sse
        .subscribe_with_topics(session_id, last_event_id, topics_mask)
    {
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

    if topics_param.is_some() {
        let mut hw = JsonWriter::with_capacity(128);
        hw.begin_obj();
        hw.kv_u64("stream_id", sub.sub_id());
        hw.key("topics");
        hw.begin_arr();
        for name in format_topics_list(topics_mask) {
            hw.val_str(name);
        }
        hw.end_arr();
        hw.end_obj();
        let hello = format!("event: stream.hello\ndata: {}\n\n", hw.into_string());
        if stream.write_all(hello.as_bytes()).is_err() || stream.flush().is_err() {
            return;
        }
    }

    // Immediate zero-fork bootstrap push ONLY for subscribed topics on fresh EventSource sessions.
    if last_event_id.is_none() && (topics_mask & (TOPIC_OVERVIEW | TOPIC_CLIENTS)) != 0 {
        let sysroot = shared.snapshots.sysroot();
        let board = BoardCapabilities::detect(sysroot);
        let head_id = shared.sse.next_event_id().saturating_sub(1);
        if (topics_mask & TOPIC_OVERVIEW) != 0 {
            let ov_payload = build_overview_payload_json(shared, sysroot, monotonic_ms());
            let ov_frame = format_bootstrap_sse_frame("overview.delta", &ov_payload, head_id);
            if stream.write_all(ov_frame.as_bytes()).is_err() || stream.flush().is_err() {
                return;
            }
        }
        if (topics_mask & TOPIC_CLIENTS) != 0 {
            let cl_payload =
                build_clients_list_json(sysroot, &shared.tx_state_dir, &shared.hw_slots, &board);
            let cl_frame = format_bootstrap_sse_frame("clients.delta", &cl_payload, head_id);
            if stream.write_all(cl_frame.as_bytes()).is_err() || stream.flush().is_err() {
                return;
            }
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

fn dispatch_rest(
    req: &HttpRequest,
    req_id: &str,
    shared: &Arc<SharedState>,
    trusted_forwarded_host: Option<&str>,
    allow_proxy_host: bool,
    client_peer_ip: Option<&str>,
) -> HttpResponse {
    let now_sec = realtime_sec();
    let now_ms = monotonic_ms();
    let forwarded_https = req.is_forwarded_https();
    let expected_https = forwarded_https || shared.auth.config().secure_cookie;
    let sysroot = shared.snapshots.sysroot();

    // 1. Unauthenticated liveness/readiness probe (consumed by P0-09 `zte-ota` ControlPlaneHealthProbe)
    if req.method == "GET" && (req.path == "/api/healthz" || req.path == "/api/health") {
        let bb_len = shared.blackbox.lock().unwrap().ring().len();
        let payload = build_healthz_payload(
            sysroot,
            &shared.cfg.boot_id,
            shared.sse.active_clients(),
            bb_len,
            now_ms,
        );
        return HttpResponse::json(200, payload);
    }

    // 2. Authentication endpoints
    if req.method == "POST" && req.path == "/api/auth/login" {
        if let Err(err) = validate_same_origin_with_proxy(
            req.effective_host(),
            trusted_forwarded_host,
            expected_https,
            req.header("origin"),
            req.header("referer"),
            req.header("sec-fetch-site"),
            allow_proxy_host,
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
        return match shared.auth.login_with_ip(
            &user,
            &pass,
            client_peer_ip.unwrap_or("unknown"),
            now_sec,
        ) {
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
            Err(err) => {
                let msg = if matches!(err, crate::auth::AuthError::TooManyRequests) {
                    "too many failed login attempts, try again later"
                } else {
                    "invalid username or password"
                };
                HttpResponse::error_json_reason(
                    err.status_code(),
                    err.code_str(),
                    msg,
                    req_id,
                    err.reason_str(),
                )
            }
        };
    }

    if req.method == "GET" && (req.path == "/api/auth/status" || req.path == "/api/auth/session") {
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

    // 3. Enforce session authentication for all protected /api/* routes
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

    // 4. Enforce reverse-proxy-aware Origin/Host + CSRF + replay-mode read-only guard on all mutating methods
    let is_mutating = matches!(req.method.as_str(), "POST" | "PUT" | "PATCH" | "DELETE");
    if is_mutating {
        if let Some(ref session) = session_opt {
            if let Err(err) = shared.auth.validate_write_guard_with_proxy(
                session,
                req.effective_host(),
                trusted_forwarded_host,
                expected_https,
                req.header("origin"),
                req.header("referer"),
                req.header("sec-fetch-site"),
                allow_proxy_host,
                req.header(CSRF_HEADER_NAME),
                if req.path == "/api/auth/logout" || req.path == "/api/stream/topics" {
                    None
                } else {
                    req.header("x-ferro-view-mode")
                },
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
    if req.method == "POST" && req.path == "/api/auth/logout" {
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

    // 5c. Dynamic per-stream SSE topic switching (0 reconnects, 0 viewers = 0 CPU)
    if req.method == "POST" && req.path == "/api/stream/topics" {
        let body_str = std::str::from_utf8(&req.body).unwrap_or("");
        let topics_mask = parse_topics_json(body_str).unwrap_or(0);
        let stream_id = extract_json_u64(body_str, "stream_id");
        let refresh = extract_json_bool(body_str, "refresh").unwrap_or(false);
        let sess_id = session_opt
            .as_ref()
            .map(|s| s.session_id.as_str())
            .unwrap_or("anonymous");
        let updated = shared
            .sse
            .update_session_topics(sess_id, stream_id, topics_mask, refresh);
        let mut w = JsonWriter::with_capacity(256);
        w.begin_obj();
        w.kv_bool("ok", true);
        w.kv_u64("updated", updated as u64);
        w.key("topics");
        w.begin_arr();
        for name in format_topics_list(topics_mask) {
            w.val_str(name);
        }
        w.end_arr();
        w.end_obj();
        return HttpResponse::json(200, w.into_string());
    }

    // 5b. Set / change admin password (requires valid session + Origin + CSRF + non-replay)
    if req.method == "POST" && req.path == "/api/auth/password" {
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
        return match shared.auth.set_password_keeping_session(
            &new_password,
            session_opt.as_ref().map(|s| s.session_id.as_str()),
        ) {
            Ok(revoked_ids) => {
                let mut disconnected_sse = 0usize;
                for sid in &revoked_ids {
                    disconnected_sse += shared.sse.disconnect_session(sid);
                }
                let mut w = JsonWriter::with_capacity(128);
                w.begin_obj();
                w.kv_bool("ok", true);
                w.kv_bool("password_empty", shared.auth.is_password_empty());
                w.kv_u64("revoked_sessions", revoked_ids.len() as u64);
                w.kv_u64("disconnected_sse", disconnected_sse as u64);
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
    if let Some(rest) = req.path.strip_prefix("/api/clients/") {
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
        if let Some(sid) = req.path.strip_prefix("/api/security/sessions/") {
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
        if let Some(rest) = req.path.strip_prefix("/api/system/services/") {
            if let Some((svc, action)) = rest.split_once('/') {
                if !svc.is_empty() && !action.is_empty() && !action.contains('/') {
                    return handle_system_service_action(svc, action, sysroot, &board, req_id);
                }
            }
        }
        if let Some(rest) = req.path.strip_prefix("/api/lab/experiments/") {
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
        if let Some(rest) = req.path.strip_prefix("/api/tasks/") {
            if let Some(task_id) = rest.strip_suffix("/cancel") {
                if !task_id.is_empty() && !task_id.contains('/') {
                    return handle_task_cancel(task_id, &shared.tx_state_dir, &board, req_id);
                }
            }
        }
    }

    if req.method == "GET" {
        if let Some(task_id) = req.path.strip_prefix("/api/tasks/") {
            if !task_id.is_empty() && !task_id.contains('/') {
                return handle_task_get(task_id, &shared.tx_state_dir, &board, req_id);
            }
        }
    }

    // 7. Full deterministic static `/api/...` routes
    match (req.method.as_str(), req.path.as_str()) {
        // --- Overview & Capabilities & Blackbox/Flight ---
        ("GET", "/api/overview") | ("GET", "/api/xray") => {
            HttpResponse::json(200, build_overview_payload_json(shared, sysroot, now_ms))
        }
        ("GET", "/api/overview/radar") => {
            HttpResponse::json(200, crate::live_hw::fetch_latency_radar_json(sysroot))
        }
        ("GET", "/api/overview/connections") => handle_overview_connections(req, sysroot, &board),
        ("GET", "/api/capabilities") => {
            let mut w = JsonWriter::with_capacity(1024);
            board.write_json(&mut w);
            HttpResponse::json(200, w.into_string())
        }
        ("GET", "/api/blackbox/frames")
        | ("GET", "/api/flight/timeline")
        | ("GET", "/api/flight/window") => {
            let since_seq = req
                .query_param("since_seq")
                .and_then(|v| v.parse::<u64>().ok())
                .unwrap_or(0);
            let limit = req
                .query_param("limit")
                .and_then(|v| v.parse::<usize>().ok())
                .unwrap_or(120)
                .min(1024);
            let source_param = req.query_param("source");
            let raw = {
                let bb = shared.blackbox.lock().unwrap();
                let use_freeze = match source_param {
                    Some("freeze") => true,
                    Some("ring") => false,
                    _ => {
                        bb.has_freeze_frames()
                            && (bb.freeze().is_active() || bb.freeze().metadata().sealed)
                    }
                };
                bb.export_json_source(since_seq, limit, use_freeze)
            };
            HttpResponse::json(200, inject_board_into_json_obj(raw, &board))
        }
        ("GET", "/api/flight/events") => handle_flight_events(&shared.blackbox, &board),
        ("POST", "/api/blackbox/freeze")
        | ("POST", "/api/flight/freeze")
        | ("POST", "/api/flight/plan") => {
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
            w.kv_bool("sealed", meta.sealed);
            w.end_obj();
            HttpResponse::json(200, w.into_string())
        }
        ("POST", "/api/blackbox/freeze/seal") | ("POST", "/api/flight/freeze/seal") => {
            let meta = {
                let mut bb = shared.blackbox.lock().unwrap();
                bb.seal_freeze();
                bb.freeze().metadata().clone()
            };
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
            w.kv_bool("sealed", meta.sealed);
            w.end_obj();
            HttpResponse::json(200, w.into_string())
        }
        ("GET", "/api/blackbox/export") => {
            let source_param = req.query_param("source");
            let bb = shared.blackbox.lock().unwrap();
            let use_freeze = match source_param {
                Some("freeze") => true,
                Some("ring") => false,
                _ => {
                    bb.has_freeze_frames()
                        && (bb.freeze().is_active() || bb.freeze().metadata().sealed)
                }
            };
            if req.query_param("format") == Some("json") {
                let raw = bb.export_json_source(0, 1024, use_freeze);
                HttpResponse::json(200, inject_board_into_json_obj(raw, &board))
            } else {
                let bytes = bb.export_binary_source(use_freeze);
                HttpResponse::binary(200, bytes)
            }
        }

        // --- Unified Multi-Domain Transaction (`infra::tx` + `/api/network/tx/*` aliases) & OpenWrt Backup ---
        ("GET", "/api/tx/status") | ("GET", "/api/network/tx/status") => {
            handle_tx_status(sysroot, req_id)
        }
        ("POST", "/api/tx/confirm") | ("POST", "/api/network/tx/confirm") => {
            handle_tx_confirm(req, sysroot, &shared.sse, &board, req_id)
        }
        ("POST", "/api/tx/rollback") | ("POST", "/api/network/tx/rollback") => {
            handle_tx_rollback(req, sysroot, &shared.sse, &board, req_id)
        }
        ("GET", "/api/tx/ledger") => handle_tx_ledger(sysroot, &board),
        ("GET", "/api/system/backup") => handle_system_backup_status(sysroot, &board),
        ("GET", "/api/system/backup/archive") => {
            crate::domains_ops::handle_system_backup_archive(&board, req_id)
        }
        ("POST", "/api/system/backup/restore") => {
            crate::domains_ops::handle_system_backup_restore(req, &board, req_id)
        }

        // --- M2 WAN (`zte-npu-ctl` + `zwrt-netd` + OpenWrt UCI) ---
        ("GET", "/api/wan/multiwan") | ("GET", "/api/wan/lines") => {
            handle_wan_multiwan(sysroot, &board)
        }
        ("POST", "/api/wan/multiwan") => {
            crate::domains_net::handle_wan_interfaces_set_with_sysroot(
                req,
                shared.cfg.sysroot.as_deref(),
                &shared.tx_state_dir,
                &board,
                req_id,
            )
        }
        ("POST", "/api/wan/flush") => handle_wan_flush(req, sysroot, &board, req_id),
        ("POST", "/api/wan/multiwan/redial") => {
            handle_wan_multiwan_redial(req, sysroot, &shared.tx_state_dir, &board, req_id)
        }
        ("GET", "/api/wan/dial-log") => handle_wan_dial_log(req, sysroot, &board),
        ("GET", "/api/wan/mode") => crate::wan_mode::handle_wan_mode_get(sysroot, &board),
        ("POST", "/api/wan/mode") => {
            crate::wan_mode::handle_wan_mode_post(req, sysroot, &board, req_id)
        }
        ("GET", "/api/wan/pon") => handle_wan_pon_get(sysroot, &shared.tx_state_dir, &board),
        ("POST", "/api/wan/pon") => {
            handle_wan_pon_set_with_sysroot(req, sysroot, &shared.tx_state_dir, &board, req_id)
        }
        ("GET", "/api/wan/interfaces") => handle_wan_interfaces_get(sysroot, &board),
        ("POST", "/api/wan/interfaces") => {
            crate::domains_net::handle_wan_interfaces_set_with_sysroot(
                req,
                shared.cfg.sysroot.as_deref(),
                &shared.tx_state_dir,
                &board,
                req_id,
            )
        }
        ("GET", "/api/wan/ipv6") => handle_wan_ipv6(sysroot, &board),
        ("GET", "/api/wan/iptv") => handle_wan_iptv_get(sysroot, &shared.tx_state_dir, &board),
        ("POST", "/api/wan/iptv") => {
            handle_wan_iptv_set(req, &shared.tx_state_dir, &board, req_id)
        }
        ("GET", "/api/wan/tunnels") => handle_wan_tunnels(sysroot, &board),
        ("GET", "/api/wan/mwan-policy") => {
            crate::mwan_isp::handle_mwan_policy_get(sysroot, &board)
        }
        ("POST", "/api/wan/mwan-policy") => {
            crate::mwan_isp::handle_mwan_policy_post(req, sysroot, &board, req_id)
        }

        // --- M3 Clients ---
        ("GET", "/api/clients") | ("GET", "/api/clients/list") => {
            handle_clients_list(sysroot, &shared.tx_state_dir, &shared.hw_slots, &board)
        }
        ("GET", "/api/clients/policy") => handle_clients_policy(sysroot, &board),
        ("GET", "/api/clients/groups") => handle_clients_groups(sysroot, &board),
        ("POST", "/api/clients/groups") => {
            handle_clients_groups_post(req, sysroot, &board, req_id)
        }

        // --- M4 Traffic (32-Slot HW Rate Limits, QoS, Apps Override, Lowlat, Routing) ---
        ("GET", "/api/traffic/limits") => handle_traffic_limits_get(&shared.hw_slots, &board),
        ("POST", "/api/traffic/limits") => {
            handle_traffic_limits_set(req, &shared.hw_slots, &board, None, req_id)
        }
        ("DELETE", "/api/traffic/limits") => {
            handle_traffic_limits_delete(req, &shared.hw_slots, req_id)
        }
        ("GET", "/api/traffic/routing") => {
            let (_, gen, _) = read_tx_health(sysroot);
            handle_policy_metadata(gen, &board)
        }
        ("POST", "/api/traffic/routing") => {
            handle_traffic_routing_set(req, &shared.tx_state_dir, &board, req_id)
        }
        ("GET", "/api/traffic/qos") => {
            handle_traffic_qos_get(sysroot, &shared.tx_state_dir, &board)
        }
        ("POST", "/api/traffic/qos") => {
            handle_traffic_qos_set(req, &shared.tx_state_dir, &board, req_id)
        }
        ("GET", "/api/traffic/apps") => {
            handle_traffic_apps_get(sysroot, &shared.tx_state_dir, &board)
        }
        ("POST", "/api/traffic/apps/override") => {
            handle_traffic_apps_override(req, &shared.tx_state_dir, &board, false, req_id)
        }
        ("DELETE", "/api/traffic/apps/override") => {
            handle_traffic_apps_override(req, &shared.tx_state_dir, &board, true, req_id)
        }
        ("GET", "/api/traffic/lowlat") => handle_traffic_lowlat(sysroot, &board),
        ("GET", "/api/traffic/history") => {
            crate::traffic_stats::handle_traffic_history_get(req, sysroot, &board)
        }
        ("POST", "/api/traffic/history") => {
            crate::traffic_stats::handle_traffic_history_post(req, sysroot, &board, req_id)
        }
        ("GET", "/api/traffic/history/export") => {
            crate::traffic_stats::handle_traffic_history_export(req, sysroot)
        }
        ("GET", "/api/traffic/ikuai") => crate::ikuai_ctrl::handle_ikuai_get(sysroot, &board),
        ("POST", "/api/traffic/ikuai") => {
            crate::ikuai_ctrl::handle_ikuai_post(req, sysroot, &board, req_id)
        }

        // --- M5 Wireless & FTTR ---
        ("GET", "/api/wireless/radios") | ("GET", "/api/wireless/wifi7") => {
            handle_wireless_radios_get(sysroot, &board)
        }
        ("POST", "/api/wireless/radios") | ("POST", "/api/wireless/radios/reload") => {
            handle_wireless_state_post_with_sysroot(
                "radios",
                req,
                sysroot,
                &shared.tx_state_dir,
                &board,
                req_id,
            )
        }
        ("GET", "/api/wireless/ssids") => handle_wireless_ssids_get(sysroot, &board),
        ("POST", "/api/wireless/ssids") => {
            handle_wireless_state_post_with_sysroot(
                "ssids",
                req,
                sysroot,
                &shared.tx_state_dir,
                &board,
                req_id,
            )
        }
        ("GET", "/api/wireless/mesh") => handle_wireless_mesh_get(sysroot, &board),
        ("POST", "/api/wireless/mesh") => {
            crate::zmesh::handle_wireless_mesh_post(req, sysroot, &shared.tx_state_dir, &board, req_id)
        }
        ("GET", "/api/wireless/roaming") | ("GET", "/api/wireless/roam") => {
            handle_wireless_roaming_get(sysroot, &board)
        }
        ("POST", "/api/wireless/roaming") => {
            handle_wireless_state_post_with_sysroot(
                "roaming",
                req,
                sysroot,
                &shared.tx_state_dir,
                &board,
                req_id,
            )
        }
        ("GET", "/api/wireless/spectrum") => handle_wireless_spectrum(sysroot, &board),
        ("GET", "/api/wireless/fttr") => handle_fttr_status(sysroot, &board),
        ("POST", "/api/wireless/fttr/laser") => handle_fttr_laser_req(req, sysroot, &board, req_id),
        ("POST", "/api/wireless/fttr/onu") => handle_fttr_onu_action(req, sysroot, &board, req_id),
        ("GET", "/api/wireless/fttr/mib") => handle_fttr_mib_get(req, sysroot, &board, req_id),

        // --- M6 Security & VPN ---
        ("GET", "/api/security/firewall") => {
            let (_, gen, _) = read_tx_health(sysroot);
            handle_security_firewall_get(sysroot, gen, &board)
        }
        ("POST", "/api/security/firewall") => {
            handle_security_firewall_post(req, &shared.tx_state_dir, &board, req_id)
        }
        ("GET", "/api/security/nat") => {
            handle_security_nat_get(sysroot, &shared.tx_state_dir, &board)
        }
        ("POST", "/api/security/nat") => {
            handle_security_nat_post(req, &shared.tx_state_dir, &board, req_id)
        }
        ("GET", "/api/security/rules") => {
            handle_security_rules_get(sysroot, &shared.tx_state_dir, &board)
        }
        ("POST", "/api/security/rules") => {
            handle_security_rules_mut(req, &shared.tx_state_dir, &board, false, req_id)
        }
        ("DELETE", "/api/security/rules") => {
            handle_security_rules_mut(req, &shared.tx_state_dir, &board, true, req_id)
        }
        ("GET", "/api/security/ipsets") => handle_security_ipsets(sysroot, &board),
        ("GET", "/api/security/nftables") => {
            let (_, gen, _) = read_tx_health(sysroot);
            handle_security_nftables(sysroot, gen, &board)
        }
        ("GET", "/api/security/ipsec") | ("GET", "/api/security/vpn") => {
            handle_security_ipsec_get(sysroot, &shared.tx_state_dir, &board)
        }
        ("POST", "/api/security/ipsec") => {
            handle_security_ipsec_post(req, &shared.tx_state_dir, &board, req_id)
        }
        ("GET", "/api/security/ipsec-gw") => {
            crate::ipsec_gw::handle_security_ipsec_gw_get(sysroot, &board)
        }
        ("POST", "/api/security/ipsec-gw") => {
            crate::ipsec_gw::handle_security_ipsec_gw_post(req, sysroot, &board, req_id)
        }
        ("POST", "/api/security/vpn/pd0-reclaim") => {
            handle_security_pd0_reclaim(&shared.tx_state_dir, &board, req_id)
        }
        ("GET", "/api/security/wireguard") => {
            crate::wireguard::handle_security_wireguard_get(sysroot, &board)
        }
        ("POST", "/api/security/wireguard") => {
            crate::wireguard::handle_security_wireguard_post(req, sysroot, &board, req_id)
        }
        ("GET", "/api/security/ddnsto") => {
            crate::ddnsto::handle_security_ddnsto_get(sysroot, &board)
        }
        ("POST", "/api/security/ddnsto") => {
            crate::ddnsto::handle_security_ddnsto_post(req, sysroot, &board, req_id)
        }
        ("GET", "/api/security/ddnsto/logs") => {
            crate::ddnsto::handle_security_ddnsto_logs(sysroot, &board)
        }
        ("GET", "/api/security/portal") => {
            crate::gateway_opt::handle_portal_admin_get(sysroot, &board)
        }
        ("POST", "/api/security/portal") => {
            crate::gateway_opt::handle_portal_admin_post_with_peer(
                req,
                client_peer_ip,
                sysroot,
                &board,
                req_id,
            )
        }
        ("GET", "/api/security/pppoe-server") => {
            crate::gateway_opt::handle_pppoe_server_get(sysroot, &board)
        }
        ("POST", "/api/security/pppoe-server") => {
            crate::gateway_opt::handle_pppoe_server_post(req, sysroot, &board, req_id)
        }
        ("GET", "/api/security/access") | ("GET", "/api/security/ssh") => {
            handle_security_access_get(sysroot, &shared.auth, &board)
        }
        ("POST", "/api/security/access") | ("POST", "/api/security/ssh") => {
            handle_security_access_post(req, sysroot, &board, req_id)
        }
        ("GET", "/api/security/sessions") => handle_security_sessions_get(
            &shared.auth,
            now_sec,
            session_opt.as_ref().map(|s| s.session_id.as_str()),
            &board,
        ),
        ("GET", "/api/security/upnp") | ("GET", "/api/services/upnp") => {
            handle_upnp_get(sysroot, &shared.tx_state_dir, &board)
        }
        ("POST", "/api/services/upnp") => {
            handle_upnp_post(req, &shared.tx_state_dir, &board, req_id)
        }

        // --- M7 Services & Storage ---
        ("GET", "/api/services/lan") => handle_services_lan(sysroot, &board),
        ("GET", "/api/services/dhcp") => {
            handle_services_dhcp_get(sysroot, &shared.tx_state_dir, &board)
        }
        ("POST", "/api/services/dhcp") => {
            handle_services_dhcp_post(req, &shared.tx_state_dir, &board, req_id)
        }
        ("GET", "/api/services/dns") => {
            handle_services_dns_get(sysroot, &shared.tx_state_dir, &board)
        }
        ("POST", "/api/services/dns") => {
            handle_services_dns_post(req, &shared.tx_state_dir, &board, req_id)
        }
        ("GET", "/api/services/routes") => {
            handle_services_routes_get(sysroot, &shared.tx_state_dir, &board)
        }
        ("POST", "/api/services/routes") => {
            handle_services_routes_post(req, &shared.tx_state_dir, &board, req_id)
        }
        ("GET", "/api/services/devices") | ("GET", "/api/services/netports") => {
            handle_services_netports(sysroot, &board)
        }
        ("GET", "/api/services/ddns") | ("GET", "/api/services/apps") => {
            handle_services_ddns_get(sysroot, &board)
        }
        ("POST", "/api/services/ddns") => {
            handle_services_ddns_post(req, &shared.tx_state_dir, &board, req_id)
        }
        ("GET", "/api/services/storage")
        | ("GET", "/api/storage/disks")
        | ("GET", "/api/storage/mounts")
        | ("GET", "/api/storage/cifs")
        | ("GET", "/api/storage/smart")
        | ("GET", "/api/storage/raid") => {
            crate::storage_ksmbd::handle_services_storage_get(sysroot, &board)
        }
        ("POST", "/api/services/storage") | ("POST", "/api/storage/tasks") => {
            crate::storage_ksmbd::handle_services_storage_post(req, sysroot, &board, req_id)
        }
        ("GET", "/api/services/socat") => {
            crate::socat::handle_services_socat_get(sysroot, &board)
        }
        ("POST", "/api/services/socat") => {
            crate::socat::handle_services_socat_post(req, sysroot, &board, req_id)
        }
        ("GET", "/api/services/filetransfer") => {
            crate::storage_ksmbd::handle_services_filetransfer_get(req, sysroot, &board, req_id)
        }
        ("POST", "/api/services/filetransfer") => {
            crate::storage_ksmbd::handle_services_filetransfer_post(req, sysroot, &board, req_id)
        }
        ("GET", "/api/services/tools") | ("GET", "/api/services/ttyd") => {
            handle_services_tools_get(sysroot, &shared.tx_state_dir, &board)
        }
        ("POST", "/api/services/tools")
        | ("POST", "/api/services/tools/run")
        | ("POST", "/api/services/wol") => {
            handle_services_tools_run(req, &shared.tx_state_dir, &board, req_id)
        }
        ("GET", "/api/services/files") => handle_services_files(sysroot, &board),

        // --- M8 Ferro Lab (Statistical Non-AI Experiments & HW Diagnostics) ---
        ("GET", "/api/lab/ab")
        | ("GET", "/api/lab/experiments")
        | ("GET", "/api/lab/probe")
        | ("GET", "/api/lab/verdicts") => handle_lab_ab_get(&shared.tx_state_dir, &board),
        ("POST", "/api/lab/ab") | ("POST", "/api/lab/probe/report") => {
            handle_lab_ab_post(req, &shared.tx_state_dir, &board, req_id)
        }
        ("GET", "/api/lab/hwdiag") => {
            handle_lab_hwdiag(sysroot, &shared.hw_slots, &shared.snapshots, &board)
        }

        // --- M9 System Maintenance & Single-UBI OTA (`zte-ota`) ---
        ("GET", "/api/system/setup/audit") => handle_setup_audit(sysroot, &board),
        ("POST", "/api/system/setup/optimize") => {
            handle_setup_optimize(req, sysroot, &shared.tx_state_dir, &board, req_id)
        }
        ("GET", "/api/system/general")
        | ("GET", "/api/system/setup")
        | ("GET", "/api/system/resources")
        | ("GET", "/api/system/maintenance") => handle_system_general_get(sysroot, &board),
        ("POST", "/api/system/general") => {
            handle_system_general_post(req, &shared.tx_state_dir, &board, req_id)
        }
        ("GET", "/api/system/services") => handle_system_services_get(sysroot, &board),
        ("POST", "/api/system/services") => {
            handle_system_general_post(req, &shared.tx_state_dir, &board, req_id)
        }
        ("GET", "/api/system/cron") => handle_system_cron_get(sysroot, &board),
        ("POST", "/api/system/cron") => {
            handle_system_cron_post(req, sysroot, &board, req_id)
        }
        ("GET", "/api/system/processes") => handle_system_processes(sysroot, &board),
        ("POST", "/api/system/processes") => {
            HttpResponse::error_json(405, "METHOD_NOT_ALLOWED", "use GET for /api/system/processes", req_id)
        }
        ("GET", "/api/system/logs") => handle_system_logs(sysroot, false, &board),
        ("POST", "/api/system/logs") => {
            HttpResponse::error_json(405, "METHOD_NOT_ALLOWED", "use GET for /api/system/logs", req_id)
        }
        ("GET", "/api/system/dmesg") => handle_system_logs(sysroot, true, &board),
        ("GET", "/api/system/packages/restore") => {
            crate::pkg_mgr::handle_system_packages_restore_get(sysroot, &board)
        }
        ("GET", "/api/system/packages")
        | ("GET", "/api/system/repos")
        | ("GET", "/api/system/compat")
        | ("GET", "/api/system/extensions") => {
            crate::pkg_mgr::handle_system_packages_get(sysroot, &board)
        }
        ("POST", "/api/system/packages") | ("POST", "/api/system/extensions") => {
            crate::pkg_mgr::handle_system_packages_post(req, sysroot, &board, req_id)
        }
        ("POST", "/api/system/packages/upload") => {
            crate::pkg_mgr::handle_system_packages_upload(req, sysroot, &board, req_id)
        }
        ("GET", "/api/system/app-config") => {
            crate::app_store::handle_app_config_get(req, sysroot, &board)
        }
        ("POST", "/api/system/app-config") => {
            crate::app_store::handle_app_config_post(req, sysroot, &board, req_id)
        }
        ("POST", "/api/system/app-config/mihomo-upload") => {
            let Some(session) = session_opt.as_ref() else {
                return HttpResponse::error_json(401, "UNAUTHORIZED", "请先登录管理界面", req_id);
            };
            crate::app_store::handle_mihomo_upload(
                req, sysroot, req_id, crate::crypto::sha256(session.session_id.as_bytes()),
            )
        }
        ("POST", "/api/system/reboot") => {
            handle_system_power_action("reboot", req, &board, req_id)
        }
        ("POST", "/api/system/factory-reset") => {
            handle_system_power_action("factory-reset", req, &board, req_id)
        }
        ("GET", "/api/system/ota") | ("GET", "/api/ota/status") => {
            handle_ota_status_req(req, sysroot, &board)
        }
        ("POST", "/api/system/ota/apply") => handle_ota_apply_guard(req, sysroot, &board, req_id),
        ("POST", "/api/system/ota/upload") => handle_system_ota_upload(req, &board, req_id),
        ("DELETE", "/api/system/ota/upload") => handle_system_ota_upload_clear(req_id),
        ("POST", "/api/system/ota/flash") => handle_system_ota_flash(req, &board, req_id),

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
            "POST /api/auth/login HTTP/1.1\r\nHost: 192.168.10.1\r\nOrigin: https://192.168.10.1\r\nX-Forwarded-Proto: https\r\nContent-Length: {}\r\n\r\n{}",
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
            "GET /api/stream HTTP/1.1\r\nHost: 192.168.10.1\r\nAccept: text/event-stream\r\nCookie: {cookie}\r\n\r\n"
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

        // 1. Unauthenticated /api/auth/status & /api/auth/session report password_empty: true
        for ep in ["/api/auth/status", "/api/auth/session"] {
            let r = send(&format!("GET {ep} HTTP/1.1\r\nHost: 192.168.10.1\r\n\r\n"));
            assert!(r.starts_with("HTTP/1.1 200 OK"), "{r}");
            assert!(r.contains(r#""password_empty":true"#), "{r}");
            assert!(r.contains(r#""authenticated":false"#), "{r}");
            assert!(r.contains(r#""username":"root""#), "{r}");
        }

        // 2. Non-empty wrong password rejected even when shadow hash is empty
        let bad_body = r#"{"username":"root","password":"wrong"}"#;
        let bad_login = send(&format!(
            "POST /api/auth/login HTTP/1.1\r\nHost: 192.168.10.1\r\nOrigin: https://192.168.10.1\r\nX-Forwarded-Proto: https\r\nContent-Length: {}\r\n\r\n{}",
            bad_body.len(),
            bad_body
        ));
        assert!(bad_login.starts_with("HTTP/1.1 401"), "{bad_login}");

        // 3. Empty password login succeeds and returns password_empty: true + cookie + csrf
        let ok_body = r#"{"username":"root","password":""}"#;
        let ok_login = send(&format!(
            "POST /api/auth/login HTTP/1.1\r\nHost: 192.168.10.1\r\nOrigin: https://192.168.10.1\r\nX-Forwarded-Proto: https\r\nContent-Length: {}\r\n\r\n{}",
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

        // 4. POST /api/auth/password without CSRF rejected (403)
        let pw_body = r#"{"new_password":"FerroAdmin2026!","current_password":""}"#;
        let no_csrf = send(&format!(
            "POST /api/auth/password HTTP/1.1\r\nHost: 192.168.10.1\r\nOrigin: https://192.168.10.1\r\nX-Forwarded-Proto: https\r\nCookie: {cookie}\r\nContent-Length: {}\r\n\r\n{}",
            pw_body.len(),
            pw_body
        ));
        assert!(no_csrf.starts_with("HTTP/1.1 403"), "{no_csrf}");

        // 5. POST /api/auth/password with CSRF succeeds, sets shadow hash, keeps session alive, never echoes password
        let set_pw = send(&format!(
            "POST /api/auth/password HTTP/1.1\r\nHost: 192.168.10.1\r\nOrigin: https://192.168.10.1\r\nX-Forwarded-Proto: https\r\nCookie: {cookie}\r\nX-Ferro-CSRF: {csrf}\r\nContent-Length: {}\r\n\r\n{}",
            pw_body.len(),
            pw_body
        ));
        assert!(set_pw.starts_with("HTTP/1.1 200 OK"), "{set_pw}");
        assert!(set_pw.contains(r#""ok":true"#), "{set_pw}");
        assert!(set_pw.contains(r#""password_empty":false"#), "{set_pw}");
        assert!(!set_pw.contains("FerroAdmin2026!"), "plaintext password echoed!");

        // 6. Existing session still works for /api/wan/dial-log & /api/wan/multiwan/redial
        let dl = send(&format!(
            "GET /api/wan/dial-log HTTP/1.1\r\nHost: 192.168.10.1\r\nCookie: {cookie}\r\n\r\n"
        ));
        assert!(dl.starts_with("HTTP/1.1 200 OK"), "{dl}");
        assert!(dl.contains("[REDACTED]"), "{dl}");
        assert!(!dl.contains("HiddenPass!"));

        let rd_body = r#"{"logical_wan":"wan"}"#;
        let rd = send(&format!(
            "POST /api/wan/multiwan/redial HTTP/1.1\r\nHost: 192.168.10.1\r\nOrigin: https://192.168.10.1\r\nX-Forwarded-Proto: https\r\nCookie: {cookie}\r\nX-Ferro-CSRF: {csrf}\r\nContent-Length: {}\r\n\r\n{}",
            rd_body.len(),
            rd_body
        ));
        assert!(rd.starts_with("HTTP/1.1 200 OK"), "{rd}");
        assert!(rd.contains(r#""redial_ok":true"#), "{rd}");

        let wm = send(&format!(
            "GET /api/wan/mode HTTP/1.1\r\nHost: 192.168.10.1\r\nCookie: {cookie}\r\n\r\n"
        ));
        assert!(wm.starts_with("HTTP/1.1 200 OK"), "{wm}");
        assert!(wm.contains(r#""mode":"router""#), "{wm}");

        let dd = send(&format!(
            "GET /api/security/ddnsto HTTP/1.1\r\nHost: 192.168.10.1\r\nCookie: {cookie}\r\n\r\n"
        ));
        assert!(dd.starts_with("HTTP/1.1 200 OK"), "{dd}");
        assert!(dd.contains(r#""installed":false"#), "{dd}");

        let igw = send(&format!(
            "GET /api/security/ipsec-gw HTTP/1.1\r\nHost: 192.168.10.1\r\nCookie: {cookie}\r\n\r\n"
        ));
        assert!(igw.starts_with("HTTP/1.1 200 OK"), "{igw}");
        assert!(igw.contains(r#""installed":false"#), "{igw}");

        for ep in [
            "/api/services/storage",
            "/api/services/socat",
            "/api/services/filetransfer",
            "/api/system/packages",
            "/api/system/extensions",
            "/api/security/wireguard",
        ] {
            let r = send(&format!(
                "GET {ep} HTTP/1.1\r\nHost: 192.168.10.1\r\nCookie: {cookie}\r\n\r\n"
            ));
            assert!(r.starts_with("HTTP/1.1 200 OK"), "{ep}: {r}");
        }

        // 7. Old empty password login is now rejected; new password succeeds; subsequent password change requires current_password
        let empty_again = send(&format!(
            "POST /api/auth/login HTTP/1.1\r\nHost: 192.168.10.1\r\nOrigin: https://192.168.10.1\r\nX-Forwarded-Proto: https\r\nContent-Length: {}\r\n\r\n{}",
            ok_body.len(),
            ok_body
        ));
        assert!(empty_again.starts_with("HTTP/1.1 401"), "{empty_again}");

        let wrong_cur = r#"{"new_password":"NextPass2027!","current_password":"bad"}"#;
        let ch_bad = send(&format!(
            "POST /api/auth/password HTTP/1.1\r\nHost: 192.168.10.1\r\nOrigin: https://192.168.10.1\r\nX-Forwarded-Proto: https\r\nCookie: {cookie}\r\nX-Ferro-CSRF: {csrf}\r\nContent-Length: {}\r\n\r\n{}",
            wrong_cur.len(),
            wrong_cur
        ));
        assert!(ch_bad.starts_with("HTTP/1.1 403"), "{ch_bad}");

        let new_login_body = r#"{"username":"root","password":"FerroAdmin2026!"}"#;
        let new_login = send(&format!(
            "POST /api/auth/login HTTP/1.1\r\nHost: 192.168.10.1\r\nOrigin: https://192.168.10.1\r\nX-Forwarded-Proto: https\r\nContent-Length: {}\r\n\r\n{}",
            new_login_body.len(),
            new_login_body
        ));
        assert!(new_login.starts_with("HTTP/1.1 200 OK"), "{new_login}");
        assert!(new_login.contains(r#""password_empty":false"#), "{new_login}");

        handle.stop();
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn tcp_http_static_gz_traversal_guard_api_v2_compat_and_anti_spoof_xfp() {
        use std::os::unix::fs::symlink;

        let dir = PathBuf::from(format!("/tmp/fa4_tcp_http_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let sys = dir.join("sys");
        let www = dir.join("www");
        let ferro = www.join("ferro");
        fs::create_dir_all(sys.join("proc/device-tree")).unwrap();
        fs::create_dir_all(sys.join("proc/sys/kernel/random")).unwrap();
        fs::create_dir_all(ferro.join("sub")).unwrap();
        fs::write(sys.join("proc/device-tree/compatible"), b"zte,g100s-17n3\0").unwrap();
        fs::write(sys.join("proc/sys/kernel/random/boot_id"), "boot-tcp-test\n").unwrap();
        fs::write(
            sys.join("proc/meminfo"),
            "MemTotal:        405504 kB\nMemAvailable:    256000 kB\n",
        )
        .unwrap();

        // Static fixture + pre-compressed `.gz` + outside secret + symlinks
        fs::write(ferro.join("index.html"), "<!doctype html><title>Ferro</title>").unwrap();
        fs::write(ferro.join("main.js"), "console.log('plain');").unwrap();
        let fake_gz: &[u8] = b"\x1f\x8b\x08\x00FAKE_PRECOMPRESSED_GZ";
        fs::write(ferro.join("main.js.gz"), fake_gz).unwrap();
        fs::write(ferro.join(".env"), "SECRET=1").unwrap();
        fs::write(www.join("outside.txt"), "TOP_SECRET_OUTSIDE").unwrap();
        symlink(www.join("outside.txt"), ferro.join("escape.txt")).unwrap();
        fs::write(ferro.join("escape_gz.js"), "console.log('ok');").unwrap();
        symlink(www.join("outside.txt"), ferro.join("escape_gz.js.gz")).unwrap();

        let mut auth = AuthConfig::for_test_only("root", "TcpHttpPass!");
        auth.secure_cookie = false; // simulates `--allow-http` on direct TCP :80

        let sock = dir.join("apid.sock");
        let cfg = ApidConfig {
            socket_path: sock,
            listen_http: Some("127.0.0.1:0".to_string()),
            www_root: www.clone(),
            sysroot: Some(sys),
            auth,
            blackbox_interval_ms: 100,
            sse_heartbeat_ms: 500,
            ..ApidConfig::default()
        };
        let handle = ApidServer::start(cfg).expect("start tcp+uds server");
        let tcp_addr = handle.tcp_local_addr().expect("tcp listener bound");

        let send_tcp_bytes = |raw_req: &str| -> Vec<u8> {
            let mut s = TcpStream::connect(tcp_addr).unwrap();
            s.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
            s.write_all(raw_req.as_bytes()).unwrap();
            let mut resp = Vec::new();
            let _ = s.read_to_end(&mut resp);
            resp
        };
        let send_tcp = |raw_req: &str| -> String {
            String::from_utf8_lossy(&send_tcp_bytes(raw_req)).into_owned()
        };

        // 1. Redirects `/`, `/index.html`, `/ferro`, and query preservation
        for path in ["/", "/index.html", "/ferro"] {
            let r = send_tcp(&format!("GET {path} HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n"));
            assert!(r.starts_with("HTTP/1.1 302 Found"), "{path}: {r}");
            assert!(r.contains("\r\nLocation: /ferro/\r\n"), "{path}: {r}");
        }
        let rq = send_tcp("GET /?tab=wan HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n");
        assert!(rq.starts_with("HTTP/1.1 302 Found"), "{rq}");
        assert!(rq.contains("\r\nLocation: /ferro/?tab=wan\r\n"), "{rq}");

        // 2. `/ferro/` HTML + `.gz` zero-recompression negotiation + HEAD + 405
        let idx = send_tcp("GET /ferro/ HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n");
        assert!(idx.starts_with("HTTP/1.1 200 OK"), "{idx}");
        assert!(idx.contains("Content-Type: text/html; charset=utf-8\r\n"), "{idx}");
        assert!(idx.contains("Cache-Control: no-cache\r\n"), "{idx}");
        assert!(idx.contains("<title>Ferro</title>"), "{idx}");

        let js_gz = send_tcp_bytes(
            "GET /ferro/main.js HTTP/1.1\r\nHost: 127.0.0.1\r\nAccept-Encoding: gzip, deflate\r\n\r\n",
        );
        let split_pos = js_gz.windows(4).position(|w| w == b"\r\n\r\n").unwrap();
        let gz_head = std::str::from_utf8(&js_gz[..split_pos]).unwrap();
        let gz_body = &js_gz[split_pos + 4..];
        assert!(gz_head.starts_with("HTTP/1.1 200 OK"), "{gz_head}");
        assert!(
            gz_head.contains("Content-Type: application/javascript; charset=utf-8"),
            "{gz_head}"
        );
        assert!(gz_head.contains("Content-Encoding: gzip"), "{gz_head}");
        assert!(gz_head.contains("Vary: Accept-Encoding"), "{gz_head}");
        assert_eq!(gz_body, fake_gz);

        let js_plain = send_tcp(
            "GET /ferro/main.js HTTP/1.1\r\nHost: 127.0.0.1\r\nAccept-Encoding: gzip;q=0\r\n\r\n",
        );
        assert!(js_plain.starts_with("HTTP/1.1 200 OK"), "{js_plain}");
        assert!(!js_plain.contains("Content-Encoding: gzip"), "{js_plain}");
        assert!(js_plain.ends_with("console.log('plain');"), "{js_plain}");

        let js_head = send_tcp("HEAD /ferro/main.js HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n");
        assert!(js_head.starts_with("HTTP/1.1 200 OK"), "{js_head}");
        assert!(js_head.contains("Content-Length: 21\r\n"), "{js_head}");
        assert!(js_head.ends_with("\r\n\r\n"), "HEAD must omit body: {js_head}");

        let post_static = send_tcp("POST /ferro/main.js HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n");
        assert!(post_static.starts_with("HTTP/1.1 405"), "{post_static}");

        // 3. Traversal, encoded traversal, hidden files, directory, and symlink escapes rejected
        let dir_req = send_tcp("GET /ferro/sub HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n");
        assert!(dir_req.starts_with("HTTP/1.1 404"), "{dir_req}");

        for bad_path in [
            "/ferro/../outside.txt",
            "/ferro/%2e%2e/outside.txt",
            "/ferro/.env",
            "/ferro/escape.txt",
        ] {
            let r = send_tcp(&format!("GET {bad_path} HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n"));
            assert!(r.starts_with("HTTP/1.1 403"), "{bad_path}: {r}");
            assert!(!r.contains("TOP_SECRET"), "{bad_path} leaked content!");
            assert!(!r.contains("SECRET=1"), "{bad_path} leaked hidden file!");
        }
        let gz_esc = send_tcp(
            "GET /ferro/escape_gz.js HTTP/1.1\r\nHost: 127.0.0.1\r\nAccept-Encoding: gzip\r\n\r\n",
        );
        assert!(gz_esc.starts_with("HTTP/1.1 403"), "{gz_esc}");
        assert!(!gz_esc.contains("TOP_SECRET"), "gzip symlink leaked content!");

        // 4. Canonical `/api/healthz` AND legacy `/api/v2/healthz` both work over TCP
        for ep in ["/api/healthz", "/api/v2/healthz"] {
            let r = send_tcp(&format!("GET {ep} HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n"));
            assert!(r.starts_with("HTTP/1.1 200 OK"), "{ep}: {r}");
            assert!(r.contains(r#""service":"ferro-apid""#), "{ep}: {r}");
        }

        // 5. Security Red Line #1: Direct TCP strips spoofed `X-Forwarded-Proto: https` &
        //    `X-Forwarded-Host: evil.invalid` so login validates against real `Host` + `http`
        //    and does NOT set `; Secure` on the session cookie!
        let login_body = r#"{"username":"root","password":"TcpHttpPass!"}"#;
        let login_resp = send_tcp(&format!(
            "POST /api/auth/login HTTP/1.1\r\n\
             Host: 127.0.0.1\r\n\
             Origin: http://127.0.0.1\r\n\
             X-Forwarded-Proto: https\r\n\
             X-Forwarded-Host: evil.invalid\r\n\
             X-Forwarded-For: 1.2.3.4\r\n\
             Content-Length: {}\r\n\r\n{}",
            login_body.len(),
            login_body
        ));
        assert!(login_resp.starts_with("HTTP/1.1 200 OK"), "{login_resp}");
        let set_cookie_line = login_resp
            .lines()
            .find(|l| l.to_ascii_lowercase().starts_with("set-cookie:"))
            .expect("Set-Cookie header");
        assert!(
            !set_cookie_line.contains("; Secure"),
            "direct TCP must ignore spoofed X-Forwarded-Proto: https -> {set_cookie_line}"
        );
        let cookie = set_cookie_line
            .split_once(':')
            .unwrap()
            .1
            .trim()
            .split(';')
            .next()
            .unwrap()
            .trim()
            .to_string();

        // 6. Legacy `/api/v2/stream` SSE works seamlessly over direct TCP
        let mut sse_s = TcpStream::connect(tcp_addr).unwrap();
        sse_s.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
        sse_s
            .write_all(
                format!(
                    "GET /api/v2/stream HTTP/1.1\r\nHost: 127.0.0.1\r\nAccept: text/event-stream\r\nCookie: {cookie}\r\n\r\n"
                )
                .as_bytes(),
            )
            .unwrap();
        sse_s.flush().unwrap();
        let mut reader = BufReader::new(sse_s);
        let mut saw_sse_hdr = false;
        let mut saw_overview = false;
        let mut line = String::new();
        for _ in 0..30 {
            line.clear();
            if reader.read_line(&mut line).unwrap_or(0) == 0 {
                break;
            }
            if line.contains("text/event-stream") {
                saw_sse_hdr = true;
            }
            if line.contains("event: overview.delta") {
                saw_overview = true;
                break;
            }
        }
        assert!(saw_sse_hdr, "TCP SSE must return text/event-stream");
        assert!(saw_overview, "TCP SSE must push bootstrap overview.delta");

        handle.stop();
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn tcp_remote_https_reverse_proxy_ddnsto_login_write_and_csrf_guards() {
        // Verify trusted proxy IP classification (loopback, RFC1918, CGNAT/Tailscale, ULA/link-local, IPv4-mapped IPv6 vs public)
        assert!(is_trusted_proxy_ip(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1))));
        assert!(is_trusted_proxy_ip(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 5))));
        assert!(is_trusted_proxy_ip(IpAddr::V4(Ipv4Addr::new(172, 16, 1, 2))));
        assert!(is_trusted_proxy_ip(IpAddr::V4(Ipv4Addr::new(192, 168, 10, 8))));
        assert!(is_trusted_proxy_ip(IpAddr::V4(Ipv4Addr::new(100, 100, 1, 1))));
        assert!(is_trusted_proxy_ip(IpAddr::V6(Ipv6Addr::LOCALHOST)));
        assert!(is_trusted_proxy_ip(IpAddr::V6("::ffff:127.0.0.1".parse().unwrap())));
        assert!(is_trusted_proxy_ip(IpAddr::V6("::ffff:192.168.10.2".parse().unwrap())));
        assert!(is_trusted_proxy_ip(IpAddr::V6("fd00::1".parse().unwrap())));
        assert!(is_trusted_proxy_ip(IpAddr::V6("fe80::1".parse().unwrap())));
        assert!(!is_trusted_proxy_ip(IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8))));
        assert!(!is_trusted_proxy_ip(IpAddr::V4(Ipv4Addr::new(172, 32, 0, 1))));
        assert!(!is_trusted_proxy_ip(IpAddr::V4(Ipv4Addr::new(100, 128, 0, 1))));
        assert!(!is_trusted_proxy_ip(IpAddr::V6("::ffff:1.1.1.1".parse().unwrap())));
        assert!(!is_trusted_proxy_ip(IpAddr::V6("240e:3b0::1".parse().unwrap())));

        let dir = PathBuf::from(format!("/tmp/fa4_tcp_proxy_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let sys = dir.join("sys");
        fs::create_dir_all(sys.join("proc/device-tree")).unwrap();
        fs::create_dir_all(sys.join("proc/sys/kernel/random")).unwrap();
        fs::write(sys.join("proc/device-tree/compatible"), b"zte,g100s-17n3\0").unwrap();
        fs::write(sys.join("proc/sys/kernel/random/boot_id"), "boot-proxy-test\n").unwrap();

        let mut auth = AuthConfig::for_test_only("root", "ProxyPass2026!");
        auth.secure_cookie = false; // Native HTTP :80 (`--allow-http`) behind HTTPS reverse proxy

        let cfg = ApidConfig {
            socket_path: dir.join("apid.sock"),
            listen_http: Some("127.0.0.1:0".to_string()),
            www_root: dir.join("www"),
            sysroot: Some(sys),
            auth,
            blackbox_interval_ms: 100,
            ..ApidConfig::default()
        };
        let handle = ApidServer::start(cfg).expect("start server");
        let tcp_addr = handle.tcp_local_addr().expect("tcp addr");

        let send_tcp = |raw_req: &str| -> String {
            let mut s = TcpStream::connect(tcp_addr).unwrap();
            s.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
            s.write_all(raw_req.as_bytes()).unwrap();
            let mut resp = String::new();
            let _ = s.read_to_string(&mut resp);
            resp
        };
        let extract_cookie_and_csrf = |resp: &str| -> (String, String) {
            let cookie = resp
                .lines()
                .find(|l| l.to_ascii_lowercase().starts_with("set-cookie:"))
                .expect("Set-Cookie")
                .split_once(':')
                .unwrap()
                .1
                .trim()
                .split(';')
                .next()
                .unwrap()
                .trim()
                .to_string();
            let csrf = extract_json_string(resp, "csrf_token").expect("csrf_token");
            (cookie, csrf)
        };

        let login_body = r#"{"username":"root","password":"ProxyPass2026!"}"#;
        let freeze_body = r#"{"reason":"proxy_write_test"}"#;

        // Scenario 1a: HTTPS reverse proxy preserving Host on standard :443
        let r1a = send_tcp(&format!(
            "POST /api/auth/login HTTP/1.1\r\nHost: router.example.com\r\nOrigin: https://router.example.com\r\nContent-Length: {}\r\n\r\n{}",
            login_body.len(),
            login_body
        ));
        assert!(r1a.starts_with("HTTP/1.1 200 OK"), "{r1a}");
        let (c1a, csrf1a) = extract_cookie_and_csrf(&r1a);
        let w1a = send_tcp(&format!(
            "POST /api/blackbox/freeze HTTP/1.1\r\nHost: router.example.com\r\nOrigin: https://router.example.com\r\nCookie: {c1a}\r\nX-Ferro-CSRF: {csrf1a}\r\nContent-Length: {}\r\n\r\n{}",
            freeze_body.len(),
            freeze_body
        ));
        assert!(w1a.starts_with("HTTP/1.1 200 OK"), "{w1a}");

        // Scenario 1b: HTTPS reverse proxy on non-standard :8443 stripping port from Host
        let r1b = send_tcp(&format!(
            "POST /api/auth/login HTTP/1.1\r\nHost: router.example.com\r\nOrigin: https://router.example.com:8443\r\nContent-Length: {}\r\n\r\n{}",
            login_body.len(),
            login_body
        ));
        assert!(r1b.starts_with("HTTP/1.1 200 OK"), "{r1b}");
        let (c1b, csrf1b) = extract_cookie_and_csrf(&r1b);
        let w1b = send_tcp(&format!(
            "POST /api/blackbox/freeze HTTP/1.1\r\nHost: router.example.com\r\nOrigin: https://router.example.com:8443\r\nCookie: {c1b}\r\nX-Ferro-CSRF: {csrf1b}\r\nContent-Length: {}\r\n\r\n{}",
            freeze_body.len(),
            freeze_body
        ));
        assert!(w1b.starts_with("HTTP/1.1 200 OK"), "{w1b}");

        // Scenario 2: DDNSTO / Nginx rewriting Host to 127.0.0.1 WITH X-Forwarded-Host
        let r2 = send_tcp(&format!(
            "POST /api/auth/login HTTP/1.1\r\nHost: 127.0.0.1\r\nX-Forwarded-Host: home-rtr.kooldns.cn\r\nOrigin: https://home-rtr.kooldns.cn\r\nContent-Length: {}\r\n\r\n{}",
            login_body.len(),
            login_body
        ));
        assert!(r2.starts_with("HTTP/1.1 200 OK"), "{r2}");
        let (c2, csrf2) = extract_cookie_and_csrf(&r2);
        let w2 = send_tcp(&format!(
            "POST /api/blackbox/freeze HTTP/1.1\r\nHost: 127.0.0.1\r\nX-Forwarded-Host: home-rtr.kooldns.cn\r\nOrigin: https://home-rtr.kooldns.cn\r\nCookie: {c2}\r\nX-Ferro-CSRF: {csrf2}\r\nContent-Length: {}\r\n\r\n{}",
            freeze_body.len(),
            freeze_body
        ));
        assert!(w2.starts_with("HTTP/1.1 200 OK"), "{w2}");

        // Scenario 3: DDNSTO / default Nginx rewriting Host to 127.0.0.1 WITHOUT X-Forwarded-Host,
        // authenticated via browser-enforced `Sec-Fetch-Site: same-origin`
        let r3 = send_tcp(&format!(
            "POST /api/auth/login HTTP/1.1\r\nHost: 127.0.0.1\r\nOrigin: https://my-ddnsto.kooldns.cn\r\nReferer: https://my-ddnsto.kooldns.cn/ferro/\r\nSec-Fetch-Site: same-origin\r\nContent-Length: {}\r\n\r\n{}",
            login_body.len(),
            login_body
        ));
        assert!(r3.starts_with("HTTP/1.1 200 OK"), "{r3}");
        let (c3, csrf3) = extract_cookie_and_csrf(&r3);
        let w3 = send_tcp(&format!(
            "POST /api/blackbox/freeze HTTP/1.1\r\nHost: 127.0.0.1\r\nOrigin: https://my-ddnsto.kooldns.cn\r\nReferer: https://my-ddnsto.kooldns.cn/ferro/\r\nSec-Fetch-Site: same-origin\r\nCookie: {c3}\r\nX-Ferro-CSRF: {csrf3}\r\nContent-Length: {}\r\n\r\n{}",
            freeze_body.len(),
            freeze_body
        ));
        assert!(w3.starts_with("HTTP/1.1 200 OK"), "{w3}");

        // Scenario 4: True cross-site CSRF (evil.com with cross-site, same-site, or missing Sec-Fetch-Site) -> 403!
        for hdrs in [
            "Sec-Fetch-Site: cross-site\r\n",
            "Sec-Fetch-Site: same-site\r\n",
            "Sec-Fetch-Site: none\r\n",
            "",
        ] {
            let csrf_login = send_tcp(&format!(
                "POST /api/auth/login HTTP/1.1\r\nHost: 127.0.0.1\r\nOrigin: https://evil.com\r\n{hdrs}Content-Length: {}\r\n\r\n{}",
                login_body.len(),
                login_body
            ));
            assert!(csrf_login.starts_with("HTTP/1.1 403"), "login csrf ({hdrs}): {csrf_login}");

            let csrf_write = send_tcp(&format!(
                "POST /api/blackbox/freeze HTTP/1.1\r\nHost: 127.0.0.1\r\nOrigin: https://evil.com\r\n{hdrs}Cookie: {c3}\r\nX-Ferro-CSRF: {csrf3}\r\nContent-Length: {}\r\n\r\n{}",
                freeze_body.len(),
                freeze_body
            ));
            assert!(csrf_write.starts_with("HTTP/1.1 403"), "write csrf ({hdrs}): {csrf_write}");
        }

        handle.stop();

        // Scenario 5: HTTPS-required server (`secure_cookie = true`) strictly rejects http:// downgrade
        // EVEN when `Sec-Fetch-Site: same-origin` is supplied!
        let cfg_https = ApidConfig {
            socket_path: dir.join("apid_https.sock"),
            listen_http: Some("127.0.0.1:0".to_string()),
            www_root: dir.join("www"),
            sysroot: Some(dir.join("sys")),
            auth: AuthConfig::for_test_only("root", "ProxyPass2026!"),
            blackbox_interval_ms: 100,
            ..ApidConfig::default()
        };
        let handle_https = ApidServer::start(cfg_https).expect("start https-enforced server");
        let https_addr = handle_https.tcp_local_addr().expect("tcp addr");
        let mut s = TcpStream::connect(https_addr).unwrap();
        s.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
        let downgrade_req = format!(
            "POST /api/auth/login HTTP/1.1\r\nHost: 127.0.0.1\r\nOrigin: http://127.0.0.1\r\nSec-Fetch-Site: same-origin\r\nContent-Length: {}\r\n\r\n{}",
            login_body.len(),
            login_body
        );
        s.write_all(downgrade_req.as_bytes()).unwrap();
        let mut down_resp = String::new();
        let _ = s.read_to_string(&mut down_resp);
        assert!(
            down_resp.starts_with("HTTP/1.1 403"),
            "scheme downgrade must be rejected even with Sec-Fetch-Site: same-origin: {down_resp}"
        );

        handle_https.stop();
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn v420_volatile_hash_ignores_uptime_and_ts_fields() {
        let a = r#"{"mono_ms":1000,"ts_sec":1700000001,"ts":1,"uptime_sec":120,"uptime":"2m 0s","cpu_pct":12}"#;
        let b = r#"{"mono_ms":4000,"ts_sec":1700000004,"ts":4,"uptime_sec":123,"uptime":"2m 3s","cpu_pct":12}"#;
        let c = r#"{"mono_ms":4000,"ts_sec":1700000004,"ts":4,"uptime_sec":123,"uptime":"2m 3s","cpu_pct":15}"#;
        assert_eq!(hash_json_ignoring_volatile_ts(a), hash_json_ignoring_volatile_ts(b));
        assert_ne!(hash_json_ignoring_volatile_ts(a), hash_json_ignoring_volatile_ts(c));
    }

    #[test]
    fn v420_tcp_portal_cna_redirect_and_blackbox_freeze_source() {
        let dir = std::env::temp_dir().join(format!(
            "ferro_apid_v420_test_{}_{}",
            std::process::id(),
            monotonic_ms()
        ));
        let _ = fs::remove_dir_all(&dir);
        let sys = dir.join("sys");
        fs::create_dir_all(sys.join("etc/ferro")).unwrap();
        fs::create_dir_all(sys.join("etc/config")).unwrap();
        fs::create_dir_all(dir.join("www/ferro")).unwrap();
        fs::write(dir.join("www/ferro/index.html"), "<!doctype html><h1>OK</h1>").unwrap();
        fs::write(
            sys.join("etc/config/network"),
            "config interface 'lan'\n\toption ipaddr '192.168.10.1'\n",
        )
        .unwrap();
        fs::write(
            sys.join("etc/ferro/portal.json"),
            r#"{"enabled":true,"auth_mode":"click","iface":"br-lan","subnet":"127.0.0.0/8","session_timeout_min":240,"title":"Guest Wi-Fi","welcome":"Welcome","redirect_url":"","password_hash":"","whitelist_macs":[],"whitelist_ips":[]}"#,
        )
        .unwrap();

        let mut auth_cfg = AuthConfig::for_test_only("root", "PortalPass1!");
        auth_cfg.secure_cookie = false;
        let cfg = ApidConfig {
            socket_path: dir.join("apid.sock"),
            listen_http: Some("127.0.0.1:0".to_string()),
            www_root: dir.join("www"),
            sysroot: Some(sys.clone()),
            auth: auth_cfg,
            blackbox_interval_ms: 25,
            ..ApidConfig::default()
        };
        let handle = ApidServer::start(cfg).expect("start server");
        let tcp_addr = handle.tcp_local_addr().expect("tcp addr");
        let send_tcp = |raw: &str| -> String {
            let mut s = TcpStream::connect(tcp_addr).unwrap();
            s.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
            s.write_all(raw.as_bytes()).unwrap();
            let mut out = String::new();
            let _ = s.read_to_string(&mut out);
            out
        };

        // 1. Foreign Host -> 302 Found to http://192.168.10.1/portal
        let cna = send_tcp("GET /hotspot-detect.html HTTP/1.1\r\nHost: captive.apple.com\r\n\r\n");
        assert!(cna.starts_with("HTTP/1.1 302 "), "expected 302 CNA redirect, got: {cna}");
        assert!(
            cna.contains("Location: http://192.168.10.1/portal\r\n"),
            "missing Location header: {cna}"
        );

        // 2. `/portal` itself MUST NOT redirect loop
        let portal_pg = send_tcp("GET /portal HTTP/1.1\r\nHost: captive.apple.com\r\n\r\n");
        assert!(portal_pg.starts_with("HTTP/1.1 200 OK"), "portal page: {portal_pg}");

        // 3. Router/local host is untouched
        let local_hz = send_tcp("GET /api/healthz HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n");
        assert!(local_hz.starts_with("HTTP/1.1 200 OK"), "healthz: {local_hz}");

        // 4. Blackbox `?source=freeze` & default-to-freeze when frozen
        thread::sleep(Duration::from_millis(90));
        let login_body = r#"{"username":"root","password":"PortalPass1!"}"#;
        let login_resp = send_tcp(&format!(
            "POST /api/auth/login HTTP/1.1\r\nHost: 127.0.0.1\r\nOrigin: http://127.0.0.1\r\nContent-Length: {}\r\n\r\n{}",
            login_body.len(),
            login_body
        ));
        assert!(login_resp.starts_with("HTTP/1.1 200 OK"), "{login_resp}");
        let cookie = login_resp
            .lines()
            .find_map(|l| l.strip_prefix("Set-Cookie: "))
            .and_then(|v| v.split(';').next())
            .unwrap()
            .to_string();
        let csrf = extract_json_string(&login_resp, "csrf_token").unwrap();

        let freeze_body = r#"{"reason":"v420_freeze"}"#;
        let fr = send_tcp(&format!(
            "POST /api/blackbox/freeze HTTP/1.1\r\nHost: 127.0.0.1\r\nOrigin: http://127.0.0.1\r\nCookie: {cookie}\r\nX-Ferro-CSRF: {csrf}\r\nContent-Length: {}\r\n\r\n{}",
            freeze_body.len(),
            freeze_body
        ));
        assert!(fr.starts_with("HTTP/1.1 200 OK"), "{fr}");
        assert!(fr.contains(r#""active":true"#), "{fr}");

        let def_frames = send_tcp(&format!(
            "GET /api/blackbox/frames?limit=20 HTTP/1.1\r\nHost: 127.0.0.1\r\nCookie: {cookie}\r\n\r\n"
        ));
        assert!(def_frames.contains(r#""source":"freeze""#), "{def_frames}");

        let ring_frames = send_tcp(&format!(
            "GET /api/blackbox/frames?source=ring&limit=20 HTTP/1.1\r\nHost: 127.0.0.1\r\nCookie: {cookie}\r\n\r\n"
        ));
        assert!(ring_frames.contains(r#""source":"ring""#), "{ring_frames}");

        let exp_freeze = send_tcp(&format!(
            "GET /api/blackbox/export?source=freeze&format=json HTTP/1.1\r\nHost: 127.0.0.1\r\nCookie: {cookie}\r\n\r\n"
        ));
        assert!(exp_freeze.contains(r#""source":"freeze""#), "{exp_freeze}");

        let seal_resp = send_tcp(&format!(
            "POST /api/blackbox/freeze/seal HTTP/1.1\r\nHost: 127.0.0.1\r\nOrigin: http://127.0.0.1\r\nCookie: {cookie}\r\nX-Ferro-CSRF: {csrf}\r\nContent-Length: 2\r\n\r\n{{}}"
        ));
        assert!(seal_resp.starts_with("HTTP/1.1 200 OK"), "{seal_resp}");
        assert!(seal_resp.contains(r#""sealed":true"#), "{seal_resp}");

        handle.stop();
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn static_etag_if_none_match_and_versioned_cache_control() {
        // Pure If-None-Match parsing checks (weak/strong/quoted/comma-separated/wildcard)
        assert!(if_none_match_matches(Some("W/\"21-100-5\""), "W/\"21-100-5\""));
        assert!(if_none_match_matches(Some("\"21-100-5\""), "W/\"21-100-5\""));
        assert!(if_none_match_matches(
            Some("\"stale-1\", W/\"21-100-5\", \"stale-2\""),
            "W/\"21-100-5\""
        ));
        assert!(if_none_match_matches(Some("*"), "W/\"21-100-5\""));
        assert!(!if_none_match_matches(Some("W/\"99-100-5\""), "W/\"21-100-5\""));
        assert!(!if_none_match_matches(Some("21-100-5"), "W/\"21-100-5\""));
        assert!(!if_none_match_matches(None, "W/\"21-100-5\""));

        let dir = std::env::temp_dir().join(format!(
            "ferro_apid_etag_test_{}_{}",
            std::process::id(),
            monotonic_ms()
        ));
        let _ = fs::remove_dir_all(&dir);
        let sys = dir.join("sys");
        let www = dir.join("www");
        let ferro = www.join("ferro");
        fs::create_dir_all(sys.join("proc/device-tree")).unwrap();
        fs::create_dir_all(sys.join("proc/sys/kernel/random")).unwrap();
        fs::create_dir_all(&ferro).unwrap();
        fs::write(sys.join("proc/device-tree/compatible"), b"zte,g100s-17n3\0").unwrap();
        fs::write(sys.join("proc/sys/kernel/random/boot_id"), "boot-etag-test\n").unwrap();
        fs::write(ferro.join("index.html"), "<!doctype html><title>ETag</title>").unwrap();
        fs::write(ferro.join("app.js"), "export const v=1;").unwrap();
        fs::write(ferro.join("app.js.gz"), b"\x1f\x8b\x08\x00FAKEGZ").unwrap();
        fs::write(ferro.join("app.css"), "body{margin:0}").unwrap();

        let mut auth = AuthConfig::for_test_only("root", "EtagPass1!");
        auth.secure_cookie = false;
        let cfg = ApidConfig {
            socket_path: dir.join("apid.sock"),
            listen_http: Some("127.0.0.1:0".to_string()),
            www_root: www,
            sysroot: Some(sys),
            auth,
            blackbox_interval_ms: 100,
            ..ApidConfig::default()
        };
        let handle = ApidServer::start(cfg).expect("start server");
        let tcp_addr = handle.tcp_local_addr().expect("tcp addr");

        let send_tcp = |raw_req: &str| -> (String, Vec<u8>) {
            let mut s = TcpStream::connect(tcp_addr).unwrap();
            s.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
            s.write_all(raw_req.as_bytes()).unwrap();
            let mut resp = Vec::new();
            let _ = s.read_to_end(&mut resp);
            let pos = resp.windows(4).position(|w| w == b"\r\n\r\n").unwrap();
            let head = String::from_utf8_lossy(&resp[..pos]).into_owned();
            let body = resp[pos + 4..].to_vec();
            (head, body)
        };
        let header_val = |head: &str, name: &str| -> Option<String> {
            let prefix = format!("{}:", name.to_ascii_lowercase());
            head.lines().find_map(|line| {
                if line.to_ascii_lowercase().starts_with(&prefix) {
                    line.split_once(':').map(|(_, v)| v.trim().to_string())
                } else {
                    None
                }
            })
        };

        // 1. Unversioned `.js` returns `Cache-Control: no-cache` + weak `ETag`
        let (h1, b1) = send_tcp("GET /ferro/app.js HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n");
        assert!(h1.starts_with("HTTP/1.1 200 OK"), "{h1}");
        assert_eq!(header_val(&h1, "Cache-Control").as_deref(), Some("no-cache"));
        let etag = header_val(&h1, "ETag").expect("missing ETag header");
        assert!(etag.starts_with("W/\"") && etag.ends_with('"'), "{etag}");
        assert_eq!(b1, b"export const v=1;");

        // Empty `?v=` still treated as unversioned (`no-cache`)
        let (h_empty_v, _) = send_tcp("GET /ferro/app.js?v= HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n");
        assert!(h_empty_v.starts_with("HTTP/1.1 200 OK"), "{h_empty_v}");
        assert_eq!(
            header_val(&h_empty_v, "Cache-Control").as_deref(),
            Some("no-cache")
        );

        // 2. Matching `If-None-Match` (exact weak, quoted without W/, comma list) -> 304 + empty body
        let strong_etag = etag.strip_prefix("W/").unwrap();
        for inm in [
            etag.clone(),
            strong_etag.to_string(),
            format!("\"stale-0\", {etag}, \"stale-1\""),
        ] {
            let (h304, b304) = send_tcp(&format!(
                "GET /ferro/app.js HTTP/1.1\r\nHost: 127.0.0.1\r\nIf-None-Match: {inm}\r\n\r\n"
            ));
            assert!(h304.starts_with("HTTP/1.1 304 Not Modified"), "{inm}: {h304}");
            assert_eq!(header_val(&h304, "ETag").as_deref(), Some(etag.as_str()));
            assert_eq!(header_val(&h304, "Cache-Control").as_deref(), Some("no-cache"));
            assert!(b304.is_empty(), "304 body must be empty for {inm}");
        }

        // Non-matching `If-None-Match` returns 200 with full body
        let (h_miss, b_miss) = send_tcp(
            "GET /ferro/app.js HTTP/1.1\r\nHost: 127.0.0.1\r\nIf-None-Match: W/\"0-0-0\"\r\n\r\n",
        );
        assert!(h_miss.starts_with("HTTP/1.1 200 OK"), "{h_miss}");
        assert_eq!(b_miss, b"export const v=1;");

        // Gzipped representation has distinct ETag and honors 304 without Content-Encoding
        let (h_gz, b_gz) = send_tcp(
            "GET /ferro/app.js HTTP/1.1\r\nHost: 127.0.0.1\r\nAccept-Encoding: gzip\r\n\r\n",
        );
        assert!(h_gz.starts_with("HTTP/1.1 200 OK"), "{h_gz}");
        assert_eq!(header_val(&h_gz, "Cache-Control").as_deref(), Some("no-cache"));
        let gz_etag = header_val(&h_gz, "ETag").expect("gzip ETag");
        assert_ne!(gz_etag, etag);
        assert_eq!(b_gz, b"\x1f\x8b\x08\x00FAKEGZ");
        let (h_gz304, b_gz304) = send_tcp(&format!(
            "GET /ferro/app.js HTTP/1.1\r\nHost: 127.0.0.1\r\nAccept-Encoding: gzip\r\nIf-None-Match: {gz_etag}\r\n\r\n"
        ));
        assert!(h_gz304.starts_with("HTTP/1.1 304 Not Modified"), "{h_gz304}");
        assert!(header_val(&h_gz304, "Content-Encoding").is_none());
        assert!(b_gz304.is_empty());

        // 3. Versioned `.js?v=abc12345` & `.css?v=abc12345` return immutable Cache-Control + ETag
        let (hv, bv) =
            send_tcp("GET /ferro/app.js?v=abc12345 HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n");
        assert!(hv.starts_with("HTTP/1.1 200 OK"), "{hv}");
        assert_eq!(
            header_val(&hv, "Cache-Control").as_deref(),
            Some("public, max-age=31536000, immutable")
        );
        let v_etag = header_val(&hv, "ETag").expect("versioned ETag");
        assert_eq!(v_etag, etag);
        assert_eq!(bv, b"export const v=1;");

        let (hv304, bv304) = send_tcp(&format!(
            "GET /ferro/app.js?v=abc12345 HTTP/1.1\r\nHost: 127.0.0.1\r\nIf-None-Match: {v_etag}\r\n\r\n"
        ));
        assert!(hv304.starts_with("HTTP/1.1 304 Not Modified"), "{hv304}");
        assert_eq!(
            header_val(&hv304, "Cache-Control").as_deref(),
            Some("public, max-age=31536000, immutable")
        );
        assert!(bv304.is_empty());

        let (hcss, _) =
            send_tcp("GET /ferro/app.css?v=abc12345 HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n");
        assert!(hcss.starts_with("HTTP/1.1 200 OK"), "{hcss}");
        assert_eq!(
            header_val(&hcss, "Cache-Control").as_deref(),
            Some("public, max-age=31536000, immutable")
        );

        // 4. HTML stays `no-cache` even if `?v=` is appended
        let (hhtml, _) =
            send_tcp("GET /ferro/index.html?v=abc12345 HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n");
        assert!(hhtml.starts_with("HTTP/1.1 200 OK"), "{hhtml}");
        assert_eq!(
            header_val(&hhtml, "Cache-Control").as_deref(),
            Some("no-cache")
        );
        assert!(header_val(&hhtml, "ETag").is_some());

        handle.stop();
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn on_demand_sse_topics_switch_dynamically_and_isolate_streams() {
        let dir = std::env::temp_dir().join(format!(
            "ferro-apid-topics-{}",
            std::time::SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let sys = dir.join("sysroot");
        let _ = fs::create_dir_all(sys.join("proc"));
        let _ = fs::write(sys.join("proc/meminfo"), "MemTotal: 409600 kB\nMemAvailable: 204800 kB\n");
        let mut cfg = ApidConfig::default();
        cfg.socket_path = dir.join("apid.sock");
        cfg.tx_state_dir = Some(dir.join("tx"));
        cfg.ready_marker_path = Some(dir.join("ready"));
        cfg.sysroot = Some(sys);
        cfg.auth = AuthConfig::for_test_only("root", "secret123");
        cfg.sse_heartbeat_ms = 120;

        let handle = ApidServer::start(cfg).expect("start server");
        let sock = handle.socket_path().to_path_buf();

        let uds_call = |raw: &str| -> String {
            let mut s = UnixStream::connect(&sock).unwrap();
            s.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
            s.write_all(raw.as_bytes()).unwrap();
            let mut out = Vec::new();
            let _ = s.read_to_end(&mut out);
            String::from_utf8_lossy(&out).into_owned()
        };

        let login_body = r#"{"username":"root","password":"secret123"}"#;
        let login_resp = uds_call(&format!(
            "POST /api/auth/login HTTP/1.1\r\nHost: 192.168.10.1\r\nOrigin: https://192.168.10.1\r\nX-Forwarded-Proto: https\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{}",
            login_body.len(),
            login_body
        ));
        let cookie = login_resp
            .lines()
            .find(|l| l.to_ascii_lowercase().starts_with("set-cookie:"))
            .unwrap()
            .split_once(':')
            .unwrap()
            .1
            .split(';')
            .next()
            .unwrap()
            .trim()
            .to_string();
        let csrf = extract_json_string(&login_resp, "csrf_token").unwrap();

        // Connect SSE with explicit `?topics=logs` -> must get `stream.hello` with stream_id,
        // must NOT get `overview.delta` or `clients.delta`!
        let mut sse = UnixStream::connect(&sock).unwrap();
        sse.set_read_timeout(Some(Duration::from_millis(600))).unwrap();
        sse.write_all(
            format!(
                "GET /api/stream?topics=logs HTTP/1.1\r\nHost: 192.168.10.1\r\nCookie: {cookie}\r\n\r\n"
            )
            .as_bytes(),
        )
        .unwrap();
        let mut buf = [0u8; 4096];
        let mut collected = String::new();
        for _ in 0..4 {
            match sse.read(&mut buf) {
                Ok(n) if n > 0 => {
                    collected.push_str(&String::from_utf8_lossy(&buf[..n]));
                    if collected.contains("event: stream.hello") {
                        break;
                    }
                }
                _ => break,
            }
        }
        assert!(collected.contains("event: stream.hello"), "got: {collected}");
        assert!(!collected.contains("event: overview.delta"), "unexpected overview bootstrap");
        assert!(!collected.contains("event: clients.delta"), "unexpected clients bootstrap");
        let stream_id = extract_json_u64(&collected, "stream_id").expect("stream_id in stream.hello");
        assert_eq!(handle.shared.sse.active_topics_mask(), TOPIC_LOGS);

        // Switch topic dynamically to `["processes"]` with `refresh: true` -> receives `processes.delta`
        let switch_body = format!(r#"{{"stream_id":{stream_id},"topics":["processes"],"refresh":true}}"#);
        let sw_resp = uds_call(&format!(
            "POST /api/stream/topics HTTP/1.1\r\nHost: 192.168.10.1\r\nOrigin: https://192.168.10.1\r\nX-Forwarded-Proto: https\r\nCookie: {cookie}\r\nX-Ferro-CSRF: {csrf}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{}",
            switch_body.len(),
            switch_body
        ));
        assert!(sw_resp.contains("\"ok\":true") && sw_resp.contains("\"updated\":1"), "{sw_resp}");
        assert_eq!(handle.shared.sse.active_topics_mask(), TOPIC_PROCESSES);

        let mut after_switch = String::new();
        for _ in 0..8 {
            match sse.read(&mut buf) {
                Ok(n) if n > 0 => {
                    after_switch.push_str(&String::from_utf8_lossy(&buf[..n]));
                    if after_switch.contains("event: processes.delta") {
                        break;
                    }
                }
                _ => break,
            }
        }
        assert!(after_switch.contains("event: processes.delta"), "got: {after_switch}");

        // Clear topics (`[]`) even with replay header -> active_topics_mask drops to 0 (0% CPU!)
        let clear_body = format!(r#"{{"stream_id":{stream_id},"topics":[]}}"#);
        let clr_resp = uds_call(&format!(
            "POST /api/stream/topics HTTP/1.1\r\nHost: 192.168.10.1\r\nOrigin: https://192.168.10.1\r\nX-Forwarded-Proto: https\r\nCookie: {cookie}\r\nX-Ferro-CSRF: {csrf}\r\nX-Ferro-View-Mode: replay\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{}",
            clear_body.len(),
            clear_body
        ));
        assert!(clr_resp.contains("\"ok\":true") && clr_resp.contains("\"updated\":1"), "{clr_resp}");
        assert_eq!(handle.shared.sse.active_topics_mask(), 0);

        drop(sse);
        handle.stop();
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn p1_1_shutdown_inode_guard_preserves_replacement_socket_and_ready_marker() {
        let dir = PathBuf::from(format!("/tmp/ferro-apid-inode-guard-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();

        let sock = dir.join("apid.sock");
        let ready = dir.join("control-plane.ready");

        let mut cfg1 = ApidConfig::default();
        cfg1.socket_path = sock.clone();
        cfg1.ready_marker_path = Some(ready.clone());
        cfg1.sysroot = Some(dir.clone());
        cfg1.blackbox_interval_ms = 200;
        let old_handle = ApidServer::start(cfg1).expect("start old ApidServer");
        let old_sock_id = path_dev_ino(&sock).expect("old sock dev/ino");
        let old_ready_id = path_dev_ino(&ready).expect("old ready dev/ino");

        // Simulate procd `stop; start;` spawning a replacement daemon BEFORE old exits:
        let mut cfg2 = ApidConfig::default();
        cfg2.socket_path = sock.clone();
        cfg2.ready_marker_path = Some(ready.clone());
        cfg2.sysroot = Some(dir.clone());
        cfg2.blackbox_interval_ms = 200;
        let new_handle = ApidServer::start(cfg2).expect("start replacement ApidServer");
        let new_sock_id = path_dev_ino(&sock).expect("new sock dev/ino");
        let new_ready_id = path_dev_ino(&ready).expect("new ready dev/ino");
        assert_ne!(old_sock_id, new_sock_id);
        assert_ne!(old_ready_id, new_ready_id);

        // Old handle shuts down AFTER replacement is live -> MUST NOT unlink replacement files!
        old_handle.stop();
        assert!(sock.exists(), "old daemon unlinked replacement apid.sock!");
        assert!(ready.exists(), "old daemon unlinked replacement control-plane.ready!");
        assert_eq!(path_dev_ino(&sock), Some(new_sock_id));
        assert_eq!(path_dev_ino(&ready), Some(new_ready_id));

        // Replacement daemon's socket must still accept connections cleanly
        assert!(UnixStream::connect(&sock).is_ok());

        // When replacement itself shuts down, its own socket & ready marker ARE cleaned up!
        new_handle.stop();
        assert!(!sock.exists());
        assert!(!ready.exists());

        let _ = fs::remove_dir_all(&dir);
    }
}
