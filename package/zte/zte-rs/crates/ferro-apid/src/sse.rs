// SPDX-License-Identifier: GPL-2.0-only
//! WHATWG EventSource SSE broadcast bus (`/api/stream`, `/api/v2/stream`) aligned 1:1 with
//! `docs/ferroos/api/events.yaml` plus on-demand route-scoped topic filtering:
//! - `retry: 2000`, `: heartbeat\n\n`, per-client bounded queue depth `64`
//! - Standard `id:`, `event:`, `data:` frames + `Last-Event-ID` resume
//! - Dot-separated event names (`overview.delta`, `clients.delta`, `pon.delta`,
//!   `mesh.delta`, `fttr.delta`, `logs.delta`, `tx.state`, `blackbox.event`, `auth.revoked`)
//! - Zero-overhead bitmask topic filtering so the server ONLY samples pages with active viewers
//! - Slow consumers disconnected independently without blocking `publish()`
//! - Instant `auth.revoked` emission + disconnect on logout/session revoke

use std::collections::VecDeque;
use std::sync::{Arc, Condvar, Mutex};
use std::time::Duration;

/// Matches `docs/ferroos/api/events.yaml` `default_retry_ms: 2000`.
pub const DEFAULT_SSE_RETRY_MS: u64 = 2000;
/// Matches `docs/ferroos/api/events.yaml` `max_concurrent_verified_clients: 4`.
pub const DEFAULT_MAX_SSE_CLIENTS: usize = 4;
/// Matches `docs/ferroos/api/events.yaml` `per_client_bounded_queue_depth: 64`.
pub const DEFAULT_CLIENT_QUEUE_CAP: usize = 64;
/// Exact wire heartbeat frame per `docs/ferroos/api/events.yaml` `heartbeat_wire_format`.
pub const SSE_HEARTBEAT_WIRE: &str = ": heartbeat\n\n";
const HISTORY_RING_CAP: usize = 128;

/// Bitmask of dynamic per-page SSE telemetry topics (covers 100% of FerroOS pages).
pub type TopicMask = u64;

/// Core control-plane events (`tx.state`, `blackbox.event`, `auth.revoked`, `stream.*`)
/// are always delivered regardless of page topic mask.
pub const TOPIC_CORE: TopicMask = 0;
pub const TOPIC_OVERVIEW: TopicMask = 1 << 0;
pub const TOPIC_CLIENTS: TopicMask = 1 << 1;
pub const TOPIC_CONNECTIONS: TopicMask = 1 << 2;
pub const TOPIC_PON: TopicMask = 1 << 3;
pub const TOPIC_INTERFACES: TopicMask = 1 << 4;
pub const TOPIC_MULTIWAN: TopicMask = 1 << 5;
pub const TOPIC_IPTV: TopicMask = 1 << 6;
pub const TOPIC_RADIOS: TopicMask = 1 << 7;
pub const TOPIC_ROAMING: TopicMask = 1 << 8;
pub const TOPIC_MESH: TopicMask = 1 << 9;
pub const TOPIC_FTTR: TopicMask = 1 << 10;
pub const TOPIC_QOS: TopicMask = 1 << 11;
pub const TOPIC_APPS: TopicMask = 1 << 12;
pub const TOPIC_HISTORY: TopicMask = 1 << 13;
pub const TOPIC_PROXY: TopicMask = 1 << 14;
pub const TOPIC_WIREGUARD: TopicMask = 1 << 15;
pub const TOPIC_VPN: TopicMask = 1 << 16;
pub const TOPIC_FIREWALL: TopicMask = 1 << 17;
pub const TOPIC_NAT: TopicMask = 1 << 18;
pub const TOPIC_ACCESS: TopicMask = 1 << 19;
pub const TOPIC_DHCP: TopicMask = 1 << 20;
pub const TOPIC_DNS: TopicMask = 1 << 21;
pub const TOPIC_LAN: TopicMask = 1 << 22;
pub const TOPIC_PORTAL: TopicMask = 1 << 23;
pub const TOPIC_PPPOE: TopicMask = 1 << 24;
pub const TOPIC_DDNS: TopicMask = 1 << 25;
pub const TOPIC_UPNP: TopicMask = 1 << 26;
pub const TOPIC_STORAGE: TopicMask = 1 << 27;
pub const TOPIC_TOOLS: TopicMask = 1 << 28;
pub const TOPIC_SYS_GENERAL: TopicMask = 1 << 29;
pub const TOPIC_APP_STORE: TopicMask = 1 << 30;
pub const TOPIC_SYS_SERVICES: TopicMask = 1 << 31;
pub const TOPIC_LOGS: TopicMask = 1 << 32;
pub const TOPIC_DMESG: TopicMask = 1 << 33;
pub const TOPIC_PROCESSES: TopicMask = 1 << 34;
pub const TOPIC_SYS_BACKUP: TopicMask = 1 << 35;
pub const TOPIC_HWDIAG: TopicMask = 1 << 36;
pub const TOPIC_CLIENTS_POLICY: TopicMask = 1 << 37;

/// Backward-compatible default mask when `GET /api/stream` omits `?topics=`.
pub const TOPIC_DEFAULT_LEGACY: TopicMask = TOPIC_OVERVIEW | TOPIC_CLIENTS;

/// Canonical (bit, name) table for wire formatting and topic parsing.
pub const ALL_TOPICS: &[(TopicMask, &str)] = &[
    (TOPIC_OVERVIEW, "overview"),
    (TOPIC_CLIENTS, "clients"),
    (TOPIC_CONNECTIONS, "connections"),
    (TOPIC_PON, "pon"),
    (TOPIC_INTERFACES, "interfaces"),
    (TOPIC_MULTIWAN, "multiwan"),
    (TOPIC_IPTV, "iptv"),
    (TOPIC_RADIOS, "radios"),
    (TOPIC_ROAMING, "roaming"),
    (TOPIC_MESH, "mesh"),
    (TOPIC_FTTR, "fttr"),
    (TOPIC_QOS, "qos"),
    (TOPIC_APPS, "apps"),
    (TOPIC_HISTORY, "history"),
    (TOPIC_PROXY, "proxy"),
    (TOPIC_WIREGUARD, "wireguard"),
    (TOPIC_VPN, "vpn"),
    (TOPIC_FIREWALL, "firewall"),
    (TOPIC_NAT, "nat"),
    (TOPIC_ACCESS, "access"),
    (TOPIC_DHCP, "dhcp"),
    (TOPIC_DNS, "dns"),
    (TOPIC_LAN, "lan"),
    (TOPIC_PORTAL, "portal"),
    (TOPIC_PPPOE, "pppoe"),
    (TOPIC_DDNS, "ddns"),
    (TOPIC_UPNP, "upnp"),
    (TOPIC_STORAGE, "storage"),
    (TOPIC_TOOLS, "tools"),
    (TOPIC_SYS_GENERAL, "sys_general"),
    (TOPIC_APP_STORE, "app_store"),
    (TOPIC_SYS_SERVICES, "sys_services"),
    (TOPIC_LOGS, "logs"),
    (TOPIC_DMESG, "dmesg"),
    (TOPIC_PROCESSES, "processes"),
    (TOPIC_SYS_BACKUP, "sys_backup"),
    (TOPIC_HWDIAG, "hwdiag"),
    (TOPIC_CLIENTS_POLICY, "clients_policy"),
];

pub fn topic_name_to_bit(name: &str) -> TopicMask {
    match name.trim().to_ascii_lowercase().as_str() {
        "overview" | "snapshot" | "hud" | "resources" => TOPIC_OVERVIEW,
        "clients" => TOPIC_CLIENTS,
        "connections" => TOPIC_CONNECTIONS,
        "pon" => TOPIC_PON,
        "interfaces" => TOPIC_INTERFACES,
        "multiwan" => TOPIC_MULTIWAN,
        "iptv" => TOPIC_IPTV,
        "radios" | "wifi7" => TOPIC_RADIOS,
        "roaming" | "roam" => TOPIC_ROAMING,
        "mesh" => TOPIC_MESH,
        "fttr" => TOPIC_FTTR,
        "qos" | "lowlat" => TOPIC_QOS,
        "apps" => TOPIC_APPS,
        "history" => TOPIC_HISTORY,
        "proxy" | "ipsec_gw" => TOPIC_PROXY,
        "wireguard" => TOPIC_WIREGUARD,
        "vpn" | "ipsec" => TOPIC_VPN,
        "firewall" => TOPIC_FIREWALL,
        "nat" => TOPIC_NAT,
        "access" | "sessions" => TOPIC_ACCESS,
        "dhcp" => TOPIC_DHCP,
        "dns" => TOPIC_DNS,
        "lan" => TOPIC_LAN,
        "portal" => TOPIC_PORTAL,
        "pppoe" | "pppoe_server" => TOPIC_PPPOE,
        "ddns" => TOPIC_DDNS,
        "upnp" => TOPIC_UPNP,
        "storage" => TOPIC_STORAGE,
        "tools" => TOPIC_TOOLS,
        "sys_general" | "ota" | "general" => TOPIC_SYS_GENERAL,
        "app_store" | "extensions" | "packages" => TOPIC_APP_STORE,
        "sys_services" | "services" => TOPIC_SYS_SERVICES,
        "logs" | "syslog" => TOPIC_LOGS,
        "dmesg" => TOPIC_DMESG,
        "processes" => TOPIC_PROCESSES,
        "sys_backup" | "backup" => TOPIC_SYS_BACKUP,
        "hwdiag" => TOPIC_HWDIAG,
        "clients_policy" | "ikuai" => TOPIC_CLIENTS_POLICY,
        _ => TOPIC_CORE,
    }
}

pub fn parse_topics_csv(raw: &str) -> TopicMask {
    let mut mask: TopicMask = 0;
    for tok in raw.split(',') {
        mask |= topic_name_to_bit(tok);
    }
    mask
}

/// Parse `"topics"` from a JSON request body supporting either a JSON array
/// (`"topics":["mesh","clients"]`) or a comma-separated string (`"topics":"mesh,clients"`).
pub fn parse_topics_json(body: &str) -> Option<TopicMask> {
    let key = "\"topics\"";
    let pos = body.find(key)?;
    let rest = body[pos + key.len()..].trim_start();
    let rest = rest.strip_prefix(':')?.trim_start();
    if let Some(after_open) = rest.strip_prefix('[') {
        let end = after_open.find(']')?;
        let inner = &after_open[..end];
        let mut mask: TopicMask = 0;
        for part in inner.split(',') {
            let trimmed = part.trim().trim_matches('"');
            if !trimmed.is_empty() {
                mask |= topic_name_to_bit(trimmed);
            }
        }
        Some(mask)
    } else if let Some(after_quote) = rest.strip_prefix('"') {
        let end = after_quote.find('"')?;
        Some(parse_topics_csv(&after_quote[..end]))
    } else {
        None
    }
}

pub fn format_topics_list(mask: TopicMask) -> Vec<&'static str> {
    ALL_TOPICS
        .iter()
        .filter_map(|&(bit, name)| if (mask & bit) != 0 { Some(name) } else { None })
        .collect()
}

pub fn event_topic_bit(event: &str) -> TopicMask {
    match event {
        "overview.delta" | "snapshot.delta" | "hud.delta" => TOPIC_OVERVIEW,
        "clients.delta" => TOPIC_CLIENTS,
        "connections.delta" => TOPIC_CONNECTIONS,
        "pon.delta" => TOPIC_PON,
        "interfaces.delta" => TOPIC_INTERFACES,
        "multiwan.delta" => TOPIC_MULTIWAN,
        "iptv.delta" => TOPIC_IPTV,
        "radios.delta" => TOPIC_RADIOS,
        "roaming.delta" => TOPIC_ROAMING,
        "mesh.delta" => TOPIC_MESH,
        "fttr.delta" => TOPIC_FTTR,
        "qos.delta" => TOPIC_QOS,
        "apps.delta" => TOPIC_APPS,
        "history.delta" => TOPIC_HISTORY,
        "proxy.delta" => TOPIC_PROXY,
        "wireguard.delta" => TOPIC_WIREGUARD,
        "vpn.delta" => TOPIC_VPN,
        "firewall.delta" => TOPIC_FIREWALL,
        "nat.delta" => TOPIC_NAT,
        "access.delta" => TOPIC_ACCESS,
        "dhcp.delta" => TOPIC_DHCP,
        "dns.delta" => TOPIC_DNS,
        "lan.delta" => TOPIC_LAN,
        "portal.delta" => TOPIC_PORTAL,
        "pppoe.delta" => TOPIC_PPPOE,
        "ddns.delta" => TOPIC_DDNS,
        "upnp.delta" => TOPIC_UPNP,
        "storage.delta" => TOPIC_STORAGE,
        "tools.delta" => TOPIC_TOOLS,
        "sys_general.delta" => TOPIC_SYS_GENERAL,
        "app_store.delta" => TOPIC_APP_STORE,
        "sys_services.delta" => TOPIC_SYS_SERVICES,
        "logs.delta" => TOPIC_LOGS,
        "dmesg.delta" => TOPIC_DMESG,
        "processes.delta" => TOPIC_PROCESSES,
        "sys_backup.delta" => TOPIC_SYS_BACKUP,
        "hwdiag.delta" => TOPIC_HWDIAG,
        "clients_policy.delta" => TOPIC_CLIENTS_POLICY,
        _ => TOPIC_CORE,
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SseEvent {
    pub id: u64,
    pub event: String,
    pub data: String,
}

/// Format an `SseEvent` strictly per WHATWG Server-Sent Events specification.
pub fn format_sse_frame(ev: &SseEvent) -> String {
    let mut out = String::with_capacity(ev.event.len() + ev.data.len() + 32);
    out.push_str("id: ");
    out.push_str(&ev.id.to_string());
    out.push('\n');
    if !ev.event.is_empty() {
        out.push_str("event: ");
        out.push_str(&ev.event);
        out.push('\n');
    }
    if ev.data.is_empty() {
        out.push_str("data:\n");
    } else {
        for line in ev.data.split('\n') {
            let clean = line.strip_suffix('\r').unwrap_or(line);
            out.push_str("data: ");
            out.push_str(clean);
            out.push('\n');
        }
    }
    out.push('\n');
    out
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SseCloseReason {
    SlowClientOverflow,
    SessionRevoked,
    ServerShutdown,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SseSubscribeError {
    TooManyClients,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SseRecv {
    Event(SseEvent),
    Heartbeat,
    Closed(SseCloseReason),
}

struct SubQueue {
    queue: VecDeque<SseEvent>,
    closed: Option<SseCloseReason>,
}

struct SubscriberEntry {
    sub_id: u64,
    session_id: String,
    topics: TopicMask,
    max_queue: usize,
    inner: Arc<(Mutex<SubQueue>, Condvar)>,
}

struct BusState {
    next_event_id: u64,
    next_sub_id: u64,
    topic_gen: u64,
    force_refresh_mask: TopicMask,
    history: VecDeque<SseEvent>,
    subs: Vec<SubscriberEntry>,
    shutdown: bool,
}

impl BusState {
    fn active_topics_mask(&self) -> TopicMask {
        let mut mask: TopicMask = 0;
        for sub in &self.subs {
            if sub.inner.0.lock().unwrap().closed.is_none() {
                mask |= sub.topics;
            }
        }
        mask
    }
}

/// Thread-safe SSE broadcast bus with bounded history, isolated per-client queues,
/// and zero-overhead on-demand topic filtering.
pub struct SseBus {
    max_clients: usize,
    client_queue_cap: usize,
    state: Mutex<BusState>,
    topic_signal: Condvar,
}

impl SseBus {
    pub fn new(max_clients: usize, client_queue_cap: usize) -> Self {
        Self {
            max_clients: max_clients.max(1),
            client_queue_cap: client_queue_cap.max(2),
            state: Mutex::new(BusState {
                next_event_id: 1,
                next_sub_id: 1,
                topic_gen: 0,
                force_refresh_mask: 0,
                history: VecDeque::with_capacity(HISTORY_RING_CAP),
                subs: Vec::new(),
                shutdown: false,
            }),
            topic_signal: Condvar::new(),
        }
    }

    /// Subscribe a client session using the backward-compatible default topic mask
    /// (`TOPIC_OVERVIEW | TOPIC_CLIENTS`), replaying missed events after `last_event_id`.
    pub fn subscribe(
        self: &Arc<Self>,
        session_id: String,
        last_event_id: Option<u64>,
    ) -> Result<SseSubscription, SseSubscribeError> {
        self.subscribe_with_topics(session_id, last_event_id, TOPIC_DEFAULT_LEGACY)
    }

    /// Subscribe a client session with an explicit dynamic `topics` bitmask.
    pub fn subscribe_with_topics(
        self: &Arc<Self>,
        session_id: String,
        last_event_id: Option<u64>,
        topics: TopicMask,
    ) -> Result<SseSubscription, SseSubscribeError> {
        let mut st = self.state.lock().unwrap();
        if st.shutdown {
            return Err(SseSubscribeError::TooManyClients);
        }
        // Drop any stale closed entries before checking capacity
        st.subs.retain(|s| s.inner.0.lock().unwrap().closed.is_none());
        if st.subs.len() >= self.max_clients {
            return Err(SseSubscribeError::TooManyClients);
        }

        let sub_id = st.next_sub_id;
        st.next_sub_id += 1;

        let mut initial_queue = VecDeque::with_capacity(self.client_queue_cap);
        if let Some(last_id) = last_event_id {
            if let Some(oldest) = st.history.front() {
                if last_id + 1 < oldest.id {
                    initial_queue.push_back(SseEvent {
                        id: st.next_event_id.saturating_sub(1),
                        event: "stream.resync".to_string(),
                        data: format!(
                            "{{\"reason\":\"last_event_id_evicted\",\"oldest_id\":{}}}",
                            oldest.id
                        ),
                    });
                } else {
                    for ev in &st.history {
                        if ev.id > last_id {
                            let bit = event_topic_bit(&ev.event);
                            if bit != 0 && (topics & bit) == 0 {
                                continue;
                            }
                            if initial_queue.len() >= self.client_queue_cap {
                                initial_queue.pop_front();
                            }
                            initial_queue.push_back(ev.clone());
                        }
                    }
                }
            }
        }

        let inner = Arc::new((
            Mutex::new(SubQueue {
                queue: initial_queue,
                closed: None,
            }),
            Condvar::new(),
        ));

        st.subs.push(SubscriberEntry {
            sub_id,
            session_id,
            topics,
            max_queue: self.client_queue_cap,
            inner: Arc::clone(&inner),
        });
        st.topic_gen = st.topic_gen.wrapping_add(1);
        self.topic_signal.notify_all();

        Ok(SseSubscription {
            bus: Arc::clone(self),
            sub_id,
            inner,
        })
    }

    /// Update active topic bitmask in-place for an authenticated session (either a single
    /// `stream_id` or all active streams of that session) without reconnecting EventSource.
    pub fn update_session_topics(
        &self,
        session_id: &str,
        stream_id: Option<u64>,
        topics: TopicMask,
        force_refresh: bool,
    ) -> usize {
        let mut st = self.state.lock().unwrap();
        let mut updated = 0usize;
        for sub in &mut st.subs {
            if sub.session_id == session_id
                && stream_id.map_or(true, |wanted| sub.sub_id == wanted)
                && sub.inner.0.lock().unwrap().closed.is_none()
            {
                sub.topics = topics;
                updated += 1;
            }
        }
        if updated > 0 {
            if force_refresh {
                st.force_refresh_mask |= topics;
            }
            st.topic_gen = st.topic_gen.wrapping_add(1);
            self.topic_signal.notify_all();
        }
        updated
    }

    /// Union bitmask of topics currently subscribed by at least one live client.
    pub fn active_topics_mask(&self) -> TopicMask {
        let mut st = self.state.lock().unwrap();
        st.subs.retain(|s| s.inner.0.lock().unwrap().closed.is_none());
        st.active_topics_mask()
    }

    /// Block efficiently until either shutdown, a topic change/refresh, or `timeout` elapses
    /// (sleeping indefinitely with zero wakeups while `active_topics_mask == 0`).
    /// Returns `(active_mask, force_refresh_mask, is_shutdown)`.
    pub fn wait_for_topic_wakeup(
        &self,
        last_gen: &mut u64,
        timeout: Duration,
    ) -> (TopicMask, TopicMask, bool) {
        let mut st = self.state.lock().unwrap();
        loop {
            if st.shutdown {
                return (0, 0, true);
            }
            st.subs.retain(|s| s.inner.0.lock().unwrap().closed.is_none());
            let mask = st.active_topics_mask();
            if st.topic_gen != *last_gen || st.force_refresh_mask != 0 {
                *last_gen = st.topic_gen;
                let force = st.force_refresh_mask & mask;
                st.force_refresh_mask = 0;
                return (mask, force, false);
            }
            if mask == 0 {
                st = self.topic_signal.wait(st).unwrap();
                continue;
            }
            let (guard, wait_res) = self.topic_signal.wait_timeout(st, timeout).unwrap();
            st = guard;
            if st.shutdown {
                return (0, 0, true);
            }
            st.subs.retain(|s| s.inner.0.lock().unwrap().closed.is_none());
            let next_mask = st.active_topics_mask();
            if st.topic_gen != *last_gen || st.force_refresh_mask != 0 || wait_res.timed_out() {
                *last_gen = st.topic_gen;
                let force = st.force_refresh_mask & next_mask;
                st.force_refresh_mask = 0;
                return (next_mask, force, false);
            }
        }
    }

    /// Publish one event with atomic sequence-number assignment under the bus lock so
    /// `data.seq` and the SSE `id:` frame header can NEVER race or drift under concurrency.
    pub fn publish_with_id<F>(&self, event: &str, build_data: F) -> u64
    where
        F: FnOnce(u64) -> String,
    {
        let mut st = self.state.lock().unwrap();
        let id = st.next_event_id;
        st.next_event_id += 1;
        let data = build_data(id);
        let ev = SseEvent {
            id,
            event: event.to_string(),
            data,
        };
        if st.history.len() >= HISTORY_RING_CAP {
            st.history.pop_front();
        }
        st.history.push_back(ev.clone());

        let bit = event_topic_bit(event);
        let mut evicted = false;
        for sub in &st.subs {
            if bit != 0 && (sub.topics & bit) == 0 {
                continue;
            }
            let (lock, cvar) = &*sub.inner;
            let mut q = lock.lock().unwrap();
            if q.closed.is_some() {
                continue;
            }
            if q.queue.len() >= sub.max_queue {
                q.closed = Some(SseCloseReason::SlowClientOverflow);
                q.queue.clear();
                evicted = true;
            } else {
                q.queue.push_back(ev.clone());
            }
            cvar.notify_one();
        }
        st.subs.retain(|s| s.inner.0.lock().unwrap().closed.is_none());
        if evicted {
            st.topic_gen = st.topic_gen.wrapping_add(1);
            self.topic_signal.notify_all();
        }
        id
    }

    /// Publish one event to subscribed clients without blocking.
    /// Any subscriber whose bounded queue is full is independently evicted with
    /// `SseCloseReason::SlowClientOverflow` so healthy subscribers are unaffected.
    pub fn publish(&self, event: &str, data: String) -> u64 {
        self.publish_with_id(event, |_| data)
    }

    /// Immediately disconnect every active SSE stream bound to `session_id` (e.g. on logout).
    pub fn disconnect_session(&self, session_id: &str) -> usize {
        let mut st = self.state.lock().unwrap();
        let mut count = 0usize;
        for sub in &st.subs {
            if sub.session_id == session_id {
                let (lock, cvar) = &*sub.inner;
                let mut q = lock.lock().unwrap();
                if q.closed.is_none() {
                    q.closed = Some(SseCloseReason::SessionRevoked);
                    q.queue.clear();
                    cvar.notify_one();
                    count += 1;
                }
            }
        }
        st.subs.retain(|s| s.inner.0.lock().unwrap().closed.is_none());
        if count > 0 {
            st.topic_gen = st.topic_gen.wrapping_add(1);
            self.topic_signal.notify_all();
        }
        count
    }

    /// Close all active SSE streams during daemon shutdown.
    pub fn shutdown_all(&self) {
        let mut st = self.state.lock().unwrap();
        st.shutdown = true;
        for sub in &st.subs {
            let (lock, cvar) = &*sub.inner;
            let mut q = lock.lock().unwrap();
            if q.closed.is_none() {
                q.closed = Some(SseCloseReason::ServerShutdown);
                q.queue.clear();
                cvar.notify_one();
            }
        }
        st.subs.clear();
        st.topic_gen = st.topic_gen.wrapping_add(1);
        self.topic_signal.notify_all();
    }

    pub fn active_clients(&self) -> usize {
        let mut st = self.state.lock().unwrap();
        st.subs.retain(|s| s.inner.0.lock().unwrap().closed.is_none());
        st.subs.len()
    }

    pub fn next_event_id(&self) -> u64 {
        self.state.lock().unwrap().next_event_id
    }

    fn unsubscribe(&self, sub_id: u64) {
        let mut st = self.state.lock().unwrap();
        let before = st.subs.len();
        st.subs.retain(|s| s.sub_id != sub_id);
        if st.subs.len() != before {
            st.topic_gen = st.topic_gen.wrapping_add(1);
            self.topic_signal.notify_all();
        }
    }
}

/// Handle held by a single SSE HTTP connection loop. Automatically unsubscribes on drop.
pub struct SseSubscription {
    bus: Arc<SseBus>,
    sub_id: u64,
    inner: Arc<(Mutex<SubQueue>, Condvar)>,
}

impl SseSubscription {
    pub fn sub_id(&self) -> u64 {
        self.sub_id
    }

    pub fn recv_timeout(&self, timeout: Duration) -> SseRecv {
        let (lock, cvar) = &*self.inner;
        let mut q = lock.lock().unwrap();
        loop {
            if let Some(ev) = q.queue.pop_front() {
                return SseRecv::Event(ev);
            }
            if let Some(reason) = q.closed {
                return SseRecv::Closed(reason);
            }
            let (guard, wait_res) = cvar.wait_timeout(q, timeout).unwrap();
            q = guard;
            if let Some(ev) = q.queue.pop_front() {
                return SseRecv::Event(ev);
            }
            if let Some(reason) = q.closed {
                return SseRecv::Closed(reason);
            }
            if wait_res.timed_out() {
                return SseRecv::Heartbeat;
            }
        }
    }
}

impl Drop for SseSubscription {
    fn drop(&mut self) {
        self.bus.unsubscribe(self.sub_id);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn topic_parsing_and_filtering_isolate_per_stream_subscribers() {
        assert_eq!(parse_topics_csv("overview,clients,tx"), TOPIC_OVERVIEW | TOPIC_CLIENTS);
        assert_eq!(parse_topics_csv("syslog,dmesg"), TOPIC_LOGS | TOPIC_DMESG);
        assert_eq!(
            parse_topics_json(r#"{"stream_id":1,"topics":["mesh","fttr"]}"#),
            Some(TOPIC_MESH | TOPIC_FTTR)
        );
        assert_eq!(parse_topics_json(r#"{"topics":[]}"#), Some(0));

        let bus = Arc::new(SseBus::new(4, 16));
        let sub_a = bus
            .subscribe_with_topics("sess-1".to_string(), None, TOPIC_OVERVIEW)
            .unwrap();
        let sub_b = bus
            .subscribe_with_topics("sess-1".to_string(), None, TOPIC_LOGS)
            .unwrap();

        assert_eq!(bus.active_topics_mask(), TOPIC_OVERVIEW | TOPIC_LOGS);

        bus.publish("overview.delta", "{\"a\":1}".to_string());
        bus.publish("logs.delta", "{\"lines\":[]}".to_string());
        bus.publish("tx.state", "{\"phase\":\"idle\"}".to_string());

        // sub_a gets overview.delta + tx.state (never logs.delta)
        match sub_a.recv_timeout(Duration::from_millis(50)) {
            SseRecv::Event(ev) => assert_eq!(ev.event, "overview.delta"),
            other => panic!("expected overview.delta, got {other:?}"),
        }
        match sub_a.recv_timeout(Duration::from_millis(50)) {
            SseRecv::Event(ev) => assert_eq!(ev.event, "tx.state"),
            other => panic!("expected tx.state, got {other:?}"),
        }
        assert_eq!(sub_a.recv_timeout(Duration::from_millis(15)), SseRecv::Heartbeat);

        // sub_b gets logs.delta + tx.state (never overview.delta)
        match sub_b.recv_timeout(Duration::from_millis(50)) {
            SseRecv::Event(ev) => assert_eq!(ev.event, "logs.delta"),
            other => panic!("expected logs.delta, got {other:?}"),
        }
        match sub_b.recv_timeout(Duration::from_millis(50)) {
            SseRecv::Event(ev) => assert_eq!(ev.event, "tx.state"),
            other => panic!("expected tx.state, got {other:?}"),
        }

        // Dynamic topic switch of sub_b only -> TOPIC_LOGS immediately becomes inactive
        assert_eq!(
            bus.update_session_topics("sess-1", Some(sub_b.sub_id()), TOPIC_MESH, true),
            1
        );
        assert_eq!(bus.active_topics_mask(), TOPIC_OVERVIEW | TOPIC_MESH);

        drop(sub_a);
        drop(sub_b);
        assert_eq!(bus.active_topics_mask(), 0);
    }
}
