// SPDX-License-Identifier: GPL-2.0-only
//! WHATWG EventSource SSE broadcast bus (`/api/v2/stream`) aligned 1:1 with
//! `docs/ferroos/api/events.yaml`:
//! - `retry: 2000`, `: heartbeat\n\n`, per-client bounded queue depth `64`
//! - Standard `id:`, `event:`, `data:` frames + `Last-Event-ID` resume
//! - Dot-separated event names (`hud.delta`, `overview.delta`, `tx.state`,
//!   `blackbox.event`, `auth.revoked`)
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
    max_queue: usize,
    inner: Arc<(Mutex<SubQueue>, Condvar)>,
}

struct BusState {
    next_event_id: u64,
    next_sub_id: u64,
    history: VecDeque<SseEvent>,
    subs: Vec<SubscriberEntry>,
    shutdown: bool,
}

/// Thread-safe SSE broadcast bus with bounded history and isolated per-client queues.
pub struct SseBus {
    max_clients: usize,
    client_queue_cap: usize,
    state: Mutex<BusState>,
}

impl SseBus {
    pub fn new(max_clients: usize, client_queue_cap: usize) -> Self {
        Self {
            max_clients: max_clients.max(1),
            client_queue_cap: client_queue_cap.max(2),
            state: Mutex::new(BusState {
                next_event_id: 1,
                next_sub_id: 1,
                history: VecDeque::with_capacity(HISTORY_RING_CAP),
                subs: Vec::new(),
                shutdown: false,
            }),
        }
    }

    /// Subscribe a client session, replaying missed events after `last_event_id` when possible.
    pub fn subscribe(
        self: &Arc<Self>,
        session_id: String,
        last_event_id: Option<u64>,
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
                    // Gap exceeded history window: instruct client to resync full snapshot
                    // Pure dot-separated lowercase event name per events.yaml:106-107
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
            max_queue: self.client_queue_cap,
            inner: Arc::clone(&inner),
        });

        Ok(SseSubscription {
            bus: Arc::clone(self),
            sub_id,
            inner,
        })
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

        for sub in &st.subs {
            let (lock, cvar) = &*sub.inner;
            let mut q = lock.lock().unwrap();
            if q.closed.is_some() {
                continue;
            }
            if q.queue.len() >= sub.max_queue {
                q.closed = Some(SseCloseReason::SlowClientOverflow);
                q.queue.clear();
            } else {
                q.queue.push_back(ev.clone());
            }
            cvar.notify_one();
        }
        st.subs.retain(|s| s.inner.0.lock().unwrap().closed.is_none());
        id
    }

    /// Publish one event to all subscribers without blocking.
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
        st.subs.retain(|s| s.sub_id != sub_id);
    }
}

/// Handle held by a single SSE HTTP connection loop. Automatically unsubscribes on drop.
pub struct SseSubscription {
    bus: Arc<SseBus>,
    sub_id: u64,
    inner: Arc<(Mutex<SubQueue>, Condvar)>,
}

impl SseSubscription {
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
