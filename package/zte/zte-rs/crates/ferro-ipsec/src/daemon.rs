// SPDX-License-Identifier: GPL-2.0-only
//! Event-driven `ferro-ipsec watch` supervisor (`NETLINK_ROUTE` + `SIGUSR1` self-pipe)
//! and non-blocking `ferro-ipsec event` hotplug trigger.
//!
//! Guarantees:
//! - Runs ONLY when `/etc/ipsec-gw/enabled` exists; exits `0` immediately when disabled.
//! - 750ms trailing-edge debounce coalesces WAN/PPPoE/DHCPv6/DAD flap storms without dropping trailing IPv6.
//! - Never prematurely kills an in-flight `CONNECTING` SA unless WAN IP changed or >15s timeout elapsed.
//! - Bounded exponential backoff (`2 -> 4 -> 8 -> 16 -> 32 -> 60s`), reset on WAN/IP change or `SIGUSR1`.
//! - Edge-triggered logging only on state transitions (zero log spam during backoff).

use std::fs;
use std::net::Ipv6Addr;
use std::os::raw::{c_int, c_void};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicI32, Ordering};

use ferro_common::atomic_io;
use zte_sys::libc_ffi::{
    close, fcntl, kill, poll, pollfd, read, signal, write, EINTR, F_GETFL, F_SETFL, O_NONBLOCK,
    POLLIN, SIGINT, SIGTERM, SIGUSR1,
};

use crate::config::load_config;
use crate::dataplane::{
    apply_nft_rules, discover_all_live_global_v6, discover_wan_devs, discover_wan_global_v6,
    setup_routes, setup_xfrm_dev,
};
use crate::lock::{acquire_ipsec_and_proxy_locks, acquire_ipsec_lock};
use crate::swanctl::{
    active_swanctl_confs, align_all_swanctl_confs, discover_profile_endpoints,
    sync_runtime_strongswan_conf, SwanctlConn,
};
use crate::sys::{
    is_live_root, resolve_root, Clock, CmdRunner, NoopNpuCtl, NpuCtl, OfflineSysrootRunner,
    RealCmdRunner, RealNpuCtl, SystemClock,
};

pub const WATCH_PID_FILE: &str = "/var/run/ferro-ipsec.pid";
pub const DEBOUNCE_MS: u64 = 750;
pub const HANDSHAKE_TIMEOUT_MS: u64 = 15_000;
pub const WAITING_WAN_FALLBACK_MS: u64 = 30_000;
pub const BACKOFF_SCHEDULE_MS: [u64; 6] = [2_000, 4_000, 8_000, 16_000, 32_000, 60_000];

const F_GETFD: c_int = 1;
const F_SETFD: c_int = 2;
const FD_CLOEXEC: c_int = 1;

extern "C" {
    fn pipe(fds: *mut c_int) -> c_int;
}

static SIG_PIPE_WR: AtomicI32 = AtomicI32::new(-1);

extern "C" fn handle_sigusr1(_sig: c_int) {
    let fd = SIG_PIPE_WR.load(Ordering::Relaxed);
    if fd >= 0 {
        let b: u8 = b'U';
        unsafe {
            let _ = write(fd, &b as *const u8 as *const c_void, 1);
        }
    }
}

extern "C" fn handle_sigterm(_sig: c_int) {
    let fd = SIG_PIPE_WR.load(Ordering::Relaxed);
    if fd >= 0 {
        let b: u8 = b'Q';
        unsafe {
            let _ = write(fd, &b as *const u8 as *const c_void, 1);
        }
    }
}

/// Supervisor state machine states.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WatchState {
    Disabled,
    WaitingWan,
    Handshaking,
    Established,
    Backoff,
}

impl WatchState {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Disabled => "Disabled",
            Self::WaitingWan => "WaitingWan",
            Self::Handshaking => "Handshaking",
            Self::Established => "Established",
            Self::Backoff => "Backoff",
        }
    }
}

/// Live strongSwan SA probe state parsed from `swanctl --list-sas`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SaProbe {
    Established {
        local_v6: Option<Ipv6Addr>,
    },
    Connecting {
        local_v6: Option<Ipv6Addr>,
        age_secs: u64,
    },
    Down,
}

/// Snapshot collected during a single supervisor reconcile pass.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReconcileProbe {
    pub enabled: bool,
    pub ipv6_only: bool,
    pub wan_ready: bool,
    pub wan_v6: Option<Ipv6Addr>,
    pub wan_v4_dev: Option<String>,
    pub sa: SaProbe,
    pub dataplane_ok: bool,
}

/// Side-effect interface for `WatchMachine` (implemented by live router ops & host unit test mocks).
pub trait WatchOps {
    fn probe(&mut self) -> ReconcileProbe;
    fn ensure_dataplane(&mut self) -> Result<(), String>;
    fn initiate_tunnel(&mut self, terminate_first: bool) -> Result<SaProbe, String>;
    fn log_transition(&mut self, from: WatchState, to: WatchState, reason: &str);
}

/// Pure, deterministic event-driven IPsec watchdog state machine.
pub struct WatchMachine {
    state: WatchState,
    debounce_until_ms: Option<u64>,
    retry_at_ms: Option<u64>,
    handshake_started_ms: Option<u64>,
    backoff_step: usize,
    last_wan_v6: Option<Ipv6Addr>,
    last_wan_v4_dev: Option<String>,
    last_probed_wan: (Option<Ipv6Addr>, Option<String>),
    reconcile_count: u64,
}

impl Default for WatchMachine {
    fn default() -> Self {
        Self::new()
    }
}

impl WatchMachine {
    pub fn new() -> Self {
        Self {
            state: WatchState::WaitingWan,
            debounce_until_ms: None,
            retry_at_ms: None,
            handshake_started_ms: None,
            backoff_step: 0,
            last_wan_v6: None,
            last_wan_v4_dev: None,
            last_probed_wan: (None, None),
            reconcile_count: 0,
        }
    }

    pub fn state(&self) -> WatchState {
        self.state
    }

    pub fn reconcile_count(&self) -> u64 {
        self.reconcile_count
    }

    pub fn backoff_step(&self) -> usize {
        self.backoff_step
    }

    pub fn is_disabled(&self) -> bool {
        self.state == WatchState::Disabled
    }

    /// Schedule an immediate initial reconcile at `now_ms`.
    pub fn schedule_immediate(&mut self, now_ms: u64) {
        self.debounce_until_ms = Some(now_ms);
    }

    /// Record a network/hotplug/SIGUSR1 event at `now_ms`.
    /// Resets exponential backoff and extends the 750ms trailing-edge debounce window.
    pub fn on_net_event(&mut self, now_ms: u64) {
        if self.state == WatchState::Disabled {
            return;
        }
        self.backoff_step = 0;
        self.retry_at_ms = None;
        self.debounce_until_ms = Some(now_ms.saturating_add(DEBOUNCE_MS));
    }

    /// Next monotonic millisecond deadline when `step()` must be woken (`None` = wait indefinitely).
    pub fn next_deadline_ms(&self) -> Option<u64> {
        if self.state == WatchState::Disabled {
            return None;
        }
        let hs_deadline = self
            .handshake_started_ms
            .map(|start| start.saturating_add(HANDSHAKE_TIMEOUT_MS));
        let mut best: Option<u64> = None;
        for cand in [self.debounce_until_ms, self.retry_at_ms, hs_deadline]
            .into_iter()
            .flatten()
        {
            best = Some(match best {
                Some(cur) => cur.min(cand),
                None => cand,
            });
        }
        best
    }

    /// Advance the state machine at monotonic timestamp `now_ms`.
    /// Returns `true` if a reconcile pass ran on this tick.
    pub fn step(&mut self, now_ms: u64, ops: &mut dyn WatchOps) -> bool {
        if self.state == WatchState::Disabled {
            return false;
        }

        let debounce_due = self.debounce_until_ms.is_some_and(|d| now_ms >= d);
        let retry_due = self.retry_at_ms.is_some_and(|r| now_ms >= r);
        let hs_timeout_due = self
            .handshake_started_ms
            .is_some_and(|s| now_ms.saturating_sub(s) >= HANDSHAKE_TIMEOUT_MS);

        if !debounce_due && !retry_due && !hs_timeout_due {
            return false;
        }

        if debounce_due {
            self.debounce_until_ms = None;
        }
        if retry_due {
            self.retry_at_ms = None;
        }

        self.reconcile(now_ms, ops);
        true
    }

    fn transition(&mut self, to: WatchState, reason: &str, ops: &mut dyn WatchOps) {
        if self.state != to {
            let from = self.state;
            self.state = to;
            ops.log_transition(from, to, reason);
        }
    }

    fn enter_backoff(&mut self, now_ms: u64, reason: &str, ops: &mut dyn WatchOps) {
        let idx = self.backoff_step.min(BACKOFF_SCHEDULE_MS.len() - 1);
        let delay = BACKOFF_SCHEDULE_MS[idx];
        self.backoff_step = (self.backoff_step + 1).min(BACKOFF_SCHEDULE_MS.len() - 1);
        self.handshake_started_ms = None;
        self.retry_at_ms = Some(now_ms.saturating_add(delay));
        self.transition(WatchState::Backoff, reason, ops);
    }

    fn reconcile(&mut self, now_ms: u64, ops: &mut dyn WatchOps) {
        self.reconcile_count += 1;
        let probe = ops.probe();

        if !probe.enabled {
            self.debounce_until_ms = None;
            self.retry_at_ms = None;
            self.handshake_started_ms = None;
            self.transition(WatchState::Disabled, "enabled flag removed", ops);
            return;
        }

        let probed_wan = (probe.wan_v6, probe.wan_v4_dev.clone());
        if probed_wan != self.last_probed_wan {
            self.backoff_step = 0;
            self.last_probed_wan = probed_wan;
        }

        let wan_v6_rotated = self.last_wan_v6.is_some() && probe.wan_v6 != self.last_wan_v6;
        let wan_dev_changed = probe.wan_v4_dev != self.last_wan_v4_dev;

        // Wait cleanly if WAN isn't ready yet (e.g. IPv6-only remote without global WAN IPv6).
        if !probe.wan_ready || (probe.ipv6_only && probe.wan_v6.is_none()) {
            self.last_wan_v6 = probe.wan_v6;
            self.last_wan_v4_dev = probe.wan_v4_dev;
            self.handshake_started_ms = None;
            self.retry_at_ms = Some(now_ms.saturating_add(WAITING_WAN_FALLBACK_MS));
            self.transition(WatchState::WaitingWan, "waiting for WAN connectivity", ops);
            return;
        }

        // Check existing ESTABLISHED SA (requires INSTALLED child SA via `parse_sa_probe`).
        if let SaProbe::Established { local_v6 } = probe.sa {
            let v6_ok = !probe.ipv6_only || local_v6 == probe.wan_v6;
            let local_v6_consistent =
                local_v6.is_none() || probe.wan_v6.is_none() || local_v6 == probe.wan_v6;
            if v6_ok && local_v6_consistent && !wan_v6_rotated {
                if !probe.dataplane_ok || wan_dev_changed {
                    if let Err(e) = ops.ensure_dataplane() {
                        self.enter_backoff(
                            now_ms,
                            &format!("dataplane reconcile failed: {e}"),
                            ops,
                        );
                        return;
                    }
                }
                self.last_wan_v6 = probe.wan_v6;
                self.last_wan_v4_dev = probe.wan_v4_dev;
                self.backoff_step = 0;
                self.handshake_started_ms = None;
                self.retry_at_ms = None;
                self.transition(WatchState::Established, "IPsec SA established", ops);
                return;
            }
        }

        // Never prematurely terminate an in-flight CONNECTING SA unless WAN IP changed or >15s timeout!
        if let SaProbe::Connecting { local_v6, age_secs } = probe.sa {
            let v6_mismatch = probe.ipv6_only
                && local_v6.is_some()
                && probe.wan_v6.is_some()
                && local_v6 != probe.wan_v6;
            let tracked_elapsed = self
                .handshake_started_ms
                .map(|s| now_ms.saturating_sub(s))
                .unwrap_or(0);
            let timed_out = tracked_elapsed >= HANDSHAKE_TIMEOUT_MS
                || age_secs.saturating_mul(1000) >= HANDSHAKE_TIMEOUT_MS;

            if !wan_v6_rotated && !v6_mismatch && !timed_out {
                if !probe.dataplane_ok || wan_dev_changed {
                    if let Err(e) = ops.ensure_dataplane() {
                        self.enter_backoff(
                            now_ms,
                            &format!("dataplane reconcile failed: {e}"),
                            ops,
                        );
                        return;
                    }
                }
                if self.handshake_started_ms.is_none() {
                    self.handshake_started_ms = Some(now_ms);
                }
                self.last_wan_v6 = probe.wan_v6;
                self.last_wan_v4_dev = probe.wan_v4_dev;
                self.transition(WatchState::Handshaking, "IKE handshake in progress", ops);
                return;
            }
        }

        if let Err(e) = ops.ensure_dataplane() {
            self.enter_backoff(now_ms, &format!("dataplane reconcile failed: {e}"), ops);
            return;
        }

        // Record applied WAN state only after dataplane reconciliation succeeded.
        self.last_wan_v6 = probe.wan_v6;
        self.last_wan_v4_dev = probe.wan_v4_dev;

        // On attempt 1 (`backoff_step == 0`) with `SaProbe::Down`, initiate without terminating so
        // a live childless IKE_SA can bring up its missing child cleanly; on retry (`backoff_step > 0`),
        // terminate+reinitiate any wedged IKE_SA.
        let need_terminate = !matches!(probe.sa, SaProbe::Down) || self.backoff_step > 0;
        match ops.initiate_tunnel(need_terminate) {
            Ok(SaProbe::Established { .. }) => {
                self.backoff_step = 0;
                self.handshake_started_ms = None;
                self.retry_at_ms = None;
                self.transition(WatchState::Established, "IPsec SA established", ops);
            }
            Ok(SaProbe::Connecting { .. }) => {
                self.handshake_started_ms = Some(now_ms);
                self.retry_at_ms = None;
                self.transition(WatchState::Handshaking, "IKE handshake initiated", ops);
            }
            Ok(SaProbe::Down) => {
                self.enter_backoff(now_ms, "IKE initiation did not establish SA", ops);
            }
            Err(e) => {
                self.enter_backoff(now_ms, &format!("IKE initiation failed: {e}"), ops);
            }
        }
    }
}

/// Parse `swanctl --list-sas` output into `SaProbe`.
///
/// Matches `status::parse_swanctl_sas` semantics: `SaProbe::Established` requires BOTH an
/// `ESTABLISHED` IKEv2 SA and at least one `INSTALLED` child SA (`ESP:` or `TUNNEL`).
pub fn parse_sa_probe(text: &str) -> SaProbe {
    let mut ike_established = false;
    let mut ike_connecting = false;
    let mut child_installed = false;
    let mut child_transitioning = false;
    let mut local_v6: Option<Ipv6Addr> = None;
    let mut age_secs: u64 = 0;

    for raw in text.lines() {
        let line = raw.trim();
        if line.contains("ESTABLISHED") && line.contains("IKEv2") {
            ike_established = true;
        } else if line.contains("CONNECTING") && line.contains("IKEv2") {
            ike_connecting = true;
        } else if line.contains("INSTALLED")
            && (line.contains("ESP:") || line.contains("TUNNEL"))
        {
            child_installed = true;
        } else if line.contains("INSTALLING") || line.contains("REKEYING") {
            child_transitioning = true;
        } else if line.starts_with("local ") {
            if let Some((_, rhs)) = line.split_once('@') {
                let tok = rhs.trim().split('[').next().unwrap_or("").trim();
                if let Ok(ip) = tok.parse::<Ipv6Addr>() {
                    local_v6 = Some(ip);
                }
            }
        } else if line.starts_with("established ") || line.starts_with("connecting ") {
            if let Some(tok) = line.split_ascii_whitespace().nth(1) {
                if let Some(s) = tok.strip_suffix('s') {
                    age_secs = s.parse::<u64>().unwrap_or(0);
                }
            }
        }
    }

    if ike_established && child_installed {
        SaProbe::Established { local_v6 }
    } else if ike_connecting || (ike_established && child_transitioning) {
        SaProbe::Connecting { local_v6, age_secs }
    } else {
        SaProbe::Down
    }
}

/// Check if hotplug interface name should be ignored (loopback, LAN, IPTV, xfrm).
pub fn is_ignored_hotplug_iface(iface: &str) -> bool {
    let i = iface.trim();
    i.is_empty()
        || i == "lo"
        || i == "loopback"
        || i == "lan"
        || i == "br-lan"
        || i.starts_with("lan")
        || i.starts_with("zte_iptv")
        || i.starts_with("xfrm")
}

/// Live router `WatchOps` implementation backed by `CmdRunner` + `NpuCtl` + cross-process locks.
struct LiveWatchOps<'a> {
    root: &'a Path,
    runner: &'a dyn CmdRunner,
    npu: &'a dyn NpuCtl,
    conns: Vec<SwanctlConn>,
    remotes_v4: Vec<std::net::Ipv4Addr>,
    remotes_v6: Vec<Ipv6Addr>,
}

impl<'a> LiveWatchOps<'a> {
    fn new(root: &'a Path, runner: &'a dyn CmdRunner, npu: &'a dyn NpuCtl) -> Self {
        Self {
            root,
            runner,
            npu,
            conns: Vec::new(),
            remotes_v4: Vec::new(),
            remotes_v6: Vec::new(),
        }
    }

    fn has_charon(&self) -> bool {
        self.runner
            .run("pidof", &["charon"], 2_000)
            .is_ok_and(|o| o.code == 0 && !o.stdout.trim().is_empty())
            || self
                .runner
                .run("pidof", &["charon-systemd"], 2_000)
                .is_ok_and(|o| o.code == 0 && !o.stdout.trim().is_empty())
    }
}

impl WatchOps for LiveWatchOps<'_> {
    fn probe(&mut self) -> ReconcileProbe {
        let enabled = resolve_root(self.root, "/etc/ipsec-gw/enabled").exists();
        if !enabled {
            if self.has_charon() {
                let _ = self.runner.run("/etc/init.d/swanctl", &["stop"], 8_000);
            }
            return ReconcileProbe {
                enabled: false,
                ipv6_only: false,
                wan_ready: false,
                wan_v6: None,
                wan_v4_dev: None,
                sa: SaProbe::Down,
                dataplane_ok: false,
            };
        }

        let cfg = load_config(self.root).unwrap_or_default();
        let (conns, r4, r6) = discover_profile_endpoints(self.root, &cfg);
        let ipv6_only = !conns.is_empty() && conns.iter().all(SwanctlConn::is_ipv6_only);
        self.conns = conns;
        self.remotes_v4 = r4;
        self.remotes_v6 = r6;

        let wan_devs = discover_wan_devs(&cfg, self.runner);
        let wan_v6 = discover_wan_global_v6(&wan_devs, self.runner);
        let wan_ready = wan_devs.v4_dev.is_some() || wan_devs.v6_dev.is_some() || wan_v6.is_some();

        let primary_ike = self
            .conns
            .first()
            .map(|c| c.name.as_str())
            .unwrap_or("ferro_gw");
        let sa_out = self
            .runner
            .run("swanctl", &["--list-sas", "--ike", primary_ike], 3_000)
            .ok()
            .filter(|o| o.code == 0)
            .map(|o| o.stdout)
            .unwrap_or_default();
        let sa = parse_sa_probe(&sa_out);

        let xfrm_ok = self
            .runner
            .run("ip", &["link", "show", "dev", "xfrm0"], 2_000)
            .is_ok_and(|o| o.code == 0);
        let nft_ok = self
            .runner
            .run("nft", &["-t", "list", "table", "inet", "ipsec_gw"], 2_000)
            .is_ok_and(|o| o.code == 0);

        ReconcileProbe {
            enabled,
            ipv6_only,
            wan_ready,
            wan_v6,
            wan_v4_dev: wan_devs.v4_dev,
            sa,
            dataplane_ok: xfrm_ok && nft_ok,
        }
    }

    fn ensure_dataplane(&mut self) -> Result<(), String> {
        let _locks = acquire_ipsec_and_proxy_locks(self.root)?;
        if !resolve_root(self.root, "/etc/ipsec-gw/enabled").exists() {
            return Ok(());
        }
        let cfg = load_config(self.root)?;
        self.npu.disarm_tun(self.root)?;
        let wan_devs = discover_wan_devs(&cfg, self.runner);
        setup_xfrm_dev(&cfg, &wan_devs, self.runner)?;
        setup_routes(
            self.root,
            &cfg,
            &self.remotes_v4,
            &self.remotes_v6,
            self.runner,
        )?;
        apply_nft_rules(
            self.root,
            &cfg,
            &self.remotes_v4,
            &self.remotes_v6,
            self.runner,
        )?;
        let _ = sync_runtime_strongswan_conf(self.root);
        let _ = crate::dns::ensure_dhcp_dns_converged(self.root, &cfg, self.runner);
        Ok(())
    }

    fn initiate_tunnel(&mut self, terminate_first: bool) -> Result<SaProbe, String> {
        let _lock = acquire_ipsec_lock(self.root)?;
        if !resolve_root(self.root, "/etc/ipsec-gw/enabled").exists() {
            return Ok(SaProbe::Down);
        }
        if active_swanctl_confs(self.root).is_empty() {
            return Err("no active swanctl profile".to_string());
        }
        let cfg = load_config(self.root)?;
        let wan_devs = discover_wan_devs(&cfg, self.runner);
        let wan_v6 = discover_wan_global_v6(&wan_devs, self.runner);
        let live_v6s = discover_all_live_global_v6(self.runner);
        let _ = align_all_swanctl_confs(self.root, wan_v6, &live_v6s);
        let _ = sync_runtime_strongswan_conf(self.root);

        if !self.has_charon() {
            let _ = self.runner.run("/etc/init.d/swanctl", &["start"], 10_000);
            std::thread::sleep(std::time::Duration::from_millis(500));
        }

        if terminate_first {
            for conn in &self.conns {
                let _ = self
                    .runner
                    .run("swanctl", &["--terminate", "--ike", &conn.name], 5_000);
            }
        }

        let load = self.runner.run("swanctl", &["--load-all"], 8_000)?;
        if load.code != 0 {
            return Err(format!("swanctl --load-all failed: {}", load.stderr.trim()));
        }

        let mut children: Vec<String> = Vec::new();
        for conn in &self.conns {
            for ch in &conn.children {
                if !children.contains(ch) {
                    children.push(ch.clone());
                }
            }
        }
        if children.is_empty() {
            children.push("xfrm0".to_string());
        }

        for ch in &children {
            let _ = self.runner.run(
                "swanctl",
                &["--initiate", "--child", ch, "--timeout", "8"],
                12_000,
            );
        }

        let primary_ike = self
            .conns
            .first()
            .map(|c| c.name.as_str())
            .unwrap_or("ferro_gw");
        let sa_out = self
            .runner
            .run("swanctl", &["--list-sas", "--ike", primary_ike], 3_000)
            .ok()
            .filter(|o| o.code == 0)
            .map(|o| o.stdout)
            .unwrap_or_default();
        Ok(parse_sa_probe(&sa_out))
    }

    fn log_transition(&mut self, from: WatchState, to: WatchState, reason: &str) {
        let msg = format!("watch state {} -> {}: {}", from.as_str(), to.as_str(), reason);
        let _ = self.runner.run("logger", &["-t", "ferro-ipsec", &msg], 2_000);
    }
}

struct PidFileGuard {
    path: PathBuf,
}

impl PidFileGuard {
    fn create(root: &Path) -> Result<Self, String> {
        let path = resolve_root(root, WATCH_PID_FILE);
        let pid_str = format!("{}\n", std::process::id());
        atomic_io::write_atomic_str(&path, &pid_str, 0o644)
            .map_err(|e| format!("failed writing pidfile {}: {e}", path.display()))?;
        Ok(Self { path })
    }
}

impl Drop for PidFileGuard {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.path);
    }
}

/// Signal running `ferro-ipsec watch` daemon with `SIGUSR1` (returns `true` if signal delivered).
pub fn signal_watch_daemon(root: &Path, sig: c_int) -> bool {
    let pid_path = resolve_root(root, WATCH_PID_FILE);
    let Ok(raw) = fs::read_to_string(&pid_path) else {
        return false;
    };
    let Ok(pid) = raw.trim().parse::<c_int>() else {
        return false;
    };
    if pid <= 1 {
        return false;
    }
    unsafe { kill(pid, sig) == 0 }
}

/// Handle `ferro-ipsec event --action <act> --iface <iface>` hotplug trigger.
/// Wakes `ferro-ipsec watch` via `SIGUSR1` when running; falls back to one locked boot reconcile.
pub fn cmd_event(root: &Path, action: &str, iface: &str) -> Result<String, String> {
    if !resolve_root(root, "/etc/ipsec-gw/enabled").exists() {
        return Ok("disabled; ignored".to_string());
    }
    if !matches!(action, "" | "ifup" | "ifupdate" | "ifdown") {
        return Ok(format!("ignored action '{action}'"));
    }
    if !iface.is_empty() && is_ignored_hotplug_iface(iface) {
        return Ok(format!("ignored iface '{iface}'"));
    }

    if signal_watch_daemon(root, SIGUSR1) {
        return Ok("signaled watch daemon".to_string());
    }

    // Fallback when watch daemon is not running yet (e.g. early boot before S90ferro-ipsec):
    // run one bounded locked reconcile (blocking on lock so trailing IPv6 events are NEVER lost!).
    cmd_boot_reconcile(root)
}

pub fn stop_orphan_swanctl_if_disabled(root: &Path, runner: &dyn CmdRunner) -> bool {
    if resolve_root(root, "/etc/ipsec-gw/enabled").exists() {
        return false;
    }
    let ops = LiveWatchOps::new(root, runner, &NoopNpuCtl);
    if ops.has_charon() {
        let _ = runner.run("/etc/init.d/swanctl", &["stop"], 8_000);
        return true;
    }
    false
}

/// One-shot locked boot reconcile (`ferro-ipsec boot`).
pub fn cmd_boot_reconcile(root: &Path) -> Result<String, String> {
    if !resolve_root(root, "/etc/ipsec-gw/enabled").exists() {
        if is_live_root(root) {
            let _ = stop_orphan_swanctl_if_disabled(root, &RealCmdRunner);
        }
        return Ok("disabled".to_string());
    }
    if is_live_root(root) {
        let runner = RealCmdRunner;
        let npu = RealNpuCtl;
        run_single_reconcile(root, &runner, &npu)
    } else {
        let runner = OfflineSysrootRunner::new(root);
        let npu = NoopNpuCtl;
        run_single_reconcile(root, &runner, &npu)
    }
}

pub fn run_single_reconcile(
    root: &Path,
    runner: &dyn CmdRunner,
    npu: &dyn NpuCtl,
) -> Result<String, String> {
    let clock = SystemClock;
    let now = clock.now_ms();
    let mut ops = LiveWatchOps::new(root, runner, npu);
    let mut machine = WatchMachine::new();
    machine.schedule_immediate(now);
    machine.step(now, &mut ops);
    Ok(format!("boot reconcile state={}", machine.state().as_str()))
}

fn set_fd_nonblock_cloexec(fd: c_int) {
    unsafe {
        let fd_flags = fcntl(fd, F_GETFD);
        if fd_flags >= 0 {
            let _ = fcntl(fd, F_SETFD, fd_flags | FD_CLOEXEC);
        }
        let fl_flags = fcntl(fd, F_GETFL);
        if fl_flags >= 0 {
            let _ = fcntl(fd, F_SETFL, fl_flags | O_NONBLOCK);
        }
    }
}

#[cfg(target_os = "linux")]
fn open_rtnetlink_socket() -> Option<c_int> {
    use zte_sys::libc_ffi::{bind, socklen_t, socket, AF_NETLINK, SOCK_CLOEXEC, SOCK_NONBLOCK, SOCK_RAW};
    const NETLINK_ROUTE: c_int = 0;
    // RTMGRP_LINK (0x1) | RTMGRP_IPV4_IFADDR (0x10) | RTMGRP_IPV4_ROUTE (0x40)
    // | RTMGRP_IPV6_IFADDR (0x100) | RTMGRP_IPV6_ROUTE (0x400)
    const RTMGRP_MASK: u32 = 0x1 | 0x10 | 0x40 | 0x100 | 0x400;

    #[repr(C)]
    struct SockAddrNl {
        nl_family: u16,
        nl_pad: u16,
        nl_pid: u32,
        nl_groups: u32,
    }

    let fd = unsafe { socket(AF_NETLINK, SOCK_RAW | SOCK_NONBLOCK | SOCK_CLOEXEC, NETLINK_ROUTE) };
    if fd < 0 {
        return None;
    }
    let addr = SockAddrNl {
        nl_family: AF_NETLINK as u16,
        nl_pad: 0,
        nl_pid: 0,
        nl_groups: RTMGRP_MASK,
    };
    let rc = unsafe {
        bind(
            fd,
            &addr as *const SockAddrNl as *const c_void,
            std::mem::size_of::<SockAddrNl>() as socklen_t,
        )
    };
    if rc < 0 {
        unsafe {
            close(fd);
        }
        return None;
    }
    Some(fd)
}

#[cfg(not(target_os = "linux"))]
fn open_rtnetlink_socket() -> Option<c_int> {
    None
}

fn drain_fd(fd: c_int) -> (bool, bool) {
    let mut got_wake = false;
    let mut got_quit = false;
    let mut buf = [0u8; 4096];
    loop {
        let n = unsafe { read(fd, buf.as_mut_ptr() as *mut c_void, buf.len()) };
        if n <= 0 {
            break;
        }
        for &b in &buf[..n as usize] {
            if b == b'Q' {
                got_quit = true;
            } else {
                got_wake = true;
            }
        }
    }
    (got_wake, got_quit)
}

/// Run the procd-managed event-driven `ferro-ipsec watch` daemon.
/// Exits `0` immediately if `/etc/ipsec-gw/enabled` does not exist (stopping any orphan `swanctl`).
pub fn run_watch_daemon(root: &Path) -> Result<(), String> {
    if !resolve_root(root, "/etc/ipsec-gw/enabled").exists() {
        if is_live_root(root) {
            let _ = stop_orphan_swanctl_if_disabled(root, &RealCmdRunner);
        }
        return Ok(());
    }

    let _pid_guard = PidFileGuard::create(root)?;

    let mut pipe_fds = [-1 as c_int; 2];
    if unsafe { pipe(pipe_fds.as_mut_ptr()) } != 0 {
        return Err("failed creating signal self-pipe".to_string());
    }
    let sig_rd = pipe_fds[0];
    let sig_wr = pipe_fds[1];
    set_fd_nonblock_cloexec(sig_rd);
    set_fd_nonblock_cloexec(sig_wr);
    SIG_PIPE_WR.store(sig_wr, Ordering::Relaxed);

    unsafe {
        signal(SIGUSR1, handle_sigusr1 as *const () as usize);
        signal(SIGTERM, handle_sigterm as *const () as usize);
        signal(SIGINT, handle_sigterm as *const () as usize);
    }

    let nl_fd = open_rtnetlink_socket();

    let clock = SystemClock;
    let runner = RealCmdRunner;
    let npu = RealNpuCtl;
    let mut ops = LiveWatchOps::new(root, &runner, &npu);
    let mut machine = WatchMachine::new();
    machine.schedule_immediate(clock.now_ms());

    loop {
        let now = clock.now_ms();
        machine.step(now, &mut ops);
        if machine.is_disabled() {
            break;
        }

        let timeout_ms: c_int = match machine.next_deadline_ms() {
            Some(dl) => {
                let rem = dl.saturating_sub(clock.now_ms());
                rem.min(60_000) as c_int
            }
            None => 60_000,
        };

        let mut pfds = [
            pollfd {
                fd: sig_rd,
                events: POLLIN,
                revents: 0,
            },
            pollfd {
                fd: nl_fd.unwrap_or(-1),
                events: if nl_fd.is_some() { POLLIN } else { 0 },
                revents: 0,
            },
        ];
        let nfds = if nl_fd.is_some() { 2 } else { 1 };
        let rc = unsafe { poll(pfds.as_mut_ptr(), nfds, timeout_ms) };
        if rc < 0 {
            let err = std::io::Error::last_os_error();
            if err.raw_os_error() == Some(EINTR) {
                continue;
            }
            break;
        }

        let mut net_event = false;
        if (pfds[0].revents & POLLIN) != 0 {
            let (wake, quit) = drain_fd(sig_rd);
            if quit {
                break;
            }
            if wake {
                net_event = true;
            }
        }
        if let Some(nfd) = nl_fd {
            if (pfds[1].revents & POLLIN) != 0 {
                let mut nl_buf = [0u8; 8192];
                loop {
                    let n = unsafe { read(nfd, nl_buf.as_mut_ptr() as *mut c_void, nl_buf.len()) };
                    if n <= 0 {
                        break;
                    }
                    net_event = true;
                }
            }
        }

        if net_event {
            machine.on_net_event(clock.now_ms());
        }
    }

    SIG_PIPE_WR.store(-1, Ordering::Relaxed);
    unsafe {
        if let Some(nfd) = nl_fd {
            close(nfd);
        }
        close(sig_rd);
        close(sig_wr);
    }
    Ok(())
}
