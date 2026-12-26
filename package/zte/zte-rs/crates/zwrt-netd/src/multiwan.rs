// SPDX-License-Identifier: GPL-2.0-only
//! Multi-WAN controller, sub-500ms active health prober (ICMP/TCP/UDP),
//! per-`wanid` ZCAM hardware offload flush hook, and atomic `/run/zwrt/net-state.json` writer.

#![allow(dead_code)]

use crate::config::{MultiWanCfg, MultiWanMode, WanCfg, WanProto};
use crate::netlink::{EcmpNextHop, IpAddrKind, RtNetlinkSocket, RT_TABLE_MAIN};
#[cfg(target_os = "linux")]
use std::ffi::CString;
use std::fs;
use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpStream, ToSocketAddrs, UdpSocket};
use std::os::raw::{c_int, c_void};
use std::os::unix::io::AsRawFd;
use std::path::Path;
use std::time::Duration;
use zte_sys::json::JsonWriter;
#[cfg(target_os = "linux")]
use zte_sys::libc_ffi::{
    connect, getsockopt, poll, pollfd, AF_INET6, EINPROGRESS, POLLOUT, SOCK_NONBLOCK, SOCK_STREAM,
    SO_BINDTODEVICE,
};
use zte_sys::libc_ffi::{
    close, copy_str_to_buf, ioctl_ptr, monotonic_ms, monotonic_ns, open_path, realtime_sec,
    recvfrom, sendto, setsockopt, socket, sockaddr_in, socklen_t, timeval, AF_INET, IPPROTO_ICMP,
    O_RDWR, SOCK_CLOEXEC, SOCK_DGRAM, SOL_SOCKET, SO_RCVTIMEO, SO_SNDTIMEO,
};
use zte_sys::sysfs::{read_trimmed, resolve_path};
use zte_sys::uapi_npu::{
    wan_binding_device, zte_npu_wan_binding_req, ZTE_NPU_CTL_IOC_WAN_BINDING, ZTE_NPU_WAN_BIND_F_FLUSH,
    zte_npu_wan_ports_req, ZTE_NPU_CTL_DEV_PATH, ZTE_NPU_CTL_IOC_SYNC_WAN_PORTS,
    ZTE_NPU_CTL_VERSION, ZTE_NPU_WAN_MAX_PORTS, ZTE_NPU_WAN_OP_SYNC,
};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WanHealthState {
    Unknown,
    Up,
    Degraded,
    Down,
}

impl WanHealthState {
    pub fn as_str(&self) -> &'static str {
        match self {
            WanHealthState::Unknown => "unknown",
            WanHealthState::Up => "up",
            WanHealthState::Degraded => "degraded",
            WanHealthState::Down => "down",
        }
    }

    pub fn is_healthy(&self) -> bool {
        matches!(self, WanHealthState::Up | WanHealthState::Degraded)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ProbeMethod {
    Tcp,
    Udp,
    Icmp,
}

impl ProbeMethod {
    pub fn as_str(&self) -> &'static str {
        match self {
            ProbeMethod::Tcp => "tcp",
            ProbeMethod::Udp => "udp",
            ProbeMethod::Icmp => "icmp",
        }
    }
}

#[derive(Clone, Debug)]
pub struct ProbeOutcome {
    pub reachable: bool,
    pub rtt_us: u64,
    pub method: ProbeMethod,
    pub target: String,
    pub error: Option<String>,
}

/// P0-04 Multi-WAN `meta mark` selector mask (`[7:0]`, disjoint from proxy `[15:8]`, VPN `[19:16]`,
/// flowtable gate `[23:20]`, and policy generation `[31:24]`).
pub const MULTIWAN_FWMARK_MASK: u32 = 0x0000_00FF;

#[derive(Clone, Debug)]
pub struct ZcamFlushResult {
    pub wan_id: u32,
    pub debugfs_flushed: bool,
    pub debugfs_path: Option<String>,
    pub ioctl_synced: bool,
    pub pppoe_sid: u16,
    pub connection_generation: u64,
    pub wanid_mask: u32,
    pub matched: u32,
    pub flushed: u32,
    pub degraded: bool,
    pub message: String,
}

/// Canonical Multi-WAN line identity in `zwrt-netd` (P0-05 / GPT §2.1.4).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NetdWanLineIdentity {
    pub logical_wan_id: String,
    pub board_id: String,
    pub lower_ifindex: u32,
    pub vlan_id: u16,
    pub pppoe_session_id: u16,
    pub connection_generation: u64,
    pub routing_table: u32,
    pub policy_generation: u64,
    pub observed_wanid_mask: u32,
}

impl NetdWanLineIdentity {
    pub fn to_json(&self) -> String {
        let mut w = JsonWriter::with_capacity(384);
        w.begin_obj();
        w.kv_str("logical_wan_id", &self.logical_wan_id);
        w.kv_str("board_id", &self.board_id);
        w.kv_u64("lower_ifindex", self.lower_ifindex as u64);
        w.kv_u64("vlan_id", self.vlan_id as u64);
        w.kv_u64("pppoe_session_id", self.pppoe_session_id as u64);
        w.kv_u64("connection_generation", self.connection_generation);
        w.kv_u64("routing_table", self.routing_table as u64);
        w.kv_u64("policy_generation", self.policy_generation);
        w.kv_u64("observed_wanid_mask", self.observed_wanid_mask as u64);
        w.end_obj();
        w.into_string()
    }
}

/// Injectable Patch 749 `/dev/zx279133-ctl` binding ioctl abstraction for unit testing.
pub trait WanBindingIo {
    fn wan_binding(&self, req: &mut zte_npu_wan_binding_req) -> Result<(), i32>;
    fn sync_wan_ports(&self, req: &mut zte_npu_wan_ports_req) -> Result<(), i32>;
}

/// Truthful USB-WAN PPU D-22 / Patch 435 hardware offload capability (P0-05).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UsbWanOffload {
    /// SMAC0 / HW Port 1 / internal PHY10 is occupied (e.g. `ge-ports/port@0` `label = "lan5"`
    /// on G100S-17N3 / G100P-17N3-256M / G100P-17N6). Software forwarding only.
    UnsupportedSmac0InUse,
    /// Platform is ZX279132, DSA switch mode, or lacks `zte,direct-multi-port`.
    UnsupportedPlatformTopology,
    /// DTB confirms SMAC0 free and Patch 435 debugfs `/sys/kernel/debug/zx279133-usb` is live.
    SupportedD22Active,
    /// DTB confirms SMAC0 free, Patch 435 runtime hook not yet active.
    SupportedD22Available,
    /// Device tree unavailable; conservatively refuse to claim hardware offload.
    Unknown,
}

impl UsbWanOffload {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::UnsupportedSmac0InUse => "unsupported_smac0_in_use",
            Self::UnsupportedPlatformTopology => "unsupported_platform_topology",
            Self::SupportedD22Active => "supported_d22_active",
            Self::SupportedD22Available => "supported_d22_available",
            Self::Unknown => "unknown",
        }
    }

    pub fn is_hw_supported(self) -> bool {
        matches!(self, Self::SupportedD22Active | Self::SupportedD22Available)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UsbWanProbeReport {
    pub status: UsbWanOffload,
    pub board_compatible: Option<String>,
    pub smac0_occupant_label: Option<String>,
    pub forwarding_path: &'static str,
    pub reason: String,
}

impl UsbWanProbeReport {
    pub fn to_json(&self) -> String {
        let mut w = JsonWriter::with_capacity(384);
        w.begin_obj();
        w.kv_str("status", self.status.as_str());
        w.kv_bool("usb_wan_d22_supported", self.status.is_hw_supported());
        w.kv_opt_str("board_compatible", self.board_compatible.as_deref());
        w.kv_opt_str("smac0_occupant_label", self.smac0_occupant_label.as_deref());
        w.kv_str("forwarding_path", self.forwarding_path);
        w.kv_str("reason", &self.reason);
        w.end_obj();
        w.into_string()
    }
}

fn read_dt_cstr_at(path: &Path) -> Option<String> {
    let raw = fs::read(path).ok()?;
    let nul_end = raw.iter().position(|&b| b == 0).unwrap_or(raw.len());
    let s = String::from_utf8_lossy(&raw[..nul_end]).trim().to_string();
    (!s.is_empty()).then_some(s)
}

fn read_dt_u32_be_at(path: &Path) -> Option<u32> {
    let raw = fs::read(path).ok()?;
    (raw.len() >= 4).then(|| u32::from_be_bytes([raw[0], raw[1], raw[2], raw[3]]))
}

fn dt_dir_available(dir: &Path) -> bool {
    if !dir.exists() {
        return false;
    }
    match read_dt_cstr_at(&dir.join("status")) {
        None => true,
        Some(s) => s == "okay" || s == "ok",
    }
}

/// Real hardware probe checking DTB / sysfs SMAC0 occupancy under `sysroot` (P0-05).
pub fn probe_usb_wan_offload_from_root(sysroot: &Path) -> UsbWanProbeReport {
    let dt_proc = sysroot.join("proc/device-tree");
    let dt_sys = sysroot.join("sys/firmware/devicetree/base");
    let dt_base = if dt_proc.join("compatible").exists() || dt_proc.join("soc").exists() {
        Some(dt_proc)
    } else if dt_sys.join("compatible").exists() || dt_sys.join("soc").exists() {
        Some(dt_sys)
    } else {
        None
    };

    let patch435_debugfs = sysroot.join("sys/kernel/debug/zx279133-usb").exists();
    let Some(base) = dt_base else {
        let lan5_drv = fs::read_link(sysroot.join("sys/class/net/lan5/device/driver"))
            .ok()
            .and_then(|p| p.file_name().map(|s| s.to_string_lossy().into_owned()));
        if matches!(
            lan5_drv.as_deref(),
            Some("zx279133-eth" | "zx279133-ge" | "zx279133-sg351-ge")
        ) {
            return UsbWanProbeReport {
                status: UsbWanOffload::UnsupportedSmac0InUse,
                board_compatible: None,
                smac0_occupant_label: Some("lan5".to_string()),
                forwarding_path: "software_only",
                reason: "SMAC0 occupied by physical port 'lan5' (sysfs); USB-WAN D-22 unsupported"
                    .to_string(),
            };
        }
        return UsbWanProbeReport {
            status: UsbWanOffload::Unknown,
            board_compatible: None,
            smac0_occupant_label: None,
            forwarding_path: "unknown",
            reason: "Device Tree unavailable; refusing to claim USB-WAN D-22 offload".to_string(),
        };
    };

    let compat = fs::read(base.join("compatible"))
        .ok()
        .map(|bytes| {
            bytes
                .split(|&b| b == 0)
                .filter(|s| !s.is_empty())
                .map(|s| String::from_utf8_lossy(s).into_owned())
                .collect::<Vec<_>>()
                .join(",")
        })
        .filter(|s| !s.is_empty());

    let eth = base.join("soc/ethernet@19000000");
    let direct_multi_port = eth.join("zte,direct-multi-port").exists();
    let is_zx279132 = compat
        .as_deref()
        .map(|c| c.to_ascii_lowercase().contains("zx279132"))
        .unwrap_or(false);
    if is_zx279132 || !direct_multi_port {
        return UsbWanProbeReport {
            status: UsbWanOffload::UnsupportedPlatformTopology,
            board_compatible: compat,
            smac0_occupant_label: None,
            forwarding_path: "software_only",
            reason: "Patch 435 USB-WAN D-22 requires ZX279133 direct-multi-port".to_string(),
        };
    }

    if read_dt_u32_be_at(&eth.join("zte,primary-hw-port")) == Some(1) {
        return UsbWanProbeReport {
            status: UsbWanOffload::UnsupportedSmac0InUse,
            board_compatible: compat,
            smac0_occupant_label: read_dt_cstr_at(&eth.join("label")),
            forwarding_path: "software_only",
            reason: "SMAC0 / HW Port 1 is used as primary_hw_port".to_string(),
        };
    }

    for ge_sub in ["ge-ports", "sg351-ge-ports"] {
        let ge_dir = eth.join(ge_sub);
        if !dt_dir_available(&ge_dir) {
            continue;
        }
        if let Ok(rd) = fs::read_dir(&ge_dir) {
            let mut children: Vec<String> = rd
                .flatten()
                .filter_map(|e| e.file_name().to_str().map(|s| s.to_string()))
                .collect();
            children.sort();
            for child in children {
                if child != "port" && !child.starts_with("port@") {
                    continue;
                }
                let child_path = ge_dir.join(&child);
                if !dt_dir_available(&child_path) {
                    continue;
                }
                let reg_zero =
                    read_dt_u32_be_at(&child_path.join("reg")) == Some(0) || child == "port@0";
                if reg_zero {
                    let label = read_dt_cstr_at(&child_path.join("label"))
                        .unwrap_or_else(|| "smac0".to_string());
                    return UsbWanProbeReport {
                        status: UsbWanOffload::UnsupportedSmac0InUse,
                        board_compatible: compat,
                        smac0_occupant_label: Some(label.clone()),
                        forwarding_path: "software_only",
                        reason: format!(
                            "SMAC0 / HW Port 1 occupied by DTB {ge_sub}/{child} (label='{label}'); \
                             USB-WAN D-22 offload unsupported"
                        ),
                    };
                }
            }
        }
    }

    if patch435_debugfs {
        UsbWanProbeReport {
            status: UsbWanOffload::SupportedD22Active,
            board_compatible: compat,
            smac0_occupant_label: None,
            forwarding_path: "npu_d22_hw",
            reason: "SMAC0 free in DTB and Patch 435 debugfs active".to_string(),
        }
    } else {
        UsbWanProbeReport {
            status: UsbWanOffload::SupportedD22Available,
            board_compatible: compat,
            smac0_occupant_label: None,
            forwarding_path: "software_only",
            reason: "SMAC0 free in DTB; Patch 435 runtime hook not bound yet".to_string(),
        }
    }
}

/// Probe live USB-WAN D-22 capability honoring `ZTE_SYSROOT`.
pub fn probe_usb_wan_offload() -> UsbWanProbeReport {
    let root = resolve_path("/");
    probe_usb_wan_offload_from_root(&root)
}

#[derive(Clone, Debug)]
pub struct WanRuntime {
    pub cfg: WanCfg,
    pub state: WanHealthState,
    pub link_up: bool,
    pub active_l3_ifname: Option<String>,
    pub ipv4: Option<Ipv4Addr>,
    pub gateway_v4: Option<Ipv4Addr>,
    /// Active PPPoE session ID (`0` = non-PPPoE / unassigned, `1..=0xfffe` = active session).
    pub pppoe_session_id: u16,
    /// Monotonic connection generation incremented on every failover/redial/flush (prevents SID-reuse aliasing).
    pub connection_generation: u64,
    /// Active policy generation synced with `zwrt-fw` `PolicyMetadataContract`.
    pub policy_generation: u64,
    /// Last hardware WANID bitmask observed from Patch 749 `ZTE_NPU_CTL_IOC_WAN_BINDING`.
    pub observed_wanid_mask: u32,
    pub consecutive_ok: u32,
    pub consecutive_fail: u32,
    pub rtt_ms_last: f64,
    pub rtt_ms_ewma: f64,
    pub window_mask: u16,
    pub window_samples: u8,
    pub loss_pct: f64,
    pub probes_sent: u64,
    pub probes_ok: u64,
    pub failovers: u64,
    pub zcam_flushes: u64,
    pub last_change_ms: u64,
}

impl WanRuntime {
    pub fn new(cfg: WanCfg) -> Self {
        let ipv4 = cfg.ipv4;
        let gateway_v4 = cfg.gateway_v4;
        Self {
            cfg,
            state: WanHealthState::Unknown,
            link_up: true,
            active_l3_ifname: None,
            ipv4,
            gateway_v4,
            pppoe_session_id: 0,
            connection_generation: 1,
            policy_generation: 1,
            observed_wanid_mask: 0,
            consecutive_ok: 0,
            consecutive_fail: 0,
            rtt_ms_last: 0.0,
            rtt_ms_ewma: 0.0,
            window_mask: 0,
            window_samples: 0,
            loss_pct: 0.0,
            probes_sent: 0,
            probes_ok: 0,
            failovers: 0,
            zcam_flushes: 0,
            last_change_ms: monotonic_ms(),
        }
    }

    /// Update active PPPoE session ID and monotonically advance `connection_generation`
    /// (defending against SID reuse across reconnects).
    pub fn set_pppoe_session_id(&mut self, sid: u16) -> Result<u64, &'static str> {
        if sid == 0xffff {
            return Err("pppoe_sid 0xffff is forbidden by Patch 749");
        }
        self.pppoe_session_id = sid;
        self.connection_generation = self.connection_generation.saturating_add(1).max(1);
        Ok(self.connection_generation)
    }

    /// Construct canonical P0-05 [`NetdWanLineIdentity`] snapshot for this WAN runtime.
    pub fn line_identity(&self, board_id: &str, lower_ifindex: u32) -> NetdWanLineIdentity {
        let vlan_id = wan_binding_device(&self.cfg.ifname)
            .map(|(_, vid)| vid)
            .unwrap_or_else(|| self.cfg.vlan_id.unwrap_or(0));
        NetdWanLineIdentity {
            logical_wan_id: self.cfg.name.clone(),
            board_id: board_id.to_string(),
            lower_ifindex,
            vlan_id,
            pppoe_session_id: self.pppoe_session_id,
            connection_generation: self.connection_generation,
            routing_table: self.cfg.table_id,
            policy_generation: self.policy_generation,
            observed_wanid_mask: self.observed_wanid_mask,
        }
    }

    pub fn record_probe(&mut self, ok: bool, rtt_us: u64, mw: &MultiWanCfg, now_ms: u64) -> bool {
        self.probes_sent = self.probes_sent.saturating_add(1);
        self.window_mask = (self.window_mask << 1) | u16::from(ok);
        if self.window_samples < 16 {
            self.window_samples += 1;
        }
        let ok_bits = (self.window_mask & ((1u32 << self.window_samples) - 1) as u16).count_ones();
        self.loss_pct = if self.window_samples > 0 {
            ((self.window_samples as u32 - ok_bits) as f64) * 100.0 / (self.window_samples as f64)
        } else {
            0.0
        };

        let prev_state = self.state;
        if ok {
            self.probes_ok = self.probes_ok.saturating_add(1);
            self.consecutive_ok = self.consecutive_ok.saturating_add(1);
            self.consecutive_fail = 0;
            let rtt_ms = (rtt_us as f64) / 1000.0;
            self.rtt_ms_last = rtt_ms;
            if self.rtt_ms_ewma <= 0.0 {
                self.rtt_ms_ewma = rtt_ms;
            } else {
                self.rtt_ms_ewma = self.rtt_ms_ewma * 0.7 + rtt_ms * 0.3;
            }
            if prev_state == WanHealthState::Down || prev_state == WanHealthState::Unknown {
                if self.consecutive_ok >= mw.recover_threshold || prev_state == WanHealthState::Unknown {
                    self.state = WanHealthState::Up;
                }
            } else if self.loss_pct >= 25.0 {
                self.state = WanHealthState::Degraded;
            } else {
                self.state = WanHealthState::Up;
            }
        } else {
            self.consecutive_fail = self.consecutive_fail.saturating_add(1);
            self.consecutive_ok = 0;
            if self.consecutive_fail >= mw.fail_threshold {
                self.state = WanHealthState::Down;
            } else if self.state == WanHealthState::Up {
                self.state = WanHealthState::Degraded;
            }
        }

        let changed = self.state != prev_state;
        if changed {
            self.last_change_ms = now_ms;
            if prev_state.is_healthy() && self.state == WanHealthState::Down {
                self.failovers = self.failovers.saturating_add(1);
            }
        }
        changed
    }

    pub fn effective_l3_ifname(&self) -> String {
        if let Some(ref active) = self.active_l3_ifname {
            return active.clone();
        }
        self.cfg.l3_ifname()
    }

    pub fn force_link_down(&mut self, now_ms: u64) -> bool {
        self.link_up = false;
        self.consecutive_ok = 0;
        let changed = self.state != WanHealthState::Down;
        if changed {
            if self.state.is_healthy() {
                self.failovers = self.failovers.saturating_add(1);
            }
            self.state = WanHealthState::Down;
            self.last_change_ms = now_ms;
        }
        changed
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DefaultRoutePlan {
    None,
    Single {
        wan_name: String,
        ifname: String,
        gateway: Option<Ipv4Addr>,
        table_id: u32,
        metric: u32,
    },
    Balanced {
        members: Vec<(String, String, Option<Ipv4Addr>, u8)>,
    },
}

#[derive(Clone, Debug)]
pub struct MultiWanController {
    pub cfg: MultiWanCfg,
    pub wans: Vec<WanRuntime>,
    pub active_primary: Option<String>,
    pub total_switches: u64,
    pub last_flush: Option<ZcamFlushResult>,
}

impl MultiWanController {
    pub fn new(cfg: MultiWanCfg, wans: Vec<WanCfg>) -> Self {
        let active_primary = wans.iter().find(|w| w.enabled).map(|w| w.name.clone());
        let runtimes = wans.into_iter().map(WanRuntime::new).collect();
        Self {
            cfg,
            wans: runtimes,
            active_primary,
            total_switches: 0,
            last_flush: None,
        }
    }

    /// Detect physical link carrier from `/sys/class/net/<ifname>/carrier`.
    pub fn check_carrier(ifname: &str) -> Option<bool> {
        let p = format!("/sys/class/net/{ifname}/carrier");
        let val = read_trimmed(&p)?;
        match val.as_str() {
            "1" => Some(true),
            "0" => Some(false),
            _ => None,
        }
    }

    /// Evaluate routing plan based on mode (`failover`, `balanced`, `policy`) and live WAN states.
    pub fn compute_route_plan(&self) -> DefaultRoutePlan {
        let mut healthy: Vec<&WanRuntime> = self
            .wans
            .iter()
            .filter(|w| w.cfg.enabled && w.state.is_healthy())
            .collect();
        healthy.sort_by_key(|w| (w.cfg.metric, w.cfg.wan_id));

        if healthy.is_empty() {
            return DefaultRoutePlan::None;
        }

        match self.cfg.mode {
            MultiWanMode::Failover | MultiWanMode::Policy => {
                let best = healthy[0];
                DefaultRoutePlan::Single {
                    wan_name: best.cfg.name.clone(),
                    ifname: best.effective_l3_ifname(),
                    gateway: best.gateway_v4,
                    table_id: best.cfg.table_id,
                    metric: best.cfg.metric,
                }
            }
            MultiWanMode::Balanced => {
                if healthy.len() == 1 {
                    let best = healthy[0];
                    DefaultRoutePlan::Single {
                        wan_name: best.cfg.name.clone(),
                        ifname: best.effective_l3_ifname(),
                        gateway: best.gateway_v4,
                        table_id: best.cfg.table_id,
                        metric: best.cfg.metric,
                    }
                } else {
                    DefaultRoutePlan::Balanced {
                        members: healthy
                            .iter()
                            .map(|w| {
                                (
                                    w.cfg.name.clone(),
                                    w.effective_l3_ifname(),
                                    w.gateway_v4,
                                    w.cfg.weight.max(1),
                                )
                            })
                            .collect(),
                    }
                }
            }
        }
    }

    /// Process a probe result for `wan_index`; triggers ZCAM flush if a WAN fails or primary switches.
    pub fn apply_probe_result(
        &mut self,
        wan_index: usize,
        ok: bool,
        rtt_us: u64,
        now_ms: u64,
        allow_hw_flush: bool,
    ) -> Option<ZcamFlushResult> {
        let cfg_clone = self.cfg.clone();
        let (changed, went_down) = {
            let w = self.wans.get_mut(wan_index)?;
            let prev = w.state;
            let ch = w.record_probe(ok, rtt_us, &cfg_clone, now_ms);
            (ch, prev.is_healthy() && w.state == WanHealthState::Down)
        };

        let new_primary = match self.compute_route_plan() {
            DefaultRoutePlan::Single { wan_name, .. } => Some(wan_name),
            DefaultRoutePlan::Balanced { members } => {
                members.first().map(|(n, _, _, _)| n.clone())
            }
            DefaultRoutePlan::None => None,
        };

        let previous = self.wans.iter().position(|w| {
            self.active_primary.as_deref() == Some(w.cfg.name.as_str())
        });
        let switched = new_primary != self.active_primary;
        if switched {
            self.active_primary = new_primary;
            self.total_switches = self.total_switches.saturating_add(1);
        }

        if (went_down || (changed && switched)) && allow_hw_flush {
            let active_ifnames: Vec<String> = self
                .wans
                .iter()
                .filter(|w| w.cfg.enabled && w.state.is_healthy())
                .map(|w| w.cfg.ifname.clone())
                .collect();
            // On failback invalidate the former route, never the new primary.
            let idx = if went_down { wan_index } else { previous? };
            let res = self.flush_binding(idx, &active_ifnames);
            self.last_flush = Some(res.clone());
            return Some(res);
        }
        None
    }

    fn flush_binding(&mut self, idx: usize, active: &[String]) -> ZcamFlushResult {
        let target_ifname = self.wans[idx].cfg.ifname.clone();
        let target_wan_id = self.wans[idx].cfg.wan_id;
        let pppoe_sid = self.wans[idx].pppoe_session_id;
        let shared = self.wans.iter().enumerate().any(|(i, w)| {
            i != idx
                && w.cfg.enabled
                && wan_binding_device(&w.cfg.ifname) == wan_binding_device(&target_ifname)
        });
        // Multi-dial lines sharing (base, vlan_id) are eligible for precision Patch 749 flush
        // iff a valid non-zero PPPoE SID (`1..=0xfffe`) uniquely scopes this session!
        let can_scope_precisely = !shared || (pppoe_sid > 0 && pppoe_sid != 0xffff);
        let next_gen = self.wans[idx]
            .connection_generation
            .saturating_add(1)
            .max(1);
        self.wans[idx].connection_generation = next_gen;

        let result = flush_wan_device_with_sid(
            target_wan_id,
            can_scope_precisely.then_some(target_ifname.as_str()),
            pppoe_sid,
            next_gen,
            active,
        );
        self.wans[idx].observed_wanid_mask = result.wanid_mask;
        if result.flushed > 0 {
            self.wans[idx].zcam_flushes = self.wans[idx].zcam_flushes.saturating_add(1);
        }
        result
    }

    /// Testable precision flush using an injected [`WanBindingIo`] (for deterministic multi-dial tests).
    pub fn flush_binding_with_io(
        &mut self,
        idx: usize,
        active: &[String],
        io: &dyn WanBindingIo,
    ) -> ZcamFlushResult {
        let target_ifname = self.wans[idx].cfg.ifname.clone();
        let target_wan_id = self.wans[idx].cfg.wan_id;
        let pppoe_sid = self.wans[idx].pppoe_session_id;
        let shared = self.wans.iter().enumerate().any(|(i, w)| {
            i != idx
                && w.cfg.enabled
                && wan_binding_device(&w.cfg.ifname) == wan_binding_device(&target_ifname)
        });
        let can_scope_precisely = !shared || (pppoe_sid > 0 && pppoe_sid != 0xffff);
        let next_gen = self.wans[idx]
            .connection_generation
            .saturating_add(1)
            .max(1);
        self.wans[idx].connection_generation = next_gen;

        let result = flush_wan_binding_with_io(
            target_wan_id,
            can_scope_precisely.then_some(target_ifname.as_str()),
            pppoe_sid,
            next_gen,
            active,
            io,
        );
        self.wans[idx].observed_wanid_mask = result.wanid_mask;
        if result.flushed > 0 {
            self.wans[idx].zcam_flushes = self.wans[idx].zcam_flushes.saturating_add(1);
        }
        result
    }

    /// Run one full concurrent active probe sweep across all enabled WANs (<500ms budget).
    pub fn probe_all_once(&mut self, allow_hw_flush: bool) -> Vec<(String, ProbeOutcome)> {
        let timeout = Duration::from_millis(self.cfg.probe_timeout_ms);
        let mut to_probe: Vec<(usize, String, String, Vec<String>)> = Vec::new();
        let mut results: Vec<(String, ProbeOutcome)> = Vec::new();
        let now = monotonic_ms();

        for idx in 0..self.wans.len() {
            if !self.wans[idx].cfg.enabled {
                continue;
            }
            let name = self.wans[idx].cfg.name.clone();
            let l2_ifname = self.wans[idx].cfg.ifname.clone();
            let l3_ifname = self.wans[idx].effective_l3_ifname();

            // Instant physical carrier-drop fast-path (0 ms latency!)
            let carrier = Self::check_carrier(&l2_ifname)
                .or_else(|| Self::check_carrier(self.wans[idx].cfg.base_device()));
            if carrier == Some(false) {
                let changed = self.wans[idx].force_link_down(now);
                if changed && allow_hw_flush {
                    let active: Vec<String> = self
                        .wans
                        .iter()
                        .filter(|w| w.cfg.enabled && w.state.is_healthy())
                        .map(|w| w.cfg.ifname.clone())
                        .collect();
                    let res = self.flush_binding(idx, &active);
                    self.last_flush = Some(res);
                }
                results.push((
                    name,
                    ProbeOutcome {
                        reachable: false,
                        rtt_us: 0,
                        method: ProbeMethod::Tcp,
                        target: l2_ifname,
                        error: Some("carrier down".to_string()),
                    },
                ));
            } else if self.wans[idx].cfg.proto == WanProto::Pppoe
                && crate::netlink::ioctl_ifindex(&l3_ifname).is_err()
            {
                self.wans[idx].link_up = false;
                let _ = self.apply_probe_result(idx, false, 0, now, allow_hw_flush);
                results.push((
                    name,
                    ProbeOutcome {
                        reachable: false,
                        rtt_us: 0,
                        method: ProbeMethod::Tcp,
                        target: l3_ifname,
                        error: Some("ppp interface not up".to_string()),
                    },
                ));
            } else {
                self.wans[idx].link_up = true;
                to_probe.push((idx, name, l3_ifname, self.wans[idx].cfg.probe_targets.clone()));
            }
        }

        // Probe all link-up WANs concurrently so multi-WAN failover stays strictly < 500 ms
        let outcomes: Vec<(usize, String, ProbeOutcome)> = std::thread::scope(|s| {
            let mut handles = Vec::with_capacity(to_probe.len());
            for (idx, name, ifname, targets) in &to_probe {
                handles.push(s.spawn(move || {
                    let mut best: Option<ProbeOutcome> = None;
                    for tgt in targets {
                        let outcome = probe_target(tgt, timeout, Some(ifname.as_str()));
                        if outcome.reachable {
                            best = Some(outcome);
                            break;
                        }
                        if best.is_none() {
                            best = Some(outcome);
                        }
                    }
                    let outcome = best.unwrap_or(ProbeOutcome {
                        reachable: false,
                        rtt_us: 0,
                        method: ProbeMethod::Tcp,
                        target: String::new(),
                        error: Some("no probe targets configured".to_string()),
                    });
                    (*idx, name.clone(), outcome)
                }));
            }
            handles
                .into_iter()
                .filter_map(|h| h.join().ok())
                .collect()
        });

        let post_now = monotonic_ms();
        for (idx, name, outcome) in outcomes {
            self.apply_probe_result(idx, outcome.reachable, outcome.rtt_us, post_now, allow_hw_flush);
            results.push((name, outcome));
        }
        results
    }

    /// Inspect kernel RTNETLINK links & IPv4 addresses to detect `ppp*` (and DHCP/static)
    /// IP assignments. Returns WAN names that newly gained an IPv4 address (transitioned to UP).
    pub fn sync_live_wan_addrs(&mut self, nl: &mut RtNetlinkSocket) -> Vec<String> {
        let Ok(links) = nl.dump_links() else {
            return Vec::new();
        };
        let Ok(addrs) = nl.dump_addrs(zte_sys::libc_ffi::AF_INET as u8) else {
            return Vec::new();
        };

        let ppp_wan_count = self
            .wans
            .iter()
            .filter(|w| w.cfg.enabled && w.cfg.proto == WanProto::Pppoe)
            .count();

        let mut newly_up = Vec::new();
        for w in &mut self.wans {
            if !w.cfg.enabled {
                continue;
            }
            let prev_ip = w.ipv4;
            if w.cfg.proto == WanProto::Pppoe {
                let expected_ppp = w.cfg.ppp_ifname();
                let alt_ppp = format!("ppp{}", w.cfg.wan_id);
                let matched_link = links
                    .iter()
                    .find(|l| l.up && (l.name == expected_ppp || l.name == alt_ppp))
                    .or_else(|| {
                        if ppp_wan_count == 1 {
                            links.iter().find(|l| l.up && l.name.starts_with("ppp"))
                        } else {
                            None
                        }
                    });
                if let Some(link) = matched_link {
                    w.active_l3_ifname = Some(link.name.clone());
                    let ip4 = addrs.iter().find_map(|a| {
                        if a.ifindex == link.ifindex as u32 {
                            match a.addr {
                                IpAddrKind::V4(ip) if !ip.is_unspecified() => Some(ip),
                                _ => None,
                            }
                        } else {
                            None
                        }
                    });
                    w.ipv4 = ip4;
                    if ip4.is_some() {
                        w.link_up = true;
                        if prev_ip.is_none() {
                            newly_up.push(w.cfg.name.clone());
                        }
                    }
                } else {
                    w.active_l3_ifname = None;
                    w.ipv4 = None;
                }
            } else if let Some(link) = links.iter().find(|l| l.name == w.cfg.ifname && l.up) {
                let ip4 = addrs.iter().find_map(|a| {
                    if a.ifindex == link.ifindex as u32 {
                        match a.addr {
                            IpAddrKind::V4(ip) if !ip.is_unspecified() => Some(ip),
                            _ => None,
                        }
                    } else {
                        None
                    }
                });
                if let Some(ip) = ip4 {
                    w.ipv4 = Some(ip);
                    if prev_ip.is_none() {
                        newly_up.push(w.cfg.name.clone());
                    }
                }
            }
        }
        newly_up
    }

    /// Apply computed default + per-WAN policy routes via RTNETLINK.
    pub fn apply_routes(&self, nl: &mut RtNetlinkSocket) -> io::Result<usize> {
        let mut applied = 0usize;
        for w in &self.wans {
            if !w.cfg.enabled {
                continue;
            }
            let l3_if = w.effective_l3_ifname();
            let Ok(oif) = crate::netlink::ioctl_ifindex(&l3_if) else {
                continue;
            };
            // Per-WAN table default route (tables 100, 101, 102...)
            if nl
                .replace_route_v4(None, w.gateway_v4, Some(oif), w.cfg.table_id, Some(w.cfg.metric), w.ipv4)
                .is_ok()
            {
                applied += 1;
            }
            // Policy routing rules (`FRA_FWMARK` masked strictly to P0-04 MULTIWAN_FWMARK_MASK `[7:0]`
            // + source-IP pinning)
            if let Some(mark) = w.cfg.fwmark {
                let _ = nl.add_rule_v4(
                    w.cfg.table_id,
                    w.cfg.priority,
                    None,
                    Some(mark & MULTIWAN_FWMARK_MASK),
                    Some(MULTIWAN_FWMARK_MASK),
                    None,
                    None,
                );
            }
            if let Some(ip) = w.ipv4 {
                let _ = nl.add_rule_v4(
                    w.cfg.table_id,
                    w.cfg.priority + 100,
                    Some((ip, 32)),
                    None,
                    None,
                    None,
                    None,
                );
            }
        }

        match self.compute_route_plan() {
            DefaultRoutePlan::Single {
                ifname,
                gateway,
                metric,
                ..
            } => {
                if let Ok(oif) = crate::netlink::ioctl_ifindex(&ifname) {
                    let _ = nl.replace_route_v4(
                        None,
                        gateway,
                        Some(oif),
                        RT_TABLE_MAIN,
                        Some(metric),
                        None,
                    );
                    applied += 1;
                }
            }
            DefaultRoutePlan::Balanced { members } => {
                let mut hops = Vec::new();
                for (_, ifname, gw, weight) in members {
                    if let Ok(oif) = crate::netlink::ioctl_ifindex(&ifname) {
                        hops.push(EcmpNextHop {
                            gateway: gw,
                            oif,
                            weight,
                        });
                    }
                }
                if !hops.is_empty() {
                    let _ = nl.replace_ecmp_default_v4(RT_TABLE_MAIN, Some(10), &hops);
                    applied += 1;
                }
            }
            DefaultRoutePlan::None => {}
        }

        Ok(applied)
    }

    pub fn to_json(&self) -> String {
        let mut w = JsonWriter::with_capacity(1024);
        w.begin_obj();
        w.kv_u64("timestamp_sec", realtime_sec());
        w.kv_u64("monotonic_ms", monotonic_ms());
        w.kv_str("mode", self.cfg.mode.as_str());
        w.kv_u64("probe_interval_ms", self.cfg.probe_interval_ms);
        w.kv_u64("probe_timeout_ms", self.cfg.probe_timeout_ms);
        w.kv_u64("fail_threshold", self.cfg.fail_threshold as u64);
        w.kv_opt_str("active_primary", self.active_primary.as_deref());
        w.kv_u64("total_switches", self.total_switches);
        w.key_arr("wans");
        for wan in &self.wans {
            w.begin_obj();
            w.kv_str("name", &wan.cfg.name);
            w.kv_str("ifname", &wan.cfg.ifname);
            w.kv_u64("wan_id", wan.cfg.wan_id as u64);
            w.kv_str("proto", wan.cfg.proto.as_str());
            w.kv_u64("table_id", wan.cfg.table_id as u64);
            w.kv_u64("metric", wan.cfg.metric as u64);
            w.kv_u64("weight", wan.cfg.weight as u64);
            w.kv_bool("enabled", wan.cfg.enabled);
            w.kv_bool("link_up", wan.link_up);
            w.kv_str("state", wan.state.as_str());
            w.kv_opt_str("ipv4", wan.ipv4.map(|i| i.to_string()).as_deref());
            w.kv_opt_str("gateway_v4", wan.gateway_v4.map(|i| i.to_string()).as_deref());
            w.kv_f64("rtt_ms_last", wan.rtt_ms_last, 2);
            w.kv_f64("rtt_ms_ewma", wan.rtt_ms_ewma, 2);
            w.kv_f64("loss_pct", wan.loss_pct, 1);
            w.kv_u64("probes_sent", wan.probes_sent);
            w.kv_u64("probes_ok", wan.probes_ok);
            w.kv_u64("failovers", wan.failovers);
            w.kv_u64("zcam_flushes", wan.zcam_flushes);
            w.kv_u64("pppoe_session_id", wan.pppoe_session_id as u64);
            w.kv_u64("connection_generation", wan.connection_generation);
            w.kv_u64("policy_generation", wan.policy_generation);
            w.kv_u64("observed_wanid_mask", wan.observed_wanid_mask as u64);
            w.end_obj();
        }
        w.end_arr();
        w.end_obj();
        w.into_string()
    }

    pub fn write_state_atomic(&self, path: &Path) -> io::Result<()> {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)?;
        }
        let tmp = path.with_extension(format!("json.tmp.{}", std::process::id()));
        fs::write(&tmp, self.to_json())?;
        fs::rename(&tmp, path)?;
        Ok(())
    }
}

// ============================================================================
// Logical interfaces and dynamically allocated hardware profile slots are
// different namespaces. No numeric or global debugfs fallback is safe.
// ============================================================================

struct LinuxWanBindingIo {
    fd: i32,
}

impl WanBindingIo for LinuxWanBindingIo {
    fn wan_binding(&self, req: &mut zte_npu_wan_binding_req) -> Result<(), i32> {
        ioctl_ptr(self.fd, ZTE_NPU_CTL_IOC_WAN_BINDING, req)
            .map(|_| ())
            .map_err(|e| e.raw_os_error().unwrap_or(zte_sys::libc_ffi::EIO))
    }

    fn sync_wan_ports(&self, req: &mut zte_npu_wan_ports_req) -> Result<(), i32> {
        ioctl_ptr(self.fd, ZTE_NPU_CTL_IOC_SYNC_WAN_PORTS, req)
            .map(|_| ())
            .map_err(|e| e.raw_os_error().unwrap_or(zte_sys::libc_ffi::EIO))
    }
}

/// Compatibility for callers that only have a logical number: sync roles only.
pub fn flush_wanid_zcam(wan_id: u32, active_wan_ifnames: &[String]) -> ZcamFlushResult {
    flush_wan_device(wan_id, None, active_wan_ifnames)
}

pub fn flush_wan_device(
    wan_id: u32,
    device: Option<&str>,
    active_wan_ifnames: &[String],
) -> ZcamFlushResult {
    flush_wan_device_with_sid(wan_id, device, 0, 1, active_wan_ifnames)
}

/// Precision Patch 749 `(ifindex, vlan_id, pppoe_sid)` flush honoring line `connection_generation`.
pub fn flush_wan_device_with_sid(
    wan_id: u32,
    device: Option<&str>,
    pppoe_sid: u16,
    connection_generation: u64,
    active_wan_ifnames: &[String],
) -> ZcamFlushResult {
    let path = resolve_path(ZTE_NPU_CTL_DEV_PATH);
    let Ok(fd) = open_path(&path.to_string_lossy(), O_RDWR, 0) else {
        return ZcamFlushResult {
            wan_id,
            debugfs_flushed: false,
            debugfs_path: None,
            ioctl_synced: false,
            pppoe_sid,
            connection_generation,
            wanid_mask: 0,
            matched: 0,
            flushed: 0,
            degraded: false,
            message: "当前系统未提供线路加速控制".to_owned(),
        };
    };
    let io = LinuxWanBindingIo { fd };
    let result = flush_wan_binding_with_io(
        wan_id,
        device,
        pppoe_sid,
        connection_generation,
        active_wan_ifnames,
        &io,
    );
    unsafe { close(fd) };
    result
}

/// Pure testable Patch 749 precision flush implementation accepting an injected [`WanBindingIo`].
pub fn flush_wan_binding_with_io(
    wan_id: u32,
    device: Option<&str>,
    pppoe_sid: u16,
    connection_generation: u64,
    active_wan_ifnames: &[String],
    io: &dyn WanBindingIo,
) -> ZcamFlushResult {
    let mut result = ZcamFlushResult {
        wan_id,
        debugfs_flushed: false,
        debugfs_path: None,
        ioctl_synced: false,
        pppoe_sid,
        connection_generation,
        wanid_mask: 0,
        matched: 0,
        flushed: 0,
        degraded: false,
        message: "当前系统未提供线路加速控制".to_owned(),
    };

    if pppoe_sid == 0xffff {
        result.degraded = true;
        result.message = "非法 PPPoE SID 0xffff，已拒绝清理".to_owned();
        return result;
    }

    let binding = device.and_then(wan_binding_device).and_then(|(base, vlan_id)| {
        let ifindex = read_trimmed(&format!("/sys/class/net/{base}/ifindex"))?
            .parse::<u32>()
            .ok()?;
        (ifindex > 0 && ifindex <= i32::MAX as u32).then_some(zte_npu_wan_binding_req {
            version: ZTE_NPU_CTL_VERSION,
            flags: ZTE_NPU_WAN_BIND_F_FLUSH,
            ifindex,
            vlan_id,
            pppoe_sid,
            ..Default::default()
        })
    });

    if let Some(mut req) = binding {
        result.message = match io.wan_binding(&mut req) {
            Ok(()) => {
                result.wanid_mask = req.wanid_mask;
                result.matched = req.matched;
                result.flushed = req.flushed;
                if req.flushed < req.matched {
                    result.degraded = true;
                    format!(
                        "仅清理 {}/{} 条加速记录（已降级，等待核验）",
                        req.flushed, req.matched
                    )
                } else {
                    format!(
                        "已清理 {} 条加速记录（gen={}, sid={}）",
                        req.flushed, connection_generation, pppoe_sid
                    )
                }
            }
            Err(zte_sys::libc_ffi::ENOTTY | zte_sys::libc_ffi::EOPNOTSUPP) => {
                "当前系统仅支持更新线路角色".to_owned()
            }
            Err(_) => {
                result.wanid_mask = req.wanid_mask;
                result.matched = req.matched;
                result.flushed = req.flushed;
                result.degraded = true;
                "线路加速记录未能全部清理".to_owned()
            }
        };
    } else {
        result.degraded = true;
        result.message = "无法唯一确定线路（共享绑定缺少 PPPoE SID），已跳过定向清理".to_owned();
    }

    let mut req = zte_npu_wan_ports_req {
        version: ZTE_NPU_CTL_VERSION,
        op: ZTE_NPU_WAN_OP_SYNC,
        ..Default::default()
    };
    let mut ports = Vec::new();
    for name in active_wan_ifnames {
        let Some((base, _)) = wan_binding_device(name) else {
            // Do not send a partial topology which could demote a live port.
            return result;
        };
        if !ports.contains(&base) {
            ports.push(base);
        }
    }
    if ports.len() <= ZTE_NPU_WAN_MAX_PORTS {
        for (slot, name) in req.ifnames.iter_mut().zip(&ports) {
            copy_str_to_buf(slot, name);
        }
        req.count = ports.len() as u32;
        req.wan_enable = u32::from(!ports.is_empty());
        result.ioctl_synced = io.sync_wan_ports(&mut req).is_ok();
    }
    result
}

// ============================================================================
// Active Probes: RFC 792 ICMP Echo + Fast TCP SYN/Connect + UDP Probe
// ============================================================================

/// Compute RFC 1071 ones'-complement internet checksum.
pub fn internet_checksum(data: &[u8]) -> u16 {
    let mut sum: u32 = 0;
    let mut chunks = data.chunks_exact(2);
    for c in &mut chunks {
        sum = sum.wrapping_add(u16::from_be_bytes([c[0], c[1]]) as u32);
    }
    if let Some(&rem) = chunks.remainder().first() {
        sum = sum.wrapping_add((rem as u32) << 8);
    }
    while (sum >> 16) != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

/// Build an RFC 792 ICMPv4 Echo Request packet (type=8, code=0).
pub fn build_icmp_echo_request(id: u16, seq: u16, payload: &[u8]) -> Vec<u8> {
    let mut pkt = Vec::with_capacity(8 + payload.len());
    pkt.push(8); // Echo Request
    pkt.push(0); // Code 0
    pkt.extend_from_slice(&0u16.to_be_bytes()); // initial zero checksum before RFC 1071 fill
    pkt.extend_from_slice(&id.to_be_bytes());
    pkt.extend_from_slice(&seq.to_be_bytes());
    pkt.extend_from_slice(payload);
    let csum = internet_checksum(&pkt);
    pkt[2..4].copy_from_slice(&csum.to_be_bytes());
    pkt
}

/// Verify an RFC 792 ICMPv4 Echo Reply matches `(expected_id, expected_seq)`.
pub fn parse_icmp_echo_reply(pkt: &[u8], expected_id: u16, expected_seq: u16) -> bool {
    if pkt.len() < 8 {
        return false;
    }
    // Strip outer IPv4 header if kernel returned raw IP frame (IHL >= 5, version == 4)
    let icmp = if (pkt[0] >> 4) == 4 && pkt.len() >= 28 {
        let ihl = ((pkt[0] & 0x0f) as usize) * 4;
        if ihl < 20 || ihl + 8 > pkt.len() {
            return false;
        }
        &pkt[ihl..]
    } else {
        pkt
    };
    if icmp[0] != 0 || icmp[1] != 0 {
        return false;
    }
    let id = u16::from_be_bytes([icmp[4], icmp[5]]);
    let seq = u16::from_be_bytes([icmp[6], icmp[7]]);
    id == expected_id && seq == expected_seq && internet_checksum(icmp) == 0
}

/// Strictly bind `fd` to `dev` via `SO_BINDTODEVICE` (fail-closed: never silently
/// falls back to the host default route if binding fails or is unsupported).
fn bind_socket_to_device(fd: c_int, dev: &str) -> Result<(), String> {
    if dev.is_empty() || dev.len() >= 16 || dev.contains('\0') {
        return Err(format!("invalid SO_BINDTODEVICE interface '{dev}'"));
    }
    #[cfg(target_os = "linux")]
    {
        let c = CString::new(dev)
            .map_err(|_| format!("invalid SO_BINDTODEVICE interface '{dev}'"))?;
        let rc = unsafe {
            setsockopt(
                fd,
                SOL_SOCKET,
                SO_BINDTODEVICE,
                c.as_ptr() as *const c_void,
                (dev.len() + 1) as socklen_t,
            )
        };
        if rc != 0 {
            return Err(format!(
                "SO_BINDTODEVICE({dev}) failed: {}",
                io::Error::last_os_error()
            ));
        }
        Ok(())
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = fd;
        Err(format!("SO_BINDTODEVICE({dev}) unsupported on this OS"))
    }
}

#[cfg(target_os = "linux")]
const SO_ERROR_OPT: c_int = 4;

#[cfg(target_os = "linux")]
#[repr(C)]
struct SockAddrIn6 {
    sin6_family: u16,
    sin6_port: u16,
    sin6_flowinfo: u32,
    sin6_addr: [u8; 16],
    sin6_scope_id: u32,
}

fn connect_tcp_bound(sa: SocketAddr, timeout: Duration, dev: &str) -> Result<(), String> {
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (sa, timeout);
        return bind_socket_to_device(-1, dev);
    }
    #[cfg(target_os = "linux")]
    {
        let family = match sa {
            SocketAddr::V4(_) => AF_INET,
            SocketAddr::V6(_) => AF_INET6,
        };
        let fd = unsafe { socket(family, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0) };
        if fd < 0 {
            return Err(io::Error::last_os_error().to_string());
        }
        if let Err(e) = bind_socket_to_device(fd, dev) {
            unsafe { close(fd) };
            return Err(e);
        }

        let rc = match sa {
            SocketAddr::V4(v4) => {
                let dst = sockaddr_in {
                    sin_family: AF_INET as u16,
                    sin_port: v4.port().to_be(),
                    sin_addr: zte_sys::libc_ffi::in_addr {
                        s_addr: u32::from_ne_bytes(v4.ip().octets()),
                    },
                    sin_zero: [0; 8],
                };
                unsafe {
                    connect(
                        fd,
                        &dst as *const _ as *const c_void,
                        std::mem::size_of::<sockaddr_in>() as socklen_t,
                    )
                }
            }
            SocketAddr::V6(v6) => {
                let dst = SockAddrIn6 {
                    sin6_family: AF_INET6 as u16,
                    sin6_port: v6.port().to_be(),
                    sin6_flowinfo: v6.flowinfo(),
                    sin6_addr: v6.ip().octets(),
                    sin6_scope_id: v6.scope_id(),
                };
                unsafe {
                    connect(
                        fd,
                        &dst as *const _ as *const c_void,
                        std::mem::size_of::<SockAddrIn6>() as socklen_t,
                    )
                }
            }
        };

        if rc == 0 {
            unsafe { close(fd) };
            return Ok(());
        }
        let err = io::Error::last_os_error();
        if err.raw_os_error() != Some(EINPROGRESS) {
            unsafe { close(fd) };
            return Err(err.to_string());
        }

        let mut pfd = pollfd {
            fd,
            events: POLLOUT,
            revents: 0,
        };
        let timeout_ms = timeout.as_millis().clamp(1, i32::MAX as u128) as c_int;
        let prc = unsafe { poll(&mut pfd, 1, timeout_ms) };
        if prc == 0 {
            unsafe { close(fd) };
            return Err("tcp connect timed out".to_string());
        }
        if prc < 0 {
            let pe = io::Error::last_os_error();
            unsafe { close(fd) };
            return Err(pe.to_string());
        }

        let mut so_err: c_int = 0;
        let mut len = std::mem::size_of::<c_int>() as socklen_t;
        let gsrc = unsafe {
            getsockopt(
                fd,
                SOL_SOCKET,
                SO_ERROR_OPT,
                &mut so_err as *mut c_int as *mut c_void,
                &mut len,
            )
        };
        unsafe { close(fd) };
        if gsrc != 0 {
            return Err(io::Error::last_os_error().to_string());
        }
        if so_err != 0 {
            return Err(io::Error::from_raw_os_error(so_err).to_string());
        }
        Ok(())
    }
}

/// Send an unprivileged Linux `SOCK_DGRAM` `IPPROTO_ICMP` ping probe.
pub fn probe_icmp_dgram(
    dst_ip: Ipv4Addr,
    timeout: Duration,
    bind_dev: Option<&str>,
) -> ProbeOutcome {
    let start_ns = monotonic_ns();
    let fd = unsafe { socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, IPPROTO_ICMP) };
    if fd < 0 {
        return ProbeOutcome {
            reachable: false,
            rtt_us: 0,
            method: ProbeMethod::Icmp,
            target: dst_ip.to_string(),
            error: Some(io::Error::last_os_error().to_string()),
        };
    }

    let tv = timeval {
        tv_sec: timeout.as_secs() as _,
        tv_usec: timeout.subsec_micros() as _,
    };
    unsafe {
        setsockopt(
            fd,
            SOL_SOCKET,
            SO_RCVTIMEO,
            &tv as *const _ as *const c_void,
            std::mem::size_of::<timeval>() as socklen_t,
        );
        setsockopt(
            fd,
            SOL_SOCKET,
            SO_SNDTIMEO,
            &tv as *const _ as *const c_void,
            std::mem::size_of::<timeval>() as socklen_t,
        );
    }
    if let Some(dev) = bind_dev {
        if let Err(err) = bind_socket_to_device(fd, dev) {
            unsafe { close(fd) };
            return ProbeOutcome {
                reachable: false,
                rtt_us: 0,
                method: ProbeMethod::Icmp,
                target: dst_ip.to_string(),
                error: Some(err),
            };
        }
    }

    let seq = (start_ns & 0xffff) as u16;
    let id = (std::process::id() & 0xffff) as u16;
    let req = build_icmp_echo_request(id, seq, b"ZWRTNETD");
    let dst = sockaddr_in {
        sin_family: AF_INET as u16,
        sin_port: 0,
        sin_addr: zte_sys::libc_ffi::in_addr {
            s_addr: u32::from_ne_bytes(dst_ip.octets()),
        },
        sin_zero: [0; 8],
    };

    let sent = unsafe {
        sendto(
            fd,
            req.as_ptr() as *const c_void,
            req.len(),
            0,
            &dst as *const _ as *const c_void,
            std::mem::size_of::<sockaddr_in>() as socklen_t,
        )
    };
    if sent < 0 {
        let err = io::Error::last_os_error();
        unsafe { close(fd) };
        return ProbeOutcome {
            reachable: false,
            rtt_us: 0,
            method: ProbeMethod::Icmp,
            target: dst_ip.to_string(),
            error: Some(err.to_string()),
        };
    }

    let mut rx = [0u8; 256];
    let n = unsafe {
        recvfrom(
            fd,
            rx.as_mut_ptr() as *mut c_void,
            rx.len(),
            0,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
        )
    };
    let elapsed_us = monotonic_ns().saturating_sub(start_ns) / 1000;
    let err_opt = if n < 0 {
        Some(io::Error::last_os_error().to_string())
    } else {
        None
    };
    unsafe { close(fd) };

    if n >= 8 {
        // For SOCK_DGRAM IPPROTO_ICMP, Linux rewrites ICMP id to the bound port, so check type==0 & seq.
        let r = &rx[..n as usize];
        let ok = r[0] == 0 && u16::from_be_bytes([r[6], r[7]]) == seq;
        ProbeOutcome {
            reachable: ok,
            rtt_us: elapsed_us,
            method: ProbeMethod::Icmp,
            target: dst_ip.to_string(),
            error: if ok { None } else { Some("unexpected icmp reply".to_string()) },
        }
    } else {
        ProbeOutcome {
            reachable: false,
            rtt_us: elapsed_us,
            method: ProbeMethod::Icmp,
            target: dst_ip.to_string(),
            error: err_opt,
        }
    }
}

/// Fast non-blocking TCP connect probe strictly honoring `SO_BINDTODEVICE` when `bind_dev` is set.
pub fn probe_tcp(target: &str, timeout: Duration, bind_dev: Option<&str>) -> ProbeOutcome {
    let start_ns = monotonic_ns();
    let addr: Option<SocketAddr> = target
        .parse::<SocketAddr>()
        .ok()
        .or_else(|| target.to_socket_addrs().ok().and_then(|mut it| it.next()));
    let Some(sa) = addr else {
        return ProbeOutcome {
            reachable: false,
            rtt_us: 0,
            method: ProbeMethod::Tcp,
            target: target.to_string(),
            error: Some("invalid target address".to_string()),
        };
    };
    let res = if let Some(dev) = bind_dev {
        connect_tcp_bound(sa, timeout, dev)
    } else {
        TcpStream::connect_timeout(&sa, timeout)
            .map(|_| ())
            .map_err(|e| e.to_string())
    };
    match res {
        Ok(()) => ProbeOutcome {
            reachable: true,
            rtt_us: monotonic_ns().saturating_sub(start_ns) / 1000,
            method: ProbeMethod::Tcp,
            target: target.to_string(),
            error: None,
        },
        Err(e) => ProbeOutcome {
            reachable: false,
            rtt_us: monotonic_ns().saturating_sub(start_ns) / 1000,
            method: ProbeMethod::Tcp,
            target: target.to_string(),
            error: Some(e),
        },
    }
}

/// Fast UDP probe strictly honoring `SO_BINDTODEVICE` when `bind_dev` is set.
pub fn probe_udp(target: &str, timeout: Duration, bind_dev: Option<&str>) -> ProbeOutcome {
    let start_ns = monotonic_ns();
    let Ok(sa) = target.parse::<SocketAddr>() else {
        return ProbeOutcome {
            reachable: false,
            rtt_us: 0,
            method: ProbeMethod::Udp,
            target: target.to_string(),
            error: Some("invalid udp target".to_string()),
        };
    };
    let bind_addr = match sa.ip() {
        IpAddr::V4(_) => "0.0.0.0:0",
        IpAddr::V6(_) => "[::]:0",
    };
    let Ok(sock) = UdpSocket::bind(bind_addr) else {
        return ProbeOutcome {
            reachable: false,
            rtt_us: 0,
            method: ProbeMethod::Udp,
            target: target.to_string(),
            error: Some("udp bind failed".to_string()),
        };
    };
    if let Some(dev) = bind_dev {
        if let Err(err) = bind_socket_to_device(sock.as_raw_fd(), dev) {
            return ProbeOutcome {
                reachable: false,
                rtt_us: 0,
                method: ProbeMethod::Udp,
                target: target.to_string(),
                error: Some(err),
            };
        }
    }
    let _ = sock.set_read_timeout(Some(timeout));
    let _ = sock.set_write_timeout(Some(timeout));
    // Minimal RFC 1035 DNS root NS query (safe for any port-53 or echo responder)
    let query: [u8; 17] = [
        0x5a, 0x57, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x02,
        0x00, 0x01,
    ];
    if let Err(e) = sock.send_to(&query, sa) {
        return ProbeOutcome {
            reachable: false,
            rtt_us: monotonic_ns().saturating_sub(start_ns) / 1000,
            method: ProbeMethod::Udp,
            target: target.to_string(),
            error: Some(e.to_string()),
        };
    }
    let mut buf = [0u8; 512];
    match sock.recv_from(&mut buf) {
        Ok((n, _)) if n > 0 => ProbeOutcome {
            reachable: true,
            rtt_us: monotonic_ns().saturating_sub(start_ns) / 1000,
            method: ProbeMethod::Udp,
            target: target.to_string(),
            error: None,
        },
        Ok(_) => ProbeOutcome {
            reachable: false,
            rtt_us: monotonic_ns().saturating_sub(start_ns) / 1000,
            method: ProbeMethod::Udp,
            target: target.to_string(),
            error: Some("empty udp reply".to_string()),
        },
        Err(e) => ProbeOutcome {
            reachable: false,
            rtt_us: monotonic_ns().saturating_sub(start_ns) / 1000,
            method: ProbeMethod::Udp,
            target: target.to_string(),
            error: Some(e.to_string()),
        },
    }
}

/// Dispatch probe target: supports `tcp://host:port`, `udp://host:port`, `icmp://ip`, or bare `ip:port` / `ip`.
pub fn probe_target(spec: &str, timeout: Duration, bind_dev: Option<&str>) -> ProbeOutcome {
    if let Some(rest) = spec.strip_prefix("tcp://") {
        return probe_tcp(rest, timeout, bind_dev);
    }
    if let Some(rest) = spec.strip_prefix("udp://") {
        return probe_udp(rest, timeout, bind_dev);
    }
    if let Some(rest) = spec.strip_prefix("icmp://") {
        if let Ok(ip) = rest.parse::<Ipv4Addr>() {
            return probe_icmp_dgram(ip, timeout, bind_dev);
        }
    }
    if spec.contains(':') {
        let tcp = probe_tcp(spec, timeout, bind_dev);
        if tcp.reachable {
            return tcp;
        }
        return probe_udp(spec, timeout, bind_dev);
    }
    if let Ok(ip) = spec.parse::<Ipv4Addr>() {
        let icmp = probe_icmp_dgram(ip, timeout, bind_dev);
        if icmp.reachable {
            return icmp;
        }
        // Fallback to DNS port 53 TCP/UDP if unprivileged ICMP socket or ISP drops ICMP
        let fallback_addr = format!("{ip}:53");
        let tcp = probe_tcp(&fallback_addr, timeout, bind_dev);
        if tcp.reachable {
            return tcp;
        }
        let udp = probe_udp(&fallback_addr, timeout, bind_dev);
        if udp.reachable {
            return udp;
        }
        return icmp;
    }
    probe_tcp(spec, timeout, bind_dev)
}

#[cfg(test)]
mod bind_probe_tests {
    use super::*;
    use std::net::TcpListener;

    #[test]
    fn so_bindtodevice_failure_returns_unreachable_on_tcp_udp_icmp_never_falls_back_to_default_route() {
        // Start a real local TCP listener and UDP echo socket on loopback: if any probe
        // ignored SO_BINDTODEVICE failure and fell back to unbound routing, it would connect!
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind local tcp");
        let tcp_addr = listener.local_addr().unwrap().to_string();

        let udp_srv = UdpSocket::bind("127.0.0.1:0").expect("bind local udp");
        let udp_addr = udp_srv.local_addr().unwrap().to_string();
        let udp_clone = udp_srv.try_clone().unwrap();
        let _ = udp_clone.set_read_timeout(Some(Duration::from_millis(200)));
        std::thread::spawn(move || {
            let mut buf = [0u8; 64];
            if let Ok((n, peer)) = udp_clone.recv_from(&mut buf) {
                let _ = udp_clone.send_to(&buf[..n], peer);
            }
        });

        let timeout = Duration::from_millis(200);
        // Unbound TCP probe to loopback succeeds (sanity check).
        assert!(probe_tcp(&tcp_addr, timeout, None).reachable);

        // Bound to nonexistent/invalid WAN interface MUST fail closed on ALL 3 protocols!
        for bad_dev in ["nonexistent_w0", "", "ifname_longer_than_15_chars"] {
            let tcp = probe_tcp(&tcp_addr, timeout, Some(bad_dev));
            assert!(
                !tcp.reachable,
                "probe_tcp must fail closed when SO_BINDTODEVICE({bad_dev}) fails"
            );
            assert!(tcp.error.as_deref().unwrap_or("").contains("SO_BINDTODEVICE"));

            let udp = probe_udp(&udp_addr, timeout, Some(bad_dev));
            assert!(
                !udp.reachable,
                "probe_udp must fail closed when SO_BINDTODEVICE({bad_dev}) fails"
            );
            assert!(udp.error.as_deref().unwrap_or("").contains("SO_BINDTODEVICE"));

            let icmp = probe_icmp_dgram(Ipv4Addr::LOCALHOST, timeout, Some(bad_dev));
            assert!(
                !icmp.reachable,
                "probe_icmp_dgram must fail closed when SO_BINDTODEVICE({bad_dev}) fails"
            );

            // probe_target dispatch must propagate bind_dev strictly on ip:port and ip!
            let tgt_tcp = probe_target(&tcp_addr, timeout, Some(bad_dev));
            assert!(!tgt_tcp.reachable);
            let tgt_ip = probe_target("127.0.0.1", timeout, Some(bad_dev));
            assert!(!tgt_ip.reachable);
        }
    }

    #[test]
    fn usb_wan_probe_sysfs_fallback_recognizes_zx279133_ge_driver_on_lan5() {
        let dir = std::env::temp_dir().join(format!(
            "zwrt-netd-usb-ge-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        let dev_dir = dir.join("sys/class/net/lan5/device");
        fs::create_dir_all(&dev_dir).unwrap();
        std::os::unix::fs::symlink(
            "../../../bus/platform/drivers/zx279133-ge",
            dev_dir.join("driver"),
        )
        .unwrap();

        let rep = probe_usb_wan_offload_from_root(&dir);
        assert_eq!(rep.status, UsbWanOffload::UnsupportedSmac0InUse);
        assert_eq!(rep.smac0_occupant_label.as_deref(), Some("lan5"));
        let _ = fs::remove_dir_all(&dir);
    }
}
