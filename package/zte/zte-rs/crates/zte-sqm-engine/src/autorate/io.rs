// SPDX-License-Identifier: GPL-2.0-only
//! Linux I/O adapters for sqm-npu-autorate: `/dev/zx279133-ctl` QoS telemetry & shaper ioctls,
//! persistent sysfs WAN RX/TX counters, WAN-bound dual-stack ICMP/ICMPv6 prober, and policy hooks.

use super::algo::{
    build_icmp_echo_packet, format_state_kv_stack, match_icmp_echo_reply, QosActuator,
    ReflectorAddr, ZteNpuQosTelemetry, ZteSeddrSqmTelemetry, MAX_PORTS,
};
use crate::common::{epoch_to_local, resolve_sys_path, MSG_DONTWAIT};
use crate::sqm_hist::{clock_synced, SQM_HIST_FLAG_PATH, SQM_HIST_NTP_MARKER};
use crate::qos_v6::{
    ZteNpuQosOpReqV6, ZTE_NPU_QOS_OP_WAN_DL_PIPE_SET, ZTE_NPU_QOS_PIPE_F_ECN_MARK,
    ZTE_NPU_QOS_QUEUE_WAN_DL_PIPE,
};
use std::fs;
use std::os::raw::{c_int, c_ulong, c_void};
use std::path::Path;
use std::process::Command;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Mutex;
use zte_sys::libc_ffi;
use zte_sys::uapi_npu::{
    zte_npu_qos_op_req, zte_npu_sqm_cmd_req, ZTE_NPU_CTL_DEV_PATH, ZTE_NPU_CTL_IOC_MAGIC,
    ZTE_NPU_CTL_IOC_QOS_OP, ZTE_NPU_CTL_IOC_SQM_CMD, ZTE_NPU_CTL_VERSION,
    ZTE_NPU_QOS_OP_SET_SHAPER,
};

pub const SEDDR_DEV_PATH: &str = ZTE_NPU_CTL_DEV_PATH;
pub const ZTE_NPU_CTL_IOC_GET_QOS_TELEMETRY: c_ulong =
    libc_ffi::ior::<ZteNpuQosTelemetry>(ZTE_NPU_CTL_IOC_MAGIC, 0x0d);
const _: () = assert!(ZTE_NPU_CTL_IOC_GET_QOS_TELEMETRY == 0x8060_4e0d);

pub const AUTORATE_ARGS_PATH: &str = "/var/run/sqm-npu-autorate.args";
pub const STATE_OUT_PATH: &str = "/var/run/sqm-npu-autorate.state";
pub const STATE_TMP_PATH: &str = "/var/run/sqm-npu-autorate.state.tmp";
pub const GUARD_FLAG_PATH: &str = "/var/run/sqm-npu-mac-guard.enable";
pub const MAC_SYNC_INTERVAL_MS: u64 = 60_000;

/// Persistent set of network port `/sys/class/net/<if>/statistics/{tx,rx}_bytes` file descriptors.
pub struct PortSet {
    names: [[u8; 32]; MAX_PORTS],
    name_lens: [u8; MAX_PORTS],
    tx_fds: [c_int; MAX_PORTS],
    rx_fds: [c_int; MAX_PORTS],
    count: usize,
}

impl PortSet {
    pub fn open(csv: &str, root_override: Option<&Path>) -> Self {
        let mut ps = Self {
            names: [[0; 32]; MAX_PORTS],
            name_lens: [0; MAX_PORTS],
            tx_fds: [-1; MAX_PORTS],
            rx_fds: [-1; MAX_PORTS],
            count: 0,
        };
        let s = csv.trim();
        if s.is_empty() || s == "none" {
            return ps;
        }
        for tok in s.split(|c: char| c == ',' || c == ' ') {
            if ps.count >= MAX_PORTS {
                break;
            }
            let t = tok.trim();
            if t.is_empty() {
                continue;
            }
            let idx = ps.count;
            let tb = t.as_bytes();
            let n = tb.len().min(31);
            ps.names[idx][..n].copy_from_slice(&tb[..n]);
            ps.name_lens[idx] = n as u8;

            let tx_abs = format!("/sys/class/net/{t}/statistics/tx_bytes");
            let tx_resolved = resolve_sys_path(root_override, &tx_abs);
            if let Some(path_str) = tx_resolved.to_str() {
                if let Ok(fd) =
                    libc_ffi::open_path(path_str, libc_ffi::O_RDONLY | libc_ffi::O_CLOEXEC, 0)
                {
                    ps.tx_fds[idx] = fd;
                }
            }

            let rx_abs = format!("/sys/class/net/{t}/statistics/rx_bytes");
            let rx_resolved = resolve_sys_path(root_override, &rx_abs);
            if let Some(path_str) = rx_resolved.to_str() {
                if let Ok(fd) =
                    libc_ffi::open_path(path_str, libc_ffi::O_RDONLY | libc_ffi::O_CLOEXEC, 0)
                {
                    ps.rx_fds[idx] = fd;
                }
            }
            ps.count += 1;
        }
        ps
    }

    pub fn count(&self) -> usize {
        self.count
    }

    /// Collect stack slice of `&str` interface names without heap allocations.
    pub fn as_str_array<'a>(&'a self, out: &mut [&'a str; MAX_PORTS]) -> usize {
        for (i, slot) in out.iter_mut().enumerate().take(self.count) {
            let len = self.name_lens[i] as usize;
            *slot = std::str::from_utf8(&self.names[i][..len]).unwrap_or("");
        }
        self.count
    }

    fn sum_fds(fds: &[c_int; MAX_PORTS], count: usize) -> u64 {
        let mut sum = 0u64;
        let mut buf = [0u8; 40];
        for &fd in fds.iter().take(count) {
            if fd < 0 {
                continue;
            }
            let n = unsafe {
                libc_ffi::pread(fd, buf.as_mut_ptr() as *mut c_void, buf.len() - 1, 0)
            };
            if n <= 0 {
                continue;
            }
            let slice = &buf[..n as usize];
            if let Ok(s) = std::str::from_utf8(slice) {
                if let Ok(v) = s.trim().parse::<u64>() {
                    sum = sum.saturating_add(v);
                }
            }
        }
        sum
    }

    /// Zero-alloc sum of `tx_bytes` across all open port fds via `pread(0)`.
    pub fn read_tx_bytes(&self) -> u64 {
        Self::sum_fds(&self.tx_fds, self.count)
    }

    /// Zero-alloc sum of `rx_bytes` across all open port fds via `pread(0)`.
    pub fn read_rx_bytes(&self) -> u64 {
        Self::sum_fds(&self.rx_fds, self.count)
    }
}

impl Drop for PortSet {
    fn drop(&mut self) {
        for &fd in &self.tx_fds {
            if fd >= 0 {
                unsafe {
                    let _ = libc_ffi::close(fd);
                }
            }
        }
        for &fd in &self.rx_fds {
            if fd >= 0 {
                unsafe {
                    let _ = libc_ffi::close(fd);
                }
            }
        }
    }
}

/// Linux `/dev/zx279133-ctl` QoS shaper & SQM command actuator.
pub struct LinuxNpuCtl {
    fd: c_int,
}

impl LinuxNpuCtl {
    pub fn open() -> Self {
        let fd = libc_ffi::open_path(
            ZTE_NPU_CTL_DEV_PATH,
            libc_ffi::O_RDWR | libc_ffi::O_CLOEXEC,
            0,
        )
        .unwrap_or(-1);
        Self { fd }
    }

    pub fn retry_open(&mut self) {
        if self.fd < 0 {
            self.fd = libc_ffi::open_path(
                ZTE_NPU_CTL_DEV_PATH,
                libc_ffi::O_RDWR | libc_ffi::O_CLOEXEC,
                0,
            )
            .unwrap_or(-1);
        }
    }

    /// Query hardware USCH/SSCH queue depth & counter snapshot via `/dev/zx279133-ctl`
    /// `ZTE_NPU_CTL_IOC_GET_QOS_TELEMETRY` (`0x8060_4e0d`), matching `sqm-npu-autorate.c:510`.
    pub fn read_qos_telemetry(&self) -> Option<ZteSeddrSqmTelemetry> {
        if self.fd < 0 {
            return None;
        }
        let mut raw = ZteNpuQosTelemetry::default();
        if libc_ffi::ioctl_ptr(self.fd, ZTE_NPU_CTL_IOC_GET_QOS_TELEMETRY, &mut raw).is_err() {
            return None;
        }
        raw.into_telemetry_snapshot(ZTE_NPU_CTL_VERSION)
    }
}

impl QosActuator for LinuxNpuCtl {
    fn is_ready(&self) -> bool {
        self.fd >= 0
    }

    fn set_shaper(&mut self, ifname: &str, queue: u8, rate_kbps: u32) -> bool {
        if self.fd < 0 {
            return false;
        }
        let mut req = zte_npu_qos_op_req {
            version: ZTE_NPU_CTL_VERSION,
            op: ZTE_NPU_QOS_OP_SET_SHAPER,
            queue,
            rate_kbps,
            ..zte_npu_qos_op_req::default()
        };
        libc_ffi::copy_str_to_buf(&mut req.ifname, ifname);
        libc_ffi::ioctl_ptr(self.fd, ZTE_NPU_CTL_IOC_QOS_OP, &mut req).is_ok()
    }

    fn set_dl_pipe(&mut self, rate_kbps: u32, cir_kbps: u32, ecn_mark: bool) -> bool {
        if self.fd < 0 {
            return false;
        }
        let mut req = ZteNpuQosOpReqV6 {
            version: ZTE_NPU_CTL_VERSION,
            op: ZTE_NPU_QOS_OP_WAN_DL_PIPE_SET,
            queue: ZTE_NPU_QOS_QUEUE_WAN_DL_PIPE,
            pipe_flags: if ecn_mark {
                ZTE_NPU_QOS_PIPE_F_ECN_MARK
            } else {
                0
            },
            rate_kbps,
            cir_kbps,
            ..ZteNpuQosOpReqV6::default()
        }
        .into_base();
        libc_ffi::ioctl_ptr(self.fd, ZTE_NPU_CTL_IOC_QOS_OP, &mut req).is_ok()
    }

    fn send_sqm_cmd(&mut self, cmd: &str) -> bool {
        if self.fd < 0 || cmd.is_empty() {
            return false;
        }
        let mut req = zte_npu_sqm_cmd_req {
            version: ZTE_NPU_CTL_VERSION,
            flags: 0,
            len: cmd.len() as u32,
            reserved: 0,
            buf_ptr: cmd.as_ptr() as u64,
        };
        libc_ffi::ioctl_ptr(self.fd, ZTE_NPU_CTL_IOC_SQM_CMD, &mut req).is_ok()
    }
}

impl Drop for LinuxNpuCtl {
    fn drop(&mut self) {
        if self.fd >= 0 {
            unsafe {
                let _ = libc_ffi::close(self.fd);
            }
        }
    }
}

/// Compatibility telemetry handle backed by `/dev/zx279133-ctl` `ZTE_NPU_CTL_IOC_GET_QOS_TELEMETRY`
/// (replaces non-existent `/dev/zx279133-seddr` `mmap`).
pub struct SeddrMmap {
    ctl: LinuxNpuCtl,
}

impl SeddrMmap {
    pub fn open() -> Self {
        Self {
            ctl: LinuxNpuCtl::open(),
        }
    }

    pub fn is_mapped(&self) -> bool {
        self.ctl.is_ready()
    }

    pub fn read_snapshot(&self) -> Option<ZteSeddrSqmTelemetry> {
        self.ctl.read_qos_telemetry()
    }
}

/// Detect the active non-tunnel L3 WAN interface (e.g. `pppoe-wan`, `pon.41`, `lan2`)
/// from `/proc/net/route` / `/proc/net/ipv6_route` so `IcmpProber` binds directly to WAN
/// via `SO_BINDTODEVICE` and bypasses `xfrm0` / TPROXY policy routing.
pub fn detect_active_l3_wan_if(root_override: Option<&Path>) -> Option<String> {
    let is_excluded = |dev: &str| {
        dev.is_empty()
            || dev.len() >= 16
            || dev == "lo"
            || dev == "br-lan"
            || dev.starts_with("lan_")
            || dev.starts_with("xfrm")
            || dev.starts_with("tun")
            || dev.starts_with("utun")
            || dev.starts_with("mihomo")
            || dev.starts_with("tailscale")
            || dev.starts_with("zt")
            || dev.starts_with("zx201")
            || dev.starts_with("fttr")
    };

    let v4_path = resolve_sys_path(root_override, "/proc/net/route");
    if let Ok(text) = fs::read_to_string(&v4_path) {
        for line in text.lines().skip(1) {
            let mut cols = line.split_ascii_whitespace();
            let Some(iface) = cols.next() else { continue };
            let Some(dest) = cols.next() else { continue };
            let _gw = cols.next();
            let Some(flags_hex) = cols.next() else { continue };
            if dest == "00000000" && !is_excluded(iface) {
                let flags = u32::from_str_radix(flags_hex, 16).unwrap_or(0);
                if (flags & 0x1) != 0 {
                    return Some(iface.to_string());
                }
            }
        }
    }

    let v6_path = resolve_sys_path(root_override, "/proc/net/ipv6_route");
    if let Ok(text) = fs::read_to_string(&v6_path) {
        for line in text.lines() {
            let cols: Vec<&str> = line.split_ascii_whitespace().collect();
            if cols.len() >= 10
                && cols[0] == "00000000000000000000000000000000"
                && cols[1] == "00"
                && !is_excluded(cols[9])
            {
                let flags = u32::from_str_radix(cols[8], 16).unwrap_or(0);
                // RTF_UP = 0x0001, exclude RTF_REJECT (0x0200)
                if (flags & 0x1) != 0 && (flags & 0x0200) == 0 {
                    return Some(cols[9].to_string());
                }
            }
        }
    }
    None
}

/// Dual-stack IPv4/IPv6 ICMP Echo prober (DGRAM preferred, RAW fallback with ICMP6_FILTER)
/// with graceful `SO_BINDTODEVICE` binding to the active WAN interface.
pub struct IcmpProber {
    fd4: c_int,
    raw4: bool,
    fd6: c_int,
    raw6: bool,
    wan_if: [u8; 16],
    wan_if_len: usize,
}

impl IcmpProber {
    pub fn open(need_v4: bool, need_v6: bool) -> Self {
        Self::open_with_wan(need_v4, need_v6, None)
    }

    pub fn open_with_wan(need_v4: bool, need_v6: bool, wan_if: Option<&str>) -> Self {
        let mut dev_buf = [0u8; 16];
        let dev_len = match wan_if.map(str::trim).filter(|s| !s.is_empty() && s.len() < 16) {
            Some(s) => {
                dev_buf[..s.len()].copy_from_slice(s.as_bytes());
                s.len()
            }
            None => 0,
        };
        let bind_opt = (dev_len > 0).then(|| &dev_buf[..=dev_len]);
        let (fd4, raw4) = if need_v4 {
            open_icmp_socket(false, bind_opt)
        } else {
            (-1, false)
        };
        let (fd6, raw6) = if need_v6 {
            open_icmp_socket(true, bind_opt)
        } else {
            (-1, false)
        };
        Self {
            fd4,
            raw4,
            fd6,
            raw6,
            wan_if: dev_buf,
            wan_if_len: dev_len,
        }
    }

    pub fn bound_wan_if(&self) -> Option<&str> {
        if self.wan_if_len == 0 {
            None
        } else {
            std::str::from_utf8(&self.wan_if[..self.wan_if_len]).ok()
        }
    }

    /// Update `SO_BINDTODEVICE` on existing/newly-opened sockets if the active WAN interface changed.
    pub fn sync_wan_if(&mut self, wan_if: Option<&str>) {
        let norm = wan_if.map(str::trim).filter(|s| !s.is_empty() && s.len() < 16);
        if norm == self.bound_wan_if() {
            return;
        }
        self.wan_if = [0u8; 16];
        self.wan_if_len = 0;
        if let Some(s) = norm {
            self.wan_if[..s.len()].copy_from_slice(s.as_bytes());
            self.wan_if_len = s.len();
        }
        let bind_opt = if self.wan_if_len > 0 {
            Some(&self.wan_if[..=self.wan_if_len])
        } else {
            Some(&b"\0"[..])
        };
        if self.fd4 >= 0 {
            bind_socket_to_device_best_effort(self.fd4, bind_opt);
        }
        if self.fd6 >= 0 {
            bind_socket_to_device_best_effort(self.fd6, bind_opt);
        }
    }

    pub fn has_any(&self) -> bool {
        self.fd4 >= 0 || self.fd6 >= 0
    }

    pub fn needs_retry(&self, need_v4: bool, need_v6: bool) -> bool {
        (need_v4 && self.fd4 < 0) || (need_v6 && self.fd6 < 0)
    }

    pub fn retry(&mut self, need_v4: bool, need_v6: bool) {
        let bind_opt = (self.wan_if_len > 0).then(|| &self.wan_if[..=self.wan_if_len]);
        if need_v4 && self.fd4 < 0 {
            let (fd, raw) = open_icmp_socket(false, bind_opt);
            self.fd4 = fd;
            self.raw4 = raw;
        }
        if need_v6 && self.fd6 < 0 {
            let (fd, raw) = open_icmp_socket(true, bind_opt);
            self.fd6 = fd;
            self.raw6 = raw;
        }
    }

    /// Zero-alloc ICMP/ICMPv6 RTT probe (returns RTT in microseconds, or 0 on timeout/error).
    pub fn probe_rtt_us(
        &self,
        dst: ReflectorAddr,
        ident: u16,
        seq: u16,
        stop: &AtomicBool,
    ) -> u32 {
        let is_v6 = dst.is_v6();
        let (fd, is_raw) = if is_v6 {
            (self.fd6, self.raw6)
        } else {
            (self.fd4, self.raw4)
        };
        if fd < 0 {
            return 0;
        }

        let t0 = libc_ffi::monotonic_ns();
        let pkt = build_icmp_echo_packet(is_v6, ident, seq, t0);

        let sent = match dst {
            ReflectorAddr::V4(oct) => {
                let sa = libc_ffi::sockaddr_in {
                    sin_family: libc_ffi::AF_INET as u16,
                    sin_port: 0,
                    sin_addr: libc_ffi::in_addr {
                        s_addr: u32::from_ne_bytes(oct),
                    },
                    sin_zero: [0; 8],
                };
                unsafe {
                    libc_ffi::sendto(
                        fd,
                        pkt.as_ptr() as *const c_void,
                        pkt.len(),
                        0,
                        &sa as *const libc_ffi::sockaddr_in as *const c_void,
                        std::mem::size_of::<libc_ffi::sockaddr_in>() as libc_ffi::socklen_t,
                    )
                }
            }
            ReflectorAddr::V6(oct) => {
                let sa = libc_ffi::sockaddr_in6 {
                    sin6_family: libc_ffi::AF_INET6 as u16,
                    sin6_port: 0,
                    sin6_flowinfo: 0,
                    sin6_addr: libc_ffi::in6_addr { s6_addr: oct },
                    sin6_scope_id: 0,
                };
                unsafe {
                    libc_ffi::sendto(
                        fd,
                        pkt.as_ptr() as *const c_void,
                        pkt.len(),
                        0,
                        &sa as *const libc_ffi::sockaddr_in6 as *const c_void,
                        std::mem::size_of::<libc_ffi::sockaddr_in6>() as libc_ffi::socklen_t,
                    )
                }
            }
        };
        if sent < 0 {
            return 0;
        }

        let deadline = t0.saturating_add(750_000_000);
        let mut rbuf = [0u8; 160];

        while !stop.load(Ordering::Relaxed) {
            let now = libc_ffi::monotonic_ns();
            if now >= deadline {
                break;
            }
            let timeout_ms = ((deadline - now) / 1_000_000).max(1) as c_int;
            let mut pfd = libc_ffi::pollfd {
                fd,
                events: libc_ffi::POLLIN,
                revents: 0,
            };
            let prc = unsafe { libc_ffi::poll(&mut pfd, 1, timeout_ms) };
            if prc <= 0 {
                break;
            }

            let mut from_buf = [0u64; 16]; // 128 bytes aligned storage for sockaddr_in/in6
            let mut flen = std::mem::size_of_val(&from_buf) as libc_ffi::socklen_t;
            let n = unsafe {
                libc_ffi::recvfrom(
                    fd,
                    rbuf.as_mut_ptr() as *mut c_void,
                    rbuf.len(),
                    MSG_DONTWAIT,
                    from_buf.as_mut_ptr() as *mut c_void,
                    &mut flen,
                )
            };
            if n <= 0 {
                break;
            }

            let addr_ok = match dst {
                ReflectorAddr::V4(oct) => {
                    let f4 = unsafe { &*(from_buf.as_ptr() as *const libc_ffi::sockaddr_in) };
                    f4.sin_family == libc_ffi::AF_INET as u16
                        && f4.sin_addr.s_addr == u32::from_ne_bytes(oct)
                }
                ReflectorAddr::V6(oct) => {
                    let f6 = unsafe { &*(from_buf.as_ptr() as *const libc_ffi::sockaddr_in6) };
                    f6.sin6_family == libc_ffi::AF_INET6 as u16 && f6.sin6_addr.s6_addr == oct
                }
            };
            if !addr_ok {
                continue;
            }

            if !match_icmp_echo_reply(&rbuf[..n as usize], is_v6, is_raw, ident, seq) {
                continue;
            }

            let done = libc_ffi::monotonic_ns();
            let rtt_us = done.saturating_sub(t0) / 1000;
            return (rtt_us as u32).max(1);
        }
        0
    }
}

impl Drop for IcmpProber {
    fn drop(&mut self) {
        if self.fd4 >= 0 {
            unsafe {
                let _ = libc_ffi::close(self.fd4);
            }
        }
        if self.fd6 >= 0 {
            unsafe {
                let _ = libc_ffi::close(self.fd6);
            }
        }
    }
}

fn bind_socket_to_device_best_effort(fd: c_int, nul_terminated_ifname: Option<&[u8]>) {
    #[cfg(target_os = "linux")]
    if fd >= 0 {
        if let Some(cstr) = nul_terminated_ifname {
            unsafe {
                let _ = libc_ffi::setsockopt(
                    fd,
                    libc_ffi::SOL_SOCKET,
                    libc_ffi::SO_BINDTODEVICE,
                    cstr.as_ptr() as *const c_void,
                    cstr.len() as libc_ffi::socklen_t,
                );
            }
        }
    }
    #[cfg(not(target_os = "linux"))]
    let _ = (fd, nul_terminated_ifname);
}

fn open_icmp_socket(is_v6: bool, bind_if_cstr: Option<&[u8]>) -> (c_int, bool) {
    let family = if is_v6 {
        libc_ffi::AF_INET6
    } else {
        libc_ffi::AF_INET
    };
    let proto = if is_v6 {
        libc_ffi::IPPROTO_ICMPV6
    } else {
        libc_ffi::IPPROTO_ICMP
    };
    let tv = libc_ffi::timeval {
        tv_sec: 0,
        tv_usec: 800_000,
    };

    let fd = unsafe { libc_ffi::socket(family, libc_ffi::SOCK_DGRAM | libc_ffi::SOCK_CLOEXEC, proto) };
    if fd >= 0 {
        unsafe {
            let _ = libc_ffi::setsockopt(
                fd,
                libc_ffi::SOL_SOCKET,
                libc_ffi::SO_RCVTIMEO,
                &tv as *const libc_ffi::timeval as *const c_void,
                std::mem::size_of::<libc_ffi::timeval>() as libc_ffi::socklen_t,
            );
        }
        bind_socket_to_device_best_effort(fd, bind_if_cstr);
        return (fd, false);
    }

    let fd = unsafe { libc_ffi::socket(family, libc_ffi::SOCK_RAW | libc_ffi::SOCK_CLOEXEC, proto) };
    if fd >= 0 {
        unsafe {
            let _ = libc_ffi::setsockopt(
                fd,
                libc_ffi::SOL_SOCKET,
                libc_ffi::SO_RCVTIMEO,
                &tv as *const libc_ffi::timeval as *const c_void,
                std::mem::size_of::<libc_ffi::timeval>() as libc_ffi::socklen_t,
            );
            if is_v6 {
                // ICMP6_FILTER_SETBLOCKALL + ICMP6_FILTER_SETPASS(ICMP6_ECHO_REPLY=129)
                let mut filt = [0xffff_ffffu32; 8];
                let reply_type = 129usize;
                filt[reply_type >> 5] &= !(1u32 << (reply_type & 31));
                let _ = libc_ffi::setsockopt(
                    fd,
                    libc_ffi::IPPROTO_ICMPV6,
                    libc_ffi::ICMP6_FILTER,
                    filt.as_ptr() as *const c_void,
                    std::mem::size_of_val(&filt) as libc_ffi::socklen_t,
                );
            }
        }
        bind_socket_to_device_best_effort(fd, bind_if_cstr);
        return (fd, true);
    }
    (-1, false)
}

static LAST_WRITTEN_STATE: Mutex<([u8; 320], usize)> = Mutex::new(([0u8; 320], 0));

pub fn clear_state_file_cache() {
    if let Ok(mut guard) = LAST_WRITTEN_STATE.lock() {
        guard.1 = 0;
    }
}

/// Zero-alloc atomic write of `/var/run/sqm-npu-autorate.state`, skipping redundant
/// tmpfs rewrites every 5s when rendered content is identical.
#[allow(clippy::too_many_arguments)]
pub fn write_state_file_atomic(
    zone: &str,
    load_pct: u32,
    ul_load_pct: u32,
    dl_load_pct: u32,
    ach_kbps: u32,
    ul_kbps: u32,
    dl_kbps: u32,
    rtt_us: u32,
    base_us: u32,
    delta_us: u32,
    ul_qlen: u32,
    dl_qlen: u32,
    seddr_ok: bool,
) {
    let mut buf = [0u8; 320];
    let len = format_state_kv_stack(
        &mut buf,
        zone,
        load_pct,
        ul_load_pct,
        dl_load_pct,
        ach_kbps,
        ul_kbps,
        dl_kbps,
        rtt_us,
        base_us,
        delta_us,
        ul_qlen,
        dl_qlen,
        seddr_ok,
    );
    if len == 0 {
        return;
    }
    if let Ok(guard) = LAST_WRITTEN_STATE.lock() {
        if guard.1 == len && guard.0[..len] == buf[..len] && Path::new(STATE_OUT_PATH).exists() {
            return;
        }
    }
    if let Ok(fd) = libc_ffi::open_path(
        STATE_TMP_PATH,
        libc_ffi::O_WRONLY | libc_ffi::O_CREAT | libc_ffi::O_TRUNC | libc_ffi::O_CLOEXEC,
        0o644,
    ) {
        unsafe {
            let _ = libc_ffi::write(fd, buf.as_ptr() as *const c_void, len);
            let _ = libc_ffi::close(fd);
        }
        if fs::rename(STATE_TMP_PATH, STATE_OUT_PATH).is_ok() {
            if let Ok(mut guard) = LAST_WRITTEN_STATE.lock() {
                guard.0[..len].copy_from_slice(&buf[..len]);
                guard.1 = len;
            }
        }
    }
}

/* --- Time-Window MAC Guard & Periodic History Flush Scheduler --- */

#[derive(Default)]
pub struct HistFlushState {
    pub last_flush_ns: u64,
    pub last_check_ns: u64,
    pub last_ymd: u32,
    pub pre_midnight_done: bool,
}

static LAST_MAC_POLICY_FINGERPRINT: AtomicU64 = AtomicU64::new(0);

fn current_mac_sync_bucket() -> i32 {
    // 60-second cadence matching original C daemon (zero 5s fork+exec storm).
    (libc_ffi::monotonic_ms() / MAC_SYNC_INTERVAL_MS) as i32
}

/// Compute `(mtime, size)` FNV-1a fingerprint across `/etc/config/sqm*` and `/tmp/dhcp.leases`.
pub fn compute_mac_policy_inputs_fingerprint(root_override: Option<&Path>) -> u64 {
    use std::os::unix::fs::MetadataExt;
    const WATCHED: &[&str] = &[
        "/etc/config/sqm",
        "/etc/config/sqm-npu",
        "/etc/config/sqm_npu",
        "/tmp/dhcp.leases",
    ];
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for &rel in WATCHED {
        let p = resolve_sys_path(root_override, rel);
        if let Ok(md) = fs::metadata(&p) {
            for b in md.mtime().to_le_bytes() {
                h ^= b as u64;
                h = h.wrapping_mul(0x0000_0100_0000_01b3);
            }
            for b in md.mtime_nsec().to_le_bytes() {
                h ^= b as u64;
                h = h.wrapping_mul(0x0000_0100_0000_01b3);
            }
            for b in md.len().to_le_bytes() {
                h ^= b as u64;
                h = h.wrapping_mul(0x0000_0100_0000_01b3);
            }
        } else {
            h ^= 0xff;
            h = h.wrapping_mul(0x0000_0100_0000_01b3);
        }
    }
    h | 1
}

fn sqm_ctl_bin() -> String {
    std::env::var("ZTE_SQM_CTL_BIN")
        .ok()
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "/usr/sbin/sqm-npu-ctl".to_string())
}

pub fn maybe_sync_mac_policies(last_bucket: &mut i32) {
    if !Path::new(GUARD_FLAG_PATH).exists() {
        return;
    }
    let cur_bucket = current_mac_sync_bucket();
    if cur_bucket == *last_bucket {
        return;
    }
    *last_bucket = cur_bucket;
    let fp = compute_mac_policy_inputs_fingerprint(None);
    if LAST_MAC_POLICY_FINGERPRINT.swap(fp, Ordering::Relaxed) == fp {
        return;
    }
    let _ = Command::new(sqm_ctl_bin()).arg("sync-mac-policy").status();
}

pub fn invoke_hist_flush(force: bool, if_active: bool) {
    let mut cmd = Command::new(sqm_ctl_bin());
    cmd.arg("hist-flush");
    if force {
        cmd.arg("--force");
    }
    if if_active {
        cmd.arg("--if-active");
    }
    cmd.arg("--quiet");
    let _ = cmd.status();
}

pub fn maybe_flush_mac_history(hs: &mut HistFlushState, force: bool) {
    let now_ns = libc_ffi::monotonic_ns();
    if force {
        // Delegate HIST_FLAG_PATH check + flush atomically via `--force --if-active`
        // to preserve canonical lock order (ctl.lock -> hist.lock).
        invoke_hist_flush(true, true);
        hs.last_flush_ns = now_ns;
        return;
    }

    // Explicit reference to RTC-less NTP marker path via sqm_hist::clock_synced()
    let _ntp_marker = SQM_HIST_NTP_MARKER;
    if !clock_synced() {
        return;
    }

    let now = libc_ffi::realtime_sec() as i64;
    let Some(lt) = epoch_to_local(now) else {
        return;
    };
    if !(2024..=2099).contains(&lt.year) {
        return;
    }

    let near_midnight = (lt.hour == 23 && lt.min == 59) || (lt.hour == 0 && lt.min == 0);
    let check_iv_ns = if near_midnight {
        1_000_000_000u64
    } else {
        30_000_000_000u64
    };
    if hs.last_check_ns != 0 && now_ns.saturating_sub(hs.last_check_ns) < check_iv_ns {
        return;
    }
    hs.last_check_ns = now_ns;

    let flag_path = resolve_sys_path(None, SQM_HIST_FLAG_PATH);
    let Ok(flag_text) = fs::read_to_string(&flag_path) else {
        return;
    };
    let flush_min = flag_text
        .split_whitespace()
        .next()
        .and_then(|s| s.parse::<u32>().ok())
        .unwrap_or(360);

    let ymd = (lt.year as u32) * 10_000 + lt.month * 100 + lt.day;
    if hs.last_flush_ns == 0 {
        hs.last_flush_ns = now_ns;
        hs.last_ymd = ymd;
        return;
    }

    let mut do_flush = false;
    let mut do_force = false;
    if lt.hour == 23 && lt.min == 59 && lt.sec >= 50 && !hs.pre_midnight_done {
        hs.pre_midnight_done = true;
        do_flush = true;
        do_force = true;
    } else if hs.last_ymd > 0 && ymd != hs.last_ymd {
        hs.last_ymd = ymd;
        hs.pre_midnight_done = false;
        do_flush = true;
        do_force = true;
    } else if flush_min > 0
        && now_ns.saturating_sub(hs.last_flush_ns) >= (flush_min as u64) * 60_000_000_000
    {
        do_flush = true;
        do_force = false;
    }

    if do_flush {
        invoke_hist_flush(do_force, true);
        hs.last_flush_ns = now_ns;
    }
}
