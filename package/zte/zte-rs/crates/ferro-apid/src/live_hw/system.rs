// SPDX-License-Identifier: GPL-2.0-only
//! System identity, OS release, overlay statvfs, CPU delta sampling,
//! memory/zRAM info, and USB mount collectors.

use std::fs;
use std::path::Path;
use std::sync::{Mutex, OnceLock};

use zte_sys::libc_ffi::cstr_from_buf;
use zte_sys::uapi_shm::zte_pon_shm;

use super::cache::{pct_u64, read_line_trimmed};
#[cfg(test)]
use super::cache::extract_json_value_raw;

pub(super) fn read_device_compat_and_model() -> (String, String) {
    let mut compat = fs::read("/proc/device-tree/compatible")
        .ok()
        .map(|b| cstr_from_buf(&b).trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_default();
    if compat.is_empty() {
        compat = read_line_trimmed("/tmp/sysinfo/board_name").unwrap_or_default();
    }
    let lc = compat.to_ascii_lowercase();
    let model = if lc.contains("g100s-17n3") {
        "G100S-17N3".to_string()
    } else if lc.contains("g100p-17n3") {
        "G100P-17N3".to_string()
    } else if lc.contains("g100p-17n6") {
        "G100P-17N6".to_string()
    } else if lc.contains("f7715tv3") {
        "F7715TV3".to_string()
    } else {
        compat.clone()
    };
    (compat, model)
}

pub(super) fn read_os_desc() -> String {
    if let Ok(text) = fs::read_to_string("/etc/openwrt_release") {
        for raw in text.lines() {
            let line = raw.trim();
            if let Some(val) = line.strip_prefix("DISTRIB_DESCRIPTION=") {
                let cleaned = val.trim().trim_matches(|c| c == '\'' || c == '"');
                if !cleaned.is_empty() {
                    return cleaned.to_string();
                }
            }
        }
    }
    "FerroOS 4.0".to_string()
}

/// Query available bytes on the filesystem containing `path` via Linux `statvfs` (zero fork).
#[cfg(target_os = "linux")]
pub fn fs_avail_bytes(path: &Path) -> Option<u64> {
    use std::ffi::CString;
    use std::os::raw::{c_char, c_int, c_ulong};
    use std::os::unix::ffi::OsStrExt;

    #[allow(dead_code)]
    #[repr(C)]
    struct LinuxStatvfs {
        f_bsize: c_ulong,
        f_frsize: c_ulong,
        f_blocks: u64,
        f_bfree: u64,
        f_bavail: u64,
        f_files: u64,
        f_ffree: u64,
        f_favail: u64,
        f_fsid: c_ulong,
        f_flag: c_ulong,
        f_namemax: c_ulong,
        __reserved: [c_int; 10],
    }
    extern "C" {
        fn statvfs(path: *const c_char, buf: *mut LinuxStatvfs) -> c_int;
    }

    let cpath = CString::new(path.as_os_str().as_bytes()).ok()?;
    let mut sv: LinuxStatvfs = unsafe { std::mem::zeroed() };
    if unsafe { statvfs(cpath.as_ptr(), &mut sv) } != 0 || sv.f_blocks == 0 {
        return None;
    }
    let bsize = if sv.f_frsize != 0 {
        sv.f_frsize as u64
    } else {
        sv.f_bsize as u64
    };
    Some(sv.f_bavail.saturating_mul(bsize))
}

#[cfg(not(target_os = "linux"))]
pub fn fs_avail_bytes(_path: &Path) -> Option<u64> {
    None
}

#[cfg(target_os = "linux")]
pub(super) fn read_overlay_kb() -> (u64, u64) {
    use std::ffi::CString;
    use std::os::raw::{c_char, c_int, c_ulong};

    #[allow(dead_code)]
    #[repr(C)]
    struct LinuxStatvfs {
        f_bsize: c_ulong,
        f_frsize: c_ulong,
        f_blocks: u64,
        f_bfree: u64,
        f_bavail: u64,
        f_files: u64,
        f_ffree: u64,
        f_favail: u64,
        f_fsid: c_ulong,
        f_flag: c_ulong,
        f_namemax: c_ulong,
        __reserved: [c_int; 10],
    }
    extern "C" {
        fn statvfs(path: *const c_char, buf: *mut LinuxStatvfs) -> c_int;
    }

    for path in ["/overlay", "/"] {
        let Ok(cpath) = CString::new(path) else {
            continue;
        };
        let mut sv: LinuxStatvfs = unsafe { std::mem::zeroed() };
        if unsafe { statvfs(cpath.as_ptr(), &mut sv) } == 0 && sv.f_blocks > 0 {
            let bsize = if sv.f_frsize != 0 {
                sv.f_frsize as u64
            } else {
                sv.f_bsize as u64
            };
            if bsize >= 1024 && bsize % 1024 == 0 {
                let kpb = bsize / 1024;
                return (
                    sv.f_bavail.saturating_mul(kpb),
                    sv.f_blocks.saturating_mul(kpb),
                );
            }
            return (
                sv.f_bavail.saturating_mul(bsize) / 1024,
                sv.f_blocks.saturating_mul(bsize) / 1024,
            );
        }
    }
    (0, 0)
}

#[cfg(not(target_os = "linux"))]
pub(super) fn read_overlay_kb() -> (u64, u64) {
    (0, 0)
}

#[derive(Clone, Copy, Default)]
struct CpuTicks {
    user: u64,
    nice: u64,
    system: u64,
    idle: u64,
    iowait: u64,
    irq: u64,
    softirq: u64,
    steal: u64,
    valid: bool,
}

#[derive(Clone, Copy, Default, Debug, PartialEq, Eq)]
pub(super) struct CpuPct {
    pub(super) cpu0_pct: u32,
    pub(super) cpu1_pct: u32,
    pub(super) total_pct: u32,
    pub(super) sirq_pct: u32,
    pub(super) irq_pct: u32,
    pub(super) usr_pct: u32,
    pub(super) sys_pct: u32,
}

fn parse_cpu_ticks(rest: &str) -> Option<CpuTicks> {
    let mut it = rest
        .split_ascii_whitespace()
        .filter_map(|t| t.parse::<u64>().ok());
    let user = it.next()?;
    let nice = it.next()?;
    let system = it.next()?;
    let idle = it.next()?;
    let iowait = it.next().unwrap_or(0);
    let irq = it.next().unwrap_or(0);
    let softirq = it.next().unwrap_or(0);
    let steal = it.next().unwrap_or(0);
    Some(CpuTicks {
        user,
        nice,
        system,
        idle,
        iowait,
        irq,
        softirq,
        steal,
        valid: true,
    })
}

fn calc_busy_pct(prev: &CpuTicks, cur: &CpuTicks) -> u32 {
    if !prev.valid || !cur.valid {
        return 0;
    }
    let d_usr = cur.user.saturating_sub(prev.user) + cur.nice.saturating_sub(prev.nice);
    let d_sys = cur.system.saturating_sub(prev.system) + cur.steal.saturating_sub(prev.steal);
    let d_idle = cur.idle.saturating_sub(prev.idle) + cur.iowait.saturating_sub(prev.iowait);
    let d_irq = cur.irq.saturating_sub(prev.irq);
    let d_sirq = cur.softirq.saturating_sub(prev.softirq);
    let d_tot = d_usr + d_sys + d_idle + d_irq + d_sirq;
    pct_u64(d_tot.saturating_sub(d_idle), d_tot)
}

#[derive(Default)]
struct CpuSampleState {
    prev_all: CpuTicks,
    prev_0: CpuTicks,
    prev_1: CpuTicks,
    prev_ms: u64,
    last_pct: CpuPct,
    have_pct: bool,
}

impl CpuSampleState {
    fn update_from_stat(&mut self, stat_text: &str, now_ms: u64) -> CpuPct {
        if self.prev_all.valid && self.have_pct && now_ms.saturating_sub(self.prev_ms) < 250 {
            return self.last_pct;
        }
        let mut cur_all = CpuTicks::default();
        let mut cur_0 = CpuTicks::default();
        let mut cur_1 = CpuTicks::default();
        for line in stat_text.lines() {
            if let Some(r) = line.strip_prefix("cpu ") {
                if let Some(t) = parse_cpu_ticks(r) {
                    cur_all = t;
                }
            } else if let Some(r) = line.strip_prefix("cpu0 ") {
                if let Some(t) = parse_cpu_ticks(r) {
                    cur_0 = t;
                }
            } else if let Some(r) = line.strip_prefix("cpu1 ") {
                if let Some(t) = parse_cpu_ticks(r) {
                    cur_1 = t;
                }
            } else if !line.starts_with("cpu") {
                break;
            }
        }
        if !cur_all.valid {
            return if self.have_pct {
                self.last_pct
            } else {
                CpuPct::default()
            };
        }
        if !self.prev_all.valid {
            self.prev_all = cur_all;
            self.prev_0 = cur_0;
            self.prev_1 = cur_1;
            self.prev_ms = now_ms;
            return CpuPct::default();
        }
        let d_usr = cur_all.user.saturating_sub(self.prev_all.user)
            + cur_all.nice.saturating_sub(self.prev_all.nice);
        let d_sys = cur_all.system.saturating_sub(self.prev_all.system)
            + cur_all.steal.saturating_sub(self.prev_all.steal);
        let d_idle = cur_all.idle.saturating_sub(self.prev_all.idle)
            + cur_all.iowait.saturating_sub(self.prev_all.iowait);
        let d_irq = cur_all.irq.saturating_sub(self.prev_all.irq);
        let d_sirq = cur_all.softirq.saturating_sub(self.prev_all.softirq);
        let d_tot = d_usr + d_sys + d_idle + d_irq + d_sirq;
        if d_tot > 0 {
            self.last_pct = CpuPct {
                total_pct: pct_u64(d_tot.saturating_sub(d_idle), d_tot),
                usr_pct: pct_u64(d_usr, d_tot),
                sys_pct: pct_u64(d_sys, d_tot),
                irq_pct: pct_u64(d_irq, d_tot),
                sirq_pct: pct_u64(d_sirq, d_tot),
                cpu0_pct: calc_busy_pct(&self.prev_0, &cur_0),
                cpu1_pct: calc_busy_pct(&self.prev_1, &cur_1),
            };
            self.have_pct = true;
            self.prev_all = cur_all;
            self.prev_0 = cur_0;
            self.prev_1 = cur_1;
            self.prev_ms = now_ms;
        }
        if self.have_pct {
            self.last_pct
        } else {
            CpuPct::default()
        }
    }
}

pub(super) fn sample_cpu_pct(now_ms: u64) -> CpuPct {
    static STATE: OnceLock<Mutex<CpuSampleState>> = OnceLock::new();
    let mtx = STATE.get_or_init(|| Mutex::new(CpuSampleState::default()));
    let mut g = mtx.lock().unwrap_or_else(|e| e.into_inner());
    let Ok(text) = fs::read_to_string("/proc/stat") else {
        return if g.have_pct {
            g.last_pct
        } else {
            CpuPct::default()
        };
    };
    g.update_from_stat(&text, now_ms)
}

pub(super) fn parse_zram_mm_stat(line: &str) -> Option<(u64, u64, u64, u64, u64)> {
    let mut vals = [0u64; 5];
    let mut it = line.split_ascii_whitespace();
    for slot in &mut vals {
        *slot = it.next()?.parse::<u64>().ok()?;
    }
    let original = vals[0];
    let compressed = vals[1];
    let physical = vals[2];
    let peak = vals[4];
    let saved = original.saturating_sub(physical);
    Some((original, compressed, physical, peak, saved))
}

pub(super) fn read_memory_info(snap: Option<&zte_pon_shm>) -> (u32, u32, u32, u32, u32, u32, u32, u32, u32, u32) {
    let (mut total, mut free, mut avail, mut buffers, mut cached, mut slab) = (0u32, 0u32, 0u32, 0u32, 0u32, 0u32);
    let mut got_avail = false;
    if let Ok(text) = fs::read_to_string("/proc/meminfo") {
        for line in text.lines() {
            let parse_first = |rest: &str| -> u32 {
                rest.split_ascii_whitespace()
                    .next()
                    .and_then(|s| s.parse::<u32>().ok())
                    .unwrap_or(0)
            };
            if let Some(r) = line.strip_prefix("MemTotal:") {
                total = parse_first(r);
            } else if let Some(r) = line.strip_prefix("MemFree:") {
                free = parse_first(r);
            } else if let Some(r) = line.strip_prefix("MemAvailable:") {
                avail = parse_first(r);
                got_avail = true;
            } else if let Some(r) = line.strip_prefix("Buffers:") {
                buffers = parse_first(r);
            } else if let Some(r) = line.strip_prefix("Cached:") {
                cached = parse_first(r);
            } else if let Some(r) = line.strip_prefix("Slab:") {
                slab = parse_first(r);
            }
        }
    }
    let used = if total == 0 {
        if let Some(s) = snap {
            total = s.sys_mem_total_kb;
            avail = s.sys_mem_avail_kb;
            s.sys_mem_used_kb
        } else {
            0
        }
    } else {
        if !got_avail {
            let est = free as u64 + buffers as u64 + cached as u64;
            avail = est.min(total as u64) as u32;
        }
        total.saturating_sub(avail)
    };
    let used_pct = pct_u64(used as u64, total as u64);

    let (mut ztot, mut zused) = (0u32, 0u32);
    if let Ok(swaps) = fs::read_to_string("/proc/swaps") {
        for line in swaps.lines() {
            if line.contains("zram") {
                let toks: Vec<&str> = line.split_ascii_whitespace().collect();
                if toks.len() >= 4 {
                    ztot = ztot.saturating_add(toks[2].parse::<u32>().unwrap_or(0));
                    zused = zused.saturating_add(toks[3].parse::<u32>().unwrap_or(0));
                }
            }
        }
    } else if let Some(s) = snap {
        ztot = s.sys_zram_total_kb;
        zused = s.sys_zram_used_kb;
    }

    (total, avail, used, free, buffers, cached, slab, used_pct, ztot, zused)
}

fn unescape_mount_path(src: &str) -> String {
    let b = src.as_bytes();
    let mut out = String::with_capacity(src.len());
    let mut i = 0usize;
    while i < b.len() {
        if b[i] == b'\\'
            && i + 3 < b.len()
            && (b'0'..=b'3').contains(&b[i + 1])
            && (b'0'..=b'7').contains(&b[i + 2])
            && (b'0'..=b'7').contains(&b[i + 3])
        {
            let ch = ((b[i + 1] - b'0') << 6) | ((b[i + 2] - b'0') << 3) | (b[i + 3] - b'0');
            out.push(ch as char);
            i += 4;
        } else {
            out.push(b[i] as char);
            i += 1;
        }
    }
    out
}

pub(super) fn read_usb_mount() -> (bool, String, String) {
    let Ok(text) = fs::read_to_string("/proc/mounts") else {
        return (false, String::new(), String::new());
    };
    let mut best_prio = -1i32;
    let mut best = (false, String::new(), String::new());
    for line in text.lines() {
        let mut it = line.split_ascii_whitespace();
        let (Some(src), Some(mp_raw)) = (it.next(), it.next()) else {
            continue;
        };
        if !src.starts_with("/dev/sd") && !src.starts_with("/dev/nvme") {
            continue;
        }
        let mp = unescape_mount_path(mp_raw);
        let prio = if mp.starts_with("/mnt/") {
            2
        } else if mp != "/" && mp != "/overlay" {
            1
        } else {
            0
        };
        if prio > best_prio {
            best_prio = prio;
            best = (true, src[5..].to_string(), mp);
        }
    }
    best
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn home_cpu_delta_zram_and_balanced_json_extractor() {
        let mut st = CpuSampleState::default();
        let s1 = "cpu  100 0 50 850 0 0 0 0\ncpu0 50 0 25 425 0 0 0 0\ncpu1 50 0 25 425 0 0 0 0\n";
        let s2 = "cpu  120 0 60 910 0 5 5 0\ncpu0 65 0 30 450 0 5 0 0\ncpu1 55 0 30 460 0 0 5 0\n";
        assert_eq!(st.update_from_stat(s1, 1000).total_pct, 0);
        let p = st.update_from_stat(s2, 2000);
        // total delta = 20 + 10 + 60 + 5 + 5 = 100 -> busy 40%, usr 20%, sys 10%, irq 5%, sirq 5%
        assert_eq!(p.total_pct, 40);
        assert_eq!(p.usr_pct, 20);
        assert_eq!(p.sys_pct, 10);
        assert_eq!(p.irq_pct, 5);
        assert_eq!(p.sirq_pct, 5);

        assert_eq!(
            parse_zram_mm_stat("8192000 2048000 4194304 0 5000000 0 0"),
            Some((8192000, 2048000, 4194304, 5000000, 3997696))
        );

        let stats = r#"{"schema":1,"sample_mono_ms":5000,"conntrack":{"total":10,"hw":4,"sw":3,"normal":3,"complete":true},"rtt_ms":6.4,"apps":{"available":true,"apps":[{"name":"抖音"}]}}"#;
        assert_eq!(extract_json_value_raw(stats, "schema"), Some("1"));
        assert_eq!(extract_json_value_raw(stats, "rtt_ms"), Some("6.4"));
        assert_eq!(
            extract_json_value_raw(stats, "apps"),
            Some(r#"{"available":true,"apps":[{"name":"抖音"}]}"#)
        );
    }
}
