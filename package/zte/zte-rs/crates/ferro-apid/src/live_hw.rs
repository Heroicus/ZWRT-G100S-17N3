// SPDX-License-Identifier: GPL-2.0-only
//! Real-hardware live telemetry collectors for `ferro-apid` (zero external crates).
//!
//! All collectors are strictly gated on `sysroot.is_none()` so isolated unit tests
//! using synthetic sysroots remain 100% deterministic. On real ZX279133 hardware,
//! ALL hot-path collectors (overview, clients, wireless status, SQM/DPI, NPU, lowlat,
//! FTTR OLT, neighbor table, interface addresses, and Wi-Fi station telemetry) execute
//! 100% in-process with ZERO `fork+exec`:
//! - Direct workspace crate calls (`zte-sqm-helpers`, `zte-sqm-ctl`, `zte-npu-ctl`, `zwrt-olt`)
//! - Lock-free SeqLock mmap reader (`zte-pon-core::pon_shm::ShmReader`) + `/proc`/`/sys`
//! - Pure-Rust RTNETLINK (`zwrt-netd::netlink::RtNetlinkSocket`)
//! - Pure-Rust Generic Netlink `nl80211` (`NETLINK_GENERIC`)

use std::collections::{BTreeMap, VecDeque};
use std::fs;
use std::io::Read;
use std::path::Path;
use std::process::{Command, Stdio};
use std::sync::{Mutex, OnceLock};
use std::time::Duration;

use zte_sys::json::JsonWriter;
use zte_sys::libc_ffi::{cstr_from_buf, monotonic_ms, monotonic_ns, realtime_sec};
use zte_sys::uapi_shm::{
    zte_pon_shm, ZTE_PON_SHM_MAX_PORTS, ZTE_PON_SHM_PATH, ZTE_ZX201_LAN1_INDEX,
    ZTE_ZX201_PHY_VALID, ZTE_ZX201_READY_VALID, ZTE_ZX201_SPI_LINKS,
};
use zwrt_netd::netlink::format_mac as format_mac_bytes;
#[cfg(any(target_os = "linux", test))]
use zwrt_netd::netlink::{
    AddrInfo, IpAddrKind, LinkInfo, NeighborInfo, NlAttrIter, NlMsgIter, RouteInfo, NLMSG_DONE,
    NLMSG_ERROR, NUD_DELAY, NUD_FAILED, NUD_INCOMPLETE, NUD_NOARP, NUD_PERMANENT, NUD_PROBE,
    NUD_REACHABLE, NUD_STALE, RT_TABLE_MAIN,
};

struct TtlCache<T> {
    fetched_ms: u64,
    value: Option<T>,
}

impl<T> TtlCache<T> {
    fn new() -> Self {
        Self {
            fetched_ms: 0,
            value: None,
        }
    }
}

/// Execute an external command with a hard wall-clock deadline (`timeout_ms`), killing the
/// child process if it hangs so API worker threads can never be wedged by stuck write commands.
pub fn run_cmd_capture_timeout(
    program: &str,
    args: &[&str],
    timeout_ms: u64,
) -> Result<(i32, String, String), String> {
    let mut child = Command::new(program)
        .args(args)
        .env_remove("LD_PRELOAD")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| format!("spawn {program}: {e}"))?;

    let mut stdout_pipe = child.stdout.take();
    let mut stderr_pipe = child.stderr.take();
    let out_handle = std::thread::spawn(move || {
        let mut buf = Vec::with_capacity(4096);
        if let Some(ref mut r) = stdout_pipe {
            let _ = r.take(512 * 1024).read_to_end(&mut buf);
        }
        String::from_utf8_lossy(&buf).into_owned()
    });
    let err_handle = std::thread::spawn(move || {
        let mut buf = Vec::with_capacity(1024);
        if let Some(ref mut r) = stderr_pipe {
            let _ = r.take(128 * 1024).read_to_end(&mut buf);
        }
        String::from_utf8_lossy(&buf).into_owned()
    });

    let deadline = monotonic_ms().saturating_add(timeout_ms.max(100));
    let mut timed_out = false;
    let status = loop {
        match child.try_wait() {
            Ok(Some(st)) => break Some(st),
            Ok(None) => {
                if monotonic_ms() >= deadline {
                    timed_out = true;
                    let _ = child.kill();
                    let _ = child.wait();
                    break None;
                }
                std::thread::sleep(Duration::from_millis(12));
            }
            Err(e) => return Err(format!("wait {program}: {e}")),
        }
    };

    let stdout = out_handle.join().unwrap_or_default();
    let stderr = err_handle.join().unwrap_or_default();
    if timed_out {
        return Err(format!("{program} timed out after {timeout_ms}ms"));
    }
    let code = status.and_then(|s| s.code()).unwrap_or(-1);
    Ok((code, stdout, stderr))
}

fn run_cmd_stdout(program: &str, args: &[&str]) -> Option<String> {
    let (code, stdout, _) = run_cmd_capture_timeout(program, args, 3000).ok()?;
    if code != 0 {
        return None;
    }
    let s = stdout.trim().to_string();
    if s.is_empty() {
        None
    } else {
        Some(s)
    }
}

/// True ONLY when running on a real OpenWrt router (`sysroot.is_none()` and not a temp test dir).
pub fn is_live_openwrt(tx_state_dir: &Path) -> bool {
    if !cfg!(target_os = "linux") {
        return false;
    }
    if !Path::new("/etc/openwrt_release").exists() {
        return false;
    }
    let s = tx_state_dir.to_string_lossy();
    !s.starts_with("/tmp/") && !s.contains("test")
}

/// Check real OpenWrt boot-autostart status by inspecting `/etc/rc.d/S*<name>` symlinks.
pub fn check_init_enabled(sysroot: Option<&Path>, name: &str) -> bool {
    let rc_dir = match sysroot {
        Some(r) => r.join("etc/rc.d"),
        None => std::path::PathBuf::from("/etc/rc.d"),
    };
    let Ok(entries) = fs::read_dir(&rc_dir) else {
        return false;
    };
    for ent in entries.flatten() {
        let fname = ent.file_name().to_string_lossy().to_string();
        if fname.starts_with('S') && fname.len() > 3 && &fname[3..] == name {
            return true;
        }
    }
    false
}

fn cached_string(
    cell: &'static OnceLock<Mutex<TtlCache<String>>>,
    ttl_ms: u64,
    fetcher: fn() -> Option<String>,
) -> Option<String> {
    let mtx = cell.get_or_init(|| Mutex::new(TtlCache::new()));
    let now = monotonic_ms();
    {
        let g = mtx.lock().unwrap();
        if g.value.is_some() && now.saturating_sub(g.fetched_ms) < ttl_ms {
            return g.value.clone();
        }
    }
    let fresh = fetcher();
    let mut g = mtx.lock().unwrap();
    let now2 = monotonic_ms();
    if fresh.is_some() {
        g.fetched_ms = now2;
        g.value = fresh.clone();
        return fresh;
    }
    // Never mark a failed fetch as fresh: serve stale cache only inside 3x TTL grace window.
    if g.value.is_some() && now2.saturating_sub(g.fetched_ms) < ttl_ms.saturating_mul(3) {
        return g.value.clone();
    }
    g.value = None;
    None
}

fn is_valid_json_obj(s: &str) -> bool {
    let t = s.trim();
    t.starts_with('{') && t.ends_with('}')
}

/// Tuned hardware collector cache TTLs (zero-fork in-process collectors with immediate write-path
/// invalidation so dual-core A53 routers keep low CPU even under concurrent SSE + REST).
pub const TTL_PON_HOME_MS: u64 = 4_000;
pub const TTL_NPU_STATUS_MS: u64 = 5_000;
pub const TTL_WIFI7_STATUS_MS: u64 = 15_000;
pub const TTL_LOWLAT_STATUS_MS: u64 = 10_000;
pub const TTL_SQM_STATUS_MS: u64 = 5_000;

static CACHE_PON_HOME: OnceLock<Mutex<TtlCache<String>>> = OnceLock::new();
static CACHE_NPU_STATUS: OnceLock<Mutex<TtlCache<String>>> = OnceLock::new();
static CACHE_WIFI7_STATUS: OnceLock<Mutex<TtlCache<String>>> = OnceLock::new();
static CACHE_MRU_STATUS: OnceLock<Mutex<TtlCache<String>>> = OnceLock::new();
static CACHE_LOWLAT_STATUS: OnceLock<Mutex<TtlCache<String>>> = OnceLock::new();
static CACHE_SQM_STATUS: OnceLock<Mutex<TtlCache<String>>> = OnceLock::new();

fn clear_string_cache(cell: &OnceLock<Mutex<TtlCache<String>>>) {
    if let Some(mtx) = cell.get() {
        let mut g = mtx.lock().unwrap_or_else(|e| e.into_inner());
        g.fetched_ms = 0;
        g.value = None;
    }
}

/// Immediately invalidate cached live hardware snapshots whose backing UCI package changed.
pub fn invalidate_live_caches_for_pkg(pkg: &str) {
    match pkg {
        "sqm-npu" | "zte_sqm" | "zte_lowlat" => {
            clear_string_cache(&CACHE_SQM_STATUS);
            clear_string_cache(&CACHE_LOWLAT_STATUS);
            clear_string_cache(&CACHE_NPU_STATUS);
        }
        "wireless" | "zte_mesh" | "zte_roam" => {
            clear_string_cache(&CACHE_WIFI7_STATUS);
            clear_string_cache(&CACHE_MRU_STATUS);
            clear_string_cache(&CACHE_NPU_STATUS);
            clear_string_cache(&CACHE_PON_HOME);
        }
        "pon" | "zte_pon" | "network" => {
            clear_string_cache(&CACHE_PON_HOME);
            clear_string_cache(&CACHE_NPU_STATUS);
        }
        _ => {}
    }
}

/// Immediately invalidate all live hardware string caches (e.g. after explicit state mutations).
pub fn invalidate_all_live_caches() {
    clear_string_cache(&CACHE_PON_HOME);
    clear_string_cache(&CACHE_NPU_STATUS);
    clear_string_cache(&CACHE_WIFI7_STATUS);
    clear_string_cache(&CACHE_MRU_STATUS);
    clear_string_cache(&CACHE_LOWLAT_STATUS);
    clear_string_cache(&CACHE_SQM_STATUS);
}

// ============================================================================
// Zero-Fork In-Process `zte.pon home` Equivalent Telemetry Builder
// ============================================================================

struct CachedShm {
    reader: Option<zte_pon_core::pon_shm::ShmReader>,
    ino: u64,
}

fn read_pon_shm_and_touch(now_ms: u64) -> Option<zte_pon_shm> {
    use std::os::unix::fs::MetadataExt;
    static SHM: OnceLock<Mutex<CachedShm>> = OnceLock::new();
    let mtx = SHM.get_or_init(|| {
        Mutex::new(CachedShm {
            reader: None,
            ino: 0,
        })
    });
    let meta_ino = fs::metadata(ZTE_PON_SHM_PATH).ok().map(|m| m.ino())?;
    let mut g = mtx.lock().unwrap_or_else(|e| e.into_inner());
    if g.reader.is_none() || g.ino != meta_ino {
        g.reader = zte_pon_core::pon_shm::ShmReader::open(ZTE_PON_SHM_PATH, true).ok();
        g.ino = meta_ino;
    }
    let reader = g.reader.as_ref()?;
    let snap = reader.read_snapshot()?;
    if snap.mono_ms != 0 && now_ms.saturating_sub(snap.mono_ms) <= 60_000 {
        // Keep `zte-pond` in 2s live sampling cadence ONLY while a viewer/API is actively fetching.
        reader.touch_viewer_ms(now_ms);
        Some(snap)
    } else {
        None
    }
}

fn read_line_trimmed(path: &str) -> Option<String> {
    let raw = fs::read_to_string(path).ok()?;
    let line = raw.lines().next()?.trim();
    if line.is_empty() {
        None
    } else {
        Some(line.to_string())
    }
}

fn read_u64_file(path: &str, def: u64) -> u64 {
    read_line_trimmed(path)
        .and_then(|s| s.parse::<u64>().ok())
        .unwrap_or(def)
}

fn read_i32_file(path: &str, def: i32) -> i32 {
    read_line_trimmed(path)
        .and_then(|s| s.parse::<i32>().ok())
        .unwrap_or(def)
}

fn pct_u64(num: u64, den: u64) -> u32 {
    if den == 0 {
        return 0;
    }
    ((num.saturating_mul(100).saturating_add(den / 2)) / den).min(100) as u32
}

fn read_device_compat_and_model() -> (String, String) {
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

fn read_os_desc() -> String {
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
fn read_overlay_kb() -> (u64, u64) {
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
fn read_overlay_kb() -> (u64, u64) {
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
struct CpuPct {
    cpu0_pct: u32,
    cpu1_pct: u32,
    total_pct: u32,
    sirq_pct: u32,
    irq_pct: u32,
    usr_pct: u32,
    sys_pct: u32,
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

fn sample_cpu_pct(now_ms: u64) -> CpuPct {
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

/// Extract a balanced raw RFC-8259 JSON value for `"key": <val>` inside an object string.
fn extract_json_value_raw<'a>(json: &'a str, key: &str) -> Option<&'a str> {
    let needle = format!("\"{key}\"");
    let bytes = json.as_bytes();
    let mut i = 0usize;
    let mut depth = 0usize;
    let mut in_str = false;
    let mut esc = false;

    while i < bytes.len() {
        let b = bytes[i];
        if in_str {
            if esc {
                esc = false;
            } else if b == b'\\' {
                esc = true;
            } else if b == b'"' {
                in_str = false;
            }
            i += 1;
            continue;
        }
        match b {
            b'{' => {
                depth += 1;
                i += 1;
            }
            b'}' => {
                depth = depth.saturating_sub(1);
                i += 1;
            }
            b'"' if depth == 1 => {
                if json[i..].starts_with(&needle) {
                    let after_key = i + needle.len();
                    let mut j = after_key;
                    while j < bytes.len() && bytes[j].is_ascii_whitespace() {
                        j += 1;
                    }
                    if j < bytes.len() && bytes[j] == b':' {
                        j += 1;
                        while j < bytes.len() && bytes[j].is_ascii_whitespace() {
                            j += 1;
                        }
                        return slice_balanced_json_value(json, j);
                    }
                }
                in_str = true;
                i += 1;
            }
            b'"' => {
                in_str = true;
                i += 1;
            }
            _ => i += 1,
        }
    }
    None
}

fn slice_balanced_json_value(json: &str, start: usize) -> Option<&str> {
    let bytes = json.as_bytes();
    if start >= bytes.len() {
        return None;
    }
    match bytes[start] {
        b'"' => {
            let mut i = start + 1;
            let mut esc = false;
            while i < bytes.len() {
                if esc {
                    esc = false;
                } else if bytes[i] == b'\\' {
                    esc = true;
                } else if bytes[i] == b'"' {
                    return Some(&json[start..=i]);
                }
                i += 1;
            }
            None
        }
        b'{' | b'[' => {
            let mut i = start;
            let mut d = 0usize;
            let mut in_str = false;
            let mut esc = false;
            while i < bytes.len() {
                let b = bytes[i];
                if in_str {
                    if esc {
                        esc = false;
                    } else if b == b'\\' {
                        esc = true;
                    } else if b == b'"' {
                        in_str = false;
                    }
                } else {
                    match b {
                        b'"' => in_str = true,
                        b'{' | b'[' => d += 1,
                        b'}' | b']' => {
                            d = d.saturating_sub(1);
                            if d == 0 {
                                return Some(&json[start..=i]);
                            }
                        }
                        _ => {}
                    }
                }
                i += 1;
            }
            None
        }
        _ => {
            let mut i = start;
            while i < bytes.len()
                && !matches!(bytes[i], b',' | b'}' | b']' | b' ' | b'\n' | b'\r' | b'\t')
            {
                i += 1;
            }
            (i > start).then_some(&json[start..i])
        }
    }
}

fn parse_zram_mm_stat(line: &str) -> Option<(u64, u64, u64, u64, u64)> {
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

fn read_memory_info(snap: Option<&zte_pon_shm>) -> (u32, u32, u32, u32, u32, u32, u32, u32, u32, u32) {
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

fn wifi_name_is_mld(ifname: &str) -> bool {
    let b = ifname.as_bytes();
    for tag in [b"mld", b"mlo"] {
        for i in 0..b.len().saturating_sub(tag.len()) {
            let prev_ok = i == 0 || !b[i - 1].is_ascii_alphanumeric();
            if prev_ok && &b[i..i + tag.len()] == tag && b[i + tag.len()].is_ascii_digit() {
                return true;
            }
        }
    }
    false
}

fn wifi_ifname_bands(ifname: &str) -> u8 {
    if wifi_name_is_mld(ifname) {
        return 0x03;
    }
    if let Some(rest) = ifname.strip_prefix("phy") {
        let after_num = rest.trim_start_matches(|c: char| c.is_ascii_digit());
        if let Some(after_dot) = after_num.strip_prefix('.') {
            if let Some((band_s, _)) = after_dot.split_once('-') {
                return match band_s {
                    "0" => 0x01,
                    "1" => 0x02,
                    _ => 0,
                };
            }
        }
    }
    0
}

fn netdev_is_wireless(ifname: &str) -> bool {
    if ifname.is_empty() {
        return false;
    }
    let base = Path::new("/sys/class/net").join(ifname);
    if base.join("phy80211").exists() || base.join("wireless").exists() {
        return true;
    }
    if wifi_name_is_mld(ifname)
        || ifname.starts_with("wlan")
        || ifname.starts_with("wl")
        || ifname.starts_with("phy")
        || ifname.starts_with("rax")
        || ifname.starts_with("ra")
        || ifname.starts_with("ath")
    {
        return true;
    }
    if let Ok(uev) = fs::read_to_string(base.join("uevent")) {
        if uev.lines().any(|l| l.trim() == "DEVTYPE=wlan") {
            return true;
        }
    }
    false
}

fn netdev_is_up(ifname: &str, require_running: bool) -> bool {
    if let Some(op) = read_line_trimmed(&format!("/sys/class/net/{ifname}/operstate")) {
        if op == "up" {
            return true;
        }
        if matches!(op.as_str(), "down" | "lowerlayerdown" | "notpresent") {
            return false;
        }
    }
    if read_i32_file(&format!("/sys/class/net/{ifname}/carrier"), -1) == 1 {
        return true;
    }
    if let Some(fl_s) = read_line_trimmed(&format!("/sys/class/net/{ifname}/flags")) {
        let fl = u64::from_str_radix(fl_s.trim_start_matches("0x"), 16).unwrap_or(0);
        let mask = if require_running { 0x41 } else { 0x01 };
        return (fl & mask) == mask;
    }
    false
}

fn read_autorate_rtt() -> Option<f64> {
    use std::os::unix::fs::MetadataExt;
    let p = "/var/run/sqm-npu-autorate.state";
    let meta = fs::metadata(p).ok()?;
    let now_wall = realtime_sec();
    let mtime = meta.mtime().max(0) as u64;
    if now_wall > mtime.saturating_add(30) || mtime > now_wall.saturating_add(5) {
        return None;
    }
    let text = fs::read_to_string(p).ok()?;
    let mut running = true;
    let mut rtt = None;
    for tok in text.split_ascii_whitespace() {
        if let Some((k, v)) = tok.split_once('=') {
            if k == "running" {
                running = v != "0";
            } else if k == "rtt_ms" {
                if let Ok(ms) = v.parse::<f64>() {
                    if ms > 0.0 && ms < 60_000.0 {
                        rtt = Some(((ms * 10.0 + 0.5) as u64) as f64 / 10.0);
                    }
                }
            }
        }
    }
    if running {
        rtt
    } else {
        None
    }
}

#[derive(Clone, Debug, Default)]
struct WanCand {
    name: String,
    rx_bytes: u64,
    tx_bytes: u64,
    route_metric: u32,
    dial_idx: u32,
    kind: u8,
    legacy_rank: u8,
    up: bool,
    has_default: bool,
}

fn wan_cand_better(a: &WanCand, b: &WanCand) -> bool {
    if a.kind == 0 && b.kind == 0 {
        return a.legacy_rank > b.legacy_rank;
    }
    if a.kind != 0 && b.kind != 0 {
        if a.up != b.up {
            return a.up;
        }
        if a.has_default != b.has_default {
            return a.has_default;
        }
        if a.has_default && a.route_metric != b.route_metric {
            return a.route_metric < b.route_metric;
        }
        if a.kind != b.kind {
            return a.kind > b.kind;
        }
        if a.dial_idx != b.dial_idx {
            return a.dial_idx < b.dial_idx;
        }
    }
    a.name < b.name
}

#[derive(Default)]
struct HomeWanRateState {
    ifname: String,
    hist: VecDeque<(u64, u64, u64)>, // (ts_ms, rx_bytes, tx_bytes)
    w_rx: VecDeque<u64>,
    w_tx: VecDeque<u64>,
    w_last_ms: u64,
    rx_bps: u64,
    tx_bps: u64,
}

impl HomeWanRateState {
    fn reset(&mut self, ifname: &str, rx: u64, tx: u64, now_ms: u64, seed_rx: u64, seed_tx: u64) {
        self.ifname = ifname.to_string();
        self.hist.clear();
        self.hist.push_back((now_ms, rx, tx));
        self.w_rx.clear();
        self.w_tx.clear();
        self.w_last_ms = 0;
        self.rx_bps = seed_rx;
        self.tx_bps = seed_tx;
    }

    fn sample(
        &mut self,
        ifname: &str,
        rx: u64,
        tx: u64,
        now_ms: u64,
        seed_rx: u64,
        seed_tx: u64,
    ) -> (u64, u64) {
        const WIN_MS: u64 = 6_000;
        const MIN_DT_MS: u64 = 1_000;
        const MED_STEP_MS: u64 = 1_500;
        const STALE_MS: u64 = 30_000;
        const PRUNE_MS: u64 = 20_000;

        if self.hist.is_empty() || self.ifname != ifname {
            self.reset(ifname, rx, tx, now_ms, seed_rx, seed_tx);
            return (self.rx_bps, self.tx_bps);
        }
        let &(last_ts, last_rx, last_tx) = self.hist.back().unwrap();
        if now_ms < last_ts
            || now_ms.saturating_sub(last_ts) > STALE_MS
            || rx < last_rx
            || tx < last_tx
        {
            self.reset(ifname, rx, tx, now_ms, 0, 0);
            return (0, 0);
        }
        if now_ms.saturating_sub(last_ts) < MIN_DT_MS {
            return (self.rx_bps, self.tx_bps);
        }
        if self.hist.len() >= 16 {
            self.hist.pop_front();
        }
        self.hist.push_back((now_ms, rx, tx));
        while self.hist.len() > 2
            && now_ms.saturating_sub(self.hist[1].0) >= WIN_MS
            && now_ms.saturating_sub(self.hist[0].0) > PRUNE_MS
        {
            self.hist.pop_front();
        }

        let to_bps = |bytes: u64, dt_ms: u64| -> u64 {
            if dt_ms == 0 || bytes == 0 {
                0
            } else {
                ((bytes as u128 * 8000 + (dt_ms / 2) as u128) / dt_ms as u128) as u64
            }
        };
        let target = now_ms.saturating_sub(WIN_MS);
        let (full_win, w_rx, w_tx) = if self.hist[0].0 >= target {
            let dt = now_ms.saturating_sub(self.hist[0].0);
            (
                false,
                to_bps(rx.saturating_sub(self.hist[0].1), dt),
                to_bps(tx.saturating_sub(self.hist[0].2), dt),
            )
        } else {
            let mut wr = 0u64;
            let mut wt = 0u64;
            for j in (1..self.hist.len()).rev() {
                let s0 = self.hist[j - 1];
                let s1 = self.hist[j];
                if s0.0 <= target {
                    let span = s1.0.saturating_sub(s0.0).max(1);
                    let off = target.saturating_sub(s0.0);
                    let interp = |v0: u64, v1: u64| -> u64 {
                        if v1 <= v0 || off == 0 {
                            v0
                        } else if off >= span {
                            v1
                        } else {
                            v0 + (((v1 - v0) as u128 * off as u128 + (span / 2) as u128)
                                / span as u128) as u64
                        }
                    };
                    let rx_a = interp(s0.1, s1.1);
                    let tx_a = interp(s0.2, s1.2);
                    wr = to_bps(rx.saturating_sub(rx_a), WIN_MS);
                    wt = to_bps(tx.saturating_sub(tx_a), WIN_MS);
                    break;
                }
            }
            (true, wr, wt)
        };

        if self.w_rx.is_empty() || now_ms.saturating_sub(self.w_last_ms) >= MED_STEP_MS {
            if self.w_rx.len() >= 3 {
                self.w_rx.pop_front();
                self.w_tx.pop_front();
            }
            self.w_rx.push_back(w_rx);
            self.w_tx.push_back(w_tx);
            self.w_last_ms = now_ms;
        } else {
            if let Some(last) = self.w_rx.back_mut() {
                *last = w_rx;
            }
            if let Some(last) = self.w_tx.back_mut() {
                *last = w_tx;
            }
        }
        let med = |q: &VecDeque<u64>, cur: u64| -> u64 {
            if full_win && cur == 0 {
                return 0;
            }
            match q.len() {
                0 => 0,
                1 => q[0],
                2 => q[0] / 2 + q[1] / 2,
                _ => {
                    let mut v = [q[0], q[1], q[2]];
                    v.sort_unstable();
                    v[1]
                }
            }
        };
        self.rx_bps = med(&self.w_rx, w_rx);
        self.tx_bps = med(&self.w_tx, w_tx);
        (self.rx_bps, self.tx_bps)
    }
}

fn read_home_wan(snap: Option<&zte_pon_shm>, now_ms: u64) -> (String, bool, bool, u64, u64, u64, u64, Option<f64>) {
    let mut cands: Vec<WanCand> = Vec::new();
    let mut has_logical = false;

    if let Ok(dev_text) = fs::read_to_string("/proc/net/dev") {
        for line in dev_text.lines() {
            let Some((left, right)) = line.split_once(':') else {
                continue;
            };
            let name = left.trim();
            if name.is_empty() || cands.len() >= 24 {
                continue;
            }
            let (kind, dial_idx) = if name == "pppoe-wan" {
                (1u8, 0u32)
            } else if let Some(d) = name.strip_prefix("pppoe-mdial") {
                match d.parse::<u32>() {
                    Ok(idx) => (3u8, idx),
                    Err(_) => continue,
                }
            } else if let Some(d) = name.strip_prefix("mdial") {
                match d.parse::<u32>() {
                    Ok(idx) => (2u8, idx),
                    Err(_) => continue,
                }
            } else if name.starts_with("pon.") || name == "pon" || name == "eth0" {
                (0u8, 0u32)
            } else {
                continue;
            };

            let nums: Vec<u64> = right
                .split_ascii_whitespace()
                .filter_map(|t| t.parse::<u64>().ok())
                .collect();
            if nums.len() < 9 {
                continue;
            }
            let up = netdev_is_up(name, true);
            let legacy_rank = if kind == 0 {
                if name.starts_with("pon.") {
                    if up { 6 } else { 2 }
                } else if name == "pon" {
                    if up { 5 } else { 1 }
                } else if up {
                    4
                } else {
                    0
                }
            } else {
                has_logical = true;
                0
            };
            cands.push(WanCand {
                name: name.to_string(),
                rx_bytes: nums[0],
                tx_bytes: nums[8],
                route_metric: u32::MAX,
                dial_idx,
                kind,
                legacy_rank,
                up,
                has_default: false,
            });
        }
    }

    if !cands.is_empty() {
        if let Ok(rt_text) = fs::read_to_string("/proc/net/route") {
            for line in rt_text.lines().skip(1) {
                let toks: Vec<&str> = line.split_ascii_whitespace().collect();
                if toks.len() < 8 {
                    continue;
                }
                let dest = u64::from_str_radix(toks[1], 16).unwrap_or(1);
                let flags = u64::from_str_radix(toks[3], 16).unwrap_or(0);
                let metric = toks[6].parse::<u32>().unwrap_or(u32::MAX);
                let mask = u64::from_str_radix(toks[7], 16).unwrap_or(1);
                if dest != 0 || mask != 0 || (flags & 0x1) == 0 {
                    continue;
                }
                if let Some(c) = cands.iter_mut().find(|c| c.name == toks[0]) {
                    if !c.has_default || metric < c.route_metric {
                        c.has_default = true;
                        c.route_metric = metric;
                    }
                }
            }
        }
    }

    let mut best: Option<&WanCand> = None;
    for c in &cands {
        if has_logical && c.kind == 0 {
            continue;
        }
        if best.map_or(true, |b| wan_cand_better(c, b)) {
            best = Some(c);
        }
    }

    let Some(b) = best else {
        return (String::new(), false, false, 0, 0, 0, 0, read_autorate_rtt());
    };
    let (seed_rx, seed_tx) = snap
        .filter(|s| s.ports[0].present != 0 && cstr_from_buf(&s.ports[0].name) == b.name)
        .map(|s| (s.ports[0].rx_bps, s.ports[0].tx_bps))
        .unwrap_or((0, 0));

    static RATE: OnceLock<Mutex<HomeWanRateState>> = OnceLock::new();
    let (rx_bps, tx_bps) = RATE
        .get_or_init(|| Mutex::new(HomeWanRateState::default()))
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .sample(&b.name, b.rx_bytes, b.tx_bytes, now_ms, seed_rx, seed_tx);

    (
        b.name.clone(),
        b.up,
        b.has_default,
        b.rx_bytes,
        b.tx_bytes,
        rx_bps,
        tx_bps,
        read_autorate_rtt(),
    )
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

fn read_usb_mount() -> (bool, String, String) {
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

fn parse_mac_hex(s: &str) -> Option<[u8; 6]> {
    let s = s.trim();
    if s.len() < 17 {
        return None;
    }
    let head = &s[..17];
    let mut out = [0u8; 6];
    for (idx, part) in head.split(':').enumerate() {
        if idx >= 6 || part.len() != 2 {
            return None;
        }
        out[idx] = u8::from_str_radix(part, 16).ok()?;
    }
    if out == [0; 6] || out == [0xff; 6] {
        return None;
    }
    Some(out)
}

fn collect_home_wifi_macs() -> Vec<[u8; 6]> {
    let mut macs: Vec<[u8; 6]> = Vec::new();
    let mut add_mac = |m: [u8; 6]| {
        if m != [0; 6] && m != [0xff; 6] && macs.len() < 128 && !macs.contains(&m) {
            macs.push(m);
        }
    };

    // 1. Bridge FDB binary records (/sys/class/net/br-lan/brforward, 16-byte Linux __fdb_entry)
    let mut wifi_ports: Vec<u16> = Vec::new();
    if let Ok(rd) = fs::read_dir("/sys/class/net/br-lan/brif") {
        for ent in rd.flatten() {
            let name = ent.file_name().to_string_lossy().to_string();
            if name.starts_with('.') || !netdev_is_wireless(&name) {
                continue;
            }
            if let Some(pno_s) =
                read_line_trimmed(&format!("/sys/class/net/br-lan/brif/{name}/port_no"))
            {
                let pno = u32::from_str_radix(pno_s.trim_start_matches("0x"), 16)
                    .or_else(|_| pno_s.parse::<u32>())
                    .unwrap_or(0);
                if pno > 0 && pno <= 0xffff {
                    wifi_ports.push(pno as u16);
                }
            }
        }
    }
    if !wifi_ports.is_empty() {
        if let Ok(raw) = fs::read("/sys/class/net/br-lan/brforward") {
            for chunk in raw.chunks_exact(16).take(512) {
                if chunk[7] != 0 {
                    // is_local
                    continue;
                }
                let pno = ((chunk[12] as u16) << 8) | (chunk[6] as u16);
                if wifi_ports.contains(&pno) {
                    let mut m = [0u8; 6];
                    m.copy_from_slice(&chunk[0..6]);
                    add_mac(m);
                }
            }
        }
    }

    // 2. mac80211 / MT7996 WOE debugfs stations
    if let Ok(phys) = fs::read_dir("/sys/kernel/debug/ieee80211") {
        for phy in phys.flatten().take(8) {
            let pname = phy.file_name().to_string_lossy().to_string();
            if !pname.starts_with("phy") {
                continue;
            }
            if let Ok(woe) = fs::read_to_string(phy.path().join("mt76/woe_tx")) {
                for line in woe.lines() {
                    if let Some(m) = parse_mac_hex(line.trim_start()) {
                        add_mac(m);
                    }
                }
            }
            if let Ok(nd_rd) = fs::read_dir(phy.path()) {
                for nd in nd_rd.flatten() {
                    let nd_name = nd.file_name().to_string_lossy().to_string();
                    if !nd_name.starts_with("netdev:") {
                        continue;
                    }
                    if let Ok(st_rd) = fs::read_dir(nd.path().join("stations")) {
                        for st in st_rd.flatten() {
                            if let Some(m) = parse_mac_hex(&st.file_name().to_string_lossy()) {
                                add_mac(m);
                            }
                        }
                    }
                }
            }
        }
    }
    macs
}

fn build_pon_home_json_in_process() -> Option<String> {
    let t0_ns = monotonic_ns();
    let now_ms = monotonic_ms();
    let snap = read_pon_shm_and_touch(now_ms);
    let has_shm = snap.is_some();

    let mut w = JsonWriter::with_capacity(4096);
    w.begin_obj();
    w.kv_bool("ok", true);
    w.kv_u64("ts_ms", now_ms);

    // 1. Device identity & storage
    let (compat, model) = read_device_compat_and_model();
    let os_desc = read_os_desc();
    let kernel = read_line_trimmed("/proc/sys/kernel/osrelease").unwrap_or_default();
    let uptime_sec = read_line_trimmed("/proc/uptime")
        .and_then(|s| s.split('.').next()?.parse::<u64>().ok())
        .unwrap_or_else(|| snap.map_or(0, |s| s.sys_uptime_sec as u64));
    let (ovl_free_kb, ovl_total_kb) = read_overlay_kb();

    w.key_obj("device");
    w.kv_str("compatible", &compat);
    w.kv_str("model", &model);
    w.kv_str("os", &os_desc);
    w.kv_str("kernel", &kernel);
    w.kv_u64("uptime_sec", uptime_sec);
    w.kv_u64("overlay_free_kb", ovl_free_kb);
    w.kv_u64("overlay_total_kb", ovl_total_kb);
    w.end_obj();

    // 2. CPU
    let cpu0_khz = read_u64_file("/sys/devices/system/cpu/cpu0/cpufreq/scaling_cur_freq", 0);
    let cpu0_khz = if cpu0_khz != 0 {
        cpu0_khz
    } else {
        let p0 = read_u64_file("/sys/devices/system/cpu/cpufreq/policy0/scaling_cur_freq", 0);
        if p0 != 0 {
            p0
        } else {
            snap.map_or(0, |s| s.sys_cpu_cur_khz as u64)
        }
    };
    let cpu1_khz = {
        let c1 = read_u64_file("/sys/devices/system/cpu/cpu1/cpufreq/scaling_cur_freq", 0);
        if c1 != 0 { c1 } else { cpu0_khz }
    };
    let min_khz = {
        let m0 = read_u64_file("/sys/devices/system/cpu/cpu0/cpufreq/scaling_min_freq", 0);
        if m0 != 0 {
            m0
        } else {
            read_u64_file("/sys/devices/system/cpu/cpufreq/policy0/scaling_min_freq", 0)
        }
    };
    let max_khz = {
        let m0 = read_u64_file("/sys/devices/system/cpu/cpu0/cpufreq/scaling_max_freq", 0);
        if m0 != 0 {
            m0
        } else {
            let p0 = read_u64_file("/sys/devices/system/cpu/cpufreq/policy0/scaling_max_freq", 0);
            if p0 != 0 {
                p0
            } else {
                snap.map_or(0, |s| s.sys_cpu_max_khz as u64)
            }
        }
    };
    let gov = read_line_trimmed("/sys/devices/system/cpu/cpu0/cpufreq/scaling_governor")
        .or_else(|| read_line_trimmed("/sys/devices/system/cpu/cpufreq/policy0/scaling_governor"))
        .unwrap_or_else(|| snap.map_or_else(String::new, |s| cstr_from_buf(&s.sys_cpu_gov).to_string()));
    let pct = sample_cpu_pct(now_ms);
    let (load1, load5, load15) = read_line_trimmed("/proc/loadavg")
        .and_then(|l| {
            let mut it = l.split_ascii_whitespace();
            Some((
                it.next()?.to_string(),
                it.next()?.to_string(),
                it.next()?.to_string(),
            ))
        })
        .unwrap_or_else(|| {
            let l1 = snap
                .map(|s| cstr_from_buf(&s.sys_load1).to_string())
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| "0.00".to_string());
            (l1, "0.00".to_string(), "0.00".to_string())
        });

    w.key_obj("cpu");
    w.kv_u64("cpu0_khz", cpu0_khz);
    w.kv_u64("cpu1_khz", cpu1_khz);
    w.kv_u64("min_khz", min_khz);
    w.kv_u64("max_khz", max_khz);
    w.kv_str("governor", &gov);
    w.kv_u64("cpu0_pct", pct.cpu0_pct as u64);
    w.kv_u64("cpu1_pct", pct.cpu1_pct as u64);
    w.kv_u64("total_pct", pct.total_pct as u64);
    w.kv_u64("sirq_pct", pct.sirq_pct as u64);
    w.kv_u64("irq_pct", pct.irq_pct as u64);
    w.kv_u64("usr_pct", pct.usr_pct as u64);
    w.kv_u64("sys_pct", pct.sys_pct as u64);
    w.kv_str("load1", &load1);
    w.kv_str("load5", &load5);
    w.kv_str("load15", &load15);
    w.end_obj();

    // 3. Memory & zRAM
    let (mtot, mavail, mused, mfree, mbuf, mcache, mslab, mpct, ztot, zused) =
        read_memory_info(snap.as_ref());
    w.key_obj("memory");
    w.kv_u64("total_kb", mtot as u64);
    w.kv_u64("avail_kb", mavail as u64);
    w.kv_u64("used_kb", mused as u64);
    w.kv_u64("free_kb", mfree as u64);
    w.kv_u64("buffers_kb", mbuf as u64);
    w.kv_u64("cached_kb", mcache as u64);
    w.kv_u64("slab_kb", mslab as u64);
    w.kv_u64("used_pct", mpct as u64);
    w.kv_u64("zram_total_kb", ztot as u64);
    w.kv_u64("zram_used_kb", zused as u64);
    if let Some((orig, comp, phys, peak, saved)) =
        read_line_trimmed("/sys/block/zram0/mm_stat").and_then(|l| parse_zram_mm_stat(&l))
    {
        w.kv_u64("zram_original_bytes", orig);
        w.kv_u64("zram_compressed_bytes", comp);
        w.kv_u64("zram_physical_bytes", phys);
        w.kv_u64("zram_peak_bytes", peak);
        w.kv_u64("zram_saved_bytes", saved);
    } else {
        w.kv_null("zram_original_bytes");
        w.kv_null("zram_compressed_bytes");
        w.kv_null("zram_physical_bytes");
        w.kv_null("zram_peak_bytes");
        w.kv_null("zram_saved_bytes");
    }
    w.end_obj();

    // 4. Thermal
    w.key_obj("thermal");
    if let Some(s) = snap.as_ref().filter(|s| s.sys_temp_cpu_x10 > -1000) {
        w.kv_f64("soc_c", s.sys_temp_cpu_x10 as f64 / 10.0, 1);
    } else {
        let mdeg = read_i32_file("/sys/class/thermal/thermal_zone0/temp", -999_999);
        if mdeg > -100_000 && mdeg < 200_000 {
            let tenths = if mdeg >= 0 {
                (mdeg + 50) / 100
            } else {
                (mdeg - 50) / 100
            };
            w.kv_f64("soc_c", tenths as f64 / 10.0, 1);
        } else {
            w.kv_null("soc_c");
        }
    }
    if let Some(s) = snap.as_ref().filter(|s| s.sys_temp_wifi5_x10 > -1000) {
        w.kv_f64("wifi5_c", s.sys_temp_wifi5_x10 as f64 / 10.0, 1);
    } else {
        w.kv_null("wifi5_c");
    }
    if let Some(s) = snap.as_ref().filter(|s| s.sys_temp_wifi24_x10 > -1000) {
        w.kv_f64("wifi24_c", s.sys_temp_wifi24_x10 as f64 / 10.0, 1);
    } else {
        w.kv_null("wifi24_c");
    }
    if let Some(s) = snap.as_ref().filter(|s| s.opt_valid_ddm != 0) {
        w.kv_f64("optical_c", s.opt_temp_x100 as f64 / 100.0, 2);
    } else {
        w.kv_null("optical_c");
    }
    w.end_obj();

    // 5. PON
    w.key_obj("pon");
    if let Some(s) = snap.as_ref() {
        w.kv_bool("present", s.drv_present != 0);
        w.kv_str("mode", cstr_from_buf(&s.mode_str));
        w.kv_str("state", cstr_from_buf(&s.onu_state_str));
        w.kv_u64("state_num", s.onu_state_num as u64);
        if s.opt_valid_ddm != 0 {
            w.kv_f64("rx_dbm", s.opt_rx_dbm_x100 as f64 / 100.0, 2);
            w.kv_f64("tx_dbm", s.opt_tx_dbm_x100 as f64 / 100.0, 2);
            w.kv_f64("bias_ma", s.opt_bias_ua10 as f64 / 100.0, 2);
        } else {
            w.kv_null("rx_dbm");
            w.kv_null("tx_dbm");
            w.kv_null("bias_ma");
        }
        w.kv_str("olt_vendor", cstr_from_buf(&s.olt_vendor_id));
        w.kv_str("vendor", cstr_from_buf(&s.fac_vendor_id));
        w.kv_str("onu_id", cstr_from_buf(&s.onu_id_str));
        w.kv_u64("eqd", s.eqd as u64);
        w.kv_bool("service_ready", s.service_ready != 0);
        if s.loid_auth_status != 0xff {
            w.kv_u64("loid_auth_status", s.loid_auth_status as u64);
        } else if s.pond_auth_status >= 0 {
            w.kv_u64("loid_auth_status", s.pond_auth_status as u64);
        } else {
            w.kv_null("loid_auth_status");
        }
    } else {
        w.kv_bool("present", false);
        w.kv_str("mode", "");
        w.kv_str("state", "");
        w.kv_u64("state_num", 0);
        w.kv_null("rx_dbm");
        w.kv_null("tx_dbm");
        w.kv_null("bias_ma");
        w.kv_str("olt_vendor", "");
        w.kv_str("vendor", "");
        w.kv_str("onu_id", "");
        w.kv_u64("eqd", 0);
        w.kv_bool("service_ready", false);
        w.kv_null("loid_auth_status");
    }
    w.end_obj();

    // 6. Cached home stats (/var/run/zte-home-stats.json), apps, and update_summary
    let stats_json = if has_shm {
        fs::read_to_string("/var/run/zte-home-stats.json")
            .ok()
            .filter(|raw| {
                raw.len() <= 16_384
                    && extract_json_value_raw(raw, "schema") == Some("1")
                    && extract_json_value_raw(raw, "sample_mono_ms")
                        .and_then(|v| v.parse::<u64>().ok())
                        .is_some_and(|ts| ts > 0 && now_ms.saturating_sub(ts) <= 15_000)
            })
    } else {
        None
    };

    let stats_rtt_ms = stats_json
        .as_deref()
        .and_then(|s| extract_json_value_raw(s, "rtt_ms"))
        .and_then(|v| v.parse::<f64>().ok())
        .filter(|&v| v > 0.0 && v < 60_000.0)
        .map(|v| ((v * 10.0 + 0.5) as u64) as f64 / 10.0);

    if let Some(apps_raw) = stats_json
        .as_deref()
        .and_then(|s| extract_json_value_raw(s, "apps"))
        .filter(|a| is_valid_json_obj(a))
    {
        w.kv_raw("apps", apps_raw);
    } else {
        w.kv_null("apps");
    }

    // update_summary
    {
        let boot_id = read_line_trimmed("/proc/sys/kernel/random/boot_id").unwrap_or_default();
        let cur_ver = read_line_trimmed("/rom/etc/zwrt_version").unwrap_or_default();
        let build_id = read_line_trimmed("/rom/etc/zwrt_build").unwrap_or_default();
        let ota_state = fs::read_to_string("/var/run/zte-ota/state.json")
            .ok()
            .filter(|s| s.len() <= 16_384 && is_valid_json_obj(s));
        let ota_check = fs::read_to_string("/var/run/zte-ota/check.json")
            .ok()
            .filter(|s| s.len() <= 16_384 && is_valid_json_obj(s));

        w.key_obj("update_summary");
        w.kv_bool(
            "available",
            !boot_id.is_empty() && !cur_ver.is_empty() && !build_id.is_empty(),
        );
        w.kv_str("boot_id", &boot_id);
        w.kv_str("current_version", &cur_ver);
        w.kv_str("build_id", &build_id);
        if let Some(ref st) = ota_state {
            for k in ["phase", "transaction_id"] {
                if let Some(v) = extract_json_value_raw(st, k) {
                    w.kv_raw(k, v);
                }
            }
        }
        if let Some(ref ck) = ota_check {
            for k in ["latest_version", "update_available"] {
                if let Some(v) = extract_json_value_raw(ck, k) {
                    w.kv_raw(k, v);
                }
            }
        }
        w.key_obj("state");
        if let Some(ref st) = ota_state {
            for k in [
                "phase",
                "transaction_id",
                "version",
                "bytes_done",
                "bytes_total",
                "percent",
                "speed_bps",
                "eta_sec",
                "keep_config",
                "ready_to_flash",
                "sysupgrade_tested",
                "error",
                "message",
                "updated_at",
            ] {
                if let Some(v) = extract_json_value_raw(st, k) {
                    w.kv_raw(k, v);
                }
            }
        }
        w.end_obj();
        w.key_obj("check");
        if let Some(ref ck) = ota_check {
            for k in [
                "checked_at",
                "channel",
                "current_version",
                "latest_version",
                "update_available",
                "notes",
                "min_version",
                "filename",
                "size",
                "sha256",
                "board_supported",
                "compat_matched",
                "min_version_ok",
                "error",
                "ram_guard",
            ] {
                if let Some(v) = extract_json_value_raw(ck, k) {
                    w.kv_raw(k, v);
                }
            }
        }
        w.end_obj();
        w.end_obj();
    }

    // 7. NPU
    w.key_obj("npu");
    w.kv_bool("offload_enabled", snap.is_some_and(|s| s.npu_flow_offload != 0));
    w.kv_bool(
        "hw_offload_enabled",
        snap.is_some_and(|s| s.npu_flow_offload_hw != 0),
    );
    w.kv_u64("fullcone", snap.map_or(0, |s| s.npu_fullcone as u64));
    let ct_parsed = stats_json
        .as_deref()
        .and_then(|s| extract_json_value_raw(s, "conntrack"))
        .and_then(|ct| {
            if extract_json_value_raw(ct, "complete") != Some("true") {
                return None;
            }
            let total = extract_json_value_raw(ct, "total")?.parse::<u64>().ok()?;
            let hw = extract_json_value_raw(ct, "hw")?.parse::<u64>().ok()?;
            let sw = extract_json_value_raw(ct, "sw")?.parse::<u64>().ok()?;
            let normal = extract_json_value_raw(ct, "normal")?.parse::<u64>().ok()?;
            (hw + sw + normal == total).then_some((total, hw, sw, normal))
        });
    if let Some((total, hw, sw, normal)) = ct_parsed {
        w.kv_u64("conntrack_total", total);
        w.kv_u64("conntrack_hw", hw);
        w.kv_u64("conntrack_sw", sw);
        w.kv_u64("conntrack_normal", normal);
        if total > 0 {
            w.kv_f64("hw_flow_pct", 100.0 * (hw as f64) / (total as f64), 2);
        } else {
            w.kv_null("hw_flow_pct");
        }
    } else {
        w.kv_null("conntrack_total");
        w.kv_null("conntrack_hw");
        w.kv_null("conntrack_sw");
        w.kv_null("conntrack_normal");
        w.kv_null("hw_flow_pct");
    }
    if let Some(s) = snap.as_ref().filter(|s| s.npu_zcam_used != u32::MAX) {
        w.kv_u64("zcam_used", s.npu_zcam_used as u64);
    } else {
        w.kv_null("zcam_used");
    }
    if let Some(line) = read_line_trimmed("/sys/devices/platform/19000000.ethernet/offload_summary")
    {
        if let Some(cap) = parse_after_token_u64(&line, "zcam_capacity=").filter(|&v| v > 0) {
            w.kv_u64("zcam_capacity", cap);
        }
    }
    {
        let mut mc_en: Option<bool> = None;
        let mut mc_grp: Option<u64> = None;
        let mut mc_acl: Option<u64> = None;
        if let Ok(text) = fs::read_to_string("/sys/kernel/debug/zx279133-mcast") {
            for line in text.lines() {
                if let Some(v) = parse_after_token_u64(line, "enabled=") {
                    mc_en = Some(v != 0);
                }
                if let Some(v) = parse_after_token_u64(line, "active_groups=") {
                    mc_grp = Some(v);
                }
                if let Some(v) = parse_after_token_u64(line, "active_acls=") {
                    mc_acl = Some(v);
                }
            }
        }
        if mc_en.is_none() {
            if let Some(p) = read_line_trimmed("/sys/module/npu/parameters/mcast_offload") {
                if p.starts_with('1') || p.starts_with('Y') || p.starts_with('y') {
                    mc_en = Some(true);
                } else if p.starts_with('0') || p.starts_with('N') || p.starts_with('n') {
                    mc_en = Some(false);
                }
            }
        }
        if let Some(v) = mc_en {
            w.kv_bool("mcast_offload", v);
        }
        if let Some(v) = mc_grp {
            w.kv_u64("mcast_active_groups", v);
        }
        if let Some(v) = mc_acl {
            w.kv_u64("mcast_active_acls", v);
        }
    }
    let links = snap.map_or(0, |s| s.npu_zx201_flags);
    if snap.is_some_and(|_| (links & ZTE_ZX201_READY_VALID) != 0) {
        w.kv_bool("zx279201_ready", snap.unwrap().npu_zx201_ready != 0);
    } else {
        w.kv_null("zx279201_ready");
    }
    if let Some(s) = snap.as_ref() {
        let lan1 = &s.ports[ZTE_ZX201_LAN1_INDEX];
        if (links & ZTE_ZX201_SPI_LINKS) != 0 && lan1.speed_mbps > 0 {
            w.kv_u64("zx279201_speed_mbps", lan1.speed_mbps as u64);
        } else {
            w.kv_null("zx279201_speed_mbps");
        }
    } else {
        w.kv_null("zx279201_speed_mbps");
    }
    for sfp_path in [
        "/sys/devices/platform/soc/14f05000.spi/spi_master/spi1/spi1.0/sfp_combo",
        "/sys/bus/spi/devices/spi1.0/sfp_combo",
        "/sys/bus/spi/devices/spi0.0/sfp_combo",
    ] {
        if let Ok(sbuf) = fs::read_to_string(sfp_path) {
            if !sbuf.contains("mode=none") {
                w.kv_bool("sfp_combo", true);
                w.kv_bool("sfp_active", sbuf.contains("active=sfp"));
                w.kv_bool("sfp_present", sbuf.contains("present=1"));
            }
            break;
        }
    }
    w.end_obj();

    // 8. Wi-Fi
    {
        let mut woe_en = false;
        let mut mode = String::new();
        let mut stas = 0u64;
        if let Some(line) = read_line_trimmed("/sys/kernel/debug/zx279133_wifi") {
            for tok in line.split_ascii_whitespace() {
                if let Some(v) = tok.strip_prefix("woe_enabled=") {
                    woe_en = v == "1";
                } else if let Some(v) = tok.strip_prefix("mode=") {
                    mode = v.to_string();
                } else if let Some(v) = tok.strip_prefix("stas=") {
                    stas = v.parse::<u64>().unwrap_or(0);
                }
            }
        }
        let mut bands = 0u8;
        let mut unknown_band_up = false;
        if let Ok(rd) = fs::read_dir("/sys/class/net") {
            for ent in rd.flatten() {
                let name = ent.file_name().to_string_lossy().to_string();
                if netdev_is_wireless(&name) && netdev_is_up(&name, false) {
                    let b = wifi_ifname_bands(&name);
                    if b != 0 {
                        bands |= b;
                    } else {
                        unknown_band_up = true;
                    }
                }
            }
        }
        if unknown_band_up && bands == 0 {
            bands = 0x03;
        }
        w.key_obj("wifi");
        w.kv_bool("woe_enabled", woe_en);
        w.kv_str("mode", &mode);
        w.kv_u64("stas", stas);
        w.kv_bool("ap5_up", (bands & 0x02) != 0);
        w.kv_bool("ap24_up", (bands & 0x01) != 0);
        w.end_obj();
    }

    // 9. WAN & internet verdict
    {
        let wan_ms = monotonic_ms();
        let (ifname, up, has_default, rx_bytes, tx_bytes, rx_bps, tx_bps, mut rtt_ms) =
            read_home_wan(snap.as_ref(), if wan_ms != 0 { wan_ms } else { now_ms });
        if rtt_ms.is_none() {
            rtt_ms = stats_rtt_ms;
        }
        w.key_obj("wan");
        w.kv_str("ifname", &ifname);
        w.kv_bool("up", up);
        w.kv_bool("default_route", has_default);
        w.kv_u64("rx_bytes", rx_bytes);
        w.kv_u64("tx_bytes", tx_bytes);
        w.kv_u64("rx_bps", rx_bps);
        w.kv_u64("tx_bps", tx_bps);
        match rtt_ms {
            Some(v) => w.kv_f64("rtt_ms", v, 1),
            None => w.kv_null("rtt_ms"),
        }
        w.end_obj();

        let wan_known = !ifname.is_empty();
        let pon_online = snap.as_ref().is_some_and(|s| {
            if s.drv_present == 0 {
                return false;
            }
            if s.onu_state_num == 5 || s.service_ready != 0 {
                return true;
            }
            let st = cstr_from_buf(&s.onu_state_str);
            st.starts_with("O5") || st.starts_with("o5") || st == "EPON_LINK_UP"
        });
        let wan_up = up && has_default;
        let internet_up = if wan_known { wan_up } else { pon_online };
        let reason = if internet_up {
            "ok"
        } else if pon_online {
            "wan_down"
        } else {
            "pon_offline"
        };
        w.key_obj("internet");
        w.kv_bool("up", internet_up);
        w.kv_str("reason", reason);
        w.kv_bool("wan_known", wan_known);
        w.kv_bool("wan_up", wan_up);
        w.kv_bool("pon_online", pon_online);
        w.end_obj();
    }

    // 10. Physical 6-port matrix
    w.key_arr("ports");
    if let Some(s) = snap.as_ref() {
        let count = (s.port_count as usize).min(ZTE_PON_SHM_MAX_PORTS);
        for k in 0..count {
            let pt = &s.ports[k];
            if pt.present == 0 {
                continue;
            }
            let up_valid = k != ZTE_ZX201_LAN1_INDEX
                || (links & ZTE_ZX201_SPI_LINKS) == 0
                || (links & ZTE_ZX201_PHY_VALID) != 0;
            w.begin_obj();
            w.kv_str("name", cstr_from_buf(&pt.name));
            w.kv_str("cap", cstr_from_buf(&pt.cap));
            w.kv_bool("up", up_valid && pt.up != 0);
            w.kv_u64("speed", pt.speed_mbps.max(0) as u64);
            w.kv_str("duplex", cstr_from_buf(&pt.duplex));
            w.kv_u64("rx_bps", pt.rx_bps);
            w.kv_u64("tx_bps", pt.tx_bps);
            w.kv_u64("rx_bytes", pt.rx_bytes);
            w.kv_u64("tx_bytes", pt.tx_bytes);
            w.end_obj();
        }
    } else {
        let names = ["pon", "lan1", "lan2", "lan3", "lan4", "lan5"];
        let caps = ["10G/2.5G", "2.5G", "1G", "1G", "1G", "1G"];
        for (name, cap) in names.iter().zip(caps.iter()) {
            let base = format!("/sys/class/net/{name}");
            if !Path::new(&base).exists() {
                continue;
            }
            let up = read_i32_file(&format!("{base}/carrier"), 0) == 1;
            let spd = if up {
                read_i32_file(&format!("{base}/speed"), 0).max(0) as u64
            } else {
                0
            };
            let duplex =
                read_line_trimmed(&format!("{base}/duplex")).unwrap_or_else(|| "unknown".into());
            let rxb = read_u64_file(&format!("{base}/statistics/rx_bytes"), 0);
            let txb = read_u64_file(&format!("{base}/statistics/tx_bytes"), 0);
            w.begin_obj();
            w.kv_str("name", name);
            w.kv_str("cap", cap);
            w.kv_bool("up", up);
            w.kv_u64("speed", spd);
            w.kv_str("duplex", &duplex);
            w.kv_u64("rx_bps", 0);
            w.kv_u64("tx_bps", 0);
            w.kv_u64("rx_bytes", rxb);
            w.kv_u64("tx_bytes", txb);
            w.end_obj();
        }
    }
    w.end_arr();

    // 11. USB mount
    let (usb_mounted, usb_dev, usb_mp) = read_usb_mount();
    w.key_obj("usb");
    w.kv_bool("mounted", usb_mounted);
    w.kv_str("device", &usb_dev);
    w.kv_str("mountpoint", &usb_mp);
    w.end_obj();

    // 12. Active LAN clients (ARP + DHCP leases + brfdb/debugfs Wi-Fi classification)
    {
        let wifi_macs = collect_home_wifi_macs();
        let mut leases: Vec<([u8; 6], String, String)> = Vec::new();
        if let Ok(lease_text) = fs::read_to_string("/tmp/dhcp.leases") {
            for line in lease_text.lines() {
                let toks: Vec<&str> = line.split_ascii_whitespace().collect();
                if toks.len() < 4 {
                    continue;
                }
                let Some(mac) = parse_mac_hex(toks[1]) else {
                    continue;
                };
                let ip = toks[2].to_string();
                let host = if toks[3] == "*" || toks[3] == "-" {
                    String::new()
                } else {
                    toks[3].to_string()
                };
                if let Some(ex) = leases.iter_mut().find(|(m, _, _)| *m == mac) {
                    ex.1 = ip;
                    if !host.is_empty() {
                        ex.2 = host;
                    }
                } else if leases.len() < 128 {
                    leases.push((mac, ip, host));
                }
            }
        }
        let mut seen: Vec<[u8; 6]> = Vec::new();
        let mut total = 0u64;
        let mut wired = 0u64;
        let mut wireless = 0u64;
        let mut list: Vec<(String, String, String, bool)> = Vec::new();

        if let Ok(arp_text) = fs::read_to_string("/proc/net/arp") {
            for line in arp_text.lines().skip(1) {
                let toks: Vec<&str> = line.split_ascii_whitespace().collect();
                if toks.len() < 6 || toks[5] != "br-lan" {
                    continue;
                }
                let flags = u64::from_str_radix(toks[2].trim_start_matches("0x"), 16).unwrap_or(0);
                if flags == 0 {
                    continue;
                }
                let Some(mac) = parse_mac_hex(toks[3]) else {
                    continue;
                };
                if seen.contains(&mac) {
                    continue;
                }
                seen.push(mac);
                let is_wifi = wifi_macs.contains(&mac);
                total += 1;
                if is_wifi {
                    wireless += 1;
                } else {
                    wired += 1;
                }
                if list.len() < 64 {
                    let hn = leases
                        .iter()
                        .find(|(m, ip, h)| *m == mac && ip == toks[0] && !h.is_empty())
                        .or_else(|| leases.iter().find(|(m, _, h)| *m == mac && !h.is_empty()))
                        .map(|(_, _, h)| h.clone())
                        .unwrap_or_default();
                    list.push((toks[0].to_string(), format_mac_bytes(&mac), hn, is_wifi));
                }
            }
        }
        w.key_obj("clients");
        w.kv_u64("total", total);
        w.kv_u64("wired", wired);
        w.kv_u64("wireless", wireless);
        w.key_arr("list");
        for (ip, mac, hn, is_wifi) in &list {
            w.begin_obj();
            w.kv_str("ip", ip);
            w.kv_str("mac", mac);
            w.kv_str("hostname", hn);
            w.kv_str("kind", if *is_wifi { "wireless" } else { "wired" });
            w.end_obj();
        }
        w.end_arr();
        w.end_obj();
    }

    let t1_ns = monotonic_ns();
    w.kv_u64("rpc_us", t1_ns.saturating_sub(t0_ns).saturating_add(500) / 1000);
    w.end_obj();
    Some(w.into_string())
}

/// Zero-fork in-process equivalent of `ubus call zte.pon home` JSON snapshot (CPU, mem, 4-ch
/// thermal, PON O5+DDM, WAN bps/rtt, NPU, WOE, 6 physical ports, wired/wireless clients).
/// Touches `/var/run/zte-pon.shm` viewer heartbeat ONLY when actively invoked.
pub fn fetch_pon_home_json(sysroot: Option<&Path>) -> Option<String> {
    if sysroot.is_some() {
        return None;
    }
    cached_string(&CACHE_PON_HOME, TTL_PON_HOME_MS, || {
        let s = build_pon_home_json_in_process()?;
        is_valid_json_obj(&s).then_some(s)
    })
}

/// Zero-fork in-process `zte-npu-status` JSON (WOE bands/channels/ap_state/hw_free, NPU offload/zcam/10G).
pub fn fetch_npu_status_json(sysroot: Option<&Path>) -> Option<String> {
    if sysroot.is_some() {
        return None;
    }
    cached_string(&CACHE_NPU_STATUS, TTL_NPU_STATUS_MS, || {
        let s = zte_sqm_helpers::npu_status::status_json();
        is_valid_json_obj(&s).then_some(s)
    })
}

/// Zero-fork in-process `zte-wifi7 status` JSON (MLO supported/configured/active/links/ssid).
pub fn fetch_wifi7_status_json(sysroot: Option<&Path>) -> Option<String> {
    if sysroot.is_some() {
        return None;
    }
    cached_string(&CACHE_WIFI7_STATUS, TTL_WIFI7_STATUS_MS, || {
        let s = zte_sqm_helpers::wifi7::status_json();
        is_valid_json_obj(&s).then_some(s)
    })
}

/// Zero-fork in-process `zte-mru status` JSON (Wi-Fi 7 MRU puncturing/capability state).
pub fn fetch_mru_status_json(sysroot: Option<&Path>) -> Option<String> {
    if sysroot.is_some() {
        return None;
    }
    cached_string(&CACHE_MRU_STATUS, TTL_WIFI7_STATUS_MS, || {
        let s = zte_sqm_helpers::mru::status_json();
        is_valid_json_obj(&s).then_some(s)
    })
}

/// Zero-fork in-process `zte-lowlat status` JSON (AQL effective mode, active game flows, CPU/IRQ isolation).
pub fn fetch_lowlat_status_json(sysroot: Option<&Path>) -> Option<String> {
    if sysroot.is_some() {
        return None;
    }
    cached_string(&CACHE_LOWLAT_STATUS, TTL_LOWLAT_STATUS_MS, || {
        let s = zte_npu_ctl::lowlat::status_json();
        is_valid_json_obj(&s).then_some(s)
    })
}

const ZWRT_OLT_STATE_FILE: &str = "/var/run/zwrt-olt/state.json";

fn skip_json_ws(bytes: &[u8], mut i: usize) -> usize {
    while i < bytes.len() && matches!(bytes[i], b' ' | b'\t' | b'\r' | b'\n') {
        i += 1;
    }
    i
}

fn scan_json_string(bytes: &[u8], mut i: usize) -> Option<usize> {
    if bytes.get(i) != Some(&b'"') {
        return None;
    }
    i += 1;
    while i < bytes.len() {
        match bytes[i] {
            b'\\' => i += 2,
            b'"' => return Some(i + 1),
            _ => i += 1,
        }
    }
    None
}

fn skip_json_value(bytes: &[u8], i: usize) -> Option<usize> {
    match *bytes.get(i)? {
        b'"' => scan_json_string(bytes, i),
        b'{' | b'[' => {
            let mut depth = 0usize;
            let mut j = i;
            while j < bytes.len() {
                match bytes[j] {
                    b'"' => j = scan_json_string(bytes, j)?,
                    b'{' | b'[' => {
                        depth += 1;
                        j += 1;
                    }
                    b'}' | b']' => {
                        depth = depth.checked_sub(1)?;
                        j += 1;
                        if depth == 0 {
                            return Some(j);
                        }
                    }
                    _ => j += 1,
                }
            }
            None
        }
        _ => {
            let mut j = i;
            while j < bytes.len()
                && !matches!(bytes[j], b',' | b'}' | b']' | b' ' | b'\t' | b'\r' | b'\n')
            {
                j += 1;
            }
            (j > i).then_some(j)
        }
    }
}

/// Extracts a top-level object field's raw JSON payload without re-encoding it.
fn top_level_json_field<'a>(json: &'a str, key: &str) -> Option<&'a str> {
    let bytes = json.as_bytes();
    let mut i = skip_json_ws(bytes, 0);
    if bytes.get(i) != Some(&b'{') {
        return None;
    }
    i += 1;
    loop {
        i = skip_json_ws(bytes, i);
        if bytes.get(i) == Some(&b'}') {
            return None;
        }
        let key_start = i;
        let key_end = scan_json_string(bytes, i)?;
        let raw_key = &json[key_start + 1..key_end - 1];
        i = skip_json_ws(bytes, key_end);
        if bytes.get(i) != Some(&b':') {
            return None;
        }
        i = skip_json_ws(bytes, i + 1);
        let value_start = i;
        let value_end = skip_json_value(bytes, i)?;
        if raw_key == key {
            return Some(&json[value_start..value_end]);
        }
        i = skip_json_ws(bytes, value_end);
        match bytes.get(i) {
            Some(b',') => i += 1,
            Some(b'}') => return None,
            _ => return None,
        }
    }
}

/// Flattens the daemon's `state.json` into the `olt_live` shape expected by
/// ferro-web (`status` fields at top level plus `onus`/`alarms`/`diag`/`policy`).
fn build_live_olt_json_from_state(state: &str) -> Option<String> {
    if top_level_json_field(state, "running")?.trim() != "true" {
        return None;
    }
    let status = top_level_json_field(state, "status")?;
    if !status.starts_with('{') || !status.ends_with('}') {
        return None;
    }
    let mut out = String::with_capacity(state.len().min(4096) + 256);
    out.push('{');
    let inner = &status[1..status.len() - 1];
    if !inner.is_empty() {
        out.push_str(inner);
    }
    for key in ["onus", "alarms", "diag", "policy"] {
        if let Some(value) = top_level_json_field(state, key) {
            out.push(',');
            out.push('"');
            out.push_str(key);
            out.push_str("\":");
            out.push_str(value);
        }
    }
    out.push('}');
    Some(out)
}

/// Zero-fork in-process `zwrt-olt` status JSON (FTTR OLT UX3326S optical DDM & ONU registry).
///
/// The OLT daemon publishes its authoritative live snapshot to
/// `/var/run/zwrt-olt/state.json`; the stateless in-process engine always
/// reports stopped. Prefer the live state file while the owner is running,
/// and only fall back to the hardware probe when it is absent.
pub fn fetch_fttr_olt_json(sysroot: Option<&Path>) -> Option<String> {
    if sysroot.is_some() {
        return None;
    }
    static CACHE: OnceLock<Mutex<TtlCache<String>>> = OnceLock::new();
    cached_string(&CACHE, 3000, || {
        if let Ok(state) = fs::read_to_string(ZWRT_OLT_STATE_FILE) {
            if let Some(live) = build_live_olt_json_from_state(&state) {
                return Some(live);
            }
        }
        let s = zwrt_olt::status_json()?;
        is_valid_json_obj(&s).then_some(s)
    })
}

/// Parsed ground-truth PON status from `/usr/sbin/zte-ponctl status`.
#[derive(Clone, Debug, Default)]
pub struct LivePonDetail {
    pub mode: String,
    pub o_state: String,
    pub o_state_label: String,
    pub tx_laser: Option<bool>,
    pub los: Option<bool>,
    pub pll_lock: Option<bool>,
    pub cdr_lock: Option<bool>,
    pub sync_lock: Option<bool>,
    pub onu_id: Option<u64>,
    pub eqd: Option<u64>,
    pub active_sn: String,
    pub active_loid: String,
    pub auth_status: String,
    pub bosa_model: String,
    pub rx_dbm: Option<f64>,
    pub tx_dbm: Option<f64>,
    pub bias_ma: Option<f64>,
    pub temp_c: Option<f64>,
    pub voltage_v: Option<f64>,
    pub pon_mac: String,
    pub pon_rx_pkts: Option<u64>,
    pub pon_tx_pkts: Option<u64>,
    pub daemon_status_json: Option<String>,
    pub daemon_datapath_json: Option<String>,
}

fn parse_after_token_f64(line: &str, key: &str) -> Option<f64> {
    let idx = line.find(key)?;
    let rest = &line[idx + key.len()..];
    let tok = rest.split_ascii_whitespace().next()?;
    tok.trim_end_matches(|c: char| !c.is_ascii_digit() && c != '.' && c != '-')
        .parse::<f64>()
        .ok()
}

fn parse_after_token_u64(line: &str, key: &str) -> Option<u64> {
    let idx = line.find(key)?;
    let rest = &line[idx + key.len()..];
    let tok = rest.split(|c: char| !c.is_ascii_digit()).next()?;
    tok.parse::<u64>().ok()
}

pub fn parse_ponctl_output(raw: &str) -> LivePonDetail {
    let mut out = LivePonDetail::default();
    for line in raw.lines() {
        let l = line.trim();
        if let Some(rest) = l.strip_prefix("PON Mode / State") {
            if let Some((_, val)) = rest.split_once(':') {
                let v = val.trim();
                if let Some((m, st)) = v.split_once("->") {
                    out.mode = m.trim().to_string();
                    let st_clean = st.trim();
                    let label = st_clean
                        .split(" (init=")
                        .next()
                        .unwrap_or(st_clean)
                        .trim();
                    out.o_state_label = label.to_string();
                    out.o_state = label
                        .split_ascii_whitespace()
                        .next()
                        .unwrap_or("")
                        .to_string();
                }
                if let Some(tl) = parse_after_token_u64(v, "tx_laser=") {
                    out.tx_laser = Some(tl != 0);
                }
            }
        } else if let Some(rest) = l.strip_prefix("Signal / SerDes") {
            if let Some(v) = parse_after_token_u64(rest, "LOS=") {
                out.los = Some(v != 0);
            }
            if let Some(v) = parse_after_token_u64(rest, "PLL=") {
                out.pll_lock = Some(v != 0);
            }
            if let Some(v) = parse_after_token_u64(rest, "CDR=") {
                out.cdr_lock = Some(v != 0);
            }
            if let Some(v) = parse_after_token_u64(rest, "SYNC=") {
                out.sync_lock = Some(v != 0);
            }
        } else if let Some(rest) = l.strip_prefix("ONU-ID / EqD") {
            if let Some((_, val)) = rest.split_once(':') {
                let mut parts = val.split('/');
                if let Some(p0) = parts.next() {
                    out.onu_id = p0
                        .trim()
                        .split_ascii_whitespace()
                        .next()
                        .and_then(|s| s.parse::<u64>().ok());
                }
                if let Some(p1) = parts.next() {
                    out.eqd = p1
                        .trim()
                        .split_ascii_whitespace()
                        .next()
                        .and_then(|s| s.parse::<u64>().ok());
                }
            }
        } else if let Some(rest) = l.strip_prefix("Active SN / LOID") {
            if let Some((_, val)) = rest.split_once(':') {
                let mut parts = val.split('/');
                if let Some(p0) = parts.next() {
                    out.active_sn = p0.trim().to_string();
                }
                if let Some(p1) = parts.next() {
                    let p1 = p1.trim();
                    out.active_loid = p1
                        .split_ascii_whitespace()
                        .next()
                        .unwrap_or("")
                        .to_string();
                    if let Some(idx) = p1.find("auth=") {
                        let a = &p1[idx + 5..];
                        out.auth_status = a
                            .trim_end_matches(')')
                            .split(|c: char| c == ')' || c.is_ascii_whitespace())
                            .next()
                            .unwrap_or("")
                            .to_string();
                    }
                }
            }
        } else if l.starts_with("Optical ") {
            if let Some((head, val)) = l.split_once(':') {
                out.bosa_model = head
                    .trim_start_matches("Optical")
                    .trim()
                    .to_string();
                out.rx_dbm = parse_after_token_f64(val, "RX=");
                out.tx_dbm = parse_after_token_f64(val, "TX=");
                out.bias_ma = parse_after_token_f64(val, "Bias=");
                out.temp_c = parse_after_token_f64(val, "Temp=");
                out.voltage_v = parse_after_token_f64(val, "Vcc=");
            }
        } else if let Some(rest) = l.strip_prefix("Datapath / Netdevs") {
            if let Some(idx) = rest.find("mac=") {
                let m = &rest[idx + 4..];
                out.pon_mac = m
                    .split(|c: char| c == ',' || c == ')' || c.is_ascii_whitespace())
                    .next()
                    .unwrap_or("")
                    .to_string();
            }
            out.pon_rx_pkts = parse_after_token_u64(rest, "rx=");
            out.pon_tx_pkts = parse_after_token_u64(rest, "tx=");
        } else if let Some(rest) = l.strip_prefix("Daemon Status") {
            if let Some((_, val)) = rest.split_once(':') {
                let j = val.trim();
                if is_valid_json_obj(j) {
                    out.daemon_status_json = Some(j.to_string());
                }
            }
        } else if let Some(rest) = l.strip_prefix("Daemon Datapath") {
            if let Some((_, val)) = rest.split_once(':') {
                let j = val.trim();
                if is_valid_json_obj(j) {
                    out.daemon_datapath_json = Some(j.to_string());
                }
            }
        }
    }
    out
}

pub fn fetch_pon_detail(sysroot: Option<&Path>) -> Option<LivePonDetail> {
    if sysroot.is_some() {
        return None;
    }
    static CACHE: OnceLock<Mutex<TtlCache<LivePonDetail>>> = OnceLock::new();
    let mtx = CACHE.get_or_init(|| Mutex::new(TtlCache::new()));
    let now = monotonic_ms();
    {
        let g = mtx.lock().unwrap();
        if g.value.is_some() && now.saturating_sub(g.fetched_ms) < 2000 {
            return g.value.clone();
        }
    }
    let raw = run_cmd_stdout("/usr/sbin/zte-ponctl", &["status"])?;
    let parsed = parse_ponctl_output(&raw);
    let mut g = mtx.lock().unwrap();
    g.fetched_ms = monotonic_ms();
    g.value = Some(parsed.clone());
    Some(parsed)
}

/// Extract `(ready, zcam_used, zcam_capacity)` from live `zte-npu-status` JSON.
pub fn fetch_npu_offload_summary(sysroot: Option<&Path>) -> Option<(Option<bool>, Option<u32>, u32)> {
    let raw = fetch_npu_status_json(sysroot)?;
    let offload_idx = raw.find("\"offload\"")?;
    let slice = &raw[offload_idx..];
    let ready = if slice.contains("\"ready\":true") {
        Some(true)
    } else if slice.contains("\"ready\":false") {
        Some(false)
    } else {
        None
    };
    let zcam_used = extract_u64_field(slice, "zcam_used").map(|v| v as u32);
    let zcam_cap = extract_u64_field(slice, "zcam_capacity")
        .filter(|&v| v > 0)
        .map(|v| v as u32)
        .unwrap_or(5120);
    Some((ready, zcam_used, zcam_cap))
}

fn extract_u64_field(json: &str, key: &str) -> Option<u64> {
    let needle = format!("\"{key}\":");
    let idx = json.find(&needle)?;
    let rest = json[idx + needle.len()..].trim_start();
    let digits: String = rest.chars().take_while(|c| c.is_ascii_digit()).collect();
    if digits.is_empty() {
        None
    } else {
        digits.parse::<u64>().ok()
    }
}

/// Live Wi-Fi radio band summary parsed from `zte-npu-status` (`wifi.bands`).
#[derive(Clone, Debug, Default)]
pub struct LiveWifiBand {
    pub enabled: bool,
    pub channel: u64,
    pub width_mhz: u64,
    pub ap_state: String,
    pub mld: bool,
    pub hw_free: u64,
    pub batches: u64,
}

pub fn fetch_live_wifi_bands(sysroot: Option<&Path>) -> Vec<LiveWifiBand> {
    let Some(raw) = fetch_npu_status_json(sysroot) else {
        return Vec::new();
    };
    let Some(b_idx) = raw.find("\"bands\":[") else {
        return Vec::new();
    };
    let rest = &raw[b_idx + 9..];
    let Some(end_idx) = rest.find(']') else {
        return Vec::new();
    };
    let arr = &rest[..end_idx];
    let mut out = Vec::new();
    let mut pos = 0usize;
    while let Some(s) = arr[pos..].find('{') {
        let start = pos + s;
        let Some(e) = arr[start..].find('}') else {
            break;
        };
        let obj = &arr[start..=start + e];
        let enabled = obj.contains("\"en\":true");
        let channel = extract_u64_field(obj, "channel").unwrap_or(0);
        let width_mhz = extract_u64_field(obj, "width_mhz").unwrap_or(0);
        let hw_free = extract_u64_field(obj, "hw_free").unwrap_or(0);
        let batches = extract_u64_field(obj, "batches").unwrap_or(0);
        let mld = obj.contains("\"mld\":true");
        let ap_state = crate::http::extract_json_string(obj, "ap_state").unwrap_or_default();
        out.push(LiveWifiBand {
            enabled,
            channel,
            width_mhz,
            ap_state,
            mld,
            hw_free,
            batches,
        });
        pos = start + e + 1;
    }
    out
}

// ============================================================================
// Pure-Rust Generic Netlink `nl80211` Wi-Fi Station & Survey Collector
// ============================================================================

/// Linux Generic Netlink + `nl80211` UAPI constants (verified against `uapi/linux/nl80211.h`).
#[cfg(target_os = "linux")]
const NETLINK_GENERIC: i32 = 16;
#[cfg(any(target_os = "linux", test))]
const GENL_ID_CTRL: u16 = 0x10;
#[cfg(target_os = "linux")]
const CTRL_CMD_GETFAMILY: u8 = 3;
#[cfg(any(target_os = "linux", test))]
const CTRL_ATTR_FAMILY_ID: u16 = 1;
#[cfg(target_os = "linux")]
const CTRL_ATTR_FAMILY_NAME: u16 = 2;

#[cfg(target_os = "linux")]
const NL80211_CMD_GET_STATION: u8 = 17;
#[cfg(any(target_os = "linux", test))]
const NL80211_CMD_NEW_STATION: u8 = 19;
#[cfg(target_os = "linux")]
const NL80211_CMD_GET_SURVEY: u8 = 50;
#[cfg(any(target_os = "linux", test))]
const NL80211_CMD_NEW_SURVEY_RESULTS: u8 = 51;

#[cfg(target_os = "linux")]
const NL80211_ATTR_IFINDEX: u16 = 3;
#[cfg(any(target_os = "linux", test))]
const NL80211_ATTR_MAC: u16 = 6;
#[cfg(any(target_os = "linux", test))]
const NL80211_ATTR_STA_INFO: u16 = 21;
#[cfg(any(target_os = "linux", test))]
const NL80211_ATTR_SURVEY_INFO: u16 = 84;
#[cfg(any(target_os = "linux", test))]
const NL80211_ATTR_MLO_LINKS: u16 = 312;
#[cfg(any(target_os = "linux", test))]
const NL80211_ATTR_MLD_ADDR: u16 = 314;

#[cfg(any(target_os = "linux", test))]
const NL80211_STA_INFO_SIGNAL: u16 = 7;
#[cfg(any(target_os = "linux", test))]
const NL80211_STA_INFO_TX_BITRATE: u16 = 8;
#[cfg(any(target_os = "linux", test))]
const NL80211_STA_INFO_SIGNAL_AVG: u16 = 13;
#[cfg(any(target_os = "linux", test))]
const NL80211_STA_INFO_RX_BITRATE: u16 = 14;

#[cfg(any(target_os = "linux", test))]
const NL80211_RATE_INFO_BITRATE: u16 = 1;
#[cfg(any(target_os = "linux", test))]
const NL80211_RATE_INFO_MCS: u16 = 2;
#[cfg(any(target_os = "linux", test))]
const NL80211_RATE_INFO_BITRATE32: u16 = 5;
#[cfg(any(target_os = "linux", test))]
const NL80211_RATE_INFO_VHT_MCS: u16 = 6;
#[cfg(any(target_os = "linux", test))]
const NL80211_RATE_INFO_HE_MCS: u16 = 13;
#[cfg(any(target_os = "linux", test))]
const NL80211_RATE_INFO_EHT_MCS: u16 = 19;

#[cfg(any(target_os = "linux", test))]
const NL80211_SURVEY_INFO_NOISE: u16 = 2;
#[cfg(any(target_os = "linux", test))]
const NL80211_SURVEY_INFO_IN_USE: u16 = 3;

#[cfg(any(target_os = "linux", test))]
#[allow(dead_code)]
#[repr(C)]
#[derive(Clone, Copy, Default)]
struct GenlMsgHdr {
    cmd: u8,
    version: u8,
    reserved: u16,
}

/// Live per-client Wi-Fi telemetry collected 100% in-process via `nl80211` Generic Netlink
/// and `zte-pon` SHM/debugfs/brforward (zero `iwinfo`/`ubus` forks).
#[derive(Clone, Debug, Default)]
pub struct WifiClientInfo {
    pub is_wireless: bool,
    pub ifname: String,
    pub signal_dbm: Option<i32>,
    pub noise_dbm: Option<i32>,
    pub snr: Option<i32>,
    pub rx_rate_mbps: Option<f64>,
    pub tx_rate_mbps: Option<f64>,
    pub wifi_standard: String,
    pub mld_sta: bool,
}

#[cfg(any(target_os = "linux", test))]
fn parse_nl80211_family_id(buf: &[u8]) -> Option<u16> {
    for (hdr, payload) in NlMsgIter::new(buf) {
        if hdr.nlmsg_type == NLMSG_ERROR || hdr.nlmsg_type == NLMSG_DONE {
            continue;
        }
        if payload.len() < 4 {
            continue;
        }
        for (ty, val) in NlAttrIter::new(&payload[4..]) {
            if ty == CTRL_ATTR_FAMILY_ID && val.len() >= 2 {
                return Some(u16::from_ne_bytes([val[0], val[1]]));
            }
        }
    }
    None
}

#[cfg(any(target_os = "linux", test))]
fn parse_nl80211_rate_info(data: &[u8]) -> (Option<f64>, Option<&'static str>) {
    let mut rate16: Option<f64> = None;
    let mut rate32: Option<f64> = None;
    let mut std_rank = 0u8;
    let mut std_str: Option<&'static str> = None;

    for (ty, val) in NlAttrIter::new(data) {
        match ty {
            NL80211_RATE_INFO_BITRATE32 if val.len() >= 4 => {
                let raw = u32::from_ne_bytes([val[0], val[1], val[2], val[3]]);
                if raw > 0 {
                    rate32 = Some(raw as f64 / 10.0);
                }
            }
            NL80211_RATE_INFO_BITRATE if val.len() >= 2 => {
                let raw = u16::from_ne_bytes([val[0], val[1]]);
                if raw > 0 {
                    rate16 = Some(raw as f64 / 10.0);
                }
            }
            NL80211_RATE_INFO_EHT_MCS if std_rank < 4 => {
                std_rank = 4;
                std_str = Some("Wi-Fi 7");
            }
            NL80211_RATE_INFO_HE_MCS if std_rank < 3 => {
                std_rank = 3;
                std_str = Some("Wi-Fi 6");
            }
            NL80211_RATE_INFO_VHT_MCS if std_rank < 2 => {
                std_rank = 2;
                std_str = Some("Wi-Fi 5");
            }
            NL80211_RATE_INFO_MCS if std_rank < 1 => {
                std_rank = 1;
                std_str = Some("Wi-Fi 4");
            }
            _ => {}
        }
    }
    (rate32.or(rate16), std_str)
}

#[cfg(any(target_os = "linux", test))]
fn wifi_std_rank(s: &str) -> u8 {
    if s.contains("Wi-Fi 7") {
        4
    } else if s.contains("Wi-Fi 6") {
        3
    } else if s.contains("Wi-Fi 5") {
        2
    } else if s.contains("Wi-Fi 4") {
        1
    } else {
        0
    }
}

#[cfg(any(target_os = "linux", test))]
fn apply_sta_info_attrs(sta_info: &[u8], entry: &mut WifiClientInfo) {
    let mut sig_last: Option<i32> = None;
    let mut sig_avg: Option<i32> = None;

    for (ty, val) in NlAttrIter::new(sta_info) {
        match ty {
            NL80211_STA_INFO_SIGNAL if !val.is_empty() => {
                let dbm = (val[0] as i8) as i32;
                if dbm < 0 {
                    sig_last = Some(dbm);
                }
            }
            NL80211_STA_INFO_SIGNAL_AVG if !val.is_empty() => {
                let dbm = (val[0] as i8) as i32;
                if dbm < 0 {
                    sig_avg = Some(dbm);
                }
            }
            NL80211_STA_INFO_RX_BITRATE => {
                let (rate, std) = parse_nl80211_rate_info(val);
                if let Some(r) = rate {
                    if entry.rx_rate_mbps.map_or(true, |cur| r > cur) {
                        entry.rx_rate_mbps = Some(r);
                    }
                }
                if let Some(s) = std {
                    if wifi_std_rank(s) > wifi_std_rank(&entry.wifi_standard) {
                        entry.wifi_standard = s.to_string();
                    }
                }
            }
            NL80211_STA_INFO_TX_BITRATE => {
                let (rate, std) = parse_nl80211_rate_info(val);
                if let Some(r) = rate {
                    if entry.tx_rate_mbps.map_or(true, |cur| r > cur) {
                        entry.tx_rate_mbps = Some(r);
                    }
                }
                if let Some(s) = std {
                    if wifi_std_rank(s) > wifi_std_rank(&entry.wifi_standard) {
                        entry.wifi_standard = s.to_string();
                    }
                }
            }
            _ => {}
        }
    }
    if let Some(sig) = sig_avg.or(sig_last) {
        if entry.signal_dbm.map_or(true, |cur| sig > cur) {
            entry.signal_dbm = Some(sig);
        }
    }
}

#[cfg(any(target_os = "linux", test))]
fn parse_nl80211_survey_noise(buf: &[u8], in_use_noise: &mut Option<i32>, any_noise: &mut Option<i32>) -> bool {
    let mut done = false;
    for (hdr, payload) in NlMsgIter::new(buf) {
        if hdr.nlmsg_type == NLMSG_DONE || hdr.nlmsg_type == NLMSG_ERROR {
            done = true;
            break;
        }
        if payload.len() < 4 || payload[0] != NL80211_CMD_NEW_SURVEY_RESULTS {
            continue;
        }
        for (ty, val) in NlAttrIter::new(&payload[4..]) {
            if ty != NL80211_ATTR_SURVEY_INFO {
                continue;
            }
            let mut in_use = false;
            let mut noise: Option<i32> = None;
            for (sty, sval) in NlAttrIter::new(val) {
                if sty == NL80211_SURVEY_INFO_IN_USE {
                    in_use = true;
                } else if sty == NL80211_SURVEY_INFO_NOISE && !sval.is_empty() {
                    let n = (sval[0] as i8) as i32;
                    if (-120..=-30).contains(&n) {
                        noise = Some(n);
                    }
                }
            }
            if let Some(n) = noise {
                if in_use {
                    *in_use_noise = Some(n);
                } else if any_noise.is_none() {
                    *any_noise = Some(n);
                }
            }
        }
    }
    done
}

#[cfg(any(target_os = "linux", test))]
fn parse_nl80211_stations(
    buf: &[u8],
    ifname: &str,
    noise_dbm: Option<i32>,
    map: &mut BTreeMap<String, WifiClientInfo>,
) -> bool {
    let mut done = false;
    for (hdr, payload) in NlMsgIter::new(buf) {
        if hdr.nlmsg_type == NLMSG_DONE || hdr.nlmsg_type == NLMSG_ERROR {
            done = true;
            break;
        }
        if payload.len() < 4 || payload[0] != NL80211_CMD_NEW_STATION {
            continue;
        }
        let mut mac_opt: Option<[u8; 6]> = None;
        let mut mld_addr_opt: Option<[u8; 6]> = None;
        let mut sta_info_top: Option<&[u8]> = None;
        let mut mlo_links_raw: Option<&[u8]> = None;

        for (ty, val) in NlAttrIter::new(&payload[4..]) {
            match ty {
                NL80211_ATTR_MAC if val.len() == 6 => {
                    let mut m = [0u8; 6];
                    m.copy_from_slice(val);
                    mac_opt = Some(m);
                }
                NL80211_ATTR_MLD_ADDR if val.len() == 6 => {
                    let mut m = [0u8; 6];
                    m.copy_from_slice(val);
                    mld_addr_opt = Some(m);
                }
                NL80211_ATTR_STA_INFO => sta_info_top = Some(val),
                NL80211_ATTR_MLO_LINKS => mlo_links_raw = Some(val),
                _ => {}
            }
        }
        let Some(mac_bytes) = mld_addr_opt.or(mac_opt) else {
            continue;
        };
        let key = format_mac_bytes(&mac_bytes);
        let entry = map.entry(key).or_default();
        entry.is_wireless = true;
        entry.ifname = ifname.to_string();

        if let Some(si) = sta_info_top {
            apply_sta_info_attrs(si, entry);
        }
        let mut link_count = 0usize;
        if let Some(links) = mlo_links_raw {
            for (_idx, link_payload) in NlAttrIter::new(links) {
                link_count += 1;
                for (lty, lval) in NlAttrIter::new(link_payload) {
                    if lty == NL80211_ATTR_STA_INFO {
                        apply_sta_info_attrs(lval, entry);
                    }
                }
            }
        }
        if mld_addr_opt.is_some()
            || link_count >= 2
            || (wifi_name_is_mld(ifname) && link_count >= 1)
        {
            entry.mld_sta = true;
        }
        if entry.mld_sta {
            if entry.wifi_standard.is_empty() {
                entry.wifi_standard = "Wi-Fi 7 MLO".to_string();
            } else if !entry.wifi_standard.contains("MLO") {
                entry.wifi_standard = format!("{} MLO", entry.wifi_standard);
            }
        }
        if let Some(n) = noise_dbm {
            entry.noise_dbm = Some(n);
            if let Some(sig) = entry.signal_dbm {
                entry.snr = Some(sig - n);
            }
        }
    }
    done
}

#[cfg(target_os = "linux")]
mod nl80211_linux {
    use super::*;
    use std::os::raw::{c_int, c_void};
    use zte_sys::libc_ffi::{
        bind, close, ifname_to_index, recvfrom, sendto, setsockopt, socket, socklen_t, timeval,
        AF_NETLINK, EINTR, SOCK_CLOEXEC, SOCK_RAW, SOL_SOCKET, SO_RCVBUF, SO_RCVTIMEO,
    };
    use zwrt_netd::netlink::{NlMsgBuilder, SockAddrNl, NLM_F_DUMP, NLM_F_REQUEST};

    struct GenlSock {
        fd: c_int,
        seq: u32,
    }

    impl GenlSock {
        fn open() -> Option<Self> {
            let fd = unsafe { socket(AF_NETLINK, SOCK_RAW | SOCK_CLOEXEC, NETLINK_GENERIC) };
            if fd < 0 {
                return None;
            }
            let rcvbuf: c_int = 256 * 1024;
            let tv = timeval {
                tv_sec: 1,
                tv_usec: 0,
            };
            unsafe {
                setsockopt(
                    fd,
                    SOL_SOCKET,
                    SO_RCVBUF,
                    &rcvbuf as *const c_int as *const c_void,
                    std::mem::size_of::<c_int>() as socklen_t,
                );
                setsockopt(
                    fd,
                    SOL_SOCKET,
                    SO_RCVTIMEO,
                    &tv as *const timeval as *const c_void,
                    std::mem::size_of::<timeval>() as socklen_t,
                );
            }
            let sa = SockAddrNl {
                nl_family: AF_NETLINK as u16,
                nl_pad: 0,
                nl_pid: 0,
                nl_groups: 0,
            };
            let rc = unsafe {
                bind(
                    fd,
                    &sa as *const SockAddrNl as *const c_void,
                    std::mem::size_of::<SockAddrNl>() as socklen_t,
                )
            };
            if rc < 0 {
                unsafe { close(fd) };
                return None;
            }
            Some(Self { fd, seq: 1 })
        }

        fn next_seq(&mut self) -> u32 {
            let s = self.seq;
            self.seq = self.seq.wrapping_add(1).max(1);
            s
        }

        fn send(&self, msg: &[u8]) -> bool {
            let dst = SockAddrNl {
                nl_family: AF_NETLINK as u16,
                nl_pad: 0,
                nl_pid: 0,
                nl_groups: 0,
            };
            let n = unsafe {
                sendto(
                    self.fd,
                    msg.as_ptr() as *const c_void,
                    msg.len(),
                    0,
                    &dst as *const SockAddrNl as *const c_void,
                    std::mem::size_of::<SockAddrNl>() as socklen_t,
                )
            };
            n >= 0
        }

        fn recv(&self, buf: &mut [u8]) -> Option<usize> {
            loop {
                let n = unsafe {
                    recvfrom(
                        self.fd,
                        buf.as_mut_ptr() as *mut c_void,
                        buf.len(),
                        0,
                        std::ptr::null_mut(),
                        std::ptr::null_mut(),
                    )
                };
                if n < 0 {
                    let err = std::io::Error::last_os_error();
                    if err.raw_os_error() == Some(EINTR) {
                        continue;
                    }
                    return None;
                }
                return Some(n as usize);
            }
        }

        fn resolve_nl80211_family(&mut self) -> Option<u16> {
            let seq = self.next_seq();
            let mut b = NlMsgBuilder::new(GENL_ID_CTRL, NLM_F_REQUEST, seq);
            b.push_struct(&GenlMsgHdr {
                cmd: CTRL_CMD_GETFAMILY,
                version: 1,
                reserved: 0,
            });
            b.put_attr_str(CTRL_ATTR_FAMILY_NAME, "nl80211");
            if !self.send(&b.finish()) {
                return None;
            }
            let mut buf = [0u8; 8192];
            let n = self.recv(&mut buf)?;
            parse_nl80211_family_id(&buf[..n])
        }

        fn query_noise_dbm(&mut self, fam_id: u16, ifindex: u32) -> Option<i32> {
            let seq = self.next_seq();
            let mut b = NlMsgBuilder::new(fam_id, NLM_F_REQUEST | NLM_F_DUMP, seq);
            b.push_struct(&GenlMsgHdr {
                cmd: NL80211_CMD_GET_SURVEY,
                version: 1,
                reserved: 0,
            });
            b.put_attr_u32(NL80211_ATTR_IFINDEX, ifindex);
            if !self.send(&b.finish()) {
                return None;
            }
            let mut buf = vec![0u8; 32768];
            let mut in_use_noise = None;
            let mut any_noise = None;
            for _ in 0..32 {
                let Some(n) = self.recv(&mut buf) else {
                    break;
                };
                if n == 0
                    || parse_nl80211_survey_noise(&buf[..n], &mut in_use_noise, &mut any_noise)
                {
                    break;
                }
            }
            in_use_noise.or(any_noise)
        }

        fn dump_stations(
            &mut self,
            fam_id: u16,
            ifindex: u32,
            ifname: &str,
            noise_dbm: Option<i32>,
            map: &mut BTreeMap<String, WifiClientInfo>,
        ) {
            let seq = self.next_seq();
            let mut b = NlMsgBuilder::new(fam_id, NLM_F_REQUEST | NLM_F_DUMP, seq);
            b.push_struct(&GenlMsgHdr {
                cmd: NL80211_CMD_GET_STATION,
                version: 1,
                reserved: 0,
            });
            b.put_attr_u32(NL80211_ATTR_IFINDEX, ifindex);
            if !self.send(&b.finish()) {
                return;
            }
            let mut buf = vec![0u8; 32768];
            for _ in 0..64 {
                let Some(n) = self.recv(&mut buf) else {
                    break;
                };
                if n == 0 || parse_nl80211_stations(&buf[..n], ifname, noise_dbm, map) {
                    break;
                }
            }
        }
    }

    impl Drop for GenlSock {
        fn drop(&mut self) {
            if self.fd >= 0 {
                unsafe { close(self.fd) };
            }
        }
    }

    pub(super) fn collect_into(ifaces: &[String], map: &mut BTreeMap<String, WifiClientInfo>) {
        let Some(mut sock) = GenlSock::open() else {
            return;
        };
        let Some(fam_id) = sock.resolve_nl80211_family() else {
            return;
        };
        for ifn in ifaces {
            let ifindex = read_u64_file(&format!("/sys/class/net/{ifn}/ifindex"), 0) as u32;
            let ifindex = if ifindex != 0 {
                ifindex
            } else {
                ifname_to_index(ifn)
            };
            if ifindex == 0 {
                continue;
            }
            let noise = sock.query_noise_dbm(fam_id, ifindex);
            sock.dump_stations(fam_id, ifindex, ifn, noise, map);
        }
    }
}

fn collect_wifi_clients_uncached() -> BTreeMap<String, WifiClientInfo> {
    let mut map: BTreeMap<String, WifiClientInfo> = BTreeMap::new();

    // 1. Seed wireless MACs from cached zero-fork `fetch_pon_home_json` (brfdb + WOE debugfs)
    if let Some(home) = fetch_pon_home_json(None) {
        if let Some(c_idx) = home.find("\"clients\"") {
            let slice = &home[c_idx..];
            let mut pos = 0usize;
            while let Some(m_idx) = slice[pos..].find("\"mac\"") {
                let start = pos + m_idx;
                let end = slice[start..]
                    .find('}')
                    .map(|e| start + e + 1)
                    .unwrap_or(slice.len());
                let obj = &slice[start..end];
                if let Some(mac) = crate::http::extract_json_string(obj, "mac") {
                    let kind = crate::http::extract_json_string(obj, "kind").unwrap_or_default();
                    if kind == "wireless" {
                        let key = mac.to_ascii_lowercase();
                        map.entry(key).or_insert_with(|| WifiClientInfo {
                            is_wireless: true,
                            ifname: "zte-mld0".to_string(),
                            ..Default::default()
                        });
                    }
                }
                pos = end;
            }
        }
    }

    // 2. Discover active wireless netdevs from sysfs and query directly via `nl80211` Generic Netlink
    let mut ifaces: Vec<String> = Vec::new();
    if let Ok(entries) = fs::read_dir("/sys/class/net") {
        for ent in entries.flatten() {
            let name = ent.file_name().to_string_lossy().to_string();
            let wireless_dir = ent.path().join("wireless");
            let phy80211_dir = ent.path().join("phy80211");
            if wireless_dir.exists() || phy80211_dir.exists() || wifi_name_is_mld(&name) {
                ifaces.push(name);
            }
        }
    }
    if ifaces.is_empty() {
        ifaces.push("zte-mld0".to_string());
    }
    #[cfg(target_os = "linux")]
    nl80211_linux::collect_into(&ifaces, &mut map);
    #[cfg(not(target_os = "linux"))]
    let _ = &ifaces;

    map
}

pub fn fetch_wifi_clients_map(sysroot: Option<&Path>) -> BTreeMap<String, WifiClientInfo> {
    if sysroot.is_some() {
        return BTreeMap::new();
    }
    static CACHE: OnceLock<Mutex<TtlCache<BTreeMap<String, WifiClientInfo>>>> = OnceLock::new();
    let mtx = CACHE.get_or_init(|| Mutex::new(TtlCache::new()));
    let now = monotonic_ms();
    {
        let g = mtx.lock().unwrap();
        if let Some(ref val) = g.value {
            if now.saturating_sub(g.fetched_ms) < 3000 {
                return val.clone();
            }
        }
    }
    let fresh = collect_wifi_clients_uncached();
    let mut g = mtx.lock().unwrap();
    g.fetched_ms = monotonic_ms();
    g.value = Some(fresh.clone());
    fresh
}

// ============================================================================
// Pure-Rust RTNETLINK Neighbor & Interface Addressing Collectors (Zero `ip` Fork)
// ============================================================================

/// Live ARP/NDP neighbor entry collected directly from RTNETLINK (`RTM_GETNEIGH`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LiveNeighbor {
    pub ip: String,
    pub device: String,
    pub mac: String,
    pub state: String,
    pub family: &'static str,
}

#[cfg(any(target_os = "linux", test))]
fn nud_state_str(state: u16) -> &'static str {
    if (state & NUD_PERMANENT) != 0 {
        "PERMANENT"
    } else if (state & NUD_REACHABLE) != 0 {
        "REACHABLE"
    } else if (state & NUD_STALE) != 0 {
        "STALE"
    } else if (state & NUD_DELAY) != 0 {
        "DELAY"
    } else if (state & NUD_PROBE) != 0 {
        "PROBE"
    } else if (state & NUD_INCOMPLETE) != 0 {
        "INCOMPLETE"
    } else if (state & NUD_NOARP) != 0 {
        "NOARP"
    } else if (state & NUD_FAILED) != 0 {
        "FAILED"
    } else {
        "NONE"
    }
}

#[cfg(any(target_os = "linux", test))]
fn neighbors_from_rtnetlink(links: &[LinkInfo], neighs: &[NeighborInfo]) -> Vec<LiveNeighbor> {
    let mut ifmap: BTreeMap<i32, &str> = BTreeMap::new();
    for l in links {
        ifmap.insert(l.ifindex, l.name.as_str());
    }
    let mut rows = Vec::new();
    for n in neighs {
        if (n.state & NUD_FAILED) != 0 {
            continue;
        }
        let (Some(ref dst), Some(mac)) = (&n.dst, n.lladdr) else {
            continue;
        };
        if mac == [0; 6] {
            continue;
        }
        let ip = dst.to_string_repr();
        let family = match dst {
            IpAddrKind::V6(_) => "ipv6",
            IpAddrKind::V4(_) => "ipv4",
        };
        let device = ifmap.get(&n.ifindex).copied().unwrap_or("").to_string();
        rows.push(LiveNeighbor {
            ip,
            device,
            mac: format_mac_bytes(&mac),
            state: nud_state_str(n.state).to_string(),
            family,
        });
    }
    rows
}

pub fn fetch_ip_neighbors(sysroot: Option<&Path>) -> Vec<LiveNeighbor> {
    if sysroot.is_some() {
        return Vec::new();
    }
    static CACHE: OnceLock<Mutex<TtlCache<Vec<LiveNeighbor>>>> = OnceLock::new();
    let mtx = CACHE.get_or_init(|| Mutex::new(TtlCache::new()));
    let now = monotonic_ms();
    {
        let g = mtx.lock().unwrap();
        if let Some(ref val) = g.value {
            if now.saturating_sub(g.fetched_ms) < 3000 {
                return val.clone();
            }
        }
    }
    let rows = {
        #[cfg(target_os = "linux")]
        {
            match zwrt_netd::netlink::RtNetlinkSocket::open() {
                Ok(mut sock) => {
                    let links = sock.dump_links().unwrap_or_default();
                    let neighs = sock
                        .dump_neighbors(zwrt_netd::netlink::AF_UNSPEC)
                        .unwrap_or_default();
                    neighbors_from_rtnetlink(&links, &neighs)
                }
                Err(_) => Vec::new(),
            }
        }
        #[cfg(not(target_os = "linux"))]
        {
            Vec::new()
        }
    };
    let mut g = mtx.lock().unwrap();
    g.fetched_ms = monotonic_ms();
    g.value = Some(rows.clone());
    rows
}

/// Live interface addressing & gateway map keyed by kernel netdev name.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct LiveIfaceAddr {
    pub ipv4: String,
    pub ipv6: String,
    pub gateway: String,
}

#[cfg(any(target_os = "linux", test))]
fn iface_addrs_from_rtnetlink(
    links: &[LinkInfo],
    addrs: &[AddrInfo],
    routes: &[RouteInfo],
) -> BTreeMap<String, LiveIfaceAddr> {
    let mut ifmap: BTreeMap<u32, String> = BTreeMap::new();
    for l in links {
        if l.ifindex > 0 {
            let clean = l.name.split('@').next().unwrap_or(&l.name).to_string();
            ifmap.insert(l.ifindex as u32, clean);
        }
    }

    let mut map: BTreeMap<String, LiveIfaceAddr> = BTreeMap::new();
    for a in addrs {
        let Some(dev) = ifmap
            .get(&a.ifindex)
            .cloned()
            .or_else(|| a.label.clone())
        else {
            continue;
        };
        let entry = map.entry(dev).or_default();
        match &a.addr {
            IpAddrKind::V4(v4) if entry.ipv4.is_empty() => {
                entry.ipv4 = format!("{v4}/{}", a.prefix_len);
            }
            IpAddrKind::V6(v6) if entry.ipv6.is_empty() => {
                let s = v6.to_string();
                if !s.starts_with("fe80:") {
                    entry.ipv6 = format!("{s}/{}", a.prefix_len);
                }
            }
            _ => {}
        }
    }

    // Populate default IPv4 gateway per oif from main routing table (lowest priority/metric wins).
    let mut best_prio: BTreeMap<String, u32> = BTreeMap::new();
    for r in routes {
        if r.dst_len != 0 || (r.table != RT_TABLE_MAIN && r.table != 0) {
            continue;
        }
        let (Some(oif), Some(ref gw)) = (r.oif, &r.gateway) else {
            continue;
        };
        let Some(dev) = ifmap.get(&oif) else {
            continue;
        };
        let prio = r.priority.unwrap_or(0);
        if best_prio.get(dev).map_or(true, |&cur| prio < cur) {
            best_prio.insert(dev.clone(), prio);
            map.entry(dev.clone()).or_default().gateway = gw.to_string_repr();
        }
    }

    map
}

#[cfg(target_os = "linux")]
fn ioctl_get_peer_ipv4(ifname: &str) -> Option<String> {
    use std::os::raw::{c_ulong, c_void};
    use zte_sys::libc_ffi::{close, copy_str_to_buf, ioctl, socket, AF_INET, SOCK_CLOEXEC, SOCK_DGRAM};

    const SIOCGIFDSTADDR: c_ulong = 0x8917;
    #[allow(dead_code)]
    #[repr(C)]
    struct IfReqPeer {
        ifr_name: [u8; 16],
        sa_family: u16,
        sa_data: [u8; 14],
        _pad: [u8; 8],
    }
    let fd = unsafe { socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0) };
    if fd < 0 {
        return None;
    }
    let mut req = IfReqPeer {
        ifr_name: [0; 16],
        sa_family: 0,
        sa_data: [0; 14],
        _pad: [0; 8],
    };
    copy_str_to_buf(&mut req.ifr_name, ifname);
    let rc = unsafe { ioctl(fd, SIOCGIFDSTADDR, &mut req as *mut _ as *mut c_void) };
    unsafe { close(fd) };
    if rc < 0 || req.sa_family != AF_INET as u16 {
        return None;
    }
    let ip = std::net::Ipv4Addr::new(req.sa_data[2], req.sa_data[3], req.sa_data[4], req.sa_data[5]);
    if ip.is_unspecified() {
        None
    } else {
        Some(ip.to_string())
    }
}

pub fn fetch_live_iface_addrs(sysroot: Option<&Path>) -> BTreeMap<String, LiveIfaceAddr> {
    if sysroot.is_some() {
        return BTreeMap::new();
    }
    static CACHE: OnceLock<Mutex<TtlCache<BTreeMap<String, LiveIfaceAddr>>>> = OnceLock::new();
    let mtx = CACHE.get_or_init(|| Mutex::new(TtlCache::new()));
    let now = monotonic_ms();
    {
        let g = mtx.lock().unwrap();
        if let Some(ref val) = g.value {
            if now.saturating_sub(g.fetched_ms) < 2000 {
                return val.clone();
            }
        }
    }
    let map = {
        #[cfg(target_os = "linux")]
        {
            match zwrt_netd::netlink::RtNetlinkSocket::open() {
                Ok(mut sock) => {
                    let links = sock.dump_links().unwrap_or_default();
                    let addrs = sock
                        .dump_addrs(zwrt_netd::netlink::AF_UNSPEC)
                        .unwrap_or_default();
                    let routes = sock
                        .dump_routes(zte_sys::libc_ffi::AF_INET as u8)
                        .unwrap_or_default();
                    let mut m = iface_addrs_from_rtnetlink(&links, &addrs, &routes);
                    for l in &links {
                        if (l.flags & zwrt_netd::netlink::IFF_POINTOPOINT) != 0 {
                            let dev = l.name.split('@').next().unwrap_or(&l.name);
                            if let Some(entry) = m.get_mut(dev) {
                                if entry.gateway.is_empty() {
                                    if let Some(peer) = ioctl_get_peer_ipv4(dev) {
                                        entry.gateway = peer;
                                    }
                                }
                            }
                        }
                    }
                    m
                }
                Err(_) => BTreeMap::new(),
            }
        }
        #[cfg(not(target_os = "linux"))]
        {
            BTreeMap::new()
        }
    };
    let mut g = mtx.lock().unwrap();
    g.fetched_ms = monotonic_ms();
    g.value = Some(map.clone());
    map
}

/// Zero-fork in-process `sqm-npu-ctl status` JSON (42+ real SNI/DPI app hits, `active_apps`
/// per-device attribution via `ZTE_NPU_CTL_IOC_SQM_MAC_SNAP`, 8-queue counters, autorate RTT).
pub fn fetch_sqm_status_json(sysroot: Option<&Path>) -> Option<String> {
    if sysroot.is_some() {
        return None;
    }
    cached_string(&CACHE_SQM_STATUS, TTL_SQM_STATUS_MS, || {
        let s = zte_sqm_ctl::json_views::status_json_linux()?;
        is_valid_json_obj(&s).then_some(s)
    })
}

/// Pure sysfs 1 Hz WAN throughput ring buffer (90 seconds, zero forks, zero NAND writes).
struct WanHistoryRing {
    last_dev: String,
    last_ms: u64,
    last_rx: u64,
    last_tx: u64,
    samples: VecDeque<(u64, u64, u64)>, // (ts_sec, rx_bps, tx_bps)
}

fn read_netdev_bytes(dev: &str) -> Option<(u64, u64)> {
    let rx = fs::read_to_string(format!("/sys/class/net/{dev}/statistics/rx_bytes"))
        .ok()?
        .trim()
        .parse::<u64>()
        .ok()?;
    let tx = fs::read_to_string(format!("/sys/class/net/{dev}/statistics/tx_bytes"))
        .ok()?
        .trim()
        .parse::<u64>()
        .ok()?;
    Some((rx, tx))
}

fn wan_ring() -> &'static Mutex<WanHistoryRing> {
    static RING: OnceLock<Mutex<WanHistoryRing>> = OnceLock::new();
    RING.get_or_init(|| {
        Mutex::new(WanHistoryRing {
            last_dev: String::new(),
            last_ms: 0,
            last_rx: 0,
            last_tx: 0,
            samples: VecDeque::with_capacity(96),
        })
    })
}

/// Sample one 1 Hz WAN throughput point directly from `/sys/class/net/{pppoe-wan,pon}/statistics`.
pub fn sample_wan_throughput_tick(sysroot: Option<&Path>) {
    if sysroot.is_some() {
        return;
    }
    let (dev, rx, tx) = if let Some((r, t)) = read_netdev_bytes("pppoe-wan") {
        ("pppoe-wan", r, t)
    } else if let Some((r, t)) = read_netdev_bytes("pon") {
        ("pon", r, t)
    } else {
        return;
    };
    let now_ms = monotonic_ms();
    let ts = realtime_sec();
    let mut g = wan_ring().lock().unwrap();
    if g.last_dev == dev && g.last_ms > 0 && now_ms > g.last_ms {
        let dt_ms = now_ms - g.last_ms;
        if dt_ms >= 250 {
            // Store bits per second (bytes * 8000 / dt_ms) to match home wan.rx_bps/tx_bps!
            let rx_bps = rx.saturating_sub(g.last_rx).saturating_mul(8000) / dt_ms;
            let tx_bps = tx.saturating_sub(g.last_tx).saturating_mul(8000) / dt_ms;
            if g.samples.len() >= 90 {
                g.samples.pop_front();
            }
            g.samples.push_back((ts, rx_bps, tx_bps));
        }
    }
    g.last_dev = dev.to_string();
    g.last_ms = now_ms;
    g.last_rx = rx;
    g.last_tx = tx;
}

/// Export the rolling 90s WAN throughput history as a compact JSON array.
pub fn export_wan_history_json(sysroot: Option<&Path>) -> Option<String> {
    if sysroot.is_some() {
        return None;
    }
    let g = wan_ring().lock().unwrap();
    if g.samples.is_empty() {
        return None;
    }
    let mut s = String::with_capacity(g.samples.len() * 44 + 8);
    s.push('[');
    for (idx, (ts, rx, tx)) in g.samples.iter().enumerate() {
        if idx > 0 {
            s.push(',');
        }
        s.push_str(&format!("{{\"ts\":{ts},\"rx_bps\":{rx},\"tx_bps\":{tx}}}"));
    }
    s.push(']');
    Some(s)
}

fn ping_once_ms(target: &str) -> Option<f64> {
    let (code, text, _) =
        run_cmd_capture_timeout("ping", &["-c", "1", "-W", "1", target], 1800).ok()?;
    if code != 0 {
        return None;
    }
    let idx = text.find("time=")?;
    let rest = &text[idx + 5..];
    let tok = rest.split_ascii_whitespace().next()?;
    tok.trim_end_matches("ms").parse::<f64>().ok()
}

/// Parallel 4-target latency radar (cached 12s, on-demand endpoint only).
pub fn fetch_latency_radar_json(sysroot: Option<&Path>) -> String {
    if sysroot.is_some() {
        return "{\"targets\":[]}".to_string();
    }
    static CACHE: OnceLock<Mutex<TtlCache<String>>> = OnceLock::new();
    cached_string(&CACHE, 12_000, || {
        let addrs = fetch_live_iface_addrs(None);
        let wan_gw = addrs
            .get("pppoe-wan")
            .map(|a| a.gateway.clone())
            .filter(|g| !g.is_empty());
        let has_xfrm = Path::new("/sys/class/net/xfrm0").exists();
        let mut specs: Vec<(&'static str, String)> = Vec::new();
        if let Some(gw) = wan_gw {
            specs.push(("宽带网关", gw));
        }
        specs.push(("阿里 DNS", "223.5.5.5".to_string()));
        specs.push(("腾讯 DNS", "119.29.29.29".to_string()));
        if has_xfrm {
            specs.push(("IPsec 隧道", "10.250.0.1".to_string()));
        } else {
            specs.push(("Cloudflare", "1.1.1.1".to_string()));
        }

        let handles: Vec<_> = specs
            .into_iter()
            .map(|(label, ip)| {
                std::thread::spawn(move || {
                    let rtt = ping_once_ms(&ip);
                    (label, ip, rtt)
                })
            })
            .collect();

        let mut out = String::from("{\"targets\":[");
        for (i, h) in handles.into_iter().enumerate() {
            if let Ok((label, ip, rtt)) = h.join() {
                if i > 0 {
                    out.push(',');
                }
                match rtt {
                    Some(ms) => out.push_str(&format!(
                        "{{\"label\":\"{label}\",\"host\":\"{ip}\",\"ok\":true,\"rtt_ms\":{ms:.2}}}"
                    )),
                    None => out.push_str(&format!(
                        "{{\"label\":\"{label}\",\"host\":\"{ip}\",\"ok\":false,\"rtt_ms\":null}}"
                    )),
                }
            }
        }
        out.push_str("]}");
        Some(out)
    })
    .unwrap_or_else(|| "{\"targets\":[]}".to_string())
}

/// Apply real OpenWrt UCI commands (`uci set ...`, `uci commit <pkg>`) and optional reload
/// strictly when running on real hardware (`sysroot.is_none()`).
pub fn apply_uci_live(
    sysroot: Option<&Path>,
    pkg: &str,
    sets: &[(&str, String)],
    reload_args: Option<(&str, &[&str])>,
) -> Result<(), String> {
    if sysroot.is_some() {
        return Ok(());
    }
    for (key, val) in sets {
        let arg = format!("{key}={val}");
        let status = Command::new("uci")
            .args(["set", &arg])
            .env_remove("LD_PRELOAD")
            .status()
            .map_err(|e| format!("uci set {key}: {e}"))?;
        if !status.success() {
            return Err(format!("uci set {key} exited non-zero"));
        }
    }
    let commit = Command::new("uci")
        .args(["commit", pkg])
        .env_remove("LD_PRELOAD")
        .status()
        .map_err(|e| format!("uci commit {pkg}: {e}"))?;
    if !commit.success() {
        return Err(format!("uci commit {pkg} failed"));
    }
    if let Some((prog, args)) = reload_args {
        let _ = Command::new(prog)
            .args(args)
            .env_remove("LD_PRELOAD")
            .spawn();
    }
    invalidate_live_caches_for_pkg(pkg);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{Ipv4Addr, Ipv6Addr};
    use zwrt_netd::netlink::NlMsgBuilder;

    #[test]
    fn parse_real_ponctl_output_extracts_o5_ddm_and_omci() {
        let sample = r#"=== ZTE ZX279133 Native PON Status (ABI v2) ===
Model / Factory SN : ZTE ZXEN G100S-17N3 (V3.0) / 3E862006B6FA5724
PON Mode / State   : xgpon -> O5 (Operation) (init=1, tx_laser=1)
Signal / SerDes    : LOS=0 OPSD=N/A PLL=1 CDR=1 SYNC=1 (oem-xgpon)
ONU-ID / EqD       : 5 (0x5) / 598372
Active SN / LOID   : ZTEGDB87E423 / 1000026081676784 (auth=authenticated)
Optical GN28L95    : RX=-9.02 dBm TX=2.04 dBm Bias=9.95 mA Temp=45.67 C Vcc=3.320 V (already_calibrated)
Datapath / Netdevs : service_ready=1 flows=5 | pon(up, mac=00:6b:6f:a5:72:54, carrier=1, rx=437981, tx=273190)
Daemon Status      : {"olt_vendor_id":"HWTC","vlan_ids":[41,45,43,46,1]}
Daemon Datapath    : {"service_ready":true,"count":5,"candidates":[]}
"#;
        let p = parse_ponctl_output(sample);
        assert_eq!(p.mode, "xgpon");
        assert_eq!(p.o_state, "O5");
        assert_eq!(p.o_state_label, "O5 (Operation)");
        assert_eq!(p.onu_id, Some(5));
        assert_eq!(p.eqd, Some(598372));
        assert_eq!(p.los, Some(false));
        assert_eq!(p.tx_laser, Some(true));
        assert_eq!(p.bosa_model, "GN28L95");
        assert!((p.rx_dbm.unwrap() - (-9.02)).abs() < 0.001);
        assert!((p.tx_dbm.unwrap() - 2.04).abs() < 0.001);
        assert!((p.bias_ma.unwrap() - 9.95).abs() < 0.001);
        assert!((p.temp_c.unwrap() - 45.67).abs() < 0.001);
        assert!((p.voltage_v.unwrap() - 3.320).abs() < 0.001);
        assert_eq!(p.pon_mac, "00:6b:6f:a5:72:54");
        assert!(p.daemon_status_json.unwrap().contains("HWTC"));
        assert!(p.daemon_datapath_json.unwrap().contains("\"count\":5"));
    }

    #[test]
    fn live_hw_cache_ttls_and_explicit_invalidation_reduce_overhead() {
        use std::sync::atomic::{AtomicUsize, Ordering};

        assert_eq!(TTL_PON_HOME_MS, 4_000);
        assert_eq!(TTL_NPU_STATUS_MS, 5_000);
        assert_eq!(TTL_WIFI7_STATUS_MS, 15_000);
        assert_eq!(TTL_LOWLAT_STATUS_MS, 10_000);
        assert_eq!(TTL_SQM_STATUS_MS, 5_000);

        static TEST_CELL: OnceLock<Mutex<TtlCache<String>>> = OnceLock::new();
        static CALLS: AtomicUsize = AtomicUsize::new(0);
        fn mock_fetch() -> Option<String> {
            let n = CALLS.fetch_add(1, Ordering::SeqCst) + 1;
            Some(format!("{{\"seq\":{n}}}"))
        }

        let v1 = cached_string(&TEST_CELL, 60_000, mock_fetch).unwrap();
        let v2 = cached_string(&TEST_CELL, 60_000, mock_fetch).unwrap();
        assert_eq!(v1, "{\"seq\":1}");
        assert_eq!(v2, "{\"seq\":1}");
        assert_eq!(CALLS.load(Ordering::SeqCst), 1);

        clear_string_cache(&TEST_CELL);
        let v3 = cached_string(&TEST_CELL, 60_000, mock_fetch).unwrap();
        assert_eq!(v3, "{\"seq\":2}");
        assert_eq!(CALLS.load(Ordering::SeqCst), 2);
    }

    #[test]
    fn nl80211_station_and_survey_tlv_parser_decodes_wifi7_mlo_and_rates() {
        // Build synthetic CTRL_CMD_GETFAMILY reply
        let mut fam_msg = NlMsgBuilder::new(GENL_ID_CTRL, 0, 1);
        fam_msg.push_struct(&GenlMsgHdr {
            cmd: 1,
            version: 2,
            reserved: 0,
        });
        fam_msg.put_attr_u16(CTRL_ATTR_FAMILY_ID, 29);
        assert_eq!(parse_nl80211_family_id(&fam_msg.finish()), Some(29));

        // Build synthetic NL80211_CMD_NEW_SURVEY_RESULTS with IN_USE + NOISE (-96 dBm)
        let mut surv = NlMsgBuilder::new(29, 0, 2);
        surv.push_struct(&GenlMsgHdr {
            cmd: NL80211_CMD_NEW_SURVEY_RESULTS,
            version: 1,
            reserved: 0,
        });
        let s_nest = surv.begin_nested(NL80211_ATTR_SURVEY_INFO);
        surv.put_attr(NL80211_SURVEY_INFO_IN_USE, &[]);
        surv.put_attr(NL80211_SURVEY_INFO_NOISE, &[(-96i8) as u8]);
        surv.end_nested(s_nest);
        let mut in_use_n = None;
        let mut any_n = None;
        parse_nl80211_survey_noise(&surv.finish(), &mut in_use_n, &mut any_n);
        assert_eq!(in_use_n, Some(-96));

        // Build synthetic NL80211_CMD_NEW_STATION for Wi-Fi 7 MLO STA (EHT-MCS 13, 2882.4 Mbps)
        let mut sta = NlMsgBuilder::new(29, 0, 3);
        sta.push_struct(&GenlMsgHdr {
            cmd: NL80211_CMD_NEW_STATION,
            version: 1,
            reserved: 0,
        });
        sta.put_attr(NL80211_ATTR_MAC, &[0x32, 0x5a, 0x17, 0x4a, 0xa1, 0x6a]);
        sta.put_attr(NL80211_ATTR_MLD_ADDR, &[0x32, 0x5a, 0x17, 0x4a, 0xa1, 0x6a]);
        let si = sta.begin_nested(NL80211_ATTR_STA_INFO);
        sta.put_attr(NL80211_STA_INFO_SIGNAL_AVG, &[(-43i8) as u8]);
        let rx = sta.begin_nested(NL80211_STA_INFO_RX_BITRATE);
        sta.put_attr_u32(NL80211_RATE_INFO_BITRATE32, 28824); // 2882.4 Mbps
        sta.put_attr(NL80211_RATE_INFO_EHT_MCS, &[13]);
        sta.end_nested(rx);
        let tx = sta.begin_nested(NL80211_STA_INFO_TX_BITRATE);
        sta.put_attr_u32(NL80211_RATE_INFO_BITRATE32, 24020); // 2402.0 Mbps
        sta.put_attr(NL80211_RATE_INFO_EHT_MCS, &[11]);
        sta.end_nested(tx);
        sta.end_nested(si);
        let links = sta.begin_nested(NL80211_ATTR_MLO_LINKS);
        let l0 = sta.begin_nested(0);
        sta.put_attr(313, &[0]); // link_id 0
        sta.end_nested(l0);
        let l1 = sta.begin_nested(1);
        sta.put_attr(313, &[1]); // link_id 1
        sta.end_nested(l1);
        sta.end_nested(links);

        let mut map = BTreeMap::new();
        parse_nl80211_stations(&sta.finish(), "zte-mld0", in_use_n, &mut map);
        let info = map.get("32:5a:17:4a:a1:6a").expect("parsed Wi-Fi 7 MLO STA");
        assert!(info.is_wireless);
        assert!(info.mld_sta);
        assert_eq!(info.ifname, "zte-mld0");
        assert_eq!(info.signal_dbm, Some(-43));
        assert_eq!(info.noise_dbm, Some(-96));
        assert_eq!(info.snr, Some(53));
        assert!((info.rx_rate_mbps.unwrap() - 2882.4).abs() < 0.05);
        assert!((info.tx_rate_mbps.unwrap() - 2402.0).abs() < 0.05);
        assert_eq!(info.wifi_standard, "Wi-Fi 7 MLO");
    }

    #[test]
    fn rtnetlink_neighbors_and_iface_addrs_join_zero_fork() {
        let links = vec![
            LinkInfo {
                ifindex: 4,
                name: "br-lan".into(),
                mtu: 1500,
                flags: 0x1043,
                up: true,
                running: true,
                lower_up: true,
                mac: None,
                master_ifindex: None,
                operstate: 6,
                kind: Some("bridge".into()),
            },
            LinkInfo {
                ifindex: 14,
                name: "pppoe-wan@pon".into(),
                mtu: 1492,
                flags: 0x10d1,
                up: true,
                running: true,
                lower_up: true,
                mac: None,
                master_ifindex: None,
                operstate: 6,
                kind: None,
            },
        ];
        let neighs = vec![
            NeighborInfo {
                ifindex: 4,
                family: 2,
                state: NUD_REACHABLE,
                dst: Some(IpAddrKind::V4(Ipv4Addr::new(192, 168, 10, 50))),
                lladdr: Some([0xaa, 0xbb, 0xcc, 0x11, 0x22, 0x33]),
                vlan: None,
                master: None,
            },
            NeighborInfo {
                ifindex: 4,
                family: 2,
                state: NUD_FAILED,
                dst: Some(IpAddrKind::V4(Ipv4Addr::new(192, 168, 10, 99))),
                lladdr: Some([0x11, 0x22, 0x33, 0x44, 0x55, 0x66]),
                vlan: None,
                master: None,
            },
        ];
        let rows = neighbors_from_rtnetlink(&links, &neighs);
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].ip, "192.168.10.50");
        assert_eq!(rows[0].device, "br-lan");
        assert_eq!(rows[0].mac, "aa:bb:cc:11:22:33");
        assert_eq!(rows[0].state, "REACHABLE");
        assert_eq!(rows[0].family, "ipv4");

        let addrs = vec![
            AddrInfo {
                ifindex: 14,
                family: 2,
                prefix_len: 32,
                addr: IpAddrKind::V4(Ipv4Addr::new(100, 110, 136, 108)),
                label: None,
            },
            AddrInfo {
                ifindex: 14,
                family: 10,
                prefix_len: 64,
                addr: IpAddrKind::V6("fe80::1".parse::<Ipv6Addr>().unwrap()),
                label: None,
            },
            AddrInfo {
                ifindex: 14,
                family: 10,
                prefix_len: 64,
                addr: IpAddrKind::V6("240e:3b0::1".parse::<Ipv6Addr>().unwrap()),
                label: None,
            },
        ];
        let routes = vec![RouteInfo {
            family: 2,
            table: RT_TABLE_MAIN,
            dst_len: 0,
            protocol: 3,
            dst: None,
            gateway: Some(IpAddrKind::V4(Ipv4Addr::new(100, 110, 0, 1))),
            oif: Some(14),
            priority: Some(10),
        }];
        let map = iface_addrs_from_rtnetlink(&links, &addrs, &routes);
        let wan = map.get("pppoe-wan").expect("pppoe-wan addr");
        assert_eq!(wan.ipv4, "100.110.136.108/32");
        assert_eq!(wan.ipv6, "240e:3b0::1/64");
        assert_eq!(wan.gateway, "100.110.0.1");
    }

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
    #[test]
    fn live_olt_json_prefers_daemon_state_and_keeps_onu_list() {
        let state = r#"{"running":true,"pid":123,"status":{"制式名称":"GPON（2.5G下行 / 1.25G上行）","运行状态":"running","已初始化":true,"在线从光猫数":2,"已登记从光猫总数":2,"下行激光已开启":true,"光模块":{"发射光功率dBm":3.55,"接收光功率dBm":-40.0}},"onus":{"制式名称":"GPON","总数":2,"从光猫列表":[{"编号":1,"序列号":"ZTEGD293AF5C","状态":"桥接业务已下发"},{"编号":2,"序列号":"HWTCB359755E","状态":"桥接业务已下发"}]},"alarms":{"告警条数":0},"diag":{"光模块型号":"UX3326S"},"policy":{"客户端横向隔离":false},"updated_at":123}"#;
        let live = build_live_olt_json_from_state(state).expect("running state must flatten");
        assert!(live.starts_with('{') && live.ends_with('}'));
        assert!(live.contains("\"运行状态\":\"running\""));
        assert!(live.contains("\"在线从光猫数\":2"));
        assert!(live.contains("\"从光猫列表\":[{\"编号\":1"));
        assert!(live.contains("\"onus\":"));
        assert!(!live.contains("\"status\":"));
        assert!(is_valid_json_obj(&live));
        let stopped = state.replace("\"running\":true", "\"running\":false");
        assert!(build_live_olt_json_from_state(&stopped).is_none());
        assert!(build_live_olt_json_from_state("{}").is_none());
    }

}
