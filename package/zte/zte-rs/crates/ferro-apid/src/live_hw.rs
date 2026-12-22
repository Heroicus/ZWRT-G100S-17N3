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
use std::path::{Path, PathBuf};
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

const SFP_COMBO_SYSFS_PATHS: &[&str] = &[
    "/sys/devices/platform/soc/14f05000.spi/spi_master/spi1/spi1.0/sfp_combo",
    "/sys/bus/spi/devices/spi1.0/sfp_combo",
    "/sys/bus/spi/devices/spi0.0/sfp_combo",
];

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SfpComboState {
    pub supported: bool,
    pub mode: String,
    pub active: String,
    pub sfp_active: bool,
    pub present: bool,
    pub link: bool,
    pub speed_mbps: u64,
    pub sysfs_path: Option<PathBuf>,
}

pub fn is_valid_sfp_combo_mode(mode: &str) -> bool {
    matches!(
        mode,
        "auto"
            | "eth"
            | "sfp"
            | "sfp1g"
            | "hsgmii"
            | "hsgmii_an"
            | "sgmii1g"
            | "sgmii1g_an"
            | "1000x_an"
            | "2500x_an"
            | "usxgmii"
            | "usxgmii_noan"
    )
}

pub fn parse_sfp_combo_text(text: &str, sysfs_path: Option<PathBuf>) -> SfpComboState {
    let mut mode = "none".to_string();
    let mut active = "eth".to_string();
    let mut present = false;
    let mut link = false;
    let mut speed_mbps = 0u64;
    for tok in text.split_ascii_whitespace() {
        if let Some(v) = tok.strip_prefix("mode=") {
            mode = v.to_string();
        } else if let Some(v) = tok.strip_prefix("active=") {
            active = v.to_string();
        } else if let Some(v) = tok.strip_prefix("present=") {
            present = v == "1";
        } else if let Some(v) = tok.strip_prefix("link=") {
            link = v == "1";
        } else if let Some(v) = tok.strip_prefix("speed=") {
            speed_mbps = v.parse::<u64>().unwrap_or(0);
        }
    }
    let supported = mode != "none" && !mode.is_empty();
    let sfp_active = supported && active == "sfp";
    SfpComboState {
        supported,
        mode,
        active,
        sfp_active,
        present: supported && present,
        link: supported && link,
        speed_mbps: if supported { speed_mbps } else { 0 },
        sysfs_path,
    }
}

pub fn read_sfp_combo_state(sysroot: Option<&Path>) -> Option<SfpComboState> {
    for rel in SFP_COMBO_SYSFS_PATHS {
        let p = match sysroot {
            Some(root) => root.join(rel.trim_start_matches('/')),
            None => PathBuf::from(rel),
        };
        if let Ok(sbuf) = fs::read_to_string(&p) {
            return Some(parse_sfp_combo_text(&sbuf, Some(p)));
        }
    }
    None
}

pub fn write_sfp_combo_mode(sysroot: Option<&Path>, mode: &str) -> Result<SfpComboState, String> {
    if !is_valid_sfp_combo_mode(mode) {
        return Err(format!("unsupported sfp_combo mode '{mode}'"));
    }
    let st = read_sfp_combo_state(sysroot)
        .ok_or_else(|| "sfp_combo sysfs attribute not present on this device".to_string())?;
    if !st.supported {
        return Err("SFP combo mux is not enabled on this board (mode=none)".to_string());
    }
    let path = st
        .sysfs_path
        .as_ref()
        .ok_or_else(|| "sfp_combo sysfs path unavailable".to_string())?;
    fs::write(path, format!("{mode}\n"))
        .map_err(|e| format!("failed to write '{}' to {}: {e}", mode, path.display()))?;
    invalidate_live_caches_for_pkg("network");
    Ok(read_sfp_combo_state(sysroot).unwrap_or(SfpComboState {
        mode: mode.to_string(),
        ..st
    }))
}

const L2BR_DEBUGFS_PATH: &str = "/sys/kernel/debug/zx279133-l2br";
const L2BR_EPON_UNTAGGED_PARAM: &str = "/sys/module/npu_pon/parameters/l2br_epon_untagged";
const L2BR_GPON_UNTAGGED_PARAM: &str = "/sys/module/npu_pon/parameters/l2br_gpon_untagged";

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct L2brDebugfsState {
    pub present: bool,
    pub ppu_armed: bool,
    pub d13u_armed: bool,
    pub active_count: u32,
    pub pon_active_count: u32,
    pub fdb_hw: u32,
    pub pon_bridge_devs: Vec<String>,
    pub reject_pon_omci_unmapped: Vec<String>,
    pub epon_untagged_param: Option<bool>,
    pub gpon_untagged_param: Option<bool>,
}

fn parse_module_bool(raw: &str) -> Option<bool> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "y" | "1" | "true" | "yes" | "on" => Some(true),
        "n" | "0" | "false" | "no" | "off" => Some(false),
        _ => None,
    }
}

fn resolve_hw_path(sysroot: Option<&Path>, abs: &str) -> PathBuf {
    match sysroot {
        Some(root) => root.join(abs.trim_start_matches('/')),
        None => PathBuf::from(abs),
    }
}

pub fn parse_l2br_debugfs_text(text: &str) -> L2brDebugfsState {
    let mut st = L2brDebugfsState {
        present: true,
        ..Default::default()
    };
    let mut header_pon_active: Option<u32> = None;
    let mut header_fdb_hw: Option<u32> = None;
    let mut slot_pon_count: u32 = 0;
    let mut slot_pon_fdb_hw: u32 = 0;

    for raw_line in text.lines() {
        let line = raw_line.trim();
        if line.is_empty() {
            continue;
        }
        if line.starts_with("slot[") {
            let mut is_pon_slot = false;
            let mut br_dev: Option<&str> = None;
            let mut slot_fdb: u32 = 0;
            for tok in line.split_ascii_whitespace() {
                if let Some(m) = tok.strip_prefix("mode=") {
                    if m.starts_with("pon") {
                        is_pon_slot = true;
                    }
                    if m == "pon-untagged" {
                        st.d13u_armed = true;
                    }
                } else if let Some(v) = tok.strip_prefix("pon=") {
                    if !v.is_empty() && v != "-" && v != "none" {
                        is_pon_slot = true;
                    }
                } else if let Some(v) = tok.strip_prefix("br=") {
                    br_dev = Some(v);
                } else if let Some(v) = tok.strip_prefix("fdb_hw=") {
                    slot_fdb = v.parse::<u32>().unwrap_or(0);
                }
            }
            if is_pon_slot {
                slot_pon_count = slot_pon_count.saturating_add(1);
                slot_pon_fdb_hw = slot_pon_fdb_hw.saturating_add(slot_fdb);
                if let Some(dev) = br_dev {
                    if !dev.is_empty() && !st.pon_bridge_devs.iter().any(|d| d == dev) {
                        st.pon_bridge_devs.push(dev.to_string());
                    }
                }
            }
            continue;
        }
        if line.starts_with("reject[") {
            let mut dev: Option<&str> = None;
            let mut reason: Option<&str> = None;
            for tok in line.split_ascii_whitespace() {
                if let Some(v) = tok.strip_prefix("dev=") {
                    dev = Some(v);
                } else if let Some(v) = tok.strip_prefix("reason=") {
                    reason = Some(v);
                }
            }
            if reason == Some("pon_omci_unmapped") {
                let d = dev.unwrap_or("br-wan-bridge");
                if !st.reject_pon_omci_unmapped.iter().any(|x| x == d) {
                    st.reject_pon_omci_unmapped.push(d.to_string());
                }
            }
            continue;
        }
        for tok in line.split_ascii_whitespace() {
            if let Some(v) = tok.strip_prefix("ppu_armed=") {
                st.ppu_armed = v == "1" || v.eq_ignore_ascii_case("true");
            } else if let Some(v) = tok.strip_prefix("d13u_armed=") {
                if v == "1" || v.eq_ignore_ascii_case("true") {
                    st.d13u_armed = true;
                }
            } else if let Some(v) = tok.strip_prefix("active_count=") {
                st.active_count = v.parse::<u32>().unwrap_or(0);
            } else if let Some(v) = tok.strip_prefix("pon_active_count=") {
                header_pon_active = v.parse::<u32>().ok();
            } else if let Some(v) = tok.strip_prefix("fdb_hw=") {
                header_fdb_hw = v.parse::<u32>().ok();
            }
        }
    }

    st.pon_active_count = header_pon_active.unwrap_or(slot_pon_count).max(slot_pon_count);
    st.fdb_hw = if slot_pon_fdb_hw > 0 {
        slot_pon_fdb_hw
    } else {
        header_fdb_hw.unwrap_or(0)
    };
    st
}

pub fn read_l2br_debugfs_state(sysroot: Option<&Path>) -> L2brDebugfsState {
    let epon_p = fs::read_to_string(resolve_hw_path(sysroot, L2BR_EPON_UNTAGGED_PARAM))
        .ok()
        .and_then(|s| parse_module_bool(&s));
    let gpon_p = fs::read_to_string(resolve_hw_path(sysroot, L2BR_GPON_UNTAGGED_PARAM))
        .ok()
        .and_then(|s| parse_module_bool(&s));
    let mut st = match fs::read_to_string(resolve_hw_path(sysroot, L2BR_DEBUGFS_PATH)) {
        Ok(txt) => parse_l2br_debugfs_text(&txt),
        Err(_) => L2brDebugfsState::default(),
    };
    st.epon_untagged_param = epon_p;
    st.gpon_untagged_param = gpon_p;
    st
}

/// Enable `l2br_epon_untagged` and `l2br_gpon_untagged` on `npu_pon` if the sysfs
/// parameters exist and are not already enabled. Kernel `module_param_cb` automatically
/// schedules a live L2 bridge resync with zero reboot or replug required.
pub fn enable_l2br_untagged_params(sysroot: Option<&Path>) -> (bool, bool) {
    let enable_one = |abs: &str| -> bool {
        let p = resolve_hw_path(sysroot, abs);
        let cur = match fs::read_to_string(&p) {
            Ok(s) => parse_module_bool(&s),
            Err(_) => return false,
        };
        if cur == Some(true) {
            return true;
        }
        fs::write(&p, "Y\n").is_ok()
    };
    (
        enable_one(L2BR_EPON_UNTAGGED_PARAM),
        enable_one(L2BR_GPON_UNTAGGED_PARAM),
    )
}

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
/// child process if it hangs. Returns `(exit_code, stdout, stderr, timed_out)` and preserves
/// any partial stdout/stderr collected before timeout (critical for `traceroute` / `ping`).
pub fn run_cmd_capture_timeout_partial(
    program: &str,
    args: &[&str],
    timeout_ms: u64,
) -> Result<(i32, String, String, bool), String> {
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
    let code = if timed_out {
        124
    } else {
        status.and_then(|s| s.code()).unwrap_or(-1)
    };
    Ok((code, stdout, stderr, timed_out))
}

/// Execute an external command with a hard wall-clock deadline (`timeout_ms`), killing the
/// child process if it hangs so API worker threads can never be wedged by stuck write commands.
pub fn run_cmd_capture_timeout(
    program: &str,
    args: &[&str],
    timeout_ms: u64,
) -> Result<(i32, String, String), String> {
    let (code, stdout, stderr, timed_out) =
        run_cmd_capture_timeout_partial(program, args, timeout_ms)?;
    if timed_out {
        return Err(format!("{program} timed out after {timeout_ms}ms"));
    }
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
        "wireless" | "zte_mesh" | "zmesh" | "prplmesh" | "zte_roam" => {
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
        if a.has_default != b.has_default {
            return a.has_default;
        }
        if a.has_default && a.route_metric != b.route_metric {
            return a.route_metric < b.route_metric;
        }
        if a.legacy_rank != b.legacy_rank {
            return a.legacy_rank > b.legacy_rank;
        }
        return a.name < b.name;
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

fn is_excluded_non_wan_dev(name: &str) -> bool {
    name.is_empty()
        || name == "lo"
        || name == "eth0"
        || name == "br-lan"
        || name.starts_with("br-")
        || name.starts_with("xfrm")
        || name.starts_with("wg")
        || name.starts_with("tun")
        || name.starts_with("tap")
        || name.starts_with("docker")
        || name.starts_with("veth")
        || name.starts_with("fttr")
        || name.starts_with("zte-mld")
        || name.starts_with("wlan")
        || name.starts_with("phy")
        || name.starts_with("ra")
        || name.starts_with("apcli")
}

fn unquote_uci_tok(tok: &str) -> &str {
    let t = tok.trim();
    if t.len() >= 2
        && ((t.starts_with('\'') && t.ends_with('\''))
            || (t.starts_with('"') && t.ends_with('"')))
    {
        &t[1..t.len() - 1]
    } else {
        t
    }
}

/// Parse configured WAN devices (`option`/`list` `device` or `ifname`) from `/etc/config/network`
/// across `config interface 'wan'` (and numbered/suffixed WAN sections such as `wan6`, `wan1`).
fn parse_uci_wan_devices(network_uci: &str) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    let mut in_wan = false;
    let mut sec_disabled = false;
    let mut sec_devs: Vec<String> = Vec::new();

    let flush = |in_wan: bool, sec_disabled: bool, sec_devs: &mut Vec<String>, out: &mut Vec<String>| {
        if in_wan && !sec_disabled {
            for d in sec_devs.drain(..) {
                if !out.iter().any(|e| e == &d) {
                    out.push(d);
                }
            }
        } else {
            sec_devs.clear();
        }
    };

    for raw_line in network_uci.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let mut parts = line.split_ascii_whitespace();
        let Some(kw) = parts.next() else {
            continue;
        };
        if kw == "config" {
            flush(in_wan, sec_disabled, &mut sec_devs, &mut out);
            in_wan = false;
            sec_disabled = false;
            let stype = parts.next().map(unquote_uci_tok).unwrap_or("");
            let sname = parts.next().map(unquote_uci_tok).unwrap_or("");
            if stype == "interface"
                && (sname == "wan"
                    || sname.starts_with("wan_")
                    || (sname.starts_with("wan")
                        && sname[3..].chars().all(|c| c.is_ascii_digit())))
            {
                in_wan = true;
            }
            continue;
        }
        if !in_wan || (kw != "option" && kw != "list") {
            continue;
        }
        let Some(key_raw) = parts.next() else {
            continue;
        };
        let key = unquote_uci_tok(key_raw);
        let rest_start = line
            .find(key_raw)
            .map(|p| p + key_raw.len())
            .unwrap_or(line.len());
        let val_raw = line[rest_start..].trim();
        let val = unquote_uci_tok(val_raw);
        if key == "disabled" && matches!(val, "1" | "true" | "yes" | "on") {
            sec_disabled = true;
        } else if key == "device" || key == "ifname" {
            for tok in val.split_ascii_whitespace() {
                let dev = unquote_uci_tok(tok);
                if !dev.is_empty() && !dev.starts_with('@') && !is_excluded_non_wan_dev(dev) {
                    sec_devs.push(dev.to_string());
                }
            }
        }
    }
    flush(in_wan, sec_disabled, &mut sec_devs, &mut out);
    out
}

/// Scan `/proc/net/route` and return `(iface -> best_metric)` for all active IPv4 default routes.
fn parse_default_route_devs(rt_text: &str) -> BTreeMap<String, u32> {
    let mut out: BTreeMap<String, u32> = BTreeMap::new();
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
        let dev = toks[0];
        if dev.is_empty() {
            continue;
        }
        out.entry(dev.to_string())
            .and_modify(|m| {
                if metric < *m {
                    *m = metric;
                }
            })
            .or_insert(metric);
    }
    out
}

/// Identify a real physical / configured non-PON WAN interface (e.g. 2.5G `lan1`, `lan1.100`,
/// `wan`, `usb0`, `eth1`) while excluding internal DSA conduit `eth0` and non-WAN bridges/tunnels.
fn is_physical_wan(
    name: &str,
    uci_wan_devs: &[String],
    default_routes: &BTreeMap<String, u32>,
) -> bool {
    if is_excluded_non_wan_dev(name)
        || name == "pon"
        || name.starts_with("pon.")
        || name == "pppoe-wan"
        || name.starts_with("pppoe-mdial")
        || name.starts_with("mdial")
    {
        return false;
    }
    uci_wan_devs.iter().any(|d| d == name) || default_routes.contains_key(name)
}

fn select_home_wan_cand(
    dev_text: &str,
    route_text: &str,
    network_uci: &str,
    is_up_fn: impl Fn(&str) -> bool,
) -> Option<WanCand> {
    let uci_wan_devs = parse_uci_wan_devices(network_uci);
    let default_routes = parse_default_route_devs(route_text);
    let mut cands: Vec<WanCand> = Vec::new();
    let mut has_logical = false;

    for line in dev_text.lines() {
        let Some((left, right)) = line.split_once(':') else {
            continue;
        };
        let name = left.trim();
        if name.is_empty() || cands.len() >= 24 {
            continue;
        }
        let phys_wan = is_physical_wan(name, &uci_wan_devs, &default_routes);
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
        } else if phys_wan || name.starts_with("pon.") || name == "pon" || name == "eth0" {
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
        let up = is_up_fn(name);
        let legacy_rank = if kind == 0 {
            if phys_wan {
                if up { 8 } else { 5 }
            } else if name.starts_with("pon.") {
                if up { 7 } else { 2 }
            } else if name == "pon" {
                if up { 6 } else { 1 }
            } else if up {
                4
            } else {
                0
            }
        } else {
            has_logical = true;
            0
        };
        let (has_default, route_metric) = match default_routes.get(name) {
            Some(&m) => (true, m),
            None => (false, u32::MAX),
        };
        cands.push(WanCand {
            name: name.to_string(),
            rx_bytes: nums[0],
            tx_bytes: nums[8],
            route_metric,
            dial_idx,
            kind,
            legacy_rank,
            up,
            has_default,
        });
    }

    let mut best: Option<WanCand> = None;
    for c in cands {
        if has_logical && c.kind == 0 {
            continue;
        }
        if best.as_ref().map_or(true, |b| wan_cand_better(&c, b)) {
            best = Some(c);
        }
    }
    best
}

fn read_home_wan(snap: Option<&zte_pon_shm>, now_ms: u64) -> (String, bool, bool, u64, u64, u64, u64, Option<f64>) {
    let dev_text = fs::read_to_string("/proc/net/dev").unwrap_or_default();
    let rt_text = fs::read_to_string("/proc/net/route").unwrap_or_default();
    let network_uci = fs::read_to_string("/etc/config/network").unwrap_or_default();

    let Some(b) = select_home_wan_cand(&dev_text, &rt_text, &network_uci, |n| netdev_is_up(n, true))
    else {
        return (String::new(), false, false, 0, 0, 0, 0, read_autorate_rtt());
    };
    let (seed_rx, seed_tx) = snap
        .and_then(|s| {
            let count = (s.port_count as usize).min(ZTE_PON_SHM_MAX_PORTS).max(1);
            s.ports[..count]
                .iter()
                .find(|p| p.present != 0 && cstr_from_buf(&p.name) == b.name)
                .map(|p| (p.rx_bps, p.tx_bps))
        })
        .unwrap_or((0, 0));

    static RATE: OnceLock<Mutex<HomeWanRateState>> = OnceLock::new();
    let (rx_bps, tx_bps) = RATE
        .get_or_init(|| Mutex::new(HomeWanRateState::default()))
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .sample(&b.name, b.rx_bytes, b.tx_bytes, now_ms, seed_rx, seed_tx);

    (
        b.name,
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

fn is_pure_local_ap_brport(name: &str) -> bool {
    if name.is_empty() || !netdev_is_wireless(name) {
        return false;
    }
    let lo = name.to_ascii_lowercase();
    if lo.contains("wds")
        || lo.contains(".sta")
        || lo.contains("-sta")
        || lo.starts_with("apcli")
        || lo.starts_with("mesh")
        || lo.starts_with("fttr")
        || lo.contains("_bh")
        || lo.contains("-bh")
    {
        return false;
    }
    true
}

/// Collect local wireless MACs with `(ifname, associated)`.
/// `associated == true` comes strictly from live mac80211 debugfs `stations/` or `mt76/woe_tx`;
/// `associated == false` comes from bridge FDB (`brforward`) on pure local AP ports (hint only,
/// never treated as proof of active association or forced online).
fn collect_home_wifi_macs_with_ifnames() -> BTreeMap<[u8; 6], (String, bool)> {
    let mut macs: BTreeMap<[u8; 6], (String, bool)> = BTreeMap::new();
    let mut add_mac = |m: [u8; 6], ifname: &str, associated: bool| {
        if m == [0; 6] || m == [0xff; 6] {
            return;
        }
        if let Some((cur_ifn, cur_assoc)) = macs.get_mut(&m) {
            if associated && !*cur_assoc {
                *cur_assoc = true;
                if !ifname.is_empty() {
                    *cur_ifn = ifname.to_string();
                }
            } else if cur_ifn.is_empty() && !ifname.is_empty() {
                *cur_ifn = ifname.to_string();
            }
        } else if macs.len() < 512 {
            macs.insert(m, (ifname.to_string(), associated));
        }
    };

    // 1. Live mac80211 / MT7996 WOE debugfs stations (true association evidence)
    if let Ok(phys) = fs::read_dir("/sys/kernel/debug/ieee80211") {
        for phy in phys.flatten().take(8) {
            let pname = phy.file_name().to_string_lossy().to_string();
            if !pname.starts_with("phy") {
                continue;
            }
            if let Ok(nd_rd) = fs::read_dir(phy.path()) {
                for nd in nd_rd.flatten() {
                    let nd_name = nd.file_name().to_string_lossy().to_string();
                    let Some(ifn) = nd_name.strip_prefix("netdev:") else {
                        continue;
                    };
                    if !is_pure_local_ap_brport(ifn) {
                        continue;
                    }
                    if let Ok(st_rd) = fs::read_dir(nd.path().join("stations")) {
                        for st in st_rd.flatten() {
                            if let Some(m) = parse_mac_hex(&st.file_name().to_string_lossy()) {
                                add_mac(m, ifn, true);
                            }
                        }
                    }
                }
            }
            if let Ok(woe) = fs::read_to_string(phy.path().join("mt76/woe_tx")) {
                for line in woe.lines() {
                    if let Some(m) = parse_mac_hex(line.trim_start()) {
                        add_mac(m, "", true);
                    }
                }
            }
        }
    }

    // 2. Bridge FDB binary records (/sys/class/net/br-lan/brforward) on pure local AP ports only
    //    (excludes WDS/4addr/mesh/fttr backhaul ports; marked associated=false as forwarding hint only)
    let mut wifi_ports: BTreeMap<u16, String> = BTreeMap::new();
    if let Ok(rd) = fs::read_dir("/sys/class/net/br-lan/brif") {
        for ent in rd.flatten() {
            let name = ent.file_name().to_string_lossy().to_string();
            if name.starts_with('.') || !is_pure_local_ap_brport(&name) {
                continue;
            }
            if let Some(pno_s) =
                read_line_trimmed(&format!("/sys/class/net/br-lan/brif/{name}/port_no"))
            {
                let pno = u32::from_str_radix(pno_s.trim_start_matches("0x"), 16)
                    .or_else(|_| pno_s.parse::<u32>())
                    .unwrap_or(0);
                if pno > 0 && pno <= 0xffff {
                    wifi_ports.insert(pno as u16, name);
                }
            }
        }
    }
    if !wifi_ports.is_empty() {
        if let Ok(raw) = fs::read("/sys/class/net/br-lan/brforward") {
            for chunk in raw.chunks_exact(16).take(4096) {
                if chunk[7] != 0 {
                    // is_local
                    continue;
                }
                let pno = ((chunk[12] as u16) << 8) | (chunk[6] as u16);
                if let Some(ifn) = wifi_ports.get(&pno) {
                    let mut m = [0u8; 6];
                    m.copy_from_slice(&chunk[0..6]);
                    add_mac(m, ifn, false);
                }
            }
        }
    }
    macs
}

fn collect_home_wifi_macs() -> Vec<[u8; 6]> {
    let mut macs: Vec<[u8; 6]> = collect_home_wifi_macs_with_ifnames().into_keys().collect();
    // 3. Include remote Mesh / FTTR sub-node Wi-Fi stations reported by zmeshd
    for mac_s in crate::zmesh::fetch_mesh_remote_wifi_clients(None).keys() {
        if let Some(m) = parse_mac_hex(mac_s) {
            if macs.len() < 512 && !macs.contains(&m) {
                macs.push(m);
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
    if let Some(line) =
        read_line_trimmed("/sys/devices/platform/soc/19000000.ethernet/offload_summary")
            .or_else(|| read_line_trimmed("/sys/devices/platform/19000000.ethernet/offload_summary"))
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
    if let Some(sfp) = read_sfp_combo_state(None) {
        if sfp.supported {
            w.kv_bool("sfp_combo", true);
            w.kv_str("sfp_mode", &sfp.mode);
            w.kv_bool("sfp_active", sfp.sfp_active);
            w.kv_bool("sfp_present", sfp.present);
            w.kv_bool("sfp_link", sfp.link);
            w.kv_u64("sfp_speed", sfp.speed_mbps);
        } else {
            w.kv_bool("sfp_combo", false);
        }
    } else {
        w.kv_bool("sfp_combo", false);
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

fn parse_zwrt_olt_state_json(raw: &str, proc_root_for_pid_check: Option<&Path>) -> Option<String> {
    if raw.len() > 512 * 1024 || !is_valid_json_obj(raw) {
        return None;
    }
    if extract_json_value_raw(raw, "running") != Some("true") {
        return None;
    }
    if let Some(proc_root) = proc_root_for_pid_check {
        if let Some(pid_raw) = extract_json_value_raw(raw, "pid") {
            let pid = pid_raw.trim().parse::<u32>().ok()?;
            if pid == 0 {
                return None;
            }
            let pdir = proc_root.join(pid.to_string());
            if !pdir.exists() {
                return None;
            }
            if let Ok(st) = fs::read_to_string(pdir.join("status")) {
                if st.lines().any(|l| {
                    l.starts_with("State:") && l["State:".len()..].trim_start().starts_with('Z')
                }) {
                    return None;
                }
            }
        }
    }

    let status_raw = extract_json_value_raw(raw, "status")?.trim();
    if !is_valid_json_obj(status_raw) {
        return None;
    }
    let inner = status_raw[1..status_raw.len() - 1].trim();
    let mut out = String::with_capacity(raw.len() + 64);
    out.push('{');
    let mut has_fields = !inner.is_empty();
    if has_fields {
        out.push_str(inner);
    }
    for key in ["onus", "alarms", "diag", "policy"] {
        if let Some(val) = extract_json_value_raw(raw, key) {
            let vt = val.trim();
            if !vt.is_empty() {
                if has_fields {
                    out.push(',');
                }
                out.push('"');
                out.push_str(key);
                out.push_str("\":");
                out.push_str(vt);
                has_fields = true;
            }
        }
    }
    out.push('}');
    is_valid_json_obj(&out).then_some(out)
}

fn read_zwrt_olt_serve_state_json(sysroot: Option<&Path>) -> Option<String> {
    let state_path = match sysroot {
        Some(root) => root.join("var/run/zwrt-olt/state.json"),
        None => PathBuf::from("/var/run/zwrt-olt/state.json"),
    };
    let raw = fs::read_to_string(&state_path).ok()?;
    let proc_check = if sysroot.is_none() {
        Some(Path::new("/proc"))
    } else {
        None
    };
    parse_zwrt_olt_state_json(&raw, proc_check)
}

/// Zero-fork in-process `zwrt-olt` status JSON (FTTR OLT UX3326S optical DDM & ONU registry).
/// Prefers live `/var/run/zwrt-olt/state.json` emitted by running `zwrt-olt serve` (verified
/// against `/proc/<pid>` on live systems) before falling back to passive `zwrt_olt::status_json()`.
pub fn fetch_fttr_olt_json(sysroot: Option<&Path>) -> Option<String> {
    if sysroot.is_some() {
        return read_zwrt_olt_serve_state_json(sysroot);
    }
    static CACHE: OnceLock<Mutex<TtlCache<String>>> = OnceLock::new();
    cached_string(&CACHE, 3000, || {
        if let Some(live_state) = read_zwrt_olt_serve_state_json(None) {
            return Some(live_state);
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
const NL80211_CMD_GET_INTERFACE: u8 = 5;
#[cfg(any(target_os = "linux", test))]
const NL80211_CMD_NEW_INTERFACE: u8 = 7;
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
const NL80211_ATTR_IFTYPE: u16 = 5;
#[cfg(any(target_os = "linux", test))]
const NL80211_ATTR_MAC: u16 = 6;
#[cfg(any(target_os = "linux", test))]
const NL80211_IFTYPE_AP: u32 = 3;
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

#[cfg(any(target_os = "linux", test))]
const NLM_F_DUMP_INTR: u16 = 0x10;

#[cfg(any(target_os = "linux", test))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum NlDumpStep {
    Continue,
    Done,
    Interrupted,
    Error(i32),
}

/// Live per-client Wi-Fi telemetry collected 100% in-process via `nl80211` Generic Netlink
/// and `zte-pon` SHM/debugfs/brforward (zero `iwinfo`/`ubus` forks).
#[derive(Clone, Debug, Default)]
pub struct WifiClientInfo {
    pub is_wireless: bool,
    /// True only when backed by live `nl80211` STA / mac80211 debugfs / WOE association
    /// (false for bridge FDB-only forwarding hints).
    pub associated: bool,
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
fn parse_nl80211_iftype(buf: &[u8], expected_seq: u32) -> Option<Result<u32, i32>> {
    for (hdr, payload) in NlMsgIter::new(buf) {
        if expected_seq != 0 && hdr.nlmsg_seq != expected_seq {
            continue;
        }
        if hdr.nlmsg_type == NLMSG_ERROR {
            let err = if payload.len() >= 4 {
                i32::from_ne_bytes([payload[0], payload[1], payload[2], payload[3]])
            } else {
                -5
            };
            if err == 0 {
                continue;
            }
            return Some(Err(err));
        }
        if hdr.nlmsg_type == NLMSG_DONE {
            if payload.len() >= 4 {
                let err = i32::from_ne_bytes([payload[0], payload[1], payload[2], payload[3]]);
                if err < 0 {
                    return Some(Err(err));
                }
            }
            return Some(Err(-2));
        }
        if payload.len() < 4 || payload[0] != NL80211_CMD_NEW_INTERFACE {
            continue;
        }
        for (ty, val) in NlAttrIter::new(&payload[4..]) {
            if ty == NL80211_ATTR_IFTYPE && val.len() >= 4 {
                return Some(Ok(u32::from_ne_bytes([val[0], val[1], val[2], val[3]])));
            }
        }
    }
    None
}

#[cfg(any(target_os = "linux", test))]
fn parse_nl80211_survey_noise(
    buf: &[u8],
    expected_seq: u32,
    in_use_noise: &mut Option<i32>,
    any_noise: &mut Option<i32>,
) -> NlDumpStep {
    for (hdr, payload) in NlMsgIter::new(buf) {
        if expected_seq != 0 && hdr.nlmsg_seq != expected_seq {
            continue;
        }
        if (hdr.nlmsg_flags & NLM_F_DUMP_INTR) != 0 {
            return NlDumpStep::Interrupted;
        }
        if hdr.nlmsg_type == NLMSG_DONE {
            if payload.len() >= 4 {
                let err = i32::from_ne_bytes([payload[0], payload[1], payload[2], payload[3]]);
                if err < 0 {
                    return NlDumpStep::Error(err);
                }
            }
            return NlDumpStep::Done;
        }
        if hdr.nlmsg_type == NLMSG_ERROR {
            let err = if payload.len() >= 4 {
                i32::from_ne_bytes([payload[0], payload[1], payload[2], payload[3]])
            } else {
                -5
            };
            if err == 0 {
                continue;
            }
            return NlDumpStep::Error(err);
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
    NlDumpStep::Continue
}

#[cfg(any(target_os = "linux", test))]
fn parse_nl80211_stations(
    buf: &[u8],
    expected_seq: u32,
    ifname: &str,
    noise_dbm: Option<i32>,
    map: &mut BTreeMap<String, WifiClientInfo>,
) -> NlDumpStep {
    for (hdr, payload) in NlMsgIter::new(buf) {
        if expected_seq != 0 && hdr.nlmsg_seq != expected_seq {
            continue;
        }
        if (hdr.nlmsg_flags & NLM_F_DUMP_INTR) != 0 {
            return NlDumpStep::Interrupted;
        }
        if hdr.nlmsg_type == NLMSG_DONE {
            if payload.len() >= 4 {
                let err = i32::from_ne_bytes([payload[0], payload[1], payload[2], payload[3]]);
                if err < 0 {
                    return NlDumpStep::Error(err);
                }
            }
            return NlDumpStep::Done;
        }
        if hdr.nlmsg_type == NLMSG_ERROR {
            let err = if payload.len() >= 4 {
                i32::from_ne_bytes([payload[0], payload[1], payload[2], payload[3]])
            } else {
                -5
            };
            if err == 0 {
                continue;
            }
            return NlDumpStep::Error(err);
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
        entry.associated = true;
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
    NlDumpStep::Continue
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

        fn query_iftype(&mut self, fam_id: u16, ifindex: u32) -> Option<u32> {
            let seq = self.next_seq();
            let mut b = NlMsgBuilder::new(fam_id, NLM_F_REQUEST, seq);
            b.push_struct(&GenlMsgHdr {
                cmd: NL80211_CMD_GET_INTERFACE,
                version: 1,
                reserved: 0,
            });
            b.put_attr_u32(NL80211_ATTR_IFINDEX, ifindex);
            if !self.send(&b.finish()) {
                return None;
            }
            let mut buf = [0u8; 8192];
            for _ in 0..16 {
                let n = self.recv(&mut buf)?;
                if n == 0 {
                    return None;
                }
                if let Some(res) = parse_nl80211_iftype(&buf[..n], seq) {
                    return res.ok();
                }
            }
            None
        }

        fn query_noise_dbm(&mut self, fam_id: u16, ifindex: u32) -> (Option<i32>, NlDumpStep) {
            let seq = self.next_seq();
            let mut b = NlMsgBuilder::new(fam_id, NLM_F_REQUEST | NLM_F_DUMP, seq);
            b.push_struct(&GenlMsgHdr {
                cmd: NL80211_CMD_GET_SURVEY,
                version: 1,
                reserved: 0,
            });
            b.put_attr_u32(NL80211_ATTR_IFINDEX, ifindex);
            if !self.send(&b.finish()) {
                return (None, NlDumpStep::Error(-5));
            }
            let mut buf = vec![0u8; 32768];
            let mut in_use_noise = None;
            let mut any_noise = None;
            for _ in 0..256 {
                let Some(n) = self.recv(&mut buf) else {
                    return (None, NlDumpStep::Continue);
                };
                if n == 0 {
                    return (None, NlDumpStep::Continue);
                }
                match parse_nl80211_survey_noise(&buf[..n], seq, &mut in_use_noise, &mut any_noise)
                {
                    NlDumpStep::Continue => {}
                    NlDumpStep::Done => return (in_use_noise.or(any_noise), NlDumpStep::Done),
                    other => return (None, other),
                }
            }
            (None, NlDumpStep::Continue)
        }

        fn dump_stations(
            &mut self,
            fam_id: u16,
            ifindex: u32,
            ifname: &str,
            noise_dbm: Option<i32>,
            staged: &mut BTreeMap<String, WifiClientInfo>,
        ) -> NlDumpStep {
            let seq = self.next_seq();
            let mut b = NlMsgBuilder::new(fam_id, NLM_F_REQUEST | NLM_F_DUMP, seq);
            b.push_struct(&GenlMsgHdr {
                cmd: NL80211_CMD_GET_STATION,
                version: 1,
                reserved: 0,
            });
            b.put_attr_u32(NL80211_ATTR_IFINDEX, ifindex);
            if !self.send(&b.finish()) {
                return NlDumpStep::Error(-5);
            }
            let mut buf = vec![0u8; 32768];
            for _ in 0..512 {
                let Some(n) = self.recv(&mut buf) else {
                    return NlDumpStep::Continue;
                };
                if n == 0 {
                    return NlDumpStep::Continue;
                }
                match parse_nl80211_stations(&buf[..n], seq, ifname, noise_dbm, staged) {
                    NlDumpStep::Continue => {}
                    done_or_err => return done_or_err,
                }
            }
            NlDumpStep::Continue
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
            if !is_pure_local_ap_brport(ifn) {
                continue;
            }
            let ifindex = read_u64_file(&format!("/sys/class/net/{ifn}/ifindex"), 0) as u32;
            let ifindex = if ifindex != 0 {
                ifindex
            } else {
                ifname_to_index(ifn)
            };
            if ifindex == 0 {
                continue;
            }
            if sock.query_iftype(fam_id, ifindex) != Some(NL80211_IFTYPE_AP) {
                continue;
            }
            // Retry interrupted or timed-out dumps atomically (never merge partial dumps).
            let mut noise = None;
            for _attempt in 0..3 {
                let (n_opt, step) = sock.query_noise_dbm(fam_id, ifindex);
                match step {
                    NlDumpStep::Done => {
                        noise = n_opt;
                        break;
                    }
                    NlDumpStep::Error(_) => break,
                    NlDumpStep::Interrupted | NlDumpStep::Continue => {
                        if let Some(fresh) = GenlSock::open() {
                            sock = fresh;
                        } else {
                            break;
                        }
                    }
                }
            }
            for _attempt in 0..3 {
                let mut staged: BTreeMap<String, WifiClientInfo> = BTreeMap::new();
                let step = sock.dump_stations(fam_id, ifindex, ifn, noise, &mut staged);
                match step {
                    NlDumpStep::Done => {
                        for (k, v) in staged {
                            map.insert(k, v);
                        }
                        break;
                    }
                    NlDumpStep::Error(_) => break,
                    NlDumpStep::Interrupted | NlDumpStep::Continue => {
                        if let Some(fresh) = GenlSock::open() {
                            sock = fresh;
                        } else {
                            break;
                        }
                    }
                }
            }
        }
    }
}

fn collect_wifi_clients_uncached() -> BTreeMap<String, WifiClientInfo> {
    let mut map: BTreeMap<String, WifiClientInfo> = BTreeMap::new();

    // 1. Seed local wireless MACs from mac80211/WOE debugfs (associated=true) and pure-AP
    //    bridge FDB hints (associated=false, never forced online or blocking Mesh roaming).
    for (mac_bytes, (ifname, associated)) in collect_home_wifi_macs_with_ifnames() {
        let key = format_mac_bytes(&mac_bytes);
        map.entry(key).or_insert_with(|| WifiClientInfo {
            is_wireless: true,
            associated,
            ifname,
            ..Default::default()
        });
    }

    // 2. Discover active wireless netdevs from sysfs and query directly via `nl80211` Generic Netlink
    let mut ifaces: Vec<String> = Vec::new();
    if let Ok(entries) = fs::read_dir("/sys/class/net") {
        for ent in entries.flatten() {
            let name = ent.file_name().to_string_lossy().to_string();
            if !name.starts_with('.') && is_pure_local_ap_brport(&name) {
                ifaces.push(name);
            }
        }
    }
    ifaces.sort();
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
///
/// Piggybacks the in-memory 20s sliding-window `LiveAppsTracker` on each fresh hardware sample
/// (zero extra forks, zero extra ioctls, zero sampling when 0 viewers are connected).
pub fn fetch_sqm_status_json(sysroot: Option<&Path>) -> Option<String> {
    if sysroot.is_some() {
        return None;
    }
    cached_string(&CACHE_SQM_STATUS, TTL_SQM_STATUS_MS, || {
        let s = zte_sqm_ctl::json_views::status_json_linux()?;
        if !is_valid_json_obj(&s) {
            return None;
        }
        let now_ms = monotonic_ms();
        let mut tracker = live_apps_tracker().lock().unwrap_or_else(|e| e.into_inner());
        tracker.ingest_sqm_json(&s, now_ms);
        Some(s)
    })
}

/// Real-time active app sliding window TTL (20 seconds with zero delta -> immediately evicted).
pub const LIVE_APP_TTL_MS: u64 = 20_000;
/// Gap above which a reconnect is treated as a fresh baseline (`live_apps_warming=true`).
pub const LIVE_APP_RESYNC_GAP_MS: u64 = 60_000;
const MAX_LIVE_APPS: usize = 8;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct AppCounterBaseline {
    bytes: u64,
    hits: u64,
    active_sec: u64,
}

#[derive(Clone, Debug)]
struct LiveDeviceState {
    name: String,
    ip: String,
    mac: String,
    baseline: AppCounterBaseline,
    last_live_ms: u64,
    live_bps: u64,
    delta_bytes: u64,
    delta_hits: u64,
}

#[derive(Clone, Debug)]
struct LiveAppState {
    app_id: u16,
    cat_id: u64,
    app_name: String,
    name: String,
    queue: u64,
    baseline: AppCounterBaseline,
    last_live_ms: u64,
    live_bps: u64,
    delta_bytes: u64,
    delta_hits: u64,
    devices: BTreeMap<String, LiveDeviceState>,
}

#[derive(Clone, Debug)]
struct ParsedSqmDev {
    name: String,
    ip: String,
    mac: String,
    bytes: u64,
    hits: u64,
    active_sec: u64,
}

#[derive(Clone, Debug)]
struct ParsedSqmApp {
    app_id: u16,
    cat_id: u64,
    app_name: String,
    name: String,
    queue: u64,
    bytes: u64,
    hits: u64,
    active_sec: u64,
    devices: Vec<ParsedSqmDev>,
}

fn unescape_json_quoted(raw: &str) -> String {
    let trimmed = raw.trim();
    let inner = match trimmed.strip_prefix('"').and_then(|s| s.strip_suffix('"')) {
        Some(s) => s,
        None => return trimmed.to_string(),
    };
    if !inner.contains('\\') {
        return inner.to_string();
    }
    let mut out = String::with_capacity(inner.len());
    let mut chars = inner.chars();
    while let Some(c) = chars.next() {
        if c != '\\' {
            out.push(c);
            continue;
        }
        match chars.next() {
            Some('"') => out.push('"'),
            Some('\\') => out.push('\\'),
            Some('/') => out.push('/'),
            Some('n') => out.push('\n'),
            Some('r') => out.push('\r'),
            Some('t') => out.push('\t'),
            Some('b') => out.push('\u{0008}'),
            Some('f') => out.push('\u{000C}'),
            Some('u') => {
                let mut hex = String::with_capacity(4);
                for _ in 0..4 {
                    if let Some(h) = chars.next() {
                        hex.push(h);
                    }
                }
                if let Ok(cp) = u32::from_str_radix(&hex, 16) {
                    if let Some(ch) = char::from_u32(cp) {
                        out.push(ch);
                    }
                }
            }
            Some(other) => out.push(other),
            None => break,
        }
    }
    out
}

fn json_field_str(obj: &str, key: &str) -> String {
    extract_json_value_raw(obj, key)
        .map(unescape_json_quoted)
        .unwrap_or_default()
}

fn json_field_u64(obj: &str, key: &str) -> u64 {
    extract_json_value_raw(obj, key)
        .and_then(|raw| raw.trim().trim_matches('"').parse::<u64>().ok())
        .unwrap_or(0)
}

fn iter_json_array_objects(arr_json: &str) -> Vec<&str> {
    let bytes = arr_json.as_bytes();
    let mut out = Vec::new();
    let mut i = 0usize;
    let mut arr_depth = 0usize;
    let mut obj_depth = 0usize;
    let mut obj_start: Option<usize> = None;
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
            b'"' => in_str = true,
            b'[' => arr_depth += 1,
            b']' => {
                arr_depth = arr_depth.saturating_sub(1);
                if arr_depth == 0 {
                    break;
                }
            }
            b'{' => {
                if arr_depth == 1 && obj_depth == 0 {
                    obj_start = Some(i);
                }
                obj_depth += 1;
            }
            b'}' => {
                obj_depth = obj_depth.saturating_sub(1);
                if arr_depth == 1 && obj_depth == 0 {
                    if let Some(s) = obj_start.take() {
                        out.push(&arr_json[s..=i]);
                    }
                }
            }
            _ => {}
        }
        i += 1;
    }
    out
}

fn parse_sqm_active_apps(sqm_json: &str) -> Vec<ParsedSqmApp> {
    let Some(arr_raw) = extract_json_value_raw(sqm_json, "active_apps") else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for obj in iter_json_array_objects(arr_raw) {
        let app_id_u64 = json_field_u64(obj, "app_id");
        if app_id_u64 == 0 || app_id_u64 > u16::MAX as u64 {
            continue;
        }
        let mut devices = Vec::new();
        if let Some(devs_raw) = extract_json_value_raw(obj, "devices") {
            for dobj in iter_json_array_objects(devs_raw) {
                devices.push(ParsedSqmDev {
                    name: json_field_str(dobj, "name"),
                    ip: json_field_str(dobj, "ip"),
                    mac: json_field_str(dobj, "mac"),
                    bytes: json_field_u64(dobj, "bytes"),
                    hits: json_field_u64(dobj, "hits"),
                    active_sec: json_field_u64(dobj, "active_sec"),
                });
            }
        }
        out.push(ParsedSqmApp {
            app_id: app_id_u64 as u16,
            cat_id: json_field_u64(obj, "cat_id"),
            app_name: json_field_str(obj, "app_name"),
            name: json_field_str(obj, "name"),
            queue: json_field_u64(obj, "queue"),
            bytes: json_field_u64(obj, "bytes"),
            hits: json_field_u64(obj, "hits"),
            active_sec: json_field_u64(obj, "active_sec"),
            devices,
        });
    }
    out
}

fn device_tracker_key(dev: &ParsedSqmDev) -> String {
    let mac = dev.mac.trim();
    if !mac.is_empty() {
        return mac.to_ascii_lowercase();
    }
    let ip = dev.ip.trim();
    if !ip.is_empty() {
        return format!("ip:{ip}");
    }
    format!("name:{}", dev.name.trim())
}

struct LiveAppsTracker {
    last_sample_ms: u64,
    warming: bool,
    apps: BTreeMap<u16, LiveAppState>,
}

impl LiveAppsTracker {
    fn new() -> Self {
        Self {
            last_sample_ms: 0,
            warming: true,
            apps: BTreeMap::new(),
        }
    }

    fn ingest_sqm_json(&mut self, sqm_json: &str, now_ms: u64) {
        let parsed = parse_sqm_active_apps(sqm_json);
        let is_cold_or_gap = self.last_sample_ms == 0
            || now_ms < self.last_sample_ms
            || now_ms.saturating_sub(self.last_sample_ms) > LIVE_APP_RESYNC_GAP_MS;

        if is_cold_or_gap {
            // Cold start or reconnect after >60s idle: capture cumulative baseline ONLY,
            // never surface historical apps from hours ago!
            self.apps.clear();
            self.last_sample_ms = now_ms;
            self.warming = true;
            for app in parsed {
                let mut devs = BTreeMap::new();
                for d in app.devices {
                    let key = device_tracker_key(&d);
                    devs.insert(
                        key,
                        LiveDeviceState {
                            name: d.name,
                            ip: d.ip,
                            mac: d.mac,
                            baseline: AppCounterBaseline {
                                bytes: d.bytes,
                                hits: d.hits,
                                active_sec: d.active_sec,
                            },
                            last_live_ms: 0,
                            live_bps: 0,
                            delta_bytes: 0,
                            delta_hits: 0,
                        },
                    );
                }
                self.apps.insert(
                    app.app_id,
                    LiveAppState {
                        app_id: app.app_id,
                        cat_id: app.cat_id,
                        app_name: app.app_name,
                        name: app.name,
                        queue: app.queue,
                        baseline: AppCounterBaseline {
                            bytes: app.bytes,
                            hits: app.hits,
                            active_sec: app.active_sec,
                        },
                        last_live_ms: 0,
                        live_bps: 0,
                        delta_bytes: 0,
                        delta_hits: 0,
                        devices: devs,
                    },
                );
            }
            return;
        }

        let dt_ms = now_ms.saturating_sub(self.last_sample_ms);
        if dt_ms == 0 {
            return;
        }
        self.last_sample_ms = now_ms;
        self.warming = false;

        let mut seen_app_ids = Vec::with_capacity(parsed.len());
        for app in parsed {
            seen_app_ids.push(app.app_id);
            let cur_base = AppCounterBaseline {
                bytes: app.bytes,
                hits: app.hits,
                active_sec: app.active_sec,
            };

            if let Some(entry) = self.apps.get_mut(&app.app_id) {
                entry.cat_id = app.cat_id;
                if !app.app_name.is_empty() {
                    entry.app_name = app.app_name;
                }
                if !app.name.is_empty() {
                    entry.name = app.name;
                }
                entry.queue = app.queue;

                // Update per-device deltas first so active devices remain exact even if
                // an unrelated MAC aged out of the kernel table.
                let mut sum_dev_d_bytes: u64 = 0;
                let mut sum_dev_d_hits: u64 = 0;
                let mut any_dev_active = false;

                for d in app.devices {
                    let key = device_tracker_key(&d);
                    let d_cur = AppCounterBaseline {
                        bytes: d.bytes,
                        hits: d.hits,
                        active_sec: d.active_sec,
                    };
                    if let Some(dst) = entry.devices.get_mut(&key) {
                        if !d.name.is_empty() {
                            dst.name = d.name;
                        }
                        if !d.ip.is_empty() {
                            dst.ip = d.ip;
                        }
                        if !d.mac.is_empty() {
                            dst.mac = d.mac;
                        }
                        let wrapped = d_cur.bytes < dst.baseline.bytes
                            || d_cur.hits < dst.baseline.hits
                            || d_cur.active_sec < dst.baseline.active_sec;
                        if wrapped {
                            dst.baseline = d_cur;
                        } else {
                            let db = d_cur.bytes - dst.baseline.bytes;
                            let dh = d_cur.hits - dst.baseline.hits;
                            let da = d_cur.active_sec - dst.baseline.active_sec;
                            dst.baseline = d_cur;
                            if db > 0 || dh > 0 || da > 0 {
                                dst.last_live_ms = now_ms;
                                dst.live_bps = db.saturating_mul(8_000) / dt_ms;
                                dst.delta_bytes = db;
                                dst.delta_hits = dh;
                                sum_dev_d_bytes = sum_dev_d_bytes.saturating_add(db);
                                sum_dev_d_hits = sum_dev_d_hits.saturating_add(dh);
                                any_dev_active = true;
                            }
                        }
                    } else {
                        let is_live = d_cur.bytes > 0 || d_cur.hits > 0 || d_cur.active_sec > 0;
                        let bps = if is_live {
                            d_cur.bytes.saturating_mul(8_000) / dt_ms
                        } else {
                            0
                        };
                        if is_live {
                            sum_dev_d_bytes = sum_dev_d_bytes.saturating_add(d_cur.bytes);
                            sum_dev_d_hits = sum_dev_d_hits.saturating_add(d_cur.hits);
                            any_dev_active = true;
                        }
                        entry.devices.insert(
                            key,
                            LiveDeviceState {
                                name: d.name,
                                ip: d.ip,
                                mac: d.mac,
                                baseline: d_cur,
                                last_live_ms: if is_live { now_ms } else { 0 },
                                live_bps: bps,
                                delta_bytes: if is_live { d_cur.bytes } else { 0 },
                                delta_hits: if is_live { d_cur.hits } else { 0 },
                            },
                        );
                    }
                }

                let app_wrapped = cur_base.bytes < entry.baseline.bytes
                    || cur_base.hits < entry.baseline.hits
                    || cur_base.active_sec < entry.baseline.active_sec;
                if app_wrapped {
                    entry.baseline = cur_base;
                    if any_dev_active {
                        entry.last_live_ms = now_ms;
                        entry.live_bps = sum_dev_d_bytes.saturating_mul(8_000) / dt_ms;
                        entry.delta_bytes = sum_dev_d_bytes;
                        entry.delta_hits = sum_dev_d_hits;
                    }
                } else {
                    let db = cur_base.bytes - entry.baseline.bytes;
                    let dh = cur_base.hits - entry.baseline.hits;
                    let da = cur_base.active_sec - entry.baseline.active_sec;
                    entry.baseline = cur_base;
                    if db > 0 || dh > 0 || da > 0 || any_dev_active {
                        let eff_db = db.max(sum_dev_d_bytes);
                        let eff_dh = dh.max(sum_dev_d_hits);
                        entry.last_live_ms = now_ms;
                        entry.live_bps = eff_db.saturating_mul(8_000) / dt_ms;
                        entry.delta_bytes = eff_db;
                        entry.delta_hits = eff_dh;
                    }
                }
            } else {
                // Brand-new app appearing after baseline was established -> live immediately!
                let mut devs = BTreeMap::new();
                for d in app.devices {
                    let key = device_tracker_key(&d);
                    let d_live = d.bytes > 0 || d.hits > 0 || d.active_sec > 0;
                    devs.insert(
                        key,
                        LiveDeviceState {
                            name: d.name,
                            ip: d.ip,
                            mac: d.mac,
                            baseline: AppCounterBaseline {
                                bytes: d.bytes,
                                hits: d.hits,
                                active_sec: d.active_sec,
                            },
                            last_live_ms: if d_live { now_ms } else { 0 },
                            live_bps: if d_live {
                                d.bytes.saturating_mul(8_000) / dt_ms
                            } else {
                                0
                            },
                            delta_bytes: if d_live { d.bytes } else { 0 },
                            delta_hits: if d_live { d.hits } else { 0 },
                        },
                    );
                }
                let is_live = cur_base.bytes > 0 || cur_base.hits > 0 || cur_base.active_sec > 0;
                self.apps.insert(
                    app.app_id,
                    LiveAppState {
                        app_id: app.app_id,
                        cat_id: app.cat_id,
                        app_name: app.app_name,
                        name: app.name,
                        queue: app.queue,
                        baseline: cur_base,
                        last_live_ms: if is_live { now_ms } else { 0 },
                        live_bps: if is_live {
                            cur_base.bytes.saturating_mul(8_000) / dt_ms
                        } else {
                            0
                        },
                        delta_bytes: if is_live { cur_base.bytes } else { 0 },
                        delta_hits: if is_live { cur_base.hits } else { 0 },
                        devices: devs,
                    },
                );
            }
        }

        // Bound memory: prune apps absent from the current snapshot and expired >60s.
        self.apps.retain(|id, st| {
            seen_app_ids.contains(id)
                || (st.last_live_ms > 0
                    && now_ms.saturating_sub(st.last_live_ms) <= LIVE_APP_RESYNC_GAP_MS)
        });
    }

    fn export_json(&self, now_ms: u64) -> (String, bool) {
        if self.warming || self.last_sample_ms == 0 {
            return ("[]".to_string(), true);
        }
        let eff_now = now_ms.max(self.last_sample_ms);
        let mut active: Vec<&LiveAppState> = self
            .apps
            .values()
            .filter(|a| a.last_live_ms > 0 && eff_now.saturating_sub(a.last_live_ms) <= LIVE_APP_TTL_MS)
            .collect();
        active.sort_by(|a, b| {
            b.live_bps
                .cmp(&a.live_bps)
                .then_with(|| b.delta_bytes.cmp(&a.delta_bytes))
                .then_with(|| b.delta_hits.cmp(&a.delta_hits))
                .then_with(|| b.last_live_ms.cmp(&a.last_live_ms))
                .then_with(|| a.app_id.cmp(&b.app_id))
        });

        let mut w = JsonWriter::with_capacity(1024);
        w.begin_arr();
        for app in active.into_iter().take(MAX_LIVE_APPS) {
            let mut devs: Vec<&LiveDeviceState> = app
                .devices
                .values()
                .filter(|d| {
                    d.last_live_ms > 0 && eff_now.saturating_sub(d.last_live_ms) <= LIVE_APP_TTL_MS
                })
                .collect();
            devs.sort_by(|a, b| {
                b.live_bps
                    .cmp(&a.live_bps)
                    .then_with(|| b.delta_bytes.cmp(&a.delta_bytes))
                    .then_with(|| b.delta_hits.cmp(&a.delta_hits))
                    .then_with(|| b.last_live_ms.cmp(&a.last_live_ms))
                    .then_with(|| a.name.cmp(&b.name))
            });
            let primary = devs.first().map(|d| d.name.as_str()).unwrap_or("");
            w.begin_obj();
            w.kv_u64("app_id", app.app_id as u64);
            w.kv_u64("cat_id", app.cat_id);
            w.kv_str("app_name", &app.app_name);
            w.kv_str("name", &app.name);
            w.kv_u64("queue", app.queue);
            w.kv_u64("live_bps", app.live_bps);
            w.kv_u64("delta_bytes", app.delta_bytes);
            w.kv_u64("delta_hits", app.delta_hits);
            w.kv_str("primary_device", primary);
            w.kv_u64("device_count", devs.len() as u64);
            w.key_arr("devices");
            for d in &devs {
                w.begin_obj();
                w.kv_str("name", &d.name);
                w.kv_str("ip", &d.ip);
                w.kv_str("mac", &d.mac);
                w.kv_u64("live_bps", d.live_bps);
                w.kv_u64("delta_bytes", d.delta_bytes);
                w.kv_u64("delta_hits", d.delta_hits);
                w.end_obj();
            }
            w.end_arr();
            w.end_obj();
        }
        w.end_arr();
        (w.into_string(), false)
    }
}

fn live_apps_tracker() -> &'static Mutex<LiveAppsTracker> {
    static TRACKER: OnceLock<Mutex<LiveAppsTracker>> = OnceLock::new();
    TRACKER.get_or_init(|| Mutex::new(LiveAppsTracker::new()))
}

/// Export the current 20-second sliding-window live active apps JSON array and warming flag
/// (`(live_apps_json, live_apps_warming)`). Pure in-memory read — zero forks, zero ioctls.
pub fn export_live_apps_json(sysroot: Option<&Path>, now_ms: u64) -> (String, bool) {
    if sysroot.is_some() {
        return ("[]".to_string(), true);
    }
    let tracker = live_apps_tracker().lock().unwrap_or_else(|e| e.into_inner());
    tracker.export_json(now_ms)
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

/// Sample one 1 Hz WAN throughput point directly from the active primary WAN interface
/// (unified with `select_home_wan_cand` so DHCP / static / multi-WAN / PPPoE all agree).
pub fn sample_wan_throughput_tick(sysroot: Option<&Path>) {
    if sysroot.is_some() {
        return;
    }
    let dev_text = fs::read_to_string("/proc/net/dev").unwrap_or_default();
    let rt_text = fs::read_to_string("/proc/net/route").unwrap_or_default();
    let net_uci = fs::read_to_string("/etc/config/network").unwrap_or_default();
    let (dev, rx, tx): (String, u64, u64) = if let Some(cand) =
        select_home_wan_cand(&dev_text, &rt_text, &net_uci, |n| netdev_is_up(n, true))
    {
        (cand.name, cand.rx_bytes, cand.tx_bytes)
    } else if netdev_is_up("pppoe-wan", true) {
        let Some((r, t)) = read_netdev_bytes("pppoe-wan") else {
            return;
        };
        ("pppoe-wan".to_string(), r, t)
    } else if let Some((r, t)) = read_netdev_bytes("pon") {
        ("pon".to_string(), r, t)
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
    } else if g.last_dev != dev {
        g.samples.clear();
    }
    g.last_dev = dev;
    g.last_ms = now_ms;
    g.last_rx = rx;
    g.last_tx = tx;
}

/// Return the latest 1 Hz WAN throughput sample in kbps (O(1) in-memory read, zero I/O).
pub fn latest_wan_rate_kbps() -> Option<(u32, u32)> {
    let g = wan_ring().lock().ok()?;
    let &(_, rx_bps, tx_bps) = g.samples.back()?;
    let rx_kbps = (rx_bps / 1000).min(u32::MAX as u64) as u32;
    let tx_kbps = (tx_bps / 1000).min(u32::MAX as u64) as u32;
    Some((rx_kbps, tx_kbps))
}

/// Read-only `zte-pon.shm` snapshot WITHOUT touching `viewer_ms` (preserves 0-viewer silence).
fn read_pon_shm_readonly() -> Option<zte_pon_shm> {
    use std::os::unix::fs::MetadataExt;
    static RO_SHM: OnceLock<Mutex<CachedShm>> = OnceLock::new();
    let mtx = RO_SHM.get_or_init(|| {
        Mutex::new(CachedShm {
            reader: None,
            ino: 0,
        })
    });
    let meta_ino = fs::metadata(ZTE_PON_SHM_PATH).ok().map(|m| m.ino())?;
    let mut g = mtx.lock().unwrap_or_else(|e| e.into_inner());
    if g.reader.is_none() || g.ino != meta_ino {
        g.reader = zte_pon_core::pon_shm::ShmReader::open(ZTE_PON_SHM_PATH, false).ok();
        g.ino = meta_ino;
    }
    g.reader.as_ref()?.read_snapshot()
}

/// Enrich a 1 Hz blackbox `RawBlackboxInput` with genuine O(1) CPU, SoftIRQ, zRAM, thermal,
/// WAN throughput, and read-only PON optical power readings (strictly zero-fork, zero NAND write,
/// and zero SHM viewer-heartbeat touch).
pub fn enrich_blackbox_raw_o1(raw: &mut zwrt_flight::RawBlackboxInput) {
    // 1. CPU total & SoftIRQ percentage (x10) via O(1) `/proc/stat` first-line delta
    static BB_CPU_PREV: OnceLock<Mutex<Option<(u64, u64, u64)>>> = OnceLock::new();
    if let Some(first) = read_line_trimmed("/proc/stat") {
        if first.starts_with("cpu ") {
            let nums: Vec<u64> = first
                .split_ascii_whitespace()
                .skip(1)
                .filter_map(|t| t.parse::<u64>().ok())
                .collect();
            if nums.len() >= 7 {
                let total: u64 = nums.iter().copied().sum();
                let idle_all = nums[3].saturating_add(nums[4]);
                let softirq = nums[6];
                let mut prev = BB_CPU_PREV
                    .get_or_init(|| Mutex::new(None))
                    .lock()
                    .unwrap_or_else(|e| e.into_inner());
                if let Some((pt, pi, ps)) = *prev {
                    let dt = total.saturating_sub(pt);
                    if dt > 0 {
                        let di = idle_all.saturating_sub(pi);
                        let ds = softirq.saturating_sub(ps);
                        let busy = dt.saturating_sub(di);
                        let cpu_x10 = ((busy.saturating_mul(1000)) / dt).min(1000) as u16;
                        let sirq_x10 = ((ds.saturating_mul(1000)) / dt).min(1000) as u16;
                        raw.cpu_total_x10 = Some(cpu_x10);
                        raw.cpu_softirq_x10 = Some(sirq_x10);
                    }
                }
                *prev = Some((total, idle_all, softirq));
            }
        }
    }

    // 2. zRAM physical memory used (KiB) via O(1) `/sys/block/zram0/mm_stat`
    if let Some(line) = read_line_trimmed("/sys/block/zram0/mm_stat") {
        if let Some((_, _, phys_bytes, _, _)) = parse_zram_mm_stat(&line) {
            raw.zram_used_kb = Some((phys_bytes / 1024).min(u32::MAX as u64) as u32);
        }
    }

    // 3. WAN Rx/Tx throughput (kbps) from the 1 Hz ring updated right before this call
    if let Some((rx_kbps, tx_kbps)) = latest_wan_rate_kbps() {
        raw.wan_rx_kbps = Some(rx_kbps);
        raw.wan_tx_kbps = Some(tx_kbps);
    }

    // 4. SoC temperature (0.1 C) & PON optical Rx/Tx power (0.01 dBm)
    let shm_opt = read_pon_shm_readonly();
    if let Some(ref s) = shm_opt {
        if s.sys_temp_cpu_x10 > -1000 && s.sys_temp_cpu_x10 < 2000 {
            raw.soc_temp_c_x10 = Some(s.sys_temp_cpu_x10 as i16);
        }
        if s.opt_valid_ddm != 0 {
            raw.optical_rx_dbm_x100 = Some(s.opt_rx_dbm_x100 as i16);
            raw.optical_tx_dbm_x100 = Some(s.opt_tx_dbm_x100 as i16);
        }
    }
    if raw.soc_temp_c_x10.is_none() {
        let mdeg = read_i32_file("/sys/class/thermal/thermal_zone0/temp", -999_999);
        if mdeg > -100_000 && mdeg < 200_000 {
            let tenths = if mdeg >= 0 {
                (mdeg + 50) / 100
            } else {
                (mdeg - 50) / 100
            };
            raw.soc_temp_c_x10 = Some(tenths.clamp(i16::MIN as i32, i16::MAX as i32) as i16);
        }
    }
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
        let dev_text = fs::read_to_string("/proc/net/dev").unwrap_or_default();
        let rt_text = fs::read_to_string("/proc/net/route").unwrap_or_default();
        let net_uci = fs::read_to_string("/etc/config/network").unwrap_or_default();
        let primary_wan = select_home_wan_cand(&dev_text, &rt_text, &net_uci, |n| {
            netdev_is_up(n, true)
        })
        .map(|c| c.name);
        let wan_gw = primary_wan
            .as_deref()
            .and_then(|ifn| addrs.get(ifn))
            .map(|a| a.gateway.clone())
            .filter(|g| !g.is_empty())
            .or_else(|| {
                addrs
                    .get("pppoe-wan")
                    .map(|a| a.gateway.clone())
                    .filter(|g| !g.is_empty())
            })
            .or_else(|| {
                addrs
                    .iter()
                    .find(|(k, a)| {
                        !a.gateway.is_empty()
                            && *k != "br-lan"
                            && *k != "lo"
                            && !k.starts_with("wg")
                            && !k.starts_with("xfrm")
                    })
                    .map(|(_, a)| a.gateway.clone())
            })
            .or_else(|| {
                // Fallback: decode default route gateway directly from `/proc/net/route`
                for line in rt_text.lines().skip(1) {
                    let cols: Vec<&str> = line.split_ascii_whitespace().collect();
                    if cols.len() >= 3 && cols[1] == "00000000" && cols[2] != "00000000" {
                        if let Ok(v) = u32::from_str_radix(cols[2], 16) {
                            let ip = std::net::Ipv4Addr::new(
                                (v & 0xff) as u8,
                                ((v >> 8) & 0xff) as u8,
                                ((v >> 16) & 0xff) as u8,
                                ((v >> 24) & 0xff) as u8,
                            );
                            if !ip.is_unspecified() {
                                return Some(ip.to_string());
                            }
                        }
                    }
                }
                None
            });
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
        parse_nl80211_survey_noise(&surv.finish(), 2, &mut in_use_n, &mut any_n);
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
        parse_nl80211_stations(&sta.finish(), 3, "zte-mld0", in_use_n, &mut map);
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

        // Verify stale NLMSG_DONE from a previous nlmsg_seq is ignored and does not drop non-MLO STAs!
        let mut mixed = NlMsgBuilder::new(NLMSG_DONE, 0, 2).finish();
        let mut non_mlo = NlMsgBuilder::new(29, 0, 4);
        non_mlo.push_struct(&GenlMsgHdr {
            cmd: NL80211_CMD_NEW_STATION,
            version: 1,
            reserved: 0,
        });
        non_mlo.put_attr(NL80211_ATTR_MAC, &[0xaa, 0x11, 0x22, 0x33, 0x44, 0x55]);
        let si2 = non_mlo.begin_nested(NL80211_ATTR_STA_INFO);
        non_mlo.put_attr(NL80211_STA_INFO_SIGNAL, &[(-52i8) as u8]);
        let tx2 = non_mlo.begin_nested(NL80211_STA_INFO_TX_BITRATE);
        non_mlo.put_attr_u32(NL80211_RATE_INFO_BITRATE32, 12010);
        non_mlo.put_attr(NL80211_RATE_INFO_HE_MCS, &[11]);
        non_mlo.end_nested(tx2);
        non_mlo.end_nested(si2);
        mixed.extend_from_slice(&non_mlo.finish());
        mixed.extend_from_slice(&NlMsgBuilder::new(NLMSG_DONE, 0, 4).finish());

        let mut map2 = BTreeMap::new();
        let step2 = parse_nl80211_stations(&mixed, 4, "phy0.1-ap1", Some(-94), &mut map2);
        assert_eq!(step2, NlDumpStep::Done);
        let sta2 = map2.get("aa:11:22:33:44:55").expect("non-MLO STA must survive stale seq DONE");
        assert!(sta2.is_wireless);
        assert!(sta2.associated);
        assert!(!sta2.mld_sta);
        assert_eq!(sta2.ifname, "phy0.1-ap1");
        assert_eq!(sta2.signal_dbm, Some(-52));
        assert_eq!(sta2.wifi_standard, "Wi-Fi 6");

        // P1-6: nlmsg_seq == 0 must be ignored when expected_seq != 0, NLM_F_DUMP_INTR returns
        // Interrupted, and NLMSG_ERROR with negative errno returns Error(err).
        let seq0_done = NlMsgBuilder::new(NLMSG_DONE, 0, 0).finish();
        assert_eq!(
            parse_nl80211_stations(&seq0_done, 5, "phy0.1-ap1", None, &mut map2),
            NlDumpStep::Continue
        );
        let intr_msg = NlMsgBuilder::new(NLMSG_DONE, NLM_F_DUMP_INTR, 5).finish();
        assert_eq!(
            parse_nl80211_stations(&intr_msg, 5, "phy0.1-ap1", None, &mut map2),
            NlDumpStep::Interrupted
        );
        let mut err_b = NlMsgBuilder::new(NLMSG_ERROR, 0, 5);
        err_b.push_struct(&(-16i32));
        assert_eq!(
            parse_nl80211_stations(&err_b.finish(), 5, "phy0.1-ap1", None, &mut map2),
            NlDumpStep::Error(-16)
        );
        // P1-C: NLMSG_DONE with negative errno payload MUST return Error(err), never Done;
        // NLMSG_ERROR(0) ACK MUST return Continue (never terminate NLM_F_DUMP).
        let mut done_err = NlMsgBuilder::new(NLMSG_DONE, 0, 6);
        done_err.push_struct(&(-16i32));
        let done_err_buf = done_err.finish();
        assert_eq!(
            parse_nl80211_stations(&done_err_buf, 6, "phy0.1-ap1", None, &mut map2),
            NlDumpStep::Error(-16)
        );
        let mut s_in = None;
        let mut s_any = None;
        assert_eq!(
            parse_nl80211_survey_noise(&done_err_buf, 6, &mut s_in, &mut s_any),
            NlDumpStep::Error(-16)
        );
        let mut ack_b = NlMsgBuilder::new(NLMSG_ERROR, 0, 7);
        ack_b.push_struct(&(0i32));
        let ack_buf = ack_b.finish();
        assert_eq!(
            parse_nl80211_stations(&ack_buf, 7, "phy0.1-ap1", None, &mut map2),
            NlDumpStep::Continue
        );
        assert_eq!(
            parse_nl80211_survey_noise(&ack_buf, 7, &mut s_in, &mut s_any),
            NlDumpStep::Continue
        );
        // P1-C: nl80211 iftype parsing filters strictly for NL80211_IFTYPE_AP (3).
        let mut ift_ap = NlMsgBuilder::new(29, 0, 8);
        ift_ap.push_struct(&GenlMsgHdr {
            cmd: NL80211_CMD_NEW_INTERFACE,
            version: 1,
            reserved: 0,
        });
        ift_ap.put_attr_u32(NL80211_ATTR_IFTYPE, NL80211_IFTYPE_AP);
        assert_eq!(parse_nl80211_iftype(&ift_ap.finish(), 8), Some(Ok(NL80211_IFTYPE_AP)));
        assert!(is_pure_local_ap_brport("phy0.1-ap1"));
        assert!(is_pure_local_ap_brport("zte-mld0"));
        assert!(!is_pure_local_ap_brport("phy0.1-ap0.sta1"));
        assert!(!is_pure_local_ap_brport("phy0.1-sta0"));
        assert!(!is_pure_local_ap_brport("wlan1-wds0"));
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
    fn zwrt_olt_serve_state_json_flattens_safely_and_validates_pid() {
        let dir = PathBuf::from(format!("/tmp/ferro_olt_state_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(dir.join("var/run/zwrt-olt")).unwrap();
        fs::create_dir_all(dir.join("proc/4242")).unwrap();
        fs::write(dir.join("proc/4242/status"), "Name:\tzwrt-olt\nState:\tS (sleeping)\n").unwrap();
        fs::create_dir_all(dir.join("proc/4243")).unwrap();
        fs::write(dir.join("proc/4243/status"), "Name:\tzwrt-olt\nState:\tZ (zombie)\n").unwrap();

        // 1. Live running state with full status + onus/alarms/diag/policy merges cleanly
        let running_json = r#"{"running":true,"pid":4242,"status":{"运行状态":"running","下行激光已开启":true,"在线从光猫数":1},"onus":{"总数":1,"从光猫列表":[{"编号":1}]},"alarms":{"总数":0},"diag":{"光功率dBm":3.2},"policy":{"mode":"bridge"},"updated_at":1735000000}"#;
        fs::write(dir.join("var/run/zwrt-olt/state.json"), running_json).unwrap();
        let flat = fetch_fttr_olt_json(Some(&dir)).expect("sysroot state.json");
        assert!(flat.starts_with(r#"{"运行状态":"running""#), "{flat}");
        assert!(flat.contains(r#""onus":{"总数":1"#), "{flat}");
        assert!(flat.contains(r#""alarms":{"总数":0}"#), "{flat}");
        assert!(flat.contains(r#""diag":{"光功率dBm":3.2}"#), "{flat}");
        assert!(flat.contains(r#""policy":{"mode":"bridge"}"#), "{flat}");
        assert!(!flat.contains("{,"), "must never emit leading comma: {flat}");

        // 2. Empty `status: {}` MUST NOT emit malformed `{,"onus":...}`
        let empty_status = r#"{"running":true,"pid":4242,"status":{},"onus":{"总数":2},"diag":{"ok":true}}"#;
        let flat_empty = parse_zwrt_olt_state_json(empty_status, Some(&dir.join("proc")))
            .expect("empty status with onus");
        assert_eq!(flat_empty, r#"{"onus":{"总数":2},"diag":{"ok":true}}"#);

        // 3. `running: false`, missing PID in `/proc`, or zombie PID all rejected -> None
        let stopped = r#"{"running":false,"pid":4242,"status":{"运行状态":"stopped"}}"#;
        assert!(parse_zwrt_olt_state_json(stopped, Some(&dir.join("proc"))).is_none());

        let dead_pid = r#"{"running":true,"pid":99999,"status":{"运行状态":"running"}}"#;
        assert!(parse_zwrt_olt_state_json(dead_pid, Some(&dir.join("proc"))).is_none());

        let zombie_pid = r#"{"running":true,"pid":4243,"status":{"运行状态":"running"}}"#;
        assert!(parse_zwrt_olt_state_json(zombie_pid, Some(&dir.join("proc"))).is_none());

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn physical_wan_lan1_beats_eth0_while_pppoe_and_mdial_remain_highest_priority() {
        let uci_lan1 = "\
config interface 'loopback'
\toption device 'lo'
\toption proto 'static'

config interface 'lan'
\toption device 'br-lan'
\toption proto 'static'

config interface 'wan'
\toption device 'lan1'
\toption proto 'dhcp'

config interface 'wan6'
\toption device '@wan'
\toption proto 'dhcpv6'
";
        assert_eq!(parse_uci_wan_devices(uci_lan1), vec!["lan1".to_string()]);

        // Case 1: Built-in PON disabled, 2.5G `lan1` DHCP WAN online with default route, `eth0` conduit also up
        let dev_lan1 = "\
Inter-|   Receive                                                |  Transmit
 face |bytes    packets errs drop fifo frame compressed multicast|bytes    packets errs drop fifo colls carrier compressed
    lo: 100 1 0 0 0 0 0 0 100 1 0 0 0 0 0 0
  eth0: 50000 500 0 0 0 0 0 0 40000 400 0 0 0 0 0 0
  lan1: 987654 1200 0 0 0 0 0 0 654321 900 0 0 0 0 0 0
br-lan: 12345 100 0 0 0 0 0 0 12345 100 0 0 0 0 0 0
";
        let rt_lan1 = "\
Iface\tDestination\tGateway\tFlags\tRefCnt\tUse\tMetric\tMask\tMTU\tWindow\tIRTT
lan1\t00000000\t0101A8C0\t0003\t0\t0\t0\t00000000\t0\t0\t0
br-lan\t000AA8C0\t00000000\t0001\t0\t0\t0\t00FFFFFF\t0\t0\t0
";
        let c1 = select_home_wan_cand(dev_lan1, rt_lan1, uci_lan1, |n| {
            matches!(n, "eth0" | "lan1" | "br-lan")
        })
        .expect("select lan1");
        assert_eq!(c1.name, "lan1");
        assert!(c1.up);
        assert!(c1.has_default);
        assert_eq!(c1.rx_bytes, 987654);
        assert_eq!(c1.tx_bytes, 654321);

        // Case 2: `lan1` configured as WAN, cable unplugged (`lan1` down) -> must select `lan1` (down), NOT fake `eth0` (up)
        let c2 = select_home_wan_cand(dev_lan1, "", uci_lan1, |n| matches!(n, "eth0" | "br-lan"))
            .expect("select down lan1 over eth0");
        assert_eq!(c2.name, "lan1");
        assert!(!c2.up);
        assert!(!c2.has_default);

        // Case 3: PON PPPoE dial router (`pppoe-wan` + `pon` + `eth0` + `lan1`) -> `pppoe-wan` remains top priority!
        let dev_pon_pppoe = "\
 face |bytes    packets errs drop fifo frame compressed multicast|bytes    packets errs drop fifo colls carrier compressed
  eth0: 50000 500 0 0 0 0 0 0 40000 400 0 0 0 0 0 0
   pon: 80000 800 0 0 0 0 0 0 70000 700 0 0 0 0 0 0
  lan1: 10000 100 0 0 0 0 0 0 10000 100 0 0 0 0 0 0
pppoe-wan: 777777 700 0 0 0 0 0 0 333333 300 0 0 0 0 0 0
";
        let rt_pppoe = "\
Iface\tDestination\tGateway\tFlags\tRefCnt\tUse\tMetric\tMask\tMTU\tWindow\tIRTT
pppoe-wan\t00000000\t01006464\t0003\t0\t0\t0\t00000000\t0\t0\t0
";
        let c3 = select_home_wan_cand(dev_pon_pppoe, rt_pppoe, uci_lan1, |_| true)
            .expect("select pppoe-wan");
        assert_eq!(c3.name, "pppoe-wan");
        assert!(c3.up);
        assert!(c3.has_default);

        // Case 4: `xfrm0` / `br-lan` default routes are never misclassified as physical WAN
        let rt_tunnel = "\
Iface\tDestination\tGateway\tFlags\tRefCnt\tUse\tMetric\tMask\tMTU\tWindow\tIRTT
xfrm0\t00000000\t00000000\t0001\t0\t0\t10\t00000000\t0\t0\t0
br-lan\t00000000\t010AA8C0\t0003\t0\t0\t20\t00000000\t0\t0\t0
";
        let default_map = parse_default_route_devs(rt_tunnel);
        assert!(!is_physical_wan("xfrm0", &[], &default_map));
        assert!(!is_physical_wan("br-lan", &[], &default_map));
        assert!(!is_physical_wan("eth0", &[], &default_map));
    }

    #[test]
    fn live_apps_sliding_window_filters_stale_history_devices_ttl_and_counter_wraps() {
        let mut tracker = LiveAppsTracker::new();

        // Snapshot 1 (t = 10_000 ms): historical cumulative traffic from hours ago (AppStore + YouTube + Global NTP)
        let snap1 = r#"{
            "enabled": true,
            "active_apps": [
                {
                    "app_id": 1001, "cat_id": 2, "app_name": "App Store", "name": "应用下载 · App Store",
                    "queue": 5, "hits": 800, "bytes": 500000000, "active_sec": 900,
                    "primary_device": "iPhone", "device_count": 1,
                    "devices": [
                        {"name": "iPhone", "ip": "192.168.10.21", "mac": "aa:bb:cc:00:00:01", "bytes": 500000000, "hits": 800, "active_sec": 900}
                    ]
                },
                {
                    "app_id": 2002, "cat_id": 3, "app_name": "YouTube", "name": "视频流媒体 · YouTube",
                    "queue": 3, "hits": 120, "bytes": 10000000, "active_sec": 60,
                    "primary_device": "MacBook", "device_count": 2,
                    "devices": [
                        {"name": "MacBook", "ip": "192.168.10.20", "mac": "aa:bb:cc:00:00:02", "bytes": 8000000, "hits": 90, "active_sec": 45},
                        {"name": "iPad", "ip": "192.168.10.22", "mac": "aa:bb:cc:00:00:03", "bytes": 2000000, "hits": 30, "active_sec": 15}
                    ]
                },
                {
                    "app_id": 3003, "cat_id": 1, "app_name": "NTP", "name": "系统服务 · NTP",
                    "queue": 1, "hits": 50, "bytes": 0, "active_sec": 0,
                    "primary_device": "", "device_count": 0, "devices": []
                }
            ]
        }"#;

        // 1. Cold start: MUST record baseline ONLY (`live_apps_warming=true`, `live_apps=[]`), zero historical zombies!
        tracker.ingest_sqm_json(snap1, 10_000);
        let (j1, w1) = tracker.export_json(10_000);
        assert!(w1, "first sample must report warming=true");
        assert_eq!(j1, "[]", "first sample must not leak historical apps: {j1}");

        // 2. Snapshot 2 (t = 15_000 ms, dt = 5_000 ms):
        //    - App Store (1001): unchanged (historical zombie) -> MUST be filtered out!
        //    - YouTube (2002): ONLY MacBook grew (+1_000_000 bytes, +20 hits, +5 sec); iPad unchanged -> ONLY MacBook in devices!
        //    - NTP (3003): global-only +2 hits -> included!
        let snap2 = r#"{
            "enabled": true,
            "active_apps": [
                {
                    "app_id": 1001, "cat_id": 2, "app_name": "App Store", "name": "应用下载 · App Store",
                    "queue": 5, "hits": 800, "bytes": 500000000, "active_sec": 900,
                    "primary_device": "iPhone", "device_count": 1,
                    "devices": [
                        {"name": "iPhone", "ip": "192.168.10.21", "mac": "aa:bb:cc:00:00:01", "bytes": 500000000, "hits": 800, "active_sec": 900}
                    ]
                },
                {
                    "app_id": 2002, "cat_id": 3, "app_name": "YouTube", "name": "视频流媒体 · YouTube",
                    "queue": 3, "hits": 140, "bytes": 11000000, "active_sec": 65,
                    "primary_device": "MacBook", "device_count": 2,
                    "devices": [
                        {"name": "MacBook", "ip": "192.168.10.20", "mac": "aa:bb:cc:00:00:02", "bytes": 9000000, "hits": 110, "active_sec": 50},
                        {"name": "iPad", "ip": "192.168.10.22", "mac": "aa:bb:cc:00:00:03", "bytes": 2000000, "hits": 30, "active_sec": 15}
                    ]
                },
                {
                    "app_id": 3003, "cat_id": 1, "app_name": "NTP", "name": "系统服务 · NTP",
                    "queue": 1, "hits": 52, "bytes": 0, "active_sec": 0,
                    "primary_device": "", "device_count": 0, "devices": []
                }
            ]
        }"#;
        tracker.ingest_sqm_json(snap2, 15_000);
        let (j2, w2) = tracker.export_json(15_000);
        assert!(!w2, "second sample must finish warming");
        assert!(!j2.contains("App Store"), "stale historical app must be excluded: {j2}");
        assert!(j2.contains("YouTube"), "active YouTube must appear: {j2}");
        assert!(j2.contains("\"live_bps\":1600000"), "1MB / 5s = 1.6Mbps: {j2}");
        assert!(j2.contains("\"delta_bytes\":1000000"), "{j2}");
        assert!(j2.contains("\"delta_hits\":20"), "{j2}");
        assert!(j2.contains("\"primary_device\":\"MacBook\""), "{j2}");
        assert!(j2.contains("\"device_count\":1"), "only active MacBook should be counted: {j2}");
        assert!(!j2.contains("iPad"), "idle iPad must be excluded from YouTube devices: {j2}");
        assert!(j2.contains("\"app_id\":3003"), "global-only incrementing app must appear: {j2}");
        // YouTube (live_bps 1.6M) MUST rank before NTP (live_bps 0)
        assert!(j2.find("2002").unwrap() < j2.find("3003").unwrap(), "sort order mismatch: {j2}");

        // 3. Snapshot 3 (t = 25_000 ms): iPad starts watching YouTube (+250_000 B), MacBook stops (+0),
        //    NTP stops (+0). At t = 25s both MacBook (10s idle) and iPad (0s idle) are within 20s TTL.
        let snap3 = r#"{
            "enabled": true,
            "active_apps": [
                {
                    "app_id": 2002, "cat_id": 3, "app_name": "YouTube", "name": "视频流媒体 · YouTube",
                    "queue": 3, "hits": 145, "bytes": 11250000, "active_sec": 68,
                    "primary_device": "MacBook", "device_count": 2,
                    "devices": [
                        {"name": "MacBook", "ip": "192.168.10.20", "mac": "aa:bb:cc:00:00:02", "bytes": 9000000, "hits": 110, "active_sec": 50},
                        {"name": "iPad", "ip": "192.168.10.22", "mac": "aa:bb:cc:00:00:03", "bytes": 2250000, "hits": 35, "active_sec": 18}
                    ]
                },
                {
                    "app_id": 3003, "cat_id": 1, "app_name": "NTP", "name": "系统服务 · NTP",
                    "queue": 1, "hits": 52, "bytes": 0, "active_sec": 0,
                    "primary_device": "", "device_count": 0, "devices": []
                }
            ]
        }"#;
        tracker.ingest_sqm_json(snap3, 25_000);
        let (j3, _) = tracker.export_json(25_000);
        assert!(j3.contains("MacBook") && j3.contains("iPad"), "both within 20s TTL: {j3}");

        // At t = 36_000 ms (MacBook & NTP idle 21s > 20s; iPad idle 11s <= 20s):
        // MacBook and NTP MUST be evicted, ONLY YouTube with iPad remains!
        tracker.ingest_sqm_json(snap3, 36_000);
        let (j4, _) = tracker.export_json(36_000);
        assert!(!j4.contains("MacBook"), "MacBook stopped >20s must be evicted: {j4}");
        assert!(!j4.contains("3003"), "NTP stopped >20s must be evicted: {j4}");
        assert!(j4.contains("YouTube") && j4.contains("iPad"), "iPad still inside 20s TTL: {j4}");
        assert!(j4.contains("\"primary_device\":\"iPad\""), "{j4}");
        assert!(j4.contains("\"device_count\":1"), "{j4}");

        // At t = 46_000 ms (iPad also stopped 21s > 20s): ALL apps evicted -> []
        tracker.ingest_sqm_json(snap3, 46_000);
        let (j5, w5) = tracker.export_json(46_000);
        assert!(!w5);
        assert_eq!(j5, "[]", "all apps stopped >20s must expire cleanly: {j5}");

        // 4. Counter wrap/reset (e.g. sqm-npu reload drops bytes from 11_250_000 -> 500): MUST NOT falsely mark active!
        let snap_wrap = r#"{
            "enabled": true,
            "active_apps": [
                {
                    "app_id": 2002, "cat_id": 3, "app_name": "YouTube", "name": "视频流媒体 · YouTube",
                    "queue": 3, "hits": 2, "bytes": 500, "active_sec": 1,
                    "primary_device": "iPad", "device_count": 1,
                    "devices": [
                        {"name": "iPad", "ip": "192.168.10.22", "mac": "aa:bb:cc:00:00:03", "bytes": 500, "hits": 2, "active_sec": 1}
                    ]
                }
            ]
        }"#;
        tracker.ingest_sqm_json(snap_wrap, 51_000);
        let (j_wrap, w_wrap) = tracker.export_json(51_000);
        assert!(!w_wrap);
        assert_eq!(j_wrap, "[]", "counter reset/wrap must only update baseline, never false-positive: {j_wrap}");

        // 5. Long idle reconnect (>60s gap, t = 200_000 ms): MUST re-enter warming=true and return []!
        tracker.ingest_sqm_json(snap2, 200_000);
        let (j_gap, w_gap) = tracker.export_json(200_000);
        assert!(w_gap, ">60s gap must re-enter warming baseline");
        assert_eq!(j_gap, "[]", ">60s gap must not flash historical apps: {j_gap}");
    }
}
