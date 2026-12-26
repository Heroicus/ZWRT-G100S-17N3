// SPDX-License-Identifier: GPL-2.0-only
//! L2BR `npu_pon` debugfs/params, PON SHM, FTTR/OLT, and `zte-ponctl` DDM telemetry.

use std::fs;
use std::io;
use std::os::raw::c_void;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, OnceLock};

use zte_pon_core::crypto::secure_zero;
use zte_pon_core::types::{
    auth_meaning_str, mode_to_str, onu_state_str, ZTE_PON_CALIB_STATE, ZTE_PON_SOCK_PATH,
};
use zte_pon_core::uci_cfg::{load_factory_info, load_uci_cfg, read_bosa_ddm_raw};
use zte_sys::json::JsonWriter;
use zte_sys::libc_ffi::{
    close, connect, copy_str_to_buf, cstr_from_buf, ioctl_ptr, monotonic_ms, read, setsockopt,
    sockaddr_un, socket, socklen_t, timeval, write, OwnedFd, AF_UNIX, EINTR, O_CLOEXEC, O_RDONLY,
    SOCK_STREAM, SOL_SOCKET, SO_RCVTIMEO, SO_SNDTIMEO,
};
use zte_sys::uapi_pon::{
    zte_pon_diag_snap, zte_pon_info, ZTE_PON_DEV_PATH, ZTE_PON_IOC_GET_DIAG_SNAP,
    ZTE_PON_IOC_GET_INFO, ZTE_PON_MAX_FLOWS, ZTE_PON_VLAN_PUSH_ANI, ZTE_PON_VLAN_TRANSLATE,
};
use zte_sys::uapi_shm::{zte_pon_shm, ZTE_PON_SHM_PATH};

use super::cache::{
    cached_string, extract_json_value_raw, is_valid_json_obj, parse_after_token_u64,
    read_line_trimmed, read_u64_file, TtlCache,
};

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

struct CachedShm {
    reader: Option<zte_pon_core::pon_shm::ShmReader>,
    ino: u64,
}

pub(super) fn read_pon_shm_and_touch(now_ms: u64) -> Option<zte_pon_shm> {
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
static FTTR_OLT_CACHE: OnceLock<Mutex<TtlCache<String>>> = OnceLock::new();

pub fn fetch_fttr_olt_json(sysroot: Option<&Path>) -> Option<String> {
    if sysroot.is_some() {
        return read_zwrt_olt_serve_state_json(sysroot);
    }
    cached_string(&FTTR_OLT_CACHE, 3000, || {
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
        .filter(|v| v.is_finite())
}

fn clean_cli_dash(raw: &str) -> String {
    let t = raw.trim();
    if t == "-" || t == "--" {
        String::new()
    } else {
        t.to_string()
    }
}

pub fn parse_ponctl_output(raw: &str) -> LivePonDetail {
    let mut out = LivePonDetail::default();
    for line in raw.lines() {
        let l = line.trim();
        if let Some(rest) = l.strip_prefix("PON Mode / State") {
            if let Some((_, val)) = rest.split_once(':') {
                let v = val.trim();
                if let Some((m, st)) = v.split_once("->") {
                    out.mode = clean_cli_dash(m);
                    let st_clean = st.trim();
                    let label = st_clean
                        .split(" (init=")
                        .next()
                        .unwrap_or(st_clean)
                        .trim();
                    out.o_state_label = clean_cli_dash(label);
                    out.o_state = clean_cli_dash(
                        label.split_ascii_whitespace().next().unwrap_or(""),
                    );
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
                    out.active_sn = clean_cli_dash(p0);
                }
                if let Some(p1) = parts.next() {
                    let p1 = p1.trim();
                    out.active_loid = clean_cli_dash(
                        p1.split_ascii_whitespace().next().unwrap_or(""),
                    );
                    if let Some(idx) = p1.find("auth=") {
                        let a = &p1[idx + 5..];
                        out.auth_status = clean_cli_dash(
                            a.trim_end_matches(')')
                                .split(|c: char| c == ')' || c.is_ascii_whitespace())
                                .next()
                                .unwrap_or(""),
                        );
                    }
                }
            }
        } else if let Some(rest) = l.strip_prefix("Optical ") {
            let Some((model, val)) = rest.split_once(':') else {
                continue;
            };
            let model = clean_cli_dash(model);
            let val = val.trim_start();
            if model.is_empty() {
                continue;
            }
            if val.starts_with("RX=") {
                out.bosa_model = model;
                out.rx_dbm = parse_after_token_f64(val, "RX=");
                out.tx_dbm = parse_after_token_f64(val, "TX=");
                out.bias_ma = parse_after_token_f64(val, "Bias=");
                out.temp_c = parse_after_token_f64(val, "Temp=");
                out.voltage_v = parse_after_token_f64(val, "Vcc=");
            } else if val.starts_with("DDM=") && out.bosa_model.is_empty() {
                out.bosa_model = model;
            }
        } else if let Some(rest) = l.strip_prefix("Datapath / Netdevs") {
            if let Some(idx) = rest.find("mac=") {
                let m = &rest[idx + 4..];
                out.pon_mac = clean_cli_dash(
                    m.split(|c: char| c == ',' || c == ')' || c.is_ascii_whitespace())
                        .next()
                        .unwrap_or(""),
                );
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
        } else if let Some(rest) = l
            .strip_prefix("Daemon Datapath")
            .or_else(|| l.strip_prefix("Kernel Datapath"))
        {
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

fn pon_detail_cache_stamp() -> (u64, [(u64, u32); 3]) {
    let home_ms = super::cache::CACHE_PON_HOME
        .get()
        .and_then(|mtx| mtx.lock().ok().map(|g| g.fetched_ms))
        .unwrap_or(0);
    let mtime = |p: &str| -> (u64, u32) {
        fs::metadata(p)
            .and_then(|m| m.modified())
            .ok()
            .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
            .map(|d| (d.as_secs(), d.subsec_nanos()))
            .unwrap_or((0, 0))
    };
    (
        home_ms,
        [
            mtime("/etc/config/pon"),
            mtime("/etc/config/zte_pon"),
            mtime("/var/run/zte-pon-apply.state"),
        ],
    )
}

type PonStamp = (u64, [(u64, u32); 3]);
static PON_DETAIL_CACHE: OnceLock<Mutex<(TtlCache<LivePonDetail>, PonStamp)>> = OnceLock::new();

pub(super) fn clear_pon_caches() {
    if let Some(mtx) = FTTR_OLT_CACHE.get() {
        let mut g = mtx.lock().unwrap_or_else(|e| e.into_inner());
        g.fetched_ms = 0;
        g.value = None;
    }
    if let Some(mtx) = PON_DETAIL_CACHE.get() {
        let mut g = mtx.lock().unwrap_or_else(|e| e.into_inner());
        g.0.fetched_ms = 0;
        g.0.value = None;
    }
}

fn mw_to_dbm(mw: f64) -> f64 {
    if mw <= 0.0001 {
        -40.0
    } else {
        10.0 * mw.log10()
    }
}

fn read_bosa_model_name() -> String {
    let mut chip = if zte_sys::pon::is_n6(Path::new("/proc/device-tree/compatible")) {
        "unknown".to_string()
    } else {
        "GN28L96/97".to_string()
    };
    if let Ok(body) = fs::read_to_string(ZTE_PON_CALIB_STATE) {
        for line in body.lines() {
            let Some((k, v)) = line.split_once('=') else {
                continue;
            };
            let v = v.trim();
            if !v.is_empty() && matches!(k, "calib_chip" | "chip") {
                chip = v.to_string();
            }
        }
    }
    if chip.is_empty() {
        "BOSA".to_string()
    } else {
        clean_cli_dash(&chip)
    }
}

fn query_pond_ipc_json(cmd: &str) -> Option<String> {
    let fd = unsafe { socket(AF_UNIX, SOCK_STREAM, 0) };
    if fd < 0 {
        return None;
    }
    let tv = timeval {
        tv_sec: 1,
        tv_usec: 0,
    };
    unsafe {
        let _ = setsockopt(
            fd,
            SOL_SOCKET,
            SO_RCVTIMEO,
            &tv as *const timeval as *const c_void,
            std::mem::size_of::<timeval>() as socklen_t,
        );
        let _ = setsockopt(
            fd,
            SOL_SOCKET,
            SO_SNDTIMEO,
            &tv as *const timeval as *const c_void,
            std::mem::size_of::<timeval>() as socklen_t,
        );
    }
    let mut sun = sockaddr_un::default();
    copy_str_to_buf(&mut sun.sun_path, ZTE_PON_SOCK_PATH);
    if unsafe {
        connect(
            fd,
            &sun as *const sockaddr_un as *const c_void,
            std::mem::size_of::<sockaddr_un>() as socklen_t,
        )
    } < 0
    {
        unsafe {
            close(fd);
        }
        return None;
    }

    let bytes = cmd.as_bytes();
    let mut sent = 0usize;
    while sent < bytes.len() {
        let w = unsafe {
            write(
                fd,
                bytes[sent..].as_ptr() as *const c_void,
                bytes.len() - sent,
            )
        };
        if w > 0 {
            sent += w as usize;
        } else if w < 0 && io::Error::last_os_error().raw_os_error() == Some(EINTR) {
            continue;
        } else {
            unsafe {
                close(fd);
            }
            return None;
        }
    }

    let mut resp = Vec::with_capacity(1024);
    let mut buf = [0u8; 2048];
    let mut read_err = false;
    loop {
        let n = unsafe { read(fd, buf.as_mut_ptr() as *mut c_void, buf.len()) };
        if n > 0 {
            resp.extend_from_slice(&buf[..n as usize]);
            if resp.len() > 262_144 {
                read_err = true;
                break;
            }
        } else if n == 0 {
            break;
        } else if io::Error::last_os_error().raw_os_error() == Some(EINTR) {
            continue;
        } else {
            read_err = true;
            break;
        }
    }
    unsafe {
        close(fd);
    }
    if read_err {
        return None;
    }
    let s = String::from_utf8(resp).ok()?;
    let trimmed = s.trim();
    is_valid_json_obj(trimmed).then(|| trimmed.to_string())
}

fn format_kernel_datapath_fallback(info: &zte_pon_info, snap: &zte_pon_diag_snap) -> String {
    let cnt = (snap.flow_count as usize).min(ZTE_PON_MAX_FLOWS);
    let mut j = JsonWriter::with_capacity(512);
    j.begin_obj();
    j.kv_bool("service_ready", info.service_ready != 0);
    j.kv_str("source", "kernel");
    j.kv_u64("count", cnt as u64);
    j.key_arr("candidates");
    for f in &snap.flows[..cnt] {
        let compat_vid = if (1..=4094).contains(&f.uni_vid) {
            f.uni_vid
        } else if (1..=4094).contains(&f.ani_vid) {
            f.ani_vid
        } else {
            4096
        };
        let vlan_act_str = match f.vlan_act {
            ZTE_PON_VLAN_TRANSLATE => "translate",
            ZTE_PON_VLAN_PUSH_ANI => "push_ani",
            _ => "pass",
        };
        j.begin_obj();
        j.kv_u64("alloc_id", f.alloc_id as u64);
        j.kv_u64("gem_id", f.gem_id as u64);
        j.kv_u64("tcont", f.tcont_idx as u64);
        j.kv_u64("vlan_id", compat_vid as u64);
        j.kv_u64("uni_vid", f.uni_vid as u64);
        j.kv_u64("ani_vid", f.ani_vid as u64);
        j.kv_u64("vlan_act", f.vlan_act as u64);
        j.kv_str("vlan_act_str", vlan_act_str);
        j.kv_null("pbit_mask");
        j.kv_bool("multicast", f.multicast != 0);
        j.kv_bool("aes_enable", f.aes_enable != 0);
        j.end_obj();
    }
    j.end_arr();
    j.end_obj();
    j.into_string()
}

/// Zero-fork in-process collector matching `/usr/sbin/zte-ponctl status` 1:1 via
/// `/dev/zte-pon` ioctls, `zte_pon_core::uci_cfg` BOSA I2C DDM, sysfs netdev counters,
/// and `/var/run/zte-pond.sock` IPC.
fn collect_pon_detail_in_process() -> Option<LivePonDetail> {
    let fd = OwnedFd::open(ZTE_PON_DEV_PATH, O_RDONLY | O_CLOEXEC, 0).ok()?;
    let mut info = zte_pon_info::default();
    ioctl_ptr(fd.raw(), ZTE_PON_IOC_GET_INFO, &mut info).ok()?;

    let mut fac = load_factory_info(false).unwrap_or_default();
    let mut ucfg = load_uci_cfg(
        Some("/etc/config/pon"),
        Some("/etc/config/zte-pon"),
        Some(&fac),
    )
    .unwrap_or_default();

    let netdev = if ucfg.netdev.is_empty() {
        "pon".to_string()
    } else {
        ucfg.netdev.clone()
    };
    let i2c_bus = ucfg.i2c_bus;

    // Immediately scrub sensitive credentials loaded from factory/UCI.
    unsafe {
        secure_zero(fac.loid_passwd.as_bytes_mut());
        secure_zero(fac.regid.as_bytes_mut());
        secure_zero(ucfg.loid_passwd.as_bytes_mut());
        secure_zero(ucfg.regid.as_bytes_mut());
    }

    let raw_label = onu_state_str(info.onu_state, info.pon_mode);
    let o_state_label = clean_cli_dash(raw_label);
    let o_state = clean_cli_dash(raw_label.split_ascii_whitespace().next().unwrap_or(""));

    let mut out = LivePonDetail {
        mode: clean_cli_dash(mode_to_str(info.pon_mode)),
        o_state,
        o_state_label,
        tx_laser: Some(info.tx_enabled != 0),
        los: Some(info.rx_los != 0),
        pll_lock: Some(info.pll_locked != 0),
        cdr_lock: Some(info.cdr_locked != 0),
        sync_lock: Some(info.ds_synced != 0),
        onu_id: Some(info.onu_id as u64),
        eqd: Some(info.eqd as u64),
        active_sn: clean_cli_dash(cstr_from_buf(&info.sn)),
        active_loid: clean_cli_dash(cstr_from_buf(&info.loid)),
        auth_status: if info.loid_auth_status == 0xff {
            "unreported".to_string()
        } else {
            clean_cli_dash(auth_meaning_str(info.loid_auth_status as i32))
        },
        bosa_model: read_bosa_model_name(),
        ..LivePonDetail::default()
    };

    if let (Some(a2), _) = read_bosa_ddm_raw(Some(i2c_bus)) {
        let temp_raw = i16::from_be_bytes([a2[0], a2[1]]);
        let vcc_raw = u16::from_be_bytes([a2[2], a2[3]]);
        let bias_raw = u16::from_be_bytes([a2[4], a2[5]]);
        let tx_raw = u16::from_be_bytes([a2[6], a2[7]]);
        let rx_raw = u16::from_be_bytes([a2[8], a2[9]]);

        let temp_c = (temp_raw as f64) / 256.0;
        let vcc_v = (vcc_raw as f64) * 0.0001;
        let bias_ma = (bias_raw as f64) * 0.002;
        let tx_dbm = mw_to_dbm((tx_raw as f64) * 0.0001);
        let rx_dbm = mw_to_dbm((rx_raw as f64) * 0.0001);

        out.rx_dbm = rx_dbm.is_finite().then_some(rx_dbm);
        out.tx_dbm = tx_dbm.is_finite().then_some(tx_dbm);
        out.bias_ma = bias_ma.is_finite().then_some(bias_ma);
        out.temp_c = temp_c.is_finite().then_some(temp_c);
        out.voltage_v = vcc_v.is_finite().then_some(vcc_v);
    }

    let base_net = format!("/sys/class/net/{netdev}");
    if Path::new(&base_net).exists() {
        out.pon_mac = read_line_trimmed(&format!("{base_net}/address"))
            .map(|m| clean_cli_dash(&m))
            .unwrap_or_default();
        out.pon_rx_pkts = Some(read_u64_file(&format!("{base_net}/statistics/rx_packets"), 0));
        out.pon_tx_pkts = Some(read_u64_file(&format!("{base_net}/statistics/tx_packets"), 0));
    } else {
        out.pon_rx_pkts = Some(0);
        out.pon_tx_pkts = Some(0);
    }

    out.daemon_status_json = query_pond_ipc_json("STATUS\n");
    out.daemon_datapath_json = query_pond_ipc_json("DATAPATH\n").or_else(|| {
        let mut snap = Box::new(zte_pon_diag_snap::default());
        ioctl_ptr(fd.raw(), ZTE_PON_IOC_GET_DIAG_SNAP, snap.as_mut())
            .ok()
            .map(|_| format_kernel_datapath_fallback(&info, &snap))
    });

    Some(out)
}

pub fn fetch_pon_detail(sysroot: Option<&Path>) -> Option<LivePonDetail> {
    if sysroot.is_some() {
        return None;
    }
    let mtx = PON_DETAIL_CACHE.get_or_init(|| Mutex::new((TtlCache::new(), (0, [(0, 0); 3]))));
    let stamp = pon_detail_cache_stamp();
    let now = monotonic_ms();
    {
        let g = mtx.lock().unwrap_or_else(|e| e.into_inner());
        if g.0.value.is_some() && g.1 == stamp && now.saturating_sub(g.0.fetched_ms) < 2000 {
            return g.0.value.clone();
        }
    }
    let parsed = collect_pon_detail_in_process()?;
    let mut g = mtx.lock().unwrap_or_else(|e| e.into_inner());
    g.0.fetched_ms = monotonic_ms();
    g.0.value = Some(parsed.clone());
    g.1 = pon_detail_cache_stamp();
    Some(parsed)
}

/// Read-only `zte-pon.shm` snapshot WITHOUT touching `viewer_ms` (preserves 0-viewer silence).
pub(super) fn read_pon_shm_readonly() -> Option<zte_pon_shm> {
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

#[cfg(test)]
mod tests {
    use super::*;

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
    fn parse_ponctl_optical_ignores_l2_bridge_and_handles_models_ddm_and_non_finite() {
        // 1. DDM followed by `Optical L2 Bridge` must preserve bosa_model and all 5 metrics
        let after_l2br = "\
Optical GN28L95    : RX=-9.02 dBm TX=2.04 dBm Bias=9.95 mA Temp=45.67 C Vcc=3.320 V (already_calibrated)
Optical L2 Bridge  : pon_ppu_armed=1 hits=42
Kernel Datapath    : {\"service_ready\":true,\"count\":2}
";
        let p1 = parse_ponctl_output(after_l2br);
        assert_eq!(p1.bosa_model, "GN28L95");
        assert!((p1.rx_dbm.unwrap() - (-9.02)).abs() < 0.001);
        assert!((p1.tx_dbm.unwrap() - 2.04).abs() < 0.001);
        assert!((p1.bias_ma.unwrap() - 9.95).abs() < 0.001);
        assert!((p1.temp_c.unwrap() - 45.67).abs() < 0.001);
        assert!((p1.voltage_v.unwrap() - 3.320).abs() < 0.001);
        assert!(p1.daemon_datapath_json.unwrap().contains("\"count\":2"));

        // 2. `Optical L2 Bridge` before DDM produces identical optical fields
        let before_l2br = "\
Optical L2 Bridge  : pon_ppu_armed=0
Optical GN28L96    : RX=-18.50 dBm TX=1.10 dBm Bias=12.00 mA Temp=41.20 C Vcc=3.290 V
";
        let p2 = parse_ponctl_output(before_l2br);
        assert_eq!(p2.bosa_model, "GN28L96");
        assert!((p2.rx_dbm.unwrap() - (-18.50)).abs() < 0.001);
        assert!((p2.tx_dbm.unwrap() - 1.10).abs() < 0.001);

        // 3. GN28L97 and BOSA models parse cleanly; trailing DDM=all-zero does not overwrite
        for model in ["GN28L97", "BOSA"] {
            let txt = format!(
                "Optical {model} : RX=-12.34 dBm TX=0.00 dBm Bias=8.50 mA Temp=-5.25 C Vcc=3.300 V\n\
                 Optical {model} : DDM=all-zero\n"
            );
            let pm = parse_ponctl_output(&txt);
            assert_eq!(pm.bosa_model, model);
            assert!((pm.rx_dbm.unwrap() - (-12.34)).abs() < 0.001);
            assert_eq!(pm.tx_dbm, Some(0.0));
            assert!((pm.temp_c.unwrap() - (-5.25)).abs() < 0.001);
        }

        // 4. DDM=all-zero / cal-busy / i2c-err alone sets model only and leaves metrics None
        for tag in ["DDM=all-zero", "DDM=cal-busy", "DDM=i2c-fail"] {
            let txt = format!("Optical GN28L95 : {tag}\nOptical L2 Bridge : pon_ppu_armed=1\n");
            let pz = parse_ponctl_output(&txt);
            assert_eq!(pz.bosa_model, "GN28L95");
            assert!(pz.rx_dbm.is_none());
            assert!(pz.tx_dbm.is_none());
            assert!(pz.bias_ma.is_none());
            assert!(pz.temp_c.is_none());
            assert!(pz.voltage_v.is_none());
        }

        // 5. Non-finite / missing tokens become None; zero and negative values are preserved
        let non_finite = "Optical BOSA : RX=NaN dBm TX=1e999 dBm Bias=-inf mA Temp=0.00 C Vcc=-1.23 V\n";
        let pf = parse_ponctl_output(non_finite);
        assert_eq!(pf.bosa_model, "BOSA");
        assert!(pf.rx_dbm.is_none());
        assert!(pf.tx_dbm.is_none());
        assert!(pf.bias_ma.is_none());
        assert_eq!(pf.temp_c, Some(0.0));
        assert!((pf.voltage_v.unwrap() - (-1.23)).abs() < 0.001);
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
    fn parse_ponctl_filters_dash_placeholders() {
        let sample = "\
PON Mode / State   : - -> - (init=0, tx_laser=0)
ONU-ID / EqD       : - / -
Active SN / LOID   : - / - (auth=-)
Optical -          : RX=N/A
Datapath / Netdevs : service_ready=0 flows=0 | pon(down, mac=-, carrier=0)
";
        let p = parse_ponctl_output(sample);
        assert_eq!(p.mode, "");
        assert_eq!(p.o_state, "");
        assert_eq!(p.o_state_label, "");
        assert_eq!(p.active_sn, "");
        assert_eq!(p.active_loid, "");
        assert_eq!(p.auth_status, "");
        assert_eq!(p.bosa_model, "");
        assert_eq!(p.pon_mac, "");
        assert!(p.onu_id.is_none());
        assert!(p.eqd.is_none());
    }
}
