// SPDX-License-Identifier: GPL-2.0-only
//! Persistent, deduplicated list of the ONUs seen on this PON port.
//!
//! Port of the upstream `zte-pon-tools` `src/pon_peers.c` (upstream `4d623cf0`).
//! The kernel keeps one entry per serial number since it was loaded; this merges
//! that snapshot into a file which survives reboots.
//!
//! Merging is idempotent: the registrations of the running kernel table (epoch)
//! are kept apart from those of earlier ones, so the same snapshot can be merged
//! any number of times, by the daemon and by `zte-ponctl`.
//!
//! The ioctl ABI below mirrors the peer census addition to
//! `include/uapi/linux/zte_pon.h` (owned by the kernel patch series). It lives
//! here so the userspace tooling builds and degrades to `-ENOTTY` when the
//! running kernel driver does not implement the ioctls yet.

#![allow(dead_code)]

use crate::os_ffi::{
    close, flock, ioctl_ptr, open_path, EIO, ENOENT, EOPNOTSUPP, LOCK_EX, LOCK_NB, O_CLOEXEC,
    O_CREAT, O_RDWR,
};
use std::fs;
use std::io::Write;
use std::os::raw::{c_char, c_int, c_ulong};
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;
use zte_pon_core::crypto::bytes_to_hex;
use zte_pon_core::types::{mode_is_epon, mode_to_str, parse_sn_8b};
use zte_sys::libc_ffi::{io_cmd, ior, time_t};
use zte_sys::uapi_pon::{
    zte_pon_info, ZTE_PON_IOC_GET_INFO, ZTE_PON_IOC_MAGIC, ZTE_PON_MODE_GPON,
};

pub const ZTE_PON_PEERS_FILE: &str = "/etc/zte-pon-peers";
pub const ZTE_PON_PEERS_LOCK: &str = "/var/lock/zte-pon-peers.lock";

pub const ZTE_PON_MAX_PEERS: usize = 256;

/// One ONU seen on this PON port, unique by serial number.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct zte_pon_peer {
    /// 4-byte vendor ID + 4-byte vendor-specific SN.
    pub sn: [u8; 8],
    /// Last ONU-ID the OLT assigned to this SN.
    pub onu_id: u16,
    /// `enum zte_pon_mode` it was seen in.
    pub pon_mode: u8,
    pub reserved: u8,
    /// Registrations, repeated copies not counted.
    pub reg_cnt: u32,
    /// `CLOCK_BOOTTIME` of the first registration.
    pub first_ns: u64,
    /// `CLOCK_BOOTTIME` of the last registration.
    pub last_ns: u64,
}

#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct zte_pon_peers {
    /// Changes when the table starts over.
    pub epoch: u64,
    /// `CLOCK_BOOTTIME` of this snapshot.
    pub now_ns: u64,
    pub assign_rx: u32,
    pub assign_bad: u32,
    pub foreign_rx: u32,
    pub unconfirmed: u32,
    pub evicted: u32,
    pub count: u32,
    pub peers: [zte_pon_peer; ZTE_PON_MAX_PEERS],
}

impl Default for zte_pon_peers {
    fn default() -> Self {
        Self {
            epoch: 0,
            now_ns: 0,
            assign_rx: 0,
            assign_bad: 0,
            foreign_rx: 0,
            unconfirmed: 0,
            evicted: 0,
            count: 0,
            peers: [zte_pon_peer::default(); ZTE_PON_MAX_PEERS],
        }
    }
}

const _: () = assert!(std::mem::size_of::<zte_pon_peer>() == 32);
const _: () = assert!(std::mem::size_of::<zte_pon_peers>() == 8232);

/// `_IOR('Z', 0x0c, struct zte_pon_peers)` — must match the kernel UAPI.
pub const ZTE_PON_IOC_GET_PEERS: c_ulong = ior::<zte_pon_peers>(ZTE_PON_IOC_MAGIC, 0x0c);
/// `_IO('Z', 0x0d)`.
pub const ZTE_PON_IOC_CLEAR_PEERS: c_ulong = io_cmd(ZTE_PON_IOC_MAGIC, 0x0d);

const PEERS_MAGIC: &str = "zte-pon-peers 2";
const PEERS_MAX: usize = 512;
/// A clock step (NTP after boot) larger than this corrects the stored times.
const PEERS_CLOCK_STEP_S: i64 = 60;
/// Counters and last-seen times alone are written at most this often.
const PEERS_MINOR_SAVE_S: i64 = 3600;

#[derive(Clone, Copy, Debug, Default)]
struct PeerRec {
    sn: [u8; 8],
    mode: u8,
    onu_id: u16,
    regs_prev: u32,
    regs_cur: u32,
    first: i64,
    last: i64,
    self_: bool,
    replaced: bool,
}

#[derive(Clone, Debug, Default)]
struct PeerDb {
    epoch: u64,
    recs: Vec<PeerRec>,
    dirty: bool,
    dirty_minor: bool,
}

/// The way it is printed on the label: ZTEG12345678.
fn peer_sn_str(sn: &[u8; 8]) -> String {
    if sn[..4].iter().all(|c| c.is_ascii_alphanumeric()) {
        let mut out = String::with_capacity(16);
        out.push_str(std::str::from_utf8(&sn[..4]).unwrap_or("????"));
        out.push_str(&bytes_to_hex(&sn[4..8], true));
        out
    } else {
        bytes_to_hex(sn, true)
    }
}

/// XG-PON and XGS-PON ONUs share one OLT channel and its ONU-IDs, GPON does not.
fn peer_same_channel(a: u8, b: u8) -> bool {
    (a == ZTE_PON_MODE_GPON) == (b == ZTE_PON_MODE_GPON)
}

fn peer_find(db: &PeerDb, sn: &[u8; 8]) -> Option<usize> {
    db.recs.iter().position(|r| &r.sn == sn)
}

fn peer_add(db: &mut PeerDb, sn: &[u8; 8]) -> usize {
    let idx = if db.recs.len() < PEERS_MAX {
        db.recs.push(PeerRec::default());
        db.recs.len() - 1
    } else {
        let mut oldest = 0usize;
        for i in 1..db.recs.len() {
            if db.recs[i].last < db.recs[oldest].last {
                oldest = i;
            }
        }
        oldest
    };
    db.recs[idx] = PeerRec {
        sn: *sn,
        ..PeerRec::default()
    };
    db.dirty = true;
    idx
}

fn peer_set_id(db: &mut PeerDb, idx: usize, mode: u8, onu_id: u16) {
    let r = &mut db.recs[idx];
    if r.onu_id != onu_id || !peer_same_channel(r.mode, mode) {
        db.dirty = true;
    }
    r.onu_id = onu_id;
    r.mode = mode;
}

fn peers_load(db: &mut PeerDb, path: &Path) {
    let Ok(content) = fs::read_to_string(path) else {
        return;
    };
    let mut lines = content.lines();
    match lines.next() {
        Some(first) if first == PEERS_MAGIC => {}
        _ => return,
    }
    for line in lines {
        let mut it = line.split_whitespace();
        let Some(tag) = it.next() else { continue };
        if tag == "epoch" {
            if let Some(v) = it.next().and_then(|s| u64::from_str_radix(s, 16).ok()) {
                db.epoch = v;
            }
            continue;
        }
        if tag != "onu" {
            continue;
        }
        let (Some(sn_s), Some(mode_s), Some(id_s), Some(prev_s), Some(cur_s), Some(first_s), Some(last_s)) =
            (it.next(), it.next(), it.next(), it.next(), it.next(), it.next(), it.next())
        else {
            continue;
        };
        let (Ok(mode), Ok(onu_id), Ok(regs_prev), Ok(regs_cur), Ok(first), Ok(last)) = (
            mode_s.parse::<u32>(),
            id_s.parse::<u32>(),
            prev_s.parse::<u32>(),
            cur_s.parse::<u32>(),
            first_s.parse::<i64>(),
            last_s.parse::<i64>(),
        ) else {
            continue;
        };
        let Some(sn) = parse_sn_8b(sn_s) else {
            continue;
        };
        if mode > 0xff || onu_id > 0xffff {
            continue;
        }
        if db.recs.len() < PEERS_MAX && peer_find(db, &sn).is_none() {
            db.recs.push(PeerRec {
                sn,
                mode: mode as u8,
                onu_id: onu_id as u16,
                regs_prev,
                regs_cur,
                first,
                last,
                self_: false,
                replaced: false,
            });
        }
    }
}

fn peers_save(db: &PeerDb, path: &Path) -> Result<(), i32> {
    let tmp = format!("{}.tmp", path.display());
    let mut f = fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .open(&tmp)
        .map_err(|e| -e.raw_os_error().unwrap_or(EIO))?;
    let mut out = String::with_capacity(64 + db.recs.len() * 72);
    out.push_str(PEERS_MAGIC);
    out.push('\n');
    out.push_str(&format!("epoch {:016x}\n", db.epoch));
    for r in &db.recs {
        out.push_str(&format!(
            "onu {} {} {} {} {} {} {}\n",
            peer_sn_str(&r.sn),
            r.mode,
            r.onu_id,
            r.regs_prev,
            r.regs_cur,
            r.first,
            r.last
        ));
    }
    if f.write_all(out.as_bytes()).is_err() || f.sync_all().is_err() {
        drop(f);
        let _ = fs::remove_file(&tmp);
        return Err(-EIO);
    }
    drop(f);
    if fs::rename(&tmp, path).is_err() {
        let _ = fs::remove_file(&tmp);
        return Err(-EIO);
    }
    Ok(())
}

/// Seconds since the Unix epoch (wall clock).
fn now_unix() -> i64 {
    use std::time::{SystemTime, UNIX_EPOCH};
    match SystemTime::now().duration_since(UNIX_EPOCH) {
        Ok(d) => d.as_secs() as i64,
        Err(_) => 0,
    }
}

fn peers_merge(db: &mut PeerDb, k: &zte_pon_peers, info: &zte_pon_info, now: i64) {
    if db.epoch != k.epoch {
        for r in db.recs.iter_mut() {
            r.regs_prev = r.regs_prev.wrapping_add(r.regs_cur);
            r.regs_cur = 0;
        }
        db.epoch = k.epoch;
        db.dirty_minor = true;
    }

    let n = (k.count as usize).min(ZTE_PON_MAX_PEERS);
    for i in 0..n {
        let p = &k.peers[i];
        let first = now.wrapping_sub((k.now_ns.wrapping_sub(p.first_ns) / 1_000_000_000) as i64);
        let last = now.wrapping_sub((k.now_ns.wrapping_sub(p.last_ns) / 1_000_000_000) as i64);
        let idx = match peer_find(db, &p.sn) {
            Some(idx) => idx,
            None => {
                let idx = peer_add(db, &p.sn);
                db.recs[idx].first = first;
                db.recs[idx].mode = p.pon_mode;
                idx
            }
        };
        if db.recs[idx].regs_prev == 0
            && db.recs[idx].regs_cur != 0
            && ((db.recs[idx].first as i128) - (first as i128)).abs() > PEERS_CLOCK_STEP_S as i128
        {
            // First seen in this epoch, before the clock was set.
            db.recs[idx].first = first;
            db.dirty_minor = true;
        }
        peer_set_id(db, idx, p.pon_mode, p.onu_id);
        if db.recs[idx].regs_cur != p.reg_cnt
            || ((db.recs[idx].last as i128) - (last as i128)).abs() > PEERS_CLOCK_STEP_S as i128
        {
            db.dirty_minor = true;
        }
        db.recs[idx].regs_cur = p.reg_cnt;
        db.recs[idx].last = if last > db.recs[idx].first {
            last
        } else {
            db.recs[idx].first
        };
    }

    // Our own assignment may predate the table, e.g. after clearing it.
    if !mode_is_epon(info.pon_mode) {
        let self_sn_s = zte_sys::libc_ffi::cstr_from_buf(&info.sn);
        if let Some(self_sn) = parse_sn_8b(self_sn_s) {
            let found = peer_find(db, &self_sn);
            if info.onu_state == 5 {
                let idx = match found {
                    Some(idx) => idx,
                    None => {
                        let idx = peer_add(db, &self_sn);
                        db.recs[idx].mode = info.pon_mode;
                        db.recs[idx].first = now;
                        db.recs[idx].last = now;
                        idx
                    }
                };
                peer_set_id(db, idx, info.pon_mode, info.onu_id);
            }
            if let Some(idx) = peer_find(db, &self_sn) {
                db.recs[idx].self_ = true;
            }
        }
    }

    /*
     * An ONU-ID belongs to one ONU at a time. Whoever got it last holds it,
     * the previous holder was swapped for a new unit or moved away.
     */
    let len = db.recs.len();
    for j in 0..len {
        db.recs[j].replaced = false;
        if db.recs[j].self_ && info.onu_state == 5 {
            continue;
        }
        for m in 0..len {
            if m == j {
                continue;
            }
            let a = db.recs[j];
            let b = db.recs[m];
            if a.onu_id != b.onu_id || !peer_same_channel(a.mode, b.mode) {
                continue;
            }
            db.recs[j].replaced = (b.self_ && info.onu_state == 5)
                || b.last > a.last
                || (b.last == a.last && m > j);
            if db.recs[j].replaced {
                break;
            }
        }
    }
}

fn peers_lock(wait: bool) -> Result<c_int, i32> {
    let fd = open_path(
        ZTE_PON_PEERS_LOCK,
        O_RDWR | O_CREAT | O_CLOEXEC,
        0o600,
    )
    .map_err(|e| -e.raw_os_error().unwrap_or(EIO))?;
    let flags = LOCK_EX | if wait { 0 } else { LOCK_NB };
    if unsafe { flock(fd, flags) } != 0 {
        let err = -std::io::Error::last_os_error()
            .raw_os_error()
            .unwrap_or(EIO);
        unsafe {
            close(fd);
        }
        return Err(err);
    }
    Ok(fd)
}

fn peers_save_due(db: &PeerDb, path: &Path, now: i64, flush: bool) -> bool {
    if db.dirty {
        return true;
    }
    if !db.dirty_minor {
        return false;
    }
    if flush {
        return true;
    }
    match fs::metadata(path).and_then(|m| m.modified()) {
        Ok(mtime) => {
            let mtime_s = mtime
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_secs() as i64)
                .unwrap_or(0);
            (now - mtime_s).abs() >= PEERS_MINOR_SAVE_S
        }
        Err(_) => true,
    }
}

fn peers_update(
    pon_fd: c_int,
    wait: bool,
    flush: bool,
) -> Result<(PeerDb, Box<zte_pon_peers>, zte_pon_info), i32> {
    let mut k = Box::new(zte_pon_peers::default());
    let lock = peers_lock(wait)?;
    let mut err = 0i32;
    let mut info = zte_pon_info::default();
    if let Err(e) = ioctl_ptr(pon_fd, ZTE_PON_IOC_GET_INFO, &mut info) {
        err = -e.raw_os_error().unwrap_or(EIO);
    } else if let Err(e) = ioctl_ptr(pon_fd, ZTE_PON_IOC_GET_PEERS, k.as_mut()) {
        err = -e.raw_os_error().unwrap_or(EIO);
    }
    let mut db = PeerDb::default();
    if err == 0 {
        let now = now_unix();
        let file = Path::new(ZTE_PON_PEERS_FILE);
        peers_load(&mut db, file);
        peers_merge(&mut db, &k, &info, now);
        if peers_save_due(&db, file, now, flush) {
            err = match peers_save(&db, file) {
                Ok(()) => 0,
                Err(e) => e,
            };
        }
    }
    unsafe {
        close(lock);
    }
    if err != 0 {
        Err(err)
    } else {
        Ok((db, k, info))
    }
}

/// Read the kernel table and merge it into the file. Never blocks the OMCI loop on zte-ponctl.
pub fn sync(pon_fd: c_int, flush: bool) -> i32 {
    match peers_update(pon_fd, false, flush) {
        Ok(_) => 0,
        Err(e) => e,
    }
}

pub fn clear(pon_fd: c_int) -> i32 {
    let lock = match peers_lock(true) {
        Ok(fd) => fd,
        Err(e) => return e,
    };
    let mut err = 0i32;
    if unsafe { zte_sys::libc_ffi::ioctl(pon_fd, ZTE_PON_IOC_CLEAR_PEERS) } < 0 {
        err = -std::io::Error::last_os_error()
            .raw_os_error()
            .unwrap_or(EIO);
    } else if let Err(e) = fs::remove_file(ZTE_PON_PEERS_FILE) {
        if e.raw_os_error() != Some(ENOENT) {
            err = -e.raw_os_error().unwrap_or(EIO);
        }
    }
    unsafe {
        close(lock);
    }
    err
}

fn peer_cmp(a: &PeerRec, b: &PeerRec) -> std::cmp::Ordering {
    use std::cmp::Ordering;
    if a.replaced != b.replaced {
        return if a.replaced {
            Ordering::Greater
        } else {
            Ordering::Less
        };
    }
    if a.onu_id != b.onu_id {
        return a.onu_id.cmp(&b.onu_id);
    }
    a.last.cmp(&b.last)
}

fn peers_format_json(db: &mut PeerDb, k: &zte_pon_peers, info: &zte_pon_info) -> String {
    db.recs.sort_by(peer_cmp);
    let mut active = 0u32;
    let mut replaced = 0u32;
    let mut since = 0i64;
    for r in &db.recs {
        if !peer_same_channel(r.mode, info.pon_mode) {
            continue;
        }
        if r.replaced {
            replaced += 1;
        } else {
            active += 1;
        }
        if since == 0 || r.first < since {
            since = r.first;
        }
    }
    let mut out = String::with_capacity(512);
    out.push_str(&format!(
        "{{\"supported\":true,\"mode\":\"{}\",\"count\":{},\"replaced\":{},\"since\":{},\"assign_rx\":{},\"assign_bad\":{},\"foreign_rx\":{},\"unconfirmed\":{},\"evicted\":{},\"peers\":[",
        mode_to_str(info.pon_mode),
        active,
        replaced,
        since,
        k.assign_rx,
        k.assign_bad,
        k.foreign_rx,
        k.unconfirmed,
        k.evicted
    ));
    let mut comma = false;
    for r in &db.recs {
        if !peer_same_channel(r.mode, info.pon_mode) {
            continue;
        }
        if comma {
            out.push(',');
        }
        out.push_str(&format!(
            "{{\"sn\":\"{}\",\"onu_id\":{},\"regs\":{},\"first\":{},\"last\":{},\"self\":{},\"replaced\":{}}}",
            peer_sn_str(&r.sn),
            r.onu_id,
            r.regs_prev.wrapping_add(r.regs_cur),
            r.first,
            r.last,
            if r.self_ { "true" } else { "false" },
            if r.replaced { "true" } else { "false" }
        ));
        comma = true;
    }
    out.push_str("]}");
    out
}

/// `struct tm` (glibc, musl and macOS share this layout on 64-bit).
#[repr(C)]
struct CTm {
    tm_sec: c_int,
    tm_min: c_int,
    tm_hour: c_int,
    tm_mday: c_int,
    tm_mon: c_int,
    tm_year: c_int,
    tm_wday: c_int,
    tm_yday: c_int,
    tm_isdst: c_int,
    tm_gmtoff: std::os::raw::c_long,
    tm_zone: *const c_char,
}

impl Default for CTm {
    fn default() -> Self {
        Self {
            tm_sec: 0,
            tm_min: 0,
            tm_hour: 0,
            tm_mday: 0,
            tm_mon: 0,
            tm_year: 0,
            tm_wday: 0,
            tm_yday: 0,
            tm_isdst: 0,
            tm_gmtoff: 0,
            tm_zone: std::ptr::null(),
        }
    }
}

extern "C" {
    fn localtime_r(timep: *const time_t, result: *mut CTm) -> *mut CTm;
    fn strftime(s: *mut c_char, max: usize, format: *const c_char, tm: *const CTm) -> usize;
}

fn peer_time_str(t: i64) -> String {
    let tt = t as time_t;
    let mut tm = CTm::default();
    let mut buf = [0u8; 32];
    let fmt = b"%Y-%m-%d %H:%M\0";
    let n = unsafe {
        if localtime_r(&tt, &mut tm).is_null() {
            0
        } else {
            strftime(
                buf.as_mut_ptr() as *mut c_char,
                buf.len(),
                fmt.as_ptr() as *const c_char,
                &tm,
            )
        }
    };
    if n == 0 {
        return String::from("-");
    }
    let end = buf.iter().position(|&b| b == 0).unwrap_or(buf.len());
    String::from_utf8_lossy(&buf[..end]).into_owned()
}

fn peers_print(db: &mut PeerDb, k: &zte_pon_peers, info: &zte_pon_info) {
    db.recs.sort_by(peer_cmp);
    let mut active = 0u32;
    let mut replaced = 0u32;
    println!(
        "{:<7} {:<17} {:<5} {:<17} {:<17} {}",
        "ONU_ID", "SN", "REGS", "FIRST_SEEN", "LAST_REGISTERED", "NOTE"
    );
    for r in &db.recs {
        if !peer_same_channel(r.mode, info.pon_mode) {
            continue;
        }
        if r.replaced {
            replaced += 1;
        } else {
            active += 1;
        }
        let note = if r.self_ {
            "this unit"
        } else if r.replaced {
            "replaced"
        } else {
            ""
        };
        println!(
            "{:<7} {:<17} {:<5} {:<17} {:<17} {}",
            r.onu_id,
            peer_sn_str(&r.sn),
            r.regs_prev.wrapping_add(r.regs_cur),
            peer_time_str(r.first),
            peer_time_str(r.last),
            note
        );
    }
    println!();
    println!(
        "ONUs found on this {} port: {} (including this unit), {} replaced",
        mode_to_str(info.pon_mode),
        active,
        replaced
    );
    println!(
        "Since load: {} assignments heard ({} bad), {} PLOAM to other ONUs, {} SN unconfirmed",
        k.assign_rx, k.assign_bad, k.foreign_rx, k.unconfirmed
    );
}

/// `zte-ponctl peers [--json]`: merge and print the list. Returns 0 or -errno.
pub fn show(pon_fd: c_int, as_json: bool) -> i32 {
    let (mut db, k, info) = match peers_update(pon_fd, true, false) {
        Ok(v) => v,
        Err(e) => return e,
    };
    if mode_is_epon(info.pon_mode) {
        return -EOPNOTSUPP;
    }
    if as_json {
        println!("{}", peers_format_json(&mut db, &k, &info));
    } else {
        peers_print(&mut db, &k, &info);
    }
    0
}

#[cfg(test)]
mod tests {
    use super::*;
    use zte_pon_core::types::mode_from_str;
    use zte_sys::uapi_pon::{ZTE_PON_IOC_MAGIC, ZTE_PON_MODE_XGPON};

    fn sn8(s: &str) -> [u8; 8] {
        parse_sn_8b(s).expect("valid serial")
    }

    fn info_for(mode: u8) -> zte_pon_info {
        let mut info = zte_pon_info::default();
        info.pon_mode = mode;
        info.onu_state = 5;
        info.onu_id = 3;
        zte_sys::libc_ffi::copy_str_to_buf(&mut info.sn, "ZTEG00000002");
        info
    }

    fn temp_path(tag: &str) -> std::path::PathBuf {
        let mut p = std::env::temp_dir();
        let n = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        p.push(format!("zte-pon-peers-test-{tag}-{}-{n}", std::process::id()));
        p
    }

    #[test]
    fn uapi_abi_matches_kernel_headers() {
        // struct sizes and ioctl numbers must match include/uapi/linux/zte_pon.h.
        assert_eq!(std::mem::size_of::<zte_pon_peer>(), 32);
        assert_eq!(std::mem::size_of::<zte_pon_peers>(), 8232);
        assert_eq!(
            ZTE_PON_IOC_GET_PEERS,
            ((2u64 << 30) | (8232u64 << 16) | ((ZTE_PON_IOC_MAGIC as u64) << 8) | 0x0c) as c_ulong
        );
        assert_eq!(
            ZTE_PON_IOC_CLEAR_PEERS,
            (((ZTE_PON_IOC_MAGIC as u64) << 8) | 0x0d) as c_ulong
        );
        // Field offsets checked by the kernel copy_to_user of struct zte_pon_peer.
        assert_eq!(std::mem::offset_of!(zte_pon_peer, onu_id), 8);
        assert_eq!(std::mem::offset_of!(zte_pon_peer, pon_mode), 10);
        assert_eq!(std::mem::offset_of!(zte_pon_peer, reg_cnt), 12);
        assert_eq!(std::mem::offset_of!(zte_pon_peer, first_ns), 16);
        assert_eq!(std::mem::offset_of!(zte_pon_peer, last_ns), 24);
        assert_eq!(std::mem::offset_of!(zte_pon_peers, peers), 40);
    }

    #[test]
    fn label_formatting_matches_upstream() {
        assert_eq!(peer_sn_str(&sn8("ZTEG12345678")), "ZTEG12345678");
        assert_eq!(peer_sn_str(&sn8("ZTEG00000002")), "ZTEG00000002");
        assert_eq!(
            peer_sn_str(&[0, 1, 2, 3, 4, 5, 6, 7]),
            "0001020304050607"
        );
    }

    #[test]
    fn merge_dedupes_and_marks_self_and_replaced() {
        let mut k = zte_pon_peers::default();
        k.epoch = 7;
        k.now_ns = 1_000_000_000_000; // 1000 s boot time
        k.count = 2;
        k.assign_rx = 12;
        k.assign_bad = 1;
        k.foreign_rx = 4;
        k.unconfirmed = 2;
        k.peers[0] = zte_pon_peer {
            sn: sn8("ZTEG00000001"),
            onu_id: 1,
            pon_mode: ZTE_PON_MODE_XGPON,
            reserved: 0,
            reg_cnt: 2,
            first_ns: 600_000_000_000,
            last_ns: 900_000_000_000,
        };
        k.peers[1] = zte_pon_peer {
            sn: sn8("ZTEG00000002"),
            onu_id: 3,
            pon_mode: ZTE_PON_MODE_XGPON,
            reserved: 0,
            reg_cnt: 1,
            first_ns: 800_000_000_000,
            last_ns: 950_000_000_000,
        };
        let info = info_for(ZTE_PON_MODE_XGPON);
        let mut db = PeerDb::default();
        peers_merge(&mut db, &k, &info, 1_000_100);
        assert_eq!(db.recs.len(), 2);
        assert_eq!(db.epoch, 7);
        assert!(db.dirty);
        let self_idx = peer_find(&db, &sn8("ZTEG00000002")).unwrap();
        assert!(db.recs[self_idx].self_);
        let other = peer_find(&db, &sn8("ZTEG00000001")).unwrap();
        assert!(!db.recs[other].self_);
        assert!(!db.recs[other].replaced);
        assert_eq!(db.recs[other].onu_id, 1);
        assert_eq!(db.recs[other].regs_cur, 2);
        assert_eq!(db.recs[other].first, 1_000_100 - 400);
        assert_eq!(db.recs[other].last, 1_000_100 - 100);

        // Merging the same snapshot again is idempotent (counts do not grow).
        db.dirty = false;
        db.dirty_minor = false;
        peers_merge(&mut db, &k, &info, 1_000_100);
        assert_eq!(db.recs.len(), 2);
        assert_eq!(db.recs[other].regs_cur, 2);
        assert!(!db.dirty);

        // A new epoch folds current registrations into previous ones.
        k.epoch = 8;
        k.count = 1;
        k.now_ns = 2_000_000_000_000;
        k.peers[0].reg_cnt = 1;
        k.peers[0].first_ns = 1_500_000_000_000;
        k.peers[0].last_ns = 1_900_000_000_000;
        peers_merge(&mut db, &k, &info, 2_000_100);
        assert_eq!(db.epoch, 8);
        let other = peer_find(&db, &sn8("ZTEG00000001")).unwrap();
        assert_eq!(db.recs[other].regs_prev, 2);
        assert_eq!(db.recs[other].regs_cur, 1);
        assert!(db.dirty_minor);

        // A newer unit that took over ONU-ID 1 marks the previous holder replaced.
        k.count = 2;
        k.peers[1] = zte_pon_peer {
            sn: sn8("ZTEG00000003"),
            onu_id: 1,
            pon_mode: ZTE_PON_MODE_XGPON,
            reserved: 0,
            reg_cnt: 1,
            first_ns: 1_800_000_000_000,
            last_ns: 1_950_000_000_000,
        };
        peers_merge(&mut db, &k, &info, 2_000_100);
        let old = peer_find(&db, &sn8("ZTEG00000001")).unwrap();
        let new = peer_find(&db, &sn8("ZTEG00000003")).unwrap();
        assert!(db.recs[old].replaced, "old holder of ONU-ID 1 must be replaced");
        assert!(!db.recs[new].replaced);
    }

    #[test]
    fn json_format_matches_diagnostics_contract() {
        let mut k = zte_pon_peers::default();
        k.epoch = 1;
        k.now_ns = 100_000_000_000;
        k.count = 1;
        k.assign_rx = 5;
        k.peers[0] = zte_pon_peer {
            sn: sn8("ZTEG00000001"),
            onu_id: 2,
            pon_mode: ZTE_PON_MODE_XGPON,
            reserved: 0,
            reg_cnt: 3,
            first_ns: 10_000_000_000,
            last_ns: 90_000_000_000,
        };
        let info = info_for(ZTE_PON_MODE_XGPON);
        let mut db = PeerDb::default();
        peers_merge(&mut db, &k, &info, 100);
        let json = peers_format_json(&mut db, &k, &info);
        assert!(json.starts_with("{\"supported\":true,"), "{json}");
        assert!(json.contains("\"mode\":\"xgpon\""), "{json}");
        assert!(json.contains("\"count\":2"), "{json}");
        assert!(json.contains("\"assign_rx\":5"), "{json}");
        assert!(json.contains("\"sn\":\"ZTEG00000001\",\"onu_id\":2,\"regs\":3"), "{json}");
        assert!(json.contains("\"self\":true"), "{json}");
        assert!(json.contains("\"self\":false"), "{json}");
        assert!(json.ends_with("]}"), "{json}");
    }

    #[test]
    fn save_and_load_roundtrip() {
        let path = temp_path("roundtrip");
        let mut db = PeerDb::default();
        db.epoch = 0x0123456789abcdef;
        let mut k = zte_pon_peers::default();
        k.epoch = db.epoch;
        k.now_ns = 50_000_000_000;
        k.count = 1;
        k.peers[0] = zte_pon_peer {
            sn: sn8("ZTEG12345678"),
            onu_id: 7,
            pon_mode: ZTE_PON_MODE_XGPON,
            reserved: 0,
            reg_cnt: 4,
            first_ns: 5_000_000_000,
            last_ns: 45_000_000_000,
        };
        let info = info_for(ZTE_PON_MODE_XGPON);
        peers_merge(&mut db, &k, &info, 50);
        peers_save(&db, &path).expect("save peers file");
        let meta = fs::metadata(&path).unwrap();
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(meta.permissions().mode() & 0o777, 0o600);
        let text = fs::read_to_string(&path).unwrap();
        assert!(text.starts_with("zte-pon-peers 2\nepoch 0123456789abcdef\n"), "{text}");
        let mut loaded = PeerDb::default();
        peers_load(&mut loaded, &path);
        assert_eq!(loaded.epoch, db.epoch);
        assert_eq!(loaded.recs.len(), 2);
        let r = &loaded.recs[peer_find(&loaded, &sn8("ZTEG12345678")).unwrap()];
        assert_eq!(r.onu_id, 7);
        assert_eq!(r.mode, ZTE_PON_MODE_XGPON);
        assert_eq!(r.regs_cur, 4);
        assert_eq!(r.first, db.recs[peer_find(&db, &sn8("ZTEG12345678")).unwrap()].first);
        assert_eq!(r.last, db.recs[peer_find(&db, &sn8("ZTEG12345678")).unwrap()].last);
        let _ = fs::remove_file(&path);
    }

    #[test]
    fn mode_names_roundtrip() {
        assert_eq!(mode_to_str(mode_from_str("xgpon")), "xgpon");
    }
}
