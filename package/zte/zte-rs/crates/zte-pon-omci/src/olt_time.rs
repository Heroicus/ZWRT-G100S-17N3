// SPDX-License-Identifier: GPL-2.0-only
//! Set the system clock from the OLT OMCI Synchronize Time (ME 256, action 24).
//!
//! Port of the upstream `zte-pon-tools` `olt_time_apply()` hardening
//! (upstream `de6efe96`):
//! - only ONU-G (class 256, entity 0) with at least 7 payload bytes;
//! - year 2026..=2037, month/day/hour/minute/second range checked and calendar
//!   normalisation (`mktime`/`timegm` turning 30 February into 2 March) rejected;
//! - local time by default, UTC when `olt_time_utc` (or `olt_time utc`) is set;
//! - differences smaller than 2 s ignored (the OLT only sends whole seconds);
//! - never roll back more than 24 h nor jump forward more than 5 years;
//! - leave the clock alone when NTP already synchronized it (`adjtimex`,
//!   `STA_UNSYNC` clear).

use crate::ctx::PondCtx;
use crate::os_ffi::{timespec, time_t, CLOCK_REALTIME};
use std::os::raw::{c_char, c_int, c_long};
use std::time::{SystemTime, UNIX_EPOCH};

/// The OLT sends whole seconds, so a smaller difference says nothing.
pub const OLT_TIME_MIN_STEP_S: i64 = 2;
pub const OLT_TIME_MAX_BACKWARD_S: i64 = 24 * 3600;
pub const OLT_TIME_MAX_FORWARD_S: i64 = 5 * 365 * 24 * 3600;

/// `STA_UNSYNC` from `<sys/timex.h>`: clock is not synchronized to a time source.
#[cfg(target_os = "linux")]
const STA_UNSYNC: c_int = 0x0040;

/// `struct tm` (glibc, musl and macOS share this layout on 64-bit).
#[repr(C)]
#[derive(Clone, Copy)]
struct Tm {
    tm_sec: c_int,
    tm_min: c_int,
    tm_hour: c_int,
    tm_mday: c_int,
    tm_mon: c_int,
    tm_year: c_int,
    tm_wday: c_int,
    tm_yday: c_int,
    tm_isdst: c_int,
    tm_gmtoff: c_long,
    tm_zone: *const c_char,
}

impl Default for Tm {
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

/// Leading fields of Linux `struct timex` (UAPI `<linux/timex.h>`, 64-bit).
/// Only `status` is read; the tail is oversized so the kernel never writes past
/// the buffer.
#[repr(C)]
#[allow(dead_code)]
struct Timex {
    modes: u32,
    _pad0: u32,
    offset: c_long,
    freq: c_long,
    maxerror: c_long,
    esterror: c_long,
    status: c_int,
    _pad1: u32,
    constant: c_long,
    precision: c_long,
    tolerance: c_long,
    time_sec: c_long,
    time_usec: c_long,
    tick: c_long,
    ppsfreq: c_long,
    jitter: c_long,
    shift: c_int,
    _pad2: u32,
    stabil: c_long,
    jitcnt: c_long,
    calcnt: c_long,
    errcnt: c_long,
    stbcnt: c_long,
    tai: c_int,
    _reserved: [u8; 64],
}

extern "C" {
    fn mktime(tm: *mut Tm) -> time_t;
    fn timegm(tm: *mut Tm) -> time_t;
    fn clock_settime(clk_id: c_int, tp: *const timespec) -> c_int;
}

#[cfg(target_os = "linux")]
extern "C" {
    fn adjtimex(buf: *mut Timex) -> c_int;
}

/// Decides what to do with `off = olt - now` (seconds).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OffsetVerdict {
    /// Difference smaller than [`OLT_TIME_MIN_STEP_S`]: keep the clock.
    Ignore,
    /// Backward more than 24 h or forward more than 5 years: keep the clock and log.
    OutOfRange,
    /// Plausible offset: apply it unless NTP owns the clock.
    Apply,
}

pub fn judge_offset(off: i64) -> OffsetVerdict {
    if off > -OLT_TIME_MIN_STEP_S && off < OLT_TIME_MIN_STEP_S {
        return OffsetVerdict::Ignore;
    }
    if !(-OLT_TIME_MAX_BACKWARD_S..=OLT_TIME_MAX_FORWARD_S).contains(&off) {
        return OffsetVerdict::OutOfRange;
    }
    OffsetVerdict::Apply
}

/// Parses an ONU-G Synchronize Time payload:
/// year (2 bytes big-endian), month, day, hour, minute, second.
///
/// ITU-T G.988 §11.2.9.2 leaves local vs UTC unspecified; default to local
/// time matching carrier OLTs unless `utc` is set. Returns Unix seconds.
pub fn olt_time_parse(p: &[u8], utc: bool) -> Option<i64> {
    if p.len() < 7 {
        return None;
    }
    let year = u16::from_be_bytes([p[0], p[1]]);
    if !(2026..=2037).contains(&year)
        || !(1..=12).contains(&p[2])
        || !(1..=31).contains(&p[3])
        || p[4] > 23
        || p[5] > 59
        || p[6] > 59
    {
        return None;
    }
    let mut tm = Tm {
        tm_year: year as c_int - 1900,
        tm_mon: p[2] as c_int - 1,
        tm_mday: p[3] as c_int,
        tm_hour: p[4] as c_int,
        tm_min: p[5] as c_int,
        tm_sec: p[6] as c_int,
        tm_isdst: if utc { 0 } else { -1 },
        ..Tm::default()
    };
    let want = tm;
    let out = unsafe { if utc { timegm(&mut tm) } else { mktime(&mut tm) } };
    if out == -1 {
        return None;
    }
    // mktime()/timegm() normalize 30 February into 2 March instead of failing.
    if tm.tm_year != want.tm_year
        || tm.tm_mon != want.tm_mon
        || tm.tm_mday != want.tm_mday
        || tm.tm_hour != want.tm_hour
        || tm.tm_min != want.tm_min
        || tm.tm_sec != want.tm_sec
    {
        return None;
    }
    Some(out as i64)
}

fn now_unix() -> i64 {
    match SystemTime::now().duration_since(UNIX_EPOCH) {
        Ok(d) => d.as_secs() as i64,
        Err(_) => 0,
    }
}

/// NTP is more precise, and right even when the clock of the OLT is not.
#[cfg(target_os = "linux")]
fn ntp_is_synced() -> bool {
    let mut tx: Timex = unsafe { std::mem::zeroed() };
    let rc = unsafe { adjtimex(&mut tx) };
    rc >= 0 && (tx.status & STA_UNSYNC) == 0
}

/// Host builds (macOS tests) never own the clock; the target is Linux/musl.
#[cfg(not(target_os = "linux"))]
fn ntp_is_synced() -> bool {
    false
}

/// There is no RTC, and a bridging ONU may have no route to an NTP server.
/// Applies the OLT time carried by an OMCI Synchronize Time request.
pub fn olt_time_apply(ctx: &mut PondCtx, class_id: u16, entity_id: u16, payload: &[u8]) {
    if class_id != 256 || entity_id != 0 || !ctx.cfg.olt_time {
        return;
    }
    let Some(olt) = olt_time_parse(payload, ctx.cfg.olt_time_utc) else {
        return;
    };
    let now = now_unix();
    let off = olt - now;
    match judge_offset(off) {
        OffsetVerdict::Ignore => return,
        OffsetVerdict::OutOfRange => {
            ctx.log_event(
                "omci",
                format!("Ignoring out-of-range OLT time offset ({off} s)"),
            );
            return;
        }
        OffsetVerdict::Apply => {}
    }
    if ntp_is_synced() {
        return;
    }
    let ts = timespec {
        tv_sec: olt as time_t,
        tv_nsec: 0,
    };
    if unsafe { clock_settime(CLOCK_REALTIME, &ts) } != 0 {
        let err = std::io::Error::last_os_error();
        ctx.log_event(
            "omci",
            format!("Setting the clock from the OLT failed: {err}"),
        );
        return;
    }
    ctx.log_event(
        "omci",
        format!("Clock set from the OLT, was off by {} s", -off),
    );
}

#[cfg(test)]
mod tests {
    use super::*;

    fn payload(year: u16, month: u8, day: u8, h: u8, m: u8, s: u8) -> Vec<u8> {
        let mut v = Vec::with_capacity(7);
        v.extend_from_slice(&year.to_be_bytes());
        v.extend_from_slice(&[month, day, h, m, s]);
        v
    }

    #[test]
    fn parses_utc_dates_like_upstream_format() {
        // 2030-06-15 12:34:56 UTC
        let p = payload(2030, 6, 15, 12, 34, 56);
        let t = olt_time_parse(&p, true).expect("valid UTC time");
        assert_eq!(t, 1_907_757_296);
        // Leap day 2028-02-29 is valid.
        assert!(olt_time_parse(&payload(2028, 2, 29, 0, 0, 0), true).is_some());
        // Boundaries of the accepted year window.
        assert!(olt_time_parse(&payload(2026, 1, 1, 0, 0, 0), true).is_some());
        assert!(olt_time_parse(&payload(2037, 12, 31, 23, 59, 59), true).is_some());
    }

    #[test]
    fn rejects_bad_lengths_ranges_and_normalised_dates() {
        assert!(olt_time_parse(&[], true).is_none());
        assert!(olt_time_parse(&[0u8; 6], true).is_none());
        // Year limits mirror the C hardening (2026..2037).
        assert!(olt_time_parse(&payload(2025, 12, 31, 23, 59, 59), true).is_none());
        assert!(olt_time_parse(&payload(2038, 1, 1, 0, 0, 0), true).is_none());
        assert!(olt_time_parse(&payload(0, 1, 1, 0, 0, 0), true).is_none());
        // Month / day / time ranges.
        assert!(olt_time_parse(&payload(2030, 0, 1, 0, 0, 0), true).is_none());
        assert!(olt_time_parse(&payload(2030, 13, 1, 0, 0, 0), true).is_none());
        assert!(olt_time_parse(&payload(2030, 1, 0, 0, 0, 0), true).is_none());
        assert!(olt_time_parse(&payload(2030, 1, 32, 0, 0, 0), true).is_none());
        assert!(olt_time_parse(&payload(2030, 1, 1, 24, 0, 0), true).is_none());
        assert!(olt_time_parse(&payload(2030, 1, 1, 0, 60, 0), true).is_none());
        assert!(olt_time_parse(&payload(2030, 1, 1, 0, 0, 60), true).is_none());
        // mktime()/timegm() would normalise these into March; must be rejected.
        assert!(olt_time_parse(&payload(2030, 2, 30, 0, 0, 0), true).is_none());
        assert!(olt_time_parse(&payload(2030, 2, 29, 0, 0, 0), true).is_none());
        assert!(olt_time_parse(&payload(2030, 4, 31, 0, 0, 0), true).is_none());
    }

    #[test]
    fn offset_thresholds_match_upstream() {
        // The OLT sends whole seconds; anything under 2 s says nothing.
        assert_eq!(judge_offset(0), OffsetVerdict::Ignore);
        assert_eq!(judge_offset(1), OffsetVerdict::Ignore);
        assert_eq!(judge_offset(-1), OffsetVerdict::Ignore);
        assert_eq!(judge_offset(2), OffsetVerdict::Apply);
        assert_eq!(judge_offset(-2), OffsetVerdict::Apply);
        // 24 h backward is still accepted, one second more is not.
        assert_eq!(judge_offset(-OLT_TIME_MAX_BACKWARD_S), OffsetVerdict::Apply);
        assert_eq!(
            judge_offset(-OLT_TIME_MAX_BACKWARD_S - 1),
            OffsetVerdict::OutOfRange
        );
        // 5 years forward is accepted, one second more is not.
        assert_eq!(judge_offset(OLT_TIME_MAX_FORWARD_S), OffsetVerdict::Apply);
        assert_eq!(
            judge_offset(OLT_TIME_MAX_FORWARD_S + 1),
            OffsetVerdict::OutOfRange
        );
        assert_eq!(judge_offset(i64::MAX), OffsetVerdict::OutOfRange);
        assert_eq!(judge_offset(i64::MIN), OffsetVerdict::OutOfRange);
    }

    #[test]
    fn c_abi_layouts_match_linux_and_musl() {
        // struct timex.status must land at offset 40 on 64-bit Linux.
        assert_eq!(std::mem::offset_of!(Timex, status), 40);
        // struct tm common 64-bit layout (glibc, musl, macOS).
        assert_eq!(std::mem::offset_of!(Tm, tm_year), 20);
        assert_eq!(std::mem::offset_of!(Tm, tm_isdst), 32);
        assert_eq!(std::mem::offset_of!(Tm, tm_gmtoff), 40);
        assert_eq!(std::mem::size_of::<Tm>(), 56);
    }

    #[test]
    fn disabled_or_wrong_entity_never_touches_the_clock() {
        let mut ctx = PondCtx::new_boxed();
        let p = payload(2030, 6, 15, 12, 34, 56);
        // Config switch off: the handler must be a no-op even for a valid time.
        ctx.cfg.olt_time = false;
        let before = ctx.rt.events.len();
        olt_time_apply(&mut ctx, 256, 0, &p);
        olt_time_apply(&mut ctx, 256, 0, &payload(2037, 12, 31, 23, 59, 59));
        assert_eq!(ctx.rt.events.len(), before);
        assert_eq!(ctx.rt.event_seq, 0);

        // Enabled but not ONU-G (class 256, entity 0): still a no-op.
        ctx.cfg.olt_time = true;
        olt_time_apply(&mut ctx, 256, 1, &p);
        olt_time_apply(&mut ctx, 263, 0, &p);
        assert_eq!(ctx.rt.events.len(), before);
        assert_eq!(ctx.rt.event_seq, 0);
    }
}
