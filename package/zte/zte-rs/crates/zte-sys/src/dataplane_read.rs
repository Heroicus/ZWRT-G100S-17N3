// SPDX-License-Identifier: GPL-2.0-only
//! Kernel read-side formats shared by native telemetry and the legacy applet.

use std::io::BufRead;

/// One kernel entry counts once, even if both flags are present.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Conntrack {
    pub total: u32,
    pub hw: u32,
    pub sw: u32,
}

pub fn scan_conntrack<R: BufRead>(mut r: R, limit: u32) -> Option<Conntrack> {
    use std::io::Read;
    let mut counts = Conntrack::default();
    let mut line = Vec::with_capacity(512);
    loop {
        line.clear();
        // A corrupt row must not grow the read buffer or yield partial percentages.
        if (&mut r).take(4096).read_until(b'\n', &mut line).ok()? == 0 {
            return Some(counts);
        }
        if !line.ends_with(b"\n") || counts.total >= limit {
            return None;
        }
        let mut sw = false;
        let mut hw = false;
        for word in line.split(|c| c.is_ascii_whitespace()) {
            sw |= word == b"[OFFLOAD]";
            hw |= word == b"[HW_OFFLOAD]";
        }
        counts.total += 1;
        counts.hw += u32::from(hw);
        counts.sw += u32::from(sw && !hw);
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct OffloadSummary {
    pub generation: u64,
    pub zcam_used: u32,
    pub zcam_capacity: u32,
}

pub fn parse_offload_summary(line: &str) -> Option<u32> {
    parse_offload_summary_snapshot(line).map(|sample| sample.zcam_used)
}

pub fn parse_offload_summary_snapshot(line: &str) -> Option<OffloadSummary> {
    let line = line.strip_suffix('\n').unwrap_or(line);
    if line.contains('\n') {
        return None;
    }
    let value = |key: &str| -> Option<u64> {
        let mut values = line.split_ascii_whitespace().filter_map(|t| {
            let (k, v) = t.split_once('=')?;
            (k == key).then_some(v)
        });
        let raw = values.next()?;
        if !raw.bytes().all(|byte| byte.is_ascii_digit()) {
            return None;
        }
        let v = raw.parse().ok()?;
        values.next().is_none().then_some(v)
    };
    if value("version")? != 1 || value("ready")? != 1 {
        return None;
    }
    let generation = value("generation")?;
    let used = value("zcam_used")?;
    let capacity = value("zcam_capacity")?;
    (capacity > 0 && used <= capacity && capacity < u32::MAX as u64).then_some(OffloadSummary {
        generation,
        zcam_used: used as u32,
        zcam_capacity: capacity as u32,
    })
}
