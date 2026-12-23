// SPDX-License-Identifier: GPL-2.0-only
//! Pure-Rust `nl80211` radio survey sampling and `GET /api/wireless/spectrum` handler.

use std::path::Path;

use zte_sys::json::JsonWriter;

use crate::http::HttpResponse;
use crate::receipt::HwProgrammed;
use crate::snapshot::{resolve_in_sysroot, BoardCapabilities};

#[cfg(target_os = "linux")]
use super::super::shared::read_sys_str;
use super::super::shared::{
    build_read_receipt, load_tsv_map, parse_uci_file, write_board_header, UciSection,
};
use super::radios::{discover_wireless_ap_ifnames, match_live_band, resolve_radio_candidate_ifnames};

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(super) struct RadioSurveySample {
    pub(super) noise_dbm: Option<i32>,
    pub(super) busy_pct: Option<u64>,
    pub(super) freq_mhz: Option<u32>,
}

#[cfg(any(target_os = "linux", test))]
fn survey_freq_matches_band(freq_mhz: u32, band: &str) -> bool {
    match band.to_ascii_lowercase().as_str() {
        "2g" | "2.4g" => (2400..=2500).contains(&freq_mhz),
        "5g" => (5000..=5900).contains(&freq_mhz),
        "6g" => (5925..=7125).contains(&freq_mhz),
        _ => true,
    }
}

/// Pure-Rust `nl80211` `NL80211_CMD_NEW_SURVEY_RESULTS` TLV decoder (Issue #27-5).
/// Extracts `noise_dbm` (`NL80211_SURVEY_INFO_NOISE`) and `busy_pct` (`time_busy / time_active`)
/// preferring the `IN_USE` channel matching `band`.
#[cfg(any(target_os = "linux", test))]
pub(super) fn parse_nl80211_survey_metrics(
    buf: &[u8],
    band: &str,
    in_use_match: &mut Option<RadioSurveySample>,
    any_match: &mut Option<RadioSurveySample>,
) -> bool {
    parse_nl80211_survey_metrics_seq(buf, band, 0, in_use_match, any_match)
}

#[cfg(any(target_os = "linux", test))]
pub(super) fn parse_nl80211_survey_metrics_seq(
    buf: &[u8],
    band: &str,
    expected_seq: u32,
    in_use_match: &mut Option<RadioSurveySample>,
    any_match: &mut Option<RadioSurveySample>,
) -> bool {
    use zwrt_netd::netlink::{NlAttrIter, NlMsgIter, NLMSG_DONE, NLMSG_ERROR};

    const NLM_F_DUMP_INTR: u16 = 0x0010;
    const NL80211_CMD_NEW_SURVEY_RESULTS: u8 = 51;
    const NL80211_ATTR_SURVEY_INFO: u16 = 84;
    const NL80211_SURVEY_INFO_FREQUENCY: u16 = 1;
    const NL80211_SURVEY_INFO_NOISE: u16 = 2;
    const NL80211_SURVEY_INFO_IN_USE: u16 = 3;
    const NL80211_SURVEY_INFO_TIME: u16 = 4;
    const NL80211_SURVEY_INFO_TIME_BUSY: u16 = 5;

    let mut done = false;
    for (hdr, payload) in NlMsgIter::new(buf) {
        if expected_seq != 0 && hdr.nlmsg_seq != expected_seq {
            continue;
        }
        if hdr.nlmsg_type == NLMSG_DONE {
            done = true;
            break;
        }
        if hdr.nlmsg_type == NLMSG_ERROR {
            if payload.len() >= 4 {
                let err = i32::from_ne_bytes([payload[0], payload[1], payload[2], payload[3]]);
                if err == 0 {
                    continue;
                }
            }
            done = true;
            break;
        }
        if hdr.nlmsg_flags & NLM_F_DUMP_INTR != 0 {
            continue;
        }
        if payload.len() < 4 || payload[0] != NL80211_CMD_NEW_SURVEY_RESULTS {
            continue;
        }
        for (ty, val) in NlAttrIter::new(&payload[4..]) {
            if ty != NL80211_ATTR_SURVEY_INFO {
                continue;
            }
            let mut in_use = false;
            let mut freq_mhz: Option<u32> = None;
            let mut noise_dbm: Option<i32> = None;
            let mut time_active: Option<u64> = None;
            let mut time_busy: Option<u64> = None;
            for (sty, sval) in NlAttrIter::new(val) {
                match sty {
                    NL80211_SURVEY_INFO_FREQUENCY if sval.len() >= 4 => {
                        freq_mhz = Some(u32::from_ne_bytes([sval[0], sval[1], sval[2], sval[3]]));
                    }
                    NL80211_SURVEY_INFO_NOISE if !sval.is_empty() => {
                        let n = (sval[0] as i8) as i32;
                        if (-120..=-30).contains(&n) {
                            noise_dbm = Some(n);
                        }
                    }
                    NL80211_SURVEY_INFO_IN_USE => {
                        in_use = true;
                    }
                    NL80211_SURVEY_INFO_TIME if sval.len() >= 8 => {
                        time_active = Some(u64::from_ne_bytes([
                            sval[0], sval[1], sval[2], sval[3], sval[4], sval[5], sval[6], sval[7],
                        ]));
                    }
                    NL80211_SURVEY_INFO_TIME_BUSY if sval.len() >= 8 => {
                        time_busy = Some(u64::from_ne_bytes([
                            sval[0], sval[1], sval[2], sval[3], sval[4], sval[5], sval[6], sval[7],
                        ]));
                    }
                    _ => {}
                }
            }
            let busy_pct = match (time_active, time_busy) {
                (Some(act), Some(busy)) if act > 0 => {
                    Some(((busy.saturating_mul(100).saturating_add(act / 2)) / act).min(100))
                }
                _ => None,
            };
            if noise_dbm.is_none() && busy_pct.is_none() {
                continue;
            }
            if let Some(f) = freq_mhz {
                if !survey_freq_matches_band(f, band) {
                    continue;
                }
            }
            let sample = RadioSurveySample {
                noise_dbm,
                busy_pct,
                freq_mhz,
            };
            if in_use {
                *in_use_match = Some(sample);
            } else if any_match.is_none() {
                *any_match = Some(sample);
            }
        }
    }
    done
}

#[cfg(target_os = "linux")]
fn query_nl80211_survey_linux(ifname: &str, band: &str) -> Option<RadioSurveySample> {
    use std::ffi::CString;
    use zwrt_netd::netlink::{NlAttrIter, NlMsgIter, NLMSG_DONE, NLMSG_ERROR};

    const AF_NETLINK: i32 = 16;
    const SOCK_RAW: i32 = 3;
    const SOCK_CLOEXEC: i32 = 0x80000;
    const NETLINK_GENERIC: i32 = 16;
    const SOL_SOCKET: i32 = 1;
    const SO_RCVTIMEO: i32 = 20;
    const NLM_F_REQUEST: u16 = 0x0001;
    const NLM_F_DUMP: u16 = 0x0300;
    const GENL_ID_CTRL: u16 = 0x0010;
    const CTRL_CMD_GETFAMILY: u8 = 3;
    const CTRL_ATTR_FAMILY_ID: u16 = 1;
    const CTRL_ATTR_FAMILY_NAME: u16 = 2;
    const NL80211_CMD_GET_SURVEY: u8 = 50;
    const NL80211_ATTR_IFINDEX: u16 = 3;

    #[repr(C)]
    #[allow(dead_code)]
    struct SockAddrNl {
        nl_family: u16,
        nl_pad: u16,
        nl_pid: u32,
        nl_groups: u32,
    }
    #[repr(C)]
    #[allow(dead_code)]
    struct TimeVal {
        tv_sec: i64,
        tv_usec: i64,
    }
    extern "C" {
        fn socket(domain: i32, ty: i32, protocol: i32) -> i32;
        fn bind(fd: i32, addr: *const SockAddrNl, len: u32) -> i32;
        fn send(fd: i32, buf: *const u8, len: usize, flags: i32) -> isize;
        fn recv(fd: i32, buf: *mut u8, len: usize, flags: i32) -> isize;
        fn setsockopt(fd: i32, level: i32, optname: i32, optval: *const u8, optlen: u32) -> i32;
        fn close(fd: i32) -> i32;
        fn if_nametoindex(ifname: *const std::os::raw::c_char) -> u32;
    }

    let ifindex = read_sys_str(Path::new(&format!("/sys/class/net/{ifname}/ifindex")))
        .and_then(|s| s.parse::<u32>().ok())
        .filter(|&v| v > 0)
        .or_else(|| {
            let cs = CString::new(ifname).ok()?;
            let idx = unsafe { if_nametoindex(cs.as_ptr()) };
            (idx > 0).then_some(idx)
        })?;

    let fd = unsafe { socket(AF_NETLINK, SOCK_RAW | SOCK_CLOEXEC, NETLINK_GENERIC) };
    if fd < 0 {
        return None;
    }
    struct FdGuard(i32);
    impl Drop for FdGuard {
        fn drop(&mut self) {
            unsafe { close(self.0) };
        }
    }
    let _guard = FdGuard(fd);
    let tv = TimeVal {
        tv_sec: 1,
        tv_usec: 0,
    };
    unsafe {
        let _ = setsockopt(
            fd,
            SOL_SOCKET,
            SO_RCVTIMEO,
            (&tv as *const TimeVal).cast::<u8>(),
            std::mem::size_of::<TimeVal>() as u32,
        );
        let sa = SockAddrNl {
            nl_family: AF_NETLINK as u16,
            nl_pad: 0,
            nl_pid: 0,
            nl_groups: 0,
        };
        if bind(fd, &sa, std::mem::size_of::<SockAddrNl>() as u32) < 0 {
            return None;
        }
    }

    let build_msg = |nlmsg_type: u16, flags: u16, seq: u32, cmd: u8, attr_ty: u16, attr_val: &[u8]| -> Vec<u8> {
        let attr_len = (4 + attr_val.len()) as u16;
        let attr_aligned = (attr_len as usize + 3) & !3;
        let total = 16 + 4 + attr_aligned;
        let mut buf = vec![0u8; total];
        buf[0..4].copy_from_slice(&(total as u32).to_ne_bytes());
        buf[4..6].copy_from_slice(&nlmsg_type.to_ne_bytes());
        buf[6..8].copy_from_slice(&flags.to_ne_bytes());
        buf[8..12].copy_from_slice(&seq.to_ne_bytes());
        buf[16] = cmd;
        buf[17] = 1;
        buf[20..22].copy_from_slice(&attr_len.to_ne_bytes());
        buf[22..24].copy_from_slice(&attr_ty.to_ne_bytes());
        buf[24..24 + attr_val.len()].copy_from_slice(attr_val);
        buf
    };

    // 1. Resolve `nl80211` Generic Netlink family ID
    let req_fam = build_msg(
        GENL_ID_CTRL,
        NLM_F_REQUEST,
        1,
        CTRL_CMD_GETFAMILY,
        CTRL_ATTR_FAMILY_NAME,
        b"nl80211\0",
    );
    if unsafe { send(fd, req_fam.as_ptr(), req_fam.len(), 0) } < 0 {
        return None;
    }
    let mut rx = vec![0u8; 8192];
    let n = unsafe { recv(fd, rx.as_mut_ptr(), rx.len(), 0) };
    if n <= 0 {
        return None;
    }
    let mut fam_id: Option<u16> = None;
    for (hdr, payload) in NlMsgIter::new(&rx[..n as usize]) {
        if hdr.nlmsg_seq != 1 || hdr.nlmsg_type == NLMSG_ERROR || hdr.nlmsg_type == NLMSG_DONE || payload.len() < 4 {
            continue;
        }
        for (ty, val) in NlAttrIter::new(&payload[4..]) {
            if ty == CTRL_ATTR_FAMILY_ID && val.len() >= 2 {
                fam_id = Some(u16::from_ne_bytes([val[0], val[1]]));
                break;
            }
        }
    }
    let fam_id = fam_id?;

    // 2. Dump `NL80211_CMD_GET_SURVEY` for `ifindex`
    let req_surv = build_msg(
        fam_id,
        NLM_F_REQUEST | NLM_F_DUMP,
        2,
        NL80211_CMD_GET_SURVEY,
        NL80211_ATTR_IFINDEX,
        &ifindex.to_ne_bytes(),
    );
    if unsafe { send(fd, req_surv.as_ptr(), req_surv.len(), 0) } < 0 {
        return None;
    }
    let mut in_use_match = None;
    let mut any_match = None;
    for _ in 0..32 {
        let nr = unsafe { recv(fd, rx.as_mut_ptr(), rx.len(), 0) };
        if nr <= 0 {
            break;
        }
        if parse_nl80211_survey_metrics_seq(&rx[..nr as usize], band, 2, &mut in_use_match, &mut any_match) {
            break;
        }
    }
    in_use_match.or(any_match)
}

fn query_radio_survey(
    sysroot: Option<&Path>,
    candidates: &[String],
    band: &str,
) -> Option<RadioSurveySample> {
    if let Some(root) = sysroot {
        let tsv = load_tsv_map(&root.join("tmp/wifi_survey.tsv"));
        let key_prefix = format!("{band}:");
        for (k, v) in &tsv {
            if k == band || k.starts_with(&key_prefix) || candidates.iter().any(|c| c == k) {
                let mut parts = v.split(',');
                let noise_dbm = parts.next().and_then(|s| s.trim().parse::<i32>().ok());
                let busy_pct = parts.next().and_then(|s| s.trim().parse::<u64>().ok()).map(|x| x.min(100));
                if noise_dbm.is_some() || busy_pct.is_some() {
                    return Some(RadioSurveySample {
                        noise_dbm,
                        busy_pct,
                        freq_mhz: None,
                    });
                }
            }
        }
        return None;
    }
    #[cfg(target_os = "linux")]
    {
        for ifn in candidates {
            if let Some(s) = query_nl80211_survey_linux(ifn, band) {
                return Some(s);
            }
        }
    }
    #[cfg(not(target_os = "linux"))]
    let _ = (candidates, band);
    None
}

pub fn handle_wireless_spectrum(sysroot: Option<&Path>, board: &BoardCapabilities) -> HttpResponse {
    let uci = parse_uci_file(&resolve_in_sysroot(sysroot, "/etc/config/wireless"));
    let radios: Vec<&UciSection> = uci.iter().filter(|s| s.stype == "wifi-device").collect();
    let ifaces: Vec<&UciSection> = uci.iter().filter(|s| s.stype == "wifi-iface").collect();
    let live_bands = crate::live_hw::fetch_live_wifi_bands(sysroot);
    let discovered_aps = discover_wireless_ap_ifnames(sysroot);

    let mut direct_count = 0usize;
    let mut rows_json: Vec<String> = Vec::with_capacity(radios.len());
    for (idx, r) in radios.iter().enumerate() {
        let band = r.opt("band").unwrap_or("2g");
        let matched_iface = ifaces.iter().find(|i| {
            i.opt("device") == Some(r.name.as_str())
                || i.lists
                    .get("device")
                    .map(|l| l.iter().any(|d| d == &r.name))
                    .unwrap_or(false)
        });
        let cands = resolve_radio_candidate_ifnames(
            &r.name,
            Some(band),
            idx,
            0,
            matched_iface.copied(),
            &discovered_aps,
        );
        let survey = query_radio_survey(sysroot, &cands, band);
        let live_band = match_live_band(&live_bands, Some(band), idx);
        let active_channel = live_band
            .filter(|lb| lb.channel > 0)
            .map(|lb| lb.channel.to_string())
            .unwrap_or_else(|| r.opt("channel").unwrap_or("auto").to_string());
        let active_width = live_band.filter(|lb| lb.width_mhz > 0).map(|lb| lb.width_mhz);
        let has_telemetry = survey
            .as_ref()
            .is_some_and(|s| s.noise_dbm.is_some() || s.busy_pct.is_some());
        if has_telemetry {
            direct_count += 1;
        }
        let mut rw = JsonWriter::with_capacity(256);
        rw.begin_obj();
        rw.kv_str("radio", &r.name);
        rw.kv_str("band", band);
        rw.kv_str("channel", &active_channel);
        rw.kv_str("htmode", r.opt("htmode").unwrap_or("EHT80"));
        match active_width {
            Some(wm) => rw.kv_u64("active_width_mhz", wm),
            None => rw.kv_null("active_width_mhz"),
        }
        if let Some(ifn) = cands.first() {
            rw.kv_str("ifname", ifn);
        }
        match survey.as_ref().and_then(|s| s.noise_dbm) {
            Some(n) => rw.kv_i64("noise_dbm", n as i64),
            None => rw.kv_null("noise_dbm"),
        }
        match survey.as_ref().and_then(|s| s.busy_pct) {
            Some(b) => rw.kv_u64("busy_pct", b),
            None => rw.kv_null("busy_pct"),
        }
        if let Some(f) = survey.as_ref().and_then(|s| s.freq_mhz) {
            rw.kv_u64("freq_mhz", f as u64);
        }
        rw.kv_str(
            "telemetry_state",
            if has_telemetry { "direct" } else { "unsupported" },
        );
        rw.end_obj();
        rows_json.push(rw.into_string());
    }

    let overall_state = if direct_count > 0 && direct_count == radios.len() {
        "direct"
    } else if direct_count > 0 {
        "partial"
    } else {
        "unsupported"
    };
    let receipt = build_read_receipt(
        board,
        !radios.is_empty(),
        HwProgrammed::NotApplicable,
        if direct_count > 0 {
            "radio spectrum sampled via nl80211 GET_SURVEY"
        } else {
            "radio spectrum channel allocation snapshot (driver reported no nl80211 survey counters)"
        },
    );
    let mut w = JsonWriter::with_capacity(1536);
    w.begin_obj();
    write_board_header(&mut w, board);
    w.kv_str("telemetry_state", overall_state);
    w.key_arr("channels");
    for rj in &rows_json {
        w.val_raw(rj);
    }
    w.end_arr();
    w.key("receipt");
    receipt.write_json(&mut w);
    w.end_obj();
    HttpResponse::json(200, w.into_string())
}
