// SPDX-License-Identifier: GPL-2.0-only
//! Wireless radio discovery, `GET /api/wireless/radios`, MRU control,
//! radio patch validation, and unified MLO constraints.

use std::collections::BTreeSet;
use std::fs;
use std::path::Path;

use ferro_common::uci::UciPackage;
use zte_sys::json::JsonWriter;
use zte_sys::libc_ffi::monotonic_ms;

use crate::http::{extract_json_bool, extract_json_string, HttpResponse};
use crate::infra::tx::{
    apply_sync_bundle, commit_timed_tx, ReloadHook, TxBundle, TxCommitResult, TxFileChange,
    DEFAULT_MIN_CONFIRM_MS,
};
use crate::infra::tx_schema::validate_wireless_uci;
use crate::receipt::{
    EvidenceLevel, ExecutionStage, Freshness, HealthStatus, HwProgrammed, Receipt5D,
};
use crate::snapshot::{resolve_in_sysroot, BoardCapabilities};

use super::super::shared::{
    canonical_uci_ref, extract_json_str_flex, find_json_array_body, find_json_object_body,
    is_valid_netdev_name, is_valid_uci_section, parse_uci_file, read_sys_str,
    split_json_array_objects, split_json_object_entries, write_board_header, UciSection,
};
use super::lock::{spawn_full_wifi_restart, try_lock_wifi_write, WIFI7_LOCK_PATH};
use super::mlo::{
    is_managed_mlo_active_in_uci, is_managed_mlo_iface, is_valid_eht_htmode, is_valid_mlo_key,
    is_valid_mlo_ssid,
};

// ============================================================================
// M5 Wireless (`/api/wireless/*` — with real Issue #24 hostapd AP-ENABLED check!)
// ============================================================================

/// Probe real `hostapd` `AP-ENABLED` readiness for a wireless interface (Issue #24 + #27-2).
pub fn probe_hostapd_ap_enabled(sysroot: Option<&Path>, ifname: &str, disabled: bool) -> (bool, &'static str) {
    if disabled {
        return (false, "DISABLED");
    }
    if ifname.is_empty() || !is_valid_netdev_name(ifname) {
        return (false, "DEGRADED_NOT_ENABLED");
    }
    for rel in [
        format!("/var/run/hostapd-{ifname}.state"),
        format!("/tmp/run/hostapd-{ifname}.state"),
        format!("/run/hostapd-{ifname}.state"),
    ] {
        let p = resolve_in_sysroot(sysroot, &rel);
        if let Ok(raw) = fs::read_to_string(&p) {
            if raw.contains("AP-ENABLED") {
                return (true, "AP-ENABLED");
            }
            return (false, "DEGRADED_NOT_ENABLED");
        }
    }
    let has_ctrl_sock = [
        format!("/var/run/hostapd/{ifname}"),
        format!("/tmp/run/hostapd/{ifname}"),
        format!("/run/hostapd/{ifname}"),
    ]
    .iter()
    .any(|rel| resolve_in_sysroot(sysroot, rel).exists());
    let net_dir = resolve_in_sysroot(sysroot, &format!("/sys/class/net/{ifname}"));
    let oper = read_sys_str(&net_dir.join("operstate"));
    let carrier_up = read_sys_str(&net_dir.join("carrier")).as_deref() == Some("1");
    let link_up = oper.as_deref() == Some("up")
        || (oper.as_deref() == Some("unknown") && carrier_up);
    if has_ctrl_sock && link_up {
        return (true, "AP-ENABLED");
    }
    if sysroot.is_none() && (has_ctrl_sock || net_dir.exists()) {
        let obj = format!("hostapd.{ifname}");
        if let Ok((0, stdout, _)) =
            crate::live_hw::run_cmd_capture_timeout("ubus", &["call", &obj, "get_status"], 1500)
        {
            if let Some(st) = extract_json_string(&stdout, "status")
                .or_else(|| extract_json_string(&stdout, "state"))
            {
                if st.eq_ignore_ascii_case("ENABLED") || st.eq_ignore_ascii_case("AP-ENABLED") {
                    return (true, "AP-ENABLED");
                }
            }
        }
    }
    (false, "DEGRADED_NOT_ENABLED")
}

/// Discover actual wireless AP interface names from `/var/run/hostapd/` and `/sys/class/net/`
/// (supports OpenWrt 25.12 `mt7996e` single-phy multi-band `phy0.0-ap0`/`phy0.1-ap0` and `zte-mld0`).
pub(super) fn discover_wireless_ap_ifnames(sysroot: Option<&Path>) -> Vec<String> {
    let mut set = BTreeSet::new();
    for dir in ["/var/run/hostapd", "/tmp/run/hostapd", "/run/hostapd"] {
        let p = resolve_in_sysroot(sysroot, dir);
        if let Ok(rd) = fs::read_dir(&p) {
            for ent in rd.flatten() {
                let name = ent.file_name().to_string_lossy().to_string();
                if !name.is_empty()
                    && name != "global"
                    && !name.ends_with(".pid")
                    && is_valid_netdev_name(&name)
                {
                    set.insert(name);
                }
            }
        }
    }
    let net_root = resolve_in_sysroot(sysroot, "/sys/class/net");
    if let Ok(rd) = fs::read_dir(&net_root) {
        for ent in rd.flatten() {
            let name = ent.file_name().to_string_lossy().to_string();
            let p = ent.path();
            let is_wifi = p.join("wireless").exists()
                || p.join("phy80211").exists()
                || name.contains("-ap")
                || name.starts_with("zte-mld")
                || name.starts_with("wlan");
            if is_wifi && is_valid_netdev_name(&name) {
                set.insert(name);
            }
        }
    }
    set.into_iter().collect()
}

pub(super) fn radio_band_ordinal(radio_name: &str, band: Option<&str>, fallback_idx: usize) -> usize {
    if let Some(b) = band {
        match b.to_ascii_lowercase().as_str() {
            "2g" | "2.4g" => return 0,
            "5g" => return 1,
            "6g" => return 2,
            _ => {}
        }
    }
    if let Some(rest) = radio_name.strip_prefix("radio") {
        if let Ok(n) = rest.parse::<usize>() {
            return n;
        }
    }
    fallback_idx
}

pub(super) fn push_unique_ifname(cands: &mut Vec<String>, name: String) {
    if !name.is_empty() && !cands.iter().any(|x| x == &name) {
        cands.push(name);
    }
}

pub(super) fn resolve_radio_candidate_ifnames(
    radio_name: &str,
    band: Option<&str>,
    radio_idx: usize,
    ap_ord: usize,
    matched_iface: Option<&UciSection>,
    discovered: &[String],
) -> Vec<String> {
    let mut cands = Vec::new();
    if let Some(iface) = matched_iface {
        if let Some(ifn) = iface.opt("ifname").filter(|s| !s.is_empty()) {
            push_unique_ifname(&mut cands, ifn.to_string());
        }
        if let Some(mld) = iface.opt("mld").filter(|s| !s.is_empty()) {
            push_unique_ifname(&mut cands, mld.to_string());
        }
        if iface.opt_bool("mlo", false) {
            push_unique_ifname(&mut cands, "zte-mld0".to_string());
        }
    }
    let band_idx = radio_band_ordinal(radio_name, band, radio_idx);
    // OpenWrt 25.12 single-wiphy multi-band (`mt7996e` -> `phy0.0-ap0`, `phy0.1-ap0`)
    push_unique_ifname(&mut cands, format!("phy0.{band_idx}-ap{ap_ord}"));
    if ap_ord != 0 {
        push_unique_ifname(&mut cands, format!("phy0.{band_idx}-ap0"));
    }
    // Classic multi-phy (`phy0-ap0`, `phy1-ap0`) and `phy{idx}.{band_idx}-ap{ord}`
    push_unique_ifname(&mut cands, format!("phy{radio_idx}-ap{ap_ord}"));
    if radio_idx != band_idx {
        push_unique_ifname(&mut cands, format!("phy{band_idx}-ap{ap_ord}"));
    }
    push_unique_ifname(&mut cands, format!("phy{radio_idx}.{band_idx}-ap{ap_ord}"));
    // Also match any discovered runtime hostapd/netdev matching this band prefix
    let pfx_single = format!("phy0.{band_idx}-ap");
    let pfx_multi = format!("phy{radio_idx}-ap");
    for d in discovered {
        if d.starts_with(&pfx_single) || d.starts_with(&pfx_multi) {
            push_unique_ifname(&mut cands, d.clone());
        }
    }
    // When MLO interface `zte-mld0` is present on system and this radio has an MLO/dual-band iface
    if discovered.iter().any(|d| d == "zte-mld0") {
        let is_mlo = matched_iface.is_some_and(|i| {
            i.opt_bool("mlo", false)
                || i.opt("mld").is_some_and(|s| !s.is_empty())
                || i.lists.get("device").is_some_and(|l| l.len() > 1)
        });
        if is_mlo {
            push_unique_ifname(&mut cands, "zte-mld0".to_string());
        }
    }
    cands
}

pub(super) fn probe_hostapd_candidates(
    sysroot: Option<&Path>,
    candidates: &[String],
    disabled: bool,
) -> (String, bool, &'static str) {
    let default_name = candidates.first().cloned().unwrap_or_default();
    if disabled {
        return (default_name, false, "DISABLED");
    }
    let mut first_existing: Option<String> = None;
    for cand in candidates {
        let (ok, state) = probe_hostapd_ap_enabled(sysroot, cand, false);
        if ok {
            return (cand.clone(), true, state);
        }
        if first_existing.is_none()
            && (resolve_in_sysroot(sysroot, &format!("/sys/class/net/{cand}")).exists()
                || resolve_in_sysroot(sysroot, &format!("/var/run/hostapd/{cand}")).exists())
        {
            first_existing = Some(cand.clone());
        }
    }
    (
        first_existing.unwrap_or(default_name),
        false,
        "DEGRADED_NOT_ENABLED",
    )
}

pub(super) fn fetch_mru_status_json(sysroot: Option<&Path>) -> Option<String> {
    crate::live_hw::fetch_mru_status_json(sysroot)
}

fn patch_mt7996e_mru_line(raw: &str, enabled: bool) -> String {
    let want = if enabled { "1" } else { "0" };
    let mut lines: Vec<String> = Vec::new();
    let mut patched = false;
    for line in raw.lines() {
        let trimmed = line.trim();
        if !patched && (trimmed == "mt7996e" || trimmed.starts_with("mt7996e ")) {
            let (code, comment) = match line.find('#') {
                Some(pos) => (line[..pos].trim_end(), &line[pos..]),
                None => (line.trim_end(), ""),
            };
            let mut toks: Vec<String> = code
                .split_ascii_whitespace()
                .map(str::to_string)
                .collect();
            let mut replaced = false;
            for tok in &mut toks {
                if tok.starts_with("zte_mru=") {
                    *tok = format!("zte_mru={want}");
                    replaced = true;
                }
            }
            if !replaced {
                toks.push(format!("zte_mru={want}"));
            }
            let joined = toks.join(" ");
            if comment.is_empty() {
                lines.push(joined);
            } else {
                lines.push(format!("{joined} {comment}"));
            }
            patched = true;
        } else {
            lines.push(line.to_string());
        }
    }
    if !patched {
        lines.push(format!("mt7996e zte_mru={want}"));
    }
    let mut out = lines.join("\n");
    out.push('\n');
    out
}

/// Class B atomic sync bundle for Wi-Fi 7 MRU (`set_mru`) — zero 90s confirm banner.
pub(super) fn apply_wireless_mru_sync(
    enabled: bool,
    sysroot: Option<&Path>,
    live: bool,
) -> Result<(bool, Option<String>), (u16, &'static str, String)> {
    let lock_path = resolve_in_sysroot(sysroot, WIFI7_LOCK_PATH);
    let _wifi_lock =
        try_lock_wifi_write(&lock_path, 250).map_err(|e| (409, "WIFI_BUSY", e))?;
    let mut bundle = TxBundle::new("wireless_core");
    let mod_path = resolve_in_sysroot(sysroot, "/etc/modules.d/mt7996e");
    if !live && mod_path.exists() {
        let raw = fs::read_to_string(&mod_path).unwrap_or_default();
        let next = patch_mt7996e_mru_line(&raw, enabled);
        bundle = bundle.with_file(TxFileChange::file(
            "/etc/modules.d/mt7996e",
            next.into_bytes(),
            0o644,
        ));
    }
    let mut mru_json = None;
    let mut applied_live = false;
    apply_sync_bundle(sysroot, &bundle, |_| Ok(()), || {
        if live {
            mru_json = apply_live_wireless_mru(enabled)?;
            applied_live = true;
        }
        Ok(())
    })
    .map_err(|e| e.into_tuple())?;
    Ok((applied_live, mru_json))
}

pub(super) fn apply_live_wireless_mru(enabled: bool) -> Result<Option<String>, String> {
    let arg = if enabled { "1" } else { "0" };
    let (code, stdout, stderr) =
        crate::live_hw::run_cmd_capture_timeout("/usr/sbin/zte-mru", &["set", arg], 5000)?;
    let out_trim = stdout.trim();
    if code != 0 {
        let detail = extract_json_string(out_trim, "error")
            .filter(|s| !s.is_empty())
            .or_else(|| (!stderr.trim().is_empty()).then(|| stderr.trim().to_string()))
            .or_else(|| (!out_trim.is_empty()).then(|| out_trim.to_string()))
            .unwrap_or_else(|| format!("zte-mru set {arg} exited {code}"));
        return Err(detail);
    }
    crate::live_hw::invalidate_live_caches_for_pkg("wireless");
    if out_trim.starts_with('{') && out_trim.ends_with('}') {
        Ok(Some(out_trim.to_string()))
    } else {
        Ok(fetch_mru_status_json(None))
    }
}

pub(super) fn match_live_band<'a>(
    live_bands: &'a [crate::live_hw::LiveWifiBand],
    band_opt: Option<&str>,
    idx: usize,
) -> Option<&'a crate::live_hw::LiveWifiBand> {
    if let Some(band) = band_opt {
        let bl = band.to_ascii_lowercase();
        let want_2g = bl == "2g" || bl == "2.4g" || bl.contains("2.4");
        let want_5g = bl == "5g" || bl.contains('5');
        if let Some(found) = live_bands.iter().find(|lb| {
            (want_2g && lb.channel >= 1 && lb.channel <= 14) || (want_5g && lb.channel >= 36)
        }) {
            return Some(found);
        }
    }
    live_bands.get(idx)
}

/// P0 MT7993 `channel="auto"` kill fix & channel/htmode/country validator:
/// NEVER allow writing `option channel 'auto'` to UCI; resolve `"auto"` / `""` / `"0"` to a
/// safe fixed non-DFS channel (`6` for 2.4G, `36` for 5G@160MHz, `149` for 5G@<=80MHz), and
/// validate channel/bandwidth legality (rejecting 160MHz on ch>=149, 40/80/160MHz on ch165, US/TW ch12/13).
pub(crate) fn resolve_and_validate_radio_channel(
    band: &str,
    htmode: &str,
    country: &str,
    raw_channel: &str,
) -> Result<String, String> {
    let bl = band.trim().to_ascii_lowercase();
    let is_2g = bl == "2g" || bl == "2.4g" || bl.contains("2.4");
    let is_5g = !is_2g && (bl == "5g" || bl.contains('5'));
    let ht_up = htmode.trim().to_ascii_uppercase();
    let is_160 = ht_up.ends_with("160");
    let is_20 = ht_up.ends_with("20");
    let cc = country.trim().to_ascii_uppercase();
    let t = raw_channel.trim();

    if t.is_empty() || t.eq_ignore_ascii_case("auto") || t == "0" {
        if is_2g {
            return Ok("6".to_string());
        }
        if is_160 || matches!(cc.as_str(), "JP" | "DE" | "GB" | "FR" | "EU") {
            return Ok("36".to_string());
        }
        return Ok("149".to_string());
    }

    let ch = t
        .parse::<u32>()
        .map_err(|_| format!("无效无线信道 '{t}'（MT7993 不支持非法或非数字信道）"))?;

    if is_2g {
        if !(1..=13).contains(&ch) {
            return Err(format!("2.4G 频段信道必须在 1–13 之间，收到 {ch}"));
        }
        if matches!(cc.as_str(), "US" | "TW") && ch > 11 {
            return Err(format!(
                "当前国家码 {cc} 不支持 2.4G 信道 {ch}，请改用 1–11 信道"
            ));
        }
        return Ok(ch.to_string());
    }

    if is_5g {
        const VALID_5G: &[u32] = &[
            36, 40, 44, 48, 52, 56, 60, 64, 100, 104, 108, 112, 116, 120, 124, 128, 132, 136,
            140, 144, 149, 153, 157, 161, 165,
        ];
        if !VALID_5G.contains(&ch) {
            return Err(format!("5G 频段不支持信道 {ch}"));
        }
        if cc == "CN" && (100..=144).contains(&ch) {
            return Err(format!(
                "当前国家码 CN 不支持 5G 信道 {ch}，请改用 36–64 或 149–165 信道"
            ));
        }
        if cc == "JP" && ch >= 149 {
            return Err(format!(
                "当前国家码 JP 不支持 5G 信道 {ch}，请改用 36–144 信道"
            ));
        }
        if ch == 165 && !is_20 && !ht_up.is_empty() {
            return Err(
                "5G 信道 165 仅支持 20MHz 频宽，不能搭配 40/80/160MHz（请改用 36/44/149 等信道）"
                    .to_string(),
            );
        }
        if is_160 && (ch >= 149 || (132..=144).contains(&ch)) {
            return Err(format!(
                "5G 160MHz 频宽不支持信道 {ch}（无连续 160MHz 频谱），请改用 36–64 信道或降为 80MHz"
            ));
        }
        return Ok(ch.to_string());
    }

    Ok(ch.to_string())
}

fn infer_radio_band_from_name<'a>(radio_name: &str, band_opt: Option<&'a str>) -> &'a str {
    if let Some(b) = band_opt.filter(|s| !s.trim().is_empty()) {
        return b;
    }
    if radio_name.ends_with('0') || radio_name.contains("2g") {
        "2g"
    } else {
        "5g"
    }
}

pub fn handle_wireless_radios_get(
    sysroot: Option<&Path>,
    board: &BoardCapabilities,
) -> HttpResponse {
    let uci = parse_uci_file(&resolve_in_sysroot(sysroot, "/etc/config/wireless"));
    let radios: Vec<&UciSection> = uci.iter().filter(|s| s.stype == "wifi-device").collect();
    let ifaces: Vec<&UciSection> = uci.iter().filter(|s| s.stype == "wifi-iface").collect();
    let live_bands = crate::live_hw::fetch_live_wifi_bands(sysroot);
    let wifi7_json = crate::live_hw::fetch_wifi7_status_json(sysroot);
    if wifi7_json
        .as_deref()
        .is_some_and(|j| j.contains("\"pending\":true"))
    {
        crate::live_hw::invalidate_live_caches_for_pkg("wireless");
    }
    let mru_json = fetch_mru_status_json(sysroot);
    let discovered_aps = discover_wireless_ap_ifnames(sysroot);

    let mut any_degraded = false;
    let mut enabled_radios = 0usize;
    let mut ready_aps = 0usize;

    let mut w = JsonWriter::with_capacity(2560);
    w.begin_obj();
    write_board_header(&mut w, board);
    w.key_arr("radios");
    for (idx, r) in radios.iter().enumerate() {
        let disabled = r.opt_bool("disabled", false);
        let matched_iface = ifaces.iter().find(|i| {
            !i.opt_bool("disabled", false)
                && (i.opt("device") == Some(r.name.as_str())
                    || i.lists
                        .get("device")
                        .map(|l| l.iter().any(|d| d == &r.name))
                        .unwrap_or(false))
        })
        .or_else(|| {
            ifaces.iter().find(|i| {
                i.opt("device") == Some(r.name.as_str())
                    || i.lists
                        .get("device")
                        .map(|l| l.iter().any(|d| d == &r.name))
                        .unwrap_or(false)
            })
        });
        let cands = resolve_radio_candidate_ifnames(
            &r.name,
            r.opt("band"),
            idx,
            0,
            matched_iface.copied(),
            &discovered_aps,
        );
        let live_band = match_live_band(&live_bands, r.opt("band"), idx);
        let (ifname, mut ap_enabled, mut ready_state) =
            probe_hostapd_candidates(sysroot, &cands, disabled);
        if !disabled && !ap_enabled {
            if let Some(lb) = live_band {
                if lb.enabled && lb.ap_state == "ENABLED" {
                    ap_enabled = true;
                    ready_state = "AP-ENABLED";
                }
            }
        }
        if !disabled {
            enabled_radios += 1;
            if ap_enabled {
                ready_aps += 1;
            } else {
                any_degraded = true;
            }
        }
        let cfg_channel = r.opt("channel").unwrap_or("auto");
        let active_channel = live_band
            .filter(|lb| lb.channel > 0)
            .map(|lb| lb.channel.to_string())
            .unwrap_or_else(|| cfg_channel.to_string());
        let active_width = live_band.filter(|lb| lb.width_mhz > 0).map(|lb| lb.width_mhz);

        w.begin_obj();
        w.kv_str("name", &r.name);
        w.kv_str("band", r.opt("band").unwrap_or("2g"));
        w.kv_str("channel", cfg_channel);
        w.kv_str("active_channel", &active_channel);
        match active_width {
            Some(wm) => w.kv_u64("active_width_mhz", wm),
            None => w.kv_null("active_width_mhz"),
        }
        w.kv_str("htmode", r.opt("htmode").unwrap_or("EHT80"));
        w.kv_str("country", r.opt("country").unwrap_or("CN"));
        w.kv_str("txpower", r.opt("txpower").unwrap_or("auto"));
        w.kv_bool("disabled", disabled);
        w.kv_str("primary_ifname", &ifname);
        w.kv_bool("ap_enabled", ap_enabled);
        w.kv_str("ready_state", ready_state);
        w.kv_bool("mlo_capable", r.opt("htmode").map(|m| m.starts_with("EHT")).unwrap_or(true));
        if let Some(lb) = live_band {
            w.kv_u64("woe_hw_free", lb.hw_free);
            w.kv_u64("woe_batches", lb.batches);
        }
        w.end_obj();
    }
    w.end_arr();

    let mut mlo_groups: BTreeSet<String> = ifaces
        .iter()
        .filter_map(|i| i.opt("mld").map(|s| s.to_string()))
        .collect();
    for i in &ifaces {
        if i.opt_bool("mlo", false) {
            mlo_groups.insert(i.opt("ifname").unwrap_or(&i.name).to_string());
        }
    }
    w.kv_bool("mlo_enabled", !mlo_groups.is_empty());
    w.key_arr("mld_groups");
    for g in &mlo_groups {
        w.val_str(g);
    }
    w.end_arr();
    if let Some(ref w7) = wifi7_json {
        w.kv_raw("wifi7_live", w7);
    }
    if let Some(ref mj) = mru_json {
        w.kv_raw("mru_live", mj);
    }
    w.kv_u64("enabled_radios", enabled_radios as u64);
    w.kv_u64("ap_enabled_count", ready_aps as u64);

    let receipt = Receipt5D {
        config_saved: !uci.is_empty(),
        runtime_applied: !any_degraded && enabled_radios > 0,
        hw_programmed: if ready_aps > 0 {
            HwProgrammed::True
        } else if enabled_radios == 0 {
            HwProgrammed::NotApplicable
        } else {
            HwProgrammed::False
        },
        evidence_verified: if !uci.is_empty() {
            EvidenceLevel::Direct
        } else {
            EvidenceLevel::Unknown
        },
        rollback_ready: true,
        stage: if any_degraded {
            ExecutionStage::Observed
        } else if ready_aps > 0 {
            ExecutionStage::Proven
        } else {
            ExecutionStage::Observed
        },
        health: if any_degraded {
            HealthStatus::Degraded
        } else {
            HealthStatus::Healthy
        },
        evidence: if !uci.is_empty() {
            EvidenceLevel::Direct
        } else {
            EvidenceLevel::Unknown
        },
        freshness: Freshness::Fresh,
        support: board.board_maturity,
        sampled_mono_ms: monotonic_ms(),
        ttl_ms: 2000,
        summary: if any_degraded {
            "one or more enabled radios lack hostapd AP-ENABLED confirmation (Issue #24 guard)"
                .to_string()
        } else {
            "all enabled radios confirmed hostapd AP-ENABLED".to_string()
        },
    };
    w.key("receipt");
    receipt.write_json(&mut w);
    w.end_obj();
    HttpResponse::json(200, w.into_string())
}

#[derive(Clone, Debug)]
pub(super) struct ParsedRadioPatch {
    pub(super) name: String,
    pub(super) channel: Option<String>,
    pub(super) htmode: Option<String>,
    pub(super) txpower: Option<String>,
    country: Option<String>,
    disabled: Option<bool>,
}

/// Extract & strictly validate single or dual-radio payloads (including `save_mlo_unified` / `radios: {...}` / `radios: [...]`).
pub(super) fn parse_and_validate_radio_patches(
    body: &str,
    existing_uci: Option<&[UciSection]>,
) -> Result<Vec<ParsedRadioPatch>, (u16, &'static str, String)> {
    let global_country = extract_json_string(body, "country")
        .map(|s| s.trim().to_ascii_uppercase())
        .filter(|c| c.len() == 2 && c.bytes().all(|b| b.is_ascii_uppercase()));

    let mut raw_entries: Vec<(String, &str)> = Vec::new();
    if let Some(robj) = find_json_object_body(body, "radios") {
        for (k, v) in split_json_object_entries(robj) {
            raw_entries.push((k, v));
        }
    } else if let Some(rarr) = find_json_array_body(body, "radios") {
        for obj in split_json_array_objects(rarr) {
            let rname = extract_json_string(obj, "name")
                .or_else(|| extract_json_string(obj, "device"))
                .unwrap_or_default();
            raw_entries.push((rname, obj));
        }
    } else {
        let rname = extract_json_string(body, "name")
            .or_else(|| extract_json_string(body, "device"))
            .unwrap_or_default();
        if !rname.is_empty() {
            raw_entries.push((rname, body));
        }
    }

    let mut out = Vec::with_capacity(raw_entries.len());
    for (rname, obj) in raw_entries {
        if !is_valid_uci_section(&rname) {
            return Err((
                400,
                "INVALID_RADIO",
                format!("invalid radio section name: '{rname}'"),
            ));
        }
        let uci_sec = if let Some(u) = existing_uci {
            if u.iter().any(|s| s.name == rname && s.stype != "wifi-device") {
                return Err((
                    400,
                    "INVALID_RADIO",
                    format!(
                        "'{rname}' 不是有效的 wifi-device 射频配置节（禁止修改 wifi-iface 或 MLD 接口）"
                    ),
                ));
            }
            let Some(dev) = u
                .iter()
                .find(|s| s.stype == "wifi-device" && s.name == rname)
            else {
                return Err((
                    404,
                    "RADIO_NOT_FOUND",
                    format!("未找到射频设备 '{rname}'"),
                ));
            };
            Some(dev)
        } else {
            None
        };
        let band_str = extract_json_string(obj, "band")
            .filter(|s| !s.trim().is_empty())
            .or_else(|| uci_sec.and_then(|s| s.opt("band").map(str::to_string)))
            .unwrap_or_else(|| infer_radio_band_from_name(&rname, None).to_string());
        let htmode_opt = extract_json_string(obj, "htmode").filter(|s| !s.is_empty());
        if let Some(ref ht) = htmode_opt {
            if !is_valid_uci_section(ht) {
                return Err((
                    400,
                    "VALIDATION_ERROR",
                    format!("invalid htmode '{ht}' for {rname}"),
                ));
            }
        }
        let eff_htmode = htmode_opt
            .as_deref()
            .or_else(|| uci_sec.and_then(|s| s.opt("htmode")))
            .unwrap_or(if band_str.contains('2') { "EHT20" } else { "EHT80" });
        let country_opt = extract_json_string(obj, "country")
            .map(|s| s.trim().to_ascii_uppercase())
            .filter(|c| c.len() == 2 && c.bytes().all(|b| b.is_ascii_uppercase()))
            .or_else(|| global_country.clone());
        let eff_country = country_opt
            .as_deref()
            .or_else(|| uci_sec.and_then(|s| s.opt("country")))
            .unwrap_or("CN");

        // Resolve & validate channel if channel OR htmode OR country changed; NEVER allow "auto"!
        let ch_in = extract_json_str_flex(obj, "channel");
        let resolved_ch = if let Some(ref raw_ch) = ch_in {
            Some(
                resolve_and_validate_radio_channel(&band_str, eff_htmode, eff_country, raw_ch)
                    .map_err(|e| (400, "VALIDATION_ERROR", e))?,
            )
        } else if htmode_opt.is_some() || country_opt.is_some() {
            if let Some(cur_ch) = uci_sec.and_then(|s| s.opt("channel")) {
                Some(
                    resolve_and_validate_radio_channel(&band_str, eff_htmode, eff_country, cur_ch)
                        .map_err(|e| (400, "VALIDATION_ERROR", e))?,
                )
            } else {
                None
            }
        } else {
            None
        };

        let txpower = extract_json_str_flex(obj, "txpower").map(|p| p.trim().to_string());
        if let Some(ref p) = txpower {
            if !p.is_empty() && !p.eq_ignore_ascii_case("auto") && !p.bytes().all(|b| b.is_ascii_digit()) {
                return Err((
                    400,
                    "VALIDATION_ERROR",
                    format!("invalid txpower '{p}' for {rname}"),
                ));
            }
        }
        let disabled = extract_json_bool(obj, "disabled")
            .or_else(|| extract_json_bool(obj, "enabled").map(|en| !en));

        out.push(ParsedRadioPatch {
            name: rname,
            channel: resolved_ch,
            htmode: htmode_opt,
            txpower,
            country: country_opt,
            disabled,
        });
    }
    Ok(out)
}

/// Reject radio mutations that would downgrade any managed-MLO radio off EHT
/// or individually disable a radio bound to the managed MLD (409 MLO_CONFLICT).
pub(super) fn check_mlo_radio_patch_conflicts(
    w_uci: &[UciSection],
    patches: &[ParsedRadioPatch],
) -> Result<(), (u16, &'static str, String)> {
    if !is_managed_mlo_active_in_uci(w_uci) {
        return Ok(());
    }
    let mut mlo_radios: BTreeSet<String> = BTreeSet::new();
    for sec in w_uci.iter().filter(|s| is_managed_mlo_iface(s)) {
        if let Some(d) = sec.opt("device") {
            for tok in d.split_ascii_whitespace() {
                mlo_radios.insert(tok.to_string());
            }
        }
        if let Some(list) = sec.lists.get("device") {
            for d in list {
                for tok in d.split_ascii_whitespace() {
                    mlo_radios.insert(tok.to_string());
                }
            }
        }
    }
    for p in patches {
        if !mlo_radios.contains(&p.name) {
            continue;
        }
        if let Some(ref ht) = p.htmode {
            if !is_valid_eht_htmode(ht) {
                return Err((
                    409,
                    "MLO_CONFLICT",
                    format!(
                        "当前已开启 Wi-Fi 7 MLO，射频 '{}' 必须保持 EHT 模式（EHT20/EHT40/EHT80/EHT160/EHT320），禁止修改为 '{ht}'",
                        p.name
                    ),
                ));
            }
        }
        if p.disabled == Some(true) {
            return Err((
                409,
                "MLO_CONFLICT",
                format!(
                    "当前已开启 Wi-Fi 7 MLO，禁止单独禁用关联射频 '{}'；如需暂停广播请统一关闭 MLD 热点的 disabled",
                    p.name
                ),
            ));
        }
    }
    Ok(())
}

pub(super) fn validate_mlo_unified_constraints(
    body: &str,
    patches: &[ParsedRadioPatch],
    existing_uci: Option<&[UciSection]>,
) -> Result<(), String> {
    if let Some(enc) = extract_json_string(body, "encryption") {
        if !matches!(enc.as_str(), "sae" | "sae-compat") {
            return Err(
                "Wi-Fi 7 MLO 网络仅支持 WPA3-SAE (sae) 或 WPA2/WPA3 兼容模式 (sae-compat)，不支持普通 sae-mixed/WPA2"
                    .to_string(),
            );
        }
    }
    if let Some(ssid) = extract_json_string(body, "ssid") {
        if !is_valid_mlo_ssid(&ssid) {
            return Err(
                "Wi-Fi 名称（SSID）去除首尾空白后长度必须为 1 至 32 字节且不能包含控制字符"
                    .to_string(),
            );
        }
    }
    if let Some(key) = extract_json_string(body, "key") {
        if !key.is_empty() && !is_valid_mlo_key(&key) {
            return Err("Wi-Fi 密码长度必须为 8 至 63 字节且不能包含控制字符".to_string());
        }
    }
    let mut checked: BTreeSet<String> = BTreeSet::new();
    for p in patches {
        let eff_ht = p.htmode.as_deref().or_else(|| {
            existing_uci.and_then(|u| {
                u.iter()
                    .find(|s| s.stype == "wifi-device" && s.name == p.name)
                    .and_then(|s| s.opt("htmode"))
            })
        });
        if let Some(ht) = eff_ht {
            if !is_valid_eht_htmode(ht) {
                return Err(format!(
                    "Wi-Fi 7 MLO 要求射频 '{}' 使用 EHT 模式（EHT20/EHT40/EHT80/EHT160/EHT320），拒绝 '{ht}'",
                    p.name
                ));
            }
        }
        checked.insert(p.name.clone());
    }
    if let Some(u) = existing_uci {
        for sec in u.iter().filter(|s| is_managed_mlo_iface(s)) {
            let mut devs: Vec<String> = Vec::new();
            if let Some(list) = sec.lists.get("device") {
                devs.extend(list.iter().cloned());
            } else if let Some(d) = sec.opt("device") {
                devs.extend(d.split_ascii_whitespace().map(str::to_string));
            }
            for rname in devs {
                if checked.contains(&rname) {
                    continue;
                }
                if let Some(rsec) = u.iter().find(|s| s.stype == "wifi-device" && s.name == rname) {
                    let ht = rsec.opt("htmode").unwrap_or("");
                    if !is_valid_eht_htmode(ht) {
                        return Err(format!(
                            "受管 MLO 射频 '{rname}' 当前 htmode '{ht}' 不是有效的 EHT 模式，请先切换为 EHT 模式"
                        ));
                    }
                }
            }
        }
    }
    Ok(())
}

pub(super) fn apply_wireless_radios_tx(
    body: &str,
    sysroot: Option<&Path>,
    live: bool,
) -> Result<(bool, Option<TxCommitResult>), (u16, &'static str, String)> {
    let lock_path = resolve_in_sysroot(sysroot, WIFI7_LOCK_PATH);
    let _wifi_lock =
        try_lock_wifi_write(&lock_path, 250).map_err(|e| (409, "WIFI_BUSY", e))?;
    let action = extract_json_string(body, "action").unwrap_or_default();
    if action == "reload" {
        if live {
            spawn_full_wifi_restart();
        }
        return Ok((live, None));
    }

    let wireless_path = resolve_in_sysroot(sysroot, "/etc/config/wireless");
    let w_uci = parse_uci_file(&wireless_path);
    let patches = parse_and_validate_radio_patches(body, Some(&w_uci))?;
    check_mlo_radio_patch_conflicts(&w_uci, &patches)?;
    let is_unified = action == "save_mlo_unified"
        || action == "save_all"
        || find_json_object_body(body, "radios").is_some()
        || find_json_array_body(body, "radios").is_some();

    if patches.is_empty() && !is_unified {
        if live {
            spawn_full_wifi_restart();
        }
        return Ok((live, None));
    }

    // Validate unified MLO target, dual-band EHT, SSID (1..=32B), encryption, and key (8..=63B)
    // BEFORE mutating any UCI option!
    let unified_ssid = is_unified.then(|| extract_json_string(body, "ssid")).flatten();
    let unified_key = is_unified.then(|| extract_json_string(body, "key")).flatten();
    let unified_hidden = is_unified.then(|| extract_json_bool(body, "hidden")).flatten();
    let unified_enc = is_unified
        .then(|| extract_json_string(body, "encryption"))
        .flatten();
    // Parse top-level broadcast toggle strictly from root JSON object so nested `radios[]` cannot collide.
    let unified_disabled = if is_unified {
        zte_ota::json::parse_json(body)
            .ok()
            .and_then(|v| v.get_bool("disabled").or_else(|| v.get_bool("enabled").map(|en| !en)))
    } else {
        None
    };
    let has_unified_cred = unified_ssid.is_some()
        || unified_key.is_some()
        || unified_hidden.is_some()
        || unified_enc.is_some()
        || unified_disabled.is_some();
    if is_unified && (action == "save_mlo_unified" || action == "save_all" || has_unified_cred) {
        validate_mlo_unified_constraints(body, &patches, Some(&w_uci))
            .map_err(|e| (400, "VALIDATION_ERROR", e))?;
    }
    let target_ifaces: Vec<(String, bool, bool)> = if has_unified_cred {
        let mlo_targets: Vec<(String, bool, bool)> = w_uci
            .iter()
            .enumerate()
            .filter(|(_, s)| {
                s.stype == "wifi-iface"
                    && s.opt("mode").unwrap_or("ap") == "ap"
                    && is_managed_mlo_iface(s)
            })
            .map(|(i, s)| {
                let is_mld =
                    is_managed_mlo_iface(s) || s.opt("mld").is_some_and(|m| !m.is_empty());
                (
                    canonical_uci_ref(&w_uci, i),
                    s.opt("key").is_some_and(|k| !k.is_empty()),
                    is_mld,
                )
            })
            .collect();
        if mlo_targets.is_empty() {
            return Err((
                409,
                "MLO_TARGET_MISSING",
                "未找到受管的 Wi-Fi 7 MLO 接口 (zte_wifi7_mlo)，请先开启 MLO；禁止回退修改普通 AP".to_string(),
            ));
        }
        if unified_enc.is_some()
            && mlo_targets.iter().any(|(_, has_key, _)| !has_key)
            && unified_key.as_deref().is_none_or(str::is_empty)
        {
            return Err((400, "VALIDATION_ERROR", "启用加密时必须填写至少 8 位 Wi-Fi 密码".to_string()));
        }
        mlo_targets
    } else {
        Vec::new()
    };

    let root = sysroot.unwrap_or_else(|| Path::new("/"));
    let mut pkg = UciPackage::load(root, "wireless")
        .map_err(|e| (500, "UCI_READ_ERROR", format!("读取 /etc/config/wireless 失败: {e}")))?;

    for p in &patches {
        if let Some(ref ch) = p.channel {
            pkg.set(&p.name, "channel", ch);
        }
        if let Some(ref ht) = p.htmode {
            pkg.set(&p.name, "htmode", ht);
        }
        if let Some(ref pwr) = p.txpower {
            if pwr.is_empty() || pwr.eq_ignore_ascii_case("auto") {
                pkg.delete_option(&p.name, "txpower");
            } else {
                pkg.set(&p.name, "txpower", pwr);
            }
        }
        if let Some(ref cc) = p.country {
            pkg.set(&p.name, "country", cc);
        }
        if let Some(dis) = p.disabled {
            pkg.set(&p.name, "disabled", if dis { "1" } else { "0" });
        }
    }

    if has_unified_cred {
        for (uref, _, is_mld) in &target_ifaces {
            if let Some(ref enc) = unified_enc {
                if matches!(enc.as_str(), "sae" | "sae-compat") {
                    pkg.set(uref, "encryption", enc);
                    pkg.set(uref, "ieee80211w", if enc == "sae-compat" { "0" } else { "2" });
                    if enc == "sae-compat" || *is_mld {
                        pkg.set(uref, "gcmp256", "1");
                        pkg.set(uref, "sae_ext_key", "1");
                    } else {
                        pkg.delete_option(uref, "gcmp256");
                        pkg.delete_option(uref, "sae_ext_key");
                    }
                } else {
                    pkg.delete_option(uref, "gcmp256");
                    pkg.delete_option(uref, "sae_ext_key");
                }
            }
            if let Some(ref s) = unified_ssid {
                pkg.set(uref, "ssid", s.trim());
            }
            if let Some(ref k) = unified_key {
                if !k.is_empty() {
                    pkg.set(uref, "key", k);
                }
            }
            if let Some(hid) = unified_hidden {
                pkg.set(uref, "hidden", if hid { "1" } else { "0" });
            }
            if let Some(dis) = unified_disabled {
                pkg.set(uref, "disabled", if dis { "1" } else { "0" });
            }
        }
    }

    let new_raw = pkg.render();
    let bundle = TxBundle::new("wireless_core")
        .with_file(TxFileChange::uci("wireless", "/etc/config/wireless", new_raw, 0))
        .with_hook(ReloadHook::Wireless)
        .with_min_confirm_ms(if live { DEFAULT_MIN_CONFIRM_MS } else { 0 });

    let mutated_radios: Vec<String> = patches.iter().map(|p| p.name.clone()).collect();
    let mru_opt = is_unified.then(|| extract_json_bool(body, "mru")).flatten();
    let tx_res = commit_timed_tx(
        sysroot,
        &bundle,
        |files| {
            validate_wireless_uci(files)?;
            // Enforce non-`auto` fixed channel on every mutated radio while still permitting
            // untouched sibling radios with legacy `channel='auto'`.
            if let Some(change) = files
                .iter()
                .find(|f| f.path.to_string_lossy().ends_with("/etc/config/wireless"))
            {
                if let Some(raw) = change
                    .content
                    .as_deref()
                    .and_then(|b| std::str::from_utf8(b).ok())
                {
                    let staged_pkg = UciPackage::parse(raw);
                    for rname in &mutated_radios {
                        if let Some(radio) = staged_pkg.section_by_name(rname) {
                            if let Some(ch) = radio.get("channel") {
                                if ch.eq_ignore_ascii_case("auto") || ch == "0" {
                                    return Err(crate::infra::tx::TxError::validation(format!(
                                        "射频 '{rname}' 禁止使用 channel=auto，请指定固定信道"
                                    )));
                                }
                            }
                        }
                    }
                }
            }
            Ok(())
        },
        || {
            if live {
                crate::live_hw::invalidate_live_caches_for_pkg("wireless");
                if let Some(mru_en) = mru_opt {
                    let _ = apply_live_wireless_mru(mru_en);
                }
                spawn_full_wifi_restart();
            }
            Ok(())
        },
    )
    .map_err(|e| e.into_tuple())?;

    Ok((false, Some(tx_res)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU64, Ordering};

    static RADIO_TEST_SEQ: AtomicU64 = AtomicU64::new(0);

    fn temp_radio_sysroot(tag: &str) -> PathBuf {
        let id = RADIO_TEST_SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "ferro-radio-p1-3-{tag}-{}-{id}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(dir.join("etc/config")).unwrap();
        dir
    }

    #[test]
    fn p1_3_radios_allows_untouched_sibling_auto_channel_while_rejecting_mutated_auto_channel() {
        let root = temp_radio_sysroot("sibling-auto");
        let wireless = "\
config wifi-device 'radio0'
\toption type 'mac80211'
\toption band '2g'
\toption country 'CN'
\toption channel '6'
\toption htmode 'HT40+'

config wifi-device 'radio1'
\toption type 'mac80211'
\toption band '5g'
\toption country 'CN'
\toption channel 'auto'
\toption htmode 'NOHT'

config wifi-iface 'default_radio0'
\toption device 'radio0'
\toption mode 'ap'
\toption ssid 'Ferro-2G'
\toption encryption 'psk2'
\toption key 'SuperSecretPass1'
";
        fs::write(root.join("etc/config/wireless"), wireless).unwrap();

        // Editing radio0 while untouched sibling radio1 has channel='auto' + htmode='NOHT' -> PASS
        let (_, tx_ok) = apply_wireless_radios_tx(
            r#"{"name":"radio0","channel":"11","txpower":"20"}"#,
            Some(&root),
            false,
        )
        .expect("sibling legacy auto/NOHT must not block editing radio0");
        let tx = tx_ok.expect("tx commit");
        crate::infra::tx::confirm_tx(Some(&root), Some(&tx.tx_id), None).unwrap();

        // Mutating radio1's txpower alone while radio1 itself still has channel='auto' -> REJECTED (400)
        let err = apply_wireless_radios_tx(
            r#"{"name":"radio1","txpower":"20"}"#,
            Some(&root),
            false,
        )
        .unwrap_err();
        assert_eq!(err.0, 400, "mutated radio with channel=auto must be rejected: {err:?}");

        let _ = fs::remove_dir_all(&root);
    }
}
