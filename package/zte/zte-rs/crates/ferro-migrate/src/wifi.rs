// SPDX-License-Identifier: GPL-2.0-only
//! Wi-Fi migration steps `S12`, `S13`, `S14` (replacing `96-g100s-wifi-mesh` with zero
//! boot-loop and strict one-shot U-APSD semantics).

use std::fs;
use std::process::{Command, Stdio};
use std::thread;
use std::time::Duration;

use ferro_common::json;
use ferro_common::uci::{UciPackage, UciSection};

use crate::early::patch_mt7996e_mru;
use crate::env::{is_truthy, run_quiet, Env};

fn sys_opt(env: &Env, key: &str) -> Option<String> {
    env.load_uci("system")
        .ok()
        .and_then(|s| s.get("@system[0]", key).map(str::to_string))
}

fn has_committed_wifi_device(env: &Env) -> bool {
    let wpath = env.path("/etc/config/wireless");
    if fs::metadata(&wpath).map(|m| m.len() == 0).unwrap_or(true) {
        return false;
    }
    if fs::metadata(env.path("/tmp/.uci/wireless"))
        .map(|m| m.len() > 0)
        .unwrap_or(false)
    {
        return false;
    }
    if fs::metadata(env.path("/var/run/uci/wireless"))
        .map(|m| m.len() > 0)
        .unwrap_or(false)
    {
        return false;
    }
    env.load_uci("wireless")
        .ok()
        .is_some_and(|w| !w.sections_of_type("wifi-device").is_empty())
}

fn wifi_detect_running(env: &Env) -> bool {
    let Ok(entries) = fs::read_dir(env.path("/proc")) else {
        return false;
    };
    for ent in entries.flatten() {
        let fname = ent.file_name();
        let Some(name) = fname.to_str() else { continue };
        if !name.bytes().all(|b| b.is_ascii_digit()) {
            continue;
        }
        let Ok(bytes) = fs::read(ent.path().join("cmdline")) else {
            continue;
        };
        let cmdline = String::from_utf8_lossy(&bytes);
        if cmdline.contains("wifi-detect.uc") || cmdline.contains("mac80211.uc") {
            return true;
        }
    }
    false
}

fn wait_for_wireless_if_live(env: &Env) {
    if !env.is_live || !env.has_ieee80211_phy() || has_committed_wifi_device(env) {
        return;
    }
    for _ in 0..5 {
        if has_committed_wifi_device(env) {
            return;
        }
        thread::sleep(Duration::from_secs(1));
    }
    let has_any = env
        .load_uci("wireless")
        .ok()
        .is_some_and(|w| !w.sections_of_type("wifi-device").is_empty());
    if !has_any
        && !wifi_detect_running(env)
        && env.is_executable("/sbin/wifi")
        && env.exists("/etc/board.json")
    {
        let _ = run_quiet("/sbin/wifi", &["config"]);
    }
}

fn wifi_device_band(sec: &UciSection) -> Option<&'static str> {
    if let Some(band) = sec.get("band") {
        match band {
            "5g" | "5G" => return Some("5g"),
            "2g" | "2G" => return Some("2g"),
            "6g" | "6G" => return Some("6g"),
            _ => {}
        }
    }
    if let Some(hw) = sec.get("hwmode") {
        match hw {
            "11a" => return Some("5g"),
            "11g" | "11b" => return Some("2g"),
            _ => {}
        }
    }
    if let Some(ch) = sec.get("channel").and_then(|s| s.parse::<u32>().ok()) {
        if (1..=14).contains(&ch) {
            return Some("2g");
        }
        if ch >= 36 {
            return Some("5g");
        }
    }
    None
}

fn wireless_is_factory_untouched(w: &UciPackage) -> bool {
    let devs = w.sections_of_type("wifi-device");
    let ifaces = w.sections_of_type("wifi-iface");
    if devs.is_empty() || ifaces.is_empty() {
        return false;
    }
    if !w.sections_of_type("wifi-vlan").is_empty() || !w.sections_of_type("wifi-station").is_empty()
    {
        return false;
    }

    for dev in &devs {
        let seeded = dev.get("zte_defaults_seeded") == Some("1");
        let country = dev.get("country").unwrap_or("");
        let disabled = dev.get("disabled").unwrap_or("");
        if seeded {
            if !country.is_empty() && country != "CN" {
                return false;
            }
            if !disabled.is_empty() && disabled != "0" {
                return false;
            }
        } else {
            if !country.is_empty() || !disabled.is_empty() {
                return false;
            }
        }
    }

    for iface in &ifaces {
        let Some(name) = iface.name() else {
            return false;
        };
        if !name.starts_with("default_radio") {
            return false;
        }
        if iface.get("disabled") != Some("1") {
            return false;
        }
        let ssid = iface.get("ssid").unwrap_or("");
        if !ssid.is_empty() && ssid != "OpenWrt" {
            return false;
        }
        if iface.get("key").is_some_and(|k| !k.is_empty()) {
            return false;
        }
        let enc = iface.get("encryption").unwrap_or("");
        if !matches!(enc, "" | "none" | "owe") {
            return false;
        }
        if iface.get("mode") != Some("ap") {
            return false;
        }
        let mlo = iface.get("mlo").unwrap_or("");
        if !mlo.is_empty() && mlo != "0" {
            return false;
        }
        if iface.get("mesh_id").is_some_and(|m| !m.is_empty()) {
            return false;
        }
    }

    true
}

fn factory_eht160(env: &Env, w: &UciPackage, dev_name: &str) -> bool {
    let Some(dev) = w.section_by_name(dev_name) else {
        return false;
    };
    if dev.get("type") != Some("mac80211")
        || dev.get("band") != Some("5g")
        || dev.get("htmode") != Some("EHT80")
    {
        return false;
    }
    let ch = dev.get("channel").unwrap_or("");
    if !matches!(ch, "36" | "40" | "44" | "48" | "52" | "56" | "60" | "64") {
        return false;
    }
    let def_name = format!("default_{dev_name}");
    let Some(def_iface) = w.section_by_name(&def_name) else {
        return false;
    };
    if def_iface.get("device") != Some(dev_name) || def_iface.get("disabled") != Some("1") {
        return false;
    }
    let Some(dev_path) = dev.get("path").filter(|s| !s.is_empty()) else {
        return false;
    };
    let Some(board) = env.read_board_json() else {
        return false;
    };
    let Some(wlan_entries) = board.get_obj("wlan") else {
        return false;
    };
    // Match exact single-PHY capability check from 96-g100s-wifi-mesh
    if wlan_entries.len() != 1 {
        return false;
    }
    let (_, phy_obj) = &wlan_entries[0];
    if phy_obj.get_str("path") != Some(dev_path) {
        return false;
    }
    phy_obj
        .get("info")
        .and_then(|i| i.get("bands"))
        .and_then(|b| b.get("5G"))
        .and_then(|b5| b5.get_array("modes"))
        .is_some_and(|modes| modes.iter().any(|m| m.as_str() == Some("EHT160")))
}

fn apply_usteer_rom_defaults(env: &Env) {
    if !env.exists("/etc/config/usteer")
        || !env.exists("/rom/etc/config/usteer")
        || !env.files_identical("/etc/config/usteer", "/rom/etc/config/usteer")
    {
        return;
    }
    if fs::metadata(env.path("/tmp/.uci/usteer"))
        .map(|m| m.len() > 0)
        .unwrap_or(false)
        || fs::metadata(env.path("/var/run/uci/usteer"))
            .map(|m| m.len() > 0)
            .unwrap_or(false)
    {
        return;
    }
    let Ok(mut u) = env.load_uci("usteer") else {
        return;
    };
    if u.resolve_section("@usteer[0]").is_none() {
        return;
    }
    const DEFAULTS: &[(&str, &str)] = &[
        ("enabled", "1"),
        ("network", "lan"),
        ("syslog", "1"),
        ("debug_level", "1"),
        ("local_mode", "0"),
        ("ipv6", "0"),
        ("assoc_steering", "0"),
        ("probe_steering", "0"),
        ("min_connect_snr", "0"),
        ("min_snr", "0"),
        ("roam_scan_snr", "0"),
        ("roam_trigger_snr", "0"),
        ("load_kick_enabled", "0"),
        ("load_balancing_threshold", "0"),
        ("band_steering_interval", "120000"),
        ("band_steering_min_snr", "-60"),
    ];
    for &(k, v) in DEFAULTS {
        u.set("@usteer[0]", k, v);
    }
    let _ = u.save_if_dirty();
}

/// S12 — `wifi_mru_and_fresh_baseline`:
/// Patches `mt7996e zte_mru=1`, applies passive usteer ROM defaults if untouched, and
/// sets fresh-only `ZWRT` open Wi-Fi + `EHT160` + `CN` + 802.11k/v baseline.
/// If no Wi-Fi PHY is present, skips cleanly without boot-looping!
pub fn step_s12_wifi_mru_and_fresh_baseline(env: &Env, is_upgrade: bool) -> Result<(), String> {
    if !env.is_g100_board() {
        return Ok(());
    }

    if sys_opt(env, "g100s_mt7996e_mru_init").as_deref() != Some("1") {
        patch_mt7996e_mru(env)?;
    }

    let mesh_init_done = sys_opt(env, "g100s_wifi_mesh_init").as_deref() == Some("1");
    if !mesh_init_done {
        apply_usteer_rom_defaults(env);
    }

    if !env.has_ieee80211_phy() {
        // Zero boot-loop when no Wi-Fi PHY is probed!
        return Ok(());
    }

    wait_for_wireless_if_live(env);

    if is_upgrade || mesh_init_done {
        return Ok(());
    }

    if !has_committed_wifi_device(env) {
        return Err(
            "S12 deferred: IEEE80211 PHY present but /etc/config/wireless not yet committed"
                .to_string(),
        );
    }

    let mut w = env
        .load_uci("wireless")
        .map_err(|e| format!("S12 load wireless failed: {e}"))?;
    if !wireless_is_factory_untouched(&w) {
        return Ok(());
    }

    let dev_names: Vec<String> = w
        .sections_of_type("wifi-device")
        .iter()
        .filter_map(|s| s.name().map(str::to_string))
        .collect();
    let iface_names: Vec<String> = w
        .sections_of_type("wifi-iface")
        .iter()
        .filter_map(|s| s.name().map(str::to_string))
        .collect();

    for dev in &dev_names {
        if factory_eht160(env, &w, dev) {
            w.set(dev, "htmode", "EHT160");
        }
        if w.get(dev, "country").map(str::is_empty).unwrap_or(true) {
            w.set(dev, "country", "CN");
        }
    }

    for iface in &iface_names {
        let dev = w.get(iface, "device").unwrap_or("").to_string();
        let band = w.section_by_name(&dev).and_then(wifi_device_band);
        if band != Some("6g") {
            w.set(iface, "ssid", "ZWRT");
            w.set(iface, "encryption", "none");
            w.set(iface, "disabled", "0");
        }
        if w.get(iface, "ieee80211k")
            .map(str::is_empty)
            .unwrap_or(true)
        {
            w.set(iface, "ieee80211k", "1");
        }
        if w.get(iface, "bss_transition")
            .map(str::is_empty)
            .unwrap_or(true)
        {
            w.set(iface, "bss_transition", "1");
        }
    }

    w.save_if_dirty()
        .map_err(|e| format!("S12 commit wireless failed: {e}"))?;
    Ok(())
}

fn mu_edca_is_legacy_full_profile(sec: &UciSection) -> bool {
    const KEYS: [&str; 16] = [
        "he_mu_edca_ac_vo_aifsn",
        "he_mu_edca_ac_vo_ecwmin",
        "he_mu_edca_ac_vo_ecwmax",
        "he_mu_edca_ac_vo_timer",
        "he_mu_edca_ac_vi_aifsn",
        "he_mu_edca_ac_vi_ecwmin",
        "he_mu_edca_ac_vi_ecwmax",
        "he_mu_edca_ac_vi_timer",
        "he_mu_edca_ac_be_aifsn",
        "he_mu_edca_ac_be_ecwmin",
        "he_mu_edca_ac_be_ecwmax",
        "he_mu_edca_ac_be_timer",
        "he_mu_edca_ac_bk_aifsn",
        "he_mu_edca_ac_bk_ecwmin",
        "he_mu_edca_ac_bk_ecwmax",
        "he_mu_edca_ac_bk_timer",
    ];
    let mut sig = String::new();
    for k in KEYS {
        if let Some(v) = sec.get(k) {
            sig.push_str(v);
        }
        sig.push('/');
    }
    matches!(
        sig.as_str(),
        "5/5/7/8/5/5/7/8/8/4/10/8/15/5/10/8/"
            | "5/5/7/255/5/5/7/255/8/9/10/255/15/9/10/255/"
            | "2/3/4/4/3/4/5/4/6/5/7/8/15/6/9/8/"
    )
}

fn has_hostapd_key(sec: &UciSection, key: &str) -> bool {
    let needle = format!("{key}=");
    let check_str = |s: &str| {
        s.split_whitespace().any(|tok| {
            let clean = tok.trim_matches(['\'', '"']);
            clean.starts_with(&needle)
        })
    };
    if sec.get_list("hostapd_options").into_iter().any(check_str) {
        return true;
    }
    sec.get("hostapd_options").is_some_and(check_str)
}

fn peer_dtim_conflicts_with_one(sec: &UciSection) -> bool {
    sec.get("dtim_period")
        .is_some_and(|v| !v.is_empty() && v != "1")
}

fn peer_uapsd_conflicts_with_one(sec: &UciSection) -> bool {
    for opt in ["uapsd", "uapsd_advertisement_enabled"] {
        if let Some(v) = sec.get(opt) {
            if !matches!(v, "" | "1" | "on" | "true" | "yes") {
                return true;
            }
        }
    }
    false
}

/// Collect `(section_spec, band)` for all `wifi-device` sections.
fn collect_radio_bands(w: &UciPackage) -> (Vec<String>, Vec<String>) {
    let mut devs_2g = Vec::new();
    let mut devs_5g = Vec::new();
    for sec in w.sections_of_type("wifi-device") {
        let Some(name) = sec.name() else { continue };
        match wifi_device_band(sec) {
            Some("2g") => devs_2g.push(name.to_string()),
            Some("5g") => devs_5g.push(name.to_string()),
            _ => {}
        }
    }
    (devs_2g, devs_5g)
}

fn collect_iface_specs(w: &UciPackage) -> Vec<String> {
    w.sections_of_type("wifi-iface")
        .iter()
        .enumerate()
        .map(|(idx, s)| {
            s.name()
                .map(str::to_string)
                .unwrap_or_else(|| format!("@wifi-iface[{idx}]"))
        })
        .collect()
}

fn is_single_band_5g_ap(w: &UciPackage, spec: &str, devs_5g: &[String]) -> bool {
    if spec == "zte_wifi7_mlo" {
        return false;
    }
    let mode = w.get(spec, "mode").unwrap_or("");
    if !mode.is_empty() && mode != "ap" {
        return false;
    }
    if is_truthy(w.get(spec, "mlo")) {
        return false;
    }
    let dev_list = w.get_list(spec, "device");
    if dev_list.len() > 1 {
        return false;
    }
    let dev_str = if dev_list.len() == 1 {
        dev_list[0]
    } else {
        w.get(spec, "device").unwrap_or("")
    };
    if dev_str.contains(char::is_whitespace) || dev_str.is_empty() {
        return false;
    }
    devs_5g.iter().any(|d| d == dev_str)
}

fn has_2g_peer_conflicts(
    w: &UciPackage,
    iface_spec: &str,
    all_ifaces: &[String],
    devs_2g: &[String],
) -> (bool, bool) {
    let if_ssid = w.get(iface_spec, "ssid").unwrap_or("");
    let if_net = w
        .get(iface_spec, "network")
        .filter(|s| !s.is_empty())
        .unwrap_or("lan");
    let mut skip_dtim = false;
    let mut skip_uapsd = false;

    for peer in all_ifaces {
        if peer == iface_spec {
            continue;
        }
        let p_mode = w.get(peer, "mode").unwrap_or("");
        if !p_mode.is_empty() && p_mode != "ap" {
            continue;
        }
        let p_dev = w.get(peer, "device").unwrap_or("");
        if !devs_2g.iter().any(|d| d == p_dev) {
            continue;
        }
        let p_ssid = w.get(peer, "ssid").unwrap_or("");
        let p_net = w
            .get(peer, "network")
            .filter(|s| !s.is_empty())
            .unwrap_or("lan");
        if p_net == if_net && p_ssid == if_ssid {
            if let Some(idx) = w.resolve_section(peer) {
                let sec = &w.sections()[idx];
                if peer_dtim_conflicts_with_one(sec) {
                    skip_dtim = true;
                }
                if peer_uapsd_conflicts_with_one(sec) {
                    skip_uapsd = true;
                }
            }
        }
    }
    (skip_dtim, skip_uapsd)
}

/// S13 — `wifi_lowlat_radio_and_ap`:
/// Applies `he_twt_responder=0`, monotonic HE MU-EDCA, 5G `tx_burst=0`/`vht_txop_ps=0`,
/// and single-band 5G AP `dtim_period=1`/`uapsd=1` (peer-safe; never touches `zte_wifi7_mlo`).
pub fn step_s13_wifi_lowlat_radio_and_ap(env: &Env) -> Result<(), String> {
    if !env.is_g100_board() {
        return Ok(());
    }
    if sys_opt(env, "g100s_wifi_lowlat_v213").as_deref() == Some("1") {
        return Ok(());
    }
    if !env.has_ieee80211_phy() {
        return Ok(());
    }
    wait_for_wireless_if_live(env);
    if !has_committed_wifi_device(env) {
        return Err(
            "S13 deferred: IEEE80211 PHY present but /etc/config/wireless not yet committed"
                .to_string(),
        );
    }

    let mut w = env
        .load_uci("wireless")
        .map_err(|e| format!("S13 load wireless failed: {e}"))?;
    let (devs_2g, devs_5g) = collect_radio_bands(&w);

    const MU_EDCA: &[(&str, &str)] = &[
        ("he_mu_edca_ac_vo_aifsn", "2"),
        ("he_mu_edca_ac_vo_ecwmin", "3"),
        ("he_mu_edca_ac_vo_ecwmax", "4"),
        ("he_mu_edca_ac_vo_timer", "2"),
        ("he_mu_edca_ac_vi_aifsn", "3"),
        ("he_mu_edca_ac_vi_ecwmin", "4"),
        ("he_mu_edca_ac_vi_ecwmax", "5"),
        ("he_mu_edca_ac_vi_timer", "2"),
        ("he_mu_edca_ac_be_aifsn", "3"),
        ("he_mu_edca_ac_be_ecwmin", "4"),
        ("he_mu_edca_ac_be_ecwmax", "7"),
        ("he_mu_edca_ac_be_timer", "2"),
        ("he_mu_edca_ac_bk_aifsn", "15"),
        ("he_mu_edca_ac_bk_ecwmin", "6"),
        ("he_mu_edca_ac_bk_ecwmax", "9"),
        ("he_mu_edca_ac_bk_timer", "8"),
    ];

    for (dev, is_5g) in devs_2g
        .iter()
        .map(|d| (d, false))
        .chain(devs_5g.iter().map(|d| (d, true)))
    {
        let (has_twt, force_mu) = match w.section_by_name(dev) {
            Some(sec) => (
                has_hostapd_key(sec, "he_twt_responder"),
                mu_edca_is_legacy_full_profile(sec),
            ),
            None => continue,
        };
        if !has_twt {
            if let Some(opt_val) = w.get(dev, "hostapd_options").map(str::to_string) {
                let mut list: Vec<String> =
                    opt_val.split_whitespace().map(str::to_string).collect();
                list.push("he_twt_responder=0".to_string());
                let refs: Vec<&str> = list.iter().map(String::as_str).collect();
                w.set_list(dev, "hostapd_options", &refs);
            } else {
                w.add_list_unique(dev, "hostapd_options", "he_twt_responder=0");
            }
        }
        for &(k, v) in MU_EDCA {
            if force_mu || w.get(dev, k).map(str::is_empty).unwrap_or(true) {
                w.set(dev, k, v);
            }
        }
        if is_5g {
            if w.get(dev, "tx_burst").map(str::is_empty).unwrap_or(true)
                && w.get(dev, "tx_queue_data2_burst")
                    .map(str::is_empty)
                    .unwrap_or(true)
            {
                w.set(dev, "tx_burst", "0");
            }
            if w.get(dev, "vht_txop_ps").map(str::is_empty).unwrap_or(true) {
                w.set(dev, "vht_txop_ps", "0");
            }
        }
    }

    let ifaces = collect_iface_specs(&w);
    for iface in &ifaces {
        if !is_single_band_5g_ap(&w, iface, &devs_5g) {
            continue;
        }
        let (skip_dtim, skip_uapsd) = has_2g_peer_conflicts(&w, iface, &ifaces, &devs_2g);
        if !skip_dtim && w.get(iface, "dtim_period").map(str::is_empty).unwrap_or(true) {
            w.set(iface, "dtim_period", "1");
        }
        if !skip_uapsd
            && w.get(iface, "uapsd").map(str::is_empty).unwrap_or(true)
            && w.get(iface, "uapsd_advertisement_enabled")
                .map(str::is_empty)
                .unwrap_or(true)
        {
            w.set(iface, "uapsd", "1");
        }
    }

    w.save_if_dirty()
        .map_err(|e| format!("S13 commit wireless failed: {e}"))?;
    Ok(())
}

fn invoke_zte_wifi7_migrate_lowlat(env: &Env) -> Result<(), String> {
    let bin = if env.is_live {
        if env.is_executable("/usr/sbin/zte-wifi7") {
            env.path("/usr/sbin/zte-wifi7")
        } else {
            std::path::PathBuf::from("zte-wifi7")
        }
    } else {
        let mock = env.path("/usr/sbin/zte-wifi7");
        if !env.is_executable("/usr/sbin/zte-wifi7") {
            return Err("zte-wifi7 helper not present in root".to_string());
        }
        mock
    };

    let mut cmd = Command::new(&bin);
    cmd.arg("migrate-lowlat")
        .stdin(Stdio::null())
        .stderr(Stdio::piped())
        .stdout(Stdio::piped());
    if !env.is_live {
        cmd.env("ZTE_SYSROOT", &env.root);
    }

    let out = cmd
        .output()
        .map_err(|e| format!("failed spawning zte-wifi7 migrate-lowlat: {e}"))?;
    let stdout = String::from_utf8_lossy(&out.stdout);
    if !out.status.success() {
        return Err(format!(
            "zte-wifi7 migrate-lowlat exited non-zero: {}",
            stdout.trim()
        ));
    }
    let parsed = json::parse(stdout.trim())
        .map_err(|e| format!("invalid JSON from zte-wifi7 migrate-lowlat: {e}"))?;
    if parsed.get_bool("ok") == Some(true) {
        Ok(())
    } else {
        let msg = parsed
            .get_str("error")
            .or_else(|| parsed.get_str("msg"))
            .unwrap_or("ok != true");
        Err(format!("zte-wifi7 migrate-lowlat rejected: {msg}"))
    }
}

/// S14 — `wifi_uapsd_v507_once` (STRICT ONE-SHOT):
/// - If `!is_upgrade` OR `g100s_wifi_uapsd_v507 == '1'`: NO-OP (advances straight to schema 14,
///   so future user-set `uapsd='0'` on `zte_wifi7_mlo` or any AP is NEVER reverted!).
/// - On pre-v5.0.7 upgrade: upgrades single-band 5G AP `uapsd='0'->'1'` (peer-safe) and
///   invokes `zte-wifi7 migrate-lowlat` if `wireless.zte_wifi7_mlo.zte_owner == 'zte-wifi7-v2'`.
///   On MLO backup digest mismatch, logs a warning and STILL succeeds/advances S14 (zero boot loop!).
pub fn step_s14_wifi_uapsd_v507_once(
    env: &Env,
    is_upgrade: bool,
    warnings: &mut Vec<String>,
) -> Result<(), String> {
    if !env.is_g100_board() {
        return Ok(());
    }
    if !is_upgrade || sys_opt(env, "g100s_wifi_uapsd_v507").as_deref() == Some("1") {
        return Ok(());
    }
    if !env.exists("/etc/config/wireless") {
        return Ok(());
    }

    let mut w = env
        .load_uci("wireless")
        .map_err(|e| format!("S14 load wireless failed: {e}"))?;
    if w.sections_of_type("wifi-device").is_empty() {
        return Ok(());
    }

    let (devs_2g, devs_5g) = collect_radio_bands(&w);
    let ifaces = collect_iface_specs(&w);

    for iface in &ifaces {
        if !is_single_band_5g_ap(&w, iface, &devs_5g) {
            continue;
        }
        if w.get(iface, "uapsd") != Some("0") {
            continue;
        }
        if w.get(iface, "uapsd_advertisement_enabled")
            .is_some_and(|s| !s.is_empty())
        {
            continue;
        }
        let (_, skip_uapsd) = has_2g_peer_conflicts(&w, iface, &ifaces, &devs_2g);
        if !skip_uapsd {
            w.set(iface, "uapsd", "1");
        }
    }

    let has_managed_mlo = w.get("zte_wifi7_mlo", "zte_owner") == Some("zte-wifi7-v2");
    w.save_if_dirty()
        .map_err(|e| format!("S14 commit wireless failed: {e}"))?;

    if has_managed_mlo {
        if let Err(err) = invoke_zte_wifi7_migrate_lowlat(env) {
            // Never loop forever on backup digest mismatch: record warning & advance S14.
            let msg = format!("S14 warning: {err} (advancing schema without boot-loop)");
            eprintln!("ferro-migrate: {msg}");
            warnings.push(msg);
        }
    }

    Ok(())
}
