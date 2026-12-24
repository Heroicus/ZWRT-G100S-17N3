// SPDX-License-Identifier: GPL-2.0-only
//! Cross-domain `zte.pon home` snapshot aggregator and 1 Hz blackbox O(1) telemetry enricher.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::{BufRead, BufReader};
use std::path::Path;
use std::sync::{Mutex, OnceLock};

use zte_sqm_ctl::parse::{format_mac_str, parse_mac_str};
use zte_sys::json::JsonWriter;
use zte_sys::libc_ffi::{cstr_from_buf, monotonic_ms, monotonic_ns};
use zte_sys::uapi_shm::{
    ZTE_PON_SHM_MAX_PORTS, ZTE_ZX201_LAN1_INDEX, ZTE_ZX201_PHY_VALID, ZTE_ZX201_READY_VALID,
    ZTE_ZX201_SPI_LINKS,
};

use crate::snapshot::resolve_in_sysroot;

use super::cache::{
    cached_string, extract_json_value_raw, is_valid_json_obj, parse_after_token_u64,
    read_i32_file, read_line_trimmed, read_u64_file, CACHE_PON_HOME, TTL_PON_HOME_MS,
};
use super::network::{
    fetch_ip_neighbors, is_optical_bridge_active, latest_wan_rate_kbps, netdev_is_up,
    read_home_wan, read_sfp_combo_state, LiveNeighbor,
};
use super::pon::{read_pon_shm_and_touch, read_pon_shm_readonly};
use super::system::{
    parse_zram_mm_stat, read_device_compat_and_model, read_memory_info, read_os_desc,
    read_overlay_kb, read_usb_mount, sample_cpu_pct,
};
use super::wireless::{fetch_wifi_clients_map, netdev_is_wireless, wifi_ifname_bands, WifiClientInfo};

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
        let (woe_en, mode, stas) = read_line_trimmed("/sys/kernel/debug/zx279133_wifi")
            .map(|line| parse_wifi_debug_line(&line))
            .unwrap_or((false, String::new(), 0));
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
        let net_uci = fs::read_to_string("/etc/config/network").unwrap_or_default();
        let br_wb_up = Path::new("/sys/class/net/br-wan-bridge").exists()
            && netdev_is_up("br-wan-bridge", false);
        let bridge_mode = is_optical_bridge_active(&net_uci, br_wb_up);
        let (internet_up, reason) =
            compute_internet_verdict(wan_known, wan_up, pon_online, bridge_mode, br_wb_up);
        w.key_obj("internet");
        w.kv_bool("up", internet_up);
        w.kv_str("reason", reason);
        w.kv_bool("wan_known", wan_known);
        w.kv_bool("wan_up", wan_up);
        w.kv_bool("pon_online", pon_online);
        w.kv_bool("bridge_mode", bridge_mode);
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

    // 12. Unified LAN clients snapshot (DHCP leases + LAN ARP + conntrack + local nl80211/WOE
    //     STAs + managed Mesh sub-node clients + IPv4/IPv6 neighbors), aligned 1:1 with
    //     `/api/clients/list` counting and interface semantics.
    {
        let cli_snap = collect_home_clients_live();
        w.key_obj("clients");
        w.kv_u64("total", cli_snap.total);
        w.kv_u64("online", cli_snap.online);
        w.kv_u64("offline", cli_snap.offline);
        w.kv_u64("total_records", cli_snap.total_records);
        w.kv_u64("wired", cli_snap.wired);
        w.kv_u64("wireless", cli_snap.wireless);
        w.kv_u64("wired_total", cli_snap.wired_total);
        w.kv_u64("wireless_total", cli_snap.wireless_total);
        w.key_arr("list");
        for c in &cli_snap.list {
            w.begin_obj();
            w.kv_str("ip", &c.ip);
            w.kv_str("mac", &c.mac);
            w.kv_str("hostname", &c.hostname);
            w.kv_str("kind", if c.is_wifi { "wireless" } else { "wired" });
            w.kv_str("access_type", if c.is_wifi { "wifi" } else { "wired" });
            w.kv_str("interface", &c.interface);
            w.kv_str("band", &c.band);
            w.kv_str("connection", &c.connection);
            w.kv_bool("via_mesh", c.via_mesh);
            w.kv_str("mesh_node", &c.mesh_node);
            w.kv_str("ap_mac", &c.ap_mac);
            w.kv_str("parent_mac", &c.parent_mac);
            w.kv_str("port_label", &c.port_label);
            w.kv_str("vendor", &c.vendor);
            w.kv_str("device_model", &c.device_model);
            w.kv_str("device_category", &c.device_category);
            w.kv_str("name_source", &c.name_source);
            w.kv_bool("randomized_mac", c.randomized_mac);
            w.kv_bool("online", c.online);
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

#[derive(Clone, Debug, Default, PartialEq, Eq)]
struct HomeClientEntry {
    mac: String,
    ip: String,
    hostname: String,
    interface: String,
    band: String,
    connection: String,
    is_wifi: bool,
    via_mesh: bool,
    mesh_node: String,
    ap_mac: String,
    parent_mac: String,
    port_label: String,
    vendor: String,
    device_model: String,
    device_category: String,
    name_source: String,
    randomized_mac: bool,
    mld_sta: bool,
    online: bool,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
struct HomeClientsSnapshot {
    total: u64,
    online: u64,
    offline: u64,
    total_records: u64,
    wired: u64,
    wireless: u64,
    wired_total: u64,
    wireless_total: u64,
    list: Vec<HomeClientEntry>,
}

fn is_lan_home_dev(dev: &str) -> bool {
    let d = dev.trim();
    if d.is_empty() {
        return true;
    }
    if d == "lo"
        || d.starts_with("pon")
        || d.starts_with("pppoe-")
        || d.starts_with("wan")
        || d.starts_with("sit")
        || d.starts_with("gre")
        || d.starts_with("xfrm")
        || d.starts_with("wg")
    {
        return false;
    }
    d == "br-lan"
        || d.starts_with("lan")
        || d.starts_with("eth")
        || d.starts_with("phy")
        || d.starts_with("wl")
        || d.starts_with("ra")
        || d.starts_with("zte-mld")
}

fn is_usable_lan_ip(ip: &str) -> bool {
    let s = ip.trim();
    if s.is_empty() {
        return false;
    }
    if let Ok(v6) = s.parse::<std::net::Ipv6Addr>() {
        let segs = v6.segments();
        return !v6.is_loopback()
            && !v6.is_unspecified()
            && !v6.is_multicast()
            && (segs[0] & 0xffc0) != 0xfe80;
    }
    if let Ok(v4) = s.parse::<std::net::Ipv4Addr>() {
        return !v4.is_loopback()
            && !v4.is_unspecified()
            && !v4.is_multicast()
            && !v4.is_link_local();
    }
    false
}

fn is_local_wifi_dev(dev: &str) -> bool {
    dev.starts_with("phy")
        || dev.starts_with("wl")
        || dev.starts_with("ra")
        || dev.starts_with("zte-mld")
}

fn infer_home_band_from_interface(iface: &str) -> &'static str {
    let lo = iface.trim().to_ascii_lowercase();
    if lo.is_empty() {
        return "";
    }
    if let Some(rest) = lo.strip_prefix("mesh-") {
        return match rest {
            "6g" => "6G",
            "5g" => "5G",
            "2g" | "2.4g" | "24g" => "2.4G",
            _ => "",
        };
    }
    if let Some(rest) = lo.strip_prefix("phy") {
        let digits_end = rest
            .find(|c: char| !c.is_ascii_digit())
            .unwrap_or(rest.len());
        let phy_idx = &rest[..digits_end];
        let after_num = &rest[digits_end..];
        if let Some(after_dot) = after_num.strip_prefix('.') {
            let band_tok = after_dot.split('-').next().unwrap_or("");
            return match band_tok {
                "0" => "2.4G",
                "1" => "5G",
                "2" => "6G",
                _ => "",
            };
        }
        return match phy_idx {
            "0" => "2.4G",
            "1" => "5G",
            "2" => "6G",
            _ => "",
        };
    }
    if lo.starts_with("radio2") || lo.starts_with("wlan2") {
        return "6G";
    }
    if lo.starts_with("radio1")
        || lo.starts_with("wlan1")
        || lo.starts_with("rax")
        || lo.starts_with("ra1")
    {
        return "5G";
    }
    if lo.starts_with("radio0") || lo.starts_with("wlan0") || lo.starts_with("ra0") {
        return "2.4G";
    }
    ""
}

fn home_mesh_wifi_spec(band_raw: &str) -> (&'static str, &'static str, &'static str) {
    match crate::zmesh::normalize_mesh_band(band_raw) {
        "2.4G" => ("mesh-2g", "2.4G", "mesh_2g"),
        "5G" => ("mesh-5g", "5G", "mesh_5g"),
        "6G" => ("mesh-6g", "6G", "mesh_6g"),
        _ => ("mesh-wifi", "", "mesh_wifi"),
    }
}

fn home_local_connection(is_wifi: bool, mld_sta: bool, band: &str) -> &'static str {
    if !is_wifi {
        return "wired";
    }
    if mld_sta {
        return "wifi_mlo";
    }
    match crate::zmesh::normalize_mesh_band(band) {
        "2.4G" => "wifi_2g",
        "5G" => "wifi_5g",
        "6G" => "wifi_6g",
        _ => "wifi",
    }
}

fn collect_active_conntrack_src_ips(sysroot: Option<&Path>) -> BTreeSet<String> {
    let mut ips = BTreeSet::new();
    let path = resolve_in_sysroot(sysroot, "/proc/net/nf_conntrack");
    let Ok(file) = fs::File::open(&path) else {
        return ips;
    };
    let mut reader = BufReader::new(file);
    let mut line = String::new();
    let mut count = 0usize;
    while count < 1024 {
        line.clear();
        let Ok(n) = reader.read_line(&mut line) else {
            break;
        };
        if n == 0 {
            break;
        }
        let t = line.trim();
        if t.is_empty() {
            continue;
        }
        count += 1;
        for tok in t.split_ascii_whitespace() {
            if let Some(src) = tok.strip_prefix("src=") {
                if !src.is_empty() {
                    ips.insert(src.to_string());
                }
                break;
            }
        }
    }
    ips
}

fn collect_home_clients_with_inputs(
    sysroot: Option<&Path>,
    wifi_map: BTreeMap<String, WifiClientInfo>,
    mesh_clients: BTreeMap<String, crate::zmesh::MeshRemoteClient>,
    neighbors: Vec<LiveNeighbor>,
) -> HomeClientsSnapshot {
    let mut by_mac: BTreeMap<String, HomeClientEntry> = BTreeMap::new();

    // 1. Parse /tmp/dhcp.leases (records start offline until backed by live L2/L3 evidence)
    let leases_path = resolve_in_sysroot(sysroot, "/tmp/dhcp.leases");
    if let Ok(lease_text) = fs::read_to_string(&leases_path) {
        for line in lease_text.lines() {
            let toks: Vec<&str> = line.split_ascii_whitespace().collect();
            if toks.len() < 4 {
                continue;
            }
            let Some(mac_bytes) = parse_mac_str(toks[1]) else {
                continue;
            };
            let mac = format_mac_str(&mac_bytes);
            let ip = toks[2].to_string();
            let hostname = if toks[3] == "*" || toks[3] == "-" {
                String::new()
            } else {
                toks[3].to_string()
            };
            by_mac.insert(
                mac.clone(),
                HomeClientEntry {
                    mac,
                    ip,
                    hostname,
                    interface: "br-lan".to_string(),
                    is_wifi: false,
                    online: false,
                    ..Default::default()
                },
            );
        }
    }

    // Build active/stale IPv4 neighbor lookup from rtnetlink so `/proc/net/arp` flags=0x2
    // (which Linux also sets for STALE entries!) cannot resurrect offline clients.
    let mut active_nb_ips: BTreeSet<String> = BTreeSet::new();
    let mut stale_nb_ips: BTreeSet<String> = BTreeSet::new();
    for nb in &neighbors {
        if nb.family == "ipv4" && !nb.ip.is_empty() {
            if matches!(nb.state.as_str(), "REACHABLE" | "DELAY" | "PROBE") {
                active_nb_ips.insert(nb.ip.clone());
            } else if matches!(nb.state.as_str(), "STALE" | "FAILED" | "INCOMPLETE") {
                stale_nb_ips.insert(nb.ip.clone());
            }
        }
    }
    stale_nb_ips.retain(|ip| !active_nb_ips.contains(ip));

    // 2. Parse /proc/net/arp (LAN interfaces only; filter out STALE entries known via rtnetlink)
    let arp_path = resolve_in_sysroot(sysroot, "/proc/net/arp");
    if let Ok(arp_text) = fs::read_to_string(&arp_path) {
        for line in arp_text.lines().skip(1) {
            let toks: Vec<&str> = line.split_ascii_whitespace().collect();
            if toks.len() < 6 {
                continue;
            }
            let Some(mac_bytes) = parse_mac_str(toks[3]) else {
                continue;
            };
            let iface = toks[5];
            if !is_lan_home_dev(iface) {
                continue;
            }
            let mac = format_mac_str(&mac_bytes);
            let flags = u32::from_str_radix(toks[2].trim_start_matches("0x"), 16).unwrap_or(0);
            let arp_complete = (flags & 0x2) != 0;
            let reachable = arp_complete && !stale_nb_ips.contains(toks[0]);
            if !arp_complete && !by_mac.contains_key(&mac) {
                continue;
            }
            let is_wifi = is_local_wifi_dev(iface);
            let entry = by_mac.entry(mac.clone()).or_insert_with(|| HomeClientEntry {
                mac,
                ip: toks[0].to_string(),
                interface: iface.to_string(),
                is_wifi,
                online: reachable,
                ..Default::default()
            });
            if entry.ip.is_empty() {
                entry.ip = toks[0].to_string();
            }
            if reachable {
                entry.interface = iface.to_string();
                entry.is_wifi = is_wifi;
                entry.online = true;
            }
        }
    }

    // 3. Mark clients with active conntrack source flows online
    let active_ips = collect_active_conntrack_src_ips(sysroot);
    if !active_ips.is_empty() {
        for e in by_mac.values_mut() {
            if !e.ip.is_empty() && active_ips.contains(&e.ip) {
                e.online = true;
            }
        }
    }

    // 4. Join live local Wi-Fi stations (associated=true => online local STA; associated=false => FDB hint only)
    let mut local_wifi_macs: BTreeSet<String> = BTreeSet::new();
    for (mac, winfo) in wifi_map {
        let norm_mac = parse_mac_str(&mac)
            .map(|mb| format_mac_str(&mb))
            .unwrap_or(mac);
        let default_if = if !winfo.ifname.is_empty() {
            winfo.ifname.clone()
        } else {
            "br-lan".to_string()
        };
        if winfo.is_wireless && !winfo.associated {
            if let Some(e) = by_mac.get_mut(&norm_mac) {
                if e.online && !e.is_wifi {
                    e.is_wifi = true;
                    if !winfo.ifname.is_empty()
                        && (e.interface.is_empty() || e.interface == "br-lan")
                    {
                        e.interface = winfo.ifname;
                    }
                }
            }
            continue;
        }
        let e = by_mac.entry(norm_mac.clone()).or_insert_with(|| HomeClientEntry {
            mac: norm_mac.clone(),
            interface: default_if,
            is_wifi: winfo.is_wireless,
            online: winfo.associated,
            ..Default::default()
        });
        if winfo.is_wireless && winfo.associated {
            local_wifi_macs.insert(norm_mac);
            e.is_wifi = true;
            if !winfo.ifname.is_empty() {
                e.interface = winfo.ifname;
            }
            e.online = true;
        }
        e.mld_sta = winfo.mld_sta;
    }

    // 5. Join remote managed Mesh / FTTR sub-node clients (Wi-Fi STAs & sub-node wired clients)
    for (mac, rinfo) in mesh_clients {
        let norm_mac = parse_mac_str(&mac)
            .map(|mb| format_mac_str(&mb))
            .unwrap_or(mac);
        if !rinfo.managed_node {
            if let Some(e) = by_mac.get_mut(&norm_mac) {
                if e.ip.is_empty() && !rinfo.ip.is_empty() {
                    e.ip = rinfo.ip.clone();
                }
                if e.hostname.is_empty() && !rinfo.hostname.is_empty() {
                    e.hostname = rinfo.hostname.clone();
                }
            }
            continue;
        }
        let node_ref = if !rinfo.node_al_mac.is_empty() {
            rinfo.node_al_mac.clone()
        } else {
            rinfo.node_id.clone()
        };
        let (mesh_if, norm_band, mesh_conn) = if rinfo.is_wireless {
            home_mesh_wifi_spec(&rinfo.band)
        } else {
            ("mesh-eth", "", "mesh_eth")
        };
        let e = by_mac.entry(norm_mac.clone()).or_insert_with(|| HomeClientEntry {
            mac: norm_mac.clone(),
            ip: rinfo.ip.clone(),
            hostname: rinfo.hostname.clone(),
            interface: mesh_if.to_string(),
            is_wifi: rinfo.is_wireless,
            online: true,
            ..Default::default()
        });
        if e.ip.is_empty() && !rinfo.ip.is_empty() {
            e.ip = rinfo.ip.clone();
        }
        if e.hostname.is_empty() && !rinfo.hostname.is_empty() {
            e.hostname = rinfo.hostname.clone();
        }
        e.online = true;
        if !local_wifi_macs.contains(&norm_mac) {
            e.is_wifi = rinfo.is_wireless;
            e.interface = mesh_if.to_string();
            e.band = norm_band.to_string();
            e.connection = mesh_conn.to_string();
            e.via_mesh = true;
            e.mesh_node = node_ref;
            e.parent_mac = rinfo.node_al_mac.clone();
            e.ap_mac = rinfo.bssid.clone();
            if !rinfo.port_label.is_empty() {
                e.port_label = rinfo.port_label.clone();
            }
        }
    }

    // 6. Merge live IPv4/IPv6 neighbors (fills IPs and discovers IPv6-only LAN clients)
    for nb in neighbors {
        let Some(mb) = parse_mac_str(&nb.mac) else {
            continue;
        };
        let norm = format_mac_str(&mb);
        let online_state = matches!(nb.state.as_str(), "REACHABLE" | "DELAY" | "PROBE");
        let valid_state = online_state || nb.state == "STALE";
        let usable_ip = is_usable_lan_ip(&nb.ip);
        if let Some(e) = by_mac.get_mut(&norm) {
            if e.ip.is_empty() && usable_ip {
                e.ip = nb.ip;
            }
            if online_state {
                e.online = true;
            }
        } else if valid_state && usable_ip && is_lan_home_dev(&nb.device) {
            let iface = if nb.device.is_empty() {
                "br-lan".to_string()
            } else {
                nb.device
            };
            let is_wifi = is_local_wifi_dev(&iface);
            by_mac.insert(
                norm.clone(),
                HomeClientEntry {
                    mac: norm,
                    ip: nb.ip,
                    interface: iface,
                    is_wifi,
                    online: online_state,
                    ..Default::default()
                },
            );
        }
    }

    // 6b. Verify br-lan non-Wi-Fi/non-Mesh clients against actual link-up wired bridge ports
    //     (`/sys/class/net/br-lan/brforward`) so disconnected Wi-Fi phones with lingering ARP
    //     caches (including long NPU reachable timers) never show up as online wired devices.
    if let Some(wired_ports) = super::wireless::fetch_bridge_wired_fdb(sysroot) {
        for (mac, e) in by_mac.iter_mut() {
            if local_wifi_macs.contains(mac) || e.via_mesh {
                continue;
            }
            let iface_lo = e.interface.to_ascii_lowercase();
            let check_br_lan =
                iface_lo.is_empty() || iface_lo == "br-lan" || is_local_wifi_dev(&iface_lo);
            if !check_br_lan {
                continue;
            }
            if let Some(port_if) = wired_ports.get(mac) {
                e.interface = port_if.clone();
                e.is_wifi = false;
                e.online = true;
                if e.port_label.is_empty() {
                    e.port_label = super::wireless::format_wired_port_label(port_if);
                }
            } else {
                e.online = false;
            }
        }
    }

    // 7. Apply 5-tier device identity, nicknames from client-meta.json, and finalize band/connection
    let discovered_map = crate::device_id::snapshot_discovered_devices(sysroot);
    let dhcp_fp_map = crate::device_id::load_dhcp_fingerprints(sysroot);
    let client_meta = crate::domains_net::load_client_meta(sysroot);
    for (mac, e) in by_mac.iter_mut() {
        let id = crate::device_id::resolve_identity(
            mac,
            &e.hostname,
            discovered_map.get(mac),
            dhcp_fp_map.get(mac),
        );
        e.vendor = id.vendor;
        e.device_model = id.model;
        e.device_category = id.category;
        e.randomized_mac = id.randomized_mac;
        if !id.best_name.is_empty()
            && (e.hostname.is_empty() || id.name_source == "mdns" || id.name_source == "ssdp")
        {
            e.hostname = id.best_name;
            e.name_source = id.name_source;
        } else if !e.hostname.is_empty() && e.name_source.is_empty() {
            e.name_source = "dhcp".to_string();
        }
        let iface_lo = e.interface.to_ascii_lowercase();
        let iface_is_mesh_wifi = iface_lo.starts_with("mesh-") && iface_lo != "mesh-eth";
        let iface_is_local_wifi = is_local_wifi_dev(&iface_lo);
        e.is_wifi = if iface_lo == "mesh-eth" {
            false
        } else {
            e.is_wifi || iface_is_mesh_wifi || iface_is_local_wifi
        };
        if e.is_wifi {
            if e.band.is_empty() {
                if e.mld_sta {
                    e.band = "MLO".to_string();
                } else {
                    let inferred = infer_home_band_from_interface(&e.interface);
                    if !inferred.is_empty() {
                        e.band = inferred.to_string();
                    }
                }
            }
        } else {
            e.band.clear();
        }
        if e.connection.is_empty() {
            if e.via_mesh {
                e.connection = if e.is_wifi {
                    home_mesh_wifi_spec(&e.band).2.to_string()
                } else {
                    "mesh_eth".to_string()
                };
            } else {
                e.connection = home_local_connection(e.is_wifi, e.mld_sta, &e.band).to_string();
            }
        }
        if let Some(nick) = client_meta.notes.get(mac).filter(|n| !n.trim().is_empty()) {
            e.hostname = nick.clone();
            e.name_source = "custom".to_string();
        }
    }

    let total_records = by_mac.len() as u64;
    let online = by_mac.values().filter(|c| c.online).count() as u64;
    let offline = total_records.saturating_sub(online);
    let wireless = by_mac
        .values()
        .filter(|c| c.online && c.is_wifi)
        .count() as u64;
    let wired = online.saturating_sub(wireless);
    let wireless_total = by_mac.values().filter(|c| c.is_wifi).count() as u64;
    let wired_total = total_records.saturating_sub(wireless_total);
    let list = by_mac
        .into_values()
        .filter(|c| c.online)
        .take(64)
        .collect();

    HomeClientsSnapshot {
        total: online,
        online,
        offline,
        total_records,
        wired,
        wireless,
        wired_total,
        wireless_total,
        list,
    }
}

fn collect_home_clients_live() -> HomeClientsSnapshot {
    let wifi_map = fetch_wifi_clients_map(None);
    let mesh_clients = crate::zmesh::fetch_mesh_remote_clients(None);
    let neighbors = fetch_ip_neighbors(None);
    collect_home_clients_with_inputs(None, wifi_map, mesh_clients, neighbors)
}

fn parse_wifi_debug_line(line: &str) -> (bool, String, u64) {
    let mut woe_en = false;
    let mut mode = String::new();
    let mut stas = 0u64;
    for tok in line.split_ascii_whitespace() {
        if let Some(v) = tok.strip_prefix("woe_enabled=") {
            woe_en = v == "1";
        } else if let Some(v) = tok.strip_prefix("mode=") {
            mode = v.to_string();
        } else if let Some(v) = tok.strip_prefix("stas=") {
            stas = v.split('(').next().unwrap_or(v).parse::<u64>().unwrap_or(0);
        }
    }
    (woe_en, mode, stas)
}

fn compute_internet_verdict(
    wan_known: bool,
    wan_up: bool,
    pon_online: bool,
    bridge_mode: bool,
    br_wb_up: bool,
) -> (bool, &'static str) {
    if bridge_mode {
        if !pon_online {
            (false, "pon_offline")
        } else if br_wb_up {
            (true, "bridge")
        } else {
            (false, "bridge_down")
        }
    } else if wan_known {
        if wan_up {
            (true, "ok")
        } else if pon_online {
            (false, "wan_down")
        } else {
            (false, "pon_offline")
        }
    } else if pon_online {
        (true, "ok")
    } else {
        (false, "pon_offline")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_wifi_stas_before_paren_and_bridge_verdict() {
        let (woe, mode, stas) =
            parse_wifi_debug_line("soc=zx279133 mode=woe-hw-d16 woe_enabled=1 stas=7(zcam=7,mul=5)");
        assert!(woe);
        assert_eq!(mode, "woe-hw-d16");
        assert_eq!(stas, 7);
        assert_eq!(compute_internet_verdict(false, false, true, true, true), (true, "bridge"));
        assert_eq!(compute_internet_verdict(true, false, true, true, true), (true, "bridge"));
        assert_eq!(compute_internet_verdict(true, false, true, true, false), (false, "bridge_down"));
        assert_eq!(compute_internet_verdict(true, false, false, true, true), (false, "pon_offline"));
        assert_eq!(compute_internet_verdict(true, false, false, true, false), (false, "pon_offline"));
        assert_eq!(compute_internet_verdict(true, false, true, false, false), (false, "wan_down"));
        assert_eq!(compute_internet_verdict(true, true, true, false, false), (true, "ok"));
    }

    #[test]
    fn home_clients_snapshot_aligns_with_clients_list_across_wifi_mesh_ipv6_and_offline() {
        let dir = std::env::temp_dir().join(format!(
            "ferro_home_clients_parity_{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(dir.join("tmp")).unwrap();
        fs::create_dir_all(dir.join("proc/net")).unwrap();

        // Offline DHCP lease + online ARP wired + local Wi-Fi STA missing ARP + WAN ARP (ignored)
        fs::write(
            dir.join("tmp/dhcp.leases"),
            "1798059986 02:11:32:00:00:01 192.168.5.172 homeassistant *\n\
             1798059696 00:e0:4c:00:00:02 192.168.5.143 LivingTV *\n\
             1798060040 44:23:7c:00:00:03 192.168.5.66 ESP_NoArp *\n",
        )
        .unwrap();
        fs::write(
            dir.join("proc/net/arp"),
            "IP address       HW type     Flags       HW address            Mask     Device\n\
             192.168.5.143    0x1         0x2         00:e0:4c:00:00:02     *        br-lan\n\
             100.64.0.1       0x1         0x2         aa:bb:cc:00:00:99     *        pon\n",
        )
        .unwrap();

        // Local associated Wi-Fi STA without ARP entry
        let mut wifi_map = BTreeMap::new();
        wifi_map.insert(
            "44:23:7c:00:00:03".to_string(),
            WifiClientInfo {
                is_wireless: true,
                associated: true,
                ifname: "phy0.0-ap0".to_string(),
                signal_dbm: Some(-44),
                ..Default::default()
            },
        );

        // Managed Mesh Wi-Fi (2.4G + unknown band) + Mesh wired + unmanaged neighbor (ignored)
        let mut mesh_clients = BTreeMap::new();
        mesh_clients.insert(
            "c6:51:5c:00:00:04".to_string(),
            crate::zmesh::MeshRemoteClient {
                band: "2.4G".to_string(),
                signal_dbm: Some(-64),
                managed_node: true,
                is_wireless: true,
                node_al_mac: "e0:b6:68:00:00:aa".to_string(),
                bssid: "e0:b6:68:00:00:ab".to_string(),
                ..Default::default()
            },
        );
        mesh_clients.insert(
            "0e:e2:ac:00:00:05".to_string(),
            crate::zmesh::MeshRemoteClient {
                managed_node: true,
                is_wireless: true,
                node_al_mac: "78:52:37:00:00:bb".to_string(),
                ..Default::default()
            },
        );
        mesh_clients.insert(
            "6c:b1:58:00:00:06".to_string(),
            crate::zmesh::MeshRemoteClient {
                ip: "192.168.5.84".to_string(),
                managed_node: true,
                is_wireless: false,
                node_al_mac: "78:52:37:00:00:bb".to_string(),
                port_label: "LAN2".to_string(),
                ..Default::default()
            },
        );
        mesh_clients.insert(
            "aa:bb:cc:00:00:98".to_string(),
            crate::zmesh::MeshRemoteClient {
                band: "5G".to_string(),
                managed_node: false,
                is_wireless: true,
                node_al_mac: "c0:51:5c:00:00:ff".to_string(),
                ..Default::default()
            },
        );

        // IPv6-only REACHABLE wired LAN client (online) + STALE IPv6 client (offline)
        let neighbors = vec![
            LiveNeighbor {
                ip: "fdea:1234::700".to_string(),
                device: "br-lan".to_string(),
                mac: "08:62:66:00:00:07".to_string(),
                state: "REACHABLE".to_string(),
                family: "ipv6",
            },
            LiveNeighbor {
                ip: "fdea:1234::701".to_string(),
                device: "br-lan".to_string(),
                mac: "e0:b6:68:00:00:08".to_string(),
                state: "STALE".to_string(),
                family: "ipv6",
            },
        ];

        let snap = collect_home_clients_with_inputs(Some(&dir), wifi_map, mesh_clients, neighbors);
        // Online = 6: LivingTV (ARP wired), ESP_NoArp (local wifi), c6:51:5c (mesh-2g),
        //             0e:e2:ac (mesh-wifi), 6c:b1:58 (mesh-eth), 08:62:66 (IPv6 wired)
        // Offline = 2: homeassistant (DHCP lease), e0:b6:68 (STALE IPv6)
        assert_eq!(snap.online, 6);
        assert_eq!(snap.total, 6);
        assert_eq!(snap.offline, 2);
        assert_eq!(snap.total_records, 8);
        assert_eq!(snap.wireless, 3);
        assert_eq!(snap.wired, 3);
        assert_eq!(snap.wireless_total, 3);
        assert_eq!(snap.wired_total, 5);
        assert_eq!(snap.list.len(), 6);
        assert!(!snap.list.iter().any(|c| c.mac == "aa:bb:cc:00:00:99"));
        assert!(!snap.list.iter().any(|c| c.mac == "aa:bb:cc:00:00:98"));

        let c_mesh2 = snap.list.iter().find(|c| c.mac == "c6:51:5c:00:00:04").unwrap();
        assert_eq!(c_mesh2.interface, "mesh-2g");
        assert_eq!(c_mesh2.band, "2.4G");
        assert_eq!(c_mesh2.connection, "mesh_2g");
        assert!(c_mesh2.via_mesh);
        assert_eq!(c_mesh2.mesh_node, "e0:b6:68:00:00:aa");

        let c_mesh_unk = snap.list.iter().find(|c| c.mac == "0e:e2:ac:00:00:05").unwrap();
        assert_eq!(c_mesh_unk.interface, "mesh-wifi");
        assert_eq!(c_mesh_unk.band, "");
        assert_eq!(c_mesh_unk.connection, "mesh_wifi");
        assert!(c_mesh_unk.is_wifi);

        let c_mesh_eth = snap.list.iter().find(|c| c.mac == "6c:b1:58:00:00:06").unwrap();
        assert_eq!(c_mesh_eth.interface, "mesh-eth");
        assert_eq!(c_mesh_eth.connection, "mesh_eth");
        assert!(!c_mesh_eth.is_wifi);
        assert!(c_mesh_eth.via_mesh);
        assert_eq!(c_mesh_eth.port_label, "LAN2");

        let c_local_wifi = snap.list.iter().find(|c| c.mac == "44:23:7c:00:00:03").unwrap();
        assert_eq!(c_local_wifi.interface, "phy0.0-ap0");
        assert_eq!(c_local_wifi.band, "2.4G");
        assert_eq!(c_local_wifi.connection, "wifi_2g");
        assert!(!c_local_wifi.via_mesh);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn home_clients_rejects_ghost_arp_wired_phone_and_verifies_carrier_up_wired_fdb() {
        let dir = std::env::temp_dir().join(format!(
            "ferro_home_brfwd_gate_{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(dir.join("tmp")).unwrap();
        fs::create_dir_all(dir.join("proc/net")).unwrap();
        // Create br-lan bridge sysfs: lan1 (carrier=0, port 1), lan2 (carrier=1, port 2), zte-mld0 (carrier=1, port 3)
        for (port, pno, carrier) in [("lan1", "0x1", "0"), ("lan2", "0x2", "1"), ("zte-mld0", "0x3", "1")] {
            fs::create_dir_all(dir.join(format!("sys/class/net/br-lan/brif/{port}"))).unwrap();
            fs::write(dir.join(format!("sys/class/net/br-lan/brif/{port}/port_no")), format!("{pno}\n")).unwrap();
            fs::create_dir_all(dir.join(format!("sys/class/net/{port}"))).unwrap();
            fs::write(dir.join(format!("sys/class/net/{port}/carrier")), format!("{carrier}\n")).unwrap();
        }
        // Binary 16-byte brforward records:
        //  - 00:e0:4c:00:00:11 on port 2 (lan2, carrier=1) -> genuine wired PC
        //  - 00:e0:4c:00:00:12 on port 1 (lan1, carrier=0) -> unplugged cable stale FDB
        //  - a2:a7:08:a3:e0:29 NOT in wired ports (only lingering ARP + optional stale Wi-Fi FDB) -> ghost phone!
        let make_fdb = |mac: [u8; 6], pno: u16, is_local: u8| -> [u8; 16] {
            let mut rec = [0u8; 16];
            rec[0..6].copy_from_slice(&mac);
            rec[6] = (pno & 0xff) as u8;
            rec[7] = is_local;
            rec[12] = ((pno >> 8) & 0xff) as u8;
            rec
        };
        let mut brfwd = Vec::new();
        brfwd.extend_from_slice(&make_fdb([0x00, 0xe0, 0x4c, 0x00, 0x00, 0x11], 2, 0));
        brfwd.extend_from_slice(&make_fdb([0x00, 0xe0, 0x4c, 0x00, 0x00, 0x12], 1, 0));
        brfwd.extend_from_slice(&make_fdb([0xa2, 0xa7, 0x08, 0xa3, 0xe0, 0x29], 3, 0));
        fs::write(dir.join("sys/class/net/br-lan/brforward"), &brfwd).unwrap();

        fs::write(
            dir.join("tmp/dhcp.leases"),
            "1798116234 a2:a7:08:a3:e0:29 192.168.10.149 iPhone *\n\
             1798116234 00:e0:4c:00:00:11 192.168.10.20 WiredNAS *\n\
             1798116234 00:e0:4c:00:00:12 192.168.10.21 UnpluggedPC *\n\
             1798116234 ea:08:a1:c2:45:36 192.168.10.168 Mac *\n",
        )
        .unwrap();
        // All 4 have flags=0x2 in /proc/net/arp (including iPhone & UnpluggedPC!)
        fs::write(
            dir.join("proc/net/arp"),
            "IP address       HW type     Flags       HW address            Mask     Device\n\
             192.168.10.149   0x1         0x2         a2:a7:08:a3:e0:29     *        br-lan\n\
             192.168.10.20    0x1         0x2         00:e0:4c:00:00:11     *        br-lan\n\
             192.168.10.21    0x1         0x2         00:e0:4c:00:00:12     *        br-lan\n\
             192.168.10.168   0x1         0x2         ea:08:a1:c2:45:36     *        br-lan\n",
        )
        .unwrap();

        // Only Mac is truly associated on Wi-Fi; iPhone only has a non-associated FDB hint
        let mut wifi_map = BTreeMap::new();
        wifi_map.insert(
            "ea:08:a1:c2:45:36".to_string(),
            WifiClientInfo {
                ifname: "zte-mld0".to_string(),
                is_wireless: true,
                associated: true,
                mld_sta: true,
                ..Default::default()
            },
        );
        wifi_map.insert(
            "a2:a7:08:a3:e0:29".to_string(),
            WifiClientInfo {
                ifname: "zte-mld0".to_string(),
                is_wireless: true,
                associated: false,
                ..Default::default()
            },
        );

        // Even with a 12-hour stuck REACHABLE ARP for iPhone + STALE ARP for WiredNAS!
        let neighbors = vec![
            LiveNeighbor {
                ip: "192.168.10.149".to_string(),
                device: "br-lan".to_string(),
                mac: "a2:a7:08:a3:e0:29".to_string(),
                state: "REACHABLE".to_string(),
                family: "ipv4",
            },
            LiveNeighbor {
                ip: "192.168.10.20".to_string(),
                device: "br-lan".to_string(),
                mac: "00:e0:4c:00:00:11".to_string(),
                state: "STALE".to_string(),
                family: "ipv4",
            },
        ];

        let snap = collect_home_clients_with_inputs(Some(&dir), wifi_map, BTreeMap::new(), neighbors);
        assert_eq!(snap.online, 2, "only Mac (Wi-Fi) and WiredNAS (lan2 FDB) should be online");
        assert_eq!(snap.wireless, 1);
        assert_eq!(snap.wired, 1);
        assert!(!snap.list.iter().any(|c| c.mac == "a2:a7:08:a3:e0:29"), "departed iPhone must not appear online");
        assert!(!snap.list.iter().any(|c| c.mac == "00:e0:4c:00:00:12"), "unplugged lan1 PC must not appear online");
        let nas = snap.list.iter().find(|c| c.mac == "00:e0:4c:00:00:11").unwrap();
        assert_eq!(nas.interface, "lan2");
        assert_eq!(nas.port_label, "LAN2");
        assert!(!nas.is_wifi);

        let _ = fs::remove_dir_all(&dir);
    }
}
