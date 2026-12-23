// SPDX-License-Identifier: GPL-2.0-only
//! Cross-domain `zte.pon home` snapshot aggregator and 1 Hz blackbox O(1) telemetry enricher.

use std::fs;
use std::path::Path;
use std::sync::{Mutex, OnceLock};

use zte_sys::json::JsonWriter;
use zte_sys::libc_ffi::{cstr_from_buf, monotonic_ms, monotonic_ns};
use zte_sys::uapi_shm::{
    ZTE_PON_SHM_MAX_PORTS, ZTE_ZX201_LAN1_INDEX, ZTE_ZX201_PHY_VALID, ZTE_ZX201_READY_VALID,
    ZTE_ZX201_SPI_LINKS,
};
use zwrt_netd::netlink::format_mac as format_mac_bytes;

use super::cache::{
    cached_string, extract_json_value_raw, is_valid_json_obj, parse_after_token_u64, parse_mac_hex,
    read_i32_file, read_line_trimmed, read_u64_file, CACHE_PON_HOME, TTL_PON_HOME_MS,
};
use super::network::{
    is_optical_bridge_active, latest_wan_rate_kbps, netdev_is_up, read_home_wan,
    read_sfp_combo_state,
};
use super::pon::{read_pon_shm_and_touch, read_pon_shm_readonly};
use super::system::{
    parse_zram_mm_stat, read_device_compat_and_model, read_memory_info, read_os_desc,
    read_overlay_kb, read_usb_mount, sample_cpu_pct,
};
use super::wireless::{collect_home_wifi_macs, netdev_is_wireless, wifi_ifname_bands};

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
}
