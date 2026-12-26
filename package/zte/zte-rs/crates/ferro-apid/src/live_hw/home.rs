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
    zte_pon_shm, ZTE_PON_SHM_MAX_PORTS, ZTE_ZX201_LAN1_INDEX, ZTE_ZX201_PHY_VALID,
    ZTE_ZX201_READY_VALID, ZTE_ZX201_SPI_LINKS,
};

use crate::snapshot::resolve_in_sysroot;

use super::cache::{
    cached_probe, extract_json_value_raw, is_valid_json_obj, parse_after_token_u64,
    read_i32_file, read_line_trimmed, read_u64_file, CACHE_PON_HOME, TTL_PON_HOME_MS,
};
use super::client_access::{
    count_access, is_lan_neighbor_dev, is_local_wifi_dev, AccessKind, ClientAccess,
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
    super::MemoryLayout::detect(None, mtot as u64).write_json(&mut w);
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

    // 7. NPU + Flowtable Offload Summary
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
    let ct_total_fallback = if ct_parsed.is_none() {
        read_conntrack_total(None, None)
    } else {
        None
    };
    let ft_summary = read_flowtable_summary_with_fallback(
        None,
        ct_parsed.map(|(_, hw, sw, _)| (hw, sw)),
    );
    let offload_info = read_offload_summary_info(None);
    let npu_hw_flows = if ft_summary.present || ft_summary.flowtable_hw > 0 {
        ft_summary.flowtable_hw
    } else {
        ct_parsed.map_or(0, |(_, hw, _, _)| hw)
    };
    let npu_zcam_used_opt = snap
        .as_ref()
        .filter(|s| s.npu_zcam_used != u32::MAX)
        .map(|s| s.npu_zcam_used as u64)
        .or(offload_info.zcam_used);
    let npu_fullcone = snap
        .as_ref()
        .map(|s| s.npu_fullcone)
        .unwrap_or_else(|| read_uci_fullcone(None));

    w.key_obj("npu");
    w.kv_bool("offload_enabled", snap.is_some_and(|s| s.npu_flow_offload != 0));
    w.kv_bool(
        "hw_offload_enabled",
        snap.is_some_and(|s| s.npu_flow_offload_hw != 0),
    );
    w.kv_u64("fullcone", npu_fullcone as u64);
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
        match ct_total_fallback {
            Some(total) => w.kv_u64("conntrack_total", total),
            None => w.kv_null("conntrack_total"),
        }
        w.kv_null("conntrack_hw");
        w.kv_null("conntrack_sw");
        w.kv_null("conntrack_normal");
        w.kv_null("hw_flow_pct");
    }
    w.kv_u64("flowtable_total", ft_summary.flowtable_total);
    w.kv_u64("flowtable_hw", ft_summary.flowtable_hw);
    w.kv_u64("flowtable_sw", ft_summary.flowtable_sw);
    w.kv_u64("flowtable_hw_pct", ft_summary.flowtable_hw_pct as u64);
    w.kv_u64("hw_flows", npu_hw_flows);
    match npu_zcam_used_opt {
        Some(used) => w.kv_u64("zcam_used", used),
        None => w.kv_null("zcam_used"),
    }
    if let Some(cap) = offload_info.zcam_capacity {
        w.kv_u64("zcam_capacity", cap);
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

    // 8. Wi-Fi + Triple Hardware Engines (NPU / WOE / BTTL SEC) & FerroOS 6.0 Guard
    {
        let wifi_woe = read_wifi_woe_info(None);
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
        w.kv_bool("woe_enabled", wifi_woe.woe_enabled);
        w.kv_str("mode", &wifi_woe.mode);
        w.kv_u64("stas", wifi_woe.stas);
        w.kv_bool("ap5_up", (bands & 0x02) != 0);
        w.kv_bool("ap24_up", (bands & 0x01) != 0);
        w.end_obj();

        let engines = build_hardware_engines_telemetry(
            None,
            snap.as_ref(),
            ft_summary,
            offload_info,
            npu_hw_flows,
            npu_zcam_used_opt,
            npu_fullcone,
            &wifi_woe,
        );
        let ferro6 = collect_ferro6_guard(None);
        write_engines_json(&mut w, &engines);
        write_ferro6_json(&mut w, &ferro6);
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
            w.kv_str("interface", &c.interface);
            c.access.write_json(&mut w, c.online, c.via_mesh);
            w.kv_bool("via_mesh", c.via_mesh);
            w.kv_str("mesh_node", &c.mesh_node);
            w.kv_str("ap_mac", &c.ap_mac);
            w.kv_str("parent_mac", &c.parent_mac);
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
    cached_probe(&CACHE_PON_HOME, TTL_PON_HOME_MS, || {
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
    access: ClientAccess,
    via_mesh: bool,
    mesh_node: String,
    ap_mac: String,
    parent_mac: String,
    vendor: String,
    device_model: String,
    device_category: String,
    name_source: String,
    randomized_mac: bool,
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
    wifi_map: &BTreeMap<String, WifiClientInfo>,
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
            if !is_lan_neighbor_dev(iface) {
                continue;
            }
            let mac = format_mac_str(&mac_bytes);
            let flags = u32::from_str_radix(toks[2].trim_start_matches("0x"), 16).unwrap_or(0);
            let arp_complete = (flags & 0x2) != 0;
            let reachable = arp_complete && !stale_nb_ips.contains(toks[0]);
            if !arp_complete && !by_mac.contains_key(&mac) {
                continue;
            }
            let entry = by_mac.entry(mac.clone()).or_insert_with(|| HomeClientEntry {
                mac,
                ip: toks[0].to_string(),
                ..Default::default()
            });
            if entry.ip.is_empty() {
                entry.ip = toks[0].to_string();
            }
            if reachable || (arp_complete && entry.access.kind == AccessKind::Unknown) {
                entry.access = ClientAccess::from_interface(iface);
                entry.interface = iface.to_string();
                entry.online |= reachable;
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
        let norm_mac = parse_mac_str(mac)
            .map(|mb| format_mac_str(&mb))
            .unwrap_or_else(|| mac.clone());
        if !winfo.is_wireless {
            continue;
        }
        if !winfo.associated {
            if let Some(e) = by_mac.get_mut(&norm_mac) {
                if e.online && e.access.kind == AccessKind::Unknown {
                    e.access = ClientAccess::station(winfo);
                    e.interface.clone_from(&winfo.ifname);
                }
            }
            continue;
        }
        let e = by_mac.entry(norm_mac.clone()).or_insert_with(|| HomeClientEntry {
            mac: norm_mac.clone(),
            ..Default::default()
        });
        local_wifi_macs.insert(norm_mac);
        e.access = ClientAccess::station(winfo);
        e.interface.clone_from(&winfo.ifname);
        e.online = true;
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
        let e = by_mac.entry(norm_mac.clone()).or_insert_with(|| HomeClientEntry {
            mac: norm_mac.clone(),
            ip: rinfo.ip.clone(),
            hostname: rinfo.hostname.clone(),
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
            let (mesh_if, access) = ClientAccess::mesh(&rinfo);
            e.access = access;
            e.interface = mesh_if.to_string();
            e.via_mesh = true;
            e.mesh_node = node_ref;
            e.parent_mac = rinfo.node_al_mac.clone();
            e.ap_mac = rinfo.bssid.clone();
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
            // A lease may already exist; only fill missing link evidence.
            if valid_state && e.access.kind == AccessKind::Unknown && is_lan_neighbor_dev(&nb.device) {
                let access = ClientAccess::from_interface(&nb.device);
                if access.kind != AccessKind::Unknown {
                    e.interface = nb.device;
                    e.access = access;
                }
            }
        } else if valid_state && usable_ip && is_lan_neighbor_dev(&nb.device) {
            by_mac.insert(
                norm.clone(),
                HomeClientEntry {
                    mac: norm,
                    ip: nb.ip,
                    access: ClientAccess::from_interface(&nb.device),
                    interface: nb.device,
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
                e.access = ClientAccess::from_interface(port_if);
                e.online = true;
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
        e.access.resolve(sysroot, mac, e.online, &mut e.interface);
        if let Some(nick) = client_meta.notes.get(mac).filter(|n| !n.trim().is_empty()) {
            e.hostname = nick.clone();
            e.name_source = "custom".to_string();
        }
    }

    let total_records = by_mac.len() as u64;
    let counts = count_access(by_mac.values().map(|c| (c.online, c.access.kind)));
    let list = by_mac
        .into_values()
        .filter(|c| c.online)
        .take(64)
        .collect();

    HomeClientsSnapshot {
        total: counts.online,
        online: counts.online,
        offline: total_records - counts.online,
        total_records,
        wired: counts.wired,
        wireless: counts.wireless,
        wired_total: counts.wired_total,
        wireless_total: counts.wireless_total,
        list,
    }
}

fn collect_home_clients_live() -> HomeClientsSnapshot {
    let wifi_map = fetch_wifi_clients_map(None);
    let mesh_clients = crate::zmesh::fetch_mesh_remote_clients(None);
    let neighbors = fetch_ip_neighbors(None);
    collect_home_clients_with_inputs(None, &wifi_map, mesh_clients, neighbors)
}

const FERRO6_TX_DOMAINS: u32 = 8;
const DEFAULT_ZCAM_MAX: u64 = 5120;

/// O(1) netfilter flowtable offload summary parsed from `/proc/net/nf_flowtable_summary`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct FlowtableSummary {
    pub present: bool,
    pub warming: bool,
    pub flowtable_total: u64,
    pub flowtable_hw: u64,
    pub flowtable_sw: u64,
    pub flowtable_hw_pct: u8,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct OffloadSummaryInfo {
    present: bool,
    ready: Option<bool>,
    zcam_used: Option<u64>,
    zcam_capacity: Option<u64>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
struct WifiWoeInfo {
    woe_enabled: bool,
    mode: String,
    stas: u64,
    errors: u64,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct NpuEngineInfo {
    active: bool,
    hw_flows: u64,
    flowtable_hw: u64,
    flowtable_total: u64,
    flowtable_hw_pct: u8,
    zcam_used: u64,
    zcam_max: u64,
    fullcone: u8,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct WoeEngineInfo {
    active: bool,
    stas: u32,
    errors: u64,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct SecEngineInfo {
    present: bool,
    active: bool,
    hw_packets: u64,
    hw_errors: u64,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct HardwareEnginesInfo {
    npu: NpuEngineInfo,
    woe: WoeEngineInfo,
    sec: SecEngineInfo,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
struct Ferro6GuardInfo {
    version: String,
    schema_version: u32,
    tx_domains: u32,
    pure_rust_tx: bool,
}

fn read_line_trimmed_in(sysroot: Option<&Path>, rel: &str) -> Option<String> {
    let path = resolve_in_sysroot(sysroot, rel);
    let raw = fs::read_to_string(path).ok()?;
    let line = raw.lines().find(|l| !l.trim().is_empty())?.trim();
    Some(line.to_string())
}

/// Exact integer-rounded flowtable hardware offload percentage (`0..=100`).
pub fn compute_flowtable_hw_pct(hw: u64, total: u64) -> u8 {
    if total == 0 {
        return 0;
    }
    let clamped = hw.min(total) as u128;
    let den = total as u128;
    let pct = (clamped.saturating_mul(100).saturating_add(den / 2)) / den;
    pct.min(100) as u8
}

/// Parse `/proc/net/nf_flowtable_summary` (e.g. `version=1 ... status=ok connections=24 hw=24 sw=0`).
pub fn parse_nf_flowtable_summary(text: &str) -> Option<FlowtableSummary> {
    let mut connections: Option<u64> = None;
    let mut hw: Option<u64> = None;
    let mut sw: Option<u64> = None;
    let mut warming = false;

    for tok in text.split_ascii_whitespace() {
        if let Some((k, v)) = tok.split_once('=') {
            match k {
                "connections" => connections = v.parse::<u64>().ok(),
                "hw" => hw = v.parse::<u64>().ok(),
                "sw" => sw = v.parse::<u64>().ok(),
                "status" => warming = v == "warming",
                _ => {}
            }
        }
    }

    if hw.is_none() && sw.is_none() && connections.is_none() {
        return None;
    }

    let flowtable_hw = hw.unwrap_or(0);
    let flowtable_sw = match sw {
        Some(v) => v,
        None => connections.unwrap_or(0).saturating_sub(flowtable_hw),
    };
    let flowtable_total = flowtable_hw.saturating_add(flowtable_sw);
    let flowtable_hw_pct = compute_flowtable_hw_pct(flowtable_hw, flowtable_total);

    Some(FlowtableSummary {
        present: true,
        warming,
        flowtable_total,
        flowtable_hw,
        flowtable_sw,
        flowtable_hw_pct,
    })
}

/// Read O(1) `/proc/net/nf_flowtable_summary`, falling back to `(ct_hw, ct_sw)` when absent or warming at 0.
pub fn read_flowtable_summary_with_fallback(
    sysroot: Option<&Path>,
    ct_fallback: Option<(u64, u64)>,
) -> FlowtableSummary {
    let summary_path = resolve_in_sysroot(sysroot, "/proc/net/nf_flowtable_summary");
    if let Ok(raw) = fs::read_to_string(&summary_path) {
        if let Some(ft) = parse_nf_flowtable_summary(&raw) {
            if !(ft.warming && ft.flowtable_total == 0) {
                return ft;
            }
            if let Some((hw, sw)) = ct_fallback {
                let total = hw.saturating_add(sw);
                if total > 0 {
                    return FlowtableSummary {
                        present: true,
                        warming: false,
                        flowtable_total: total,
                        flowtable_hw: hw,
                        flowtable_sw: sw,
                        flowtable_hw_pct: compute_flowtable_hw_pct(hw, total),
                    };
                }
            }
            return ft;
        }
    }

    if let Some((hw, sw)) = ct_fallback {
        let total = hw.saturating_add(sw);
        return FlowtableSummary {
            present: false,
            warming: false,
            flowtable_total: total,
            flowtable_hw: hw,
            flowtable_sw: sw,
            flowtable_hw_pct: compute_flowtable_hw_pct(hw, total),
        };
    }

    FlowtableSummary::default()
}

/// Read O(1) `/proc/sys/net/netfilter/nf_conntrack_count`, falling back to `fallback` if unavailable.
pub fn read_conntrack_total(sysroot: Option<&Path>, fallback: Option<u64>) -> Option<u64> {
    read_line_trimmed_in(sysroot, "/proc/sys/net/netfilter/nf_conntrack_count")
        .and_then(|s| s.parse::<u64>().ok())
        .or(fallback)
}

fn read_offload_summary_info(sysroot: Option<&Path>) -> OffloadSummaryInfo {
    let line = read_line_trimmed_in(
        sysroot,
        "/sys/devices/platform/soc/19000000.ethernet/offload_summary",
    )
    .or_else(|| {
        read_line_trimmed_in(
            sysroot,
            "/sys/devices/platform/19000000.ethernet/offload_summary",
        )
    });
    let Some(line) = line else {
        return OffloadSummaryInfo::default();
    };
    let ready = parse_after_token_u64(&line, "ready=").map(|v| v != 0);
    let zcam_used = parse_after_token_u64(&line, "zcam_used=");
    let zcam_capacity = parse_after_token_u64(&line, "zcam_capacity=").filter(|&v| v > 0);
    OffloadSummaryInfo {
        present: true,
        ready,
        zcam_used,
        zcam_capacity,
    }
}

fn read_uci_fullcone(sysroot: Option<&Path>) -> u8 {
    let secs = crate::infra::uci::parse_uci_file(&resolve_in_sysroot(
        sysroot,
        "/etc/config/firewall",
    ));
    secs.iter()
        .find(|s| s.stype == "defaults")
        .and_then(|s| s.opt("fullcone"))
        .and_then(|v| v.parse::<u8>().ok())
        .filter(|&v| v <= 2)
        .unwrap_or(0)
}

fn parse_wifi_debug_errors(text: &str) -> u64 {
    let mut errors = 0u64;
    for line in text.lines() {
        for tok in line.split_ascii_whitespace() {
            if let Some(v) = tok.strip_prefix("ps_errors=") {
                let digits = v.split(|c: char| !c.is_ascii_digit()).next().unwrap_or("");
                if let Ok(n) = digits.parse::<u64>() {
                    errors = errors.saturating_add(n);
                }
            }
        }
    }
    errors
}

fn parse_woe_ps_errors(text: &str) -> u64 {
    let Some(first) = text.lines().next() else {
        return 0;
    };
    let mut errors = 0u64;
    for tok in first.split_ascii_whitespace() {
        if let Some((k, v)) = tok.split_once('=') {
            if matches!(k, "bad" | "rx_short" | "linear_err" | "fw_bad") {
                errors = errors.saturating_add(v.parse::<u64>().unwrap_or(0));
            }
        }
    }
    errors
}

fn read_woe_ps_text(sysroot: Option<&Path>) -> Option<String> {
    let direct = resolve_in_sysroot(sysroot, "/sys/kernel/debug/ieee80211/phy0/mt76/woe_ps");
    if let Ok(text) = fs::read_to_string(&direct) {
        return Some(text);
    }
    let ieee_dir = resolve_in_sysroot(sysroot, "/sys/kernel/debug/ieee80211");
    let rd = fs::read_dir(&ieee_dir).ok()?;
    for ent in rd.flatten().take(4) {
        let name = ent.file_name();
        if !name.to_string_lossy().starts_with("phy") {
            continue;
        }
        if let Ok(text) = fs::read_to_string(ent.path().join("mt76/woe_ps")) {
            return Some(text);
        }
    }
    None
}

fn read_wifi_woe_info(sysroot: Option<&Path>) -> WifiWoeInfo {
    let wifi_path = resolve_in_sysroot(sysroot, "/sys/kernel/debug/zx279133_wifi");
    let (woe_enabled, mode, stas, wifi_ps_errors) = match fs::read_to_string(&wifi_path) {
        Ok(text) => {
            let (en, mode, stas) = text
                .lines()
                .find(|l| !l.trim().is_empty())
                .map(|l| parse_wifi_debug_line(l.trim()))
                .unwrap_or((false, String::new(), 0));
            let errs = parse_wifi_debug_errors(&text);
            (en, mode, stas, errs)
        }
        Err(_) => (false, String::new(), 0, 0),
    };
    let woe_ps_errors = read_woe_ps_text(sysroot)
        .as_deref()
        .map(parse_woe_ps_errors)
        .unwrap_or(0);
    WifiWoeInfo {
        woe_enabled,
        mode,
        stas,
        errors: wifi_ps_errors.saturating_add(woe_ps_errors),
    }
}

fn parse_sec_stats_text(text: &str) -> (bool, u64, u64) {
    let ipsec = ferro_ipsec::status::parse_zx279133_ipsec_stats(text);
    let mut hw_packets = ipsec.hw_packets;
    let mut hw_errors = ipsec.hw_errors;
    let mut in_alg_table = false;

    for raw in text.lines() {
        let line = raw.trim();
        if line.is_empty() {
            in_alg_table = false;
            continue;
        }
        if line.starts_with("Algorithm") && line.contains("Completed") {
            in_alg_table = true;
            continue;
        }
        if let Some(rest) = line.strip_prefix("cdev_crypto") {
            in_alg_table = false;
            if let Some((_, val)) = rest.split_once(':') {
                hw_packets =
                    hw_packets.saturating_add(parse_after_token_u64(val, "ops=").unwrap_or(0));
                hw_errors =
                    hw_errors.saturating_add(parse_after_token_u64(val, "err=").unwrap_or(0));
            }
            continue;
        }
        if in_alg_table {
            if line.contains(':') {
                in_alg_table = false;
                continue;
            }
            let parts: Vec<&str> = line.split_ascii_whitespace().collect();
            if parts.len() >= 6 && parts[0] != "rfc4106(gcm(aes))" {
                if let (Ok(_enq), Ok(cmp), Ok(_bytes), Ok(err), Ok(_fbk)) = (
                    parts[1].parse::<u64>(),
                    parts[2].parse::<u64>(),
                    parts[3].parse::<u64>(),
                    parts[4].parse::<u64>(),
                    parts[5].parse::<u64>(),
                ) {
                    hw_packets = hw_packets.saturating_add(cmp);
                    hw_errors = hw_errors.saturating_add(err);
                }
            }
        }
    }

    (ipsec.hw_enabled, hw_packets, hw_errors)
}

fn xfrm_tunnel_is_up(sysroot: Option<&Path>) -> bool {
    let xfrm_dir = resolve_in_sysroot(sysroot, "/sys/class/net/xfrm0");
    if !xfrm_dir.exists() {
        return false;
    }
    if let Some(op) = read_line_trimmed_in(sysroot, "/sys/class/net/xfrm0/operstate") {
        let lo = op.to_ascii_lowercase();
        if matches!(lo.as_str(), "up" | "unknown") {
            return true;
        }
        if matches!(lo.as_str(), "down" | "lowerlayerdown" | "notpresent") {
            return false;
        }
    }
    if let Some(fl_s) = read_line_trimmed_in(sysroot, "/sys/class/net/xfrm0/flags") {
        let fl = u64::from_str_radix(fl_s.trim_start_matches("0x"), 16).unwrap_or(0);
        return (fl & 0x1) != 0;
    }
    resolve_in_sysroot(sysroot, "/etc/ipsec-gw/enabled").exists()
}

fn read_sec_engine_info(sysroot: Option<&Path>) -> SecEngineInfo {
    let dev_present = resolve_in_sysroot(sysroot, "/dev/zx279133-sec").exists();
    let stats_text = fs::read_to_string(resolve_in_sysroot(
        sysroot,
        "/sys/kernel/debug/zx279133-ipsec/stats",
    ))
    .ok();
    let present = dev_present || stats_text.is_some();
    if !present {
        return SecEngineInfo::default();
    }
    let (hw_enabled, hw_packets, hw_errors) = stats_text
        .as_deref()
        .map(parse_sec_stats_text)
        .unwrap_or((false, 0, 0));
    let active = hw_packets > 0 || (hw_enabled && xfrm_tunnel_is_up(sysroot));
    SecEngineInfo {
        present,
        active,
        hw_packets,
        hw_errors,
    }
}

#[allow(clippy::too_many_arguments)]
fn build_hardware_engines_telemetry(
    sysroot: Option<&Path>,
    snap: Option<&zte_pon_shm>,
    ft_summary: FlowtableSummary,
    offload_info: OffloadSummaryInfo,
    hw_flows: u64,
    zcam_used_opt: Option<u64>,
    fullcone: u8,
    wifi_woe: &WifiWoeInfo,
) -> HardwareEnginesInfo {
    let npu_active = ft_summary.flowtable_hw > 0
        || match snap {
            Some(s) => s.npu_flow_offload_hw != 0 && offload_info.ready != Some(false),
            None => offload_info.ready == Some(true),
        };
    let zcam_used = zcam_used_opt.unwrap_or(0);
    let zcam_max = offload_info.zcam_capacity.unwrap_or_else(|| {
        if offload_info.present || zcam_used_opt.is_some() {
            DEFAULT_ZCAM_MAX
        } else {
            0
        }
    });
    HardwareEnginesInfo {
        npu: NpuEngineInfo {
            active: npu_active,
            hw_flows,
            flowtable_hw: ft_summary.flowtable_hw,
            flowtable_total: ft_summary.flowtable_total,
            flowtable_hw_pct: ft_summary.flowtable_hw_pct,
            zcam_used,
            zcam_max,
            fullcone,
        },
        woe: WoeEngineInfo {
            active: wifi_woe.woe_enabled,
            stas: wifi_woe.stas.min(u32::MAX as u64) as u32,
            errors: wifi_woe.errors,
        },
        sec: read_sec_engine_info(sysroot),
    }
}

fn collect_ferro6_guard(sysroot: Option<&Path>) -> Ferro6GuardInfo {
    let version = read_line_trimmed_in(sysroot, "/etc/zwrt_version")
        .or_else(|| read_line_trimmed_in(sysroot, "/rom/etc/zwrt_version"))
        .unwrap_or_default();
    let secs = crate::infra::uci::parse_uci_file(&resolve_in_sysroot(
        sysroot,
        "/etc/config/ferroos",
    ));
    let schema_version = secs
        .iter()
        .find(|s| s.name == "migration" || s.stype == "migration")
        .and_then(|s| s.opt("schema_version"))
        .and_then(|v| v.parse::<u32>().ok())
        .unwrap_or(0);
    Ferro6GuardInfo {
        version,
        schema_version,
        tx_domains: FERRO6_TX_DOMAINS,
        pure_rust_tx: true,
    }
}

fn write_engines_json(w: &mut JsonWriter, engines: &HardwareEnginesInfo) {
    w.key_obj("engines");

    w.key_obj("npu");
    w.kv_bool("active", engines.npu.active);
    w.kv_u64("hw_flows", engines.npu.hw_flows);
    w.kv_u64("flowtable_hw", engines.npu.flowtable_hw);
    w.kv_u64("flowtable_total", engines.npu.flowtable_total);
    w.kv_u64("flowtable_hw_pct", engines.npu.flowtable_hw_pct as u64);
    w.kv_u64("zcam_used", engines.npu.zcam_used);
    w.kv_u64("zcam_max", engines.npu.zcam_max);
    w.kv_u64("fullcone", engines.npu.fullcone as u64);
    w.end_obj();

    w.key_obj("woe");
    w.kv_bool("active", engines.woe.active);
    w.kv_u64("stas", engines.woe.stas as u64);
    w.kv_u64("errors", engines.woe.errors);
    w.end_obj();

    w.key_obj("sec");
    w.kv_bool("present", engines.sec.present);
    w.kv_bool("active", engines.sec.active);
    w.kv_u64("hw_packets", engines.sec.hw_packets);
    w.kv_u64("hw_errors", engines.sec.hw_errors);
    w.end_obj();

    w.end_obj();
}

fn write_ferro6_json(w: &mut JsonWriter, ferro6: &Ferro6GuardInfo) {
    w.key_obj("ferro6");
    w.kv_str("version", &ferro6.version);
    w.kv_u64("schema_version", ferro6.schema_version as u64);
    w.kv_u64("tx_domains", ferro6.tx_domains as u64);
    w.kv_bool("pure_rust_tx", ferro6.pure_rust_tx);
    w.end_obj();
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

        // Offline DHCP lease + online bridge ARP + local Wi-Fi STA missing ARP + WAN ARP (ignored)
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
                bands: vec!["2.4G"],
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

        // IPv6-only REACHABLE LAN client behind a bridge (online) + STALE IPv6 client (offline)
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

        let snap = collect_home_clients_with_inputs(Some(&dir), &wifi_map, mesh_clients, neighbors);
        // Online = 6: LivingTV (bridge ARP), ESP_NoArp (local wifi), c6:51:5c (mesh-2g),
        //             0e:e2:ac (mesh-wifi), 6c:b1:58 (mesh-eth), 08:62:66 (IPv6 bridge)
        // Offline = 2: homeassistant (DHCP lease), e0:b6:68 (STALE IPv6)
        assert_eq!(snap.online, 6);
        assert_eq!(snap.total, 6);
        assert_eq!(snap.offline, 2);
        assert_eq!(snap.total_records, 8);
        assert_eq!(snap.wireless, 3);
        assert_eq!(snap.wired, 1);
        assert_eq!(snap.wireless_total, 3);
        assert_eq!(snap.wired_total, 1);
        assert_eq!(snap.list.len(), 6);
        assert!(!snap.list.iter().any(|c| c.mac == "aa:bb:cc:00:00:99"));
        assert!(!snap.list.iter().any(|c| c.mac == "aa:bb:cc:00:00:98"));

        let c_mesh2 = snap.list.iter().find(|c| c.mac == "c6:51:5c:00:00:04").unwrap();
        assert_eq!(c_mesh2.interface, "mesh-2g");
        assert_eq!(c_mesh2.access.band, "2.4G");
        assert_eq!(c_mesh2.access.connection(c_mesh2.online, c_mesh2.via_mesh), "mesh_2g");
        assert!(c_mesh2.via_mesh);
        assert_eq!(c_mesh2.mesh_node, "e0:b6:68:00:00:aa");

        let c_mesh_unk = snap.list.iter().find(|c| c.mac == "0e:e2:ac:00:00:05").unwrap();
        assert_eq!(c_mesh_unk.interface, "mesh-wifi");
        assert_eq!(c_mesh_unk.access.band, "");
        assert_eq!(c_mesh_unk.access.connection(c_mesh_unk.online, c_mesh_unk.via_mesh), "mesh_wifi");
        assert_eq!(c_mesh_unk.access.kind, AccessKind::Wifi);

        let c_mesh_eth = snap.list.iter().find(|c| c.mac == "6c:b1:58:00:00:06").unwrap();
        assert_eq!(c_mesh_eth.interface, "mesh-eth");
        assert_eq!(c_mesh_eth.access.connection(c_mesh_eth.online, c_mesh_eth.via_mesh), "mesh_eth");
        assert_eq!(c_mesh_eth.access.kind, AccessKind::Wired);
        assert!(c_mesh_eth.via_mesh);
        assert_eq!(c_mesh_eth.access.port_label, "LAN2");

        let c_local_wifi = snap.list.iter().find(|c| c.mac == "44:23:7c:00:00:03").unwrap();
        assert_eq!(c_local_wifi.interface, "phy0.0-ap0");
        assert_eq!(c_local_wifi.access.band, "2.4G");
        assert_eq!(c_local_wifi.access.connection(c_local_wifi.online, c_local_wifi.via_mesh), "wifi_2g");
        assert!(!c_local_wifi.via_mesh);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn online_mlo_then_offline_keeps_history_across_home_and_client_list_only_for_same_root() {
        use crate::snapshot::BoardCapabilities;
        use zte_sqm_ctl::hw_slots::HwRateSlotManager;

        let dir = std::env::temp_dir().join(format!("ferro_access_mlo_{}", std::process::id()));
        let other = dir.join("other");
        let lease = "1798059986 02:aa:bb:cc:dd:ee 192.168.5.18 Xiaomi-Pad-7-Ultra *\n";
        for root in [&dir, &other] {
            fs::create_dir_all(root.join("tmp")).unwrap();
            fs::write(root.join("tmp/dhcp.leases"), lease).unwrap();
        }
        let wifi = WifiClientInfo {
            is_wireless: true,
            associated: true,
            ifname: "zte-mld0".into(),
            mld_sta: true,
            bands: vec!["2.4G", "5G"],
            wifi_standard: "Wi-Fi 7 MLO".into(),
            signal_dbm: Some(-43),
            rx_rate_mbps: Some(1201.0),
            ..Default::default()
        };
        let snap = collect_home_clients_with_inputs(
            Some(&dir),
            &BTreeMap::from([("02:AA:BB:CC:DD:EE".into(), wifi)]),
            BTreeMap::new(),
            vec![],
        );
        assert_eq!((snap.online, snap.wireless, snap.wired), (1, 1, 0));
        assert_eq!(snap.list[0].access.connection(true, false), "wifi_mlo");
        assert_eq!(snap.list[0].access.mld_bands, "2.4G+5G");

        let hw = Mutex::new(HwRateSlotManager::new());
        let board = BoardCapabilities::g100s_17n3();
        let list = |root: &Path| {
            crate::domains_net::build_clients_list_json(Some(root), &root.join("tx"), &hw, &board)
        };
        let offline = list(&dir);
        for field in [
            r#""online":false"#,
            r#""connection":"offline""#,
            r#""access_type":"wifi""#,
            r#""kind":"wireless""#,
            r#""band":"MLO""#,
            r#""mld_sta":true"#,
            r#""mld_bands":"""#,
            r#""wifi_standard":"Wi-Fi 7 MLO""#,
            r#""signal_dbm":null"#,
            r#""rx_rate_mbps":null"#,
            r#""tx_rate_mbps":null"#,
            r#""wireless_total":1"#,
            r#""wired_total":0"#,
        ] {
            assert!(offline.contains(field), "missing {field}: {offline}");
        }
        assert!(list(&other).contains(r#""access_type":"unknown""#));
        let snap =
            collect_home_clients_with_inputs(Some(&dir), &BTreeMap::new(), BTreeMap::new(), vec![]);
        assert_eq!((snap.online, snap.offline, snap.total_records), (0, 1, 1));
        assert_eq!((snap.wireless_total, snap.wired_total), (1, 0));
        assert!(snap.list.is_empty());
        let _ = fs::remove_dir_all(dir);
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

        let snap = collect_home_clients_with_inputs(Some(&dir), &wifi_map, BTreeMap::new(), neighbors);
        assert_eq!(snap.online, 2, "only Mac (Wi-Fi) and WiredNAS (lan2 FDB) should be online");
        assert_eq!(snap.wireless, 1);
        assert_eq!(snap.wired, 1);
        assert_eq!((snap.wireless_total, snap.wired_total), (1, 1));
        assert!(!snap.list.iter().any(|c| c.mac == "a2:a7:08:a3:e0:29"), "departed iPhone must not appear online");
        assert!(!snap.list.iter().any(|c| c.mac == "00:e0:4c:00:00:12"), "unplugged lan1 PC must not appear online");
        let nas = snap.list.iter().find(|c| c.mac == "00:e0:4c:00:00:11").unwrap();
        assert_eq!(nas.interface, "lan2");
        assert_eq!(nas.access.port_label, "LAN2");
        assert_eq!(nas.access.kind, AccessKind::Wired);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn flowtable_summary_computes_accurate_hw_pct_independently_of_conntrack_total() {
        let dir = std::env::temp_dir().join(format!(
            "ferro_home_flowtable_pct_{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(dir.join("proc/net")).unwrap();
        fs::create_dir_all(dir.join("proc/sys/net/netfilter")).unwrap();

        // Real G100S-17N3 scenario: 24/24 forwarded flows hardware-offloaded (100%),
        // while total conntrack has 104 entries (including router-local DNS/WebUI/SSH/IKE).
        fs::write(
            dir.join("proc/net/nf_flowtable_summary"),
            "version=1 source=flowtable sample=88 interval_ms=3000 status=ok connections=24 hw=24 sw=0\n",
        )
        .unwrap();
        fs::write(dir.join("proc/sys/net/netfilter/nf_conntrack_count"), "104\n").unwrap();

        let ft = read_flowtable_summary_with_fallback(Some(&dir), Some((24, 0)));
        assert!(ft.present);
        assert_eq!(ft.flowtable_total, 24);
        assert_eq!(ft.flowtable_hw, 24);
        assert_eq!(ft.flowtable_sw, 0);
        assert_eq!(ft.flowtable_hw_pct, 100);
        assert_eq!(read_conntrack_total(Some(&dir), None), Some(104));

        // Rounding and empty edge cases
        assert_eq!(compute_flowtable_hw_pct(0, 0), 0);
        assert_eq!(compute_flowtable_hw_pct(0, 10), 0);
        assert_eq!(compute_flowtable_hw_pct(1, 3), 33);
        assert_eq!(compute_flowtable_hw_pct(2, 3), 67);
        assert_eq!(compute_flowtable_hw_pct(24, 24), 100);

        // Warming flowtable with 0 entries falls back cleanly to conntrack offload counts
        fs::write(
            dir.join("proc/net/nf_flowtable_summary"),
            "version=1 source=flowtable sample=0 interval_ms=3000 status=warming connections=0 hw=0 sw=0\n",
        )
        .unwrap();
        let ft_warm = read_flowtable_summary_with_fallback(Some(&dir), Some((18, 2)));
        assert_eq!(ft_warm.flowtable_total, 20);
        assert_eq!(ft_warm.flowtable_hw, 18);
        assert_eq!(ft_warm.flowtable_sw, 2);
        assert_eq!(ft_warm.flowtable_hw_pct, 90);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn triple_hardware_engines_and_ferro6_serialize_live_sysroot_telemetry() {
        let dir = std::env::temp_dir().join(format!(
            "ferro_home_engines_v6_{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(dir.join("proc/net")).unwrap();
        fs::create_dir_all(dir.join("proc/sys/net/netfilter")).unwrap();
        fs::create_dir_all(dir.join("sys/devices/platform/soc/19000000.ethernet")).unwrap();
        fs::create_dir_all(dir.join("sys/kernel/debug/ieee80211/phy0/mt76")).unwrap();
        fs::create_dir_all(dir.join("sys/kernel/debug/zx279133-ipsec")).unwrap();
        fs::create_dir_all(dir.join("dev")).unwrap();
        fs::create_dir_all(dir.join("etc/config")).unwrap();

        fs::write(
            dir.join("proc/net/nf_flowtable_summary"),
            "version=1 source=flowtable sample=42 interval_ms=3000 status=ok connections=24 hw=24 sw=0\n",
        )
        .unwrap();
        fs::write(dir.join("proc/sys/net/netfilter/nf_conntrack_count"), "104\n").unwrap();
        fs::write(
            dir.join("sys/devices/platform/soc/19000000.ethernet/offload_summary"),
            "version=1 ready=1 generation=9 zcam_used=42 zcam_capacity=5120\n",
        )
        .unwrap();
        fs::write(
            dir.join("sys/kernel/debug/zx279133_wifi"),
            "soc=zx279133 mode=woe-hw-d16 woe_enabled=1 stas=7(zcam=7,mul=5)\n\
             mld_output=0 punt_tx=12 dropped=0 ps_errors=1\n",
        )
        .unwrap();
        // bad_hdr=2 is a sub-breakdown of bad=2 and must NOT be double-counted.
        fs::write(
            dir.join("sys/kernel/debug/ieee80211/phy0/mt76/woe_ps"),
            "uni0=12 uni1=3 uni2=0 legacy5=0 bad=2 frames=15 rx_short=1 linear_err=0 fw_exact=12 fw_bad=0 bad_hdr=2\n",
        )
        .unwrap();
        fs::write(dir.join("dev/zx279133-sec"), "").unwrap();
        fs::write(
            dir.join("sys/kernel/debug/zx279133-ipsec/stats"),
            "ZTE ZX279133/ZX279132 BTTL SEC Adaptive Multi-Queue + TRNG Accelerator\n\
               aes_gcm_hw     : ENABLED (128/192/256-bit + rfc4106 + kTLS SG ZC)\n\
             Algorithm                            Enqueued  Completed          Bytes   Errors Fallbacks\n\
             gcm(aes)                                1000       1000        1024000        0         0\n\
             rfc4106(gcm(aes))                       5000       5000        4096000        2         0\n\
             cdev_crypto    : ops=250 bytes=65536 err=1\n",
        )
        .unwrap();
        fs::write(dir.join("etc/zwrt_version"), "6.0.0\n").unwrap();
        fs::write(
            dir.join("etc/config/ferroos"),
            "config migration 'migration'\n\toption schema_version '14'\n\toption last_firmware '6.0.0'\n",
        )
        .unwrap();
        fs::write(
            dir.join("etc/config/firewall"),
            "config defaults\n\toption fullcone '2'\n",
        )
        .unwrap();

        let ft = read_flowtable_summary_with_fallback(Some(&dir), None);
        let offload = read_offload_summary_info(Some(&dir));
        let wifi_woe = read_wifi_woe_info(Some(&dir));
        let fullcone = read_uci_fullcone(Some(&dir));
        let engines = build_hardware_engines_telemetry(
            Some(&dir),
            None,
            ft,
            offload,
            ft.flowtable_hw,
            offload.zcam_used,
            fullcone,
            &wifi_woe,
        );
        let ferro6 = collect_ferro6_guard(Some(&dir));

        let mut w = JsonWriter::with_capacity(1024);
        w.begin_obj();
        write_engines_json(&mut w, &engines);
        write_ferro6_json(&mut w, &ferro6);
        w.end_obj();
        let json = w.into_string();

        assert!(
            json.contains(r#""engines":{"npu":{"active":true,"hw_flows":24,"flowtable_hw":24,"flowtable_total":24,"flowtable_hw_pct":100,"zcam_used":42,"zcam_max":5120,"fullcone":2}"#),
            "unexpected npu json: {json}"
        );
        assert!(
            json.contains(r#""woe":{"active":true,"stas":7,"errors":4}"#),
            "unexpected woe json: {json}"
        );
        assert!(
            json.contains(r#""sec":{"present":true,"active":true,"hw_packets":6250,"hw_errors":3}"#),
            "unexpected sec json: {json}"
        );
        assert!(
            json.contains(r#""ferro6":{"version":"6.0.0","schema_version":14,"tx_domains":8,"pure_rust_tx":true}"#),
            "unexpected ferro6 json: {json}"
        );

        // Idle SEC (0 packets, no xfrm0) stays present=true, active=false; active xfrm0 flips active=true.
        fs::write(
            dir.join("sys/kernel/debug/zx279133-ipsec/stats"),
            "  aes_gcm_hw     : ENABLED\nAlgorithm Enqueued Completed Bytes Errors Fallbacks\n",
        )
        .unwrap();
        let sec_idle = read_sec_engine_info(Some(&dir));
        assert!(sec_idle.present);
        assert!(!sec_idle.active);
        assert_eq!(sec_idle.hw_packets, 0);

        fs::create_dir_all(dir.join("sys/class/net/xfrm0")).unwrap();
        fs::write(dir.join("sys/class/net/xfrm0/operstate"), "unknown\n").unwrap();
        let sec_tunnel = read_sec_engine_info(Some(&dir));
        assert!(sec_tunnel.present);
        assert!(sec_tunnel.active);

        let _ = fs::remove_dir_all(&dir);
    }
}
