// SPDX-License-Identifier: GPL-2.0-only
//! Configuration and live hardware telemetry collection for the setup wizard audit.

use std::path::Path;

use crate::domains_net::{parse_uci_file, UciSection};
use crate::http::{extract_json_bool, extract_json_string, extract_json_u64};
use crate::snapshot::resolve_in_sysroot;

use super::model::{
    apply_wifi7_status_into_current, canonical_uci_ref, detect_radios, extract_bool_flex,
    extract_json_f64, extract_json_object_slice, normalize_o_state, opt_bool_strict,
    parse_offload_summary_ready, parse_uci_rate_mbps, read_cpufreq_sysfs, read_trimmed_file,
    select_primary_wifi_ap_refs, AuditCurrent,
};

// ============================================================================
// Audit Collection & Honest Scoring
// ============================================================================

/// Detect whether a transparent proxy core (`mihomo`, `sing-box`, `xray-core`) is active
/// via `/proc` running processes or enabled UCI configs so setup wizard protects custom DNS.
pub(super) fn has_active_proxy_core(sysroot: Option<&Path>) -> bool {
    let proc_dir = resolve_in_sysroot(sysroot, "/proc");
    if let Ok(entries) = std::fs::read_dir(&proc_dir) {
        for ent in entries.flatten() {
            let fname = ent.file_name();
            let Some(name_str) = fname.to_str() else {
                continue;
            };
            if name_str.is_empty() || !name_str.bytes().all(|b| b.is_ascii_digit()) {
                continue;
            }
            let p = ent.path();
            let comm = std::fs::read_to_string(p.join("comm")).unwrap_or_default();
            let c = comm.trim();
            if matches!(c, "mihomo" | "sing-box" | "xray" | "xray-core") {
                return true;
            }
        }
    }
    for (cfg, stype) in [
        ("/etc/config/mihomo", "mihomo"),
        ("/etc/config/sing-box", "sing-box"),
        ("/etc/config/xray", "xray"),
    ] {
        let secs = parse_uci_file(&resolve_in_sysroot(sysroot, cfg));
        if secs
            .iter()
            .any(|s| (s.stype == stype || s.stype == "main" || s.stype == "config") && s.opt_bool("enabled", false))
        {
            return true;
        }
    }
    false
}

pub(super) fn collect_audit_current(sysroot: Option<&Path>) -> AuditCurrent {
    let mut cur = AuditCurrent::default();

    // 1. Parse all relevant UCI files under sysroot (or live `/etc/config`)
    let net_uci = parse_uci_file(&resolve_in_sysroot(sysroot, "/etc/config/network"));
    let fw_uci = parse_uci_file(&resolve_in_sysroot(sysroot, "/etc/config/firewall"));
    let wifi_uci = parse_uci_file(&resolve_in_sysroot(sysroot, "/etc/config/wireless"));
    let mut sqm_uci = parse_uci_file(&resolve_in_sysroot(sysroot, "/etc/config/sqm-npu"));
    if sqm_uci.is_empty() {
        sqm_uci = parse_uci_file(&resolve_in_sysroot(sysroot, "/etc/config/zte_sqm"));
    }
    let dhcp_uci = parse_uci_file(&resolve_in_sysroot(sysroot, "/etc/config/dhcp"));
    let pon_uci = parse_uci_file(&resolve_in_sysroot(sysroot, "/etc/config/pon"));
    let cpufreq_uci = parse_uci_file(&resolve_in_sysroot(sysroot, "/etc/config/cpufreq"));
    if let Some(pon_sec) = pon_uci
        .iter()
        .find(|s| s.name == "main" || s.stype == "pon")
        .or_else(|| pon_uci.first())
    {
        if let Some(m) = pon_sec.opt("mode").filter(|m| !m.trim().is_empty()) {
            cur.pon_mode = m.trim().to_string();
        }
        if opt_bool_strict(pon_sec, "enabled") == Some(false) {
            cur.pon_disabled = true;
        }
    }
    let mut lowlat_uci = parse_uci_file(&resolve_in_sysroot(sysroot, "/etc/config/lowlat"));
    if lowlat_uci.is_empty() {
        lowlat_uci = parse_uci_file(&resolve_in_sysroot(sysroot, "/etc/config/zte_lowlat"));
    }
    cur.lowlat_stopped = resolve_in_sysroot(sysroot, "/tmp/g100s-lowlat.stopped").exists();

    // CPU frequency governor & ceiling (sysfs live -> fallback /etc/config/cpufreq)
    let cf_sec = cpufreq_uci
        .iter()
        .find(|s| s.stype == "cpufreq" || s.stype == "settings")
        .or_else(|| cpufreq_uci.first());
    cur.cpu_governor = read_cpufreq_sysfs(sysroot, "scaling_governor")
        .or_else(|| {
            cf_sec
                .and_then(|s| s.opt("governor"))
                .filter(|v| !v.trim().is_empty())
                .map(|v| v.trim().to_string())
        })
        .unwrap_or_default();
    cur.cpu_max_khz = read_cpufreq_sysfs(sysroot, "scaling_max_freq")
        .and_then(|v| v.parse::<u64>().ok())
        .or_else(|| {
            cf_sec
                .and_then(|s| s.opt("maxfreq"))
                .and_then(|v| v.trim().parse::<u64>().ok())
        });
    cur.cpu_cur_khz =
        read_cpufreq_sysfs(sysroot, "scaling_cur_freq").and_then(|v| v.parse::<u64>().ok());

    cur.has_network_uci = !net_uci.is_empty();
    cur.has_firewall_uci = !fw_uci.is_empty();
    cur.has_wireless_uci = !wifi_uci.is_empty();
    cur.has_sqm_uci = !sqm_uci.is_empty();
    cur.has_dhcp_uci = !dhcp_uci.is_empty();

    // 2. Network: WAN, WAN6, Globals (packet_steering)
    if let Some(wan) = net_uci
        .iter()
        .find(|s| s.stype == "interface" && s.name == "wan")
    {
        cur.wan_proto = wan.opt("proto").unwrap_or("").to_string();
        cur.wan_device = wan
            .opt("device")
            .or_else(|| wan.opt("ifname"))
            .unwrap_or("")
            .trim()
            .to_string();
        cur.wan_username = wan.opt("username").unwrap_or("").to_string();
        if cur.wan_proto == "static" {
            cur.wan_ipv4 = wan.opt("ipaddr").unwrap_or("").to_string();
        }
    }

    let wan6_configured = net_uci.iter().any(|s| {
        s.stype == "interface"
            && (s.name == "wan6" || s.opt("proto") == Some("dhcpv6"))
            && !s.opt_bool("disabled", false)
    });
    let lan_ip6 = net_uci
        .iter()
        .find(|s| s.stype == "interface" && s.name == "lan")
        .and_then(|s| s.opt("ip6assign"))
        .map(|v| !v.trim().is_empty() && v.trim() != "0")
        .unwrap_or(false);
    cur.ipv6_ready = wan6_configured && lan_ip6;

    if let Some(globals) = net_uci
        .iter()
        .find(|s| s.stype == "globals" || s.name == "globals")
    {
        cur.packet_steering = match globals.opt("packet_steering").map(|s| s.trim()) {
            Some("2") => 2,
            Some("1" | "true" | "yes" | "on") => 1,
            Some(v) => v.parse::<u64>().unwrap_or(0),
            None => 0,
        };
        cur.steering_flows = globals
            .opt("steering_flows")
            .and_then(|v| v.trim().parse::<u64>().ok())
            .unwrap_or(0);
    }

    // 3. Firewall defaults (flow_offloading, flow_offloading_hw, synflood_protect)
    if let Some(defs) = fw_uci.iter().find(|s| s.stype == "defaults") {
        cur.flow_offloading = opt_bool_strict(defs, "flow_offloading").unwrap_or(false);
        cur.flow_offloading_hw = opt_bool_strict(defs, "flow_offloading_hw").unwrap_or(false);
        cur.synflood_protect = opt_bool_strict(defs, "synflood_protect").unwrap_or(false);
    }

    // 3b. Optical bridge mode + NPU L2BR debugfs status (detects `pon_omci_unmapped` soft-bridge fallback)
    let wan_bridge_iface = net_uci.iter().find(|s| {
        s.stype == "interface" && s.name == "wan_bridge" && !s.opt_bool("disabled", false)
    });
    let wan_bridge_dev = net_uci.iter().find(|s| {
        s.stype == "device"
            && (s.name == "wan_bridge_dev" || s.opt("name") == Some("br-wan-bridge"))
    });
    let has_bare_pon_port = |s: &UciSection| -> bool {
        s.lists
            .get("ports")
            .map(|v| v.iter().any(|p| p.trim() == "pon"))
            .unwrap_or(false)
            || s.opt("ports")
                .map(|v| v.split_ascii_whitespace().any(|p| p == "pon"))
                .unwrap_or(false)
    };
    let any_bare_pon_bridge = net_uci.iter().any(|s| {
        s.stype == "device" && s.opt("type") == Some("bridge") && has_bare_pon_port(s)
    });
    cur.wan_mode_bridge = wan_bridge_iface.is_some()
        || wan_bridge_dev.is_some()
        || any_bare_pon_bridge;
    cur.bridge_upstream_bare_pon = any_bare_pon_bridge
        || wan_bridge_dev.map(has_bare_pon_port).unwrap_or(false);
    let l2br = crate::live_hw::read_l2br_debugfs_state(sysroot);
    if l2br.present {
        cur.l2br_pon_active = l2br.pon_active_count;
        cur.l2br_fdb_hw = l2br.fdb_hw;
        cur.l2br_pon_omci_unmapped = l2br.reject_pon_omci_unmapped;
    }

    // 4. Wireless (5G/2.4G radios, SSID, MLO)
    let (r5_opt, r2_opt) = detect_radios(&wifi_uci);
    if let Some(r5) = r5_opt {
        cur.wifi_5g_radio = r5.name.clone();
        cur.wifi_5g_htmode = r5.opt("htmode").unwrap_or("").to_string();
        cur.wifi_5g_channel = r5.opt("channel").unwrap_or("").to_string();
        cur.wifi_5g_configured_channel = cur.wifi_5g_channel.clone();
        cur.wifi_5g_disabled = r5.opt_bool("disabled", false);
        cur.wifi_country = r5.opt("country").unwrap_or("").to_ascii_uppercase();
    }
    if let Some(r2) = r2_opt {
        cur.wifi_2g_radio = r2.name.clone();
        cur.wifi_2g_channel = r2.opt("channel").unwrap_or("").to_string();
        cur.wifi_2g_disabled = r2.opt_bool("disabled", false);
        if cur.wifi_country.is_empty() {
            cur.wifi_country = r2.opt("country").unwrap_or("").to_ascii_uppercase();
        }
    }

    let wifi_ifaces: Vec<&UciSection> = wifi_uci
        .iter()
        .filter(|s| s.stype == "wifi-iface")
        .collect();
    let mut mlo_configured = false;
    let mut active_2g_aps = 0usize;
    let mut active_5g_aps = 0usize;
    let mut any_ft_80211r = false;
    for iface in &wifi_ifaces {
        if iface.opt_bool("disabled", false) {
            continue;
        }
        let has_mld = iface
            .opt("mld")
            .map(|v| !v.trim().is_empty())
            .unwrap_or(false);
        let has_mlo_flag = iface.opt_bool("mlo", false);
        let multi_dev = iface
            .lists
            .get("device")
            .map(|l| l.len() >= 2)
            .unwrap_or(false);
        if has_mld || has_mlo_flag || multi_dev {
            mlo_configured = true;
        }
        if iface.opt("mode").unwrap_or("ap") != "ap" {
            continue;
        }
        let dev = iface.opt("device").unwrap_or("");
        let on_disabled_radio = !dev.is_empty()
            && ((dev == cur.wifi_2g_radio && cur.wifi_2g_disabled)
                || (dev == cur.wifi_5g_radio && cur.wifi_5g_disabled));
        if on_disabled_radio {
            continue;
        }
        if !cur.wifi_2g_radio.is_empty() && dev == cur.wifi_2g_radio {
            active_2g_aps += 1;
        } else if !cur.wifi_5g_radio.is_empty() && dev == cur.wifi_5g_radio {
            active_5g_aps += 1;
        }
        if crate::domains_net::is_uci_11r_enabled(iface.opt("ieee80211r")) {
            any_ft_80211r = true;
        }
    }
    cur.wifi_mlo = mlo_configured;
    if !mlo_configured {
        if active_2g_aps > 1 {
            cur.wifi_mlo_supported = Some(false);
            cur.wifi_mlo_reason = "2.4 GHz 有多个运行热点，无法安全合并".to_string();
        } else if active_5g_aps > 1 {
            cur.wifi_mlo_supported = Some(false);
            cur.wifi_mlo_reason = "5 GHz 有多个运行热点，无法安全合并".to_string();
        } else if any_ft_80211r {
            cur.wifi_mlo_supported = Some(false);
            cur.wifi_mlo_reason = "原热点启用了 802.11r，当前 MLO 无法保留快速漫游".to_string();
        }
    }

    // Pick primary SSID using strict primary AP selection (prefer active MLO -> primary 5G -> primary 2.4G).
    // Distinguish "no candidate" from "ambiguity": never fall back silently on ambiguity!
    match select_primary_wifi_ap_refs(&wifi_uci, &cur.wifi_5g_radio, &cur.wifi_2g_radio) {
        Ok(primary_refs) => {
            cur.wifi_ssid = primary_refs
                .iter()
                .find_map(|(pref, _)| {
                    wifi_uci
                        .iter()
                        .enumerate()
                        .find(|(idx, _)| canonical_uci_ref(&wifi_uci, "wireless", *idx) == *pref)
                        .and_then(|(_, s)| s.opt("ssid").filter(|v| !v.is_empty()).map(|v| v.to_string()))
                })
                .or_else(|| {
                    wifi_ifaces
                        .iter()
                        .copied()
                        .find(|s| !s.opt_bool("disabled", false) && s.opt("ssid").map(|v| !v.is_empty()).unwrap_or(false))
                        .and_then(|s| s.opt("ssid").map(|v| v.to_string()))
                })
                .unwrap_or_default();
        }
        Err(ambig_msg) => {
            cur.wifi_ssid.clear();
            if !mlo_configured {
                cur.wifi_mlo_supported = Some(false);
                if cur.wifi_mlo_reason.is_empty() {
                    cur.wifi_mlo_reason = ambig_msg;
                }
            }
        }
    }

    // 5. SQM QoS & Lowlat / TCP CC
    if let Some(wan_sqm) = sqm_uci
        .iter()
        .find(|s| s.stype == "wan" || s.name == "wan")
        .or_else(|| {
            sqm_uci
                .iter()
                .find(|s| matches!(s.stype.as_str(), "global" | "sqm" | "qos"))
        })
    {
        cur.sqm_enabled = wan_sqm.opt_bool("enabled", false);
        cur.down_mbps = parse_uci_rate_mbps(wan_sqm.opt("download"));
        cur.up_mbps = parse_uci_rate_mbps(wan_sqm.opt("upload"));
        cur.sqm_autorate = wan_sqm.opt_bool("autorate", false);
        cur.aql_mode = wan_sqm.opt("aql_mode").unwrap_or("").to_string();
        if let Some(cc) = wan_sqm.opt("tcp_cc") {
            if !cc.is_empty() {
                cur.tcp_cc = cc.to_string();
            }
        }
    }
    if cur.aql_mode.is_empty() {
        if let Some(ll) = lowlat_uci.first() {
            cur.aql_mode = ll
                .opt("aql_mode")
                .or_else(|| ll.opt("mode"))
                .or_else(|| ll.opt("profile"))
                .unwrap_or("")
                .to_string();
        }
    }
    if let Some(proc_cc) = read_trimmed_file(&resolve_in_sysroot(
        sysroot,
        "/proc/sys/net/ipv4/tcp_congestion_control",
    )) {
        cur.tcp_cc = proc_cc;
    }

    // 6. DNS (dhcp.@dnsmasq[0]) & ipsec-gw split-DNS detection
    let mut confdir_has_ipsec_gw = false;
    if let Some(dnsmasq) = dhcp_uci.iter().find(|s| s.stype == "dnsmasq") {
        if let Some(list) = dnsmasq.lists.get("server") {
            cur.dns_servers = list.clone();
        } else if let Some(single) = dnsmasq.opt("server") {
            if !single.trim().is_empty() {
                cur.dns_servers = single
                    .split(|c: char| c == ',' || c.is_ascii_whitespace())
                    .filter(|s| !s.is_empty())
                    .map(|s| s.to_string())
                    .collect();
            }
        }
        if dnsmasq
            .opt("confdir")
            .map(|c| c.contains("ipsec-gw"))
            .unwrap_or(false)
            || dnsmasq
                .lists
                .get("confdir")
                .map(|l| l.iter().any(|c| c.contains("ipsec-gw")))
                .unwrap_or(false)
        {
            confdir_has_ipsec_gw = true;
        }
        // Standard dnsmasq default cachesize is 150 when unset in UCI.
        cur.dns_cachesize = dnsmasq
            .opt("cachesize")
            .and_then(|v| v.trim().parse::<u64>().ok())
            .unwrap_or(150);
        cur.rebind_protection = dnsmasq.opt_bool("rebind_protection", true);
    }
    cur.ipsec_gw_dns_active =
        confdir_has_ipsec_gw || resolve_in_sysroot(sysroot, "/etc/ipsec-gw/enabled").exists();

    // 7. Hardware / sysfs probe (works in both sysroot and live mode)
    cur.npu_ready = parse_offload_summary_ready(sysroot);

    // 8. Live hardware telemetry (strictly no-op when `sysroot.is_some()`)
    if sysroot.is_none() {
        let pon_home = crate::live_hw::fetch_pon_home_json(None);
        let npu_json = crate::live_hw::fetch_npu_status_json(None);
        let wifi7_json = crate::live_hw::fetch_wifi7_status_json(None);
        let sqm_json = crate::live_hw::fetch_sqm_status_json(None);
        let lowlat_json = crate::live_hw::fetch_lowlat_status_json(None);
        let pon_detail = crate::live_hw::fetch_pon_detail(None);
        let live_addrs = crate::live_hw::fetch_live_iface_addrs(None);
        let live_bands = crate::live_hw::fetch_live_wifi_bands(None);

        // PON detail (`zte-ponctl status`) + `ubus call zte.pon home`
        if let Some(ref pd) = pon_detail {
            if !pd.o_state.is_empty() {
                cur.pon_o_state = normalize_o_state(&pd.o_state);
            }
            if cur.pon_auth_status.is_empty() && !pd.auth_status.is_empty() {
                cur.pon_auth_status = pd.auth_status.clone();
            }
            if pd.rx_dbm.is_some() {
                cur.pon_rx_dbm = pd.rx_dbm;
            }
        }
        let mut live_wan_ifname = String::new();
        if let Some(ref home) = pon_home {
            if let Some(pon_obj) = extract_json_object_slice(home, "pon") {
                if cur.pon_o_state.is_empty() {
                    if let Some(st) = extract_json_string(pon_obj, "state") {
                        cur.pon_o_state = normalize_o_state(&st);
                    }
                }
                if let Some(m) = extract_json_string(pon_obj, "mode") {
                    if !m.trim().is_empty() {
                        cur.pon_mode = m.trim().to_string();
                    }
                }
                if let Some(auth) = extract_json_string(pon_obj, "auth_status") {
                    if !auth.trim().is_empty() {
                        cur.pon_auth_status = auth.trim().to_string();
                    }
                }
                if let Some(sr) = extract_bool_flex(pon_obj, "service_ready") {
                    cur.pon_service_ready = Some(sr);
                }
                if cur.pon_rx_dbm.is_none() {
                    cur.pon_rx_dbm = extract_json_f64(pon_obj, "rx_dbm");
                }
            }
            if let Some(wifi_obj) = extract_json_object_slice(home, "wifi") {
                if let Some(woe) = extract_bool_flex(wifi_obj, "woe_enabled") {
                    cur.woe_active = Some(woe);
                }
            }
            if let Some(wan_obj) = extract_json_object_slice(home, "wan") {
                if let Some(ifn) = extract_json_string(wan_obj, "ifname")
                    .or_else(|| extract_json_string(wan_obj, "device"))
                {
                    live_wan_ifname = ifn;
                }
                if cur.wan_ipv4.is_empty() {
                    if let Some(ip4) = extract_json_string(wan_obj, "ipv4")
                        .or_else(|| extract_json_string(wan_obj, "ip"))
                    {
                        if !ip4.trim().is_empty() {
                            cur.wan_ipv4 = ip4.split('/').next().unwrap_or(&ip4).trim().to_string();
                        }
                    }
                }
            }
        }

        // Live WAN IPv4 & IPv6 from `ip addr` (including physical WAN device e.g. `lan1` when PON is disabled)
        let wan_base_dev = cur
            .wan_device
            .split('.')
            .next()
            .unwrap_or(cur.wan_device.as_str());
        let wan_candidates = [
            live_wan_ifname.as_str(),
            "pppoe-wan",
            cur.wan_device.as_str(),
            wan_base_dev,
            "wan",
            "pon",
            "eth0",
        ];
        for cand in wan_candidates {
            if cand.is_empty() {
                continue;
            }
            if let Some(info) = live_addrs.get(cand) {
                if cur.wan_ipv4.is_empty() && !info.ipv4.is_empty() {
                    cur.wan_ipv4 = info
                        .ipv4
                        .split('/')
                        .next()
                        .unwrap_or(&info.ipv4)
                        .to_string();
                }
                if !info.ipv6.is_empty() {
                    cur.ipv6_ready = true;
                }
            }
        }
        if !cur.ipv6_ready {
            if let Some(lan_info) = live_addrs.get("br-lan") {
                if !lan_info.ipv6.is_empty() {
                    cur.ipv6_ready = true;
                }
            }
        }

        // Live NPU & WOE from `zte-npu-status`
        if let Some(ref npu) = npu_json {
            if let Some(offload_obj) = extract_json_object_slice(npu, "offload") {
                if let Some(r) = extract_json_bool(offload_obj, "ready") {
                    cur.npu_ready = Some(r);
                }
                if cur.tcp_cc.is_empty() {
                    if let Some(cc) = extract_json_string(offload_obj, "tcp_cc") {
                        cur.tcp_cc = cc;
                    }
                }
            }
            if let Some(wifi_obj) = extract_json_object_slice(npu, "wifi") {
                if let Some(woe) = extract_json_bool(wifi_obj, "woe_enabled") {
                    cur.woe_active = Some(woe);
                }
            }
        }

        // Active 5G channel / MLD from live bands — NEVER overwrite configured `"auto"`!
        if let Some(band5) = live_bands.iter().find(|b| b.channel >= 36) {
            if cur.wifi_5g_channel.is_empty() {
                cur.wifi_5g_channel = band5.channel.to_string();
            }
            if cur.woe_active.is_none() && (band5.hw_free > 0 || band5.batches > 0) {
                cur.woe_active = Some(true);
            }
        }

        // Live Wi-Fi 7 MLO from `zte-wifi7 status` (preserve full object + structured fields)
        if let Some(ref w7) = wifi7_json {
            cur.wifi7_live_json = Some(w7.clone());
            apply_wifi7_status_into_current(w7, &mut cur);
        } else if !live_bands.is_empty() {
            // Genuine MLO requires BOTH 2.4G + 5G MLD links ENABLED (never report active on 1 link).
            let active_mld_links = live_bands
                .iter()
                .filter(|b| b.mld && b.ap_state == "ENABLED")
                .count();
            if active_mld_links >= 2 {
                cur.wifi_mlo_active = Some(true);
            } else if live_bands.iter().any(|b| b.mld) {
                cur.wifi_mlo_active = Some(false);
            }
        }

        // Live SQM effective limits from `sqm-npu-ctl status`
        if let Some(ref sqm) = sqm_json {
            if let Some(en) = extract_bool_flex(sqm, "enabled") {
                if !cur.has_sqm_uci {
                    cur.sqm_enabled = en;
                }
            }
            if let Some(cfg_obj) = extract_json_object_slice(sqm, "config") {
                if cur.down_mbps == 0 {
                    if let Some(eff_dn) = extract_json_u64(cfg_obj, "effective_download") {
                        if eff_dn > 0 {
                            cur.down_mbps = (eff_dn / 1000).max(1);
                        }
                    }
                }
                if cur.up_mbps == 0 {
                    if let Some(eff_up) = extract_json_u64(cfg_obj, "effective_upload") {
                        if eff_up > 0 {
                            cur.up_mbps = (eff_up / 1000).max(1);
                        }
                    }
                }
            }
        }

        // Live Lowlat AQL mode from `zte-lowlat status`
        if let Some(ref ll) = lowlat_json {
            if cur.aql_mode.is_empty() {
                if let Some(m) = extract_json_string(ll, "aql_mode")
                    .or_else(|| extract_json_string(ll, "aql_effective"))
                {
                    cur.aql_mode = m;
                }
            }
        }
    }

    cur
}
