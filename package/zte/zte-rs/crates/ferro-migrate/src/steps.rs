// SPDX-License-Identifier: GPL-2.0-only
//! Phase `main` versioned migration steps `S03`–`S11`.

use std::fs;
use std::process::{Command, Stdio};

use ferro_common::atomic_io;
use ferro_common::uci::UciPackage;

use crate::env::{is_truthy, run_quiet, Env};

const LUCI_NETPORTS_TEMPLATE: &str = "\
config global 'global'
\toption default_additional_info 'true'
\toption default_h_mode 'true'
\toption hv_mode_switch_button 'true'

config port 'pon'
\toption ifname 'pon'
\toption name 'XG-PON'
\toption type 'sfp'

config port 'lan1'
\toption ifname 'lan1'
\toption name 'LAN1 (2.5G)'
\toption type 'copper'

config port 'lan2'
\toption ifname 'lan2'
\toption name 'LAN2 (1G)'
\toption type 'copper'

config port 'lan3'
\toption ifname 'lan3'
\toption name 'LAN3 (1G)'
\toption type 'copper'

config port 'lan4'
\toption ifname 'lan4'
\toption name 'LAN4 (1G)'
\toption type 'copper'

config port 'lan5'
\toption ifname 'lan5'
\toption name 'LAN5 (1G)'
\toption type 'copper'
";

fn sys_opt(env: &Env, key: &str) -> Option<String> {
    let sys = env.load_uci("system").ok()?;
    sys.get("@system[0]", key)
        .or_else(|| sys.get("@system[-1]", key))
        .map(str::to_string)
}

/// S03 — `onu_lan_fresh_defaults` (STRICT FRESH-ONLY):
/// Sets `192.168.100.1` on G100S-17N3 / ZXEN-G100S-17N3 (`192.168.1.1` on G100P) and
/// `br-lan.vlan_filtering=0` ONLY on fresh installs with untouched default LAN config.
/// NEVER modifies custom `lan.ipaddr` or `proto != static`.
pub fn step_s03_onu_lan_fresh_defaults(env: &Env, is_upgrade: bool) -> Result<(), String> {
    if is_upgrade || env.is_sr1010() {
        return Ok(());
    }
    if sys_opt(env, "zte_onu_net_init").as_deref() == Some("1") {
        return Ok(());
    }
    if !env.exists("/etc/config/network") {
        return Ok(());
    }
    let mut net = env
        .load_uci("network")
        .map_err(|e| format!("S03 load network failed: {e}"))?;
    if net.resolve_section("lan").is_none() {
        return Ok(());
    }

    let proto = net.get("lan", "proto").unwrap_or("");
    if !proto.is_empty() && proto != "static" {
        return Ok(());
    }
    let ipaddr = net.get("lan", "ipaddr").unwrap_or("");
    if !matches!(ipaddr, "" | "192.168.1.1" | "192.168.1.1/24") {
        return Ok(());
    }

    let target_ip = if env.is_g100s_lan_100() {
        "192.168.100.1"
    } else {
        "192.168.1.1"
    };
    let safe_net = env.exists("/proc/device-tree/chosen/zte,sg351-safe-network")
        || env.exists("/proc/device-tree/chosen/zte,onu-safe-network");

    net.set("lan", "device", "br-lan");
    net.set("lan", "proto", "static");
    net.set("lan", "ipaddr", target_ip);
    net.set("lan", "netmask", "255.255.255.0");
    net.set("lan", "auto", if safe_net { "0" } else { "1" });

    let br_specs: Vec<String> = net
        .sections_of_type("device")
        .iter()
        .enumerate()
        .filter_map(|(idx, sec)| {
            (sec.get("name") == Some("br-lan")).then(|| {
                sec.name()
                    .map(str::to_string)
                    .unwrap_or_else(|| format!("@device[{idx}]"))
            })
        })
        .collect();
    for spec in br_specs {
        net.set(&spec, "vlan_filtering", "0");
    }

    net.save_if_dirty()
        .map_err(|e| format!("S03 commit network failed: {e}"))?;
    Ok(())
}

/// S04 — `system_base_defaults`:
/// Fresh-only timezone/zonename, fstab port_mount, network packet_steering, ZRAM sizing
/// by non-CMA RAM, dnsmasq filter_aaaa, and safe optional defaults (dockerd/luci/argon/wwan/netports).
pub fn step_s04_system_base_defaults(env: &Env, is_upgrade: bool) -> Result<(), String> {
    // 1. Seed fstab on live devices if missing; set port_mount='1' on fresh installs if unset
    if !env.exists("/etc/config/fstab")
        && env.is_live
        && env.is_executable("/usr/libexec/blockmount.sh")
    {
        let _ = run_quiet("/usr/libexec/blockmount.sh", &["detect"]);
    }
    if !is_upgrade && env.exists("/etc/config/fstab") {
        if let Ok(mut fstab) = env.load_uci("fstab") {
            if fstab.resolve_section("@global[0]").is_some()
                && fstab
                    .get("@global[0]", "port_mount")
                    .map(str::is_empty)
                    .unwrap_or(true)
            {
                fstab.set("@global[0]", "port_mount", "1");
                let _ = fstab.save_if_dirty();
            }
        }
    }

    // 2. System timezone/zonename (fresh-only or empty; NEVER clobber user timezone='UTC' on upgrade!)
    //    + ZRAM defaults sized by non-CMA RAM (never re-enabling zram service)
    let mut g100s_dns_init = false;
    let mut g100s_idle_svc_init = false;
    let mut istoreos_init = false;

    if env.exists("/etc/config/system") {
        let mut sys = env
            .load_uci("system")
            .map_err(|e| format!("S04 load system failed: {e}"))?;
        if sys.resolve_section("@system[0]").is_some() {
            g100s_dns_init = sys.get("@system[0]", "g100s_dns_init") == Some("1");
            g100s_idle_svc_init = sys.get("@system[0]", "g100s_idle_svc_init") == Some("1");
            let sr1010_defaults = sys.get("@system[0]", "sr1010_defaults") == Some("1");
            istoreos_init = sys
                .get("@system[-1]", "istoreos_defaults_init")
                .or_else(|| sys.get("@system[0]", "istoreos_defaults_init"))
                == Some("1");

            let fresh_sys = !is_upgrade && !sr1010_defaults && !istoreos_init && !g100s_idle_svc_init;
            let cur_tz = sys.get("@system[0]", "timezone").unwrap_or("");
            if cur_tz.is_empty() || (fresh_sys && cur_tz == "UTC") {
                sys.set("@system[0]", "timezone", "CST-8");
            }
            let cur_zn = sys.get("@system[0]", "zonename").unwrap_or("");
            if cur_zn.is_empty() || (fresh_sys && cur_zn == "UTC") {
                sys.set("@system[0]", "zonename", "Asia/Shanghai");
            }

            if env.is_g100_board() && env.is_executable("/etc/init.d/zram") {
                let zram_mb = match env.non_cma_ram_kib() {
                    Some(mem) if mem >= 1_536_000 => "512",
                    Some(mem) if mem >= 768_000 => "256",
                    _ => "192",
                };
                if sys
                    .get("@system[0]", "zram_enabled")
                    .map(str::is_empty)
                    .unwrap_or(true)
                {
                    sys.set("@system[0]", "zram_enabled", "1");
                }
                if sys
                    .get("@system[0]", "zram_size_mb")
                    .map(str::is_empty)
                    .unwrap_or(true)
                {
                    sys.set("@system[0]", "zram_size_mb", zram_mb);
                }
                if sys
                    .get("@system[0]", "zram_comp_algo")
                    .map(str::is_empty)
                    .unwrap_or(true)
                {
                    sys.set("@system[0]", "zram_comp_algo", "lz4");
                }
            }

            sys.save_if_dirty()
                .map_err(|e| format!("S04 commit system failed: {e}"))?;
        }
    }

    // 3. network.@globals[0].packet_steering='0' if unset (+ fresh wwan proto='dhcp')
    if env.exists("/etc/config/network") {
        let mut net = env
            .load_uci("network")
            .map_err(|e| format!("S04 load network failed: {e}"))?;
        if net.resolve_section("@globals[0]").is_some()
            && net
                .get("@globals[0]", "packet_steering")
                .map(str::is_empty)
                .unwrap_or(true)
        {
            net.set("@globals[0]", "packet_steering", "0");
        }
        let mut wwan_present = false;
        if !is_upgrade && !istoreos_init && !g100s_idle_svc_init {
            if let Some(proto) = net.get("wwan", "proto").map(str::to_string) {
                wwan_present = !proto.is_empty();
                if proto == "none" {
                    net.set("wwan", "proto", "dhcp");
                }
            }
        }
        net.save_if_dirty()
            .map_err(|e| format!("S04 commit network failed: {e}"))?;

        if wwan_present && env.exists("/etc/config/firewall") {
            if let Ok(mut fw) = env.load_uci("firewall") {
                let wan_zone = fw
                    .sections_of_type("zone")
                    .iter()
                    .enumerate()
                    .find_map(|(idx, sec)| {
                        (sec.get("name") == Some("wan")).then(|| {
                            sec.name()
                                .map(str::to_string)
                                .unwrap_or_else(|| format!("@zone[{idx}]"))
                        })
                    });
                if let Some(z) = wan_zone {
                    fw.add_list_unique(&z, "network", "wwan");
                    let _ = fw.save_if_dirty();
                }
            }
        }
    }

    // 4. dhcp.@dnsmasq[0].filter_aaaa='0' if currently '1' and legacy sentinels absent
    if env.is_g100_board() && !g100s_dns_init && !g100s_idle_svc_init && env.exists("/etc/config/dhcp") {
        let mut dhcp = env
            .load_uci("dhcp")
            .map_err(|e| format!("S04 load dhcp failed: {e}"))?;
        if dhcp.get("@dnsmasq[0]", "filter_aaaa") == Some("1") {
            dhcp.set("@dnsmasq[0]", "filter_aaaa", "0");
            dhcp.save_if_dirty()
                .map_err(|e| format!("S04 commit dhcp failed: {e}"))?;
        }
    }

    // 5. Optional dockerd / luci / argon / luci_netports defaults
    if env.exists("/etc/config/dockerd") {
        if let Ok(mut dockerd) = env.load_uci("dockerd") {
            if dockerd.resolve_section("globals").is_some() {
                let cur = dockerd.get("globals", "data_root").unwrap_or("");
                if cur.is_empty() || (!is_upgrade && cur == "/opt/docker/") {
                    dockerd.set("globals", "data_root", "/overlay/upper/opt/docker");
                    let _ = dockerd.save_if_dirty();
                }
            }
        }
    }

    if env.exists("/etc/config/luci") {
        if let Ok(mut luci) = env.load_uci("luci") {
            if luci.resolve_section("main").is_some() {
                let lang = luci.get("main", "lang").unwrap_or("");
                if lang.is_empty() || lang == "auto" {
                    luci.set("main", "lang", "zh_cn");
                }
            }
            if luci.resolve_section("apply").is_some() {
                if !is_upgrade || luci.get("apply", "rollback").map(str::is_empty).unwrap_or(true) {
                    luci.set("apply", "rollback", "30");
                }
                if !is_upgrade || luci.get("apply", "holdoff").map(str::is_empty).unwrap_or(true) {
                    luci.set("apply", "holdoff", "2");
                }
            }
            let _ = luci.save_if_dirty();
        }
    }

    if env.exists("/etc/config/argon") {
        if let Ok(mut argon) = env.load_uci("argon") {
            if argon.resolve_section("@global[0]").is_some()
                && (!is_upgrade
                    || argon
                        .get("@global[0]", "mode")
                        .map(str::is_empty)
                        .unwrap_or(true))
            {
                argon.set("@global[0]", "mode", "light");
                let _ = argon.save_if_dirty();
            }
        }
    }

    if env.is_g100_board() && env.is_executable("/usr/libexec/rpcd/netports") {
        let np_path = env.path("/etc/config/luci_netports");
        let empty_or_missing = fs::metadata(&np_path).map(|m| m.len() == 0).unwrap_or(true);
        if empty_or_missing {
            let _ = atomic_io::write_atomic_str(&np_path, LUCI_NETPORTS_TEMPLATE, 0o644);
        }
    }

    Ok(())
}

/// S05 — `firewall_offload_fullcone_defaults`:
/// Sets `flow_offloading='1'` & `flow_offloading_hw='1'` ONLY when BOTH are unset.
/// Sets `fullcone='2'` ONLY when `fullcone` is unset (preserving BOTH `'0'` AND `'1'`!).
pub fn step_s05_firewall_offload_fullcone(env: &Env) -> Result<(), String> {
    if !env.exists("/etc/config/firewall") {
        return Ok(());
    }
    let mut fw = env
        .load_uci("firewall")
        .map_err(|e| format!("S05 load firewall failed: {e}"))?;
    if fw.resolve_section("@defaults[0]").is_none() {
        return Ok(());
    }

    let fo_unset = fw
        .get("@defaults[0]", "flow_offloading")
        .map(str::is_empty)
        .unwrap_or(true);
    let fo_hw_unset = fw
        .get("@defaults[0]", "flow_offloading_hw")
        .map(str::is_empty)
        .unwrap_or(true);
    if fo_unset && fo_hw_unset {
        fw.set("@defaults[0]", "flow_offloading", "1");
        fw.set("@defaults[0]", "flow_offloading_hw", "1");
    }

    let fc_unset = fw
        .get("@defaults[0]", "fullcone")
        .map(str::is_empty)
        .unwrap_or(true);
    if fc_unset && env.probe_nft_fullcone() {
        fw.set("@defaults[0]", "fullcone", "2");
    }

    fw.save_if_dirty()
        .map_err(|e| format!("S05 commit firewall failed: {e}"))?;
    Ok(())
}

/// S06 — `cpufreq_v40_policy`:
/// Single unified CPUFreq migration respecting BOTH `ferro40_gov_migrated` and
/// `zwrt_gov_migrated`. Does NOT invoke `cpufreq start` (S20cpufreq applies once).
pub fn step_s06_cpufreq_v40_policy(env: &Env) -> Result<(), String> {
    if !env.exists("/etc/config/cpufreq") {
        return Ok(());
    }
    let mut cf = env
        .load_uci("cpufreq")
        .map_err(|e| format!("S06 load cpufreq failed: {e}"))?;
    if cf.resolve_section("@cpufreq[0]").is_none() {
        return Ok(());
    }

    let m40 = cf.get("@cpufreq[0]", "ferro40_gov_migrated") == Some("1");
    let m_zwrt = cf.get("@cpufreq[0]", "zwrt_gov_migrated") == Some("1");
    if m40 || m_zwrt {
        return Ok(());
    }

    let gov = cf.get("@cpufreq[0]", "governor").unwrap_or("").to_string();
    let min = cf.get("@cpufreq[0]", "minfreq").unwrap_or("").to_string();
    let max = cf.get("@cpufreq[0]", "maxfreq").unwrap_or("").to_string();
    let m_max = cf.get("@cpufreq[0]", "zwrt_maxfreq_migrated") == Some("1");

    if gov.is_empty() || gov == "schedutil" {
        cf.set("@cpufreq[0]", "governor", "performance");
        if min.is_empty() || min == "500000" {
            cf.set("@cpufreq[0]", "minfreq", "688128");
        }
    } else if min.is_empty() {
        cf.set("@cpufreq[0]", "minfreq", "688128");
    }

    match max.parse::<u32>() {
        Err(_) => {
            cf.set("@cpufreq[0]", "maxfreq", "1200000");
        }
        Ok(v) if v > 1_200_000 => {
            cf.set("@cpufreq[0]", "maxfreq", "1200000");
        }
        Ok(1_000_000)
            if !m_max
                && matches!(min.as_str(), "" | "500000" | "688128")
                && matches!(gov.as_str(), "" | "schedutil" | "performance") =>
        {
            cf.set("@cpufreq[0]", "maxfreq", "1200000");
        }
        Ok(_) => {}
    }

    cf.set("@cpufreq[0]", "zwrt_gov_migrated", "1");
    cf.set("@cpufreq[0]", "ferro40_gov_migrated", "1");
    cf.set("@cpufreq[0]", "zwrt_maxfreq_migrated", "1");
    cf.save_if_dirty()
        .map_err(|e| format!("S06 commit cpufreq failed: {e}"))?;
    Ok(())
}

fn is_stock_usteer_config(env: &Env) -> bool {
    if !env.exists("/etc/config/usteer") {
        return true;
    }
    if env.exists("/rom/etc/config/usteer")
        && env.files_identical("/etc/config/usteer", "/rom/etc/config/usteer")
    {
        return true;
    }
    let Ok(u) = env.load_uci("usteer") else {
        return false;
    };
    if u.sections_of_type("usteer").len() > 1 {
        return false;
    }
    let Some(sec) = u.section_by_index("usteer", 0) else {
        return true;
    };
    let net = sec.get("network").unwrap_or("");
    if !net.is_empty() && net != "lan" {
        return false;
    }
    for opt in [
        "local_mode",
        "assoc_steering",
        "probe_steering",
        "load_kick_enabled",
    ] {
        if is_truthy(sec.get(opt)) {
            return false;
        }
    }
    if !sec.get_list("ssid_list").is_empty()
        || sec.get("ssid_list").is_some_and(|s| !s.is_empty())
    {
        return false;
    }
    // Recognize both ROM empty options and stock 96-g100s-wifi-mesh passive template values
    for opt in ["roam_scan_snr", "roam_trigger_snr", "min_snr"] {
        if let Some(v) = sec.get(opt) {
            if !v.is_empty() && v != "0" {
                return false;
            }
        }
    }
    if let Some(v) = sec.get("band_steering_interval") {
        if !v.is_empty() && v != "120000" {
            return false;
        }
    }
    if let Some(v) = sec.get("signal_diff_threshold") {
        if !v.is_empty() {
            return false;
        }
    }
    true
}

fn configure_ttyd_default_if_uncustomized(env: &Env) {
    if !env.exists("/etc/config/ttyd") {
        return;
    }
    let Ok(mut ttyd) = env.load_uci("ttyd") else {
        return;
    };
    if ttyd.sections_of_type("ttyd").len() > 1 || ttyd.resolve_section("@ttyd[0]").is_none() {
        return;
    }
    if is_truthy(ttyd.get("@ttyd[0]", "enable")) {
        return;
    }
    for opt in ["port", "credential", "ssl", "unix_sock", "url_override"] {
        if ttyd.get("@ttyd[0]", opt).is_some_and(|s| !s.is_empty()) {
            return;
        }
    }
    let iface = ttyd.get("@ttyd[0]", "interface").unwrap_or("").to_string();
    if !iface.is_empty() && iface != "@lan" && iface != "br-lan" {
        return;
    }
    let cmd = ttyd.get("@ttyd[0]", "command").unwrap_or("");
    if !cmd.is_empty() && cmd != "/bin/login" {
        return;
    }
    if iface.is_empty() {
        ttyd.set("@ttyd[0]", "interface", "@lan");
    }
    ttyd.set("@ttyd[0]", "enable", "0");
    let _ = ttyd.save_if_dirty();
    if env.is_live && env.is_executable("/etc/init.d/ttyd") {
        let _ = run_quiet("/etc/init.d/ttyd", &["stop"]);
    }
}

/// S07 — `idle_services_and_mem_slim`:
/// Unified conntrack sysctl (32768/16384), idle service disablement, base mem-slim,
/// optional plugins on-demand defaults, UPnP default STUN, and untouched mwan3 disable.
pub fn step_s07_idle_services_and_mem_slim(env: &Env) -> Result<(), String> {
    // 1. Unified /etc/sysctl.d/96-g100-conntrack.conf (32768/16384; preserves user overrides)
    if env.path("/etc/sysctl.d").is_dir() {
        let ct_path = env.path("/etc/sysctl.d/96-g100-conntrack.conf");
        let is_symlink = fs::symlink_metadata(&ct_path)
            .map(|m| m.file_type().is_symlink())
            .unwrap_or(false);
        if !is_symlink {
            let should_write = match fs::read_to_string(&ct_path) {
                Err(_) => true,
                Ok(text) => text.lines().any(|l| {
                    l == "# Generated by FerroOS from non-CMA RAM"
                        || l.starts_with("# Managed by FerroOS 4.0.2 mem-slim")
                        || l.starts_with("# Managed by FerroOS ferro-migrate")
                }),
            };
            if should_write {
                let desired = "# Managed by FerroOS ferro-migrate (unified with 95-g100s-opt.conf)\n\
                               net.netfilter.nf_conntrack_buckets=16384\n\
                               net.netfilter.nf_conntrack_max=32768\n";
                if fs::read_to_string(&ct_path).ok().as_deref() != Some(desired) {
                    atomic_io::write_atomic_str(&ct_path, desired, 0o644)
                        .map_err(|e| format!("S07 write 96-g100-conntrack.conf failed: {e}"))?;
                }
                if env.is_live {
                    let _ = fs::write("/proc/sys/net/netfilter/nf_conntrack_max", "32768\n");
                }
            }
        }
    }

    // 2. Fix legacy samba4.interface='lan wan' -> 'lan' on G100
    if env.is_g100_board() && env.exists("/etc/config/samba4") {
        if let Ok(mut s4) = env.load_uci("samba4") {
            if s4.get("@samba[0]", "interface") == Some("lan wan") {
                s4.set("@samba[0]", "interface", "lan");
                let _ = s4.save_if_dirty();
            }
        }
    }

    let g100s_idle_done = sys_opt(env, "g100s_idle_svc_init").as_deref() == Some("1");
    let mem_slim_done = sys_opt(env, "ferro402_mem_slim_migrated").as_deref() == Some("1");
    let plugins_done = sys_opt(env, "ferro402_plugins_ondemand_migrated").as_deref() == Some("1");
    let upnp_done = sys_opt(env, "istoreos_upnp_force_init").as_deref() == Some("1");

    // 3. G100 idle storage/discovery/ttyd defaults
    if env.is_g100_board() && !g100s_idle_done {
        let mut smb_active = env
            .load_uci("ksmbd")
            .ok()
            .is_some_and(|k| k.resolve_section("@share[0]").is_some())
            || env
                .load_uci("samba4")
                .ok()
                .is_some_and(|s| s.resolve_section("@sambashare[0]").is_some())
            || env.is_regular_file("/etc/samba/smb.conf");
        if !smb_active && env.is_regular_file("/etc/ksmbd/ksmbd.conf") {
            if let Some(txt) = env.read_to_string("/etc/ksmbd/ksmbd.conf") {
                smb_active = txt.lines().any(|l| {
                    let t = l.trim();
                    !t.starts_with('#')
                        && !t.starts_with(';')
                        && t.split_once('=')
                            .is_some_and(|(k, _)| k.trim() == "path")
                });
            }
        }
        if !smb_active {
            env.service_disable("samba4", false);
            env.service_disable("wsdd2", false);
        }

        let mut avahi_needed = smb_active
            || env
                .load_uci("avahi")
                .ok()
                .is_some_and(|a| a.resolve_section("@avahi[0]").is_some());
        if !avahi_needed {
            if let Ok(entries) = fs::read_dir(env.path("/etc/avahi/services")) {
                for ent in entries.flatten() {
                    if let Some(name) = ent.file_name().to_str() {
                        if name.ends_with(".service")
                            && !matches!(
                                name,
                                "http.service" | "ssh.service" | "sftp-ssh.service"
                            )
                        {
                            avahi_needed = true;
                            break;
                        }
                    }
                }
            }
        }
        if !avahi_needed {
            env.service_disable("avahi-daemon", false);
            env.service_disable("dbus", false);
        }

        let mdadm_active = env
            .load_uci("mdadm")
            .ok()
            .is_some_and(|m| m.resolve_section("@array[0]").is_some())
            || env.read_to_string("/etc/mdadm.conf").is_some_and(|txt| {
                txt.lines().any(|l| {
                    let t = l.trim_start();
                    t.starts_with("ARRAY ") || t.starts_with("ARRAY\t")
                })
            });
        if !mdadm_active {
            env.service_disable("mdadm", false);
        }

        let mut smartd_active = env
            .load_uci("smartd")
            .ok()
            .is_some_and(|s| s.resolve_section("@smartd[0]").is_some());
        if !smartd_active {
            if let Some(txt) = env.read_to_string("/etc/smartd.conf") {
                smartd_active = txt.lines().any(|l| {
                    let t = l.trim();
                    if t.is_empty() || t.starts_with('#') {
                        return false;
                    }
                    let toks: Vec<&str> = t.split_whitespace().collect();
                    !(toks.len() == 2 && toks[0] == "/dev/hdb" && toks[1] == "-H")
                });
            }
        }
        if !smartd_active {
            if let Ok(entries) = fs::read_dir(env.path("/etc/smartd.d")) {
                smartd_active = entries.flatten().any(|e| e.path().is_file());
            }
        }
        if !smartd_active {
            env.service_disable("smartd", false);
        }

        configure_ttyd_default_if_uncustomized(env);
    }

    // 4. Base mem-slim (rpcd, wan_drop, ttyd)
    if !mem_slim_done {
        configure_ttyd_default_if_uncustomized(env);
        env.service_disable("rpcd", true);
        env.service_disable("wan_drop", true);
    }

    // 5. Optional plugins on-demand defaults
    if !plugins_done {
        // ddnsto
        let mut ddnsto_active = false;
        if env.exists("/etc/config/ddnsto") {
            if let Ok(mut d) = env.load_uci("ddnsto") {
                if d.resolve_section("@ddnsto[0]").is_some() {
                    ddnsto_active = is_truthy(d.get("@ddnsto[0]", "enabled"))
                        || d.get("@ddnsto[0]", "token").is_some_and(|s| !s.is_empty());
                    if !ddnsto_active {
                        d.set("@ddnsto[0]", "enabled", "0");
                        let _ = d.save_if_dirty();
                    }
                }
            }
        }
        if !ddnsto_active {
            env.service_disable("ddnsto", true);
        }

        // swanctl
        let ipsec_en = env.exists("/etc/ipsec-gw/enabled")
            || env
                .load_uci("ipsec_gw")
                .ok()
                .and_then(|i| i.get("main", "enabled").map(str::to_string))
                .as_deref()
                == Some("1");
        if !ipsec_en {
            env.service_disable("swanctl", true);
        }

        // ksmbd
        let has_ksmbd_share = env
            .load_uci("ksmbd")
            .ok()
            .is_some_and(|k| k.resolve_section("@share[0]").is_some());
        if !has_ksmbd_share {
            env.service_disable("ksmbd", true);
        }

        // miniupnpd
        let upnp_en = env
            .load_uci("upnpd")
            .ok()
            .and_then(|u| {
                u.get("config", "enabled")
                    .or_else(|| u.get("@upnpd[0]", "enabled"))
                    .map(str::to_string)
            })
            .as_deref()
            == Some("1");
        if !upnp_en {
            env.service_disable("miniupnpd", true);
        }

        // ddns
        let ddns_active = env.load_uci("ddns").ok().is_some_and(|d| {
            d.sections_of_type("service")
                .iter()
                .any(|s| is_truthy(s.get("enabled")))
        });
        if !ddns_active {
            env.service_disable("ddns", true);
        }

        // usteer: active iff zte_roam enabled OR zmesh enabled OR non-stock usteer config
        let roam_en = env
            .load_uci("zte_roam")
            .ok()
            .is_some_and(|r| is_truthy(r.get("global", "enabled")));
        let zmesh_en = env
            .load_uci("zmesh")
            .ok()
            .is_some_and(|z| is_truthy(z.get("global", "enabled")));
        let usteer_active = roam_en || zmesh_en || !is_stock_usteer_config(env);
        if !usteer_active {
            env.service_disable("usteer", true);
        }
    }

    // 6. UPnP default STUN (41_upnp_force)
    if !upnp_done && env.exists("/etc/config/upnpd") {
        if let Ok(mut upnp) = env.load_uci("upnpd") {
            if upnp.resolve_section("config").is_some() {
                let use_stun = upnp.get("config", "use_stun").unwrap_or("");
                let stun_host = upnp.get("config", "stun_host").unwrap_or("");
                let force = upnp.get("config", "force_forwarding").unwrap_or("");
                if use_stun != "1"
                    && force != "0"
                    && matches!(stun_host, "" | "stun.miwifi.com" | "stun.sipgate.net")
                {
                    upnp.delete_option("config", "use_stun");
                    upnp.set("config", "stun_host", "stun.sipgate.net");
                    upnp.set("config", "force_forwarding", "1");
                    let _ = upnp.save_if_dirty();
                }
            }
        }
    }

    // 7. Disable stock untouched mwan3.wan
    if env.exists("/etc/config/mwan3")
        && env.exists("/rom/etc/config/mwan3")
        && env.files_identical("/etc/config/mwan3", "/rom/etc/config/mwan3")
    {
        if let Ok(mut mw) = env.load_uci("mwan3") {
            if mw.resolve_section("wan").is_some() {
                mw.set("wan", "enabled", "0");
                let _ = mw.save_if_dirty();
            }
        }
    }

    Ok(())
}

fn zmesh_is_already_configured(zmesh: &UciPackage) -> bool {
    let Some(sec) = zmesh.section_by_name("global") else {
        return false;
    };
    if is_truthy(sec.get("enabled")) {
        return true;
    }
    if sec.get("passphrase").is_some_and(|s| !s.is_empty()) {
        return true;
    }
    if sec.get("mesh_token").is_some_and(|s| !s.is_empty()) {
        return true;
    }
    if let Some(ssid) = sec.get("ssid") {
        if !ssid.is_empty() && ssid != "ZMesh" {
            return true;
        }
    }
    if let Some(role) = sec.get("role") {
        if !role.is_empty() && role != "controller" {
            return true;
        }
    }
    if !sec.get_list("acl_mac").is_empty() {
        return true;
    }
    false
}

/// S08 — `zmesh_and_fttr_bridge`:
/// Migrates legacy `/etc/config/zte_mesh` -> `zmesh.global` ONLY when `zmesh.global` is
/// untouched default (never overwriting configured `zmesh.global`, deduplicating `acl_mac`),
/// and adds `fttr0` to `br-lan` ports once when DT has `zte,companion-fttr`.
/// Never touches `zte_fttr.global.enabled` or configured `zmesh.global.enabled`.
pub fn step_s08_zmesh_and_fttr_bridge(env: &Env) -> Result<(), String> {
    // 1. Legacy zte_mesh -> zmesh
    if env.exists("/etc/config/zte_mesh") {
        let old = env
            .load_uci("zte_mesh")
            .map_err(|e| format!("S08 load zte_mesh failed: {e}"))?;
        let mut zmesh = env
            .load_uci_or_empty("zmesh")
            .map_err(|e| format!("S08 load zmesh failed: {e}"))?;

        let already_migrated = zmesh.get("global", "_migrated_zte_mesh") == Some("1");
        if !already_migrated {
            if zmesh_is_already_configured(&zmesh) {
                // Never clobber already-configured zmesh.global! Just stamp sentinel.
                zmesh.set("global", "_migrated_zte_mesh", "1");
            } else {
                zmesh.ensure_named_section("zmesh", "global");
                let old_ssid = old.get("global", "ssid").unwrap_or("").to_string();
                let old_key = old
                    .get("global", "passphrase")
                    .filter(|s| !s.is_empty())
                    .or_else(|| old.get("global", "key").filter(|s| !s.is_empty()))
                    .unwrap_or("")
                    .to_string();

                const ZMESH_OPTS: &[&str] = &[
                    "enabled",
                    "role",
                    "arch_mode",
                    "bridge",
                    "network",
                    "blind_plug_wan",
                    "oem_direct_pair",
                    "fttr_cascade",
                    "wps_gate_1905",
                    "fttr_auto_enroll",
                    "ssid",
                    "key",
                    "passphrase",
                    "encryption",
                    "ssid_5g",
                    "key_5g",
                    "encryption_5g",
                    "ssid_5gh",
                    "key_5gh",
                    "encryption_5gh",
                    "hidden",
                    "smart_connect",
                    "essid_suffix",
                    "mlo_enable",
                    "beacon_interval",
                    "guest_enabled",
                    "guest_ssid",
                    "guest_key",
                    "guest_duration_hours",
                    "iot_enabled",
                    "iot_ssid",
                    "iot_key",
                    "wifi5_compat",
                    "led_enabled",
                    "band_steering",
                    "band_steer",
                    "roam_11k",
                    "ieee80211k",
                    "roam_11v",
                    "ieee80211v",
                    "roam_11r",
                    "ieee80211r",
                    "mobility_domain",
                    "ft_over_ds",
                    "roam_rssi_2g",
                    "roam_rssi_5g",
                    "roam_rssi_threshold",
                    "rssi_steer_threshold",
                    "roam_hysteresis",
                    "roam_cooldown",
                    "roam_auto_steer",
                    "roam_force",
                    "backhaul_channel",
                    "mesh_id",
                    "mesh_key",
                    "mesh_rssi_threshold",
                    "fast_roam_offload",
                    "woe_offload",
                    "acl_mode",
                    "onboard_state",
                    "controller_id",
                    "mesh_token",
                    "market_sign",
                    "mesh_v2",
                    "fttr_slave",
                    "user_disabled",
                    "tp_al_mac",
                    "tp_token_ssid",
                    "tp_token_hist",
                ];

                for &opt in ZMESH_OPTS {
                    let Some(val) = old.get("global", opt).filter(|s| !s.is_empty()) else {
                        continue;
                    };
                    match opt {
                        "ssid" => {
                            if old_ssid == "ZWRT" && old_key.is_empty() {
                                continue;
                            }
                            zmesh.set("global", "ssid", val);
                        }
                        "key" => {
                            if zmesh
                                .get("global", "passphrase")
                                .map(str::is_empty)
                                .unwrap_or(true)
                            {
                                zmesh.set("global", "passphrase", val);
                            }
                        }
                        "role" => {
                            let mapped = match val {
                                "main" => "controller",
                                "slave" => "agent",
                                other => other,
                            };
                            zmesh.set("global", "role", mapped);
                        }
                        "arch_mode" => {
                            let mapped = if val == "zwrt_hybrid" {
                                "zmesh_hybrid"
                            } else {
                                val
                            };
                            zmesh.set("global", "arch_mode", mapped);
                        }
                        "ieee80211r" => set_if_empty(&mut zmesh, "global", "roam_11r", val),
                        "ieee80211k" => set_if_empty(&mut zmesh, "global", "roam_11k", val),
                        "ieee80211v" => set_if_empty(&mut zmesh, "global", "roam_11v", val),
                        "band_steer" => set_if_empty(&mut zmesh, "global", "band_steering", val),
                        "rssi_steer_threshold" => {
                            set_if_empty(&mut zmesh, "global", "roam_rssi_threshold", val)
                        }
                        "woe_offload" => {
                            set_if_empty(&mut zmesh, "global", "fast_roam_offload", val)
                        }
                        other => {
                            zmesh.set("global", other, val);
                        }
                    }
                }

                // Deduplicate acl_mac from both list and space-separated option forms
                let mut macs: Vec<String> = old
                    .get_list("global", "acl_mac")
                    .into_iter()
                    .map(str::to_string)
                    .collect();
                if let Some(opt_macs) = old.get("global", "acl_mac") {
                    for tok in opt_macs.split_whitespace() {
                        macs.push(tok.to_string());
                    }
                }
                for mac in macs {
                    if !mac.is_empty() {
                        zmesh.add_list_unique("global", "acl_mac", &mac);
                    }
                }

                zmesh.set("global", "_migrated_zte_mesh", "1");
            }
        } else {
            // Backfill only missing fields if previously migrated
            for opt in ["tp_token_ssid", "tp_token_hist", "user_disabled", "fttr_slave"] {
                if let Some(val) = old.get("global", opt).filter(|s| !s.is_empty()) {
                    set_if_empty(&mut zmesh, "global", opt, val);
                }
            }
        }

        zmesh
            .save_if_dirty()
            .map_err(|e| format!("S08 commit zmesh failed: {e}"))?;
    }

    // 2. FTTR fttr0 bridge (96_zte-fttr-bridge)
    let has_fttr_dt =
        env.exists("/sys/firmware/devicetree/base/soc/ethernet@19000000/zte,companion-fttr")
            || env.exists("/proc/device-tree/soc/ethernet@19000000/zte,companion-fttr");
    let fttr_init_done = sys_opt(env, "zte_fttr_bridge_init").as_deref() == Some("1");
    if has_fttr_dt && !fttr_init_done {
        let auto_bridge = env
            .load_uci("zte_fttr")
            .ok()
            .and_then(|f| f.get("global", "auto_bridge").map(str::to_string));
        if auto_bridge.as_deref() != Some("0") && env.exists("/etc/config/network") {
            let mut net = env
                .load_uci("network")
                .map_err(|e| format!("S08 load network failed: {e}"))?;
            let already_ref = net.sections().iter().any(|s| {
                s.options().iter().any(|(_, v)| {
                    v.split_whitespace().any(|tok| tok == "fttr0") || *v == "fttr0"
                }) || s.get_list("ports").contains(&"fttr0")
                    || s.get_list("ifname").contains(&"fttr0")
            });
            if !already_ref {
                let br_spec = net
                    .sections_of_type("device")
                    .iter()
                    .enumerate()
                    .find_map(|(idx, sec)| {
                        (sec.get("name") == Some("br-lan")).then(|| {
                            sec.name()
                                .map(str::to_string)
                                .unwrap_or_else(|| format!("@device[{idx}]"))
                        })
                    });
                if let Some(spec) = br_spec {
                    if let Some(opt_ports) = net.get(&spec, "ports").map(str::to_string) {
                        // Convert space-separated option ports to list ports + fttr0
                        let mut list: Vec<String> =
                            opt_ports.split_whitespace().map(str::to_string).collect();
                        if !list.iter().any(|p| p == "fttr0") {
                            list.push("fttr0".to_string());
                        }
                        let refs: Vec<&str> = list.iter().map(String::as_str).collect();
                        net.set_list(&spec, "ports", &refs);
                    } else {
                        net.add_list_unique(&spec, "ports", "fttr0");
                    }
                    net.save_if_dirty()
                        .map_err(|e| format!("S08 commit network failed: {e}"))?;
                }
            }
        }
    }

    Ok(())
}

/// S09 — `ipsec_gw_dns_compact_once`:
/// One-time `ipsec_gw.main.dns_mode='compact'`, compact oversized `10-cn-domains.conf`
/// (>512 KiB), and clamp `dhcp.@dnsmasq[0].cachesize <= 2000` ONCE (never re-clamping
/// user's custom `cachesize` on post-4.0.2/5.0.x or future v6.x upgrades!).
pub fn step_s09_ipsec_gw_dns_compact_once(env: &Env) -> Result<(), String> {
    let mut dns_mode = String::new();
    let mut dns_mode_was_unset = false;

    if env.exists("/etc/config/ipsec_gw") {
        let mut igw = env
            .load_uci("ipsec_gw")
            .map_err(|e| format!("S09 load ipsec_gw failed: {e}"))?;
        if igw.resolve_section("main").is_some() {
            dns_mode = igw.get("main", "dns_mode").unwrap_or("").to_string();
            if dns_mode.is_empty() {
                dns_mode_was_unset = true;
                igw.set("main", "dns_mode", "compact");
                igw.save_if_dirty()
                    .map_err(|e| format!("S09 commit ipsec_gw failed: {e}"))?;
                dns_mode = "compact".to_string();
            }
        }
    }

    if dns_mode == "full" {
        return Ok(());
    }

    let mut compacted = false;
    let conf_path = env.path("/etc/ipsec-gw/dnsmasq.d/10-cn-domains.conf");
    if env.is_regular_file("/etc/ipsec-gw/dnsmasq.d/10-cn-domains.conf") {
        let sz = fs::metadata(&conf_path).map(|m| m.len()).unwrap_or(0);
        if sz > 524_288 {
            // Preserve custom domestic DNS IP from oversized list if UCI/state lacks one
            let mut cur_dns = env
                .load_uci("ipsec_gw")
                .ok()
                .and_then(|i| i.get("main", "cn_dns").map(str::to_string))
                .unwrap_or_default();
            let cn_dns_file_nonempty = fs::metadata(env.path("/etc/ipsec-gw/cn_dns"))
                .map(|m| m.len() > 0)
                .unwrap_or(false);
            if cur_dns.is_empty() && !cn_dns_file_nonempty {
                if let Ok(txt) = fs::read_to_string(&conf_path) {
                    if let Some(ip) = extract_cn_dns_from_dnsmasq(&txt) {
                        cur_dns = ip.clone();
                        if let Ok(mut igw) = env.load_uci("ipsec_gw") {
                            if igw.resolve_section("main").is_some() {
                                igw.set("main", "cn_dns", &ip);
                                let _ = igw.save_if_dirty();
                            }
                        }
                    }
                }
            }

            let bak_path = env.path("/etc/ipsec-gw/10-cn-domains.conf.full.bak");
            let bak_ok = if bak_path.exists() {
                true
            } else if let Ok(bytes) = fs::read(&conf_path) {
                atomic_io::write_atomic(&bak_path, &bytes, 0o644).is_ok()
            } else {
                false
            };

            if bak_ok && env.is_live && env.is_executable("/usr/sbin/ipsec-gw-update") {
                let mut cmd = Command::new("/usr/sbin/ipsec-gw-update");
                cmd.args(["--dns-only", "--no-restart"])
                    .env("IPSEC_GW_STATE_DIR", "/etc/ipsec-gw")
                    .env("IPSEC_GW_DNS_MODE", "compact")
                    .env("IPSEC_GW_CN_DNS", &cur_dns)
                    .stdin(Stdio::null())
                    .stdout(Stdio::null())
                    .stderr(Stdio::null());
                if cmd.status().is_ok_and(|s| s.success()) {
                    compacted = true;
                }
            } else if bak_ok && !env.is_live {
                compacted = true;
            }
        }
    }

    // Clamp dnsmasq cachesize <= 2000 ONLY when compact migration actually ran OR on a
    // pre-4.0.2 enabled IPsec-GW device that had never received dns_mode='compact' yet!
    // Post-4.0.2 / v5.0.7–v5.0.10 devices with user-raised cachesize (e.g. 4096) are preserved.
    let pre_v402_unmigrated = env.exists("/etc/ipsec-gw/enabled")
        && dns_mode_was_unset
        && sys_opt(env, "ferro402_mem_slim_migrated").as_deref() != Some("1")
        && sys_opt(env, "g100s_wifi_uapsd_v507").as_deref() != Some("1");

    if compacted || pre_v402_unmigrated {
        if env.exists("/etc/config/dhcp") {
            let mut dhcp = env
                .load_uci("dhcp")
                .map_err(|e| format!("S09 load dhcp failed: {e}"))?;
            if let Some(cur) = dhcp
                .get("@dnsmasq[0]", "cachesize")
                .and_then(|v| v.parse::<u32>().ok())
            {
                if cur > 2000 {
                    dhcp.set("@dnsmasq[0]", "cachesize", "2000");
                    dhcp.save_if_dirty()
                        .map_err(|e| format!("S09 commit dhcp failed: {e}"))?;
                }
            }
        }

        // Clamp auxiliary dnsmasq drop-ins (never touching 00-ai-overseas.conf / 10-cn-domains.conf)
        if let Ok(entries) = fs::read_dir(env.path("/etc/ipsec-gw/dnsmasq.d")) {
            for ent in entries.flatten() {
                let path = ent.path();
                let is_file = fs::symlink_metadata(&path)
                    .map(|m| m.is_file())
                    .unwrap_or(false);
                if !is_file {
                    continue;
                }
                let fname = ent.file_name();
                let Some(name) = fname.to_str() else {
                    continue;
                };
                if !name.ends_with(".conf")
                    || matches!(name, "00-ai-overseas.conf" | "10-cn-domains.conf")
                {
                    continue;
                }
                if let Ok(txt) = fs::read_to_string(&path) {
                    if let Some(patched) = clamp_dropin_cache_size(&txt, 2000) {
                        let _ = atomic_io::write_atomic_str(&path, &patched, 0o644);
                    }
                }
            }
        }
    }

    Ok(())
}

fn extract_cn_dns_from_dnsmasq(text: &str) -> Option<String> {
    for line in text.lines() {
        let t = line.trim();
        if let Some(rest) = t.strip_prefix("server=/") {
            if let Some((_, ip_part)) = rest.split_once('/') {
                let ip = ip_part.trim();
                if !ip.is_empty() && !ip.contains('/') && !ip.contains(char::is_whitespace) {
                    return Some(ip.to_string());
                }
            }
        }
    }
    None
}

fn clamp_dropin_cache_size(text: &str, max_val: u32) -> Option<String> {
    let mut changed = false;
    let mut out = Vec::new();
    for raw in text.lines() {
        let line = raw.strip_suffix('\r').unwrap_or(raw);
        let trimmed = line.trim_start();
        if let Some(val_str) = trimmed.strip_prefix("cache-size=") {
            let digits: String = val_str.chars().take_while(|c| c.is_ascii_digit()).collect();
            if let Ok(n) = digits.parse::<u32>() {
                if n > max_val {
                    let prefix_len = line.len() - trimmed.len();
                    let rest = &val_str[digits.len()..];
                    out.push(format!("{}cache-size={max_val}{rest}", &line[..prefix_len]));
                    changed = true;
                    continue;
                }
            }
        }
        out.push(line.to_string());
    }
    if changed {
        let mut s = out.join("\n");
        s.push('\n');
        Some(s)
    } else {
        None
    }
}

/// S10 — `wan_ports_fw4_include`:
/// Enable `zx279133-wan-ports` (respecting `10_disable_services`) and register
/// `firewall.zx279133_wan_ports` include.
pub fn step_s10_wan_ports_fw4_include(env: &Env) -> Result<(), String> {
    if sys_opt(env, "zx279133_wan_ports_init").as_deref() == Some("1") {
        return Ok(());
    }
    if env.is_executable("/etc/init.d/zx279133-wan-ports") {
        env.service_enable("zx279133-wan-ports");
    }
    if env.exists("/etc/config/firewall")
        && (env.exists("/etc/init.d/zx279133-wan-ports")
            || env.exists("/usr/share/zx279133/fw4-wan-ports.sh"))
    {
        let mut fw = env
            .load_uci("firewall")
            .map_err(|e| format!("S10 load firewall failed: {e}"))?;
        fw.ensure_named_section("include", "zx279133_wan_ports");
        fw.set("zx279133_wan_ports", "type", "script");
        fw.set(
            "zx279133_wan_ports",
            "path",
            "/usr/share/zx279133/fw4-wan-ports.sh",
        );
        fw.set("zx279133_wan_ports", "fw4_compatible", "1");
        fw.save_if_dirty()
            .map_err(|e| format!("S10 commit firewall failed: {e}"))?;
    }
    Ok(())
}

/// S11 — `ferro_apid_uhttpd_baseline`:
/// One-time `uhttpd.main` `/api` UDS proxy, pure FerroOS `home='/www'` cleanup,
/// and `uhttpd.defaults.commonname='FerroOS'`. (HTTP-mode disablement is handled
/// unconditionally on every boot/upgrade by R7 `uhttpd_http_mode_reconcile`.)
pub fn step_s11_ferro_apid_uhttpd_baseline(env: &Env) -> Result<(), String> {
    let _ = atomic_io::ensure_dir(&env.path("/www/ferro"), 0o755);
    let _ = atomic_io::ensure_dir(&env.path("/run/ferro"), 0o750);

    if sys_opt(env, "ferro_apid_uhttpd_init").as_deref() == Some("1") {
        return Ok(());
    }
    if !env.exists("/etc/config/uhttpd") {
        return Ok(());
    }
    let mut uh = env
        .load_uci("uhttpd")
        .map_err(|e| format!("S11 load uhttpd failed: {e}"))?;

    if uh.resolve_section("main").is_some() {
        const PROXY_ENTRY: &str = "/api=unix:/run/ferro/apid.sock";
        const LEGACY_V2: &str = "/api/v2=unix:/run/ferro/apid.sock";
        const LEGACY_APPS: &str = "/apps=http://127.0.0.1:19290";

        let mut prefixes: Vec<String> = uh
            .get_list("main", "proxy_prefix")
            .into_iter()
            .map(str::to_string)
            .collect();
        if prefixes.is_empty() {
            if let Some(single) = uh.get("main", "proxy_prefix") {
                for tok in single.split_whitespace() {
                    prefixes.push(tok.to_string());
                }
            }
        }
        prefixes.retain(|p| p != LEGACY_V2 && p != LEGACY_APPS);
        if !prefixes.iter().any(|p| p == PROXY_ENTRY) {
            prefixes.push(PROXY_ENTRY.to_string());
        }
        let refs: Vec<&str> = prefixes.iter().map(String::as_str).collect();
        uh.set_list("main", "proxy_prefix", &refs);

        if !env.exists("/www/cgi-bin/luci") && env.exists("/www/ferro/index.html") {
            uh.set("main", "home", "/www");
            uh.set("main", "index_page", "index.html");
            uh.set("main", "no_dirlists", "1");
            uh.delete_option("main", "error_page");
            uh.delete_option("main", "cgi_prefix");
            uh.delete_option("main", "lua_prefix");
            uh.delete_option("main", "ubus_prefix");
        }
    }

    if uh.get("defaults", "commonname") == Some("iStoreOS") {
        uh.set("defaults", "commonname", "FerroOS");
    }

    uh.save_if_dirty()
        .map_err(|e| format!("S11 commit uhttpd failed: {e}"))?;
    Ok(())
}

fn set_if_empty(pkg: &mut UciPackage, sec: &str, key: &str, val: &str) {
    if pkg.get(sec, key).map(str::is_empty).unwrap_or(true) {
        pkg.set(sec, key, val);
    }
}
