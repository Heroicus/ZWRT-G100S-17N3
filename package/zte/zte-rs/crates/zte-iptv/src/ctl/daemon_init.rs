// SPDX-License-Identifier: GPL-2.0-only
//! Pure-Rust init orchestrator for `zte-iptv-omcproxy` and `zte-iptv-msd`:
//! - `zte-iptv-ctl omc-init {triggers|prepare|stop}` (replaces 369L `zte-iptv-omcproxy.init`)
//! - `zte-iptv-ctl msd-init {triggers|prepare|stop}` (replaces 331L `zte-iptv-msd.init`)
//!
//! Enforces strict netdev validation, comprehensive public-WAN blocking across all 3 roles
//! (`mdev`, `idev`, `udev`), content-diffed atomic `.nft` writes (firing `fw4 reload` ONLY
//! when rule bytes actually change), unified sysctl reconciliation, and typed `runtime.cfg`
//! generation for `--from-state`.

use std::fmt::Write as _;
use std::fs;
use std::net::Ipv4Addr;

use zte_sys::sysfs::{read_text, read_trimmed, resolve_path};

use crate::ctl::domain::{
    add_unique_word, is_valid_netdev_name, is_valid_uci_iface_token, parse_bind_cpu_uci,
    parse_msd_port, parse_proc_net_route_default_devs, render_msd_nft_hook, render_omc_nft_hooks,
    sanitize_and_truncate_utf8,
};
use crate::ctl::sys_ops::{
    is_executable, is_offline_sysroot, load_uci_pkg_ro, log_warn_tag, reconcile_iptv_sysctls,
    run_quiet, run_stdout, write_atomic_under_root, write_file_if_changed, write_sysfs_quiet,
    FlockGuard, SysctlReconcileOpts, MSD_LEGACY_NFT_IN, MSD_NFT_IN, MSD_RUNTIME_CFG, MSD_STATE_DIR,
    MSD_STATUS_FILE, OMC_LEGACY_NFT_FWD, OMC_LEGACY_NFT_IN, OMC_NFT_FWD, OMC_NFT_IN,
    OMC_RUNTIME_CFG, OMC_STATE_DIR, OMC_STATUS_FILE,
};
use crate::msd::proto::{format_msd_state, parse_ip_port, round_pow2, MsdConfig};
use crate::omcproxy::proto::{format_omc_state, parse_v6_scope, OmcConfig};

/// Exit code emitted by `{omc,msd}-init prepare` when disabled or standing by (procd must not spawn).
pub const EXIT_STANDBY: i32 = 10;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DaemonInitAction {
    Triggers,
    Prepare,
    Stop,
}

impl DaemonInitAction {
    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "triggers" => Some(Self::Triggers),
            "prepare" => Some(Self::Prepare),
            "stop" => Some(Self::Stop),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PrepareOutcome {
    Ready { netdevs: Vec<String> },
    Standby,
}

#[derive(Debug, Clone, Default)]
pub struct UbusIfaceInfo {
    pub interface: String,
    pub device: String,
    pub l3_device: String,
}

fn fetch_ubus_interfaces() -> Vec<UbusIfaceInfo> {
    let Some(raw) = run_stdout("ubus", &["-S", "call", "network.interface", "dump"]) else {
        return Vec::new();
    };
    parse_ubus_interface_dump(&raw)
}

/// Lightweight parser for `ubus -S call network.interface dump` extracting `(interface, device, l3_device)`.
pub fn parse_ubus_interface_dump(raw: &str) -> Vec<UbusIfaceInfo> {
    let mut out = Vec::new();
    let Ok(val) = ferro_common::json::parse(raw) else {
        return out;
    };
    let Some(arr) = val.get("interface").and_then(|v| v.as_array()) else {
        return out;
    };
    for item in arr {
        let iface = item
            .get("interface")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string();
        if iface.is_empty() {
            continue;
        }
        let device = item
            .get("device")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string();
        let l3_device = item
            .get("l3_device")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string();
        out.push(UbusIfaceInfo {
            interface: iface,
            device,
            l3_device,
        });
    }
    out
}

fn is_iptv_owned_net(name: &str) -> bool {
    matches!(name, "zte_iptv_wan" | "zte_iptv_mcast" | "zte_iptv_lan")
}

fn is_public_wan_name(name: &str) -> bool {
    if name.is_empty() || is_iptv_owned_net(name) {
        return false;
    }
    name == "wan"
        || name.starts_with("wan")
        || name.starts_with("wwan")
        || name.starts_with("pppoe-wan")
}

/// Comprehensive public-WAN detector covering:
/// 1. Interface/device name patterns (`wan`, `wan6`, `wan2`, `wan_eth`, `wwan*`, `pppoe-wan*`)
/// 2. Every UCI `network` interface with `wan*`/`wwan*` name (both `device` and `ifname`)
/// 3. Every UCI `firewall` zone named `wan` (`network` members and direct `device` entries)
/// 4. Every active IPv4 default-route device in `/proc/net/route`
/// 5. Live `ubus` `device` and `l3_device` of all public WAN interfaces
///
/// Explicitly excludes `zte_iptv_*` and `br-iptv` unless directly placed in the public `wan` zone.
pub fn is_public_wan_dev(
    net_hint: Option<&str>,
    dev: &str,
    ubus_ifaces: &[UbusIfaceInfo],
) -> bool {
    if dev.is_empty() {
        return false;
    }
    if let Some(n) = net_hint {
        if is_public_wan_name(n) {
            return true;
        }
    }
    if is_public_wan_name(dev) {
        return true;
    }

    let mut public_wan_nets: Vec<String> = Vec::new();
    let mut public_wan_devs: Vec<String> = Vec::new();

    // 1. Firewall `wan` zone networks & devices
    if let Some(fw) = load_uci_pkg_ro("firewall") {
        for sec in fw.sections_of_type("zone") {
            if sec.get("name") != Some("wan") {
                continue;
            }
            for n in sec.get_list("network") {
                for tok in n.split_whitespace() {
                    if !is_iptv_owned_net(tok) {
                        add_unique_word(&mut public_wan_nets, tok);
                    }
                }
            }
            if let Some(n) = sec.get("network") {
                for tok in n.split_whitespace() {
                    if !is_iptv_owned_net(tok) {
                        add_unique_word(&mut public_wan_nets, tok);
                    }
                }
            }
            for d in sec.get_list("device") {
                for tok in d.split_whitespace() {
                    add_unique_word(&mut public_wan_devs, tok);
                }
            }
            if let Some(d) = sec.get("device") {
                for tok in d.split_whitespace() {
                    add_unique_word(&mut public_wan_devs, tok);
                }
            }
        }
    }

    // 2. UCI network interfaces matching `wan*`/`wwan*` OR in firewall `wan` zone
    if let Some(net) = load_uci_pkg_ro("network") {
        for sec in net.sections_of_type("interface") {
            let Some(name) = sec.name() else {
                continue;
            };
            if is_iptv_owned_net(name) {
                continue;
            }
            let is_wan_sec = is_public_wan_name(name)
                || public_wan_nets.iter().any(|w| w == name);
            if !is_wan_sec {
                continue;
            }
            add_unique_word(&mut public_wan_nets, name);
            if let Some(d) = sec.get("device").filter(|s| !s.is_empty()) {
                add_unique_word(&mut public_wan_devs, d);
            }
            if let Some(d) = sec.get("ifname").filter(|s| !s.is_empty()) {
                for tok in d.split_whitespace() {
                    add_unique_word(&mut public_wan_devs, tok);
                }
            }
        }
    }

    if let Some(n) = net_hint {
        if public_wan_nets.iter().any(|w| w == n) {
            return true;
        }
    }

    // 3. Live ubus device / l3_device for all public WAN interfaces
    for u in ubus_ifaces {
        if public_wan_nets.iter().any(|w| w == &u.interface) || is_public_wan_name(&u.interface) {
            if !u.device.is_empty() {
                add_unique_word(&mut public_wan_devs, &u.device);
            }
            if !u.l3_device.is_empty() {
                add_unique_word(&mut public_wan_devs, &u.l3_device);
            }
        }
    }

    // 4. Kernel default-route devices in /proc/net/route
    if let Some(route_txt) = read_text("/proc/net/route") {
        for d in parse_proc_net_route_default_devs(&route_txt) {
            if d != "br-iptv" && !d.starts_with("zte_iptv") {
                add_unique_word(&mut public_wan_devs, &d);
            }
        }
    }

    public_wan_devs.iter().any(|d| d == dev)
}

/// Resolve a UCI interface name or direct Linux netdev token into `(Option<uci_net>, valid_netdev)`.
fn resolve_net_or_dev(
    token: &str,
    ubus_ifaces: &[UbusIfaceInfo],
) -> Option<(Option<String>, String)> {
    let tok = token.trim();
    if tok.is_empty() || !is_valid_uci_iface_token(tok) {
        return None;
    }

    // 1. Live ubus lookup by interface name
    if let Some(u) = ubus_ifaces.iter().find(|i| i.interface == tok) {
        let cand = if !u.l3_device.is_empty() {
            u.l3_device.as_str()
        } else {
            u.device.as_str()
        };
        if is_valid_netdev_name(cand) && resolve_path(&format!("/sys/class/net/{cand}")).is_dir() {
            return Some((Some(tok.to_string()), cand.to_string()));
        }
    }

    // 2. UCI `network.<tok>.device` / `ifname`
    if let Some(net) = load_uci_pkg_ro("network") {
        if let Some(sec) = net.section_by_name(tok) {
            let dev_opt = sec
                .get("device")
                .filter(|s| !s.is_empty())
                .or_else(|| sec.get("ifname").filter(|s| !s.is_empty()));
            if let Some(dev) = dev_opt {
                if is_valid_netdev_name(dev)
                    && resolve_path(&format!("/sys/class/net/{dev}")).is_dir()
                {
                    return Some((Some(tok.to_string()), dev.to_string()));
                }
            }
        }
    }

    // 3. Direct netdev under `/sys/class/net/<tok>` (strictly validated!)
    if is_valid_netdev_name(tok) && resolve_path(&format!("/sys/class/net/{tok}")).is_dir() {
        return Some((None, tok.to_string()));
    }

    None
}

fn default_fw4_reload() {
    if !is_offline_sysroot() && is_executable("/sbin/fw4") {
        let _ = run_quiet("/sbin/fw4", &["reload"]);
    }
}

fn remove_file_track(abs_path: &str) -> bool {
    let p = resolve_path(abs_path);
    if p.exists() {
        let _ = fs::remove_file(&p);
        true
    } else {
        false
    }
}

fn cleanup_empty_prepend_dirs() {
    for d in [
        "/usr/share/nftables.d/chain-prepend/forward",
        "/usr/share/nftables.d/chain-prepend/input",
        "/usr/share/nftables.d/chain-prepend",
    ] {
        let _ = fs::remove_dir(resolve_path(d));
    }
}

/* ========================= OMCProxy Init ========================= */

fn resolve_auto_omc_uplink_net() -> Option<String> {
    let iptv = load_uci_pkg_ro("zte_iptv")?;
    if iptv.get("main", "enabled") != Some("1") {
        return None;
    }
    let net = load_uci_pkg_ro("network")?;
    if net.section_by_name("zte_iptv_mcast").is_some() {
        return Some("zte_iptv_mcast".to_string());
    }
    if net.section_by_name("zte_iptv_wan").is_some() {
        return Some("zte_iptv_wan".to_string());
    }
    let mode = iptv.get("main", "mode").unwrap_or("");
    let bridge_ipoe = iptv.get("main", "bridge_router_ipoe").unwrap_or("0") == "1";
    if mode == "ipoe_bridge" && !bridge_ipoe && net.section_by_name("zte_iptv_lan").is_some() {
        return Some("zte_iptv_lan".to_string());
    }
    None
}

fn read_pkg_words(pkg: &ferro_common::uci::UciPackage, sec: &str, key: &str) -> Vec<String> {
    let list = pkg.get_list(sec, key);
    if !list.is_empty() {
        return list
            .into_iter()
            .flat_map(|s| s.split_whitespace())
            .map(String::from)
            .collect();
    }
    pkg.get(sec, key)
        .map(|s| s.split_whitespace().map(String::from).collect())
        .unwrap_or_default()
}

/// Emit `omc-init triggers` lines: EMPTY when disabled (zero `network` reload trigger!),
/// `cfg:network` + `if:<net>` lines when enabled.
pub fn omc_init_triggers() -> String {
    let Some(omc) = load_uci_pkg_ro("zte_omcproxy") else {
        return String::new();
    };
    if omc.get("main", "enabled") != Some("1") {
        return String::new();
    }

    let mut out = String::from("cfg:network\n");
    let mut ifaces: Vec<String> = Vec::new();

    let uplink = omc
        .get("main", "uplink")
        .filter(|s| !s.is_empty())
        .unwrap_or("auto");
    if uplink == "auto" {
        for n in ["zte_iptv_mcast", "zte_iptv_wan", "zte_iptv_lan"] {
            add_unique_word(&mut ifaces, n);
        }
    } else if is_valid_uci_iface_token(uplink) {
        add_unique_word(&mut ifaces, uplink);
    }

    if let Some(igmp_up) = omc.get("main", "igmp_uplink").filter(|s| !s.is_empty() && *s != "auto") {
        if is_valid_uci_iface_token(igmp_up) {
            add_unique_word(&mut ifaces, igmp_up);
        }
    }

    let mut downlinks = read_pkg_words(&omc, "main", "downlink");
    if downlinks.is_empty() {
        downlinks.push("lan".to_string());
    }
    for dl in &downlinks {
        if is_valid_uci_iface_token(dl) {
            add_unique_word(&mut ifaces, dl);
        }
    }

    for n in ifaces {
        let _ = writeln!(out, "if:{n}");
    }
    out
}

fn remove_omc_hooks_and_state(on_fw4_reload: &mut dyn FnMut()) -> bool {
    let mut removed = false;
    removed |= remove_file_track(OMC_LEGACY_NFT_IN);
    removed |= remove_file_track(OMC_LEGACY_NFT_FWD);
    cleanup_empty_prepend_dirs();
    removed |= remove_file_track(OMC_NFT_IN);
    removed |= remove_file_track(OMC_NFT_FWD);
    let _ = fs::remove_dir_all(resolve_path(OMC_STATE_DIR));
    if removed {
        on_fw4_reload();
    }
    removed
}

pub fn omc_init_stop_with(on_fw4_reload: &mut dyn FnMut()) -> i32 {
    let _lock = match FlockGuard::acquire() {
        Ok(g) => g,
        Err(_) => return 1,
    };
    let _ = remove_omc_hooks_and_state(on_fw4_reload);
    0
}

pub fn omc_init_prepare_with(
    ubus_ifaces: &[UbusIfaceInfo],
    on_fw4_reload: &mut dyn FnMut(),
) -> Result<PrepareOutcome, String> {
    let _lock = FlockGuard::acquire()?;
    let Some(omc) = load_uci_pkg_ro("zte_omcproxy") else {
        remove_omc_hooks_and_state(on_fw4_reload);
        return Ok(PrepareOutcome::Standby);
    };
    if omc.get("main", "enabled") != Some("1") {
        remove_omc_hooks_and_state(on_fw4_reload);
        return Ok(PrepareOutcome::Standby);
    }

    let uplink_cfg = omc
        .get("main", "uplink")
        .filter(|s| !s.is_empty())
        .unwrap_or("auto");
    let uplink_tok = if uplink_cfg == "auto" {
        match resolve_auto_omc_uplink_net() {
            Some(n) => n,
            None => {
                remove_omc_hooks_and_state(on_fw4_reload);
                return Ok(PrepareOutcome::Standby);
            }
        }
    } else {
        uplink_cfg.to_string()
    };

    let Some((up_net, up_dev)) = resolve_net_or_dev(&uplink_tok, ubus_ifaces) else {
        remove_omc_hooks_and_state(on_fw4_reload);
        log_warn_tag(
            "zte-iptv-omcproxy",
            &format!("Uplink {uplink_tok} is not ready or invalid; standing by"),
        );
        return Ok(PrepareOutcome::Standby);
    };

    if is_public_wan_dev(up_net.as_deref(), &up_dev, ubus_ifaces) {
        remove_omc_hooks_and_state(on_fw4_reload);
        log_warn_tag(
            "zte-iptv-omcproxy",
            &format!("Refusing to bind multicast proxy uplink to public WAN device ({up_dev})"),
        );
        return Ok(PrepareOutcome::Standby);
    }

    let mut igmp_up_net: Option<String> = None;
    let mut igmp_up_dev = String::new();
    if let Some(igmp_tok) = omc
        .get("main", "igmp_uplink")
        .filter(|s| !s.is_empty() && *s != "auto")
    {
        let Some((inet, idev)) = resolve_net_or_dev(igmp_tok, ubus_ifaces) else {
            remove_omc_hooks_and_state(on_fw4_reload);
            log_warn_tag(
                "zte-iptv-omcproxy",
                &format!("IGMP uplink {igmp_tok} is not ready or invalid; standing by"),
            );
            return Ok(PrepareOutcome::Standby);
        };
        if is_public_wan_dev(inet.as_deref(), &idev, ubus_ifaces) {
            remove_omc_hooks_and_state(on_fw4_reload);
            log_warn_tag(
                "zte-iptv-omcproxy",
                &format!("Refusing to bind IGMP uplink to public WAN device ({idev})"),
            );
            return Ok(PrepareOutcome::Standby);
        }
        if idev != up_dev {
            igmp_up_net = inet;
            igmp_up_dev = idev;
        }
    }

    let mut raw_dls = read_pkg_words(&omc, "main", "downlink");
    if raw_dls.is_empty() {
        raw_dls.push("lan".to_string());
    }
    let mut down_devs: Vec<String> = Vec::new();
    for dl in &raw_dls {
        let Some((_dnet, ddev)) = resolve_net_or_dev(dl, ubus_ifaces) else {
            continue;
        };
        if ddev == up_dev || (!igmp_up_dev.is_empty() && ddev == igmp_up_dev) {
            continue;
        }
        add_unique_word(&mut down_devs, &ddev);
    }
    if down_devs.is_empty() {
        remove_omc_hooks_and_state(on_fw4_reload);
        log_warn_tag(
            "zte-iptv-omcproxy",
            &format!("No distinct ready downstream interfaces vs uplink ({up_dev})"),
        );
        return Ok(PrepareOutcome::Standby);
    }

    let igmp_ver = omc.get("main", "igmp_version").unwrap_or("2");
    let quickleave = omc.get("main", "quickleave").unwrap_or("1") == "1";
    let qint: i32 = omc
        .get("main", "query_interval")
        .and_then(|s| s.parse().ok())
        .unwrap_or(60)
        .clamp(10, 600);
    let robust: i32 = omc
        .get("main", "robustness")
        .and_then(|s| s.parse().ok())
        .unwrap_or(2)
        .clamp(1, 7);
    let v6_scope = omc.get("main", "ipv6_scope").unwrap_or("none");
    let snoop_guard = omc.get("main", "snooping_guard").unwrap_or("1") == "1";

    // Collect underlying L2 devices for PPPoE/stacked uplinks
    let net_pkg = load_uci_pkg_ro("network");
    let up_l2 = up_net
        .as_deref()
        .and_then(|n| net_pkg.as_ref()?.get(n, "device"))
        .filter(|d| *d != up_dev && is_valid_netdev_name(d))
        .map(String::from);
    let igmp_l2 = igmp_up_net
        .as_deref()
        .and_then(|n| net_pkg.as_ref()?.get(n, "device"))
        .filter(|d| *d != igmp_up_dev && is_valid_netdev_name(d))
        .map(String::from);

    let mut all_igmp_devs: Vec<String> = Vec::new();
    add_unique_word(&mut all_igmp_devs, &up_dev);
    if let Some(ref d) = up_l2 {
        add_unique_word(&mut all_igmp_devs, d);
    }
    if !igmp_up_dev.is_empty() {
        add_unique_word(&mut all_igmp_devs, &igmp_up_dev);
    }
    if let Some(ref d) = igmp_l2 {
        add_unique_word(&mut all_igmp_devs, d);
    }
    for d in &down_devs {
        add_unique_word(&mut all_igmp_devs, d);
    }

    // Kernel sysctl reconciliation (NEVER writes default/rp_filter!)
    write_sysfs_quiet("/proc/sys/net/ipv4/igmp_max_memberships", "256");
    let rp_refs: Vec<&str> = all_igmp_devs.iter().map(String::as_str).collect();
    let dl_refs: Vec<&str> = down_devs.iter().map(String::as_str).collect();
    reconcile_iptv_sysctls(&SysctlReconcileOpts {
        extra_rp_devs: &rp_refs,
        igmp_devs: &rp_refs,
        omc_down_bridges: &dl_refs,
        omc_snooping_guard: snoop_guard,
        apply_bridge_flags: false,
    });

    // Content-diffed atomic nftables hooks (fire fw4 reload ONLY if bytes changed!)
    let mut nft_changed = false;
    nft_changed |= remove_file_track(OMC_LEGACY_NFT_IN);
    nft_changed |= remove_file_track(OMC_LEGACY_NFT_FWD);
    cleanup_empty_prepend_dirs();

    let (in_nft, fwd_nft) = render_omc_nft_hooks(
        &up_dev,
        &down_devs,
        v6_scope,
        if igmp_up_dev.is_empty() {
            None
        } else {
            Some(igmp_up_dev.as_str())
        },
    )
    .ok_or_else(|| "invalid netdev name in omcproxy nftables generation".to_string())?;

    nft_changed |= write_file_if_changed(OMC_NFT_IN, &in_nft, 0o644)?;
    nft_changed |= write_file_if_changed(OMC_NFT_FWD, &fwd_nft, 0o644)?;
    if nft_changed {
        on_fw4_reload();
    }

    // Write typed runtime.cfg for `--from-state`
    let cfg = OmcConfig {
        up_name: up_dev.clone(),
        igmp_up_name: igmp_up_dev.clone(),
        down_names: down_devs.clone(),
        quickleave,
        force_igmpv2: igmp_ver == "2",
        query_interval: qint,
        robustness: robust,
        ipv6_min_scope: parse_v6_scope(v6_scope),
        status_path: OMC_STATUS_FILE.to_string(),
    };
    write_atomic_under_root(OMC_RUNTIME_CFG, &format_omc_state(&cfg), 0o644)?;

    let mut netdevs = vec![up_dev];
    if !igmp_up_dev.is_empty() {
        add_unique_word(&mut netdevs, &igmp_up_dev);
    }
    for d in down_devs {
        add_unique_word(&mut netdevs, &d);
    }
    Ok(PrepareOutcome::Ready { netdevs })
}

/* ========================= MSD Init ========================= */

fn resolve_auto_msd_mcast_dev(ubus_ifaces: &[UbusIfaceInfo]) -> Option<(Option<String>, String)> {
    let iptv = load_uci_pkg_ro("zte_iptv")?;
    if iptv.get("main", "enabled") != Some("1") {
        return None;
    }
    let net = load_uci_pkg_ro("network")?;
    if net.section_by_name("zte_iptv_mcast").is_some() {
        if let Some(pair) = resolve_net_or_dev("zte_iptv_mcast", ubus_ifaces) {
            return Some(pair);
        }
    }
    if net.section_by_name("zte_iptv_wan").is_some() {
        if let Some(pair) = resolve_net_or_dev("zte_iptv_wan", ubus_ifaces) {
            return Some(pair);
        }
    }
    let mode = iptv.get("main", "mode").unwrap_or("");
    if mode == "ipoe_bridge" && resolve_path("/sys/class/net/br-iptv").is_dir() {
        return Some((Some("zte_iptv_lan".to_string()), "br-iptv".to_string()));
    }
    None
}

fn resolve_auto_msd_ucast_dev(ubus_ifaces: &[UbusIfaceInfo]) -> Option<(Option<String>, String)> {
    let iptv = load_uci_pkg_ro("zte_iptv")?;
    if iptv.get("main", "enabled") != Some("1") {
        return None;
    }
    let net = load_uci_pkg_ro("network")?;
    if net.section_by_name("zte_iptv_wan").is_some() {
        return resolve_net_or_dev("zte_iptv_wan", ubus_ifaces);
    }
    None
}

/// Emit `msd-init triggers` lines: EMPTY when disabled (zero `network` reload trigger!),
/// `cfg:network` + `if:<net>` (including custom `mcast_iface`/`igmp_iface`/`ucast_iface`) when enabled.
pub fn msd_init_triggers() -> String {
    let Some(msd) = load_uci_pkg_ro("zte_msd") else {
        return String::new();
    };
    if msd.get("main", "enabled") != Some("1") {
        return String::new();
    }

    let mut out = String::from("cfg:network\n");
    let mut ifaces: Vec<String> = Vec::new();

    let mcast_tok = msd
        .get("main", "mcast_iface")
        .filter(|s| !s.is_empty())
        .unwrap_or("auto");
    if mcast_tok == "auto" {
        for n in ["zte_iptv_mcast", "zte_iptv_wan", "zte_iptv_lan"] {
            add_unique_word(&mut ifaces, n);
        }
    } else if is_valid_uci_iface_token(mcast_tok) {
        add_unique_word(&mut ifaces, mcast_tok);
    }

    if let Some(igmp_tok) = msd
        .get("main", "igmp_iface")
        .filter(|s| !s.is_empty() && *s != "auto")
    {
        if is_valid_uci_iface_token(igmp_tok) {
            add_unique_word(&mut ifaces, igmp_tok);
        }
    }

    let ucast_tok = msd
        .get("main", "ucast_iface")
        .filter(|s| !s.is_empty())
        .unwrap_or("auto");
    if ucast_tok == "auto" {
        add_unique_word(&mut ifaces, "zte_iptv_wan");
    } else if is_valid_uci_iface_token(ucast_tok) {
        add_unique_word(&mut ifaces, ucast_tok);
    }

    match msd.get("main", "bind_scope").unwrap_or("all") {
        "lan" => add_unique_word(&mut ifaces, "lan"),
        "iptv" => add_unique_word(&mut ifaces, "zte_iptv_lan"),
        _ => {}
    }

    for n in ifaces {
        let _ = writeln!(out, "if:{n}");
    }
    out
}

fn remove_msd_hooks_and_state(on_fw4_reload: &mut dyn FnMut()) -> bool {
    let mut removed = false;
    removed |= remove_file_track(MSD_LEGACY_NFT_IN);
    cleanup_empty_prepend_dirs();
    removed |= remove_file_track(MSD_NFT_IN);
    let _ = fs::remove_dir_all(resolve_path(MSD_STATE_DIR));
    if removed {
        on_fw4_reload();
    }
    removed
}

pub fn msd_init_stop_with(on_fw4_reload: &mut dyn FnMut()) -> i32 {
    let _lock = match FlockGuard::acquire() {
        Ok(g) => g,
        Err(_) => return 1,
    };
    let _ = remove_msd_hooks_and_state(on_fw4_reload);
    0
}

/// Strictly resolve `bind_scope` (`all`, `lan`, `iptv`) to a validated IPv4 address.
/// Fails closed (`Err`) on invalid/missing LAN or IPTV IP — NEVER silently falls back to `0.0.0.0`!
pub fn resolve_msd_bind_ip(bind_scope: &str) -> Result<Ipv4Addr, String> {
    match bind_scope {
        "lan" => {
            let net = load_uci_pkg_ro("network")
                .ok_or_else(|| "bind_scope=lan: /etc/config/network unreadable".to_string())?;
            let raw = net
                .get("lan", "ipaddr")
                .or_else(|| net.get_list("lan", "ipaddr").into_iter().next())
                .ok_or_else(|| "bind_scope=lan: network.lan.ipaddr is missing".to_string())?;
            // Reject multi-IP scalar or non-IPv4 strictly; strip optional single `/prefix`.
            let trimmed = raw.trim();
            if trimmed.contains(char::is_whitespace) {
                return Err(format!(
                    "bind_scope=lan: ambiguous multi-IP network.lan.ipaddr '{trimmed}'"
                ));
            }
            let ip_part = trimmed.split('/').next().unwrap_or("");
            ip_part
                .parse::<Ipv4Addr>()
                .map_err(|_| format!("bind_scope=lan: invalid IPv4 '{trimmed}'"))
        }
        "iptv" => {
            let iptv = load_uci_pkg_ro("zte_iptv")
                .ok_or_else(|| "bind_scope=iptv: /etc/config/zte_iptv unreadable".to_string())?;
            let raw = iptv
                .get("main", "lan_ipaddr")
                .filter(|s| !s.is_empty())
                .ok_or_else(|| "bind_scope=iptv: zte_iptv.main.lan_ipaddr is missing".to_string())?;
            let trimmed = raw.trim();
            if trimmed.contains(char::is_whitespace) {
                return Err(format!(
                    "bind_scope=iptv: invalid zte_iptv.main.lan_ipaddr '{trimmed}'"
                ));
            }
            let ip_part = trimmed.split('/').next().unwrap_or("");
            ip_part
                .parse::<Ipv4Addr>()
                .map_err(|_| format!("bind_scope=iptv: invalid IPv4 '{trimmed}'"))
        }
        _ => Ok(Ipv4Addr::UNSPECIFIED),
    }
}

pub fn msd_init_prepare_with(
    ubus_ifaces: &[UbusIfaceInfo],
    on_fw4_reload: &mut dyn FnMut(),
) -> Result<PrepareOutcome, String> {
    let _lock = FlockGuard::acquire()?;
    let Some(msd) = load_uci_pkg_ro("zte_msd") else {
        remove_msd_hooks_and_state(on_fw4_reload);
        return Ok(PrepareOutcome::Standby);
    };
    if msd.get("main", "enabled") != Some("1") {
        remove_msd_hooks_and_state(on_fw4_reload);
        return Ok(PrepareOutcome::Standby);
    }

    let port = parse_msd_port(msd.get("main", "port"));
    let bind_scope = msd.get("main", "bind_scope").unwrap_or("all");
    let mcast_tok = msd
        .get("main", "mcast_iface")
        .filter(|s| !s.is_empty())
        .unwrap_or("auto");
    let igmp_tok = msd
        .get("main", "igmp_iface")
        .filter(|s| !s.is_empty())
        .unwrap_or("auto");
    let ucast_tok = msd
        .get("main", "ucast_iface")
        .filter(|s| !s.is_empty())
        .unwrap_or("auto");

    let profile = msd.get("main", "profile").unwrap_or("4k_stable");
    let mut ring_kb: usize = msd
        .get("main", "ring_buffer_kb")
        .and_then(|s| s.parse().ok())
        .unwrap_or(2048);
    let mut precache_kb: usize = msd
        .get("main", "precache_kb")
        .and_then(|s| s.parse().ok())
        .unwrap_or(512);
    let mut rcvbuf_kb: usize = msd
        .get("main", "rcvbuf_kb")
        .and_then(|s| s.parse().ok())
        .unwrap_or(1024);
    if profile == "4k_stable" {
        ring_kb = 4096;
        precache_kb = 512;
        rcvbuf_kb = 1024;
    } else if profile == "fast_zap" {
        ring_kb = 2048;
        precache_kb = 128;
        rcvbuf_kb = 1024;
    }

    let max_clients: usize = msd
        .get("main", "max_clients")
        .and_then(|s| s.parse::<usize>().ok())
        .unwrap_or(16)
        .clamp(1, 128);
    let drop_slow = msd.get("main", "drop_slow_clients").unwrap_or("1") == "1";
    let rejoin_sec: i32 = msd
        .get("main", "rejoin_time")
        .and_then(|s| s.parse().ok())
        .unwrap_or(0)
        .max(0);
    let en_fcc = msd.get("main", "enable_fcc").unwrap_or("1") == "1";
    let def_fcc_raw = msd.get("main", "default_fcc").unwrap_or("");
    let fcc_timeout_ms: u32 = msd
        .get("main", "fcc_timeout_ms")
        .and_then(|s| s.parse().ok())
        .unwrap_or(4000)
        .max(1000);
    let en_rtsp = msd.get("main", "enable_rtsp").unwrap_or("1") == "1";
    let rtsp_ua_clean = sanitize_and_truncate_utf8(
        msd.get("main", "rtsp_user_agent").unwrap_or("Lavf/60.16.100"),
        95,
    );
    let rtsp_ua = if rtsp_ua_clean.is_empty() {
        "Lavf/60.16.100".to_string()
    } else {
        rtsp_ua_clean
    };
    let token = sanitize_and_truncate_utf8(msd.get("main", "token").unwrap_or(""), 95);
    let bind_cpu = parse_bind_cpu_uci(msd.get("main", "bind_cpu").unwrap_or("0"));

    // Resolve and guard ALL 3 roles (mdev, idev, udev) against public WANs!
    let mut mcast_dev = String::new();
    let mcast_pair = if mcast_tok == "auto" {
        resolve_auto_msd_mcast_dev(ubus_ifaces)
    } else {
        resolve_net_or_dev(mcast_tok, ubus_ifaces)
    };
    if let Some((mnet, mdev)) = mcast_pair {
        if is_public_wan_dev(mnet.as_deref(), &mdev, ubus_ifaces) {
            log_warn_tag(
                "zte-iptv-msd",
                &format!("Refusing to bind multicast input to public WAN device ({mdev})"),
            );
        } else {
            mcast_dev = mdev;
        }
    }

    // Explicit unready ucast_iface MUST NOT silently fall back onto mcast_dev!
    let mut ucast_dev = String::new();
    let ucast_pair = if ucast_tok == "auto" {
        resolve_auto_msd_ucast_dev(ubus_ifaces)
    } else {
        resolve_net_or_dev(ucast_tok, ubus_ifaces)
    };
    if let Some((unet, udev)) = ucast_pair {
        if is_public_wan_dev(unet.as_deref(), &udev, ubus_ifaces) {
            log_warn_tag(
                "zte-iptv-msd",
                &format!("Refusing to bind unicast/FCC input to public WAN device ({udev})"),
            );
        } else {
            ucast_dev = udev;
        }
    } else if ucast_tok != "auto" {
        log_warn_tag(
            "zte-iptv-msd",
            &format!("Configured unicast interface ({ucast_tok}) not ready; not falling back to multicast interface"),
        );
    }

    let mut igmp_dev = String::new();
    if igmp_tok != "auto" {
        if is_public_wan_name(igmp_tok) {
            log_warn_tag(
                "zte-iptv-msd",
                &format!("Refusing to bind IGMP upstream to public WAN interface ({igmp_tok})"),
            );
        } else if let Some((inet, idev)) = resolve_net_or_dev(igmp_tok, ubus_ifaces) {
            if is_public_wan_dev(inet.as_deref(), &idev, ubus_ifaces) {
                log_warn_tag(
                    "zte-iptv-msd",
                    &format!("Refusing to bind IGMP upstream to public WAN device ({idev})"),
                );
            } else {
                igmp_dev = idev;
            }
        } else {
            log_warn_tag(
                "zte-iptv-msd",
                &format!("Configured IGMP interface ({igmp_tok}) not ready; using multicast interface"),
            );
        }
    }

    if mcast_dev.is_empty() && ucast_dev.is_empty() {
        remove_msd_hooks_and_state(on_fw4_reload);
        return Ok(PrepareOutcome::Standby);
    }

    // Strict bind_scope IP resolution (FAIL CLOSED on invalid LAN/IPTV IP!)
    let bind_ip = match resolve_msd_bind_ip(bind_scope) {
        Ok(ip) => ip,
        Err(msg) => {
            remove_msd_hooks_and_state(on_fw4_reload);
            log_warn_tag("zte-iptv-msd", &msg);
            return Err(msg);
        }
    };

    // Kernel sysctl reconciliation (NEVER writes default/rp_filter!)
    write_sysfs_quiet("/proc/sys/net/ipv4/igmp_max_memberships", "256");
    let rmem_need = (rcvbuf_kb.max(128) * 1024 * 2) as u64;
    for path in ["/proc/sys/net/core/rmem_max", "/proc/sys/net/core/wmem_max"] {
        if let Some(cur) = read_trimmed(path).and_then(|s| s.parse::<u64>().ok()) {
            if cur < rmem_need {
                write_sysfs_quiet(path, &rmem_need.to_string());
            }
        }
    }

    let mut rp_devs: Vec<&str> = Vec::new();
    if !mcast_dev.is_empty() {
        rp_devs.push(mcast_dev.as_str());
    }
    if !igmp_dev.is_empty() {
        rp_devs.push(igmp_dev.as_str());
    }
    if !ucast_dev.is_empty() {
        rp_devs.push(ucast_dev.as_str());
    }
    let eff_igmp_dev = if !igmp_dev.is_empty() {
        igmp_dev.as_str()
    } else {
        mcast_dev.as_str()
    };
    let igmp_devs: Vec<&str> = if eff_igmp_dev.is_empty() {
        Vec::new()
    } else {
        vec![eff_igmp_dev]
    };

    reconcile_iptv_sysctls(&SysctlReconcileOpts {
        extra_rp_devs: &rp_devs,
        igmp_devs: &igmp_devs,
        omc_down_bridges: &[],
        omc_snooping_guard: false,
        apply_bridge_flags: false,
    });

    // Content-diffed atomic nftables hook (FCC range 32000-51999; fire fw4 reload ONLY if changed!)
    let mut nft_changed = false;
    nft_changed |= remove_file_track(MSD_LEGACY_NFT_IN);
    cleanup_empty_prepend_dirs();

    let nft_opt = render_msd_nft_hook(
        if mcast_dev.is_empty() {
            None
        } else {
            Some(mcast_dev.as_str())
        },
        if ucast_dev.is_empty() {
            None
        } else {
            Some(ucast_dev.as_str())
        },
        en_fcc,
        if igmp_dev.is_empty() {
            None
        } else {
            Some(igmp_dev.as_str())
        },
    );
    match nft_opt {
        Some(content) => {
            nft_changed |= write_file_if_changed(MSD_NFT_IN, &content, 0o644)?;
        }
        None => {
            nft_changed |= remove_file_track(MSD_NFT_IN);
        }
    }
    if nft_changed {
        on_fw4_reload();
    }

    let (def_fcc_addr, def_fcc_port) = match parse_ip_port(def_fcc_raw) {
        Some((ip, p)) => (Some(ip), p),
        None => (None, 0),
    };
    let ring_bytes = round_pow2(ring_kb.clamp(256, 32768) * 1024);
    let precache_bytes = (precache_kb * 1024).min(ring_bytes / 2);

    let cfg = MsdConfig {
        bind_ip: bind_ip.to_string(),
        bind_port: port,
        mcast_ifname: mcast_dev.clone(),
        igmp_ifname: igmp_dev.clone(),
        ucast_ifname: ucast_dev.clone(),
        ring_bytes,
        precache_bytes,
        rcvbuf_bytes: (rcvbuf_kb.max(128) * 1024) as i32,
        max_clients,
        drop_slow,
        rejoin_sec,
        enable_fcc: en_fcc,
        def_fcc_addr,
        def_fcc_port,
        fcc_timeout_ms,
        enable_rtsp: en_rtsp,
        rtsp_ua,
        token,
        status_path: MSD_STATUS_FILE.to_string(),
        bind_cpu,
    };
    write_atomic_under_root(MSD_RUNTIME_CFG, &format_msd_state(&cfg), 0o640)?;

    let mut netdevs = Vec::new();
    if !mcast_dev.is_empty() {
        add_unique_word(&mut netdevs, &mcast_dev);
    }
    if !igmp_dev.is_empty() {
        add_unique_word(&mut netdevs, &igmp_dev);
    }
    if !ucast_dev.is_empty() {
        add_unique_word(&mut netdevs, &ucast_dev);
    }
    Ok(PrepareOutcome::Ready { netdevs })
}

/* ========================= CLI Entrypoints ========================= */

pub fn run_omc_init(action: DaemonInitAction) -> i32 {
    match action {
        DaemonInitAction::Triggers => {
            let out = omc_init_triggers();
            if !out.is_empty() {
                print!("{out}");
            }
            0
        }
        DaemonInitAction::Stop => omc_init_stop_with(&mut default_fw4_reload),
        DaemonInitAction::Prepare => {
            let ubus = fetch_ubus_interfaces();
            match omc_init_prepare_with(&ubus, &mut default_fw4_reload) {
                Ok(PrepareOutcome::Ready { netdevs }) => {
                    println!("{}", netdevs.join(" "));
                    0
                }
                Ok(PrepareOutcome::Standby) => EXIT_STANDBY,
                Err(_) => 1,
            }
        }
    }
}

pub fn run_msd_init(action: DaemonInitAction) -> i32 {
    match action {
        DaemonInitAction::Triggers => {
            let out = msd_init_triggers();
            if !out.is_empty() {
                print!("{out}");
            }
            0
        }
        DaemonInitAction::Stop => msd_init_stop_with(&mut default_fw4_reload),
        DaemonInitAction::Prepare => {
            let ubus = fetch_ubus_interfaces();
            match msd_init_prepare_with(&ubus, &mut default_fw4_reload) {
                Ok(PrepareOutcome::Ready { netdevs }) => {
                    println!("{}", netdevs.join(" "));
                    0
                }
                Ok(PrepareOutcome::Standby) => EXIT_STANDBY,
                Err(_) => EXIT_STANDBY,
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::{Path, PathBuf};
    use std::process::Command;
    use std::sync::atomic::{AtomicU64, Ordering};

    static TMP_SEQ: AtomicU64 = AtomicU64::new(0);

    fn make_isolated_sysroot(tag: &str) -> PathBuf {
        let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let root = std::env::temp_dir().join(format!(
            "zte-iptv-init-{tag}-{}-{seq}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(root.join("etc/config")).unwrap();
        fs::create_dir_all(root.join("var/lock")).unwrap();
        fs::create_dir_all(root.join("sys/class/net")).unwrap();
        fs::create_dir_all(root.join("proc/net")).unwrap();
        root
    }

    fn run_in_isolated_sysroot(test_full_name: &str, tag: &str, body: impl FnOnce(&Path)) {
        if std::env::var_os("ZTE_IPTV_INIT_CHILD").is_some() {
            let root = PathBuf::from(std::env::var("ZTE_SYSROOT").expect("child ZTE_SYSROOT"));
            body(&root);
            return;
        }
        let root = make_isolated_sysroot(tag);
        let exe = std::env::current_exe().expect("current_exe");
        let out = Command::new(exe)
            .args(["--exact", test_full_name, "--nocapture"])
            .env("ZTE_SYSROOT", &root)
            .env("ZTE_IPTV_INIT_CHILD", "1")
            .env_remove("ZTE_UCI_USE_CLI")
            .output()
            .expect("spawn isolated daemon_init test child");
        let _ = fs::remove_dir_all(&root);
        assert!(
            out.status.success(),
            "isolated test {test_full_name} failed:\nstdout:\n{}\nstderr:\n{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
    }

    #[test]
    fn daemon_init_action_parse_and_ubus_dump_fail_closed() {
        assert_eq!(DaemonInitAction::parse("triggers"), Some(DaemonInitAction::Triggers));
        assert_eq!(DaemonInitAction::parse("prepare"), Some(DaemonInitAction::Prepare));
        assert_eq!(DaemonInitAction::parse("stop"), Some(DaemonInitAction::Stop));
        for bad in ["", "start", "reload", "status", "PREPARE"] {
            assert_eq!(DaemonInitAction::parse(bad), None);
        }

        // Corrupt JSON / non-array fails closed to empty vec
        assert!(parse_ubus_interface_dump("").is_empty());
        assert!(parse_ubus_interface_dump("{corrupt").is_empty());
        assert!(parse_ubus_interface_dump(r#"{"interface":"not-array"}"#).is_empty());

        // Entries missing "interface" name are skipped; valid ones parsed cleanly
        let parsed = parse_ubus_interface_dump(
            r#"{"interface":[{"device":"eth0"},{"interface":"wan","device":"pon.41","l3_device":"pppoe-wan"}]}"#,
        );
        assert_eq!(parsed.len(), 1);
        assert_eq!(parsed[0].interface, "wan");
        assert_eq!(parsed[0].device, "pon.41");
        assert_eq!(parsed[0].l3_device, "pppoe-wan");
    }

    #[test]
    fn omc_init_triggers_prepare_stop_missing_wan_and_public_wan_fail_closed() {
        run_in_isolated_sysroot(
            "ctl::daemon_init::tests::omc_init_triggers_prepare_stop_missing_wan_and_public_wan_fail_closed",
            "omc-init",
            |root| {
                fs::write(
                    root.join("etc/config/network"),
                    "config interface 'lan'\n\toption device 'br-lan'\n\toption ipaddr '192.168.10.1'\n\
                     config interface 'wan'\n\toption device 'pon.41'\n\
                     config interface 'zte_iptv_mcast'\n\toption device 'pon.51'\n",
                )
                .unwrap();
                fs::write(
                    root.join("etc/config/zte_iptv"),
                    "config iptv 'main'\n\toption enabled '1'\n\toption mode 'ipoe_wan_only'\n",
                )
                .unwrap();

                // 1. Disabled omcproxy emits empty triggers and returns Standby
                fs::write(
                    root.join("etc/config/zte_omcproxy"),
                    "config omcproxy 'main'\n\toption enabled '0'\n",
                )
                .unwrap();
                assert_eq!(omc_init_triggers(), "");
                let mut fw4 = 0usize;
                assert_eq!(
                    omc_init_prepare_with(&[], &mut || fw4 += 1).unwrap(),
                    PrepareOutcome::Standby
                );
                assert_eq!(fw4, 0);

                // 2. Enabled with auto uplink, but /sys/class/net/pon.51 is missing -> Standby (0 hooks/state)
                fs::write(
                    root.join("etc/config/zte_omcproxy"),
                    "config omcproxy 'main'\n\toption enabled '1'\n\toption uplink 'auto'\n\tlist downlink 'lan'\n",
                )
                .unwrap();
                let trig = omc_init_triggers();
                assert!(trig.contains("cfg:network\n"), "{trig}");
                assert!(trig.contains("if:zte_iptv_mcast\n"), "{trig}");
                assert!(trig.contains("if:lan\n"), "{trig}");
                assert_eq!(
                    omc_init_prepare_with(&[], &mut || fw4 += 1).unwrap(),
                    PrepareOutcome::Standby
                );
                assert!(!root.join(OMC_RUNTIME_CFG.trim_start_matches('/')).exists());
                assert!(!root.join(OMC_NFT_IN.trim_start_matches('/')).exists());

                // 3. Enabled pointing explicitly at public WAN (`wan` / `pon.41`) -> Standby (refused!)
                fs::create_dir_all(root.join("sys/class/net/pon.41")).unwrap();
                fs::create_dir_all(root.join("sys/class/net/br-lan")).unwrap();
                fs::write(
                    root.join("etc/config/zte_omcproxy"),
                    "config omcproxy 'main'\n\toption enabled '1'\n\toption uplink 'wan'\n\tlist downlink 'lan'\n",
                )
                .unwrap();
                assert_eq!(
                    omc_init_prepare_with(&[], &mut || fw4 += 1).unwrap(),
                    PrepareOutcome::Standby
                );
                assert!(!root.join(OMC_RUNTIME_CFG.trim_start_matches('/')).exists());

                // 4. Valid uplink `zte_iptv_mcast` ready -> Ready + runtime.cfg + content-diffed nft + clean stop
                fs::create_dir_all(root.join("sys/class/net/pon.51")).unwrap();
                fs::write(
                    root.join("etc/config/zte_omcproxy"),
                    "config omcproxy 'main'\n\toption enabled '1'\n\toption uplink 'zte_iptv_mcast'\n\tlist downlink 'lan'\n",
                )
                .unwrap();
                assert_eq!(
                    omc_init_prepare_with(&[], &mut || fw4 += 1).unwrap(),
                    PrepareOutcome::Ready {
                        netdevs: vec!["pon.51".into(), "br-lan".into()]
                    }
                );
                assert_eq!(fw4, 1);
                assert!(root.join(OMC_RUNTIME_CFG.trim_start_matches('/')).is_file());
                assert!(root.join(OMC_NFT_IN.trim_start_matches('/')).is_file());
                assert!(root.join(OMC_NFT_FWD.trim_start_matches('/')).is_file());

                // Idempotent repeat -> 0 extra fw4 reloads
                assert_eq!(
                    omc_init_prepare_with(&[], &mut || fw4 += 1).unwrap(),
                    PrepareOutcome::Ready {
                        netdevs: vec!["pon.51".into(), "br-lan".into()]
                    }
                );
                assert_eq!(fw4, 1);

                // Stop removes hooks & state; second stop is a 0-reload no-op
                assert_eq!(omc_init_stop_with(&mut || fw4 += 1), 0);
                assert_eq!(fw4, 2);
                assert!(!root.join(OMC_RUNTIME_CFG.trim_start_matches('/')).exists());
                assert!(!root.join(OMC_NFT_IN.trim_start_matches('/')).exists());
                assert_eq!(omc_init_stop_with(&mut || fw4 += 1), 0);
                assert_eq!(fw4, 2);
            },
        );
    }

    #[test]
    fn msd_init_triggers_prepare_stop_bind_scope_fail_closed_and_no_ucast_fallback() {
        run_in_isolated_sysroot(
            "ctl::daemon_init::tests::msd_init_triggers_prepare_stop_bind_scope_fail_closed_and_no_ucast_fallback",
            "msd-init",
            |root| {
                fs::create_dir_all(root.join("sys/class/net/pon.51")).unwrap();
                fs::write(
                    root.join("etc/config/zte_iptv"),
                    "config iptv 'main'\n\toption enabled '1'\n\toption lan_ipaddr 'not-an-ip'\n",
                )
                .unwrap();
                fs::write(
                    root.join("etc/config/network"),
                    "config interface 'lan'\n\toption device 'br-lan'\n\toption ipaddr '192.168.10.1 192.168.20.1'\n",
                )
                .unwrap();

                // 1. Ambiguous multi-IP LAN and corrupt IPTV IP MUST fail closed (NEVER fall back to 0.0.0.0)
                assert!(resolve_msd_bind_ip("lan").is_err());
                assert!(resolve_msd_bind_ip("iptv").is_err());
                assert_eq!(resolve_msd_bind_ip("all").unwrap(), Ipv4Addr::UNSPECIFIED);

                fs::write(
                    root.join("etc/config/zte_msd"),
                    "config msd 'main'\n\
                     \toption enabled '1'\n\
                     \toption bind_scope 'lan'\n\
                     \toption mcast_iface 'pon.51'\n\
                     \toption ucast_iface 'missing_wan'\n",
                )
                .unwrap();
                let mut fw4 = 0usize;
                assert!(
                    msd_init_prepare_with(&[], &mut || fw4 += 1).is_err(),
                    "corrupt/multi-IP bind_scope=lan must fail closed"
                );
                assert!(!root.join(MSD_RUNTIME_CFG.trim_start_matches('/')).exists());

                // 2. Valid LAN IP + explicit unready `ucast_iface='missing_wan'`:
                //    MUST NOT fall back ucast_ifname onto mcast_dev (`pon.51`)!
                fs::write(
                    root.join("etc/config/network"),
                    "config interface 'lan'\n\toption device 'br-lan'\n\toption ipaddr '192.168.10.1/24'\n",
                )
                .unwrap();
                let trig = msd_init_triggers();
                assert!(trig.contains("cfg:network\n"), "{trig}");
                assert!(trig.contains("if:pon.51\n"), "{trig}");
                assert!(trig.contains("if:missing_wan\n"), "{trig}");
                assert!(trig.contains("if:lan\n"), "{trig}");

                let res = msd_init_prepare_with(&[], &mut || fw4 += 1).unwrap();
                assert_eq!(
                    res,
                    PrepareOutcome::Ready {
                        netdevs: vec!["pon.51".into()]
                    }
                );
                assert_eq!(fw4, 1);

                let cfg_path = root.join(MSD_RUNTIME_CFG.trim_start_matches('/'));
                let parsed = crate::msd::proto::parse_msd_args(&[
                    "--from-state".into(),
                    cfg_path.to_string_lossy().into_owned(),
                ])
                .expect("valid msd runtime.cfg");
                assert_eq!(parsed.bind_ip, "192.168.10.1");
                assert_eq!(parsed.mcast_ifname, "pon.51");
                assert_eq!(
                    parsed.ucast_ifname, "",
                    "explicit unready ucast_iface must NEVER fall back onto mcast_dev"
                );

                // 3. Stop cleans up nft + state cleanly; second stop is 0-reload no-op
                assert_eq!(msd_init_stop_with(&mut || fw4 += 1), 0);
                assert_eq!(fw4, 2);
                assert!(!cfg_path.exists());
                assert!(!root.join(MSD_NFT_IN.trim_start_matches('/')).exists());
                assert_eq!(msd_init_stop_with(&mut || fw4 += 1), 0);
                assert_eq!(fw4, 2);
            },
        );
    }
}
