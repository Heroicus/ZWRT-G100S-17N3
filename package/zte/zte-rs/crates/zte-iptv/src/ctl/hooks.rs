// SPDX-License-Identifier: GPL-2.0-only
//! Pure-Rust hotplug and udhcpc hook handlers for `zte-iptv-ctl`:
//! - `hook-iface` (replaces 237L `/etc/hotplug.d/iface/96-zte-iptv`)
//! - `hook-net`   (replaces 52L `/etc/hotplug.d/net/96-zte-iptv`)
//! - `hook-udhcpc <deconfig|bound|renew>` (replaces 237L `/etc/udhcpc.user.d/50-zte-iptv`)
//!
//! All state mutations and routing table edits are serialized under
//! `ferro_common::locks::FERRO_IPTV_LOCK` with zero empty-table leak windows.

use std::fmt::Write as _;
use std::fs;
use std::net::Ipv4Addr;
use std::thread;
use std::time::Duration;

use zte_sys::libc_ffi;
use zte_sys::sysfs::{read_text, resolve_path};

use crate::ctl::domain::{
    format_dns_csv, ipcalc_v4, is_safe_sysfs_dev_name, parse_cidr_v4, parse_kv_value,
    parse_table_id, parse_ubus_wan_status, plan_dhcp_routes, sanitize_ipv4_dns_list,
    update_dhcp_option_6,
};
use crate::ctl::sys_ops::{
    clean_main_opt121_routes_with, is_executable, is_offline_sysroot, load_uci_pkg,
    load_uci_pkg_ro, reconcile_iptv_sysctls, resolve_wan_dev, run_quiet, run_stdout, uci_get,
    uci_get_or, write_atomic_under_root, FlockGuard, RouteBackend, SysctlReconcileOpts,
    SystemRouteBackend,
};

const TRACKED_T108_FILE: &str = "/var/run/zte-iptv/tracked_t108.routes";
const LEASE_FILE: &str = "/var/run/zte-iptv/lease.env";
const OPT121_FILE: &str = "/var/run/zte-iptv/opt121.routes";
const MAIN_OPT121_FILE: &str = "/var/run/zte-iptv/main_opt121.routes";

#[derive(Debug, Clone, PartialEq, Eq)]
enum TrackedKind {
    Conn,
    Gw32,
    Route,
    Def,
}

impl TrackedKind {
    fn as_str(&self) -> &'static str {
        match self {
            Self::Conn => "conn",
            Self::Gw32 => "gw32",
            Self::Route => "route",
            Self::Def => "def",
        }
    }

    fn from_str(s: &str) -> Option<Self> {
        match s {
            "conn" => Some(Self::Conn),
            "gw32" => Some(Self::Gw32),
            "route" => Some(Self::Route),
            "def" => Some(Self::Def),
            _ => None,
        }
    }
}

fn canon_dst(dst: &str) -> &str {
    if dst == "0.0.0.0/0" {
        "default"
    } else {
        dst
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct TrackedT108Route {
    kind: TrackedKind,
    dst: String,
    gw: String,
    dev: String,
    metric: u32,
}

impl TrackedT108Route {
    fn to_line(&self) -> String {
        format!(
            "{} {} {} {} {}",
            self.kind.as_str(),
            self.dst,
            self.gw,
            self.dev,
            self.metric
        )
    }

    fn parse_line(line: &str) -> Option<Self> {
        let mut toks = line.split_whitespace();
        let kind = TrackedKind::from_str(toks.next()?)?;
        let dst = toks.next()?.to_string();
        let gw = toks.next()?.to_string();
        let dev = toks.next()?.to_string();
        let metric = toks.next().and_then(|m| m.parse::<u32>().ok()).unwrap_or(0);
        if !is_safe_sysfs_dev_name(&dev) {
            return None;
        }
        Some(Self {
            kind,
            dst,
            gw,
            dev,
            metric,
        })
    }

    fn delete_from_table<B: RouteBackend>(&self, tbl_s: &str, backend: &mut B) {
        let m_s = self.metric.to_string();
        match self.kind {
            TrackedKind::Conn | TrackedKind::Gw32 => {
                let _ = backend.ip4_route(&[
                    "del", &self.dst, "dev", &self.dev, "scope", "link", "table", tbl_s,
                ]);
            }
            TrackedKind::Route => {
                if !self.gw.is_empty() && self.gw != "0.0.0.0" {
                    let _ = backend.ip4_route(&[
                        "del", &self.dst, "via", &self.gw, "dev", &self.dev, "table", tbl_s,
                    ]);
                } else {
                    let _ = backend.ip4_route(&["del", &self.dst, "dev", &self.dev, "table", tbl_s]);
                }
            }
            TrackedKind::Def => {
                let mut args: Vec<&str> = vec!["del", "default"];
                if !self.gw.is_empty() && self.gw != "0.0.0.0" {
                    args.push("via");
                    args.push(&self.gw);
                }
                args.push("dev");
                args.push(&self.dev);
                if self.metric > 0 {
                    args.push("metric");
                    args.push(&m_s);
                }
                args.push("table");
                args.push(tbl_s);
                let _ = backend.ip4_route(&args);
            }
        }
    }
}

fn load_tracked_t108() -> Vec<TrackedT108Route> {
    if let Some(txt) = read_text(TRACKED_T108_FILE) {
        return txt
            .lines()
            .filter_map(TrackedT108Route::parse_line)
            .collect();
    }
    // Legacy upgrade fallback: synthesize tracked routes from lease.env + opt121.routes
    let mut legacy = Vec::new();
    let lease_txt = read_text(LEASE_FILE).unwrap_or_default();
    let dev = parse_kv_value(&lease_txt, "l3_device").unwrap_or_default();
    if is_safe_sysfs_dev_name(&dev) {
        if let (Some(ip), Some(subnet)) = (
            parse_kv_value(&lease_txt, "ip"),
            parse_kv_value(&lease_txt, "subnet").or_else(|| parse_kv_value(&lease_txt, "mask")),
        ) {
            if let Some((net, pfx)) = ipcalc_v4(&ip, &subnet) {
                if pfx < 32 {
                    legacy.push(TrackedT108Route {
                        kind: TrackedKind::Conn,
                        dst: format!("{net}/{pfx}"),
                        gw: "0.0.0.0".to_string(),
                        dev: dev.clone(),
                        metric: 0,
                    });
                }
            }
        }
        if let Some(rtr) = parse_kv_value(&lease_txt, "router") {
            if let Some(gw) = rtr.split_whitespace().next() {
                if gw.parse::<Ipv4Addr>().is_ok() {
                    legacy.push(TrackedT108Route {
                        kind: TrackedKind::Gw32,
                        dst: format!("{gw}/32"),
                        gw: "0.0.0.0".to_string(),
                        dev: dev.clone(),
                        metric: 0,
                    });
                    legacy.push(TrackedT108Route {
                        kind: TrackedKind::Def,
                        dst: "default".to_string(),
                        gw: gw.to_string(),
                        dev: dev.clone(),
                        metric: 0,
                    });
                    legacy.push(TrackedT108Route {
                        kind: TrackedKind::Def,
                        dst: "default".to_string(),
                        gw: gw.to_string(),
                        dev: dev.clone(),
                        metric: 500,
                    });
                }
            }
        }
        if let Some(opt121_txt) = read_text(OPT121_FILE) {
            for line in opt121_txt.lines() {
                let mut toks = line.split_whitespace();
                let (Some(dst), Some(gw)) = (toks.next(), toks.next()) else {
                    continue;
                };
                if parse_cidr_v4(dst).is_some() && gw.parse::<Ipv4Addr>().is_ok() {
                    if gw != "0.0.0.0" {
                        legacy.push(TrackedT108Route {
                            kind: TrackedKind::Gw32,
                            dst: format!("{gw}/32"),
                            gw: "0.0.0.0".to_string(),
                            dev: dev.clone(),
                            metric: 0,
                        });
                    }
                    legacy.push(TrackedT108Route {
                        kind: TrackedKind::Route,
                        dst: dst.to_string(),
                        gw: gw.to_string(),
                        dev: dev.clone(),
                        metric: 0,
                    });
                }
            }
        }
    }
    legacy
}

fn save_tracked_t108(routes: &[TrackedT108Route]) {
    if routes.is_empty() {
        let _ = fs::remove_file(resolve_path(TRACKED_T108_FILE));
        return;
    }
    let mut buf = String::with_capacity(routes.len() * 48);
    for r in routes {
        let _ = writeln!(buf, "{}", r.to_line());
    }
    let _ = write_atomic_under_root(TRACKED_T108_FILE, &buf, 0o644);
}

/// Delete routes from `to_delete` in safe order: default/prefix routes first, then `/32` host
/// routes and connected subnets. Never removes `unreachable default metric 65535`.
fn delete_tracked_routes<B: RouteBackend>(
    to_delete: &[TrackedT108Route],
    tbl_s: &str,
    backend: &mut B,
) {
    for r in to_delete {
        if matches!(r.kind, TrackedKind::Def | TrackedKind::Route) {
            r.delete_from_table(tbl_s, backend);
        }
    }
    for r in to_delete {
        if matches!(r.kind, TrackedKind::Gw32 | TrackedKind::Conn) {
            r.delete_from_table(tbl_s, backend);
        }
    }
}

fn seed_base_table_routes<B: RouteBackend>(tbl_s: &str, backend: &mut B) {
    // ALWAYS keep leak-proof unreachable guard resident at priority metric 65535!
    let _ = backend.ip4_route(&[
        "replace",
        "unreachable",
        "default",
        "metric",
        "65535",
        "table",
        tbl_s,
    ]);

    let mode = uci_get_or("zte_iptv.main.mode", "ipoe_wan_only");
    if mode == "ipoe_route" && resolve_path("/sys/class/net/br-iptv").is_dir() {
        let lan_ip = uci_get_or("zte_iptv.main.lan_ipaddr", "192.168.88.1");
        let lan_mask = uci_get_or("zte_iptv.main.lan_netmask", "255.255.255.0");
        if let Some((net, pfx)) = ipcalc_v4(&lan_ip, &lan_mask) {
            let cidr = format!("{net}/{pfx}");
            let _ = backend.ip4_route(&[
                "replace", &cidr, "dev", "br-iptv", "scope", "link", "src", &lan_ip, "table", tbl_s,
            ]);
        }
    }

    if let Some(mcast_dev) = uci_get("network.zte_iptv_mcast.device").filter(|s| !s.is_empty()) {
        if is_safe_sysfs_dev_name(&mcast_dev)
            && resolve_path(&format!("/sys/class/net/{mcast_dev}")).is_dir()
        {
            if let Some(mc_ip) = uci_get("network.zte_iptv_mcast.ipaddr").filter(|s| !s.is_empty())
            {
                let mc_mask = uci_get_or("network.zte_iptv_mcast.netmask", "255.255.255.252");
                if let Some((net, pfx)) = ipcalc_v4(&mc_ip, &mc_mask) {
                    let cidr = format!("{net}/{pfx}");
                    let _ = backend.ip4_route(&[
                        "replace", &cidr, "dev", &mcast_dev, "scope", "link", "src", &mc_ip,
                        "table", tbl_s,
                    ]);
                }
            }
        }
    }
}

/// Update ONLY `6,*` in `dhcp.zte_iptv_lan.dhcp_option` via atomic `UciPackage`, preserving all
/// non-Option-6 STB options (e.g. `43,*`, `121,*`, `125,*`). Reloads `dnsmasq` ONLY if dirty.
/// Returns `true` iff `dhcp` was modified.
pub fn sync_iptv_dhcp_dns_option(learned_dns_raw: &str) -> bool {
    if uci_get_or("zte_iptv.main.enabled", "0") != "1" {
        return false;
    }
    if uci_get_or("zte_iptv.main.dhcp_enable", "1") != "1" {
        return false;
    }
    let Ok(mut dhcp) = load_uci_pkg("dhcp") else {
        return false;
    };
    if dhcp.section_by_name("zte_iptv_lan").is_none() {
        return false;
    }

    let custom_dns = uci_get("zte_iptv.main.custom_dns").unwrap_or_default();
    let pass_dns = uci_get_or("zte_iptv.main.pass_iptv_dns", "1") == "1";

    let want_opt6 = if !custom_dns.is_empty() {
        let csv = format_dns_csv(&custom_dns);
        if csv.is_empty() {
            None
        } else {
            Some(format!("6,{csv}"))
        }
    } else if pass_dns && !learned_dns_raw.is_empty() {
        let csv = format_dns_csv(learned_dns_raw);
        if csv.is_empty() {
            None
        } else {
            Some(format!("6,{csv}"))
        }
    } else {
        None
    };

    let existing: Vec<String> = {
        let list = dhcp.get_list("zte_iptv_lan", "dhcp_option");
        if !list.is_empty() {
            list.into_iter().map(String::from).collect()
        } else if let Some(s) = dhcp.get("zte_iptv_lan", "dhcp_option") {
            if s.is_empty() {
                Vec::new()
            } else {
                vec![s.to_string()]
            }
        } else {
            Vec::new()
        }
    };

    let Some(updated) = update_dhcp_option_6(&existing, want_opt6.as_deref()) else {
        return false;
    };

    if updated.is_empty() {
        dhcp.delete_option("zte_iptv_lan", "dhcp_option");
    } else {
        let refs: Vec<&str> = updated.iter().map(String::as_str).collect();
        dhcp.set_list("zte_iptv_lan", "dhcp_option", &refs);
    }

    let changed = matches!(dhcp.save_if_dirty(), Ok(true));
    if changed && !is_offline_sysroot() && is_executable("/etc/init.d/dnsmasq") {
        let _ = run_quiet("/etc/init.d/dnsmasq", &["reload"]);
    }
    changed
}

/// Collect router LAN, IPTV LAN, and active VPN subnets that must NEVER be overridden by
/// `sync_opt121_main=1` routes in the `main` routing table.
pub fn collect_forbidden_main_subnets(extra: &[(Ipv4Addr, u8)]) -> Vec<(Ipv4Addr, u8)> {
    let mut out: Vec<(Ipv4Addr, u8)> = extra.to_vec();

    // 1. Router LAN (network.lan) & any non-IPTV static/VPN UCI interfaces (wireguard/tun/xfrm)
    if let Some(net) = load_uci_pkg_ro("network") {
        for sec in net.sections_of_type("interface") {
            let name = sec.name().unwrap_or("");
            let proto = sec.get("proto").unwrap_or("");
            let is_lan_or_vpn = name == "lan"
                || name.starts_with("lan")
                || name.starts_with("wg")
                || name.starts_with("vpn")
                || name.starts_with("tun")
                || name.starts_with("tailscale")
                || proto == "wireguard"
                || sec
                    .get("device")
                    .map_or(false, |d| {
                        d == "br-lan"
                            || d.starts_with("tun")
                            || d.starts_with("wg")
                            || d.starts_with("xfrm")
                            || d.starts_with("tailscale")
                    });
            if !is_lan_or_vpn {
                continue;
            }
            let netmask = sec.get("netmask").unwrap_or("255.255.255.0");
            let mut addrs: Vec<&str> = sec.get_list("ipaddr");
            if addrs.is_empty() {
                if let Some(a) = sec.get("ipaddr") {
                    addrs.push(a);
                }
            }
            for raw in addrs {
                for tok in raw.split_whitespace() {
                    let parsed = if tok.contains('/') {
                        parse_cidr_v4(tok)
                    } else {
                        ipcalc_v4(tok, netmask)
                    };
                    if let Some(cidr) = parsed {
                        if !out.contains(&cidr) {
                            out.push(cidr);
                        }
                    }
                }
            }
            for raw in sec.get_list("addresses") {
                if let Some(cidr) = parse_cidr_v4(raw) {
                    if !out.contains(&cidr) {
                        out.push(cidr);
                    }
                }
            }
        }
    }

    // 2. IPTV br-iptv LAN subnet
    if let Some(iptv) = load_uci_pkg_ro("zte_iptv") {
        let lan_ip = iptv
            .get("main", "lan_ipaddr")
            .filter(|s| !s.is_empty())
            .unwrap_or("192.168.88.1");
        let lan_mask = iptv
            .get("main", "lan_netmask")
            .filter(|s| !s.is_empty())
            .unwrap_or("255.255.255.0");
        if let Some(cidr) = ipcalc_v4(lan_ip, lan_mask) {
            if !out.contains(&cidr) {
                out.push(cidr);
            }
        }
    }

    // 3. IPsec-GW tunnel subnet if configured (/etc/ipsec-gw/config)
    if let Some(ipsec_cfg) = read_text("/etc/ipsec-gw/config") {
        if let Some(tun4) = parse_kv_value(&ipsec_cfg, "TUNNEL_V4") {
            let cleaned = tun4.trim().trim_matches('\'').trim_matches('"');
            if let Some(cidr) = parse_cidr_v4(cleaned) {
                if !out.contains(&cidr) {
                    out.push(cidr);
                }
            }
        }
    }

    // 4. Live kernel addresses on br-lan, br-iptv, tun*, wg*, xfrm*, tailscale*
    if !is_offline_sysroot() {
        if let Some(txt) = run_stdout("ip", &["-4", "-o", "addr", "show"]) {
            for line in txt.lines() {
                let cols: Vec<&str> = line.split_whitespace().collect();
                if cols.len() < 4 {
                    continue;
                }
                let dev = cols[1];
                let protected = dev == "br-lan"
                    || dev == "br-iptv"
                    || dev.starts_with("tun")
                    || dev.starts_with("wg")
                    || dev.starts_with("xfrm")
                    || dev.starts_with("tailscale")
                    || dev.starts_with("utun");
                if !protected {
                    continue;
                }
                if let Some(idx) = cols.iter().position(|&c| c == "inet") {
                    if let Some(&addr_tok) = cols.get(idx + 1) {
                        if let Some(cidr) = parse_cidr_v4(addr_tok) {
                            if !out.contains(&cidr) {
                                out.push(cidr);
                            }
                        }
                    }
                }
            }
        }
    }

    out
}

/* ========================= 1. hook-udhcpc ========================= */

#[derive(Debug, Clone, Default)]
pub struct UdhcpcHookEnv {
    pub uci_interface: String,
    pub dev: String,
    pub ip: String,
    pub subnet: String,
    pub mask: String,
    pub router: String,
    pub staticroutes: String,
    pub msstaticroutes: String,
    pub dns: String,
    pub serverid: String,
    pub lease: String,
    pub extra_forbidden_subnets: Vec<(Ipv4Addr, u8)>,
}

impl UdhcpcHookEnv {
    pub fn from_process_env() -> Self {
        Self {
            uci_interface: std::env::var("INTERFACE").unwrap_or_default(),
            dev: std::env::var("interface").unwrap_or_default(),
            ip: std::env::var("ip").unwrap_or_default(),
            subnet: std::env::var("subnet").unwrap_or_default(),
            mask: std::env::var("mask").unwrap_or_default(),
            router: std::env::var("router").unwrap_or_default(),
            staticroutes: std::env::var("staticroutes").unwrap_or_default(),
            msstaticroutes: std::env::var("msstaticroutes").unwrap_or_default(),
            dns: std::env::var("dns").unwrap_or_default(),
            serverid: std::env::var("serverid").unwrap_or_default(),
            lease: std::env::var("lease").unwrap_or_default(),
            extra_forbidden_subnets: Vec::new(),
        }
    }
}

pub fn run_hook_udhcpc(event: &str) -> i32 {
    let env = UdhcpcHookEnv::from_process_env();
    let mut backend = SystemRouteBackend;
    hook_udhcpc_with(event, &env, &mut backend)
}

pub fn hook_udhcpc_with<B: RouteBackend>(
    event: &str,
    env: &UdhcpcHookEnv,
    backend: &mut B,
) -> i32 {
    if env.uci_interface != "zte_iptv_wan" {
        return 0;
    }

    match event {
        "deconfig" => {
            let enabled = uci_get_or("zte_iptv.main.enabled", "0") == "1";
            if !enabled
                && !resolve_path(LEASE_FILE).exists()
                && !resolve_path(OPT121_FILE).exists()
                && !resolve_path(MAIN_OPT121_FILE).exists()
                && !resolve_path(TRACKED_T108_FILE).exists()
            {
                return 0;
            }
            let _lock = match FlockGuard::acquire_bounded(Duration::from_secs(5)) {
                Ok(g) => g,
                Err(_) => return 0,
            };
            let table_id = parse_table_id(uci_get("zte_iptv.main.ip4table").as_deref());
            let tbl_s = table_id.to_string();
            let enabled_now = uci_get_or("zte_iptv.main.enabled", "0") == "1";

            clean_main_opt121_routes_with(backend);

            if enabled_now {
                // ZERO empty-table leak window: ensure unreachable guard FIRST,
                // then delete ONLY previously tracked dynamic routes!
                seed_base_table_routes(&tbl_s, backend);
                let old_tracked = load_tracked_t108();
                delete_tracked_routes(&old_tracked, &tbl_s, backend);
            } else {
                let _ = backend.ip4_route(&["flush", "table", &tbl_s]);
            }

            let _ = fs::remove_file(resolve_path(LEASE_FILE));
            let _ = fs::remove_file(resolve_path(OPT121_FILE));
            let _ = fs::remove_file(resolve_path(TRACKED_T108_FILE));
            0
        }
        "bound" | "renew" => {
            // Fast zero-fork exit when disabled (prevents late udhcpc callbacks re-seeding routes!)
            if uci_get_or("zte_iptv.main.enabled", "0") != "1" {
                return 0;
            }
            if !is_safe_sysfs_dev_name(&env.dev) {
                return 0;
            }

            let _lock = match FlockGuard::acquire_bounded(Duration::from_secs(5)) {
                Ok(g) => g,
                Err(_) => return 0,
            };
            // Re-verify enabled under lock against concurrent disable
            if uci_get_or("zte_iptv.main.enabled", "0") != "1" {
                return 0;
            }

            let table_id = parse_table_id(uci_get("zte_iptv.main.ip4table").as_deref());
            let tbl_s = table_id.to_string();
            let sync_main = uci_get_or("zte_iptv.main.sync_opt121_main", "0") == "1";

            reconcile_iptv_sysctls(&SysctlReconcileOpts {
                extra_rp_devs: &[env.dev.as_str()],
                igmp_devs: &[],
                omc_down_bridges: &[],
                omc_snooping_guard: false,
                apply_bridge_flags: false,
            });

            // 1. Keep Table <T> leak-proof guard & base connected routes resident FIRST!
            seed_base_table_routes(&tbl_s, backend);

            let old_tracked = load_tracked_t108();
            let old_main_lines = load_main_opt121_lines();

            let lease_ip: Option<Ipv4Addr> = env.ip.trim().parse().ok();
            let lease_ip_s = lease_ip.map(|ip| ip.to_string());
            let mask_str = if !env.subnet.trim().is_empty() {
                env.subnet.trim()
            } else if !env.mask.trim().is_empty() {
                env.mask.trim()
            } else {
                "255.255.255.0"
            };

            let forbidden = collect_forbidden_main_subnets(&env.extra_forbidden_subnets);
            let plan = plan_dhcp_routes(
                lease_ip,
                Some(mask_str),
                &env.router,
                &env.staticroutes,
                &env.msstaticroutes,
                sync_main,
                &forbidden,
            );

            // 2. Install/replace all desired Table <T> dynamic routes BEFORE pruning stale ones
            let mut new_tracked: Vec<TrackedT108Route> = Vec::new();
            let mut push_unique = |item: TrackedT108Route| {
                if !new_tracked.contains(&item) {
                    new_tracked.push(item);
                }
            };

            if let (Some((net, pfx)), Some(ref ip_s)) = (plan.wan_connected, &lease_ip_s) {
                let cidr = format!("{net}/{pfx}");
                let _ = backend.ip4_route(&[
                    "replace", &cidr, "dev", &env.dev, "scope", "link", "src", ip_s, "table",
                    &tbl_s,
                ]);
                push_unique(TrackedT108Route {
                    kind: TrackedKind::Conn,
                    dst: cidr,
                    gw: "0.0.0.0".to_string(),
                    dev: env.dev.clone(),
                    metric: 0,
                });
            }

            if let Some(gw) = plan.option3_default_gw {
                let gw_s = gw.to_string();
                let gw32 = format!("{gw_s}/32");
                install_t108_host_link(&gw32, &env.dev, lease_ip_s.as_deref(), &tbl_s, backend);
                push_unique(TrackedT108Route {
                    kind: TrackedKind::Gw32,
                    dst: gw32,
                    gw: "0.0.0.0".to_string(),
                    dev: env.dev.clone(),
                    metric: 0,
                });
                install_t108_default(
                    Some(&gw_s),
                    &env.dev,
                    lease_ip_s.as_deref(),
                    0,
                    &tbl_s,
                    backend,
                );
                push_unique(TrackedT108Route {
                    kind: TrackedKind::Def,
                    dst: "default".to_string(),
                    gw: gw_s,
                    dev: env.dev.clone(),
                    metric: 0,
                });
            }

            let mut opt121_buf = String::new();
            for r in &plan.classless_routes {
                let cidr = r.cidr();
                if let Some(gw) = r.gateway {
                    let gw_s = gw.to_string();
                    let gw32 = format!("{gw_s}/32");
                    install_t108_host_link(&gw32, &env.dev, lease_ip_s.as_deref(), &tbl_s, backend);
                    push_unique(TrackedT108Route {
                        kind: TrackedKind::Gw32,
                        dst: gw32,
                        gw: "0.0.0.0".to_string(),
                        dev: env.dev.clone(),
                        metric: 0,
                    });
                    install_t108_route(
                        &cidr,
                        Some(&gw_s),
                        &env.dev,
                        lease_ip_s.as_deref(),
                        &tbl_s,
                        backend,
                    );
                    push_unique(TrackedT108Route {
                        kind: TrackedKind::Route,
                        dst: cidr.clone(),
                        gw: gw_s.clone(),
                        dev: env.dev.clone(),
                        metric: 0,
                    });
                    let _ = writeln!(opt121_buf, "{cidr} {gw_s}");
                } else {
                    install_t108_route(&cidr, None, &env.dev, lease_ip_s.as_deref(), &tbl_s, backend);
                    push_unique(TrackedT108Route {
                        kind: TrackedKind::Route,
                        dst: cidr.clone(),
                        gw: "0.0.0.0".to_string(),
                        dev: env.dev.clone(),
                        metric: 0,
                    });
                    let _ = writeln!(opt121_buf, "{cidr} 0.0.0.0");
                }
            }

            if let Some(fb_gw) = plan.fallback_default_gw {
                let gw_s = fb_gw.to_string();
                let gw32 = format!("{gw_s}/32");
                install_t108_host_link(&gw32, &env.dev, lease_ip_s.as_deref(), &tbl_s, backend);
                push_unique(TrackedT108Route {
                    kind: TrackedKind::Gw32,
                    dst: gw32,
                    gw: "0.0.0.0".to_string(),
                    dev: env.dev.clone(),
                    metric: 0,
                });
                install_t108_default(
                    Some(&gw_s),
                    &env.dev,
                    lease_ip_s.as_deref(),
                    500,
                    &tbl_s,
                    backend,
                );
                push_unique(TrackedT108Route {
                    kind: TrackedKind::Def,
                    dst: "default".to_string(),
                    gw: gw_s,
                    dev: env.dev.clone(),
                    metric: 500,
                });
            }

            // 3. Diff & prune stale Table <T> routes (dropped Option 121 prefixes, old GW /32, old default).
            // Skip any old entry whose Linux FIB slot `(canon_dst, metric)` was already overwritten in-place
            // by Step 2 — otherwise deleting an old on-link (`0.0.0.0`) route without `via` acts as a
            // wildcard gateway delete in Linux `fib_table_delete` and wipes the newly replaced route!
            let stale_t108: Vec<TrackedT108Route> = old_tracked
                .into_iter()
                .filter(|old| {
                    !new_tracked.iter().any(|new| {
                        canon_dst(&old.dst) == canon_dst(&new.dst) && old.metric == new.metric
                    })
                })
                .collect();
            delete_tracked_routes(&stale_t108, &tbl_s, backend);

            // 4. Reconcile main-table Option 121 routes (adding off-subnet $gw/32 first!)
            let mut new_main_lines: Vec<(String, String, String)> = Vec::new();
            for gw in &plan.main_gw_hosts {
                let gw32 = format!("{gw}/32");
                let mut args: Vec<&str> = vec!["replace", &gw32, "dev", &env.dev, "scope", "link"];
                if let Some(ref ip_s) = lease_ip_s {
                    args.push("src");
                    args.push(ip_s);
                }
                args.push("metric");
                args.push("208");
                let _ = backend.ip4_route(&args);
                new_main_lines.push((gw32, "0.0.0.0".to_string(), env.dev.clone()));
            }
            for r in &plan.main_routes {
                let cidr = r.cidr();
                if let Some(gw) = r.gateway {
                    let gw_s = gw.to_string();
                    let mut args: Vec<&str> = vec!["replace", &cidr, "via", &gw_s, "dev", &env.dev];
                    if let Some(ref ip_s) = lease_ip_s {
                        args.push("src");
                        args.push(ip_s);
                    }
                    args.push("metric");
                    args.push("208");
                    let _ = backend.ip4_route(&args);
                    new_main_lines.push((cidr, gw_s, env.dev.clone()));
                } else {
                    let mut args: Vec<&str> = vec!["replace", &cidr, "dev", &env.dev];
                    if let Some(ref ip_s) = lease_ip_s {
                        args.push("src");
                        args.push(ip_s);
                    }
                    args.push("metric");
                    args.push("208");
                    let _ = backend.ip4_route(&args);
                    new_main_lines.push((cidr, "0.0.0.0".to_string(), env.dev.clone()));
                }
            }

            // Prune dropped main-table routes (via-routes before /32 host routes).
            // Skip any old destination already replaced in-place at metric 208 so wildcard
            // on-link `del` never clobbers a transitioned on-link -> gatewayed route.
            let stale_main: Vec<_> = old_main_lines
                .into_iter()
                .filter(|(old_dst, _, _)| {
                    !new_main_lines
                        .iter()
                        .any(|(new_dst, _, _)| canon_dst(old_dst) == canon_dst(new_dst))
                })
                .collect();
            for (dst, gw, dev) in &stale_main {
                if gw != "0.0.0.0" {
                    let _ = backend.ip4_route(&["del", dst, "via", gw, "dev", dev, "metric", "208"]);
                }
            }
            for (dst, gw, dev) in &stale_main {
                if gw == "0.0.0.0" {
                    let _ = backend.ip4_route(&["del", dst, "dev", dev, "metric", "208"]);
                }
            }

            // 5. Atomically persist state files (zero fixed .tmp races!)
            save_tracked_t108(&new_tracked);
            if opt121_buf.is_empty() {
                let _ = fs::remove_file(resolve_path(OPT121_FILE));
            } else {
                let _ = write_atomic_under_root(OPT121_FILE, &opt121_buf, 0o644);
            }
            if new_main_lines.is_empty() {
                let _ = fs::remove_file(resolve_path(MAIN_OPT121_FILE));
            } else {
                let mut mbuf = String::new();
                for (dst, gw, dev) in &new_main_lines {
                    let _ = writeln!(mbuf, "{dst} {gw} {dev}");
                }
                let _ = write_atomic_under_root(MAIN_OPT121_FILE, &mbuf, 0o644);
            }

            let valid_dns: String = sanitize_ipv4_dns_list(&env.dns)
                .into_iter()
                .map(|ip| ip.to_string())
                .collect::<Vec<_>>()
                .join(" ");
            let mask_out = plan
                .wan_connected
                .map(|(_, p)| p.to_string())
                .unwrap_or_else(|| {
                    if env.mask.is_empty() {
                        "24".to_string()
                    } else {
                        env.mask.clone()
                    }
                });
            let lease_sec = env
                .lease
                .trim()
                .parse::<u64>()
                .unwrap_or(0);
            let now_ts = libc_ffi::realtime_sec();
            let lease_buf = format!(
                "l3_device={}\nip={}\nsubnet={}\nmask={}\nrouter={}\ndns={}\nserverid={}\nlease={}\nupdated_at={}\n",
                env.dev,
                lease_ip_s.as_deref().unwrap_or(""),
                mask_str,
                mask_out,
                plan.effective_router,
                valid_dns,
                env.serverid.trim().parse::<Ipv4Addr>().map(|a| a.to_string()).unwrap_or_default(),
                lease_sec,
                now_ts,
            );
            let _ = write_atomic_under_root(LEASE_FILE, &lease_buf, 0o644);

            // 6. Update ONLY Option 6 in dhcp.zte_iptv_lan.dhcp_option via atomic UciPackage
            sync_iptv_dhcp_dns_option(&valid_dns);

            // Note: do NOT manually reload omcproxy/msd here — procd interface.* triggers own that!
            0
        }
        _ => 0,
    }
}

fn load_main_opt121_lines() -> Vec<(String, String, String)> {
    let Some(txt) = read_text(MAIN_OPT121_FILE) else {
        return Vec::new();
    };
    txt.lines()
        .filter_map(|line| {
            let mut toks = line.split_whitespace();
            let dst = toks.next()?.to_string();
            let gw = toks.next()?.to_string();
            let dev = toks.next()?.to_string();
            if is_safe_sysfs_dev_name(&dev) {
                Some((dst, gw, dev))
            } else {
                None
            }
        })
        .collect()
}

fn install_t108_host_link<B: RouteBackend>(
    gw32: &str,
    dev: &str,
    src_ip: Option<&str>,
    tbl_s: &str,
    backend: &mut B,
) {
    let mut args = vec!["replace", gw32, "dev", dev, "scope", "link"];
    if let Some(ip) = src_ip {
        args.push("src");
        args.push(ip);
    }
    args.push("table");
    args.push(tbl_s);
    let _ = backend.ip4_route(&args);
}

fn install_t108_route<B: RouteBackend>(
    dst: &str,
    gw: Option<&str>,
    dev: &str,
    src_ip: Option<&str>,
    tbl_s: &str,
    backend: &mut B,
) {
    let mut args = vec!["replace", dst];
    if let Some(g) = gw {
        args.push("via");
        args.push(g);
    }
    args.push("dev");
    args.push(dev);
    if let Some(ip) = src_ip {
        args.push("src");
        args.push(ip);
    }
    args.push("table");
    args.push(tbl_s);
    let _ = backend.ip4_route(&args);
}

fn install_t108_default<B: RouteBackend>(
    gw: Option<&str>,
    dev: &str,
    src_ip: Option<&str>,
    metric: u32,
    tbl_s: &str,
    backend: &mut B,
) {
    let m_s = metric.to_string();
    let mut args = vec!["replace", "default"];
    if let Some(g) = gw {
        args.push("via");
        args.push(g);
    }
    args.push("dev");
    args.push(dev);
    if let Some(ip) = src_ip {
        args.push("src");
        args.push(ip);
    }
    if metric > 0 {
        args.push("metric");
        args.push(&m_s);
    }
    args.push("table");
    args.push(tbl_s);
    let _ = backend.ip4_route(&args);
}

/* ========================= 2. hook-iface ========================= */

#[derive(Debug, Clone, Default)]
pub struct IfaceHookEnv {
    pub action: String,
    pub interface: String,
    pub device: String,
    /// Optional test override for PPPoE `ubus status` JSON (used in offline tests).
    pub ubus_wan_json_override: Option<String>,
}

impl IfaceHookEnv {
    pub fn from_process_env() -> Self {
        Self {
            action: std::env::var("ACTION").unwrap_or_default(),
            interface: std::env::var("INTERFACE").unwrap_or_default(),
            device: std::env::var("DEVICE").unwrap_or_default(),
            ubus_wan_json_override: None,
        }
    }
}

pub fn run_hook_iface() -> i32 {
    let env = IfaceHookEnv::from_process_env();
    let mut backend = SystemRouteBackend;
    hook_iface_with(&env, &mut backend)
}

pub fn hook_iface_with<B: RouteBackend>(env: &IfaceHookEnv, backend: &mut B) -> i32 {
    if !matches!(env.action.as_str(), "ifup" | "ifdown") {
        return 0;
    }
    if !matches!(
        env.interface.as_str(),
        "zte_iptv_lan" | "zte_iptv_wan" | "zte_iptv_mcast"
    ) {
        return 0;
    }

    let enabled = uci_get_or("zte_iptv.main.enabled", "0") == "1";
    if !enabled {
        return 0;
    }

    let _lock = match FlockGuard::acquire_bounded(Duration::from_secs(5)) {
        Ok(g) => g,
        Err(_) => return 0,
    };
    if uci_get_or("zte_iptv.main.enabled", "0") != "1" {
        return 0;
    }

    let mode = uci_get_or("zte_iptv.main.mode", "ipoe_wan_only");
    let bridge_ipoe = uci_get_or("zte_iptv.main.bridge_router_ipoe", "0") == "1";
    let auth_type = uci_get_or("zte_iptv.main.auth_type", "none");
    let table_id = parse_table_id(uci_get("zte_iptv.main.ip4table").as_deref());
    let tbl_s = table_id.to_string();

    if env.action == "ifdown" {
        if env.interface == "zte_iptv_wan"
            && (auth_type == "pppoe" || auth_type == "static_unauth")
        {
            // STRICT LEAK-GUARD ORDER: ensure unreachable default metric 65535 FIRST!
            let _ = backend.ip4_route(&[
                "replace",
                "unreachable",
                "default",
                "metric",
                "65535",
                "table",
                &tbl_s,
            ]);

            let old_tracked = load_tracked_t108();
            delete_tracked_routes(&old_tracked, &tbl_s, backend);

            let dev = if !env.device.is_empty() && is_safe_sysfs_dev_name(&env.device) {
                env.device.clone()
            } else if auth_type == "pppoe" {
                read_text(LEASE_FILE)
                    .and_then(|t| parse_kv_value(&t, "l3_device"))
                    .filter(|d| is_safe_sysfs_dev_name(d))
                    .unwrap_or_else(|| "pppoe-zte_iptv_wan".to_string())
            } else {
                uci_get("network.zte_iptv_wan.device")
                    .filter(|d| is_safe_sysfs_dev_name(d))
                    .unwrap_or_default()
            };

            if auth_type == "pppoe" && old_tracked.is_empty() {
                let peer_from_lease = read_text(LEASE_FILE)
                    .and_then(|t| parse_kv_value(&t, "router"))
                    .and_then(|r| r.split_whitespace().next().map(String::from))
                    .filter(|p| p.parse::<Ipv4Addr>().is_ok());

                if !dev.is_empty() && is_safe_sysfs_dev_name(&dev) {
                    let _ = backend.ip4_route(&["del", "default", "dev", &dev, "table", &tbl_s]);
                    if let Some(peer) = peer_from_lease {
                        let peer32 = format!("{peer}/32");
                        let _ = backend.ip4_route(&[
                            "del", &peer32, "dev", &dev, "scope", "link", "table", &tbl_s,
                        ]);
                    }
                }
            } else if auth_type == "static_unauth"
                && old_tracked.is_empty()
                && !dev.is_empty()
                && is_safe_sysfs_dev_name(&dev)
            {
                let st_ip = uci_get_or("network.zte_iptv_wan.ipaddr", "10.254.253.2");
                let st_mask = uci_get_or("network.zte_iptv_wan.netmask", "255.255.255.252");
                let st_gw = uci_get("network.zte_iptv_wan.gateway").unwrap_or_default();

                if !st_gw.is_empty() && st_gw.parse::<Ipv4Addr>().is_ok() {
                    let _ = backend.ip4_route(&[
                        "del", "default", "via", &st_gw, "dev", &dev, "table", &tbl_s,
                    ]);
                    let gw32 = format!("{st_gw}/32");
                    let _ = backend.ip4_route(&[
                        "del", &gw32, "dev", &dev, "scope", "link", "table", &tbl_s,
                    ]);
                } else {
                    let _ = backend.ip4_route(&["del", "default", "dev", &dev, "table", &tbl_s]);
                }
                if let Some((net, pfx)) = ipcalc_v4(&st_ip, &st_mask) {
                    let cidr = format!("{net}/{pfx}");
                    let _ = backend.ip4_route(&[
                        "del", &cidr, "dev", &dev, "scope", "link", "table", &tbl_s,
                    ]);
                }
            }

            let _ = fs::remove_file(resolve_path(LEASE_FILE));
            let _ = fs::remove_file(resolve_path(TRACKED_T108_FILE));
        }
        return 0;
    }

    // ifup
    let dev_opt = if is_safe_sysfs_dev_name(&env.device) {
        Some(env.device.as_str())
    } else {
        None
    };
    let extra_rp: Vec<&str> = dev_opt.into_iter().collect();
    reconcile_iptv_sysctls(&SysctlReconcileOpts {
        extra_rp_devs: &extra_rp,
        igmp_devs: &[],
        omc_down_bridges: &[],
        omc_snooping_guard: false,
        apply_bridge_flags: true,
    });

    if mode == "ipoe_route" || mode == "ipoe_wan_only" || bridge_ipoe {
        seed_base_table_routes(&tbl_s, backend);

        if env.interface == "zte_iptv_wan" && auth_type == "static_unauth" {
            if let Some(dev) = dev_opt {
                let st_ip = uci_get_or("network.zte_iptv_wan.ipaddr", "10.254.253.2");
                let st_mask = uci_get_or("network.zte_iptv_wan.netmask", "255.255.255.252");
                let st_gw = uci_get("network.zte_iptv_wan.gateway").unwrap_or_default();
                let mut tracked = Vec::new();
                if let Some((net, pfx)) = ipcalc_v4(&st_ip, &st_mask) {
                    let cidr = format!("{net}/{pfx}");
                    let _ = backend.ip4_route(&[
                        "replace", &cidr, "dev", dev, "scope", "link", "src", &st_ip, "table",
                        &tbl_s,
                    ]);
                    tracked.push(TrackedT108Route {
                        kind: TrackedKind::Conn,
                        dst: cidr,
                        gw: "0.0.0.0".to_string(),
                        dev: dev.to_string(),
                        metric: 0,
                    });
                }
                if !st_gw.is_empty() && st_gw.parse::<Ipv4Addr>().is_ok() {
                    let gw32 = format!("{st_gw}/32");
                    install_t108_host_link(&gw32, dev, Some(&st_ip), &tbl_s, backend);
                    tracked.push(TrackedT108Route {
                        kind: TrackedKind::Gw32,
                        dst: gw32,
                        gw: "0.0.0.0".to_string(),
                        dev: dev.to_string(),
                        metric: 0,
                    });
                    install_t108_default(Some(&st_gw), dev, Some(&st_ip), 0, &tbl_s, backend);
                    tracked.push(TrackedT108Route {
                        kind: TrackedKind::Def,
                        dst: "default".to_string(),
                        gw: st_gw,
                        dev: dev.to_string(),
                        metric: 0,
                    });
                }
                save_tracked_t108(&tracked);
            }
        }

        if env.interface == "zte_iptv_wan" && auth_type == "pppoe" {
            if let Some(dev) = dev_opt {
                let (mut ppp_local, mut ppp_peer) = parse_ip_addr_peer(dev);
                let mut ppp_dns: Vec<String> = Vec::new();

                let ubus_raw = env.ubus_wan_json_override.clone().or_else(|| {
                    run_stdout("ubus", &["-S", "call", "network.interface.zte_iptv_wan", "status"])
                });
                if let Some(raw) = ubus_raw {
                    if let Some(st) = parse_ubus_wan_status(&raw) {
                        if ppp_local.is_empty() && st.ipaddr.parse::<Ipv4Addr>().is_ok() {
                            ppp_local = st.ipaddr;
                        }
                        if ppp_peer.is_empty() && st.ptp.parse::<Ipv4Addr>().is_ok() {
                            ppp_peer = st.ptp;
                        }
                        ppp_dns = st.dns;
                    }
                }

                let mut tracked = Vec::new();
                if !ppp_peer.is_empty() && !ppp_local.is_empty() {
                    let peer32 = format!("{ppp_peer}/32");
                    install_t108_host_link(&peer32, dev, Some(&ppp_local), &tbl_s, backend);
                    tracked.push(TrackedT108Route {
                        kind: TrackedKind::Gw32,
                        dst: peer32,
                        gw: "0.0.0.0".to_string(),
                        dev: dev.to_string(),
                        metric: 0,
                    });
                    install_t108_default(Some(&ppp_peer), dev, Some(&ppp_local), 0, &tbl_s, backend);
                    tracked.push(TrackedT108Route {
                        kind: TrackedKind::Def,
                        dst: "default".to_string(),
                        gw: ppp_peer.clone(),
                        dev: dev.to_string(),
                        metric: 0,
                    });
                } else if !ppp_local.is_empty() {
                    install_t108_default(None, dev, Some(&ppp_local), 0, &tbl_s, backend);
                    tracked.push(TrackedT108Route {
                        kind: TrackedKind::Def,
                        dst: "default".to_string(),
                        gw: "0.0.0.0".to_string(),
                        dev: dev.to_string(),
                        metric: 0,
                    });
                }
                save_tracked_t108(&tracked);

                let dns_joined = sanitize_ipv4_dns_list(&ppp_dns.join(" "))
                    .into_iter()
                    .map(|ip| ip.to_string())
                    .collect::<Vec<_>>()
                    .join(" ");
                let lease_buf = format!(
                    "proto=pppoe\nl3_device={dev}\nip={ppp_local}\nmask=32\nrouter={ppp_peer}\ndns={dns_joined}\n"
                );
                let _ = write_atomic_under_root(LEASE_FILE, &lease_buf, 0o644);

                if mode == "ipoe_route" {
                    sync_iptv_dhcp_dns_option(&dns_joined);
                }
            }
        }

        if env.interface == "zte_iptv_mcast" {
            if let Some(dev) = dev_opt {
                if let Some(mc_ip) = uci_get("network.zte_iptv_mcast.ipaddr").filter(|s| !s.is_empty()) {
                    let mc_mask = uci_get_or("network.zte_iptv_mcast.netmask", "255.255.255.252");
                    if let Some((net, pfx)) = ipcalc_v4(&mc_ip, &mc_mask) {
                        let cidr = format!("{net}/{pfx}");
                        let _ = backend.ip4_route(&[
                            "replace", &cidr, "dev", dev, "scope", "link", "src", &mc_ip, "table",
                            &tbl_s,
                        ]);
                    }
                }
            }
        }
    }

    // Note: do NOT reload omcproxy/msd here — procd interface.* triggers own that!
    0
}

fn parse_ip_addr_peer(dev: &str) -> (String, String) {
    let Some(out) = run_stdout("ip", &["-4", "-o", "addr", "show", "dev", dev]) else {
        return (String::new(), String::new());
    };
    let Some(first) = out.lines().next() else {
        return (String::new(), String::new());
    };
    let toks: Vec<&str> = first.split_whitespace().collect();
    let mut local = String::new();
    let mut peer = String::new();
    for i in 0..toks.len() {
        if toks[i] == "inet" {
            if let Some(v) = toks.get(i + 1) {
                let ip = v.split('/').next().unwrap_or("");
                if ip.parse::<Ipv4Addr>().is_ok() {
                    local = ip.to_string();
                }
            }
        } else if toks[i] == "peer" {
            if let Some(v) = toks.get(i + 1) {
                let ip = v.split('/').next().unwrap_or("");
                if ip.parse::<Ipv4Addr>().is_ok() {
                    peer = ip.to_string();
                }
            }
        }
    }
    (local, peer)
}

/* ========================= 3. hook-net ========================= */

#[derive(Debug, Clone, Default)]
pub struct NetHookEnv {
    pub action: String,
    pub dev: String,
}

impl NetHookEnv {
    pub fn from_process_env() -> Self {
        let dev = std::env::var("DEVICENAME")
            .ok()
            .filter(|s| !s.is_empty())
            .or_else(|| std::env::var("INTERFACE").ok())
            .unwrap_or_default();
        Self {
            action: std::env::var("ACTION").unwrap_or_default(),
            dev,
        }
    }
}

pub fn run_hook_net() -> i32 {
    let env = NetHookEnv::from_process_env();
    hook_net_with(&env)
}

/// Handle netdev `add` events for `br-iptv` AND member subifs across ALL modes
/// (replaces 52L `/etc/hotplug.d/net/96-zte-iptv` without detached background subshells).
pub fn hook_net_with(env: &NetHookEnv) -> i32 {
    if env.action != "add" || !is_safe_sysfs_dev_name(&env.dev) {
        return 0;
    }

    let iptv_enabled = uci_get_or("zte_iptv.main.enabled", "0") == "1";
    let omc_enabled = uci_get_or("zte_omcproxy.main.enabled", "0") == "1";
    let msd_enabled = uci_get_or("zte_msd.main.enabled", "0") == "1";
    if !iptv_enabled && !omc_enabled && !msd_enabled {
        return 0;
    }

    let mode = uci_get_or("zte_iptv.main.mode", "ipoe_wan_only");
    let vlan_id = uci_get("zte_iptv.main.vlan_id").unwrap_or_default();
    let mcast_vlan = uci_get("zte_iptv.main.mcast_vlan").unwrap_or_default();
    let wan_dev = resolve_wan_dev();

    let wan_subif = uci_get("network.zte_iptv_wan_dev.name")
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| {
            if !wan_dev.is_empty() && !vlan_id.is_empty() {
                format!("{wan_dev}.{vlan_id}")
            } else {
                String::new()
            }
        });
    let mcast_subif = uci_get("network.zte_iptv_mcast_dev.name")
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| {
            if !wan_dev.is_empty() && !mcast_vlan.is_empty() && mcast_vlan != vlan_id {
                format!("{wan_dev}.{mcast_vlan}")
            } else {
                String::new()
            }
        });
    let lease_dev = read_text(LEASE_FILE)
        .and_then(|t| parse_kv_value(&t, "l3_device"))
        .unwrap_or_default();

    let is_relevant = env.dev == "br-iptv"
        || (!wan_subif.is_empty() && env.dev == wan_subif)
        || (!mcast_subif.is_empty() && env.dev == mcast_subif)
        || env.dev == "pppoe-zte_iptv_wan"
        || env.dev == "pppoe-zte_iptv_"
        || (!lease_dev.is_empty() && env.dev == lease_dev);

    if !is_relevant {
        return 0;
    }

    // Bounded poll (max 20 x 100ms = 2s; 0ms in offline sysroot) when waiting for brif attachment
    if iptv_enabled
        && mode == "ipoe_bridge"
        && ((!mcast_subif.is_empty() && env.dev == mcast_subif)
            || (!wan_subif.is_empty() && env.dev == wan_subif))
        && !is_offline_sysroot()
    {
        let brif_path = resolve_path(&format!("/sys/class/net/br-iptv/brif/{}", env.dev));
        for _ in 0..20 {
            if brif_path.is_dir() {
                break;
            }
            thread::sleep(Duration::from_millis(100));
        }
    }

    let _lock = match FlockGuard::acquire_bounded(Duration::from_secs(5)) {
        Ok(g) => g,
        Err(_) => return 0,
    };

    reconcile_iptv_sysctls(&SysctlReconcileOpts {
        extra_rp_devs: &[env.dev.as_str()],
        igmp_devs: &[env.dev.as_str()],
        omc_down_bridges: &[],
        omc_snooping_guard: false,
        apply_bridge_flags: true,
    });
    0
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::{Path, PathBuf};
    use std::process::Command;
    use std::sync::atomic::{AtomicU64, Ordering};

    static TMP_SEQ: AtomicU64 = AtomicU64::new(0);

    #[derive(Default)]
    struct RecordingRouteBackend {
        calls: Vec<Vec<String>>,
    }

    impl RouteBackend for RecordingRouteBackend {
        fn ip4_route(&mut self, args: &[&str]) -> bool {
            self.calls
                .push(args.iter().map(|s| (*s).to_string()).collect());
            true
        }
    }

    fn make_isolated_sysroot(tag: &str) -> PathBuf {
        let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let root = std::env::temp_dir().join(format!(
            "zte-iptv-hooks-{tag}-{}-{seq}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(root.join("etc/config")).unwrap();
        fs::create_dir_all(root.join("var/run/zte-iptv")).unwrap();
        fs::create_dir_all(root.join("var/lock")).unwrap();
        fs::create_dir_all(root.join("sys/class/net")).unwrap();
        fs::create_dir_all(root.join("proc/sys/net/ipv4/conf")).unwrap();
        root
    }

    /// Execute `body` in an isolated child copy of the test binary with its own `ZTE_SYSROOT`,
    /// completely eliminating concurrent `ZTE_SYSROOT` races against `crate::tests::ENV_LOCK`.
    fn run_in_isolated_sysroot(test_full_name: &str, tag: &str, body: impl FnOnce(&Path)) {
        if std::env::var_os("ZTE_IPTV_HOOKS_CHILD").is_some() {
            let root = PathBuf::from(std::env::var("ZTE_SYSROOT").expect("child ZTE_SYSROOT"));
            body(&root);
            return;
        }
        let root = make_isolated_sysroot(tag);
        let exe = std::env::current_exe().expect("current_exe");
        let out = Command::new(exe)
            .args(["--exact", test_full_name, "--nocapture"])
            .env("ZTE_SYSROOT", &root)
            .env("ZTE_IPTV_HOOKS_CHILD", "1")
            .env_remove("ZTE_UCI_USE_CLI")
            .output()
            .expect("spawn isolated hooks test child");
        let _ = fs::remove_dir_all(&root);
        assert!(
            out.status.success(),
            "isolated test {test_full_name} failed:\nstdout:\n{}\nstderr:\n{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
    }

    #[test]
    fn tracked_t108_route_parse_rejects_corrupt_and_unsafe_dev() {
        let valid = TrackedT108Route::parse_line("def default 10.20.0.1 pon.45 500").unwrap();
        assert_eq!(valid.kind, TrackedKind::Def);
        assert_eq!(valid.dst, "default");
        assert_eq!(valid.gw, "10.20.0.1");
        assert_eq!(valid.dev, "pon.45");
        assert_eq!(valid.metric, 500);
        assert_eq!(valid.to_line(), "def default 10.20.0.1 pon.45 500");

        // Non-numeric metric defaults to 0 for otherwise valid lines
        let fallback_metric =
            TrackedT108Route::parse_line("route 10.1.0.0/16 10.20.0.1 pon.45 badmetric").unwrap();
        assert_eq!(fallback_metric.metric, 0);

        // Corrupt lines, unknown kinds, and shell/path-traversal device names MUST be rejected
        for bad in [
            "",
            "   ",
            "def default",
            "bogus 10.0.0.0/8 10.20.0.1 pon.45 0",
            "def default 10.20.0.1 ../br-iptv 0",
            "route 10.1.0.0/16 10.20.0.1 eth0;rm 0",
            "gw32 10.20.0.1/32 0.0.0.0 dev/null 0",
            "conn 10.20.0.0/24 0.0.0.0 -baddev 0",
        ] {
            assert!(
                TrackedT108Route::parse_line(bad).is_none(),
                "must reject corrupt tracked line: {bad:?}"
            );
        }
    }

    #[test]
    fn hooks_ignore_unrelated_interfaces_events_and_unsafe_devs() {
        let mut backend = RecordingRouteBackend::default();

        // 50-zte-iptv: non-zte_iptv_wan interface is an immediate no-op
        let non_iptv = UdhcpcHookEnv {
            uci_interface: "wan".into(),
            dev: "pon.41".into(),
            ip: "10.1.2.3".into(),
            ..Default::default()
        };
        assert_eq!(hook_udhcpc_with("bound", &non_iptv, &mut backend), 0);
        assert_eq!(hook_udhcpc_with("deconfig", &non_iptv, &mut backend), 0);

        // 50-zte-iptv: unknown udhcpc event is a no-op
        let unknown_ev = UdhcpcHookEnv {
            uci_interface: "zte_iptv_wan".into(),
            dev: "pon.45".into(),
            ..Default::default()
        };
        assert_eq!(hook_udhcpc_with("leasefail", &unknown_ev, &mut backend), 0);
        assert_eq!(hook_udhcpc_with("nak", &unknown_ev, &mut backend), 0);

        // 96-zte-iptv iface: unrelated action or non-IPTV interface is a no-op
        for (act, iface) in [
            ("ifupdate", "zte_iptv_wan"),
            ("ifup", "wan"),
            ("ifdown", "lan"),
            ("", "zte_iptv_lan"),
        ] {
            let env = IfaceHookEnv {
                action: act.into(),
                interface: iface.into(),
                device: "pon.45".into(),
                ubus_wan_json_override: None,
            };
            assert_eq!(hook_iface_with(&env, &mut backend), 0);
        }

        // 96-zte-iptv net: non-add action or unsafe DEVICENAME is a no-op
        for (act, dev) in [
            ("remove", "br-iptv"),
            ("add", "../etc/passwd"),
            ("add", "eth0;touch"),
            ("add", ""),
        ] {
            let env = NetHookEnv {
                action: act.into(),
                dev: dev.into(),
            };
            assert_eq!(hook_net_with(&env), 0);
        }

        assert!(
            backend.calls.is_empty(),
            "ignored hook calls must not issue ip route mutations: {:?}",
            backend.calls
        );
    }

    #[test]
    fn hook_udhcpc_50_zte_iptv_corrupt_state_and_sanitized_dns_fail_closed() {
        run_in_isolated_sysroot(
            "ctl::hooks::tests::hook_udhcpc_50_zte_iptv_corrupt_state_and_sanitized_dns_fail_closed",
            "udhcpc-corrupt",
            |root| {
                fs::write(
                    root.join("etc/config/zte_iptv"),
                    "config iptv 'main'\n\
                     \toption enabled '1'\n\
                     \toption mode 'ipoe_route'\n\
                     \toption ip4table '108'\n\
                     \toption dhcp_enable '1'\n\
                     \toption pass_iptv_dns '1'\n\
                     \toption sync_opt121_main '1'\n\
                     \toption lan_ipaddr '192.168.88.1'\n\
                     \toption lan_netmask '255.255.255.0'\n",
                )
                .unwrap();
                fs::write(
                    root.join("etc/config/network"),
                    "config interface 'lan'\n\
                     \toption device 'br-lan'\n\
                     \toption ipaddr '192.168.10.1'\n\
                     \toption netmask '255.255.255.0'\n",
                )
                .unwrap();
                fs::write(
                    root.join("etc/config/dhcp"),
                    "config dhcp 'zte_iptv_lan'\n\
                     \toption interface 'zte_iptv_lan'\n\
                     \tlist dhcp_option '43,vendor-stb'\n\
                     \tlist dhcp_option '6,10.0.0.9'\n",
                )
                .unwrap();
                fs::create_dir_all(root.join("etc/ipsec-gw")).unwrap();
                fs::write(
                    root.join("etc/ipsec-gw/config"),
                    "TUNNEL_V4='10.250.0.0/30'\n",
                )
                .unwrap();
                fs::create_dir_all(root.join("sys/class/net/br-iptv")).unwrap();

                // Seed corrupt tracked_t108.routes & lease.env (shell injection + malformed + 1 valid)
                fs::write(
                    root.join(TRACKED_T108_FILE.trim_start_matches('/')),
                    "corrupt garbage line\n\
                     def default 10.1.1.1 eth0;rm 0\n\
                     route 10.55.0.0/16 10.20.0.1 pon.45 0\n\
                     gw32 10.20.0.1/32 0.0.0.0 ../bad 0\n",
                )
                .unwrap();
                fs::write(
                    root.join(LEASE_FILE.trim_start_matches('/')),
                    "l3_device=../bad\nip=not-an-ip\n",
                )
                .unwrap();
                fs::write(
                    root.join(OPT121_FILE.trim_start_matches('/')),
                    "bad-cidr 10.20.0.1\n10.55.0.0/16 10.20.0.1\n",
                )
                .unwrap();

                // 1. deconfig MUST seed unreachable guard first, ignore injected dev, delete valid route, clean state files
                let mut deconfig_backend = RecordingRouteBackend::default();
                let env_decfg = UdhcpcHookEnv {
                    uci_interface: "zte_iptv_wan".into(),
                    dev: "pon.45".into(),
                    ..Default::default()
                };
                assert_eq!(hook_udhcpc_with("deconfig", &env_decfg, &mut deconfig_backend), 0);
                assert!(
                    !deconfig_backend.calls.is_empty(),
                    "deconfig should seed unreachable guard and prune valid tracked route"
                );
                assert_eq!(
                    deconfig_backend.calls[0],
                    vec!["replace", "unreachable", "default", "metric", "65535", "table", "108"],
                    "unreachable guard MUST be installed before any route deletion"
                );
                assert!(
                    deconfig_backend
                        .calls
                        .iter()
                        .any(|c| c == &["del", "10.55.0.0/16", "via", "10.20.0.1", "dev", "pon.45", "table", "108"]),
                    "valid tracked route should be deleted: {:?}",
                    deconfig_backend.calls
                );
                assert!(
                    !deconfig_backend
                        .calls
                        .iter()
                        .any(|c| c.iter().any(|tok| tok.contains(';') || tok.contains(".."))),
                    "corrupt/injected dev names must never reach ip route: {:?}",
                    deconfig_backend.calls
                );
                assert!(!root.join(TRACKED_T108_FILE.trim_start_matches('/')).exists());
                assert!(!root.join(LEASE_FILE.trim_start_matches('/')).exists());
                assert!(!root.join(OPT121_FILE.trim_start_matches('/')).exists());

                // 2. bound with poisoned DNS & forbidden LAN/IPsec opt121 prefixes:
                //    - filters forbidden 192.168.10.0/24 & 10.250.0.0/30 out of main table
                //    - preserves non-Option-6 STB option 43 while sanitizing Option 6 to valid IPv4 only
                let mut bound_backend = RecordingRouteBackend::default();
                let env_bound = UdhcpcHookEnv {
                    uci_interface: "zte_iptv_wan".into(),
                    dev: "pon.45".into(),
                    ip: "10.20.0.10".into(),
                    subnet: "255.255.255.0".into(),
                    router: "10.20.0.1".into(),
                    staticroutes: "192.168.10.0/24 10.20.0.1 10.250.0.0/30 10.20.0.1 10.88.0.0/16 10.20.0.254".into(),
                    dns: "1.1.1.1;rm -rf / 10.20.0.53 not-an-ip 10.20.0.54".into(),
                    serverid: "10.20.0.1".into(),
                    lease: "3600".into(),
                    ..Default::default()
                };
                assert_eq!(hook_udhcpc_with("bound", &env_bound, &mut bound_backend), 0);

                let main_routes = fs::read_to_string(root.join(MAIN_OPT121_FILE.trim_start_matches('/'))).unwrap();
                assert!(main_routes.contains("10.88.0.0/16 10.20.0.254 pon.45"), "{main_routes}");
                assert!(!main_routes.contains("192.168.10.0/24"), "LAN subnet must never leak to main table: {main_routes}");
                assert!(!main_routes.contains("10.250.0.0/30"), "IPsec tunnel subnet must never leak to main table: {main_routes}");

                let dhcp_after = fs::read_to_string(root.join("etc/config/dhcp")).unwrap();
                assert!(dhcp_after.contains("43,vendor-stb"), "non-Opt6 STB option must be preserved: {dhcp_after}");
                assert!(dhcp_after.contains("6,10.20.0.53,10.20.0.54"), "only sanitized IPv4 DNS allowed: {dhcp_after}");
                assert!(!dhcp_after.contains(';'), "shell metachars must be stripped: {dhcp_after}");

                // 3. bound with unsafe dev name fails closed without mutating routes
                let mut bad_dev_backend = RecordingRouteBackend::default();
                let env_bad_dev = UdhcpcHookEnv {
                    uci_interface: "zte_iptv_wan".into(),
                    dev: "pon.45;id".into(),
                    ip: "10.20.0.10".into(),
                    ..Default::default()
                };
                assert_eq!(hook_udhcpc_with("bound", &env_bad_dev, &mut bad_dev_backend), 0);
                assert!(bad_dev_backend.calls.is_empty());
            },
        );
    }

    #[test]
    fn hook_iface_96_zte_iptv_missing_wan_and_corrupt_ubus_fail_closed() {
        run_in_isolated_sysroot(
            "ctl::hooks::tests::hook_iface_96_zte_iptv_missing_wan_and_corrupt_ubus_fail_closed",
            "iface-fault",
            |root| {
                fs::write(
                    root.join("etc/config/zte_iptv"),
                    "config iptv 'main'\n\
                     \toption enabled '1'\n\
                     \toption mode 'ipoe_route'\n\
                     \toption auth_type 'pppoe'\n\
                     \toption ip4table '108'\n",
                )
                .unwrap();

                // 1. Missing WAN device (`device == ""`) on ifup: seeds unreachable guard, installs 0 bogus routes
                let mut backend_missing = RecordingRouteBackend::default();
                let env_missing = IfaceHookEnv {
                    action: "ifup".into(),
                    interface: "zte_iptv_wan".into(),
                    device: String::new(),
                    ubus_wan_json_override: None,
                };
                assert_eq!(hook_iface_with(&env_missing, &mut backend_missing), 0);
                assert_eq!(
                    backend_missing.calls,
                    vec![vec![
                        "replace",
                        "unreachable",
                        "default",
                        "metric",
                        "65535",
                        "table",
                        "108"
                    ]]
                );

                // 2. Corrupt ubus JSON on PPPoE ifup: fails closed cleanly without panicking or bad routes
                let mut backend_corrupt = RecordingRouteBackend::default();
                let env_corrupt = IfaceHookEnv {
                    action: "ifup".into(),
                    interface: "zte_iptv_wan".into(),
                    device: "pppoe-zte_iptv_wan".into(),
                    ubus_wan_json_override: Some("{not-valid-json".into()),
                };
                assert_eq!(hook_iface_with(&env_corrupt, &mut backend_corrupt), 0);
                assert!(
                    !backend_corrupt
                        .calls
                        .iter()
                        .any(|c| c.first().map(String::as_str) == Some("replace")
                            && c.get(1).map(String::as_str) == Some("default")),
                    "corrupt ubus must not install broken default route: {:?}",
                    backend_corrupt.calls
                );

                // 3. PPPoE ifdown with corrupt lease.env + corrupt tracked file:
                //    installs unreachable guard FIRST, never passes unsafe dev, removes stale state files
                fs::write(
                    root.join(LEASE_FILE.trim_start_matches('/')),
                    "l3_device=eth0;evil\nrouter=not-an-ip\n",
                )
                .unwrap();
                fs::write(
                    root.join(TRACKED_T108_FILE.trim_start_matches('/')),
                    "corrupt\ndef default 10.0.0.1 ../bad 0\n",
                )
                .unwrap();
                let mut backend_down = RecordingRouteBackend::default();
                let env_down = IfaceHookEnv {
                    action: "ifdown".into(),
                    interface: "zte_iptv_wan".into(),
                    device: String::new(),
                    ubus_wan_json_override: None,
                };
                assert_eq!(hook_iface_with(&env_down, &mut backend_down), 0);
                assert_eq!(
                    backend_down.calls[0],
                    vec!["replace", "unreachable", "default", "metric", "65535", "table", "108"]
                );
                assert!(
                    !backend_down
                        .calls
                        .iter()
                        .any(|c| c.iter().any(|t| t.contains(';') || t.contains(".."))),
                    "corrupt lease device must never reach ip route: {:?}",
                    backend_down.calls
                );
                assert!(!root.join(LEASE_FILE.trim_start_matches('/')).exists());
                assert!(!root.join(TRACKED_T108_FILE.trim_start_matches('/')).exists());
            },
        );
    }

    #[test]
    fn hook_net_96_zte_iptv_reconciles_member_subif_without_touching_default_rp_filter() {
        run_in_isolated_sysroot(
            "ctl::hooks::tests::hook_net_96_zte_iptv_reconciles_member_subif_without_touching_default_rp_filter",
            "net-hook",
            |root| {
                fs::write(
                    root.join("etc/config/zte_iptv"),
                    "config iptv 'main'\n\
                     \toption enabled '1'\n\
                     \toption mode 'ipoe_bridge'\n\
                     \toption wan_dev 'pon'\n\
                     \toption vlan_id '45'\n\
                     \toption bridge_igmp_snooping '0'\n",
                )
                .unwrap();
                for p in [
                    "proc/sys/net/ipv4/conf/default/rp_filter",
                    "proc/sys/net/ipv4/conf/all/rp_filter",
                    "proc/sys/net/ipv4/conf/pon.45/rp_filter",
                    "proc/sys/net/ipv4/conf/eth9/rp_filter",
                ] {
                    let full = root.join(p);
                    fs::create_dir_all(full.parent().unwrap()).unwrap();
                    fs::write(&full, "1\n").unwrap();
                }
                fs::create_dir_all(root.join("sys/class/net/br-iptv/bridge")).unwrap();
                fs::write(root.join("sys/class/net/br-iptv/bridge/multicast_snooping"), "1\n")
                    .unwrap();

                // Unrelated netdev must be ignored completely
                assert_eq!(
                    hook_net_with(&NetHookEnv {
                        action: "add".into(),
                        dev: "eth9".into(),
                    }),
                    0
                );
                assert_eq!(
                    fs::read_to_string(root.join("proc/sys/net/ipv4/conf/eth9/rp_filter"))
                        .unwrap()
                        .trim(),
                    "1"
                );

                // Member subif pon.45 triggers reconciliation without touching default/rp_filter
                assert_eq!(
                    hook_net_with(&NetHookEnv {
                        action: "add".into(),
                        dev: "pon.45".into(),
                    }),
                    0
                );
                assert_eq!(
                    fs::read_to_string(root.join("proc/sys/net/ipv4/conf/pon.45/rp_filter"))
                        .unwrap()
                        .trim(),
                    "0"
                );
                assert_eq!(
                    fs::read_to_string(root.join("proc/sys/net/ipv4/conf/default/rp_filter"))
                        .unwrap()
                        .trim(),
                    "1",
                    "96-zte-iptv MUST NEVER touch conf/default/rp_filter"
                );
                assert_eq!(
                    fs::read_to_string(
                        root.join("sys/class/net/br-iptv/bridge/multicast_snooping")
                    )
                    .unwrap()
                    .trim(),
                    "0"
                );
            },
        );
    }
}
