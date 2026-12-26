// SPDX-License-Identifier: GPL-2.0-only
//! IPsec gateway dataplane: symmetric TPROXY conflict check, dual-stack & Multi-WAN
//! interface discovery, `xfrm0` lifecycle, scoped policy routes, dynamic `nftables`
//! renderer with `nft -c -f` dry-run validation, and `fw4` `wan` zone wiring.
//!
//! Note: Does NOT insert `skip_ft_xfrm0` at index 0 of `inet fw4 forward` —
//! P0-06 `fw4` patch 006 excludes `iifname != "xfrm*" oifname != "xfrm*"` natively.

use std::fs;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use ferro_common::atomic_io;
use ferro_common::json::JsonValue;
use ferro_common::uci::UciPackage;

use crate::config::{is_valid_netdev_name, parse_single_ip, IpsecGwConfig};
use crate::sys::{resolve_root, CmdRunner, TPROXY_OWNER_FILE};

pub const STATE_DIR: &str = "/etc/ipsec-gw";
pub const ROUTES_STATE_FILE: &str = "/etc/ipsec-gw/routes.state.json";
pub const IPSEC_GW_NFT_FILE: &str = "/etc/ipsec-gw/ipsec_gw.nft";
pub const GEOIP_V4_NFT_FILE: &str = "/etc/ipsec-gw/geoip_cn.nft";
pub const GEOIP_V6_NFT_FILE: &str = "/etc/ipsec-gw/geoip6_cn.nft";

const CMD_TIMEOUT_MS: u64 = 5_000;
const FW_RELOAD_TIMEOUT_MS: u64 = 15_000;
static NFT_TMP_SEQ: AtomicU64 = AtomicU64::new(0);

/// RAII temp file guard ensuring temporary nftables staging files are always unlinked.
pub struct TempFileGuard {
    path: PathBuf,
}

impl TempFileGuard {
    pub fn create(dir: &Path, prefix: &str, content: &str, mode: u32) -> Result<Self, String> {
        fs::create_dir_all(dir)
            .map_err(|e| format!("failed creating temp dir {}: {e}", dir.display()))?;
        let seq = NFT_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let path = dir.join(format!(".{prefix}.{}.{seq}.tmp", std::process::id()));
        atomic_io::write_atomic_str(&path, content, mode)
            .map_err(|e| format!("failed staging temp file {}: {e}", path.display()))?;
        Ok(Self { path })
    }

    pub fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TempFileGuard {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.path);
    }
}

/// Discovered IPv4 and IPv6 WAN devices (resolved independently for dual-stack & Multi-WAN).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct WanDevs {
    pub v4_dev: Option<String>,
    pub v6_dev: Option<String>,
}

impl WanDevs {
    pub fn xfrm_parent(&self) -> &str {
        self.v4_dev
            .as_deref()
            .or(self.v6_dev.as_deref())
            .filter(|d| !d.is_empty() && is_valid_netdev_name(d))
            .unwrap_or("lo")
    }
}

/// Symmetric TPROXY conflict check: reject IPsec-GW startup with `"CONFLICT: ..."` when
/// `ferro_tproxy` is active (via `/var/run/ferro-tproxy-owner` or live `table inet ferro_tproxy`).
pub fn check_tproxy_conflict(root: &Path, runner: &dyn CmdRunner) -> Result<(), String> {
    let owner_path = resolve_root(root, TPROXY_OWNER_FILE);
    if let Ok(raw) = fs::read_to_string(&owner_path) {
        let owner = raw.lines().next().unwrap_or("").trim();
        if !owner.is_empty() {
            return Err(format!(
                "CONFLICT: transparent proxy '{owner}' (ferro_tproxy) is active; stop TPROXY before enabling IPsec gateway"
            ));
        }
    }
    if let Ok(out) = runner.run("nft", &["list", "table", "inet", "ferro_tproxy"], 3_000) {
        if out.code == 0 {
            return Err(
                "CONFLICT: nftables table inet ferro_tproxy is active; stop TPROXY before enabling IPsec gateway"
                    .to_string(),
            );
        }
    }
    Ok(())
}

/// Parse the preferred default-route egress device from `ip [-4|-6] route show default` output.
/// Selects the route with the lowest metric (defaulting to metric 0 when omitted) and skips `xfrm0`/`lo`.
pub fn parse_default_route_dev(text: &str) -> Option<String> {
    let mut best: Option<(u32, String)> = None;
    for raw in text.lines() {
        let line = raw.trim();
        if line.is_empty() || !line.starts_with("default") {
            continue;
        }
        let toks: Vec<&str> = line.split_ascii_whitespace().collect();
        let mut dev: Option<&str> = None;
        let mut metric: u32 = 0;
        let mut i = 0usize;
        while i + 1 < toks.len() {
            if toks[i] == "dev" {
                dev = Some(toks[i + 1]);
                i += 2;
                continue;
            }
            if toks[i] == "metric" {
                metric = toks[i + 1].parse::<u32>().unwrap_or(u32::MAX);
                i += 2;
                continue;
            }
            i += 1;
        }
        let Some(d) = dev else { continue };
        if d == "lo" || d == "xfrm0" || d == "br-lan" || !is_valid_netdev_name(d) {
            continue;
        }
        match &best {
            Some((best_m, _)) if metric >= *best_m => {}
            _ => best = Some((metric, d.to_string())),
        }
    }
    best.map(|(_, d)| d)
}

/// Discover IPv4 and IPv6 WAN egress devices independently (supports dual-stack separate devs & Multi-WAN).
pub fn discover_wan_devs(cfg: &IpsecGwConfig, runner: &dyn CmdRunner) -> WanDevs {
    let v4_route = runner
        .run("ip", &["-4", "route", "show", "default"], 3_000)
        .ok()
        .filter(|o| o.code == 0)
        .and_then(|o| parse_default_route_dev(&o.stdout));
    let v6_route = runner
        .run("ip", &["-6", "route", "show", "default"], 3_000)
        .ok()
        .filter(|o| o.code == 0)
        .and_then(|o| parse_default_route_dev(&o.stdout));

    if !cfg.wan_iface.is_empty() && is_valid_netdev_name(&cfg.wan_iface) {
        WanDevs {
            v4_dev: Some(cfg.wan_iface.clone()),
            v6_dev: v6_route.or_else(|| Some(cfg.wan_iface.clone())),
        }
    } else {
        WanDevs {
            v4_dev: v4_route,
            v6_dev: v6_route,
        }
    }
}

fn is_global_unicast_v6(ip: Ipv6Addr) -> bool {
    let s0 = ip.segments()[0];
    !ip.is_unspecified()
        && !ip.is_loopback()
        && !ip.is_multicast()
        && (s0 & 0xffc0) != 0xfe80 // link-local fe80::/10
        && (s0 & 0xfe00) != 0xfc00 // ULA fc00::/7
}

/// Parse global unicast non-deprecated/non-tentative IPv6 addresses from `ip -6 -o addr show ...`.
pub fn parse_global_unicast_v6_addrs(text: &str, exclude_devs: &[&str]) -> Vec<Ipv6Addr> {
    let mut out = Vec::new();
    for raw in text.lines() {
        let line = raw.trim();
        if line.is_empty()
            || line.contains("deprecated")
            || line.contains("tentative")
            || line.contains("dadfailed")
        {
            continue;
        }
        let toks: Vec<&str> = line.split_ascii_whitespace().collect();
        if toks.len() < 4 {
            continue;
        }
        let dev = toks[1];
        if exclude_devs.iter().any(|ex| *ex == dev) {
            continue;
        }
        for w in toks.windows(2) {
            if w[0] == "inet6" {
                let addr_s = w[1].split('/').next().unwrap_or("");
                if let Ok(ip) = addr_s.parse::<Ipv6Addr>() {
                    if is_global_unicast_v6(ip) && !out.contains(&ip) {
                        out.push(ip);
                    }
                }
            }
        }
    }
    out
}

/// Discover live WAN global unicast IPv6 address (checking `v6_dev` first, then `v4_dev`).
pub fn discover_wan_global_v6(wan_devs: &WanDevs, runner: &dyn CmdRunner) -> Option<Ipv6Addr> {
    let mut candidates: Vec<&str> = Vec::new();
    if let Some(d6) = wan_devs.v6_dev.as_deref() {
        candidates.push(d6);
    }
    if let Some(d4) = wan_devs.v4_dev.as_deref() {
        if !candidates.contains(&d4) {
            candidates.push(d4);
        }
    }
    for dev in candidates {
        if dev == "lo" {
            continue;
        }
        if let Ok(out) = runner.run(
            "ip",
            &["-6", "-o", "addr", "show", "dev", dev, "scope", "global"],
            3_000,
        ) {
            if out.code == 0 {
                if let Some(ip) = parse_global_unicast_v6_addrs(&out.stdout, &[]).into_iter().next()
                {
                    return Some(ip);
                }
            }
        }
    }
    None
}

/// Discover all live global unicast IPv6 addresses across the system.
pub fn discover_all_live_global_v6(runner: &dyn CmdRunner) -> Vec<Ipv6Addr> {
    runner
        .run("ip", &["-6", "-o", "addr", "show", "scope", "global"], 3_000)
        .ok()
        .filter(|o| o.code == 0)
        .map(|o| parse_global_unicast_v6_addrs(&o.stdout, &[]))
        .unwrap_or_default()
}

/// Parse existing `xfrm0` parent link and `if_id` from `ip -d link show dev xfrm0`.
pub fn parse_xfrm0_detail(text: &str) -> (Option<String>, Option<u32>) {
    let mut parent = None;
    let mut if_id = None;
    for line in text.lines() {
        let toks: Vec<&str> = line.split_ascii_whitespace().collect();
        if parent.is_none() {
            if let Some(name_tok) = toks.get(1) {
                let cleaned = name_tok.trim_end_matches(':');
                if let Some((_, p)) = cleaned.split_once('@') {
                    if !p.is_empty() && p != "NONE" {
                        parent = Some(p.to_string());
                    }
                }
            }
        }
        for w in toks.windows(2) {
            if w[0] == "if_id" {
                let raw = w[1];
                let parsed = if let Some(h) = raw.strip_prefix("0x").or_else(|| raw.strip_prefix("0X"))
                {
                    u32::from_str_radix(h, 16).ok()
                } else {
                    raw.parse::<u32>().ok()
                };
                if parsed.is_some() {
                    if_id = parsed;
                }
            }
        }
    }
    (parent, if_id)
}

/// Create or reconcile `xfrm0` device (recreating if `if_id` or parent WAN device drifted,
/// and flushing stale tunnel addresses before applying `tunnel_v4`/`tunnel_v6`).
pub fn setup_xfrm_dev(
    cfg: &IpsecGwConfig,
    wan_devs: &WanDevs,
    runner: &dyn CmdRunner,
) -> Result<(), String> {
    let want_parent = wan_devs.xfrm_parent();
    let if_id_str = cfg.if_id.to_string();
    let mtu_str = cfg.mtu.to_string();

    let inspect = runner.run("ip", &["-d", "link", "show", "dev", "xfrm0"], CMD_TIMEOUT_MS)?;
    let exists = inspect.code == 0;
    let mut need_create = !exists;

    if exists {
        let (cur_parent, cur_if_id) = parse_xfrm0_detail(&inspect.stdout);
        let if_id_drift = cur_if_id.is_some_and(|id| id != cfg.if_id);
        let parent_drift = want_parent != "lo"
            && cur_parent
                .as_deref()
                .is_some_and(|p| p != want_parent && p != "NONE");
        if if_id_drift || parent_drift {
            let _ = runner.run("ip", &["link", "del", "xfrm0"], CMD_TIMEOUT_MS);
            need_create = true;
        }
    }

    if need_create {
        let add = runner.run(
            "ip",
            &[
                "link",
                "add",
                "xfrm0",
                "type",
                "xfrm",
                "dev",
                want_parent,
                "if_id",
                &if_id_str,
            ],
            CMD_TIMEOUT_MS,
        )?;
        if add.code != 0 {
            let fb = runner.run(
                "ip",
                &[
                    "link", "add", "xfrm0", "type", "xfrm", "dev", "lo", "if_id", &if_id_str,
                ],
                CMD_TIMEOUT_MS,
            )?;
            if fb.code != 0 {
                return Err(format!(
                    "failed to create xfrm0 device (if_id={}): {}",
                    cfg.if_id,
                    fb.stderr.trim()
                ));
            }
        }
    }

    let up = runner.run(
        "ip",
        &["link", "set", "xfrm0", "mtu", &mtu_str, "up"],
        CMD_TIMEOUT_MS,
    )?;
    if up.code != 0 {
        return Err(format!("failed bringing up xfrm0: {}", up.stderr.trim()));
    }

    // Flush stale global tunnel addresses so tunnel_v4/v6 edits never leave old IPs attached.
    let _ = runner.run(
        "ip",
        &["-4", "addr", "flush", "dev", "xfrm0", "scope", "global"],
        CMD_TIMEOUT_MS,
    );
    let _ = runner.run(
        "ip",
        &["-6", "addr", "flush", "dev", "xfrm0", "scope", "global"],
        CMD_TIMEOUT_MS,
    );

    if !cfg.tunnel_v4.is_empty() {
        let r = runner.run(
            "ip",
            &["addr", "replace", &cfg.tunnel_v4, "dev", "xfrm0"],
            CMD_TIMEOUT_MS,
        )?;
        if r.code != 0 {
            return Err(format!(
                "failed assigning tunnel_v4 {} on xfrm0: {}",
                cfg.tunnel_v4,
                r.stderr.trim()
            ));
        }
    }
    if !cfg.tunnel_v6.is_empty() {
        let r = runner.run(
            "ip",
            &["-6", "addr", "replace", &cfg.tunnel_v6, "dev", "xfrm0"],
            CMD_TIMEOUT_MS,
        )?;
        if r.code != 0 {
            return Err(format!(
                "failed assigning tunnel_v6 {} on xfrm0: {}",
                cfg.tunnel_v6,
                r.stderr.trim()
            ));
        }
    }
    Ok(())
}

#[derive(Debug, Clone, Default)]
struct RouteState {
    table: u32,
    fwmark: u8,
    remotes_v4: Vec<String>,
    remotes_v6: Vec<String>,
}

impl RouteState {
    fn load(root: &Path) -> Option<Self> {
        let raw = fs::read_to_string(resolve_root(root, ROUTES_STATE_FILE)).ok()?;
        let val = JsonValue::parse(&raw).ok()?;
        let table = val.get_u64("table")? as u32;
        let fwmark = val.get_u64("fwmark")? as u8;
        let remotes_v4 = val
            .get_array("remotes_v4")
            .map(|a| {
                a.iter()
                    .filter_map(|v| v.as_str().map(str::to_string))
                    .collect()
            })
            .unwrap_or_default();
        let remotes_v6 = val
            .get_array("remotes_v6")
            .map(|a| {
                a.iter()
                    .filter_map(|v| v.as_str().map(str::to_string))
                    .collect()
            })
            .unwrap_or_default();
        Some(Self {
            table,
            fwmark,
            remotes_v4,
            remotes_v6,
        })
    }

    fn save(&self, root: &Path) -> Result<(), String> {
        let obj = JsonValue::Object(vec![
            ("table".to_string(), JsonValue::Uint(self.table as u64)),
            ("fwmark".to_string(), JsonValue::Uint(self.fwmark as u64)),
            (
                "remotes_v4".to_string(),
                JsonValue::Array(
                    self.remotes_v4
                        .iter()
                        .map(|s| JsonValue::Str(s.clone()))
                        .collect(),
                ),
            ),
            (
                "remotes_v6".to_string(),
                JsonValue::Array(
                    self.remotes_v6
                        .iter()
                        .map(|s| JsonValue::Str(s.clone()))
                        .collect(),
                ),
            ),
        ]);
        let path = resolve_root(root, ROUTES_STATE_FILE);
        atomic_io::write_atomic_str(&path, &(obj.to_json_string() + "\n"), 0o600)
            .map_err(|e| format!("failed saving {}: {e}", path.display()))
    }
}

fn delete_scoped_rules(state: &RouteState, runner: &dyn CmdRunner) {
    let fwmark_spec = format!("0x{:02x}/0xff", state.fwmark);
    let table_str = state.table.to_string();

    if state.fwmark != 0 && state.table != 0 {
        let _ = runner.run(
            "ip",
            &[
                "rule", "del", "pref", "1000", "fwmark", &fwmark_spec, "lookup", &table_str,
            ],
            CMD_TIMEOUT_MS,
        );
        let _ = runner.run(
            "ip",
            &[
                "-6", "rule", "del", "pref", "1000", "fwmark", &fwmark_spec, "lookup", &table_str,
            ],
            CMD_TIMEOUT_MS,
        );
    }
    for r4 in &state.remotes_v4 {
        let cidr = format!("{r4}/32");
        let _ = runner.run(
            "ip",
            &["rule", "del", "pref", "500", "to", &cidr, "lookup", "main"],
            CMD_TIMEOUT_MS,
        );
    }
    for r6 in &state.remotes_v6 {
        let cidr = format!("{r6}/128");
        let _ = runner.run(
            "ip",
            &[
                "-6", "rule", "del", "pref", "500", "to", &cidr, "lookup", "main",
            ],
            CMD_TIMEOUT_MS,
        );
    }
    if state.table != 0 {
        let _ = runner.run(
            "ip",
            &["route", "flush", "table", &table_str],
            CMD_TIMEOUT_MS,
        );
        let _ = runner.run(
            "ip",
            &["-6", "route", "flush", "table", &table_str],
            CMD_TIMEOUT_MS,
        );
    }
}

/// Remove ONLY tracked IPsec-GW policy rules (`fwmark`/`table`/`to`) and flush its routing table.
pub fn clear_routes(root: &Path, cfg: &IpsecGwConfig, runner: &dyn CmdRunner) {
    if let Some(prev) = RouteState::load(root) {
        delete_scoped_rules(&prev, runner);
    }
    let cur = RouteState {
        table: cfg.route_table,
        fwmark: cfg.fwmark,
        remotes_v4: cfg.server_v4.iter().cloned().collect(),
        remotes_v6: cfg.server_v6.iter().cloned().collect(),
    };
    delete_scoped_rules(&cur, runner);
    let _ = fs::remove_file(resolve_root(root, ROUTES_STATE_FILE));
}

/// Install scoped policy routing rules and table defaults for `xfrm0` + all discovered remotes.
pub fn setup_routes(
    root: &Path,
    cfg: &IpsecGwConfig,
    remotes_v4: &[Ipv4Addr],
    remotes_v6: &[Ipv6Addr],
    runner: &dyn CmdRunner,
) -> Result<(), String> {
    // Clean any previous tracked rules first (handles changed fwmark/table/remotes cleanly).
    if let Some(prev) = RouteState::load(root) {
        delete_scoped_rules(&prev, runner);
    }

    let table_str = cfg.route_table.to_string();
    let fwmark_spec = format!("0x{:02x}/0xff", cfg.fwmark);

    let r4 = runner.run(
        "ip",
        &["route", "replace", "default", "dev", "xfrm0", "table", &table_str],
        CMD_TIMEOUT_MS,
    )?;
    if r4.code != 0 {
        return Err(format!(
            "failed installing IPv4 xfrm0 route in table {}: {}",
            cfg.route_table,
            r4.stderr.trim()
        ));
    }
    let r6 = runner.run(
        "ip",
        &[
            "-6", "route", "replace", "default", "dev", "xfrm0", "table", &table_str,
        ],
        CMD_TIMEOUT_MS,
    )?;
    if r6.code != 0 {
        return Err(format!(
            "failed installing IPv6 xfrm0 route in table {}: {}",
            cfg.route_table,
            r6.stderr.trim()
        ));
    }

    // Track state as we install so partial failure rollback can clean every rule accurately.
    let mut installed = RouteState {
        table: cfg.route_table,
        fwmark: cfg.fwmark,
        remotes_v4: Vec::new(),
        remotes_v6: Vec::new(),
    };

    for ip4 in remotes_v4 {
        let cidr = format!("{ip4}/32");
        let _ = runner.run(
            "ip",
            &["rule", "del", "pref", "500", "to", &cidr, "lookup", "main"],
            CMD_TIMEOUT_MS,
        );
        let add = runner.run(
            "ip",
            &["rule", "add", "pref", "500", "to", &cidr, "lookup", "main"],
            CMD_TIMEOUT_MS,
        )?;
        if add.code != 0 {
            let _ = installed.save(root);
            return Err(format!(
                "failed adding IPv4 remote bypass rule for {cidr}: {}",
                add.stderr.trim()
            ));
        }
        installed.remotes_v4.push(ip4.to_string());
    }

    for ip6 in remotes_v6 {
        let cidr = format!("{ip6}/128");
        let _ = runner.run(
            "ip",
            &[
                "-6", "rule", "del", "pref", "500", "to", &cidr, "lookup", "main",
            ],
            CMD_TIMEOUT_MS,
        );
        let add = runner.run(
            "ip",
            &[
                "-6", "rule", "add", "pref", "500", "to", &cidr, "lookup", "main",
            ],
            CMD_TIMEOUT_MS,
        )?;
        if add.code != 0 {
            let _ = installed.save(root);
            return Err(format!(
                "failed adding IPv6 remote bypass rule for {cidr}: {}",
                add.stderr.trim()
            ));
        }
        installed.remotes_v6.push(ip6.to_string());
    }

    let _ = runner.run(
        "ip",
        &[
            "rule", "del", "pref", "1000", "fwmark", &fwmark_spec, "lookup", &table_str,
        ],
        CMD_TIMEOUT_MS,
    );
    let m4 = runner.run(
        "ip",
        &[
            "rule", "add", "pref", "1000", "fwmark", &fwmark_spec, "lookup", &table_str,
        ],
        CMD_TIMEOUT_MS,
    )?;
    if m4.code != 0 {
        let _ = installed.save(root);
        return Err(format!(
            "failed adding IPv4 fwmark rule {fwmark_spec} -> table {table_str}: {}",
            m4.stderr.trim()
        ));
    }

    let _ = runner.run(
        "ip",
        &[
            "-6", "rule", "del", "pref", "1000", "fwmark", &fwmark_spec, "lookup", &table_str,
        ],
        CMD_TIMEOUT_MS,
    );
    let m6 = runner.run(
        "ip",
        &[
            "-6", "rule", "add", "pref", "1000", "fwmark", &fwmark_spec, "lookup", &table_str,
        ],
        CMD_TIMEOUT_MS,
    )?;
    if m6.code != 0 {
        let _ = installed.save(root);
        return Err(format!(
            "failed adding IPv6 fwmark rule {fwmark_spec} -> table {table_str}: {}",
            m6.stderr.trim()
        ));
    }

    installed.save(root)?;
    Ok(())
}

fn is_stock_nft_template(text: &str) -> bool {
    text.contains("# FerroOS 4.0 generic IPsec split-tunnel gateway ruleset")
        || text.contains("# Managed by FerroOS ferro-ipsec")
}

fn render_remote_bypass_lines(remotes_v4: &[Ipv4Addr], remotes_v6: &[Ipv6Addr]) -> Vec<String> {
    let mut lines = Vec::new();
    for r4 in remotes_v4 {
        lines.push(format!("        ip daddr {r4} return"));
    }
    for r6 in remotes_v6 {
        lines.push(format!("        ip6 daddr {r6} return"));
    }
    lines
}

fn render_cn_dns_bypass_line(cfg: &IpsecGwConfig) -> Option<String> {
    match parse_single_ip(&cfg.cn_dns, "cn_dns").ok()? {
        IpAddr::V4(v4) => Some(format!("        ip daddr {v4} return")),
        IpAddr::V6(v6) => Some(format!("        ip6 daddr {v6} return")),
    }
}

/// Render the full managed `table inet ipsec_gw` ruleset honoring every UCI option:
/// `fwmark`, `mss`, `block_dot`, `force_overseas_ipv4`, `route_mode`, `cn_dns`, and all remotes.
pub fn render_managed_nft_ruleset(
    root: &Path,
    cfg: &IpsecGwConfig,
    remotes_v4: &[Ipv4Addr],
    remotes_v6: &[Ipv6Addr],
) -> String {
    let is_global = cfg.route_mode == "global";
    let fwmark_hex = format!("0x{:02x}", cfg.fwmark);
    let geoip4_path = resolve_root(root, GEOIP_V4_NFT_FILE);
    let geoip6_path = resolve_root(root, GEOIP_V6_NFT_FILE);

    let mut out = String::with_capacity(2048);
    out.push_str("#!/usr/sbin/nft -f\n");
    out.push_str("# Managed by FerroOS ferro-ipsec (zero private IPs).\n");
    out.push_str("table inet ipsec_gw\n");
    out.push_str("delete table inet ipsec_gw\n\n");

    if !is_global {
        out.push_str(&format!("include \"{}\"\n", geoip4_path.display()));
        out.push_str(&format!("include \"{}\"\n\n", geoip6_path.display()));
    }

    out.push_str("table inet ipsec_gw {\n");
    out.push_str("    set reserved_v4 {\n");
    out.push_str("        type ipv4_addr\n");
    out.push_str("        flags interval\n");
    out.push_str("        elements = {\n");
    out.push_str("            0.0.0.0/8, 10.0.0.0/8, 100.64.0.0/10, 127.0.0.0/8,\n");
    out.push_str("            169.254.0.0/16, 172.16.0.0/12, 192.0.2.0/24, 192.168.0.0/16,\n");
    out.push_str("            198.18.0.0/15, 224.0.0.0/4, 240.0.0.0/4\n");
    out.push_str("        }\n");
    out.push_str("    }\n\n");

    out.push_str("    set reserved_v6 {\n");
    out.push_str("        type ipv6_addr\n");
    out.push_str("        flags interval\n");
    out.push_str("        elements = {\n");
    out.push_str("            ::/128, ::1/128, fc00::/7, fe80::/10, ff00::/8\n");
    out.push_str("        }\n");
    out.push_str("    }\n\n");

    let remote_lines = render_remote_bypass_lines(remotes_v4, remotes_v6);

    // chain input: explicitly allow inbound native ESP (proto 50) from configured peer(s)
    out.push_str("    chain input {\n");
    out.push_str("        type filter hook input priority filter; policy accept;\n");
    if remotes_v4.is_empty() && remotes_v6.is_empty() {
        out.push_str("        meta l4proto esp counter accept comment \"ipsec-gw-esp\"\n");
    } else {
        for r4 in remotes_v4 {
            out.push_str(&format!(
                "        ip saddr {r4} ip protocol esp counter accept comment \"ipsec-gw-esp\"\n"
            ));
        }
        for r6 in remotes_v6 {
            out.push_str(&format!(
                "        ip6 saddr {r6} ip6 nexthdr esp counter accept comment \"ipsec-gw-esp\"\n"
            ));
        }
    }
    out.push_str("    }\n\n");

    // chain prerouting
    out.push_str("    chain prerouting {\n");
    out.push_str("        type filter hook prerouting priority mangle; policy accept;\n");
    out.push_str("        iifname != \"br-lan\" return\n");
    out.push_str("        ip daddr @reserved_v4 return\n");
    out.push_str("        ip6 daddr @reserved_v6 return\n");
    for rl in &remote_lines {
        out.push_str(rl);
        out.push('\n');
    }
    if !is_global {
        out.push_str("        ip daddr @china_ip return\n");
        out.push_str("        ip6 daddr @china_ip6 return\n");
    }
    if cfg.force_overseas_ipv4 {
        out.push_str("        meta nfproto ipv6 return\n");
    }
    out.push_str(&format!(
        "        meta mark set meta mark & 0xffffff00 | {fwmark_hex} counter\n"
    ));
    out.push_str("    }\n\n");

    // chain output
    out.push_str("    chain output {\n");
    out.push_str("        type route hook output priority mangle; policy accept;\n");
    out.push_str("        oifname \"lo\" return\n");
    out.push_str("        oifname \"xfrm0\" return\n");
    out.push_str("        meta l4proto esp return\n");
    out.push_str("        udp dport { 500, 4500 } return\n");
    out.push_str("        ip daddr @reserved_v4 return\n");
    out.push_str("        ip6 daddr @reserved_v6 return\n");
    for rl in &remote_lines {
        out.push_str(rl);
        out.push('\n');
    }
    if is_global {
        // Belt-and-suspenders: never route domestic CN DNS into xfrm0 in global mode.
        if let Some(cn_line) = render_cn_dns_bypass_line(cfg) {
            out.push_str(&cn_line);
            out.push('\n');
        }
    } else {
        out.push_str("        ip daddr @china_ip return\n");
        out.push_str("        ip6 daddr @china_ip6 return\n");
    }
    if cfg.force_overseas_ipv4 {
        out.push_str("        meta nfproto ipv6 return\n");
    }
    out.push_str(&format!(
        "        meta mark set meta mark & 0xffffff00 | {fwmark_hex} counter\n"
    ));
    out.push_str("    }\n\n");

    // chain forward
    out.push_str("    chain forward {\n");
    out.push_str("        type filter hook forward priority filter; policy accept;\n");
    out.push_str(&format!(
        "        iifname \"br-lan\" oifname \"xfrm0\" tcp flags syn tcp option maxseg size set {}\n",
        cfg.mss
    ));
    out.push_str(&format!(
        "        iifname \"xfrm0\" oifname \"br-lan\" tcp flags syn tcp option maxseg size set {}\n",
        cfg.mss
    ));
    out.push_str("        iifname != \"br-lan\" return\n");
    out.push_str("        ip daddr @reserved_v4 return\n");
    out.push_str("        ip6 daddr @reserved_v6 return\n");
    for rl in &remote_lines {
        out.push_str(rl);
        out.push('\n');
    }
    if !is_global {
        out.push_str("        ip daddr @china_ip return\n");
        out.push_str("        ip6 daddr @china_ip6 return\n");
    }
    if cfg.block_dot {
        out.push_str("        meta l4proto { tcp, udp } th dport 853 counter reject with icmpx type admin-prohibited\n");
    }
    if cfg.force_overseas_ipv4 {
        out.push_str("        meta nfproto ipv6 meta l4proto tcp reject with tcp reset comment \"lan-overseas-force-ipv4-tcp\"\n");
        out.push_str("        meta nfproto ipv6 reject with icmpx type admin-prohibited comment \"lan-overseas-force-ipv4\"\n");
    }
    out.push_str("    }\n\n");

    // chain postrouting
    out.push_str("    chain postrouting {\n");
    out.push_str("        type nat hook postrouting priority srcnat; policy accept;\n");
    out.push_str("        oifname \"xfrm0\" masquerade\n");
    out.push_str("    }\n");
    out.push_str("}\n");
    out
}

/// Safely transform a user-customized `/etc/ipsec-gw/ipsec_gw.nft` by injecting remote bypasses
/// after the `type ... hook ...;` header of `prerouting`/`output`/`forward` (no `@reserved_v6` anchor!).
pub fn render_custom_nft_ruleset(
    custom_text: &str,
    cfg: &IpsecGwConfig,
    remotes_v4: &[Ipv4Addr],
    remotes_v6: &[Ipv6Addr],
) -> String {
    let is_global = cfg.route_mode == "global";
    let remote_lines = render_remote_bypass_lines(remotes_v4, remotes_v6);
    let cn_dns_line = if is_global {
        render_cn_dns_bypass_line(cfg)
    } else {
        None
    };

    let mut current_chain: Option<String> = None;
    let mut injected_for_chain = false;
    let mut out = Vec::new();

    for raw in custom_text.lines() {
        let trimmed = raw.trim();
        if is_global {
            if (trimmed.starts_with("include")
                && (trimmed.contains("geoip_cn.nft") || trimmed.contains("geoip6_cn.nft")))
                || (trimmed.contains("@china_ip") && trimmed.ends_with("return"))
                || (trimmed.contains("@china_ip6") && trimmed.ends_with("return"))
            {
                continue;
            }
        }

        if let Some(rest) = trimmed.strip_prefix("chain ") {
            let name = rest
                .split(|c: char| c.is_ascii_whitespace() || c == '{')
                .next()
                .unwrap_or("")
                .to_string();
            current_chain = Some(name);
            injected_for_chain = false;
        } else if trimmed == "}" {
            current_chain = None;
            injected_for_chain = false;
        }

        if current_chain.as_deref() == Some("output")
            && trimmed.starts_with("meta nfproto ipv6 reject")
        {
            out.push("        meta nfproto ipv6 return".to_string());
            continue;
        }

        out.push(raw.to_string());

        if let Some(ref chain) = current_chain {
            if !injected_for_chain
                && trimmed.starts_with("type ")
                && trimmed.contains("hook ")
                && matches!(chain.as_str(), "prerouting" | "output" | "forward")
            {
                for rl in &remote_lines {
                    out.push(rl.clone());
                }
                if chain == "output" {
                    if let Some(ref cn) = cn_dns_line {
                        out.push(cn.clone());
                    }
                }
                injected_for_chain = true;
            }
        }
    }

    let mut rendered = out.join("\n");
    rendered.push('\n');
    rendered
}

/// Render `table inet ipsec_gw`, dry-run validate with `nft -c -f`, and atomically load via `nft -f`.
pub fn apply_nft_rules(
    root: &Path,
    cfg: &IpsecGwConfig,
    remotes_v4: &[Ipv4Addr],
    remotes_v6: &[Ipv6Addr],
    runner: &dyn CmdRunner,
) -> Result<(), String> {
    let nft_path = resolve_root(root, IPSEC_GW_NFT_FILE);
    let rendered = match fs::read_to_string(&nft_path) {
        Ok(existing) if !existing.trim().is_empty() && !is_stock_nft_template(&existing) => {
            render_custom_nft_ruleset(&existing, cfg, remotes_v4, remotes_v6)
        }
        _ => render_managed_nft_ruleset(root, cfg, remotes_v4, remotes_v6),
    };

    let stage_dir = resolve_root(root, STATE_DIR);
    let tmp = TempFileGuard::create(&stage_dir, "ipsec-gw-active.nft", &rendered, 0o600)?;
    let tmp_s = tmp.path().to_string_lossy().into_owned();

    // Mandatory dry-run validation before mutating live kernel nftables!
    let check = runner.run("nft", &["-c", "-f", &tmp_s], CMD_TIMEOUT_MS)?;
    if check.code != 0 {
        return Err(format!(
            "nft dry-run validation (-c -f) failed: {}",
            check.stderr.trim()
        ));
    }

    let apply = runner.run("nft", &["-f", &tmp_s], CMD_TIMEOUT_MS)?;
    if apply.code != 0 {
        return Err(format!(
            "nft apply (-f) failed: {}",
            apply.stderr.trim()
        ));
    }
    Ok(())
}

fn find_wan_zone_spec(pkg: &UciPackage) -> Option<String> {
    for (idx, sec) in pkg.sections_of_type("zone").iter().enumerate() {
        if sec.get("name") == Some("wan") {
            return Some(
                sec.name()
                    .map(str::to_string)
                    .unwrap_or_else(|| format!("@zone[{idx}]")),
            );
        }
    }
    pkg.section_by_index("zone", 1)
        .map(|sec| sec.name().map(str::to_string).unwrap_or_else(|| "@zone[1]".to_string()))
}

/// Add `xfrm0` to firewall `wan` zone `device` list and ensure `Allow-IPsec-ESP-Input` rule
/// exists for native ESP (proto 50) using zero-fork UCI; reloads `fw4` only if changed.
pub fn apply_fw_zone(root: &Path, runner: &dyn CmdRunner) -> Result<bool, String> {
    let fw_path = resolve_root(root, "/etc/config/firewall");
    if !fw_path.exists() {
        return Ok(false);
    }
    let mut pkg = UciPackage::load(root, "firewall")
        .map_err(|e| format!("failed loading /etc/config/firewall: {e}"))?;
    let Some(zspec) = find_wan_zone_spec(&pkg) else {
        return Ok(false);
    };
    let mut changed = pkg.add_list_unique(&zspec, "device", "xfrm0");
    changed |= pkg.ensure_named_section("rule", "ipsec_gw_esp");
    changed |= pkg.set("ipsec_gw_esp", "name", "Allow-IPsec-ESP-Input");
    changed |= pkg.set("ipsec_gw_esp", "src", "wan");
    changed |= pkg.set("ipsec_gw_esp", "proto", "esp");
    changed |= pkg.set("ipsec_gw_esp", "target", "ACCEPT");
    if changed {
        pkg.save_if_dirty()
            .map_err(|e| format!("failed saving /etc/config/firewall: {e}"))?;
        let _ = runner.run("/etc/init.d/firewall", &["reload"], FW_RELOAD_TIMEOUT_MS);
    }
    Ok(changed)
}

/// Remove `xfrm0` from firewall `wan` zone `device` list (and `ipsec_gw_esp` / legacy `ipsec_gw_hook`).
pub fn remove_fw_zone(root: &Path, runner: &dyn CmdRunner) -> Result<bool, String> {
    let fw_path = resolve_root(root, "/etc/config/firewall");
    if !fw_path.exists() {
        return Ok(false);
    }
    let mut pkg = UciPackage::load(root, "firewall")
        .map_err(|e| format!("failed loading /etc/config/firewall: {e}"))?;
    let mut changed = pkg.delete_section("ipsec_gw_hook");
    changed |= pkg.delete_section("ipsec_gw_esp");

    if let Some(zspec) = find_wan_zone_spec(&pkg) {
        let mut devs: Vec<String> = Vec::new();
        if let Some(scalar) = pkg.get(&zspec, "device") {
            for tok in scalar.split_whitespace() {
                if !devs.iter().any(|d| d == tok) {
                    devs.push(tok.to_string());
                }
            }
        }
        for item in pkg.get_list(&zspec, "device") {
            if !devs.iter().any(|d| d == item) {
                devs.push(item.to_string());
            }
        }
        if devs.iter().any(|d| d == "xfrm0") {
            let remaining: Vec<String> = devs.into_iter().filter(|d| d != "xfrm0").collect();
            if remaining.is_empty() {
                changed |= pkg.delete_option(&zspec, "device");
            } else {
                let refs: Vec<&str> = remaining.iter().map(String::as_str).collect();
                changed |= pkg.set_list(&zspec, "device", &refs);
            }
        }
    }

    if changed {
        pkg.save_if_dirty()
            .map_err(|e| format!("failed saving /etc/config/firewall: {e}"))?;
        let _ = runner.run("/etc/init.d/firewall", &["reload"], FW_RELOAD_TIMEOUT_MS);
    }
    Ok(changed)
}
