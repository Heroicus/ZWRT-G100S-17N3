// SPDX-License-Identifier: GPL-2.0-only
//! Host unit and fault-injection test suite covering all 5 required test groups:
//! 1. Input / Injection Hardening (awk RCE, swanctl injection, remote feed poisoning, floors)
//! 2. Swanctl & Custom Conf Preservation (vps.conf, multi-conn IPv6, stale-cred delete, pubkey, child SA)
//! 3. DNS Pre-State & Anti-Lockout (commit-last rollback, 7 keys, applied_overseas_dns, legacy parser, global mode)
//! 4. Cross-Process Lock & Proxy/NPU Coexistence (flock contention, lock order, TPROXY 409, NPU disarm, rc.local)
//! 5. Daemon State Machine & Fault Injection (750ms debounce, CONNECTING guard, backoff, dual-stack, redaction, nft -t)

use std::collections::HashMap;
use std::fs;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{mpsc, Mutex};
use std::thread;
use std::time::Duration;

use ferro_common::atomic_io;
use ferro_common::flock::FileLock;
use ferro_common::locks::{resolve_path, FERRO_IPSEC_LOCK};
use ferro_common::uci::UciPackage;

use crate::config::*;
use crate::daemon::*;
use crate::dataplane::*;
use crate::dns::*;
use crate::lists::*;
use crate::lock::*;
use crate::status::*;
use crate::swanctl::*;
use crate::sys::*;
use crate::*;

static TEST_SEQ: AtomicU64 = AtomicU64::new(0);

struct TempSysroot {
    dir: PathBuf,
}

impl TempSysroot {
    fn new(tag: &str) -> Self {
        let id = TEST_SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "ferro-ipsec-test-{tag}-{}-{id}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(dir.join("etc/config")).unwrap();
        fs::create_dir_all(dir.join("etc/ipsec-gw/dnsmasq.d")).unwrap();
        fs::create_dir_all(dir.join("etc/swanctl/conf.d")).unwrap();
        fs::create_dir_all(dir.join("usr/share/ferro-ipsec-gw")).unwrap();
        fs::create_dir_all(dir.join("var/run/ferro")).unwrap();
        fs::create_dir_all(dir.join("var/lock")).unwrap();
        Self { dir }
    }

    fn path(&self) -> &Path {
        &self.dir
    }

    fn write(&self, rel: &str, content: &str) {
        let p = self.dir.join(rel.trim_start_matches('/'));
        if let Some(parent) = p.parent() {
            fs::create_dir_all(parent).unwrap();
        }
        fs::write(p, content).unwrap();
    }

    fn read(&self, rel: &str) -> String {
        fs::read_to_string(self.dir.join(rel.trim_start_matches('/'))).unwrap()
    }

    fn exists(&self, rel: &str) -> bool {
        self.dir.join(rel.trim_start_matches('/')).exists()
    }

    fn write_valid_compact_list(&self, count: usize) {
        let mut s = String::from("# test compact list\n");
        for i in 0..count {
            s.push_str(&format!("site{i}.com\n"));
        }
        self.write("/usr/share/ferro-ipsec-gw/cn-domains-compact.list", &s);
    }
}

impl Drop for TempSysroot {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.dir);
    }
}

/// Configurable mock `CmdRunner` recording every invoked command + timeout and supporting fault injection.
#[derive(Default)]
struct MockCmdRunner {
    calls: Mutex<Vec<(String, Vec<String>, u64)>>,
    fail_on: Mutex<Vec<(String, i32, String)>>,
    outputs: Mutex<HashMap<String, CmdOutput>>,
    fetch_payloads: Mutex<HashMap<String, String>>,
    captured_nft: Mutex<Vec<String>>,
}

impl MockCmdRunner {
    fn new() -> Self {
        Self::default()
    }

    fn set_output(&self, match_substr: &str, out: CmdOutput) {
        self.outputs
            .lock()
            .unwrap()
            .insert(match_substr.to_string(), out);
    }

    fn fail_matching(&self, match_substr: &str, code: i32, stderr: &str) {
        self.fail_on
            .lock()
            .unwrap()
            .push((match_substr.to_string(), code, stderr.to_string()));
    }

    fn set_fetch_payload(&self, url_substr: &str, payload: &str) {
        self.fetch_payloads
            .lock()
            .unwrap()
            .insert(url_substr.to_string(), payload.to_string());
    }

    fn calls(&self) -> Vec<(String, Vec<String>, u64)> {
        self.calls.lock().unwrap().clone()
    }

    fn called(&self, substr: &str) -> bool {
        self.calls().iter().any(|(bin, args, _)| {
            let full = format!("{bin} {}", args.join(" "));
            full.contains(substr)
        })
    }

    fn call_count(&self, substr: &str) -> usize {
        self.calls()
            .iter()
            .filter(|(bin, args, _)| {
                let full = format!("{bin} {}", args.join(" "));
                full.contains(substr)
            })
            .count()
    }

    fn last_nft(&self) -> Option<String> {
        self.captured_nft.lock().unwrap().last().cloned()
    }
}

impl CmdRunner for MockCmdRunner {
    fn run(&self, bin: &str, args: &[&str], timeout_ms: u64) -> Result<CmdOutput, String> {
        let arg_vec: Vec<String> = args.iter().map(|s| (*s).to_string()).collect();
        let full = format!("{bin} {}", arg_vec.join(" "));
        self.calls
            .lock()
            .unwrap()
            .push((bin.to_string(), arg_vec.clone(), timeout_ms));

        // Capture nft file contents when nft -f / nft -c -f runs
        if bin == "nft" {
            if let Some(pos) = args.iter().position(|a| *a == "-f") {
                if let Some(f) = args.get(pos + 1) {
                    if let Ok(text) = fs::read_to_string(f) {
                        self.captured_nft.lock().unwrap().push(text);
                    }
                }
            }
        }

        // Mock uclient-fetch writing configured payload to `-O <dest>`
        if bin == "uclient-fetch" {
            if let (Some(o_pos), Some(url)) =
                (args.iter().position(|a| *a == "-O"), args.last().copied())
            {
                if let Some(dest) = args.get(o_pos + 1) {
                    let payloads = self.fetch_payloads.lock().unwrap();
                    for (needle, body) in payloads.iter() {
                        if url.contains(needle) {
                            fs::write(dest, body).unwrap();
                            return Ok(CmdOutput::default());
                        }
                    }
                }
            }
        }

        // Check injected failures first
        for (needle, code, stderr) in self.fail_on.lock().unwrap().iter() {
            if full.contains(needle) {
                return Ok(CmdOutput {
                    code: *code,
                    stdout: String::new(),
                    stderr: stderr.clone(),
                });
            }
        }

        // Check exact/substring stubbed outputs
        let outputs = self.outputs.lock().unwrap();
        for (needle, out) in outputs.iter() {
            if full.contains(needle) {
                return Ok(out.clone());
            }
        }

        // Default: `nft list table inet ferro_tproxy` returns 1 (inactive) unless stubbed
        if full == "nft list table inet ferro_tproxy" {
            return Ok(CmdOutput {
                code: 1,
                stdout: String::new(),
                stderr: "No such file or directory".to_string(),
            });
        }
        // Default: `ip -d link show dev xfrm0` returns 1 (not yet created) unless stubbed
        if full == "ip -d link show dev xfrm0" {
            return Ok(CmdOutput {
                code: 1,
                stdout: String::new(),
                stderr: "Device xfrm0 does not exist".to_string(),
            });
        }

        Ok(CmdOutput::default())
    }
}

struct MockNpuCtl {
    fail_msg: Option<String>,
    calls: Mutex<usize>,
}

impl MockNpuCtl {
    fn ok() -> Self {
        Self {
            fail_msg: None,
            calls: Mutex::new(0),
        }
    }

    fn failing(msg: &str) -> Self {
        Self {
            fail_msg: Some(msg.to_string()),
            calls: Mutex::new(0),
        }
    }

    fn call_count(&self) -> usize {
        *self.calls.lock().unwrap()
    }
}

impl NpuCtl for MockNpuCtl {
    fn disarm_tun(&self, root: &Path) -> Result<(), String> {
        *self.calls.lock().unwrap() += 1;
        if let Some(ref msg) = self.fail_msg {
            return Err(msg.clone());
        }
        let _ = fs::remove_file(resolve_root(root, NPU_TUN_OWNER_FILE));
        Ok(())
    }
}

// ============================================================================
// GROUP 1: Input / Injection Hardening
// ============================================================================

#[test]
fn group1_rejects_awk_backslash_rce_and_dns_injection() {
    let root = TempSysroot::new("g1_dns_rce");
    let mut cfg = IpsecGwConfig::default();

    // Literal two-char `\n` (`0x5c 0x6e`) that bypassed old `has_control_chars` and triggered awk -v RCE!
    cfg.cn_dns = r"223.5.5.5\ndhcp-script=/tmp/x".to_string();
    assert!(validate_config(&cfg).is_err());
    assert!(save_config(root.path(), &cfg).is_err());
    assert!(!root.exists("/etc/config/ipsec_gw"));

    // Real newline injection
    cfg.cn_dns = "223.5.5.5\ndhcp-script=/tmp/x".to_string();
    assert!(validate_config(&cfg).is_err());

    // Malicious overseas_dns with globs, commas, backslash, non-IP
    cfg.cn_dns = "223.5.5.5".to_string();
    for bad in [
        "1.1.1.1 *",
        "8.8.8.8\\ndhcp-script=/tmp/pwn",
        "1.1.1.1\n8.8.8.8",
        "not-an-ip",
        "0.0.0.0",
        "",
    ] {
        assert!(
            parse_and_validate_ip_list(bad).is_err(),
            "should reject '{bad}'"
        );
    }

    // Valid space/comma list parses cleanly and deduplicates
    let ok = parse_and_validate_ip_list("1.1.1.1, 8.8.8.8 1.1.1.1 2606:4700:4700::1111").unwrap();
    assert_eq!(ok.len(), 3);
    assert_eq!(ok[0], IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)));

    cfg.overseas_dns = vec!["1.1.1.1 *".to_string()];
    assert!(validate_config(&cfg).is_err());
    cfg.overseas_dns = vec!["1.1.1.1,8.8.8.8".to_string()];
    assert!(validate_config(&cfg).is_err());
}

#[test]
fn group1_rejects_swanctl_directive_injection_and_invalid_numeric_fields() {
    let root = TempSysroot::new("g1_swanctl_inj");

    for bad_id in [
        "",
        "gw { evil = 1 }",
        "gw;exec",
        "gw#comment",
        "gw\nsecret = \"x\"",
        "gw\"quote",
        "gw/slash",
        "gw space",
    ] {
        assert!(
            !is_valid_id_token(bad_id),
            "should reject id token '{bad_id}'"
        );
    }
    assert!(is_valid_id_token("ferro-router@gw_01.example:2026"));

    let mut cfg = IpsecGwConfig::default();
    cfg.local_id = "bad { directive }".to_string();
    assert!(validate_config(&cfg).is_err());

    cfg.local_id = "good-id".to_string();
    cfg.remote_id = "bad;\nremote".to_string();
    assert!(validate_config(&cfg).is_err());

    cfg.remote_id = "peer-1".to_string();
    cfg.server_v4 = Some("203.0.113.1\nencap = no".to_string());
    assert!(validate_config(&cfg).is_err());

    cfg.server_v4 = Some("203.0.113.1".to_string());
    cfg.if_id = 0;
    assert!(validate_config(&cfg).is_err());

    // Reserved fwmarks (0x00, 0x01 for TPROXY, 0xff) rejected
    cfg.if_id = 42;
    for bad_mark in [0x00, 0x01, 0xff] {
        cfg.fwmark = bad_mark;
        assert!(validate_config(&cfg).is_err());
    }
    cfg.fwmark = 0x42;

    // Non-numeric if_id in UCI rejected by load_config
    root.write(
        "/etc/config/ipsec_gw",
        "config ipsec_gw 'main'\n\toption if_id '42; rm -rf /'\n",
    );
    assert!(load_config(root.path()).is_err());
}

#[test]
fn group1_rejects_poisoned_or_truncated_remote_feeds_without_mutating_live_files() {
    let root = TempSysroot::new("g1_feeds");
    root.write_valid_compact_list(80);
    root.write("/etc/ipsec-gw/geoip_cn.nft", "# LIVE_V4_SENTINEL\n");
    root.write("/etc/ipsec-gw/geoip6_cn.nft", "# LIVE_V6_SENTINEL\n");
    root.write(
        "/etc/ipsec-gw/dnsmasq.d/10-cn-domains.conf",
        "# LIVE_DNS_SENTINEL\n",
    );

    // 1. Direct unit checks: injected nft syntax in GeoIP v4 & APNIC v6 feeds
    let mut poisoned_v4 = String::new();
    for i in 0..1050 {
        poisoned_v4.push_str(&format!("1.{}.{}.0/24\n", (i / 256) % 256, i % 256));
    }
    poisoned_v4.push_str("1.2.3.0/24 }; delete table inet fw4; #\n");
    assert!(build_geoip_v4_nft(&poisoned_v4, MIN_GEOIP_V4_COUNT).is_err());

    // Empty & truncated v4 feed (< 1000)
    assert!(build_geoip_v4_nft("", MIN_GEOIP_V4_COUNT).is_err());
    assert!(build_geoip_v4_nft("1.0.1.0/24\n1.0.2.0/24\n", MIN_GEOIP_V4_COUNT).is_err());

    // Poisoned APNIC v6 feed
    let mut poisoned_v6 = String::new();
    for i in 0..120 {
        poisoned_v6.push_str(&format!("apnic|CN|ipv6|2400:{i:x}::|32|20200101|allocated\n"));
    }
    poisoned_v6.push_str("apnic|CN|ipv6|2400:ffff::|32}; flush ruleset;|20200101|allocated\n");
    assert!(build_geoip_v6_nft(&poisoned_v6, MIN_GEOIP_V6_COUNT).is_err());
    assert!(build_geoip_v6_nft("# empty\n", MIN_GEOIP_V6_COUNT).is_err());

    // Poisoned full domain feed (injected dhcp-script directive)
    let mut poisoned_domains = String::new();
    for i in 0..1050 {
        poisoned_domains.push_str(&format!("server=/d{i}.example.com/114.114.114.114\n"));
    }
    poisoned_domains.push_str("dhcp-script=/tmp/evil.sh\n");
    assert!(build_full_cn_domains(
        &poisoned_domains,
        IpAddr::V4(Ipv4Addr::new(223, 5, 5, 5)),
        MIN_DOMAINS_FULL_COUNT
    )
    .is_err());

    // Compact list below floor (50)
    assert!(build_compact_cn_domains(
        "a.com\nb.com\n",
        IpAddr::V4(Ipv4Addr::new(223, 5, 5, 5)),
        MIN_DOMAINS_COMPACT_COUNT
    )
    .is_err());

    // 2. End-to-end update_lists_with: poisoned feed leaves ALL live files intact
    let runner = MockCmdRunner::new();
    runner.set_fetch_payload("china_ip_list.txt", &poisoned_v4);
    assert!(update_lists_with(root.path(), false, true, false, &runner).is_err());
    assert_eq!(root.read("/etc/ipsec-gw/geoip_cn.nft"), "# LIVE_V4_SENTINEL\n");
    assert_eq!(root.read("/etc/ipsec-gw/geoip6_cn.nft"), "# LIVE_V6_SENTINEL\n");
    assert_eq!(
        root.read("/etc/ipsec-gw/dnsmasq.d/10-cn-domains.conf"),
        "# LIVE_DNS_SENTINEL\n"
    );

    // 3. Valid feeds, but `nft -c -f` dry-run fails -> live files STILL untouched!
    let mut good_v4 = String::new();
    for i in 0..1050 {
        good_v4.push_str(&format!("1.{}.{}.0/24\n", (i / 256) % 256, i % 256));
    }
    let mut good_v6 = String::new();
    for i in 0..120 {
        good_v6.push_str(&format!("apnic|CN|ipv6|2400:{i:x}::|32|20200101|allocated\n"));
    }
    let runner_dryfail = MockCmdRunner::new();
    runner_dryfail.set_fetch_payload("china_ip_list.txt", &good_v4);
    runner_dryfail.set_fetch_payload("delegated-apnic-latest", &good_v6);
    runner_dryfail.fail_matching("nft -c -f", 1, "syntax error");
    assert!(update_lists_with(root.path(), false, true, false, &runner_dryfail).is_err());
    assert_eq!(root.read("/etc/ipsec-gw/geoip_cn.nft"), "# LIVE_V4_SENTINEL\n");
    assert_eq!(root.read("/etc/ipsec-gw/geoip6_cn.nft"), "# LIVE_V6_SENTINEL\n");

    // 4. Valid feeds + passing `nft -c -f` -> atomically updates all 3 files + dns_applied.json
    let runner_ok = MockCmdRunner::new();
    runner_ok.set_fetch_payload("china_ip_list.txt", &good_v4);
    runner_ok.set_fetch_payload("delegated-apnic-latest", &good_v6);
    let msg = update_lists_with(root.path(), false, true, false, &runner_ok).unwrap();
    assert!(msg.contains("geoip_v4=1050"));
    assert!(msg.contains("geoip_v6=120"));
    assert_eq!(runner_ok.call_count("nft -c -f"), 2);
    assert!(root.read("/etc/ipsec-gw/geoip_cn.nft").contains("1.0.0.0/24"));
    assert!(root.read("/etc/ipsec-gw/geoip6_cn.nft").contains("2400::/32"));
    assert!(root
        .read("/etc/ipsec-gw/dnsmasq.d/10-cn-domains.conf")
        .contains("server=/site0.com/223.5.5.5"));
    let meta = load_dns_applied_meta(root.path()).unwrap();
    assert_eq!(meta.cn_dns, "223.5.5.5");
    assert_eq!(meta.dns_mode, "compact");
}

// ============================================================================
// GROUP 2: Swanctl & Custom Conf Preservation
// ============================================================================

#[test]
fn group2_custom_vps_conf_preserved_and_multi_conn_local_addrs_atomic_0600() {
    let root = TempSysroot::new("g2_swanctl");
    let multi_conf = "\
# hand-tuned multi-connection vps.conf
connections {
    vps_v6_only {
        version = 2
        local_addrs = 240e:390:aaaa::1
        remote_addrs = 2606:4700::1
        children {
            tun_v6 {
                if_id_in = 42
            }
        }
    }
    vps_v4_main {
        version = 2
        local_addrs = %any
        remote_addrs = 198.51.100.10
        children {
            tun_v4 {
                if_id_in = 42
            }
        }
    }
    vps_dual_stale {
        version = 2
        local_addrs = 192.0.2.5, 240e:390:dead::9
        remote_addrs = 198.51.100.20, 2606:4700::2
        children {
            tun_dual {
                if_id_in = 42
            }
        }
    }
}
";
    root.write("/etc/swanctl/conf.d/vps.conf", multi_conf);

    // Parse discovers ALL 3 connections, ALL custom child SA names, and ALL remotes!
    let cfg = IpsecGwConfig::default();
    let (conns, r4, r6) = discover_profile_endpoints(root.path(), &cfg);
    assert_eq!(conns.len(), 3);
    assert!(conns[0].is_ipv6_only());
    assert!(!conns[1].is_ipv6_only());
    assert!(!conns[2].is_ipv6_only());
    assert_eq!(conns[0].children, vec!["tun_v6"]);
    assert_eq!(conns[1].children, vec!["tun_v4"]);
    assert_eq!(conns[2].children, vec!["tun_dual"]);
    assert_eq!(r4.len(), 2);
    assert_eq!(r6.len(), 2);

    // Align per-connection local_addrs atomically with 0600 permissions
    let live_wan_v6: Ipv6Addr = "240e:390:beef::88".parse().unwrap();
    let modified = align_all_swanctl_confs(root.path(), Some(live_wan_v6), &[live_wan_v6]).unwrap();
    assert_eq!(modified.len(), 1);
    let updated = root.read("/etc/swanctl/conf.d/vps.conf");
    assert!(updated.contains("local_addrs = 240e:390:beef::88"));
    assert!(updated.contains("local_addrs = %any")); // IPv4 conn untouched!
    assert!(updated.contains("local_addrs = 192.0.2.5")); // Stale IPv6 pruned, IPv4 kept!
    assert!(!updated.contains("240e:390:dead::9"));
    assert_eq!(
        atomic_io::file_mode(&root.path().join("etc/swanctl/conf.d/vps.conf")),
        Some(0o600)
    );

    // Custom child SAs initiated on up, all custom IKEs terminated on down, vps.conf preserved across save/clear_psk
    let runner = MockCmdRunner::new();
    let npu = MockNpuCtl::ok();
    cmd_up_with(root.path(), &runner, &npu).unwrap();
    assert!(runner.called("swanctl --initiate --child tun_v6"));
    assert!(runner.called("swanctl --initiate --child tun_v4"));
    assert!(runner.called("swanctl --initiate --child tun_dual"));
    assert!(!runner.called("swanctl --initiate --child xfrm0"));

    // save_config with empty psk never touches vps.conf
    let mut cleared = load_config(root.path()).unwrap();
    cleared.psk.clear();
    save_config(root.path(), &cleared).unwrap();
    assert_eq!(root.read("/etc/swanctl/conf.d/vps.conf"), updated);

    cmd_down_with(root.path(), &runner).unwrap();
    assert!(runner.called("swanctl --terminate --ike vps_v6_only"));
    assert!(runner.called("swanctl --terminate --ike vps_v4_main"));
    assert!(runner.called("swanctl --terminate --ike vps_dual_stale"));
    assert_eq!(root.read("/etc/swanctl/conf.d/vps.conf"), updated);
}

#[test]
fn group2_stale_managed_conf_removed_on_clear_and_pubkey_mode_works() {
    let root = TempSysroot::new("g2_managed_pubkey");

    // 1. Configure PSK managed tunnel -> writes 0600 ferro-ipsec-gw.conf
    let mut cfg = IpsecGwConfig::default();
    cfg.server_v4 = Some("198.51.100.77".to_string());
    cfg.local_id = "ferro-g100".to_string();
    cfg.remote_id = "peer-gw".to_string();
    cfg.auth_mode = "psk".to_string();
    cfg.psk = "My\"Secret\\Pass#1".to_string();
    save_config(root.path(), &cfg).unwrap();
    assert!(sync_managed_swanctl(root.path(), &cfg).unwrap());
    let managed = root.path().join("etc/swanctl/conf.d/ferro-ipsec-gw.conf");
    assert_eq!(atomic_io::file_mode(&managed), Some(0o600));
    let txt = fs::read_to_string(&managed).unwrap();
    assert!(txt.contains("auth = psk"));
    assert!(txt.contains(r#"secret = "My\"Secret\\Pass#1""#));

    // 2. Clear PSK (without custom conf) -> removes stale managed conf immediately; up rejects!
    cfg.psk.clear();
    save_config(root.path(), &cfg).unwrap();
    assert!(!managed.exists(), "stale managed conf must be deleted when PSK cleared");
    let runner = MockCmdRunner::new();
    let npu = MockNpuCtl::ok();
    assert!(cmd_up_with(root.path(), &runner, &npu).is_err());

    // 3. Switch to auth_mode = "pubkey" (no PSK required!) -> succeeds cleanly
    cfg.auth_mode = "pubkey".to_string();
    save_config(root.path(), &cfg).unwrap();
    cmd_up_with(root.path(), &runner, &npu).unwrap();
    let pk_txt = fs::read_to_string(&managed).unwrap();
    assert!(pk_txt.contains("auth = pubkey"));
    assert!(!pk_txt.contains("secrets {"));
    assert_eq!(atomic_io::file_mode(&managed), Some(0o600));

    // 4. Clear server_v4 too -> removes stale managed conf
    cfg.server_v4 = None;
    save_config(root.path(), &cfg).unwrap();
    assert!(!managed.exists());
}

// ============================================================================
// GROUP 3: DNS Pre-State & Anti-Lockout
// ============================================================================

#[test]
fn group3_commit_last_rollback_on_xfrm_routes_nft_and_swanctl_failures() {
    let orig_dhcp = "\
config dnsmasq
\toption domainneeded '1'
\toption cachesize '500'
\tlist server '223.5.5.5'

config host
\toption name 'nas'
\toption ip '192.168.1.50'
";
    let custom_conf = "connections {\n    gw {\n        remote_addrs = 198.51.100.1\n        children { xfrm0 { if_id_in = 42 } }\n    }\n}\n";

    for (label, fail_pattern) in [
        ("xfrm0", "ip link add xfrm0"),
        ("routes", "ip rule add pref 1000"),
        ("nft", "nft -c -f"),
        ("swanctl", "swanctl --load-all"),
    ] {
        let root = TempSysroot::new(&format!("g3_fail_{label}"));
        root.write("/etc/config/dhcp", orig_dhcp);
        root.write("/etc/swanctl/conf.d/vps.conf", custom_conf);
        let runner = MockCmdRunner::new();
        runner.fail_matching(fail_pattern, 1, "injected failure");
        let npu = MockNpuCtl::ok();

        let res = cmd_up_with(root.path(), &runner, &npu);
        assert!(res.is_err(), "expected failure for {label}");

        // Commit-last: /etc/config/dhcp MUST remain byte-for-byte untouched!
        assert_eq!(
            root.read("/etc/config/dhcp"),
            orig_dhcp,
            "dhcp mutated despite failure at {label}"
        );
        assert!(!root.exists("/etc/ipsec-gw/enabled"));
        assert!(
            runner.called("ip link del xfrm0"),
            "rollback must delete xfrm0 on {label} failure"
        );
        assert!(runner.called("nft delete table inet ipsec_gw"));
        if label == "swanctl" {
            assert!(runner.called("/etc/init.d/swanctl stop"));
        }
    }
}

#[test]
fn group3_applied_overseas_dns_all_7_keys_restored_and_anti_lockout_and_legacy_parser() {
    let root = TempSysroot::new("g3_dns_7keys");
    let orig_dhcp = "\
config dnsmasq
\toption noresolv '0'
\tlist server '119.29.29.29'
\toption confdir '/etc/dnsmasq.custom.d'
\toption dns_redirect '0'
\toption cachesize '512'
\toption min_cache_ttl '15'
\toption use_stale_cache '60'
\toption nonegcache '1'
\toption allservers '0'

config host
\toption name 'printer'
\toption ip '192.168.1.99'
";
    root.write("/etc/config/dhcp", orig_dhcp);
    root.write(
        "/etc/swanctl/conf.d/vps.conf",
        "connections { gw { remote_addrs = 198.51.100.5 children { xfrm0 { if_id_in = 42 } } } }\n",
    );

    let runner = MockCmdRunner::new();
    let npu = MockNpuCtl::ok();

    // 1. Bring up with initial overseas_dns = [1.1.1.1, 8.8.8.8]
    cmd_up_with(root.path(), &runner, &npu).unwrap();
    assert_eq!(
        atomic_io::file_mode(&root.path().join("etc/ipsec-gw/dns.pre.json")),
        Some(0o600)
    );
    let dhcp_up = UciPackage::load(root.path(), "dhcp").unwrap();
    assert_eq!(dhcp_up.get("@dnsmasq[0]", "noresolv"), Some("1"));
    assert_eq!(
        dhcp_up.get_list("@dnsmasq[0]", "server"),
        vec!["1.1.1.1", "8.8.8.8"]
    );
    assert_eq!(dhcp_up.get("@dnsmasq[0]", "cachesize"), Some("2000"));
    assert_eq!(dhcp_up.get("@dnsmasq[0]", "min_cache_ttl"), Some("60"));
    assert_eq!(dhcp_up.get("@dnsmasq[0]", "use_stale_cache"), Some("300"));
    assert_eq!(dhcp_up.get("@dnsmasq[0]", "nonegcache"), Some("0"));
    assert_eq!(dhcp_up.get("@dnsmasq[0]", "allservers"), Some("1"));

    // 2. User changes overseas_dns while running to [9.9.9.9], then runs down!
    let mut cfg = load_config(root.path()).unwrap();
    cfg.overseas_dns = vec!["9.9.9.9".to_string()];
    save_config(root.path(), &cfg).unwrap();

    cmd_down_with(root.path(), &runner).unwrap();
    let dhcp_down = UciPackage::load(root.path(), "dhcp").unwrap();
    assert_eq!(dhcp_down.get("@dnsmasq[0]", "noresolv"), Some("0"));
    assert_eq!(
        dhcp_down.get_list("@dnsmasq[0]", "server"),
        vec!["119.29.29.29"]
    );
    assert_eq!(
        dhcp_down.get("@dnsmasq[0]", "confdir"),
        Some("/etc/dnsmasq.custom.d")
    );
    assert_eq!(dhcp_down.get("@dnsmasq[0]", "dns_redirect"), Some("0"));
    assert_eq!(dhcp_down.get("@dnsmasq[0]", "cachesize"), Some("512"));
    assert_eq!(dhcp_down.get("@dnsmasq[0]", "min_cache_ttl"), Some("15"));
    assert_eq!(dhcp_down.get("@dnsmasq[0]", "use_stale_cache"), Some("60"));
    assert_eq!(dhcp_down.get("@dnsmasq[0]", "nonegcache"), Some("1"));
    assert_eq!(dhcp_down.get("@dnsmasq[0]", "allservers"), Some("0"));
    assert_eq!(dhcp_down.get("@host[0]", "name"), Some("printer")); // static lease survived!
    assert!(!root.exists("/etc/ipsec-gw/dns.pre.json"));

    // 3. Anti-lockout when dns.pre.json is missing AND domain-scoped server=/x/1.2.3.4 exists
    let root2 = TempSysroot::new("g3_antilockout");
    root2.write(
        "/etc/config/dhcp",
        "config dnsmasq\n\toption noresolv '1'\n\tlist server '/corp.local/10.0.0.53'\n\tlist server '1.1.1.1'\n\tlist server '8.8.8.8'\n",
    );
    restore_dhcp_dns_state(root2.path(), &IpsecGwConfig::default(), &runner).unwrap();
    let d2 = UciPackage::load(root2.path(), "dhcp").unwrap();
    assert_eq!(
        d2.get("@dnsmasq[0]", "noresolv"),
        None,
        "noresolv must be cleared when only domain-scoped servers remain!"
    );
    assert_eq!(
        d2.get_list("@dnsmasq[0]", "server"),
        vec!["/corp.local/10.0.0.53"]
    );

    // 4. Legacy dns.pre.state parsed purely as data (shell metacharacters NEVER executed!)
    let sentinel = root2.path().join("pwned_marker");
    let malicious_state = format!(
        "prev_noresolv='0'\n\
         prev_servers='114.114.114.114 $(touch {})'\n\
         prev_dns_redirect='1'; touch {}\n\
         prev_confdir='/etc/safe.d'\n",
        sentinel.display(),
        sentinel.display()
    );
    let parsed = parse_legacy_dns_pre_state(&malicious_state);
    assert!(!sentinel.exists(), "shell command must NEVER be executed");
    assert_eq!(parsed.noresolv.as_deref(), Some("0"));
    assert_eq!(parsed.servers, vec!["114.114.114.114"]);
    assert_eq!(parsed.dns_redirect, None); // rejected injected trailing `; touch ...`
    assert_eq!(parsed.confdir.as_deref(), Some("/etc/safe.d"));
}

#[test]
fn group3_global_mode_never_loops_cn_dns_and_dynamic_nft_honors_all_uci_options() {
    let root = TempSysroot::new("g3_global_nft");
    root.write_valid_compact_list(60);
    root.write(
        "/etc/ipsec-gw/dnsmasq.d/10-cn-domains.conf",
        "server=/cn/223.5.5.5\n",
    );
    root.write(
        "/etc/swanctl/conf.d/vps.conf",
        "connections { gw { remote_addrs = 198.51.100.42 children { xfrm0 { if_id_in = 42 } } } }\n",
    );

    let mut cfg = IpsecGwConfig::default();
    cfg.route_mode = "global".to_string();
    cfg.fwmark = 0x55;
    cfg.mss = 1200;
    cfg.block_dot = false;
    cfg.force_overseas_ipv4 = false;
    cfg.cn_dns = "223.6.6.6".to_string();
    save_config(root.path(), &cfg).unwrap();

    let runner = MockCmdRunner::new();
    let npu = MockNpuCtl::ok();
    cmd_up_with(root.path(), &runner, &npu).unwrap();

    // 10-cn-domains.conf removed in global mode so CN DNS isn't routed into xfrm0
    assert!(!root.exists("/etc/ipsec-gw/dnsmasq.d/10-cn-domains.conf"));

    // Rendered nft ruleset honors fwmark=0x55, mss=1200, block_dot=false, force_overseas_ipv4=false,
    // global mode (no @china_ip, exempts cn_dns 223.6.6.6 in output), and ZERO fw-hook.sh / skip_ft_xfrm0!
    let nft = runner.last_nft().expect("nft ruleset captured");
    assert!(nft.contains("meta mark & 0xffffff00 | 0x55 counter"), "{nft}");
    assert!(nft.contains("maxseg size set 1200"), "{nft}");
    assert!(!nft.contains("th dport 853"), "block_dot=false must omit DoT reject");
    assert!(
        !nft.contains("lan-overseas-force-ipv4"),
        "force_overseas_ipv4=false must omit ipv6 reject"
    );
    assert!(!nft.contains("@china_ip"), "global mode must omit @china_ip");
    assert!(
        nft.contains("ip daddr 223.6.6.6 return"),
        "global mode must exempt cn_dns in output chain"
    );
    assert!(nft.contains("ip daddr 198.51.100.42 return"));
    assert!(!runner.called("fw-hook.sh"));
    assert!(!runner.called("skip_ft_xfrm0"));

    // Custom ipsec_gw.nft without `@reserved_v6` anchor still gets remote IP bypasses cleanly!
    let custom_nft = "\
table inet ipsec_gw {
    chain prerouting {
        type filter hook prerouting priority mangle; policy accept;
        meta mark set meta mark & 0xffffff00 | 0x42 counter
    }
    chain output {
        type route hook output priority mangle; policy accept;
        meta mark set meta mark & 0xffffff00 | 0x42 counter
    }
}
";
    let transformed = render_custom_nft_ruleset(
        custom_nft,
        &cfg,
        &["198.51.100.42".parse().unwrap()],
        &["2606:4700::1".parse().unwrap()],
    );
    assert_eq!(transformed.matches("ip daddr 198.51.100.42 return").count(), 2);
    assert_eq!(transformed.matches("ip6 daddr 2606:4700::1 return").count(), 2);
    assert!(transformed.contains("ip daddr 223.6.6.6 return"));

    // P1-1: When force_overseas_ipv4=true, `chain output` (type route) MUST emit
    // `meta nfproto ipv6 return` (allowing local router IPv6 OTA/APK), while `chain forward`
    // retains `meta nfproto ipv6 reject` (after DoT 853) for LAN clients!
    let mut cfg_v4 = cfg.clone();
    cfg_v4.route_mode = "split".to_string();
    cfg_v4.block_dot = true;
    cfg_v4.force_overseas_ipv4 = true;
    let split_nft = crate::dataplane::render_managed_nft_ruleset(
        root.path(),
        &cfg_v4,
        &["198.51.100.42".parse().unwrap()],
        &[],
    );
    let out_start = split_nft.find("chain output {").unwrap();
    let fwd_start = split_nft.find("chain forward {").unwrap();
    let post_start = split_nft.find("chain postrouting {").unwrap();
    let out_block = &split_nft[out_start..fwd_start];
    let fwd_block = &split_nft[fwd_start..post_start];
    assert!(
        out_block.contains("meta nfproto ipv6 return") && !out_block.contains("reject"),
        "chain output must use ipv6 return, never reject: {out_block}"
    );
    let dot_pos = fwd_block.find("th dport 853 counter reject").unwrap();
    let v6_tcp_rst_pos = fwd_block
        .find("meta nfproto ipv6 meta l4proto tcp reject with tcp reset comment \"lan-overseas-force-ipv4-tcp\"")
        .expect("chain forward must emit IPv6 TCP reset before icmpx admin-prohibited");
    let v6_rej_pos = fwd_block
        .find("meta nfproto ipv6 reject with icmpx type admin-prohibited comment \"lan-overseas-force-ipv4\"")
        .unwrap();
    assert!(
        dot_pos < v6_tcp_rst_pos && v6_tcp_rst_pos < v6_rej_pos,
        "DoT 853 -> IPv6 TCP reset -> IPv6 icmpx admin-prohibited ordering violated:\n{fwd_block}"
    );

    // Runtime `/var/ipsec/strongswan.conf` generation (`threads = 6` + missing plugin `load = no`)
    root.write("/usr/lib/ipsec/plugins/libstrongswan-openssl.so", "ELF");
    assert!(crate::swanctl::sync_runtime_strongswan_conf(root.path()).unwrap());
    let ss_conf = root.read("/var/ipsec/strongswan.conf");
    assert!(ss_conf.contains("threads = 6"));
    assert!(ss_conf.contains("constraints {\n            load = no"));
    assert!(ss_conf.contains("drbg {\n            load = no"));
    assert!(ss_conf.contains("resolve {\n            load = no"));
    assert!(!ss_conf.contains("openssl"), "installed .so must not be disabled");
    assert!(
        !crate::swanctl::sync_runtime_strongswan_conf(root.path()).unwrap(),
        "second sync must be a zero-write no-op"
    );

    // Boot DNS idempotent convergence clears stale `2606:4700:4700::1111` once, then zero-write/zero-restart
    root.write(
        "/etc/config/dhcp",
        "config dnsmasq\n\toption noresolv '1'\n\toption confdir '/etc/ipsec-gw/dnsmasq.d'\n\toption dns_redirect '1'\n\tlist server '1.1.1.1'\n\tlist server '8.8.8.8'\n\tlist server '2606:4700:4700::1111'\n",
    );
    let dns_runner = MockCmdRunner::new();
    assert!(
        crate::dns::ensure_dhcp_dns_converged(root.path(), &cfg_v4, &dns_runner).unwrap(),
        "stale IPv6 server must be cleaned on boot convergence"
    );
    let converged_dhcp = UciPackage::load(root.path(), "dhcp").unwrap();
    assert!(!root.read("/etc/config/dhcp").contains("2606:4700:4700::1111"));
    assert_eq!(converged_dhcp.get("@dnsmasq[0]", "nonegcache"), Some("0"));
    assert_eq!(converged_dhcp.get("@dnsmasq[0]", "allservers"), Some("1"));
    let dns_runner_second = MockCmdRunner::new();
    assert!(
        !crate::dns::ensure_dhcp_dns_converged(root.path(), &cfg_v4, &dns_runner_second).unwrap(),
        "converged dhcp config must perform zero writes and zero dnsmasq restarts"
    );
    assert!(!dns_runner_second.called("/etc/init.d/dnsmasq"));

    // Zero-thread `poll` RealCmdRunner captures large stdout+stderr without deadlock
    let real_out = crate::sys::RealCmdRunner
        .run(
            "/bin/sh",
            &["-c", "printf 'OUT-%04096d' 7; printf 'ERR-%04096d' 9 >&2"],
            3_000,
        )
        .unwrap();
    assert_eq!(real_out.code, 0);
    assert!(real_out.stdout.starts_with("OUT-") && real_out.stdout.len() >= 4100);
    assert!(real_out.stderr.starts_with("ERR-") && real_out.stderr.len() >= 4100);
}

// ============================================================================
// GROUP 4: Cross-Process Lock & Proxy/NPU Coexistence
// ============================================================================

#[test]
fn group4_locks_serialize_threads_and_flocks_and_enforce_order() {
    let root = TempSysroot::new("g4_locks");

    // 1. Same-thread re-entrancy works without self-deadlock
    {
        let _g1 = acquire_ipsec_lock(root.path()).unwrap();
        let _g2 = acquire_ipsec_lock(root.path()).unwrap();
        let _p1 = acquire_proxy_ctl_lock(root.path()).unwrap();
        let _p2 = acquire_proxy_ctl_lock(root.path()).unwrap();
    }

    // 2. Reverse order (proxy -> ipsec) strictly rejected!
    {
        let _p = acquire_proxy_ctl_lock(root.path()).unwrap();
        let err = acquire_ipsec_lock(root.path()).err().expect("must reject wrong order");
        assert!(err.contains("lock order violation"), "{err}");
    }

    // 3. Cross-thread mutual exclusion
    let guard = acquire_ipsec_and_proxy_locks(root.path()).unwrap();
    let root_p = root.path().to_path_buf();
    let (tx, rx) = mpsc::channel();
    let handle = thread::spawn(move || {
        // Non-blocking try_acquire fails while main thread holds lock
        assert!(try_acquire_ipsec_lock(&root_p).unwrap().is_none());
        let _g = acquire_ipsec_and_proxy_locks(&root_p).unwrap();
        tx.send(()).unwrap();
    });
    assert!(rx.recv_timeout(Duration::from_millis(80)).is_err());
    drop(guard);
    rx.recv_timeout(Duration::from_secs(2))
        .expect("waiter thread must acquire after drop");
    handle.join().unwrap();

    // 4. Cross-process / external FileLock contention on canonical FERRO_IPSEC_LOCK
    let raw_lock_path = resolve_path(root.path(), FERRO_IPSEC_LOCK);
    let external = FileLock::lock(&raw_lock_path).unwrap();
    assert!(try_acquire_ipsec_lock(root.path()).unwrap().is_none());
    drop(external);
    assert!(try_acquire_ipsec_lock(root.path()).unwrap().is_some());
}

#[test]
fn group4_tproxy_conflict_npu_disarm_and_rc_local_protection() {
    let root = TempSysroot::new("g4_coexist");
    root.write(
        "/etc/swanctl/conf.d/vps.conf",
        "connections { gw { remote_addrs = 198.51.100.1 children { xfrm0 { if_id_in = 42 } } } }\n",
    );
    root.write("/var/run/ferro/npu_tun.owner", "mihomo\nMeta\n");
    root.write("/etc/rc.local", "#!/bin/sh\n# modern FerroOS 6.0 rc.local\nexit 0\n");
    root.write("/etc/ipsec-gw/rc.local.pre.bak", "#!/bin/sh\n# STALE V4 RC.LOCAL\n");

    let runner = MockCmdRunner::new();
    let npu_ok = MockNpuCtl::ok();

    // 1. Active TPROXY via owner file -> Err("CONFLICT: ...")
    root.write(TPROXY_OWNER_FILE, "mihomo\n");
    let err1 = cmd_up_with(root.path(), &runner, &npu_ok).unwrap_err();
    assert!(err1.starts_with("CONFLICT:"), "{err1}");
    assert_eq!(npu_ok.call_count(), 0);
    assert!(!root.exists("/etc/ipsec-gw/enabled"));
    fs::remove_file(resolve_root(root.path(), TPROXY_OWNER_FILE)).unwrap();

    // 2. Active TPROXY via live nft table inet ferro_tproxy -> Err("CONFLICT: ...")
    let runner_tp = MockCmdRunner::new();
    runner_tp.set_output(
        "nft list table inet ferro_tproxy",
        CmdOutput {
            code: 0,
            stdout: "table inet ferro_tproxy {}".to_string(),
            stderr: String::new(),
        },
    );
    let err2 = cmd_up_with(root.path(), &runner_tp, &npu_ok).unwrap_err();
    assert!(err2.starts_with("CONFLICT:"), "{err2}");
    assert!(!root.exists("/etc/ipsec-gw/enabled"));

    // 3. NPU TUN disarm failure aborts cmd_up cleanly!
    let npu_fail = MockNpuCtl::failing("ioctl EIO");
    let err3 = cmd_up_with(root.path(), &runner, &npu_fail).unwrap_err();
    assert!(err3.contains("ioctl EIO"), "{err3}");
    assert!(!root.exists("/etc/ipsec-gw/enabled"));
    assert!(root.exists(NPU_TUN_OWNER_FILE));

    // 4. NPU TUN disarm succeeds -> clears npu_tun.owner, up succeeds
    cmd_up_with(root.path(), &runner, &npu_ok).unwrap();
    assert!(!root.exists(NPU_TUN_OWNER_FILE));
    assert!(root.exists("/etc/ipsec-gw/enabled"));

    // 5. cmd_restart runs under single lock with single dnsmasq restart
    let runner_rst = MockCmdRunner::new();
    cmd_restart_with(root.path(), &runner_rst, &npu_ok).unwrap();
    assert_eq!(runner_rst.call_count("/etc/init.d/dnsmasq restart"), 1);

    // 6. cmd_down NEVER clobbers /etc/rc.local even when rc.local.pre.bak exists!
    cmd_down_with(root.path(), &runner).unwrap();
    assert_eq!(
        root.read("/etc/rc.local"),
        "#!/bin/sh\n# modern FerroOS 6.0 rc.local\nexit 0\n"
    );

    // 7. cmd_reload_nft when disabled skips without resurrecting table inet ipsec_gw
    let runner_rel = MockCmdRunner::new();
    let msg = reload_nft_locked(root.path(), &runner_rel).unwrap();
    assert!(msg.contains("disabled"));
    assert!(!runner_rel.called("nft -f"));
}

#[test]
fn group4_xfrm0_recreates_on_if_id_drift_and_flushes_stale_addrs() {
    let runner = MockCmdRunner::new();
    runner.set_output(
        "ip -d link show dev xfrm0",
        CmdOutput {
            code: 0,
            stdout: "23: xfrm0@pppoe-wan: <NOARP,UP> mtu 1360\n    xfrm if_id 0x2a\n".to_string(),
            stderr: String::new(),
        },
    );
    let mut cfg = IpsecGwConfig::default();
    cfg.if_id = 99; // drifted from 0x2a (42)!
    let wan = WanDevs {
        v4_dev: Some("pppoe-wan".to_string()),
        v6_dev: None,
    };
    setup_xfrm_dev(&cfg, &wan, &runner).unwrap();
    assert!(runner.called("ip link del xfrm0"));
    assert!(runner.called("ip link add xfrm0 type xfrm dev pppoe-wan if_id 99"));
    assert!(runner.called("ip -4 addr flush dev xfrm0 scope global"));
    assert!(runner.called("ip -6 addr flush dev xfrm0 scope global"));
}

// ============================================================================
// GROUP 5: Daemon State Machine & Fault Injection
// ============================================================================

struct MockWatchOps {
    probe: ReconcileProbe,
    dataplane_result: Result<(), String>,
    initiate_result: Result<SaProbe, String>,
    dataplane_calls: usize,
    initiate_calls: Vec<bool>, // records terminate_first flag
    transitions: Vec<(WatchState, WatchState, String)>,
}

impl MockWatchOps {
    fn new(probe: ReconcileProbe) -> Self {
        Self {
            probe,
            dataplane_result: Ok(()),
            initiate_result: Ok(SaProbe::Established { local_v6: None }),
            dataplane_calls: 0,
            initiate_calls: Vec::new(),
            transitions: Vec::new(),
        }
    }
}

impl WatchOps for MockWatchOps {
    fn probe(&mut self) -> ReconcileProbe {
        self.probe.clone()
    }

    fn ensure_dataplane(&mut self) -> Result<(), String> {
        self.dataplane_calls += 1;
        self.dataplane_result.clone()
    }

    fn initiate_tunnel(&mut self, terminate_first: bool) -> Result<SaProbe, String> {
        self.initiate_calls.push(terminate_first);
        self.initiate_result.clone()
    }

    fn log_transition(&mut self, from: WatchState, to: WatchState, reason: &str) {
        self.transitions.push((from, to, reason.to_string()));
    }
}

#[test]
fn group5_daemon_flap_storm_debounce_connecting_guard_and_bounded_backoff() {
    let ip_v6_a: Ipv6Addr = "240e:390:1111::1".parse().unwrap();
    let ip_v6_b: Ipv6Addr = "240e:390:2222::2".parse().unwrap();

    // 1. Rapid 10-event WAN/IPv6 flap storm coalesced into 1 reconcile after 750ms debounce
    let mut machine = WatchMachine::new();
    let mut ops = MockWatchOps::new(ReconcileProbe {
        enabled: true,
        ipv6_only: true,
        wan_ready: true,
        wan_v6: Some(ip_v6_a),
        wan_v4_dev: Some("pppoe-wan".to_string()),
        sa: SaProbe::Down,
        dataplane_ok: true,
    });
    ops.initiate_result = Ok(SaProbe::Connecting {
        local_v6: Some(ip_v6_a),
        age_secs: 0,
    });

    for i in 0..10u64 {
        let t = i * 50; // 0..=450ms
        machine.on_net_event(t);
        if i == 9 {
            // Trailing IPv6 arrives on event #10!
            ops.probe.wan_v6 = Some(ip_v6_a);
        }
        assert!(!machine.step(t, &mut ops));
    }
    // Before 450 + 750 = 1200ms: ZERO reconciles!
    assert!(!machine.step(1_199, &mut ops));
    assert_eq!(machine.reconcile_count(), 0);
    // At 1200ms: EXACTLY 1 reconcile fires with trailing IPv6!
    assert!(machine.step(1_200, &mut ops));
    assert_eq!(machine.reconcile_count(), 1);
    assert_eq!(machine.state(), WatchState::Handshaking);
    assert_eq!(ops.initiate_calls, vec![false]);

    // 2. Unrelated ifupdate while CONNECTING (same WAN IP, < 15s): MUST NOT terminate SA!
    ops.probe.sa = SaProbe::Connecting {
        local_v6: Some(ip_v6_a),
        age_secs: 3,
    };
    machine.on_net_event(4_000);
    assert!(machine.step(4_750, &mut ops));
    assert_eq!(machine.state(), WatchState::Handshaking);
    assert_eq!(
        ops.initiate_calls.len(),
        1,
        "CONNECTING SA must NOT be prematurely killed on unrelated ifupdate"
    );

    // 3. Handshake timeout (> 15s since t=1200 -> at t=16_200): NOW terminates & re-initiates!
    ops.probe.sa = SaProbe::Connecting {
        local_v6: Some(ip_v6_a),
        age_secs: 16,
    };
    ops.initiate_result = Err("IKE timeout".to_string());
    assert!(machine.step(16_200, &mut ops));
    assert_eq!(ops.initiate_calls, vec![false, true]);
    assert_eq!(machine.state(), WatchState::Backoff);

    // 4. Repeated IKE failures follow exact bounded 2->4->8->16->32->60->60s schedule with SINGLE log!
    let mut now = 16_200u64;
    ops.probe.sa = SaProbe::Down;
    let logs_before = ops.transitions.len();
    let expected_delays = [2_000u64, 4_000, 8_000, 16_000, 32_000, 60_000, 60_000];
    // Note: first failure at 16_200 already scheduled 2_000ms (step 0 -> 1)
    assert_eq!(machine.next_deadline_ms(), Some(now + expected_delays[0]));
    now += expected_delays[0];

    for &delay in &expected_delays[1..] {
        assert!(machine.step(now, &mut ops));
        assert_eq!(machine.state(), WatchState::Backoff);
        assert_eq!(machine.next_deadline_ms(), Some(now + delay));
        now += delay;
    }
    assert_eq!(
        ops.transitions.len(),
        logs_before,
        "repeated Backoff retries must emit ZERO extra transition logs"
    );

    // 5. WAN IPv6 rotation resets backoff and immediately establishes; subsequent RA renewal does not flush nft!
    ops.probe.wan_v6 = Some(ip_v6_b);
    ops.initiate_result = Ok(SaProbe::Established {
        local_v6: Some(ip_v6_b),
    });
    machine.on_net_event(now);
    assert_eq!(machine.backoff_step(), 0);
    now += DEBOUNCE_MS;
    assert!(machine.step(now, &mut ops));
    assert_eq!(machine.state(), WatchState::Established);

    // Harmless RA renewal while Established + dataplane_ok=true -> ZERO ensure_dataplane calls!
    let dp_before = ops.dataplane_calls;
    ops.probe.sa = SaProbe::Established {
        local_v6: Some(ip_v6_b),
    };
    ops.probe.dataplane_ok = true;
    machine.on_net_event(now + 1000);
    assert!(machine.step(now + 1000 + DEBOUNCE_MS, &mut ops));
    assert_eq!(
        ops.dataplane_calls, dp_before,
        "harmless RA renewal must not flush nft/zero counters"
    );
}

#[test]
fn group5_dual_stack_multiwan_discovery_redaction_and_terse_nft_status() {
    // 1. Dual-stack separate IPv4/IPv6 WAN devs + Multi-WAN lowest-metric selection
    let runner = MockCmdRunner::new();
    runner.set_output(
        "ip -4 route show default",
        CmdOutput {
            code: 0,
            stdout: "default via 100.64.0.1 dev wan1 metric 20\ndefault via 198.51.100.1 dev wan2 metric 10\n"
                .to_string(),
            stderr: String::new(),
        },
    );
    runner.set_output(
        "ip -6 route show default",
        CmdOutput {
            code: 0,
            stdout: "default via fe80::1 dev eth0.2 proto ra metric 128\n".to_string(),
            stderr: String::new(),
        },
    );
    runner.set_output(
        "ip -6 -o addr show dev eth0.2 scope global",
        CmdOutput {
            code: 0,
            stdout: "\
5: eth0.2    inet6 240e:390:1111::1/64 scope global deprecated
5: eth0.2    inet6 240e:390:2222::2/64 scope global tentative
5: eth0.2    inet6 fd00:1234::1/64 scope global
5: eth0.2    inet6 240e:390:cafe::99/64 scope global dynamic
"
            .to_string(),
            stderr: String::new(),
        },
    );

    let cfg = IpsecGwConfig::default();
    let wan = discover_wan_devs(&cfg, &runner);
    assert_eq!(wan.v4_dev.as_deref(), Some("wan2")); // Multi-WAN lowest metric!
    assert_eq!(wan.v6_dev.as_deref(), Some("eth0.2")); // Independent IPv6 WAN dev!
    let wv6 = discover_wan_global_v6(&wan, &runner);
    assert_eq!(wv6, Some("240e:390:cafe::99".parse().unwrap()));

    // Hotplug filter keeps Multi-WAN (`wan2`, `wwan0`, `wan_6`) and ignores `lo`/`lan*`/`zte_iptv*`
    assert!(!is_ignored_hotplug_iface("wan2"));
    assert!(!is_ignored_hotplug_iface("wan_6"));
    assert!(!is_ignored_hotplug_iface("wwan0"));
    assert!(is_ignored_hotplug_iface("lo"));
    assert!(is_ignored_hotplug_iface("lan"));
    assert!(is_ignored_hotplug_iface("lan2"));
    assert!(is_ignored_hotplug_iface("zte_iptv"));

    // 2. Quote-stripping public IPv4/IPv6 redaction (P2-11 fix!)
    let line_v4 = "remote '203.0.113.88' @ 203.0.113.88[4500]";
    let redacted_v4 = redact_public_ips_in_line(line_v4);
    assert_eq!(redacted_v4, "remote '203.0.*.*' @ 203.0.*.*[4500]");
    assert!(!redacted_v4.contains("203.0.113.88"));

    let line_v6 = "remote '240e:390:1234:5678::1' @ 240e:390:1234:5678::1[4500]";
    let redacted_v6 = redact_public_ips_in_line(line_v6);
    assert_eq!(redacted_v6, "remote '240e:****' @ 240e:****[4500]");
    assert!(!redacted_v6.contains("1234:5678"));

    assert_eq!(
        redact_public_ips_in_line("tunnel 10.250.0.2/30 fd25::2/126 0.0.0.0/0 ::/0"),
        "tunnel 10.250.0.2/30 fd25::2/126 0.0.0.0/0 ::/0"
    );

    // 3. `status_json_with` uses `nft -t` (terse!) with 3s timeout and parses terse counters
    let root = TempSysroot::new("g5_status");
    root.write("/etc/ipsec-gw/enabled", "");
    root.write("/usr/sbin/ferro-ipsec", "");
    let runner_st = MockCmdRunner::new();
    runner_st.set_output(
        "nft -t list table inet ipsec_gw",
        CmdOutput {
            code: 0,
            stdout: "\
table inet ipsec_gw {
\tset china_ip {
\t\ttype ipv4_addr
\t\tflags interval
\t}
\tchain prerouting {
\t\tmeta mark set meta mark & 0xffffff00 | 0x00000042 counter packets 12345 bytes 6789000
\t}
\tchain output {
\t\tmeta mark set meta mark & 0xffffff00 | 0x00000042 counter packets 55 bytes 4400
\t}
}
"
            .to_string(),
            stderr: String::new(),
        },
    );
    runner_st.set_output(
        "swanctl --list-sas",
        CmdOutput {
            code: 0,
            stdout: "\
ferro_gw: #1, ESTABLISHED, IKEv2, aaaa_i* bbbb_r
  remote '203.0.113.88' @ 203.0.113.88[4500]
  xfrm0: #2, reqid 1, INSTALLED, TUNNEL-in-UDP, ESP:AES_GCM_16-128
"
            .to_string(),
            stderr: String::new(),
        },
    );
    let st = status_json_with(root.path(), &runner_st).unwrap();
    assert_eq!(st.get_bool("tunnel_up"), Some(true));
    assert_eq!(st.get_u64("routed_packets"), Some(12_400));
    assert_eq!(st.get_u64("routed_bytes"), Some(6_793_400));
    let summary = st.get_str("sa_summary").unwrap();
    assert!(!summary.contains("203.0.113.88"), "quoted IP leaked: {summary}");
    assert!(summary.contains("'203.0.*.*'"), "{summary}");

    // Confirm nft was invoked with `-t` and timeout == 3000ms
    let nft_call = runner_st
        .calls()
        .into_iter()
        .find(|(bin, _, _)| bin == "nft")
        .expect("nft probe invoked");
    assert_eq!(nft_call.1, vec!["-t", "list", "table", "inet", "ipsec_gw"]);
    assert_eq!(nft_call.2, STATUS_PROBE_TIMEOUT_MS);
}

#[test]
fn group5_cli_root_dispatch_watch_disabled_exit_and_real_runner_timeout() {
    let root = TempSysroot::new("g5_cli_timeout");
    let root_s = root.path().to_string_lossy().into_owned();

    // 1. `watch` exits 0 immediately when /etc/ipsec-gw/enabled is absent
    assert_eq!(
        run_cli(&["watch".into(), "--root".into(), root_s.clone()]),
        0
    );

    // 2. `event` ignores disabled / lo / lan* / zte_iptv*
    assert_eq!(
        run_cli(&[
            "event".into(),
            "--action".into(),
            "ifup".into(),
            "--iface".into(),
            "lo".into(),
            "--root".into(),
            root_s.clone()
        ]),
        0
    );

    // 3. `status --json` returns 0, unknown subcommand returns 1
    assert_eq!(
        run_cli(&[
            "status".into(),
            "--json".into(),
            "--root".into(),
            root_s.clone()
        ]),
        0
    );
    assert_eq!(
        run_cli(&["nonexistent".into(), "--root".into(), root_s]),
        1
    );

    // 4. `RealCmdRunner` enforces bounded timeouts (kills hung subprocess cleanly!)
    let started = std::time::Instant::now();
    let err = RealCmdRunner
        .run("/bin/sh", &["-c", "sleep 5"], 120)
        .unwrap_err();
    assert!(err.contains("timed out"), "{err}");
    assert!(
        started.elapsed() < Duration::from_secs(2),
        "timeout must kill subprocess promptly, took {:?}",
        started.elapsed()
    );
}

#[test]
fn group5_dataplane_err_backs_off_when_sa_established_or_connecting_and_childless_ike_reconciles() {
    let ip_v6: Ipv6Addr = "240e:390:1111::1".parse().unwrap();

    // 1. Boot continuity: charon already ESTABLISHED on matching IPv6, but dataplane_ok=false
    //    and ensure_dataplane() hits transient fw4/nft contention -> MUST enter Backoff (2s -> 4s),
    //    MUST NOT terminate the healthy SA, and recovers cleanly once ensure_dataplane() succeeds!
    let mut machine = WatchMachine::new();
    let mut ops = MockWatchOps::new(ReconcileProbe {
        enabled: true,
        ipv6_only: true,
        wan_ready: true,
        wan_v6: Some(ip_v6),
        wan_v4_dev: Some("pppoe-wan".to_string()),
        sa: SaProbe::Established {
            local_v6: Some(ip_v6),
        },
        dataplane_ok: false,
    });
    ops.dataplane_result = Err("nft busy during fw4 reload".to_string());

    machine.schedule_immediate(1_000);
    assert!(machine.step(1_000, &mut ops));
    assert_eq!(machine.state(), WatchState::Backoff);
    assert_eq!(machine.next_deadline_ms(), Some(3_000)); // 2s backoff
    assert_eq!(ops.dataplane_calls, 1);
    assert!(ops.initiate_calls.is_empty(), "must not kill healthy SA on boot");

    // Retry 2 (at 3_000): still failing -> backs off 4s (to 7_000), does not reset to 2s!
    assert!(machine.step(3_000, &mut ops));
    assert_eq!(machine.state(), WatchState::Backoff);
    assert_eq!(machine.next_deadline_ms(), Some(7_000)); // 4s backoff
    assert_eq!(ops.dataplane_calls, 2);

    // Retry 3 (at 7_000): ensure_dataplane() succeeds -> transitions cleanly to Established!
    ops.dataplane_result = Ok(());
    assert!(machine.step(7_000, &mut ops));
    assert_eq!(machine.state(), WatchState::Established);
    assert_eq!(ops.dataplane_calls, 3);
    assert!(ops.initiate_calls.is_empty());

    // 2. Multi-WAN failover (wan_dev changed) while Established: ensure_dataplane() Err -> Backoff!
    ops.probe.wan_v4_dev = Some("wan2".to_string());
    ops.probe.dataplane_ok = true;
    ops.dataplane_result = Err("route update failed".to_string());
    machine.on_net_event(10_000);
    assert!(machine.step(10_750, &mut ops));
    assert_eq!(machine.state(), WatchState::Backoff);
    assert_eq!(machine.next_deadline_ms(), Some(12_750));

    // 3. Same guarantee for SaProbe::Connecting when ensure_dataplane() fails!
    let mut m_conn = WatchMachine::new();
    let mut ops_conn = MockWatchOps::new(ReconcileProbe {
        enabled: true,
        ipv6_only: false,
        wan_ready: true,
        wan_v6: None,
        wan_v4_dev: Some("pppoe-wan".to_string()),
        sa: SaProbe::Connecting {
            local_v6: None,
            age_secs: 2,
        },
        dataplane_ok: false,
    });
    ops_conn.dataplane_result = Err("xfrm0 busy".to_string());
    m_conn.schedule_immediate(500);
    assert!(m_conn.step(500, &mut ops_conn));
    assert_eq!(m_conn.state(), WatchState::Backoff);
    assert_eq!(m_conn.next_deadline_ms(), Some(2_500));

    // 4. `parse_sa_probe`: childless IKE_SA must be Down (NOT Established); INSTALLING/REKEYING -> Connecting;
    //    INSTALLED ESP/TUNNEL -> Established!
    let childless_sas = "\
vps: #1, ESTABLISHED, IKEv2, aaaa_i* bbbb_r
  local  'g100s' @ 240e:390:1111::1[4500]
  remote 'vps' @ 203.0.113.88[4500]
  established 30s ago
";
    assert_eq!(parse_sa_probe(childless_sas), SaProbe::Down);

    let installing_sas = "\
vps: #1, ESTABLISHED, IKEv2, aaaa_i* bbbb_r
  local  'g100s' @ 240e:390:1111::1[4500]
  established 5s ago
  xfrm0: #2, reqid 1, INSTALLING, TUNNEL-in-UDP
";
    assert_eq!(
        parse_sa_probe(installing_sas),
        SaProbe::Connecting {
            local_v6: Some(ip_v6),
            age_secs: 5
        }
    );

    let installed_sas = "\
vps: #1, ESTABLISHED, IKEv2, aaaa_i* bbbb_r
  local  'g100s' @ 240e:390:1111::1[4500]
  established 120s ago
  xfrm0: #3, reqid 1, INSTALLED, TUNNEL-in-UDP, ESP:AES_GCM_16-128
";
    assert_eq!(
        parse_sa_probe(installed_sas),
        SaProbe::Established {
            local_v6: Some(ip_v6)
        }
    );

    // 5. Childless IKE_SA state machine: attempt 1 initiates child WITHOUT terminate (false);
    //    if wedged (still Down), retry step >= 1 terminates + reinitiates (true)!
    let mut m_child = WatchMachine::new();
    let mut ops_child = MockWatchOps::new(ReconcileProbe {
        enabled: true,
        ipv6_only: false,
        wan_ready: true,
        wan_v6: None,
        wan_v4_dev: Some("pppoe-wan".to_string()),
        sa: parse_sa_probe(childless_sas),
        dataplane_ok: true,
    });
    ops_child.initiate_result = Ok(SaProbe::Down);
    m_child.schedule_immediate(1_000);
    assert!(m_child.step(1_000, &mut ops_child));
    assert_eq!(ops_child.initiate_calls, vec![false]);
    assert_eq!(m_child.state(), WatchState::Backoff);

    // Retry after 2s backoff -> backoff_step == 1 -> terminates wedged childless IKE_SA (true)!
    ops_child.initiate_result = Ok(SaProbe::Established { local_v6: None });
    assert!(m_child.step(3_000, &mut ops_child));
    assert_eq!(ops_child.initiate_calls, vec![false, true]);
    assert_eq!(m_child.state(), WatchState::Established);
}

#[test]
fn group5_dot_853_ordered_after_china_bypasses_ipv6_dns_filtered_and_compact_cnames_present() {
    let root = TempSysroot::new("g5_dot_v6dns_cnames");
    let mut cfg = IpsecGwConfig::default();
    cfg.route_mode = "china".to_string();
    cfg.block_dot = true;
    cfg.force_overseas_ipv4 = true;
    cfg.overseas_dns = vec![
        "1.1.1.1".to_string(),
        "2606:4700:4700::1111".to_string(),
        "8.8.8.8".to_string(),
        "2001:4860:4860::8888".to_string(),
    ];

    // 1. In chain forward, th dport 853 reject MUST come AFTER @reserved_v4/@reserved_v6,
    //    remote bypasses, and @china_ip/@china_ip6 returns so domestic DoT (dot.pub / dns.alidns.com) works!
    let nft = render_managed_nft_ruleset(
        root.path(),
        &cfg,
        &["198.51.100.10".parse().unwrap()],
        &["2606:4700::99".parse().unwrap()],
    );
    let fwd_start = nft.find("chain forward {").expect("chain forward");
    let fwd_end = nft[fwd_start..].find("chain postrouting {").unwrap() + fwd_start;
    let fwd = &nft[fwd_start..fwd_end];
    let pos_res4 = fwd.find("ip daddr @reserved_v4 return").unwrap();
    let pos_res6 = fwd.find("ip6 daddr @reserved_v6 return").unwrap();
    let pos_rem4 = fwd.find("ip daddr 198.51.100.10 return").unwrap();
    let pos_rem6 = fwd.find("ip6 daddr 2606:4700::99 return").unwrap();
    let pos_cn4 = fwd.find("ip daddr @china_ip return").unwrap();
    let pos_cn6 = fwd.find("ip6 daddr @china_ip6 return").unwrap();
    let pos_dot = fwd.find("th dport 853 counter reject").unwrap();
    assert!(
        pos_dot > pos_res4
            && pos_dot > pos_res6
            && pos_dot > pos_rem4
            && pos_dot > pos_rem6
            && pos_dot > pos_cn4
            && pos_dot > pos_cn6,
        "DoT 853 reject must appear after all domestic/reserved/remote returns:\n{fwd}"
    );

    // 2. force_overseas_ipv4=true filters IPv6 servers out of dnsmasq server list,
    //    while all-IPv6 list falls back cleanly and force_overseas_ipv4=false keeps IPv6.
    let runner = MockCmdRunner::new();
    apply_dhcp_dns_state(root.path(), &cfg, &runner).unwrap();
    let dhcp1 = UciPackage::load(root.path(), "dhcp").unwrap();
    assert_eq!(
        dhcp1.get_list("@dnsmasq[0]", "server"),
        vec!["1.1.1.1", "8.8.8.8"]
    );

    let mut cfg_all_v6 = cfg.clone();
    cfg_all_v6.overseas_dns = vec!["2606:4700:4700::1111".to_string()];
    apply_dhcp_dns_state(root.path(), &cfg_all_v6, &runner).unwrap();
    let dhcp2 = UciPackage::load(root.path(), "dhcp").unwrap();
    assert_eq!(
        dhcp2.get_list("@dnsmasq[0]", "server"),
        vec!["2606:4700:4700::1111"]
    );

    let mut cfg_dual = cfg.clone();
    cfg_dual.force_overseas_ipv4 = false;
    apply_dhcp_dns_state(root.path(), &cfg_dual, &runner).unwrap();
    let dhcp3 = UciPackage::load(root.path(), "dhcp").unwrap();
    assert_eq!(
        dhcp3.get_list("@dnsmasq[0]", "server"),
        vec![
            "1.1.1.1",
            "2606:4700:4700::1111",
            "8.8.8.8",
            "2001:4860:4860::8888"
        ]
    );

    // 3. Shipped cn-domains-compact.list contains required CDN CNAME roots without duplicates
    let list_path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../../ferro-ipsec-gw/files/cn-domains-compact.list");
    let raw_list = fs::read_to_string(&list_path).expect("read cn-domains-compact.list");
    let entries: Vec<&str> = raw_list
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .collect();
    for required in [
        "cdnbuild.net",
        "tdnsvod1.cn",
        "huoshanstatic.com",
        "xhslink.com",
        "xhscdn.com",
        "bdurl.net",
    ] {
        assert_eq!(
            entries.iter().filter(|&&d| d == required).count(),
            1,
            "expected exactly 1 occurrence of {required} in cn-domains-compact.list"
        );
    }
    let (rendered_conf, count) = build_compact_cn_domains(
        &raw_list,
        IpAddr::V4(Ipv4Addr::new(223, 5, 5, 5)),
        MIN_DOMAINS_COMPACT_COUNT,
    )
    .expect("shipped cn-domains-compact.list must build cleanly");
    assert!(count >= 700);
    assert!(rendered_conf.contains("server=/cn/223.5.5.5\n"));
    for non_cn in [
        "cdnbuild.net",
        "huoshanstatic.com",
        "xhslink.com",
        "xhscdn.com",
        "bdurl.net",
    ] {
        assert!(
            rendered_conf.contains(&format!("server=/{non_cn}/223.5.5.5\n")),
            "missing {non_cn} in rendered 10-cn-domains.conf"
        );
    }
}

#[test]
fn group6_v603_wan_speed_defaults_ipv6_tcp_rst_dropin_repair_and_encap_option() {
    let root = TempSysroot::new("g6_wan_speed_opt");

    // 1. Default MTU=1408 / MSS=1348 / encap=false (native IPv6 ESP proto 50)
    let def = IpsecGwConfig::default();
    assert_eq!(def.mtu, 1408);
    assert_eq!(def.mss, 1348);
    assert!(!def.encap);

    // Managed nft ruleset emits input ESP accept (scoped to peer), MSS 1348, and IPv6 TCP reset before icmpx
    let r4: Ipv4Addr = "203.0.113.10".parse().unwrap();
    let r6: Ipv6Addr = "2001:db8:1::10".parse().unwrap();
    let nft = render_managed_nft_ruleset(root.path(), &def, &[r4], &[r6]);
    assert!(nft.contains("chain input {"), "{nft}");
    assert!(
        nft.contains("ip saddr 203.0.113.10 ip protocol esp counter accept comment \"ipsec-gw-esp\""),
        "{nft}"
    );
    assert!(
        nft.contains("ip6 saddr 2001:db8:1::10 ip6 nexthdr esp counter accept comment \"ipsec-gw-esp\""),
        "{nft}"
    );
    assert!(nft.contains("maxseg size set 1348"), "{nft}");
    let rst_pos = nft
        .find("meta nfproto ipv6 meta l4proto tcp reject with tcp reset comment \"lan-overseas-force-ipv4-tcp\"")
        .expect("missing IPv6 TCP reset rule");
    let icmp_pos = nft
        .find("meta nfproto ipv6 reject with icmpx type admin-prohibited comment \"lan-overseas-force-ipv4\"")
        .expect("missing IPv6 icmpx rule");
    assert!(rst_pos < icmp_pos);

    // 2. Managed swanctl defaults to encap=no, unique=replace, replay_window=1024; UCI `option encap '1'` toggles encap=yes
    let mut cfg = def.clone();
    cfg.server_v6 = Some("2001:db8:1::10".to_string());
    cfg.psk = "test-secret-value".to_string();
    save_config(root.path(), &cfg).unwrap();
    assert!(sync_managed_swanctl(root.path(), &cfg).unwrap());
    let sc_default = root.read("/etc/swanctl/conf.d/ferro-ipsec-gw.conf");
    assert!(sc_default.contains("encap = no\n"), "{sc_default}");
    assert!(sc_default.contains("unique = replace\n"), "{sc_default}");
    assert!(sc_default.contains("replay_window = 1024\n"), "{sc_default}");

    cfg.encap = true;
    save_config(root.path(), &cfg).unwrap();
    let reloaded = load_config(root.path()).unwrap();
    assert!(reloaded.encap);
    assert!(sync_managed_swanctl(root.path(), &reloaded).unwrap());
    assert!(root
        .read("/etc/swanctl/conf.d/ferro-ipsec-gw.conf")
        .contains("encap = yes\n"));

    // 3. apply_fw_zone adds xfrm0 + ipsec_gw_esp rule for fw4 input_wan; remove_fw_zone removes both
    root.write(
        "/etc/config/firewall",
        "config zone\n\toption name 'wan'\n\tlist network 'wan'\n",
    );
    let fw_r = MockCmdRunner::new();
    assert!(crate::dataplane::apply_fw_zone(root.path(), &fw_r).unwrap());
    let fw_up = root.read("/etc/config/firewall");
    assert!(fw_up.contains("list device 'xfrm0'"), "{fw_up}");
    assert!(fw_up.contains("config rule 'ipsec_gw_esp'"), "{fw_up}");
    assert!(fw_up.contains("option proto 'esp'"), "{fw_up}");
    // Pass 2 strictly idempotent
    let fw_r2 = MockCmdRunner::new();
    assert!(!crate::dataplane::apply_fw_zone(root.path(), &fw_r2).unwrap());
    assert!(crate::dataplane::remove_fw_zone(root.path(), &fw_r2).unwrap());
    let fw_down = root.read("/etc/config/firewall");
    assert!(!fw_down.contains("ipsec_gw_esp"), "{fw_down}");

    // 4. Legacy 1-upstream or 2-upstream 00-*.conf drop-in expands to all configured overseas upstreams
    //    (e.g. 3-way 10.250.0.1 + 1.1.1.1 + 8.8.8.8), leaving custom internal resolvers untouched & idempotent.
    let mut cfg3 = def.clone();
    cfg3.overseas_dns = vec![
        "10.250.0.1".to_string(),
        "1.1.1.1".to_string(),
        "8.8.8.8".to_string(),
    ];
    root.write(
        "/etc/config/dhcp",
        "config dnsmasq\n\toption noresolv '1'\n\toption confdir '/etc/ipsec-gw/dnsmasq.d'\n\toption dns_redirect '1'\n\toption nonegcache '0'\n\toption allservers '1'\n\tlist server '10.250.0.1'\n\tlist server '1.1.1.1'\n\tlist server '8.8.8.8'\n",
    );
    root.write(
        "/etc/ipsec-gw/dnsmasq.d/00-overseas-pinned.conf",
        "# Pinned overseas domains\n\
         server=/example.com/1.1.1.1\n\
         server=/example.org/1.1.1.1\n\
         server=/example.org/8.8.8.8\n\
         server=/corp.internal/10.0.0.53\n",
    );
    let r1 = MockCmdRunner::new();
    assert!(
        crate::dns::ensure_dhcp_dns_converged(root.path(), &cfg3, &r1).unwrap(),
        "under-expanded 00-*.conf drop-in must trigger repair and dnsmasq restart"
    );
    assert!(r1.called("/etc/init.d/dnsmasq restart"));
    let repaired = root.read("/etc/ipsec-gw/dnsmasq.d/00-overseas-pinned.conf");
    assert!(repaired.contains("server=/example.com/10.250.0.1\n"));
    assert!(repaired.contains("server=/example.com/1.1.1.1\n"));
    assert!(repaired.contains("server=/example.com/8.8.8.8\n"));
    assert!(repaired.contains("server=/example.org/10.250.0.1\n"));
    assert!(repaired.contains("server=/corp.internal/10.0.0.53\n"));
    assert!(!repaired.contains("server=/corp.internal/10.250.0.1"));

    // Pass 2: strictly idempotent (zero writes, zero restarts)
    let r2 = MockCmdRunner::new();
    assert!(
        !crate::dns::ensure_dhcp_dns_converged(root.path(), &cfg3, &r2).unwrap(),
        "already-repaired drop-in must not restart dnsmasq on pass 2"
    );
    assert!(!r2.called("/etc/init.d/dnsmasq"));
}


