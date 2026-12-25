// SPDX-License-Identifier: GPL-2.0-only
//! Debounced, flock-serialized WAN / USB-NIC hotplug sync (`sqm-npu-ctl hotplug-sync`).
//!
//! Replaces orphaned `95-sqm-npu.{iface,net}` shell scripts with:
//! - Fast-exit when `sqm-npu.wan.enabled != 1` (zero shell/UCI forks)
//! - Pure-Rust WAN interface & USB-NIC/PON driver filtering
//! - `FileLock::try_lock(FERRO_SQM_HOTPLUG_LOCK)` + double-checked pending-file re-test
//!   inside lock + post-unlock re-check (zero lost-wakeup, zero SIGKILL deadlock!) + 2s debounce.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::thread;
use std::time::Duration;

use ferro_common::atomic_io;
use ferro_common::flock::FileLock;
use ferro_common::locks::{self, FERRO_SQM_HOTPLUG_LOCK};

use crate::io_adapter::CtlIo;
use crate::uci::UciDoc;

pub const SQM_HOTPLUG_PENDING_PATH: &str = "/var/run/sqm-npu-hotplug.pending";
pub const DEFAULT_HOTPLUG_DEBOUNCE: Duration = Duration::from_secs(2);

const ALLOWED_NET_DRIVERS: &[&str] = &[
    "zx279133-pon",
    "cdc_ncm",
    "cdc_mbim",
    "cdc_ether",
    "rndis_host",
    "huawei_cdc_ncm",
    "cdc_eem",
    "cdc_subset",
    "r8152",
    "ax88179_178a",
    "asix",
    "aqc111",
    "ipheth",
];

const WAN_PROTOS: &[&str] = &[
    "pppoe", "dhcp", "dhcpv6", "static", "ncm", "mbim", "qmi", "rndis",
];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HotplugKind {
    Iface,
    Net,
}

impl HotplugKind {
    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "iface" => Some(Self::Iface),
            "net" => Some(Self::Net),
            _ => None,
        }
    }
}

#[derive(Debug, Clone)]
pub struct HotplugRequest {
    pub kind: HotplugKind,
    pub name: String,
    pub action: String,
    pub devpath: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HotplugOutcome {
    SkippedFilter,
    SkippedDisabled,
    CoalescedBusy,
    Reloaded(usize),
}

/// Injectable platform operations for deterministic offline host unit tests.
pub trait HotplugOps {
    fn sync_wan_ports(&self, root: &Path);
    fn is_sqm_init_enabled(&self, root: &Path) -> bool;
    fn reload_sqm(&self, root: &Path) -> Result<(), String>;
    fn sleep(&self, dur: Duration);
}

#[derive(Debug, Default, Clone, Copy)]
pub struct RealHotplugOps;

fn resolve_under(root: &Path, abs_path: &str) -> PathBuf {
    if root.as_os_str().is_empty() || root == Path::new("/") {
        PathBuf::from(abs_path)
    } else {
        root.join(abs_path.trim_start_matches('/'))
    }
}

impl HotplugOps for RealHotplugOps {
    fn sync_wan_ports(&self, root: &Path) {
        let helper = resolve_under(root, "/usr/libexec/zx279133-wan-ports");
        if helper.is_file() {
            let _ = Command::new(helper)
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status();
        }
    }

    fn is_sqm_init_enabled(&self, root: &Path) -> bool {
        let init = resolve_under(root, "/etc/init.d/sqm-npu");
        if !init.is_file() {
            return false;
        }
        if root == Path::new("/") || root.as_os_str().is_empty() {
            return Command::new(init)
                .arg("enabled")
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status()
                .is_ok_and(|s| s.success());
        }
        let rc_dir = resolve_under(root, "/etc/rc.d");
        fs::read_dir(rc_dir).ok().is_some_and(|rd| {
            rd.flatten().any(|e| {
                let s = e.file_name().to_string_lossy().into_owned();
                s.starts_with('S') && s.ends_with("sqm-npu")
            })
        })
    }

    fn reload_sqm(&self, root: &Path) -> Result<(), String> {
        let init = resolve_under(root, "/etc/init.d/sqm-npu");
        let status = Command::new(init)
            .arg("reload")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .map_err(|e| format!("failed spawning sqm-npu reload: {e}"))?;
        if status.success() {
            Ok(())
        } else {
            Err(format!("sqm-npu reload exited with {status}"))
        }
    }

    fn sleep(&self, dur: Duration) {
        if !dur.is_zero() {
            thread::sleep(dur);
        }
    }
}

fn sqm_wan_enabled(root: &Path) -> bool {
    let path = resolve_under(root, "/etc/config/sqm-npu");
    let Ok(doc) = UciDoc::load_path(&path) else {
        return false;
    };
    doc.find_named(None, Some("wan"))
        .is_some_and(|sec| sec.get_bool("enabled", false))
}

fn is_ignored_iface(name: &str) -> bool {
    name == "loopback"
        || name == "lan"
        || (name.starts_with("lan")
            && name[3..].bytes().next().is_some_and(|b| b.is_ascii_digit()))
        || name.starts_with("lan_")
        || name.starts_with("zte_iptv")
        || name.starts_with("iptv")
        || name.starts_with("tr069")
        || name.starts_with("voip")
        || name.starts_with("docker")
        || name.starts_with("wg")
        || name.starts_with("zt")
        || name.starts_with("tailscale")
        || name.starts_with("tun")
}

fn is_wan_iface(root: &Path, target: &str) -> bool {
    if matches!(target, "wan" | "wan6")
        || target.starts_with("wwan")
        || target.starts_with("usb")
        || target.starts_with("modem")
    {
        return true;
    }

    if let Ok(fw) = UciDoc::load_path(&resolve_under(root, "/etc/config/firewall")) {
        for sec in &fw.secs {
            if sec.stype != "zone" {
                continue;
            }
            let zname = sec.get("name", "");
            let masq = sec.get_bool("masq", false);
            if zname == "wan" || masq {
                for opt in &sec.opts {
                    if opt.key == "network"
                        && opt.val.split_whitespace().any(|tok| tok == target)
                    {
                        return true;
                    }
                }
            }
        }
    }

    if let Ok(net) = UciDoc::load_path(&resolve_under(root, "/etc/config/network")) {
        if let Some(sec) = net.find_named(Some("interface"), Some(target)) {
            let proto = sec.get("proto", "");
            if WAN_PROTOS.contains(&proto) && sec.get("defaultroute", "1") != "0" {
                return true;
            }
        }
    }

    false
}

fn is_ignored_netdev(dev: &str) -> bool {
    dev == "lo"
        || dev.starts_with("br-")
        || dev.starts_with("wlan")
        || dev.starts_with("phy")
        || dev.starts_with("apcli")
        || dev.starts_with("ra")
        || dev.starts_with("wds")
        || dev.starts_with("mon")
}

fn devpath_matches_usb_or_pon(devpath: &str) -> bool {
    if devpath.contains("pon") || devpath.contains(".usb/") {
        return true;
    }
    let mut pos = 0;
    while let Some(idx) = devpath[pos..].find("/usb") {
        let after = &devpath[pos + idx + 4..];
        let digits = after.bytes().take_while(|b| b.is_ascii_digit()).count();
        if digits > 0 && after[digits..].starts_with('/') {
            return true;
        }
        pos += idx + 4;
    }
    false
}

fn is_relevant_netdev(root: &Path, dev: &str, action: &str, devpath: Option<&str>) -> bool {
    if dev.is_empty() || dev.contains('/') || dev.contains("..") || is_ignored_netdev(dev) {
        return false;
    }
    match action {
        "add" => {
            let drv_link = resolve_under(root, &format!("/sys/class/net/{dev}/device/driver"));
            let Ok(target) = fs::read_link(&drv_link) else {
                return false;
            };
            let drv = target
                .file_name()
                .and_then(|s| s.to_str())
                .unwrap_or("");
            ALLOWED_NET_DRIVERS.contains(&drv)
        }
        "remove" => devpath.is_some_and(devpath_matches_usb_or_pon),
        _ => false,
    }
}

/// Core coalesced hotplug sync routine with zero lost-wakeup & zero SIGKILL deadlock.
pub fn run_hotplug_sync(
    root: &Path,
    req: &HotplugRequest,
    ops: &dyn HotplugOps,
    debounce: Duration,
) -> Result<HotplugOutcome, String> {
    // 1. Fast-exit immediately if `sqm-npu.wan.enabled != 1`.
    if !sqm_wan_enabled(root) {
        return Ok(HotplugOutcome::SkippedDisabled);
    }

    // 2. Filter action & WAN / USB-NIC driver topology in pure Rust.
    match req.kind {
        HotplugKind::Iface => {
            if !matches!(req.action.as_str(), "ifup" | "ifdown" | "ifupdate") {
                return Ok(HotplugOutcome::SkippedFilter);
            }
            if req.name.is_empty()
                || is_ignored_iface(&req.name)
                || !is_wan_iface(root, &req.name)
            {
                return Ok(HotplugOutcome::SkippedFilter);
            }
        }
        HotplugKind::Net => {
            if !matches!(req.action.as_str(), "add" | "remove") {
                return Ok(HotplugOutcome::SkippedFilter);
            }
            if !is_relevant_netdev(root, &req.name, &req.action, req.devpath.as_deref()) {
                return Ok(HotplugOutcome::SkippedFilter);
            }
            ops.sync_wan_ports(root);
        }
    }

    // 3. Mark pending BEFORE trying `FERRO_SQM_HOTPLUG_LOCK` so any current holder
    //    is guaranteed to observe it on its double-check inside/after the lock.
    let pending_path = resolve_under(root, SQM_HOTPLUG_PENDING_PATH);
    atomic_io::write_atomic_str(&pending_path, "1\n", 0o600)
        .map_err(|e| format!("failed creating pending stamp: {e}"))?;

    let lock_path = locks::resolve_path(root, FERRO_SQM_HOTPLUG_LOCK);
    let Some(mut guard) = FileLock::try_lock(&lock_path)
        .map_err(|e| format!("failed trying SQM hotplug lock: {e}"))?
    else {
        return Ok(HotplugOutcome::CoalescedBusy);
    };

    // 4. Coalesced drain loop with double-checked pending re-test INSIDE lock AND
    //    post-unlock re-check (closes the micro-window before `drop(guard)` -> zero lost wakeups!).
    let mut reload_count = 0usize;
    loop {
        while pending_path.exists() {
            let _ = fs::remove_file(&pending_path);
            ops.sleep(debounce);
            // Absorb any additional events that landed during the debounce window.
            if pending_path.exists() {
                let _ = fs::remove_file(&pending_path);
            }
            if ops.is_sqm_init_enabled(root) {
                let _ = ops.reload_sqm(root);
                reload_count += 1;
            }
            // Double-check INSIDE the lock after reload finishes: if a new event set
            // `pending_path` while `reload_sqm` was running, the `while` condition loops!
        }

        drop(guard);
        if pending_path.exists() {
            if let Some(g2) = FileLock::try_lock(&lock_path)
                .map_err(|e| format!("failed re-trying SQM hotplug lock: {e}"))?
            {
                guard = g2;
                continue;
            }
        }
        break;
    }

    Ok(HotplugOutcome::Reloaded(reload_count))
}

/// CLI handler for `sqm-npu-ctl hotplug-sync --kind <iface|net> --name <dev> --action <act> [--devpath <path>] [--root <dir>]`.
pub fn cmd_hotplug_sync(io: &dyn CtlIo, args: &[String]) -> i32 {
    let mut kind: Option<HotplugKind> = None;
    let mut name = String::new();
    let mut action = String::new();
    let mut devpath: Option<String> = None;
    let mut root: PathBuf = io
        .root_prefix()
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("/"));

    let mut i = 2usize;
    while i < args.len() {
        let a = args[i].as_str();
        if let Some(v) = a.strip_prefix("--kind=") {
            kind = HotplugKind::parse(v);
            i += 1;
        } else if let Some(v) = a.strip_prefix("--name=") {
            name = v.to_string();
            i += 1;
        } else if let Some(v) = a.strip_prefix("--action=") {
            action = v.to_string();
            i += 1;
        } else if let Some(v) = a.strip_prefix("--devpath=") {
            devpath = Some(v.to_string());
            i += 1;
        } else if let Some(v) = a.strip_prefix("--root=") {
            root = PathBuf::from(v);
            i += 1;
        } else {
            match a {
                "--kind" => {
                    let Some(v) = args.get(i + 1) else {
                        io.write_stderr("sqm-npu-ctl hotplug-sync: --kind requires iface|net\n");
                        return 2;
                    };
                    kind = HotplugKind::parse(v);
                    i += 2;
                }
                "--name" => {
                    let Some(v) = args.get(i + 1) else {
                        io.write_stderr("sqm-npu-ctl hotplug-sync: --name requires a value\n");
                        return 2;
                    };
                    name = v.clone();
                    i += 2;
                }
                "--action" => {
                    let Some(v) = args.get(i + 1) else {
                        io.write_stderr("sqm-npu-ctl hotplug-sync: --action requires a value\n");
                        return 2;
                    };
                    action = v.clone();
                    i += 2;
                }
                "--devpath" => {
                    let Some(v) = args.get(i + 1) else {
                        io.write_stderr("sqm-npu-ctl hotplug-sync: --devpath requires a value\n");
                        return 2;
                    };
                    devpath = Some(v.clone());
                    i += 2;
                }
                "--root" => {
                    let Some(v) = args.get(i + 1) else {
                        io.write_stderr("sqm-npu-ctl hotplug-sync: --root requires a path\n");
                        return 2;
                    };
                    root = PathBuf::from(v);
                    i += 2;
                }
                other => {
                    io.write_stderr(&format!(
                        "sqm-npu-ctl hotplug-sync: unknown argument '{other}'\n"
                    ));
                    return 2;
                }
            }
        }
    }

    let Some(kind) = kind else {
        io.write_stderr(
            "Usage: sqm-npu-ctl hotplug-sync --kind <iface|net> --name <dev> --action <act> [--devpath <path>] [--root <dir>]\n",
        );
        return 2;
    };
    if devpath.is_none() {
        devpath = std::env::var("DEVPATH").ok().filter(|s| !s.is_empty());
    }

    let req = HotplugRequest {
        kind,
        name,
        action,
        devpath,
    };
    match run_hotplug_sync(&root, &req, &RealHotplugOps, DEFAULT_HOTPLUG_DEBOUNCE) {
        Ok(_) => 0,
        Err(e) => {
            io.write_stderr(&format!("sqm-npu-ctl hotplug-sync: {e}\n"));
            1
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::symlink;
    use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
    use std::sync::{Arc, Barrier};

    static SEQ: AtomicU64 = AtomicU64::new(0);

    fn temp_root(tag: &str) -> PathBuf {
        let id = SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "zte-sqm-hotplug-{tag}-{}-{id}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(dir.join("etc/config")).unwrap();
        dir
    }

    struct MockHotplugOps {
        reloads: AtomicUsize,
        wan_port_syncs: AtomicUsize,
        on_reload: Option<Box<dyn Fn(usize) + Send + Sync>>,
    }

    impl MockHotplugOps {
        fn new() -> Self {
            Self {
                reloads: AtomicUsize::new(0),
                wan_port_syncs: AtomicUsize::new(0),
                on_reload: None,
            }
        }
    }

    impl HotplugOps for MockHotplugOps {
        fn sync_wan_ports(&self, _root: &Path) {
            self.wan_port_syncs.fetch_add(1, Ordering::SeqCst);
        }
        fn is_sqm_init_enabled(&self, _root: &Path) -> bool {
            true
        }
        fn reload_sqm(&self, _root: &Path) -> Result<(), String> {
            let n = self.reloads.fetch_add(1, Ordering::SeqCst) + 1;
            if let Some(ref cb) = self.on_reload {
                cb(n);
            }
            Ok(())
        }
        fn sleep(&self, dur: Duration) {
            if !dur.is_zero() {
                thread::sleep(dur);
            }
        }
    }

    #[test]
    fn fast_exits_when_disabled_and_filters_non_wan_or_non_usb_nic_drivers() {
        let root = temp_root("filter");
        fs::write(
            root.join("etc/config/sqm-npu"),
            "config wan 'wan'\n\toption enabled '0'\n",
        )
        .unwrap();
        let ops = MockHotplugOps::new();

        // Disabled -> fast exit
        let out = run_hotplug_sync(
            &root,
            &HotplugRequest {
                kind: HotplugKind::Iface,
                name: "wan".into(),
                action: "ifup".into(),
                devpath: None,
            },
            &ops,
            Duration::ZERO,
        )
        .unwrap();
        assert_eq!(out, HotplugOutcome::SkippedDisabled);
        assert_eq!(ops.reloads.load(Ordering::SeqCst), 0);

        // Enable SQM
        fs::write(
            root.join("etc/config/sqm-npu"),
            "config wan 'wan'\n\toption enabled '1'\n",
        )
        .unwrap();

        // Ignored LAN / WireGuard iface -> skipped
        for ignored in ["lan", "lan1", "wg0", "zte_iptv"] {
            assert_eq!(
                run_hotplug_sync(
                    &root,
                    &HotplugRequest {
                        kind: HotplugKind::Iface,
                        name: ignored.into(),
                        action: "ifup".into(),
                        devpath: None,
                    },
                    &ops,
                    Duration::ZERO,
                )
                .unwrap(),
                HotplugOutcome::SkippedFilter
            );
        }

        // Unrelated Wi-Fi netdev driver -> skipped
        fs::create_dir_all(root.join("sys/class/net/eth9/device")).unwrap();
        symlink("../../../bus/pci/drivers/mt7996e", root.join("sys/class/net/eth9/device/driver"))
            .unwrap();
        assert_eq!(
            run_hotplug_sync(
                &root,
                &HotplugRequest {
                    kind: HotplugKind::Net,
                    name: "eth9".into(),
                    action: "add".into(),
                    devpath: None,
                },
                &ops,
                Duration::ZERO,
            )
            .unwrap(),
            HotplugOutcome::SkippedFilter
        );

        // USB-NIC r8152 driver -> allowed & syncs wan ports + reloads
        fs::create_dir_all(root.join("sys/class/net/eth1/device")).unwrap();
        symlink("../../../bus/usb/drivers/r8152", root.join("sys/class/net/eth1/device/driver"))
            .unwrap();
        assert_eq!(
            run_hotplug_sync(
                &root,
                &HotplugRequest {
                    kind: HotplugKind::Net,
                    name: "eth1".into(),
                    action: "add".into(),
                    devpath: None,
                },
                &ops,
                Duration::ZERO,
            )
            .unwrap(),
            HotplugOutcome::Reloaded(1)
        );
        assert_eq!(ops.wan_port_syncs.load(Ordering::SeqCst), 1);
        assert_eq!(ops.reloads.load(Ordering::SeqCst), 1);

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn burst_coalesces_to_one_reload_with_zero_lost_wakeup_and_zero_crash_deadlock() {
        let root = temp_root("burst-wakeup");
        fs::write(
            root.join("etc/config/sqm-npu"),
            "config wan 'wan'\n\toption enabled '1'\n",
        )
        .unwrap();

        // 1. 10-thread simultaneous WAN hotplug burst -> strictly 1 coalesced reload
        let ops = Arc::new(MockHotplugOps::new());
        let barrier = Arc::new(Barrier::new(10));
        let mut handles = Vec::new();
        for i in 0..10 {
            let r = root.clone();
            let o = Arc::clone(&ops);
            let b = Arc::clone(&barrier);
            handles.push(thread::spawn(move || {
                b.wait();
                run_hotplug_sync(
                    &r,
                    &HotplugRequest {
                        kind: HotplugKind::Iface,
                        name: if i % 2 == 0 { "wan" } else { "wan6" }.into(),
                        action: "ifup".into(),
                        devpath: None,
                    },
                    o.as_ref(),
                    Duration::from_millis(80),
                )
                .unwrap()
            }));
        }
        let mut total_reloads = 0usize;
        for h in handles {
            if let HotplugOutcome::Reloaded(n) = h.join().unwrap() {
                total_reloads += n;
            }
        }
        assert_eq!(total_reloads, 1, "10-event burst must coalesce into 1 reload");
        assert_eq!(ops.reloads.load(Ordering::SeqCst), 1);

        // 2. Zero lost wakeup: a second event touches `pending` WHILE reload #1 is in progress ->
        //    double-check inside lock MUST trigger reload #2!
        let injected = Arc::new(AtomicBool::new(false));
        let root_cb = root.clone();
        let injected_cb = Arc::clone(&injected);
        let ops_wakeup = MockHotplugOps {
            reloads: AtomicUsize::new(0),
            wan_port_syncs: AtomicUsize::new(0),
            on_reload: Some(Box::new(move |n| {
                if n == 1 && !injected_cb.swap(true, Ordering::SeqCst) {
                    // Simulate another hotplug arriving mid-reload while lock is held:
                    let ops_inner = MockHotplugOps::new();
                    let res = run_hotplug_sync(
                        &root_cb,
                        &HotplugRequest {
                            kind: HotplugKind::Iface,
                            name: "wan6".into(),
                            action: "ifup".into(),
                            devpath: None,
                        },
                        &ops_inner,
                        Duration::ZERO,
                    )
                    .unwrap();
                    assert_eq!(res, HotplugOutcome::CoalescedBusy);
                }
            })),
        };
        let out2 = run_hotplug_sync(
            &root,
            &HotplugRequest {
                kind: HotplugKind::Iface,
                name: "wan".into(),
                action: "ifup".into(),
                devpath: None,
            },
            &ops_wakeup,
            Duration::from_millis(10),
        )
        .unwrap();
        assert_eq!(
            out2,
            HotplugOutcome::Reloaded(2),
            "pending event arriving during reload #1 must NOT be lost"
        );

        // 3. Simulated crash (SIGKILL leaves lockfile + stale pending behind, kernel closes fd):
        //    next hotplug event acquires flock immediately with ZERO deadlock!
        let lock_file = locks::resolve_path(&root, FERRO_SQM_HOTPLUG_LOCK);
        fs::write(&lock_file, b"stale-from-sigkill").unwrap();
        fs::write(resolve_under(&root, SQM_HOTPLUG_PENDING_PATH), b"1\n").unwrap();
        let ops_after_crash = MockHotplugOps::new();
        let out3 = run_hotplug_sync(
            &root,
            &HotplugRequest {
                kind: HotplugKind::Iface,
                name: "wan".into(),
                action: "ifup".into(),
                devpath: None,
            },
            &ops_after_crash,
            Duration::ZERO,
        )
        .unwrap();
        assert_eq!(out3, HotplugOutcome::Reloaded(1));

        let _ = fs::remove_dir_all(&root);
    }
}
