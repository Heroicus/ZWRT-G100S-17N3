// SPDX-License-Identifier: GPL-2.0-only
//! Pure-Rust storage auto-mount (`blockmount`) and debounced share-aware `ksmbd` reload.
//!
//! Eliminates `eval` root command injection from legacy `blockmount.sh` and fixes
//! unknown-bus `/mnt/-1` mountpoints from legacy `blockphy.sh`.

use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::thread;
use std::time::Duration;

use ferro_common::atomic_io;
use ferro_common::locks::{self, FERRO_BLOCKMOUNT_LOCK};
use ferro_common::uci::UciPackage;

use crate::resolve_root;

pub const KSMBD_RELOAD_PENDING_PATH: &str = "/var/run/ferro-ksmbd-reload.pending";
pub const DEFAULT_KSMBD_DEBOUNCE: Duration = Duration::from_millis(1500);

const G100_BOARDS: &[&str] = &[
    "zte,g100s-17n3",
    "zte,zxen-g100s-17n3",
    "zte,g100p-17n3-256m",
    "zte,g100p-17n6",
];

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BlockPart {
    pub device: String,
    pub uuid: String,
    pub label: String,
    pub fs_type: String,
    pub mount: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EventKind {
    Block,
    Mount,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BlockmountMode {
    Scan { dev: Option<String> },
    Detect,
    Event {
        kind: EventKind,
        action: String,
        devname: Option<String>,
        mountpoint: Option<String>,
    },
}

/// Injectable platform operations for deterministic offline host testing.
pub trait BlockOps {
    fn block_info(&self, dev: Option<&str>) -> io::Result<String>;
    fn is_mounted(&self, root: &Path, mountpoint: &str) -> bool;
    fn mount_device(&self, dev: &str, mountpoint: &str) -> io::Result<()>;
    fn ksmbd_enabled(&self, root: &Path) -> bool;
    fn reload_ksmbd(&self, root: &Path) -> io::Result<()>;
    fn sleep(&self, dur: Duration);
}

#[derive(Debug, Default, Clone, Copy)]
pub struct RealBlockOps;

impl BlockOps for RealBlockOps {
    fn block_info(&self, dev: Option<&str>) -> io::Result<String> {
        let mut cmd = Command::new("block");
        cmd.arg("info");
        if let Some(d) = dev {
            cmd.arg(d);
        }
        let out = cmd.stdin(Stdio::null()).stderr(Stdio::null()).output()?;
        if !out.status.success() {
            return Ok(String::new());
        }
        Ok(String::from_utf8_lossy(&out.stdout).into_owned())
    }

    fn is_mounted(&self, root: &Path, mountpoint: &str) -> bool {
        proc_mounts_contains(root, mountpoint)
    }

    fn mount_device(&self, dev: &str, mountpoint: &str) -> io::Result<()> {
        let status = Command::new("busybox")
            .args(["mount", dev, mountpoint])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()?;
        if status.success() {
            Ok(())
        } else {
            Err(io::Error::new(
                io::ErrorKind::Other,
                format!("busybox mount {dev} {mountpoint} exited with {status}"),
            ))
        }
    }

    fn ksmbd_enabled(&self, root: &Path) -> bool {
        let init = resolve_root(root, "/etc/init.d/ksmbd");
        if !init.is_file() {
            return false;
        }
        if root == Path::new("/") || root.as_os_str().is_empty() {
            return Command::new(&init)
                .arg("enabled")
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status()
                .is_ok_and(|s| s.success());
        }
        let rc_dir = resolve_root(root, "/etc/rc.d");
        fs::read_dir(rc_dir).ok().is_some_and(|rd| {
            rd.flatten().any(|e| {
                let name = e.file_name();
                let s = name.to_string_lossy();
                s.starts_with('S') && s.ends_with("ksmbd")
            })
        })
    }

    fn reload_ksmbd(&self, root: &Path) -> io::Result<()> {
        let init = resolve_root(root, "/etc/init.d/ksmbd");
        let status = Command::new(init)
            .arg("reload")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()?;
        if status.success() {
            Ok(())
        } else {
            Err(io::Error::new(
                io::ErrorKind::Other,
                format!("ksmbd reload exited with {status}"),
            ))
        }
    }

    fn sleep(&self, dur: Duration) {
        if !dur.is_zero() {
            thread::sleep(dur);
        }
    }
}

/// Parse one line of `block info` output without ever invoking a shell (`eval`-free).
///
/// Expected shape: `/dev/sda1: UUID="..." LABEL="..." VERSION="..." MOUNT="..." TYPE="..."`
pub fn parse_block_info_line(line: &str) -> Option<BlockPart> {
    let trimmed = line.trim();
    if trimmed.is_empty() {
        return None;
    }
    let (dev_raw, rest) = trimmed.split_once(':')?;
    let device = dev_raw.trim();
    if !device.starts_with("/dev/")
        || device.contains("..")
        || device.bytes().any(|b| b <= 0x20 || b == 0x7f)
    {
        return None;
    }

    let mut part = BlockPart {
        device: device.to_string(),
        uuid: String::new(),
        label: String::new(),
        fs_type: String::new(),
        mount: String::new(),
    };

    let bytes = rest.as_bytes();
    let mut i = 0usize;
    let n = bytes.len();
    while i < n {
        while i < n && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        if i >= n {
            break;
        }
        let key_start = i;
        while i < n && bytes[i] != b'=' && !bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        let key = &rest[key_start..i];
        if i >= n || bytes[i] != b'=' {
            continue;
        }
        i += 1; // skip '='

        let val = if i < n && (bytes[i] == b'"' || bytes[i] == b'\'') {
            let quote = bytes[i];
            i += 1;
            let mut buf = String::new();
            while i < n {
                let b = bytes[i];
                if quote == b'"' && b == b'\\' && i + 1 < n {
                    i += 1;
                    let ch = rest[i..].chars().next()?;
                    buf.push(ch);
                    i += ch.len_utf8();
                    continue;
                }
                if b == quote {
                    i += 1;
                    break;
                }
                let ch = rest[i..].chars().next()?;
                buf.push(ch);
                i += ch.len_utf8();
            }
            buf
        } else {
            let val_start = i;
            while i < n && !bytes[i].is_ascii_whitespace() {
                i += 1;
            }
            rest[val_start..i].to_string()
        };

        match key {
            "UUID" => part.uuid = val,
            "LABEL" => part.label = val,
            "TYPE" => part.fs_type = val,
            "MOUNT" => part.mount = val,
            _ => {}
        }
    }

    Some(part)
}

fn split_disk_part(raw_dev: &str) -> Option<(&str, &str)> {
    let dev = raw_dev.strip_prefix("/dev/").unwrap_or(raw_dev);
    if dev.is_empty() || dev.contains('/') || dev.contains("..") {
        return None;
    }
    if let Some(rest) = dev.strip_prefix("sd") {
        let letters_end = rest.bytes().take_while(|b| b.is_ascii_lowercase()).count();
        if letters_end == 0 {
            return None;
        }
        let part = &rest[letters_end..];
        if !part.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        let disk = &dev[..2 + letters_end];
        return Some((disk, if part.is_empty() { "0" } else { part }));
    }
    if let Some(rest) = dev.strip_prefix("mmcblk") {
        let d_end = rest.bytes().take_while(|b| b.is_ascii_digit()).count();
        if d_end == 0 {
            return None;
        }
        let disk = &dev[..6 + d_end];
        let rem = &rest[d_end..];
        if rem.is_empty() {
            return Some((disk, "0"));
        }
        let p = rem.strip_prefix('p')?;
        if p.is_empty() || !p.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        return Some((disk, p));
    }
    if let Some(rest) = dev.strip_prefix("nvme") {
        let ctrl_end = rest.bytes().take_while(|b| b.is_ascii_digit()).count();
        if ctrl_end == 0 {
            return None;
        }
        let after_ctrl = rest[ctrl_end..].strip_prefix('n')?;
        let ns_end = after_ctrl.bytes().take_while(|b| b.is_ascii_digit()).count();
        if ns_end == 0 {
            return None;
        }
        let disk = &dev[..4 + ctrl_end + 1 + ns_end];
        let rem = &after_ctrl[ns_end..];
        if rem.is_empty() {
            return Some((disk, "0"));
        }
        let p = rem.strip_prefix('p')?;
        if p.is_empty() || !p.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        return Some((disk, p));
    }
    None
}

fn scan_digits(s: &str) -> Option<(&str, &str)> {
    let n = s.bytes().take_while(|b| b.is_ascii_digit()).count();
    if n == 0 {
        None
    } else {
        Some((&s[..n], &s[n..]))
    }
}

fn format_bus_target(prefix: &str, primary: &str, target: &str) -> String {
    if target == "0" {
        format!("{prefix}{primary}")
    } else {
        format!("{prefix}{primary}.{target}")
    }
}

fn extract_usb_disk(path: &str) -> Option<String> {
    let mut pos = 0;
    while let Some(idx) = path[pos..].find("/usb") {
        let start = pos + idx + 4;
        if let Some((_, after_digits)) = scan_digits(&path[start..]) {
            if let Some(after_slash) = after_digits.strip_prefix('/') {
                let until_colon = after_slash.split(':').next().unwrap_or("");
                if !until_colon.is_empty() {
                    let seg = until_colon.rsplit('/').next().unwrap_or("");
                    let trimmed = seg.strip_suffix("-1").unwrap_or(seg);
                    if !trimmed.is_empty() {
                        let clean: String = trimmed
                            .chars()
                            .map(|c| if c == '-' || c == '.' { '_' } else { c })
                            .collect();
                        if clean
                            .bytes()
                            .all(|b| b.is_ascii_alphanumeric() || b == b'_')
                        {
                            return Some(format!("usb{clean}"));
                        }
                    }
                }
            }
        }
        pos = start;
    }
    None
}

fn extract_sata_disk(path: &str) -> Option<String> {
    let mut pos = 0;
    while let Some(idx) = path[pos..].find("/ata") {
        let start = pos + idx + 4;
        if let Some((ata_id, rest)) = scan_digits(&path[start..]) {
            if let Some(r1) = rest.strip_prefix("/host") {
                if let Some((_, r2)) = scan_digits(r1) {
                    if let Some(r3) = r2.strip_prefix("/target") {
                        if let Some((_, r4)) = scan_digits(r3) {
                            if let Some(r5) = r4.strip_prefix(':') {
                                if let Some((tid, _)) = scan_digits(r5) {
                                    return Some(format_bus_target("sata", ata_id, tid));
                                }
                            }
                        }
                    }
                }
            }
        }
        pos = start;
    }
    None
}

fn extract_virtio_disk(path: &str) -> Option<String> {
    let mut pos = 0;
    while let Some(idx) = path[pos..].find("/virtio") {
        let start = pos + idx + 7;
        if let Some((vio_id, rest)) = scan_digits(&path[start..]) {
            if let Some(r1) = rest.strip_prefix("/host") {
                if let Some((_, r2)) = scan_digits(r1) {
                    if let Some(r3) = r2.strip_prefix("/target") {
                        if let Some((_, r4)) = scan_digits(r3) {
                            if let Some(r5) = r4.strip_prefix(':') {
                                if let Some((tid, r6)) = scan_digits(r5) {
                                    if let Some(r7) = r6.strip_prefix(':') {
                                        if scan_digits(r7).is_some() {
                                            return Some(format_bus_target("vio", vio_id, tid));
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
        pos = start;
    }
    None
}

fn extract_host_bus_disk(path: &str) -> Option<String> {
    // SAS: /host<d>/port-<d>:<d>
    let mut pos = 0;
    while let Some(idx) = path[pos..].find("/host") {
        let start = pos + idx + 5;
        if let Some((host_id, rest)) = scan_digits(&path[start..]) {
            if let Some(r1) = rest.strip_prefix("/port-") {
                if let Some((_, r2)) = scan_digits(r1) {
                    if let Some(r3) = r2.strip_prefix(':') {
                        if let Some((tid, _)) = scan_digits(r3) {
                            return Some(format_bus_target("sas", host_id, tid));
                        }
                    }
                }
            }
        }
        pos = start;
    }
    // SCSI: /host<d>/target<d>:<d>:<d>
    pos = 0;
    while let Some(idx) = path[pos..].find("/host") {
        let start = pos + idx + 5;
        if let Some((host_id, rest)) = scan_digits(&path[start..]) {
            if let Some(r1) = rest.strip_prefix("/target") {
                if let Some((_, r2)) = scan_digits(r1) {
                    if let Some(r3) = r2.strip_prefix(':') {
                        if let Some((tid, r4)) = scan_digits(r3) {
                            if let Some(r5) = r4.strip_prefix(':') {
                                if scan_digits(r5).is_some() {
                                    return Some(format_bus_target("scsi", host_id, tid));
                                }
                            }
                        }
                    }
                }
            }
        }
        pos = start;
    }
    // Generic /host<d>/ fallback -> sata<d>
    pos = 0;
    while let Some(idx) = path[pos..].find("/host") {
        let start = pos + idx + 5;
        if let Some((host_id, rest)) = scan_digits(&path[start..]) {
            if rest.starts_with('/') {
                return Some(format!("sata{host_id}"));
            }
        }
        pos = start;
    }
    None
}

/// Resolve physical disk topology name from `/sys/block/<disk>` symlink.
/// Returns `None` on unknown bus (NEVER `/mnt/-1`!).
pub fn resolve_block_phy(root: &Path, dev_name: &str) -> Option<String> {
    let (disk, part) = split_disk_part(dev_name)?;
    let link_path = resolve_root(root, &format!("/sys/block/{disk}"));
    let target = fs::read_link(&link_path).ok()?;
    let target_str = target.to_string_lossy();

    let disk_id = if let Some(usb) = extract_usb_disk(&target_str) {
        Some(usb)
    } else if disk.starts_with("mmcblk") {
        let mut pos = 0;
        let mut found = None;
        while let Some(idx) = target_str[pos..].find("/mmc") {
            let start = pos + idx + 4;
            if let Some((n, rest)) = scan_digits(&target_str[start..]) {
                if rest.starts_with('/') {
                    found = Some(format!("mmc{n}"));
                    break;
                }
            }
            pos = start;
        }
        found
    } else if disk.starts_with("nvme") {
        Some(disk.to_string())
    } else {
        extract_sata_disk(&target_str)
            .or_else(|| extract_virtio_disk(&target_str))
            .or_else(|| extract_host_bus_disk(&target_str))
    }?;

    if disk_id.is_empty()
        || !disk_id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-'))
    {
        return None;
    }
    Some(format!("{disk_id}-{part}"))
}

fn proc_mounts_contains(root: &Path, mountpoint: &str) -> bool {
    let mounts_path = resolve_root(root, "/proc/self/mounts");
    let Ok(text) = fs::read_to_string(&mounts_path) else {
        return false;
    };
    text.lines().any(|line| {
        let mut cols = line.split_whitespace();
        let _src = cols.next();
        cols.next().is_some_and(|mp| unescape_mount_octal(mp) == mountpoint)
    })
}

fn unescape_mount_octal(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'\\'
            && i + 3 < bytes.len()
            && bytes[i + 1..i + 4].iter().all(|b| (b'0'..=b'7').contains(b))
        {
            let v = ((bytes[i + 1] - b'0') << 6)
                | ((bytes[i + 2] - b'0') << 3)
                | (bytes[i + 3] - b'0');
            out.push(v);
            i += 4;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn is_configured_in_fstab(fstab: &UciPackage, part: &BlockPart, candidate: &str) -> bool {
    fstab.sections_of_type("mount").into_iter().any(|sec| {
        sec.get("uuid") == Some(part.uuid.as_str())
            || sec.get("device") == Some(part.device.as_str())
            || sec.get("target") == Some(candidate)
            || (!part.label.is_empty() && sec.get("label") == Some(part.label.as_str()))
    })
}

fn is_removable_share_path(path: &str) -> bool {
    let p = path.trim();
    p.starts_with("/mnt/") || p.starts_with("/media/") || p.starts_with("/tmp/mounts/")
}

fn share_paths_overlap(share: &str, mp: &str) -> bool {
    let s = share.trim_end_matches('/');
    let m = mp.trim_end_matches('/');
    if s.is_empty() || m.is_empty() {
        return false;
    }
    s == m
        || (s.len() > m.len() && s.starts_with(m) && s.as_bytes()[m.len()] == b'/')
        || (m.len() > s.len() && m.starts_with(s) && m.as_bytes()[s.len()] == b'/')
}

fn collect_ksmbd_removable_share_paths(root: &Path) -> Vec<String> {
    let mut paths = Vec::new();
    if let Ok(pkg) = UciPackage::load(root, "ksmbd") {
        for sec in pkg.sections_of_type("share") {
            let enabled = sec.get("enabled").unwrap_or("1");
            let disabled = sec.get("disabled").unwrap_or("0");
            if enabled == "0" || disabled == "1" {
                continue;
            }
            if let Some(p) = sec.get("path") {
                if is_removable_share_path(p) && !paths.iter().any(|x| x == p) {
                    paths.push(p.to_string());
                }
            }
        }
    }
    let conf_path = resolve_root(root, "/etc/ksmbd/ksmbd.conf");
    if let Ok(text) = fs::read_to_string(&conf_path) {
        let mut in_share = false;
        let mut available = true;
        let mut cur_path: Option<String> = None;
        let flush = |paths: &mut Vec<String>, in_share: bool, avail: bool, cur: &mut Option<String>| {
            if in_share && avail {
                if let Some(p) = cur.take() {
                    if is_removable_share_path(&p) && !paths.iter().any(|x| x == &p) {
                        paths.push(p);
                    }
                }
            } else {
                *cur = None;
            }
        };
        for raw in text.lines() {
            let line = raw.trim();
            if line.starts_with('[') && line.ends_with(']') && line.len() > 2 {
                flush(&mut paths, in_share, available, &mut cur_path);
                in_share = !line.eq_ignore_ascii_case("[global]");
                available = true;
                continue;
            }
            if !in_share {
                continue;
            }
            if let Some((k, v)) = line.split_once('=') {
                let kt = k.trim();
                let vt = v.trim();
                if kt.eq_ignore_ascii_case("path") {
                    cur_path = Some(vt.to_string());
                } else if kt.eq_ignore_ascii_case("available") {
                    available = !matches!(
                        vt.to_ascii_lowercase().as_str(),
                        "no" | "0" | "false"
                    );
                }
            }
        }
        flush(&mut paths, in_share, available, &mut cur_path);
    }
    paths
}

fn is_g100_board(root: &Path) -> bool {
    let p = resolve_root(root, "/tmp/sysinfo/board_name");
    let Ok(raw) = fs::read_to_string(&p) else {
        return false;
    };
    let board = raw.trim();
    G100_BOARDS.contains(&board)
}

fn is_virtual_block_dev(dev: &str) -> bool {
    let d = dev.strip_prefix("/dev/").unwrap_or(dev);
    d.starts_with("loop")
        || d.starts_with("zram")
        || d.starts_with("mtd")
        || d.starts_with("ubi")
        || d.starts_with("ram")
        || d.starts_with("dm-")
}

fn drain_ksmbd_reload_locked(
    root: &Path,
    ops: &dyn BlockOps,
    debounce: Duration,
    mut guard: ferro_common::flock::FileLock,
) -> io::Result<()> {
    let pending_path = resolve_root(root, KSMBD_RELOAD_PENDING_PATH);
    let lock_path = locks::resolve_path(root, FERRO_BLOCKMOUNT_LOCK);
    loop {
        while pending_path.exists() {
            let _ = fs::remove_file(&pending_path);
            ops.sleep(debounce);
            if pending_path.exists() {
                let _ = fs::remove_file(&pending_path);
            }
            if ops.ksmbd_enabled(root) {
                let _ = ops.reload_ksmbd(root);
            }
        }
        drop(guard);
        if pending_path.exists() {
            if let Some(g2) = ferro_common::flock::FileLock::try_lock(&lock_path)? {
                guard = g2;
                continue;
            }
        }
        break;
    }
    Ok(())
}

pub fn run_blockmount(
    root: &Path,
    mode: &BlockmountMode,
    ops: &dyn BlockOps,
    debounce: Duration,
) -> Result<(), String> {
    match mode {
        BlockmountMode::Detect => {
            let _guard = locks::acquire_under(root, FERRO_BLOCKMOUNT_LOCK)
                .map_err(|e| format!("failed acquiring blockmount lock: {e}"))?;
            let fstab_path = resolve_root(root, "/etc/config/fstab");
            let base = "\
config global
\toption anon_swap '0'
\toption anon_mount '0'
\toption port_mount '1'
\toption auto_swap '1'
\toption auto_mount '1'
\toption delay_root '5'
\toption check_fs '0'
";
            let mut pkg = UciPackage::parse(base);
            let raw = ops
                .block_info(None)
                .map_err(|e| format!("block info failed: {e}"))?;
            for line in raw.lines() {
                let Some(part) = parse_block_info_line(line) else {
                    continue;
                };
                if part.uuid.is_empty()
                    || part.fs_type.is_empty()
                    || part.fs_type == "swap"
                    || part.fs_type == "linux_raid_member"
                    || part.mount.is_empty()
                {
                    continue;
                }
                let idx = pkg.add_unnamed_section("mount");
                let sec = format!("@mount[{idx}]");
                pkg.set(&sec, "uuid", &part.uuid);
                pkg.set(&sec, "target", &part.mount);
                pkg.set(&sec, "enabled", "0");
            }
            atomic_io::write_atomic_str(&fstab_path, &pkg.render(), 0o644)
                .map_err(|e| format!("failed writing fstab: {e}"))?;
            Ok(())
        }
        BlockmountMode::Scan { dev } => {
            let guard = locks::acquire_under(root, FERRO_BLOCKMOUNT_LOCK)
                .map_err(|e| format!("failed acquiring blockmount lock: {e}"))?;
            let fstab = UciPackage::load_or_empty(root, "fstab")
                .map_err(|e| format!("failed loading fstab: {e}"))?;
            if fstab.get("@global[0]", "port_mount") != Some("1") {
                return Ok(());
            }
            let dev_arg = dev
                .as_deref()
                .map(str::trim)
                .filter(|d| !d.is_empty())
                .map(|d| {
                    if d.starts_with("/dev/") {
                        d.to_string()
                    } else {
                        format!("/dev/{d}")
                    }
                });
            let raw = ops
                .block_info(dev_arg.as_deref())
                .map_err(|e| format!("block info failed: {e}"))?;
            for line in raw.lines() {
                let Some(part) = parse_block_info_line(line) else {
                    continue;
                };
                if part.uuid.is_empty()
                    || part.fs_type.is_empty()
                    || part.fs_type == "swap"
                    || part.fs_type == "linux_raid_member"
                    || !part.mount.is_empty()
                {
                    continue;
                }
                let dev_short = part.device.strip_prefix("/dev/").unwrap_or(&part.device);
                let Some(phy) = resolve_block_phy(root, dev_short) else {
                    continue;
                };
                let candidate = format!("/mnt/{phy}");
                if ops.is_mounted(root, &candidate) {
                    continue;
                }
                if is_configured_in_fstab(&fstab, &part, &candidate) {
                    continue;
                }
                let mp_fs = resolve_root(root, &candidate);
                if fs::create_dir_all(&mp_fs).is_ok() {
                    let _ = ops.mount_device(&part.device, &candidate);
                }
            }
            let pending_path = resolve_root(root, KSMBD_RELOAD_PENDING_PATH);
            if pending_path.exists() {
                drain_ksmbd_reload_locked(root, ops, debounce, guard)
                    .map_err(|e| format!("ksmbd drain failed: {e}"))?;
            }
            Ok(())
        }
        BlockmountMode::Event {
            kind,
            action,
            devname,
            mountpoint,
        } => {
            if !matches!(action.as_str(), "add" | "remove" | "change") {
                return Ok(());
            }
            if *kind == EventKind::Block {
                if let Some(d) = devname.as_deref() {
                    if is_virtual_block_dev(d) {
                        return Ok(());
                    }
                }
            }
            if !is_g100_board(root) || !ops.ksmbd_enabled(root) {
                return Ok(());
            }
            let share_paths = collect_ksmbd_removable_share_paths(root);
            if share_paths.is_empty() {
                return Ok(());
            }
            if let Some(mp) = mountpoint.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
                if !share_paths.iter().any(|sp| share_paths_overlap(sp, mp)) {
                    return Ok(());
                }
            }

            let pending_path = resolve_root(root, KSMBD_RELOAD_PENDING_PATH);
            atomic_io::write_atomic_str(&pending_path, "1\n", 0o600)
                .map_err(|e| format!("failed marking ksmbd pending: {e}"))?;

            let Some(guard) = locks::try_acquire_under(root, FERRO_BLOCKMOUNT_LOCK)
                .map_err(|e| format!("failed trying blockmount lock: {e}"))?
            else {
                return Ok(());
            };
            drain_ksmbd_reload_locked(root, ops, debounce, guard)
                .map_err(|e| format!("ksmbd reload drain failed: {e}"))
        }
    }
}

pub fn run_cli(args: &[String]) -> i32 {
    let mut root = PathBuf::from("/");
    let mut detect = false;
    let mut dev: Option<String> = None;
    let mut event: Option<EventKind> = None;
    let mut action: Option<String> = None;

    let mut i = 0;
    while i < args.len() {
        let a = args[i].as_str();
        if let Some(v) = a.strip_prefix("--root=") {
            root = PathBuf::from(v);
            i += 1;
        } else if let Some(v) = a.strip_prefix("--dev=") {
            dev = Some(v.to_string());
            i += 1;
        } else if let Some(v) = a.strip_prefix("--event=") {
            match v {
                "block" => event = Some(EventKind::Block),
                "mount" => event = Some(EventKind::Mount),
                _ => {
                    eprintln!("ferro-ops blockmount: invalid --event '{v}'");
                    return 2;
                }
            }
            i += 1;
        } else if let Some(v) = a.strip_prefix("--action=") {
            action = Some(v.to_string());
            i += 1;
        } else {
            match a {
                "detect" => {
                    detect = true;
                    i += 1;
                }
                "--root" => {
                    let Some(v) = args.get(i + 1) else {
                        eprintln!("ferro-ops blockmount: --root requires a path");
                        return 2;
                    };
                    root = PathBuf::from(v);
                    i += 2;
                }
                "--dev" => {
                    let Some(v) = args.get(i + 1) else {
                        eprintln!("ferro-ops blockmount: --dev requires a device name");
                        return 2;
                    };
                    dev = Some(v.clone());
                    i += 2;
                }
                "--event" => {
                    let Some(v) = args.get(i + 1) else {
                        eprintln!("ferro-ops blockmount: --event requires block|mount");
                        return 2;
                    };
                    match v.as_str() {
                        "block" => event = Some(EventKind::Block),
                        "mount" => event = Some(EventKind::Mount),
                        other => {
                            eprintln!("ferro-ops blockmount: invalid --event '{other}'");
                            return 2;
                        }
                    }
                    i += 2;
                }
                "--action" => {
                    let Some(v) = args.get(i + 1) else {
                        eprintln!("ferro-ops blockmount: --action requires add|remove|change");
                        return 2;
                    };
                    action = Some(v.clone());
                    i += 2;
                }
                "-h" | "--help" => {
                    println!(
                        "Usage: ferro-ops blockmount [detect | --dev <DEVNAME> | --event <block|mount> --action <add|remove|change>] [--root <dir>]"
                    );
                    return 0;
                }
                other => {
                    eprintln!("ferro-ops blockmount: unknown argument '{other}'");
                    return 2;
                }
            }
        }
    }

    let mode = if detect {
        BlockmountMode::Detect
    } else if let Some(kind) = event {
        let act = action
            .or_else(|| std::env::var("ACTION").ok())
            .unwrap_or_default();
        let devname = dev.or_else(|| std::env::var("DEVNAME").ok());
        let mountpoint = std::env::var("MOUNTPOINT")
            .ok()
            .filter(|s| !s.is_empty())
            .or_else(|| std::env::var("TARGET").ok().filter(|s| !s.is_empty()));
        BlockmountMode::Event {
            kind,
            action: act,
            devname,
            mountpoint,
        }
    } else {
        let dev = dev.or_else(|| std::env::var("DEVNAME").ok().filter(|s| !s.is_empty()));
        BlockmountMode::Scan { dev }
    };

    match run_blockmount(&root, &mode, &RealBlockOps, DEFAULT_KSMBD_DEBOUNCE) {
        Ok(()) => 0,
        Err(e) => {
            eprintln!("ferro-ops blockmount: {e}");
            1
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::symlink;
    use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
    use std::sync::{Arc, Mutex};

    static SEQ: AtomicU64 = AtomicU64::new(0);

    fn temp_root(tag: &str) -> PathBuf {
        let id = SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "ferro-ops-bm-{tag}-{}-{id}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    struct MockBlockOps {
        info_out: String,
        mounts: Mutex<Vec<(String, String)>>,
        reloads: AtomicUsize,
        ksmbd_on: bool,
    }

    impl BlockOps for MockBlockOps {
        fn block_info(&self, _dev: Option<&str>) -> io::Result<String> {
            Ok(self.info_out.clone())
        }
        fn is_mounted(&self, root: &Path, mountpoint: &str) -> bool {
            proc_mounts_contains(root, mountpoint)
        }
        fn mount_device(&self, dev: &str, mountpoint: &str) -> io::Result<()> {
            self.mounts
                .lock()
                .unwrap()
                .push((dev.to_string(), mountpoint.to_string()));
            Ok(())
        }
        fn ksmbd_enabled(&self, _root: &Path) -> bool {
            self.ksmbd_on
        }
        fn reload_ksmbd(&self, _root: &Path) -> io::Result<()> {
            self.reloads.fetch_add(1, Ordering::SeqCst);
            Ok(())
        }
        fn sleep(&self, dur: Duration) {
            if !dur.is_zero() {
                thread::sleep(dur);
            }
        }
    }

    #[test]
    fn malicious_usb_label_triggers_zero_shell_execution_and_safe_mount() {
        let root = temp_root("rce");
        let pwn_marker = root.join("pwn");
        fs::create_dir_all(root.join("etc/config")).unwrap();
        fs::write(
            root.join("etc/config/fstab"),
            "config global\n\toption port_mount '1'\n",
        )
        .unwrap();
        fs::create_dir_all(root.join("sys/block")).unwrap();
        symlink(
            "../devices/platform/19200000.usb/usb1/1-1/1-1:1.0/host0/target0:0:0/0:0:0:0/block/sda",
            root.join("sys/block/sda"),
        )
        .unwrap();

        let payload = format!(
            "/dev/sda1: UUID=\"1234-ABCD\" LABEL=\"$(touch {}); a'b\" TYPE=\"ext4\"\n",
            pwn_marker.display()
        );
        let ops = MockBlockOps {
            info_out: payload,
            mounts: Mutex::new(Vec::new()),
            reloads: AtomicUsize::new(0),
            ksmbd_on: false,
        };

        run_blockmount(
            &root,
            &BlockmountMode::Scan { dev: None },
            &ops,
            Duration::ZERO,
        )
        .unwrap();

        assert!(!pwn_marker.exists(), "command substitution must NEVER run");
        assert_eq!(
            *ops.mounts.lock().unwrap(),
            vec![("/dev/sda1".to_string(), "/mnt/usb1-1".to_string())]
        );

        // Also verify `detect` quotes malicious UUID/MOUNT safely via UciPackage
        let ops_detect = MockBlockOps {
            info_out: format!(
                "/dev/sda1: UUID=\"1234'$(touch {})\" LABEL=\"x\" MOUNT=\"/mnt/usb1-1\" TYPE=\"ext4\"\n",
                pwn_marker.display()
            ),
            mounts: Mutex::new(Vec::new()),
            reloads: AtomicUsize::new(0),
            ksmbd_on: false,
        };
        run_blockmount(&root, &BlockmountMode::Detect, &ops_detect, Duration::ZERO).unwrap();
        assert!(!pwn_marker.exists());
        let fstab = UciPackage::load(&root, "fstab").unwrap();
        assert_eq!(fstab.get("@global[0]", "port_mount"), Some("1"));
        assert_eq!(
            fstab.get("@mount[0]", "uuid"),
            Some(format!("1234'$(touch {})", pwn_marker.display()).as_str())
        );

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn unknown_sysfs_bus_is_skipped_never_mounted_to_mnt_minus_1() {
        let root = temp_root("unknown-bus");
        fs::create_dir_all(root.join("etc/config")).unwrap();
        fs::write(
            root.join("etc/config/fstab"),
            "config global\n\toption port_mount '1'\n",
        )
        .unwrap();
        fs::create_dir_all(root.join("sys/block")).unwrap();
        symlink(
            "../devices/virtual/unknown_bus/weird0/block/sdb",
            root.join("sys/block/sdb"),
        )
        .unwrap();

        assert_eq!(resolve_block_phy(&root, "sdb1"), None);

        let ops = MockBlockOps {
            info_out: "/dev/sdb1: UUID=\"9999-AAAA\" LABEL=\"USB\" TYPE=\"exfat\"\n".to_string(),
            mounts: Mutex::new(Vec::new()),
            reloads: AtomicUsize::new(0),
            ksmbd_on: false,
        };
        run_blockmount(
            &root,
            &BlockmountMode::Scan { dev: None },
            &ops,
            Duration::ZERO,
        )
        .unwrap();
        assert!(
            ops.mounts.lock().unwrap().is_empty(),
            "unknown bus must be skipped cleanly, never mounted at /mnt/-1"
        );
        assert!(!root.join("mnt/-1").exists());

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn eight_partition_burst_coalesces_to_single_share_matching_ksmbd_reload() {
        let root = temp_root("ksmbd-burst");
        fs::create_dir_all(root.join("tmp/sysinfo")).unwrap();
        fs::write(root.join("tmp/sysinfo/board_name"), "zte,g100s-17n3\n").unwrap();
        fs::create_dir_all(root.join("etc/config")).unwrap();
        fs::write(
            root.join("etc/config/ksmbd"),
            "config share\n\toption name 'usb'\n\toption path '/mnt/usb1-1'\n\toption enabled '1'\n",
        )
        .unwrap();

        let ops = Arc::new(MockBlockOps {
            info_out: String::new(),
            mounts: Mutex::new(Vec::new()),
            reloads: AtomicUsize::new(0),
            ksmbd_on: true,
        });

        // 1. Unmatched mountpoint must trigger 0 reloads
        run_blockmount(
            &root,
            &BlockmountMode::Event {
                kind: EventKind::Mount,
                action: "add".into(),
                devname: Some("sdb1".into()),
                mountpoint: Some("/mnt/usb2-1".into()),
            },
            ops.as_ref(),
            Duration::from_millis(30),
        )
        .unwrap();
        assert_eq!(ops.reloads.load(Ordering::SeqCst), 0);

        // 2. Virtual loop/zram block event must trigger 0 reloads
        run_blockmount(
            &root,
            &BlockmountMode::Event {
                kind: EventKind::Block,
                action: "add".into(),
                devname: Some("loop0".into()),
                mountpoint: None,
            },
            ops.as_ref(),
            Duration::from_millis(30),
        )
        .unwrap();
        assert_eq!(ops.reloads.load(Ordering::SeqCst), 0);

        // 3. 8-partition concurrent USB plug burst coalesces into 1 debounced reload
        let mut handles = Vec::new();
        for idx in 1..=8 {
            let r = root.clone();
            let o = Arc::clone(&ops);
            handles.push(thread::spawn(move || {
                run_blockmount(
                    &r,
                    &BlockmountMode::Event {
                        kind: EventKind::Block,
                        action: "add".into(),
                        devname: Some(format!("sda{idx}")),
                        mountpoint: None,
                    },
                    o.as_ref(),
                    Duration::from_millis(80),
                )
                .unwrap();
            }));
        }
        for h in handles {
            h.join().unwrap();
        }
        assert_eq!(
            ops.reloads.load(Ordering::SeqCst),
            1,
            "8 concurrent partition events must coalesce into 1 debounced ksmbd reload"
        );

        let _ = fs::remove_dir_all(&root);
    }
}
