// SPDX-License-Identifier: GPL-2.0-only
//! Sysroot-aware hardware, MTD/UBI geometry, memory, and filesystem helpers.

use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

/// Resolve an absolute Linux path (e.g. `"/etc/config/system"`) against `sysroot`.
pub fn resolve_sysroot(sysroot: &Path, abs_or_rel: &str) -> PathBuf {
    let trimmed = abs_or_rel.trim_start_matches('/');
    if sysroot == Path::new("/") {
        PathBuf::from(format!("/{trimmed}"))
    } else if trimmed.is_empty() {
        sysroot.to_path_buf()
    } else {
        sysroot.join(trimmed)
    }
}

pub fn now_unix_sec() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Query available bytes on the filesystem containing `path` via Linux `statvfs` (zero fork).
#[cfg(target_os = "linux")]
pub fn fs_avail_bytes(path: &Path) -> Option<u64> {
    use std::ffi::CString;
    use std::os::raw::{c_char, c_int, c_ulong};
    use std::os::unix::ffi::OsStrExt;

    #[allow(dead_code)]
    #[repr(C)]
    struct LinuxStatvfs {
        f_bsize: c_ulong,
        f_frsize: c_ulong,
        f_blocks: u64,
        f_bfree: u64,
        f_bavail: u64,
        f_files: u64,
        f_ffree: u64,
        f_favail: u64,
        f_fsid: c_ulong,
        f_flag: c_ulong,
        f_namemax: c_ulong,
        __reserved: [c_int; 10],
    }
    extern "C" {
        fn statvfs(path: *const c_char, buf: *mut LinuxStatvfs) -> c_int;
    }

    let cpath = CString::new(path.as_os_str().as_bytes()).ok()?;
    let mut sv: LinuxStatvfs = unsafe { std::mem::zeroed() };
    if unsafe { statvfs(cpath.as_ptr(), &mut sv) } != 0 || sv.f_blocks == 0 {
        return None;
    }
    let bsize = if sv.f_frsize != 0 {
        sv.f_frsize as u64
    } else {
        sv.f_bsize as u64
    };
    Some(sv.f_bavail.saturating_mul(bsize))
}

#[cfg(not(target_os = "linux"))]
pub fn fs_avail_bytes(_path: &Path) -> Option<u64> {
    None
}

/// Set file mtime/atime in seconds via `utimensat(AT_FDCWD, path, times, 0)`.
#[cfg(unix)]
pub fn set_file_mtime(path: &Path, mtime_sec: u64) {
    use std::ffi::CString;
    use std::os::raw::{c_char, c_int, c_long};
    use std::os::unix::ffi::OsStrExt;

    #[repr(C)]
    struct Timespec {
        tv_sec: c_long,
        tv_nsec: c_long,
    }

    #[cfg(target_os = "macos")]
    const AT_FDCWD: c_int = -2;
    #[cfg(not(target_os = "macos"))]
    const AT_FDCWD: c_int = -100;

    extern "C" {
        fn utimensat(
            dirfd: c_int,
            pathname: *const c_char,
            times: *const Timespec,
            flags: c_int,
        ) -> c_int;
    }

    if mtime_sec == 0 {
        return;
    }
    let Ok(cpath) = CString::new(path.as_os_str().as_bytes()) else {
        return;
    };
    let ts = Timespec {
        tv_sec: mtime_sec as c_long,
        tv_nsec: 0,
    };
    let times = [ts, Timespec { tv_sec: mtime_sec as c_long, tv_nsec: 0 }];
    unsafe {
        let _ = utimensat(AT_FDCWD, cpath.as_ptr(), times.as_ptr(), 0);
    }
}

#[cfg(not(unix))]
pub fn set_file_mtime(_path: &Path, _mtime_sec: u64) {}

/// Read `MemAvailable` (falling back to `MemFree + Buffers + Cached`) from `<sysroot>/proc/meminfo`.
pub fn read_mem_available_bytes(sysroot: &Path) -> Option<u64> {
    let text = fs::read_to_string(resolve_sysroot(sysroot, "/proc/meminfo")).ok()?;
    let mut avail_kib: Option<u64> = None;
    let mut free_kib: u64 = 0;
    let mut buffers_kib: u64 = 0;
    let mut cached_kib: u64 = 0;
    let mut any = false;

    for line in text.lines() {
        let Some((k, rest)) = line.split_once(':') else {
            continue;
        };
        let Some(v) = rest.split_whitespace().next().and_then(|s| s.parse::<u64>().ok()) else {
            continue;
        };
        match k.trim() {
            "MemAvailable" => {
                avail_kib = Some(v);
                any = true;
            }
            "MemFree" => {
                free_kib = v;
                any = true;
            }
            "Buffers" => {
                buffers_kib = v;
                any = true;
            }
            "Cached" => {
                cached_kib = v;
                any = true;
            }
            _ => {}
        }
    }
    if !any {
        return None;
    }
    let kib = avail_kib.unwrap_or_else(|| free_kib.saturating_add(buffers_kib).saturating_add(cached_kib));
    Some(kib.saturating_mul(1024))
}

/// Detect currently staged firmware bytes in `<sysroot>/tmp` when `staged_fw_bytes == 0`.
pub fn detect_staged_firmware_bytes(sysroot: &Path) -> u64 {
    let mut total = 0u64;
    for rel in [
        "/tmp/sysupgrade.img",
        "/tmp/zte-ota/firmware.bin",
        "/tmp/ferro-firmware.bin",
    ] {
        if let Ok(meta) = fs::metadata(resolve_sysroot(sysroot, rel)) {
            if meta.is_file() {
                total = total.saturating_add(meta.len());
            }
        }
    }
    total
}

/// Read available UBIFS data bytes from `<sysroot>/sys/class/ubi/ubi*` for packing budget.
///
/// Formula (aligned with `#1208` Sec 3D):
/// `avail_ubi_bytes = (avail_lebs + rootfs_lebs + data_lebs - needed_rootfs_lebs - 24) * leb`
/// where `needed_rootfs_lebs` defaults to current `rootfs_lebs` (giving `(avail_lebs + data_lebs - 24) * leb`).
pub fn read_ubi_data_budget_bytes(sysroot: &Path, reserved_lebs: u64) -> Option<u64> {
    let ubi_root = resolve_sysroot(sysroot, "/sys/class/ubi");
    let entries = fs::read_dir(&ubi_root).ok()?;
    for entry in entries.flatten() {
        let name = entry.file_name().to_string_lossy().into_owned();
        if !name.starts_with("ubi") || name.contains('_') {
            continue;
        }
        let dev_dir = entry.path();
        let leb = read_u64_file(&dev_dir.join("eraseblock_size"))?;
        let avail_lebs = read_u64_file(&dev_dir.join("avail_eraseblocks"))?;
        if leb == 0 {
            continue;
        }
        let mut rootfs_lebs = 0u64;
        let mut data_lebs = 0u64;
        if let Ok(all_entries) = fs::read_dir(&ubi_root) {
            let prefix = format!("{name}_");
            for vol in all_entries.flatten() {
                let vname = vol.file_name().to_string_lossy().into_owned();
                if !vname.starts_with(&prefix) {
                    continue;
                }
                let vdir = vol.path();
                let Ok(label) = fs::read_to_string(vdir.join("name")) else {
                    continue;
                };
                let ebs = read_u64_file(&vdir.join("reserved_ebs")).unwrap_or(0);
                match label.trim() {
                    "rootfs" => rootfs_lebs = ebs,
                    "rootfs_data" => data_lebs = ebs,
                    _ => {}
                }
            }
        }
        if rootfs_lebs == 0 && data_lebs == 0 && avail_lebs == 0 {
            continue;
        }
        let total_lebs = avail_lebs
            .saturating_add(rootfs_lebs)
            .saturating_add(data_lebs);
        let usable_lebs = total_lebs
            .saturating_sub(rootfs_lebs)
            .saturating_sub(reserved_lebs);
        return Some(usable_lebs.saturating_mul(leb));
    }
    None
}

fn read_u64_file(path: &Path) -> Option<u64> {
    fs::read_to_string(path).ok()?.trim().parse::<u64>().ok()
}

pub fn normalize_board(raw: &str) -> String {
    let trimmed = raw.trim().trim_matches('\0').trim();
    if trimmed.is_empty() {
        return String::new();
    }
    match trimmed.to_ascii_lowercase().as_str() {
        "zte,zxen-g100s-17n3" | "zte_zxen-g100s-17n3" | "zte_g100s-17n3" => {
            "zte,g100s-17n3".to_string()
        }
        "zte_g100p-17n3-256m" => "zte,g100p-17n3-256m".to_string(),
        "zte_g100p-17n6" | "zte,zxen-g100p-17n6" | "zte_zxen-g100p-17n6" => {
            "zte,g100p-17n6".to_string()
        }
        "zte_f7715tv3" => "zte,f7715tv3".to_string(),
        other => other.to_string(),
    }
}

pub fn detect_board(sysroot: &Path) -> String {
    if let Ok(raw) = fs::read(resolve_sysroot(sysroot, "/proc/device-tree/compatible")) {
        if let Some(first) = raw
            .split(|&b| b == 0)
            .filter_map(|s| std::str::from_utf8(s).ok())
            .map(str::trim)
            .find(|s| !s.is_empty())
        {
            return normalize_board(first);
        }
    }
    if let Ok(text) = fs::read_to_string(resolve_sysroot(sysroot, "/tmp/sysinfo/board_name")) {
        let trimmed = text.trim();
        if !trimmed.is_empty() {
            return normalize_board(trimmed);
        }
    }
    String::new()
}

#[derive(Debug, Clone)]
pub struct MtdPart {
    pub dev: String,
    pub size: u64,
    pub erasesize: u64,
    pub name: String,
}

fn parse_proc_mtd(text: &str) -> Vec<MtdPart> {
    let mut out = Vec::new();
    for line in text.lines() {
        let trimmed = line.trim();
        if !trimmed.starts_with("mtd") {
            continue;
        }
        let Some((dev, rest)) = trimmed.split_once(':') else {
            continue;
        };
        let mut fields = rest.split_whitespace();
        let (Some(size_hex), Some(erase_hex)) = (fields.next(), fields.next()) else {
            continue;
        };
        let (Ok(size), Ok(erasesize)) = (
            u64::from_str_radix(size_hex, 16),
            u64::from_str_radix(erase_hex, 16),
        ) else {
            continue;
        };
        let name = rest.split('"').nth(1).unwrap_or("").trim().to_string();
        out.push(MtdPart {
            dev: dev.trim().to_string(),
            size,
            erasesize,
            name,
        });
    }
    out
}

fn read_mtd_offset(sysroot: &Path, dev: &str) -> Option<u64> {
    let p = resolve_sysroot(sysroot, &format!("/sys/class/mtd/{dev}/offset"));
    let raw = fs::read_to_string(p).ok()?;
    let trimmed = raw.trim();
    if let Some(hex) = trimmed
        .strip_prefix("0x")
        .or_else(|| trimmed.strip_prefix("0X"))
    {
        u64::from_str_radix(hex, 16).ok()
    } else {
        trimmed.parse::<u64>().ok()
    }
}

/// Infer live hardware `compat_version` from `<sysroot>/proc/device-tree/compatible` + `/proc/mtd`
/// (+ `/sys/class/mtd/mtdX/offset` when available), harmonized with `zte-ota/src/board.rs` and
/// `zte-g100-image.sh`.
pub fn detect_hw_compat_version(sysroot: &Path) -> Option<String> {
    let board = detect_board(sysroot);
    if board.is_empty() {
        return None;
    }
    let mtd_text = fs::read_to_string(resolve_sysroot(sysroot, "/proc/mtd")).ok()?;
    let parts = parse_proc_mtd(&mtd_text);
    let k = parts.iter().find(|p| p.name == "kernel")?;
    let u = parts.iter().find(|p| p.name == "ubi")?;
    let rescue = parts.iter().find(|p| p.name == "rescue");

    if k.size != 0x0100_0000 {
        return None;
    }
    let valid_g100_peb =
        k.erasesize == u.erasesize && matches!(k.erasesize, 0x20000 | 0x40000 | 0x80000);
    let min_256m = if u.erasesize == 0x80000 {
        0x0d10_0000
    } else {
        0x0d50_0000
    };
    let min_512m = if u.erasesize == 0x80000 {
        0x1cc0_0000
    } else {
        0x1d00_0000
    };

    match board.as_str() {
        "zte,g100p-17n6" => {
            if rescue.is_none() && valid_g100_peb && u.size >= min_512m && u.size % u.erasesize == 0
            {
                Some("2.0".to_string())
            } else {
                None
            }
        }
        "zte,g100s-17n3" => {
            if let Some(r) = rescue {
                if valid_g100_peb && r.size == 0x0100_0000 && u.size == 0x1c00_0000 {
                    return Some("3.0".to_string());
                }
                return None;
            }
            let koff = read_mtd_offset(sysroot, &k.dev).unwrap_or_else(|| {
                parts
                    .iter()
                    .take_while(|p| p.name != "kernel")
                    .map(|p| p.size)
                    .sum()
            });
            let valid_span = if koff == 0x01c0_0000 {
                u.size >= min_512m
            } else {
                u.size >= min_256m
            };
            if valid_g100_peb && valid_span && u.size % u.erasesize == 0 {
                Some("2.0".to_string())
            } else {
                None
            }
        }
        "zte,g100p-17n3-256m" => {
            if rescue.is_none() && valid_g100_peb && u.size >= min_256m && u.size % u.erasesize == 0
            {
                Some("1.0".to_string())
            } else {
                None
            }
        }
        "zte,f7715tv3" => {
            if rescue.is_none() && u.size == 0x0d50_0000 {
                Some("1.0".to_string())
            } else {
                None
            }
        }
        _ => None,
    }
}

pub fn detect_ferro_version(sysroot: &Path) -> String {
    for rel in ["/etc/zwrt_version", "/rom/etc/zwrt_version"] {
        if let Ok(s) = fs::read_to_string(resolve_sysroot(sysroot, rel)) {
            let trimmed = s.trim();
            if !trimmed.is_empty() {
                return trimmed.to_string();
            }
        }
    }
    String::new()
}

pub fn detect_kernel_release(sysroot: &Path) -> String {
    if let Ok(s) = fs::read_to_string(resolve_sysroot(sysroot, "/proc/sys/kernel/osrelease")) {
        let trimmed = s.trim();
        if !trimmed.is_empty() {
            return trimmed.to_string();
        }
    }
    if let Ok(entries) = fs::read_dir(resolve_sysroot(sysroot, "/lib/modules")) {
        let mut names: Vec<String> = entries
            .flatten()
            .filter_map(|e| e.file_name().into_string().ok())
            .collect();
        names.sort();
        if let Some(first) = names.into_iter().next() {
            return first;
        }
    }
    String::new()
}

/// Extract 32-hex kernel vermagic from APK installed DB (`P:kernel` -> `V:` or `p:kernel=...`).
pub fn detect_kernel_vermagic(sysroot: &Path) -> String {
    for rel in ["/lib/apk/db/installed", "/rom/lib/apk/db/installed"] {
        let Ok(text) = fs::read_to_string(resolve_sysroot(sysroot, rel)) else {
            continue;
        };
        let mut in_kernel = false;
        for line in text.lines() {
            if line.is_empty() {
                in_kernel = false;
                continue;
            }
            if let Some(pkg) = line.strip_prefix("P:") {
                in_kernel = pkg.trim() == "kernel";
                continue;
            }
            if in_kernel {
                if let Some(ver) = line.strip_prefix("V:") {
                    // OpenWrt APK kernel version typically looks like 6.6.x~<32-hex>-r1
                    for part in ver.split(['~', '-', '_', '+']) {
                        if part.len() == 32 && part.bytes().all(|b| b.is_ascii_hexdigit()) {
                            return part.to_ascii_lowercase();
                        }
                    }
                }
            }
        }
    }
    String::new()
}

pub fn detect_boot_id(sysroot: &Path) -> String {
    if let Ok(s) = fs::read_to_string(resolve_sysroot(sysroot, "/proc/sys/kernel/random/boot_id")) {
        let trimmed = s.trim();
        if !trimmed.is_empty() {
            return trimmed.to_string();
        }
    }
    format!("boot-{}", now_unix_sec())
}

/// Read `compat_version` from `<sysroot>/etc/config/system` (fallback to live hardware detection).
pub fn detect_compat_version_for_manifest(sysroot: &Path) -> String {
    if let Ok(pkg) = ferro_common::uci::UciPackage::load(sysroot, "system") {
        if let Some(v) = pkg.get("@system[0]", "compat_version") {
            let trimmed = v.trim();
            if !trimmed.is_empty() {
                return trimmed.to_string();
            }
        }
    }
    detect_hw_compat_version(sysroot).unwrap_or_default()
}

/// Parse ROM package names (`P:`) and virtual provides (`p:`) from `<sysroot>/rom/lib/apk/db/installed`.
pub fn parse_apk_db_names_and_provides(path: &Path) -> (BTreeSet<String>, BTreeSet<String>) {
    let mut names = BTreeSet::new();
    let mut provides = BTreeSet::new();
    let Ok(text) = fs::read_to_string(path) else {
        return (names, provides);
    };
    for line in text.lines() {
        if let Some(p) = line.strip_prefix("P:") {
            let trimmed = p.trim();
            if !trimmed.is_empty() {
                names.insert(trimmed.to_string());
            }
        } else if let Some(prov) = line.strip_prefix("p:") {
            for tok in prov.split_whitespace() {
                let clean = tok
                    .split(['<', '>', '=', '~', '@'])
                    .next()
                    .unwrap_or("")
                    .trim();
                if !clean.is_empty() {
                    provides.insert(clean.to_string());
                }
            }
        }
    }
    (names, provides)
}

/// Determine if an OpenWrt `/etc/init.d/<name>` script is enabled without spawning `/bin/sh`.
/// Matches `/etc/rc.common:enabled()` semantics:
/// - If `START=` is defined, `/etc/rc.d/S<START><name>` must exist.
/// - If `STOP=` is defined, `/etc/rc.d/K<STOP><name>` must exist.
/// - If neither `START` nor `STOP` is defined, returns `false` (matching `rc.common`).
pub fn is_init_service_enabled(sysroot: &Path, service_name: &str) -> bool {
    let init_path = resolve_sysroot(sysroot, &format!("/etc/init.d/{service_name}"));
    let Ok(text) = fs::read_to_string(&init_path) else {
        return false;
    };
    let (start_val, stop_val) = parse_init_start_stop(&text);
    let clean_name = strip_sk_prefix(service_name);

    if start_val.is_none() && stop_val.is_none() {
        return false;
    }

    let rc_dir = resolve_sysroot(sysroot, "/etc/rc.d");
    if let Some(ref s) = start_val {
        let link = rc_dir.join(format!("S{s}{clean_name}"));
        if fs::symlink_metadata(&link).is_err() {
            return false;
        }
    }
    if let Some(ref k) = stop_val {
        let link = rc_dir.join(format!("K{k}{clean_name}"));
        if fs::symlink_metadata(&link).is_err() {
            return false;
        }
    }
    true
}

fn strip_sk_prefix(name: &str) -> &str {
    let b = name.as_bytes();
    if b.len() >= 3
        && (b[0] == b'S' || b[0] == b'K')
        && b[1].is_ascii_digit()
        && b[2].is_ascii_digit()
    {
        &name[3..]
    } else {
        name
    }
}

fn parse_init_start_stop(script: &str) -> (Option<String>, Option<String>) {
    let mut start = None;
    let mut stop = None;
    for raw in script.lines() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if let Some(rest) = line.strip_prefix("START=") {
            let val = extract_shell_scalar(rest);
            if !val.is_empty() {
                start = Some(val);
            }
        } else if let Some(rest) = line.strip_prefix("STOP=") {
            let val = extract_shell_scalar(rest);
            if !val.is_empty() {
                stop = Some(val);
            }
        }
    }
    (start, stop)
}

fn extract_shell_scalar(raw: &str) -> String {
    let before_comment = raw.split('#').next().unwrap_or("").trim();
    let token = before_comment.split_whitespace().next().unwrap_or("");
    token.trim_matches(|c| c == '\'' || c == '"').to_string()
}

/// Compare two files byte-for-byte in streaming 32 KiB chunks.
pub fn files_identical(a: &Path, b: &Path) -> bool {
    use std::io::Read;
    let (Ok(mut fa), Ok(mut fb)) = (fs::File::open(a), fs::File::open(b)) else {
        return false;
    };
    let (Ok(ma), Ok(mb)) = (fa.metadata(), fb.metadata()) else {
        return false;
    };
    if !ma.is_file() || !mb.is_file() || ma.len() != mb.len() {
        return false;
    }
    let mut ba = vec![0u8; 32 * 1024];
    let mut bb = vec![0u8; 32 * 1024];
    loop {
        let Ok(na) = fa.read(&mut ba) else {
            return false;
        };
        if na == 0 {
            return true;
        }
        if fb.read_exact(&mut bb[..na]).is_err() {
            return false;
        }
        if ba[..na] != bb[..na] {
            return false;
        }
    }
}
