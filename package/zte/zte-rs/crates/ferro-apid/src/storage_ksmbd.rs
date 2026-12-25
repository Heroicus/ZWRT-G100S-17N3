// SPDX-License-Identifier: GPL-2.0-only
//! USB storage mount management & `ksmbd` SMB share backend
//! (`GET/POST /api/services/storage`).
//!
//! Security & architecture invariants:
//! - Strictly validates block devices (`/dev/sd*`, `/dev/nvme*`, `/dev/mmcblk*`) and mount
//!   paths (`/mnt/*` without `..` traversal) before calling `mount`/`umount`.
//! - Filters out internal flash (`mtdblock*`, `ubiblock*`, `zram*`, `loop*`) from disk listings.
//! - Rejects dangerous SMB share roots (`/etc`, `/proc`, `/sys`, `/dev`, `/rom`, `/root`).
//! - Strips `LD_PRELOAD` before spawning any OpenWrt init/CLI command.
//! - Full `sysroot` isolation for deterministic offline unit testing.

use std::collections::{BTreeMap, BTreeSet, HashMap};
#[cfg(target_os = "linux")]
use std::ffi::CString;
use std::fs::{self, OpenOptions};
use std::io::Write;
#[cfg(target_os = "linux")]
use std::net::ToSocketAddrs;
#[cfg(target_os = "linux")]
use std::os::raw::{c_char, c_int, c_ulong, c_void};
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::Mutex;
use std::time::UNIX_EPOCH;

use zte_sys::json::JsonWriter;
use zte_sys::libc_ffi::monotonic_ms;

use crate::crypto::random_hex_token;
use crate::http::{
    extract_json_bool, extract_json_string, extract_json_u64, HttpRequest, HttpResponse,
    MAX_FILETRANSFER_BYTES,
};
use crate::infra::sys::{has_control_chars as has_any_control_char, write_atomic_mode};
use crate::infra::tx::{apply_sync_bundle, TxBundle, TxFileChange};
use crate::infra::uci::{is_uci_truthy, UciDoc, UciDocSection as UciSection};
use crate::live_hw::fs_avail_bytes;
use crate::receipt::{
    EvidenceLevel, ExecutionStage, Freshness, HealthStatus, HwProgrammed, Receipt5D, SupportLevel,
};
use crate::snapshot::{resolve_in_sysroot, BoardCapabilities};

const DEFAULT_UPLOAD_DIR: &str = "/tmp/upload";
const MIN_UPLOAD_TMPFS_HEADROOM_BYTES: u64 = 16 * 1024 * 1024;

static STORAGE_LOCK: Mutex<()> = Mutex::new(());
static FILETRANSFER_LOCK: Mutex<()> = Mutex::new(());

fn ensure_globals_mut(doc: &mut UciDoc) -> &mut UciSection {
    if let Some(idx) = doc.sections.iter().position(|s| s.stype == "globals") {
        return &mut doc.sections[idx];
    }
    doc.sections.insert(0, UciSection::new_unnamed("globals"));
    &mut doc.sections[0]
}

// Narrower than infra::sys::has_control_chars (only NUL/CR/LF); kept to preserve behavior.
fn has_control_chars(s: &str) -> bool {
    s.bytes().any(|b| matches!(b, 0 | b'\r' | b'\n'))
}

const KSMBD_PWDDB_PATH: &str = "/etc/ksmbd/ksmbdpwd.db";
const MAX_SMB_USERS_PER_SHARE: usize = 16;

/// Strict SMB username validation (`^[A-Za-z0-9_.-]{1,32}$`, rejecting leading `-`, `.`, `..`,
/// whitespace, colons, control chars, and shell metacharacters).
pub fn is_valid_smb_username(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 32
        && !s.starts_with('-')
        && s != "."
        && s != ".."
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-'))
}

/// Parse and strictly validate a comma-separated SMB `users` ACL string.
pub fn parse_smb_users(raw: &str) -> Result<Vec<String>, &'static str> {
    if raw.len() > 128 || has_any_control_char(raw) {
        return Err("SMB users list must be <=128 bytes without control characters");
    }
    if raw.trim().is_empty() {
        return Ok(Vec::new());
    }
    let mut out = Vec::new();
    let mut seen = BTreeSet::new();
    for tok in raw.split(',') {
        let u = tok.trim();
        if u.is_empty() {
            continue;
        }
        if !is_valid_smb_username(u) {
            return Err("SMB username must match ^[A-Za-z0-9_.-]{1,32}$ without leading '-'");
        }
        if seen.insert(u.to_string()) {
            out.push(u.to_string());
            if out.len() > MAX_SMB_USERS_PER_SHARE {
                return Err("too many SMB users on a single share (max 16)");
            }
        }
    }
    Ok(out)
}

/// Strictly validate an SMB password: empty means "keep existing password unchanged";
/// non-empty must be 1..=128 UTF-8 bytes (`ksmbd-tools` `MAX_NT_PWD_LEN - 1`) without
/// any ASCII control characters (NUL, CR, LF, TAB, ESC, DEL, etc.).
pub fn validate_smb_password(password: &str) -> Result<(), &'static str> {
    if password.is_empty() {
        return Ok(());
    }
    if password.len() > 128 {
        return Err("SMB password must be 1-128 bytes");
    }
    if has_any_control_char(password) {
        return Err("SMB password must not contain control characters");
    }
    Ok(())
}

/// Pure-Rust RFC 1320 MD4 digest (matches `ksmbd-tools` `adduser/md4_hash.c`).
fn md4_digest(data: &[u8]) -> [u8; 16] {
    #[inline]
    fn f(x: u32, y: u32, z: u32) -> u32 {
        (x & y) | ((!x) & z)
    }
    #[inline]
    fn g(x: u32, y: u32, z: u32) -> u32 {
        (x & y) | (x & z) | (y & z)
    }
    #[inline]
    fn h(x: u32, y: u32, z: u32) -> u32 {
        x ^ y ^ z
    }

    let bit_len = (data.len() as u64).wrapping_mul(8);
    let mut msg = Vec::with_capacity(data.len() + 72);
    msg.extend_from_slice(data);
    msg.push(0x80);
    while (msg.len() % 64) != 56 {
        msg.push(0);
    }
    msg.extend_from_slice(&bit_len.to_le_bytes());

    let mut state: [u32; 4] = [0x6745_2301, 0xefcd_ab89, 0x98ba_dcfe, 0x1032_5476];
    let mut w = [0u32; 16];

    for chunk in msg.chunks_exact(64) {
        for (i, slot) in w.iter_mut().enumerate() {
            let o = i * 4;
            *slot = u32::from_le_bytes([chunk[o], chunk[o + 1], chunk[o + 2], chunk[o + 3]]);
        }
        let [mut a, mut b, mut c, mut d] = state;

        // Round 1
        for i in (0..16).step_by(4) {
            a = a.wrapping_add(f(b, c, d)).wrapping_add(w[i]).rotate_left(3);
            d = d.wrapping_add(f(a, b, c)).wrapping_add(w[i + 1]).rotate_left(7);
            c = c.wrapping_add(f(d, a, b)).wrapping_add(w[i + 2]).rotate_left(11);
            b = b.wrapping_add(f(c, d, a)).wrapping_add(w[i + 3]).rotate_left(19);
        }
        // Round 2
        for i in 0..4 {
            a = a.wrapping_add(g(b, c, d)).wrapping_add(w[i]).wrapping_add(0x5a82_7999).rotate_left(3);
            d = d.wrapping_add(g(a, b, c)).wrapping_add(w[i + 4]).wrapping_add(0x5a82_7999).rotate_left(5);
            c = c.wrapping_add(g(d, a, b)).wrapping_add(w[i + 8]).wrapping_add(0x5a82_7999).rotate_left(9);
            b = b.wrapping_add(g(c, d, a)).wrapping_add(w[i + 12]).wrapping_add(0x5a82_7999).rotate_left(13);
        }
        // Round 3
        for &i in &[0usize, 2, 1, 3] {
            a = a.wrapping_add(h(b, c, d)).wrapping_add(w[i]).wrapping_add(0x6ed9_eba1).rotate_left(3);
            d = d.wrapping_add(h(a, b, c)).wrapping_add(w[i + 8]).wrapping_add(0x6ed9_eba1).rotate_left(9);
            c = c.wrapping_add(h(d, a, b)).wrapping_add(w[i + 4]).wrapping_add(0x6ed9_eba1).rotate_left(11);
            b = b.wrapping_add(h(c, d, a)).wrapping_add(w[i + 12]).wrapping_add(0x6ed9_eba1).rotate_left(15);
        }

        state[0] = state[0].wrapping_add(a);
        state[1] = state[1].wrapping_add(b);
        state[2] = state[2].wrapping_add(c);
        state[3] = state[3].wrapping_add(d);
    }

    let mut out = [0u8; 16];
    for (i, word) in state.iter().enumerate() {
        out[i * 4..i * 4 + 4].copy_from_slice(&word.to_le_bytes());
    }
    msg.fill(0);
    w.fill(0);
    state.fill(0);
    out
}

/// Standard RFC 4648 Base64 encoder (matches GLib `g_base64_encode` used by `ksmbd-tools`).
fn base64_encode_std(bytes: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for chunk in bytes.chunks(3) {
        let b0 = chunk[0];
        let b1 = if chunk.len() > 1 { chunk[1] } else { 0 };
        let b2 = if chunk.len() > 2 { chunk[2] } else { 0 };
        out.push(TABLE[(b0 >> 2) as usize] as char);
        out.push(TABLE[(((b0 & 0x03) << 4) | (b1 >> 4)) as usize] as char);
        if chunk.len() > 1 {
            out.push(TABLE[(((b1 & 0x0f) << 2) | (b2 >> 6)) as usize] as char);
        } else {
            out.push('=');
        }
        if chunk.len() > 2 {
            out.push(TABLE[(b2 & 0x3f) as usize] as char);
        } else {
            out.push('=');
        }
    }
    out
}

/// Compute `base64(MD4(UTF-16LE(password)))` exactly as `ksmbd.adduser` writes to
/// `/etc/ksmbd/ksmbdpwd.db`, zeroizing sensitive intermediates without exposing plaintext
/// passwords in process argv or triggering `ksmbd-tools` non-TTY `termios` stdin UB.
pub fn ksmbd_nt_hash_b64(password: &str) -> String {
    let mut utf16le = Vec::with_capacity(password.len() * 2);
    for unit in password.encode_utf16() {
        utf16le.extend_from_slice(&unit.to_le_bytes());
    }
    let mut digest = md4_digest(&utf16le);
    utf16le.fill(0);
    let encoded = base64_encode_std(&digest);
    digest.fill(0);
    encoded
}

fn parse_ksmbd_pwddb(raw: &str) -> BTreeMap<String, String> {
    let mut map = BTreeMap::new();
    for line in raw.lines() {
        let t = line.trim();
        if t.is_empty() || t.starts_with('#') {
            continue;
        }
        let Some((user, hash)) = t.split_once(':') else {
            continue;
        };
        let u = user.trim();
        let h = hash.trim();
        if u.is_empty()
            || u.contains(':')
            || has_any_control_char(u)
            || h.is_empty()
            || !h
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'='))
        {
            continue;
        }
        map.insert(u.to_string(), h.to_string());
    }
    map
}

fn render_ksmbd_pwddb(entries: &BTreeMap<String, String>) -> String {
    let mut out = String::with_capacity(entries.len() * 40);
    for (u, h) in entries {
        out.push_str(u);
        out.push(':');
        out.push_str(h);
        out.push('\n');
    }
    out
}

fn ksmbd_should_restart(doc: &UciDoc, sysroot: Option<&Path>) -> bool {
    doc.first_by_type("globals")
        .and_then(|s| s.get_option("enabled"))
        .map(|v| is_uci_truthy(Some(v)))
        .unwrap_or_else(|| {
            scan_ksmbd_pid(&resolve_in_sysroot(sysroot, "/proc")).is_some()
                || is_ksmbd_rc_enabled(sysroot)
        })
}

fn extract_bool_flexible(json: &str, key: &str) -> Option<bool> {
    if let Some(b) = extract_json_bool(json, key) {
        return Some(b);
    }
    if let Some(s) = extract_json_string(json, key) {
        return match s.trim().to_ascii_lowercase().as_str() {
            "1" | "true" | "yes" | "on" => Some(true),
            "0" | "false" | "no" | "off" => Some(false),
            _ => None,
        };
    }
    extract_json_u64(json, key).map(|n| n != 0)
}

fn is_valid_block_device(dev: &str) -> bool {
    let Some(name) = dev.strip_prefix("/dev/") else {
        return false;
    };
    let ok_prefix = name.starts_with("sd") || name.starts_with("nvme") || name.starts_with("mmcblk");
    ok_prefix
        && name.len() <= 24
        && name
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'p')
}

fn is_safe_mountpoint(mp: &str) -> bool {
    if !mp.starts_with("/mnt/") || mp.len() <= 5 || mp.len() > 128 || has_control_chars(mp) {
        return false;
    }
    for comp in mp.split('/') {
        if comp == ".." || comp == "." {
            return false;
        }
    }
    !mp.bytes().any(|b| matches!(b, b';' | b'|' | b'&' | b'$' | b'`' | b'"' | b'\''))
}

fn is_forbidden_share_path(norm: &str) -> bool {
    matches!(
        norm,
        "" | "/etc"
            | "/overlay"
            | "/root"
            | "/proc"
            | "/sys"
            | "/dev"
            | "/rom"
            | "/bin"
            | "/sbin"
            | "/usr"
            | "/var"
    ) || [
        "/etc/",
        "/overlay/",
        "/root/",
        "/proc/",
        "/sys/",
        "/dev/",
        "/rom/",
        "/bin/",
        "/sbin/",
        "/usr/",
        "/var/",
    ]
    .iter()
    .any(|p| norm.starts_with(p))
}

fn is_allowed_share_root(norm: &str) -> bool {
    norm == "/mnt"
        || norm.starts_with("/mnt/")
        || norm == "/media"
        || norm.starts_with("/media/")
        || norm == "/tmp/mounts"
        || norm.starts_with("/tmp/mounts/")
}

fn normalize_abs_share_path(path: &str) -> Option<String> {
    if !path.starts_with('/') || path.len() > 256 || has_control_chars(path) {
        return None;
    }
    let mut parts: Vec<&str> = Vec::new();
    for comp in path.split('/') {
        if comp.is_empty() || comp == "." {
            continue;
        }
        if comp == ".." {
            return None;
        }
        parts.push(comp);
    }
    if parts.is_empty() {
        return Some("/".to_string());
    }
    Some(format!("/{}", parts.join("/")))
}

fn is_safe_share_path_in_sysroot(path: &str, sysroot: Option<&Path>) -> bool {
    let Some(norm) = normalize_abs_share_path(path) else {
        return false;
    };
    if is_forbidden_share_path(&norm) || !is_allowed_share_root(&norm) {
        return false;
    }
    let canon_root = sysroot.and_then(|r| fs::canonicalize(r).ok());
    let mut cur = PathBuf::from(&norm);
    loop {
        let candidate = resolve_in_sysroot(sysroot, &cur.to_string_lossy());
        if let Ok(canon) = fs::canonicalize(&candidate) {
            let virt = if let Some(ref root) = canon_root {
                let Ok(rel) = canon.strip_prefix(root) else {
                    // Symlink escaped outside sysroot entirely.
                    return false;
                };
                if rel.as_os_str().is_empty() {
                    "/".to_string()
                } else {
                    format!("/{}", rel.to_string_lossy())
                }
            } else {
                canon.to_string_lossy().into_owned()
            };
            let Some(vnorm) = normalize_abs_share_path(&virt) else {
                return false;
            };
            return !is_forbidden_share_path(&vnorm) && is_allowed_share_root(&vnorm);
        }
        if !cur.pop() || cur.as_os_str() == "/" {
            break;
        }
    }
    true
}

#[cfg(test)]
fn is_safe_share_path(path: &str) -> bool {
    is_safe_share_path_in_sysroot(path, None)
}

fn is_removable_block_name(name: &str) -> bool {
    name.starts_with("sd") || name.starts_with("nvme") || name.starts_with("mmcblk")
}

/// Normalize and strictly validate a SMART target disk (`/dev/sd[a-z]` or `/dev/nvme[0-9]+n[0-9]+`,
/// also accepting an external partition on those buses and normalizing to its parent disk).
pub fn normalize_smart_disk_device(dev: &str) -> Option<String> {
    let name = dev.trim().strip_prefix("/dev/")?;
    if name.starts_with("sd") && name.len() >= 3 && name.len() <= 6 {
        let bytes = name.as_bytes();
        if bytes[2].is_ascii_lowercase() && bytes[3..].iter().all(|b| b.is_ascii_digit()) {
            return Some(format!("/dev/{}", &name[..3]));
        }
        return None;
    }
    if let Some(after_nvme) = name.strip_prefix("nvme") {
        let (ctrl, rest) = after_nvme.split_once('n')?;
        if ctrl.is_empty() || !ctrl.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        let (ns, part) = match rest.split_once('p') {
            Some((n, p)) => (n, Some(p)),
            None => (rest, None),
        };
        if ns.is_empty() || !ns.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        if let Some(p) = part {
            if p.is_empty() || !p.bytes().all(|b| b.is_ascii_digit()) {
                return None;
            }
        }
        return Some(format!("/dev/nvme{ctrl}n{ns}"));
    }
    None
}

/// Strictly whitelist ONLY external USB/NVMe partitions for formatting:
/// `/dev/sd[a-z][0-9]+` or `/dev/nvme[0-9]+n[0-9]+p[0-9]+`.
/// Rejects whole disks, MTD, UBI, zRAM, eMMC/mmcblk0, and loop devices.
pub fn is_safe_format_partition(dev: &str) -> bool {
    let Some(name) = dev.trim().strip_prefix("/dev/") else {
        return false;
    };
    if name.starts_with("sd") && name.len() >= 4 && name.len() <= 6 {
        let b = name.as_bytes();
        return b[2].is_ascii_lowercase() && b[3..].iter().all(|c| c.is_ascii_digit());
    }
    if let Some(after_nvme) = name.strip_prefix("nvme") {
        let Some((ctrl, rest)) = after_nvme.split_once('n') else {
            return false;
        };
        let Some((ns, part)) = rest.split_once('p') else {
            return false;
        };
        return !ctrl.is_empty()
            && ctrl.bytes().all(|b| b.is_ascii_digit())
            && !ns.is_empty()
            && ns.bytes().all(|b| b.is_ascii_digit())
            && !part.is_empty()
            && part.bytes().all(|b| b.is_ascii_digit());
    }
    false
}

/// Single-segment upload filename guard for `/tmp/upload` (forbids `/`, `\`, `..`, dotfiles, control chars).
pub fn is_safe_upload_filename(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 128
        && !name.starts_with('.')
        && !name.contains("..")
        && !has_control_chars(name)
        && !name.bytes().any(|b| matches!(b, b'/' | b'\\' | b'"'))
}

fn is_valid_cifs_server(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 128
        && !has_control_chars(s)
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b':' | b'_'))
}

fn is_valid_cifs_share(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 96
        && !has_control_chars(s)
        && !s.contains("..")
        && !s
            .bytes()
            .any(|b| matches!(b, b'/' | b'\\' | b',' | b';' | b'|' | b'&' | b'$' | b'`' | b'"' | b'\''))
}

fn is_valid_cifs_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 48
        && id.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
}

fn find_system_bin(name: &str) -> Option<PathBuf> {
    for dir in ["/usr/sbin", "/sbin", "/usr/bin", "/bin"] {
        let p = Path::new(dir).join(name);
        if p.exists() {
            return Some(p);
        }
    }
    None
}

fn cifs_registered_in_proc(sysroot: Option<&Path>) -> bool {
    if let Ok(fs_list) = fs::read_to_string(resolve_in_sysroot(sysroot, "/proc/filesystems")) {
        return fs_list
            .lines()
            .any(|l| l.split_ascii_whitespace().any(|tok| tok == "cifs"));
    }
    false
}

fn detect_cifs_supported(sysroot: Option<&Path>) -> bool {
    if cifs_registered_in_proc(sysroot) {
        return true;
    }
    let mods_root = resolve_in_sysroot(sysroot, "/lib/modules");
    if let Ok(rd) = fs::read_dir(&mods_root) {
        for ent in rd.flatten() {
            let p = ent.path();
            if ["cifs.ko", "cifs.ko.gz", "cifs.ko.xz", "cifs.ko.zst"]
                .iter()
                .any(|name| p.join(name).exists())
            {
                return true;
            }
        }
    }
    false
}

fn ensure_cifs_module_loaded() -> Result<(), String> {
    if cifs_registered_in_proc(None) || Path::new("/sys/module/cifs").is_dir() {
        return Ok(());
    }
    let modprobe = find_system_bin("modprobe").unwrap_or_else(|| PathBuf::from("modprobe"));
    run_clean_status(&modprobe.to_string_lossy(), &["cifs"])
        .map_err(|e| format!("failed loading cifs kernel module: {e}"))
}

#[cfg(target_os = "linux")]
fn mount_cifs_kernel_linux(
    server: &str,
    share: &str,
    mountpoint: &str,
    username: &str,
    password: &str,
    smbver: &str,
    iocharset: &str,
    read_only: bool,
) -> Result<(), String> {
    const MS_RDONLY: c_ulong = 1;
    extern "C" {
        fn mount(
            source: *const c_char,
            target: *const c_char,
            filesystemtype: *const c_char,
            mountflags: c_ulong,
            data: *const c_void,
        ) -> c_int;
    }

    let addr_probe = if server.contains(':') {
        format!("[{server}]:445")
    } else {
        format!("{server}:445")
    };
    let resolved_ip = addr_probe
        .to_socket_addrs()
        .ok()
        .and_then(|mut it| it.next())
        .map(|sa| sa.ip().to_string())
        .unwrap_or_else(|| server.to_string());

    let mut data_str = format!("ip={resolved_ip},vers={smbver},iocharset={iocharset}");
    if username.is_empty() {
        data_str.push_str(",guest");
    } else {
        data_str.push_str(",username=");
        data_str.push_str(&username.replace(',', ",,"));
        if !password.is_empty() {
            data_str.push_str(",password=");
            data_str.push_str(&password.replace(',', ",,"));
        }
    }

    let c_src = CString::new(format!("//{server}/{share}"))
        .map_err(|_| "invalid CIFS UNC source".to_string())?;
    let c_tgt = CString::new(mountpoint).map_err(|_| "invalid mountpoint".to_string())?;
    let c_fs = CString::new("cifs").unwrap();
    let mut data_bytes = data_str.into_bytes();
    data_bytes.push(0);

    let flags: c_ulong = if read_only { MS_RDONLY } else { 0 };
    let rc = unsafe {
        mount(
            c_src.as_ptr(),
            c_tgt.as_ptr(),
            c_fs.as_ptr(),
            flags,
            data_bytes.as_ptr() as *const c_void,
        )
    };
    data_bytes.fill(0);

    if rc == 0 {
        Ok(())
    } else {
        Err(format!(
            "kernel cifs mount failed: {}",
            std::io::Error::last_os_error()
        ))
    }
}

#[cfg(not(target_os = "linux"))]
#[allow(clippy::too_many_arguments)]
fn mount_cifs_kernel_linux(
    _server: &str,
    _share: &str,
    _mountpoint: &str,
    _username: &str,
    _password: &str,
    _smbver: &str,
    _iocharset: &str,
    _read_only: bool,
) -> Result<(), String> {
    Err("kernel CIFS mount is only supported on Linux".to_string())
}

/// Mount a remote SMB/CIFS share WITHOUT ever passing plaintext passwords in CLI argv:
/// - If `mount.cifs` is present, passes credentials via a `0600` temp credentials file that is
///   zeroized and deleted immediately after the mount completes.
/// - Otherwise invokes Linux `mount(2)` directly in-process (zero argv exposure).
#[allow(clippy::too_many_arguments)]
fn mount_cifs_live(
    server: &str,
    share: &str,
    mountpoint: &str,
    username: &str,
    password: &str,
    smbver: &str,
    iocharset: &str,
    read_only: bool,
) -> Result<(), String> {
    ensure_cifs_module_loaded()?;

    fs::create_dir_all(mountpoint)
        .map_err(|e| format!("failed creating mountpoint {mountpoint}: {e}"))?;

    if let Some(mcifs) = find_system_bin("mount.cifs") {
        let cred_path = PathBuf::from(format!(
            "/tmp/.ferro_cifs_{}_{}.cred",
            std::process::id(),
            &random_hex_token()[..8]
        ));
        let mut opts = format!(
            "vers={smbver},iocharset={iocharset},{}",
            if read_only { "ro" } else { "rw" }
        );
        let mut wrote_cred = false;
        if username.is_empty() {
            opts.push_str(",guest");
        } else {
            let mut cred_buf = format!("username={username}\npassword={password}\n").into_bytes();
            let mut f = OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(&cred_path)
                .map_err(|e| {
                    cred_buf.fill(0);
                    format!("failed creating CIFS credentials file: {e}")
                })?;
            let _ = f.set_permissions(fs::Permissions::from_mode(0o600));
            let wres = f.write_all(&cred_buf).and_then(|()| f.sync_all());
            cred_buf.fill(0);
            drop(f);
            if let Err(e) = wres {
                let _ = fs::remove_file(&cred_path);
                return Err(format!("failed writing CIFS credentials file: {e}"));
            }
            wrote_cred = true;
            opts.push_str(",credentials=");
            opts.push_str(&cred_path.to_string_lossy());
        }

        let unc = format!("//{server}/{share}");
        let res = run_clean_status(
            &mcifs.to_string_lossy(),
            &[&unc, mountpoint, "-o", &opts],
        );
        if wrote_cred {
            if let Ok(mut f) = OpenOptions::new().write(true).open(&cred_path) {
                let _ = f.write_all(&[0u8; 256]);
            }
            let _ = fs::remove_file(&cred_path);
        }
        return res;
    }

    mount_cifs_kernel_linux(
        server, share, mountpoint, username, password, smbver, iocharset, read_only,
    )
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SmartSummary {
    pub health: String,
    pub temperature_c: Option<i64>,
    pub power_on_hours: Option<u64>,
}

/// Parse `smartctl -H -A <device>` output for health, temperature (°C), and power-on hours.
pub fn parse_smartctl_output(text: &str) -> SmartSummary {
    let mut out = SmartSummary {
        health: "unknown".to_string(),
        temperature_c: None,
        power_on_hours: None,
    };
    for raw in text.lines() {
        let line = raw.trim();
        let lower = line.to_ascii_lowercase();
        if lower.contains("overall-health self-assessment test result:")
            || lower.starts_with("smart health status:")
        {
            if lower.contains("passed") || lower.contains("ok") {
                out.health = "passed".to_string();
            } else if lower.contains("failed") {
                out.health = "failed".to_string();
            }
        }
        if out.temperature_c.is_none() {
            if lower.starts_with("temperature:") {
                if let Some(num) = line
                    .split_ascii_whitespace()
                    .nth(1)
                    .and_then(|s| s.parse::<i64>().ok())
                {
                    out.temperature_c = Some(num);
                }
            } else if line.contains("Temperature_Celsius")
                || line.contains("Airflow_Temperature_Cel")
            {
                let cols: Vec<&str> = line.split_ascii_whitespace().collect();
                if cols.len() >= 10 {
                    if let Ok(t) = cols[9].parse::<i64>() {
                        out.temperature_c = Some(t);
                    }
                }
            }
        }
        if out.power_on_hours.is_none() {
            if lower.starts_with("power on hours:") {
                if let Some(num) = line
                    .split(':')
                    .nth(1)
                    .map(|s| s.trim().replace(',', ""))
                    .and_then(|s| s.parse::<u64>().ok())
                {
                    out.power_on_hours = Some(num);
                }
            } else if line.contains("Power_On_Hours") {
                let cols: Vec<&str> = line.split_ascii_whitespace().collect();
                if cols.len() >= 10 {
                    let raw_tok = cols[9].split(|c: char| !c.is_ascii_digit()).next().unwrap_or("");
                    if let Ok(h) = raw_tok.parse::<u64>() {
                        out.power_on_hours = Some(h);
                    }
                }
            }
        }
    }
    out
}

fn run_capture_both_clean(bin: &str, args: &[&str]) -> Result<(i32, String), String> {
    let out = Command::new(bin)
        .args(args)
        .env_remove("LD_PRELOAD")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .map_err(|e| format!("failed executing {bin}: {e}"))?;
    let code = out.status.code().unwrap_or(1);
    let mut combined = String::from_utf8_lossy(&out.stdout).into_owned();
    let stderr = String::from_utf8_lossy(&out.stderr);
    if !stderr.trim().is_empty() {
        if !combined.is_empty() && !combined.ends_with('\n') {
            combined.push('\n');
        }
        combined.push_str(stderr.trim_end());
    }
    Ok((code, combined))
}

#[derive(Clone, Debug, Default)]
struct MountEntry {
    device: String,
    mountpoint: String,
    fstype: String,
    options: String,
}

#[derive(Clone, Debug, Default)]
struct DiskEntry {
    name: String,
    device: String,
    size_bytes: u64,
    fstype: String,
    label: String,
    model: String,
    mountpoint: String,
    mounted: bool,
    disk_type: String,
}

fn parse_proc_mounts(text: &str) -> Vec<MountEntry> {
    let mut out = Vec::new();
    for line in text.lines() {
        let parts: Vec<&str> = line.split_ascii_whitespace().collect();
        if parts.len() < 4 {
            continue;
        }
        let dev = parts[0];
        let mp = parts[1];
        let keep = dev.starts_with("/dev/sd")
            || dev.starts_with("/dev/nvme")
            || dev.starts_with("/dev/mmcblk")
            || parts[2] == "cifs"
            || mp.starts_with("/mnt/")
            || mp == "/overlay";
        if keep {
            out.push(MountEntry {
                device: dev.to_string(),
                mountpoint: mp.to_string(),
                fstype: parts[2].to_string(),
                options: parts[3].to_string(),
            });
        }
    }
    out
}

fn parse_lsblk_pairs(text: &str) -> Vec<DiskEntry> {
    let mut out = Vec::new();
    for line in text.lines() {
        let mut kv: HashMap<&str, String> = HashMap::new();
        let mut s = line.trim();
        while !s.is_empty() {
            let Some((k, rest)) = s.split_once('=') else {
                break;
            };
            let key = k.trim();
            let rest = rest.trim_start();
            if let Some(after_q) = rest.strip_prefix('"') {
                let mut val = String::new();
                let mut chars = after_q.chars();
                let mut consumed = 0usize;
                while let Some(c) = chars.next() {
                    consumed += c.len_utf8();
                    if c == '"' {
                        break;
                    }
                    if c == '\\' {
                        if let Some(esc) = chars.next() {
                            consumed += esc.len_utf8();
                            val.push(esc);
                        }
                    } else {
                        val.push(c);
                    }
                }
                kv.insert(key, val);
                s = after_q[consumed..].trim_start();
            } else {
                let end = rest.find(char::is_whitespace).unwrap_or(rest.len());
                kv.insert(key, rest[..end].to_string());
                s = rest[end..].trim_start();
            }
        }
        let name = kv.get("NAME").cloned().unwrap_or_default();
        if !is_removable_block_name(&name) {
            continue;
        }
        let size_bytes = kv
            .get("SIZE")
            .and_then(|v| v.parse::<u64>().ok())
            .unwrap_or(0);
        let mountpoint = kv.get("MOUNTPOINT").cloned().unwrap_or_default();
        out.push(DiskEntry {
            device: format!("/dev/{name}"),
            name,
            size_bytes,
            fstype: kv.get("FSTYPE").cloned().unwrap_or_default(),
            label: kv.get("LABEL").cloned().unwrap_or_default(),
            model: kv.get("MODEL").cloned().unwrap_or_default(),
            mounted: !mountpoint.is_empty(),
            mountpoint,
            disk_type: kv
                .get("TYPE")
                .cloned()
                .unwrap_or_else(|| "disk".to_string()),
        });
    }
    out
}

fn scan_sys_block_disks(sysroot: Option<&Path>, mounts: &[MountEntry]) -> Vec<DiskEntry> {
    let sys_block = resolve_in_sysroot(sysroot, "/sys/block");
    let Ok(rd) = fs::read_dir(&sys_block) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    let mut entries: Vec<PathBuf> = rd.flatten().map(|e| e.path()).collect();
    entries.sort();
    for dev_dir in entries {
        let Some(name) = dev_dir.file_name().and_then(|s| s.to_str()) else {
            continue;
        };
        if !is_removable_block_name(name) {
            continue;
        }
        let model = fs::read_to_string(dev_dir.join("device/model"))
            .unwrap_or_default()
            .trim()
            .to_string();
        let sectors = fs::read_to_string(dev_dir.join("size"))
            .ok()
            .and_then(|s| s.trim().parse::<u64>().ok())
            .unwrap_or(0);
        let dev_path = format!("/dev/{name}");
        let mnt = mounts.iter().find(|m| m.device == dev_path);
        out.push(DiskEntry {
            name: name.to_string(),
            device: dev_path,
            size_bytes: sectors.saturating_mul(512),
            fstype: mnt.map(|m| m.fstype.clone()).unwrap_or_default(),
            label: String::new(),
            model: model.clone(),
            mountpoint: mnt.map(|m| m.mountpoint.clone()).unwrap_or_default(),
            mounted: mnt.is_some(),
            disk_type: "disk".to_string(),
        });

        // Also scan partitions (`sda1`, `nvme0n1p1`, etc.)
        if let Ok(sub_rd) = fs::read_dir(&dev_dir) {
            let mut subs: Vec<PathBuf> = sub_rd.flatten().map(|e| e.path()).collect();
            subs.sort();
            for sub in subs {
                let Some(pname) = sub.file_name().and_then(|s| s.to_str()) else {
                    continue;
                };
                if pname == name || !pname.starts_with(name) || !sub.join("partition").exists() {
                    continue;
                }
                let psec = fs::read_to_string(sub.join("size"))
                    .ok()
                    .and_then(|s| s.trim().parse::<u64>().ok())
                    .unwrap_or(0);
                let pdev = format!("/dev/{pname}");
                let pmnt = mounts.iter().find(|m| m.device == pdev);
                out.push(DiskEntry {
                    name: pname.to_string(),
                    device: pdev,
                    size_bytes: psec.saturating_mul(512),
                    fstype: pmnt.map(|m| m.fstype.clone()).unwrap_or_default(),
                    label: String::new(),
                    model: model.clone(),
                    mountpoint: pmnt.map(|m| m.mountpoint.clone()).unwrap_or_default(),
                    mounted: pmnt.is_some(),
                    disk_type: "part".to_string(),
                });
            }
        }
    }
    out
}

fn scan_ksmbd_pid(proc_root: &Path) -> Option<u32> {
    let Ok(rd) = fs::read_dir(proc_root) else {
        return None;
    };
    let mut best: Option<u32> = None;
    for ent in rd.flatten() {
        let Some(s) = ent.file_name().to_str().map(|x| x.to_string()) else {
            continue;
        };
        let Ok(pid) = s.parse::<u32>() else { continue };
        if let Ok(comm) = fs::read_to_string(ent.path().join("comm")) {
            let c = comm.trim();
            if c == "ksmbd.mountd" || c == "ksmbd" {
                best = Some(best.map_or(pid, |b| b.min(pid)));
            }
        }
    }
    best
}

fn is_ksmbd_rc_enabled(sysroot: Option<&Path>) -> bool {
    let rcd = resolve_in_sysroot(sysroot, "/etc/rc.d");
    if let Ok(rd) = fs::read_dir(&rcd) {
        for ent in rd.flatten() {
            let n = ent.file_name();
            let s = n.to_string_lossy();
            if s.starts_with('S') && s.ends_with("ksmbd") {
                return true;
            }
        }
    }
    false
}

fn run_capture_clean(bin: &str, args: &[&str]) -> Option<String> {
    let out = Command::new(bin)
        .args(args)
        .env_remove("LD_PRELOAD")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    Some(String::from_utf8_lossy(&out.stdout).into_owned())
}

fn run_clean_status(bin: &str, args: &[&str]) -> Result<(), String> {
    let out = Command::new(bin)
        .args(args)
        .env_remove("LD_PRELOAD")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .output()
        .map_err(|e| format!("failed executing {bin}: {e}"))?;
    if out.status.success() {
        Ok(())
    } else {
        let err = String::from_utf8_lossy(&out.stderr);
        let detail = err.trim();
        if detail.is_empty() {
            Err(format!(
                "{bin} exited with status {}",
                out.status
                    .code()
                    .map(|c| c.to_string())
                    .unwrap_or_else(|| "signal".to_string())
            ))
        } else {
            Err(format!("{bin} failed: {detail}"))
        }
    }
}

fn build_storage_receipt(has_data: bool, summary: String) -> Receipt5D {
    Receipt5D {
        config_saved: true,
        runtime_applied: true,
        hw_programmed: HwProgrammed::NotApplicable,
        evidence_verified: if has_data {
            EvidenceLevel::Direct
        } else {
            EvidenceLevel::Unknown
        },
        rollback_ready: true,
        stage: if has_data {
            ExecutionStage::Proven
        } else {
            ExecutionStage::Programmed
        },
        health: HealthStatus::Healthy,
        evidence: if has_data {
            EvidenceLevel::Direct
        } else {
            EvidenceLevel::Unknown
        },
        freshness: Freshness::Fresh,
        support: SupportLevel::Supported,
        sampled_mono_ms: monotonic_ms(),
        ttl_ms: 2000,
        summary,
    }
}

fn render_storage_json(
    sysroot: Option<&Path>,
    board: &BoardCapabilities,
    extra_action: Option<&str>,
    applied_live: Option<bool>,
    message: Option<&str>,
) -> String {
    let mounts_raw =
        fs::read_to_string(resolve_in_sysroot(sysroot, "/proc/mounts")).unwrap_or_default();
    let mounts = parse_proc_mounts(&mounts_raw);

    let lsblk_text = if let Some(root) = sysroot {
        fs::read_to_string(root.join("tmp/lsblk.txt")).unwrap_or_default()
    } else {
        run_capture_clean(
            "/usr/bin/lsblk",
            &["-P", "-b", "-o", "NAME,SIZE,FSTYPE,LABEL,MODEL,MOUNTPOINT,TYPE"],
        )
        .unwrap_or_default()
    };
    let mut disks = parse_lsblk_pairs(&lsblk_text);
    if disks.is_empty() {
        disks = scan_sys_block_disks(sysroot, &mounts);
    } else {
        // Fill mountpoint/fstype from /proc/mounts if lsblk left them empty.
        for d in &mut disks {
            if let Some(m) = mounts.iter().find(|m| m.device == d.device) {
                if d.mountpoint.is_empty() {
                    d.mountpoint = m.mountpoint.clone();
                    d.mounted = true;
                }
                if d.fstype.is_empty() {
                    d.fstype = m.fstype.clone();
                }
            }
        }
    }

    let ksmbd_cfg_path = resolve_in_sysroot(sysroot, "/etc/config/ksmbd");
    let ksmbd_raw = fs::read_to_string(&ksmbd_cfg_path).unwrap_or_default();
    let ksmbd_doc = UciDoc::parse(&ksmbd_raw);
    let pwddb_raw =
        fs::read_to_string(resolve_in_sysroot(sysroot, KSMBD_PWDDB_PATH)).unwrap_or_default();
    let pwddb_users: BTreeSet<String> = parse_ksmbd_pwddb(&pwddb_raw).into_keys().collect();
    let cifs_supported = detect_cifs_supported(sysroot);
    let cifs_cfg_path = resolve_in_sysroot(sysroot, "/etc/config/cifs");
    let cifs_raw = fs::read_to_string(&cifs_cfg_path).unwrap_or_default();
    let cifs_doc = UciDoc::parse(&cifs_raw);
    let g = ksmbd_doc.first_by_type("globals");
    let ksmbd_installed = resolve_in_sysroot(sysroot, "/usr/sbin/ksmbd.mountd").exists();
    let ksmbd_pid = scan_ksmbd_pid(&resolve_in_sysroot(sysroot, "/proc"));
    let ksmbd_enabled = g
        .and_then(|s| s.get_option("enabled"))
        .map(|v| is_uci_truthy(Some(v)))
        .unwrap_or_else(|| ksmbd_pid.is_some() || is_ksmbd_rc_enabled(sysroot));

    let workgroup = g
        .and_then(|s| s.get_option("workgroup"))
        .filter(|v| !v.is_empty())
        .unwrap_or("WORKGROUP");
    let server_name = g
        .and_then(|s| s.get_option("name"))
        .filter(|v| !v.is_empty())
        .unwrap_or("FerroOS");
    let description = g
        .and_then(|s| s.get_option("description"))
        .filter(|v| !v.is_empty())
        .unwrap_or("FerroOS SMB Share");
    let iface = g
        .and_then(|s| s.get_option("interface"))
        .filter(|v| !v.is_empty())
        .unwrap_or("lan");

    let receipt = build_storage_receipt(
        !mounts.is_empty() || !disks.is_empty() || ksmbd_cfg_path.exists(),
        format!(
            "{} removable disk(s), {} mount(s), ksmbd {}",
            disks.len(),
            mounts.len(),
            if ksmbd_pid.is_some() {
                "running"
            } else {
                "stopped"
            }
        ),
    );

    let btrfs_tool = resolve_in_sysroot(sysroot, "/usr/bin/mkfs.btrfs").exists()
        || resolve_in_sysroot(sysroot, "/sbin/mkfs.btrfs").exists()
        || resolve_in_sysroot(sysroot, "/usr/sbin/mkfs.btrfs").exists();
    let btrfs_kmod = resolve_in_sysroot(sysroot, "/sys/fs/btrfs").exists()
        || fs::read_to_string(resolve_in_sysroot(sysroot, "/lib/apk/db/installed"))
            .map(|db| db.contains("P:kmod-fs-btrfs\n"))
            .unwrap_or(false);
    let btrfs_installed = btrfs_tool && btrfs_kmod;

    let mut w = JsonWriter::with_capacity(2048);
    w.begin_obj();
    w.kv_bool("ok", true);
    w.kv_str("board_id", &board.board_id);
    w.kv_str("compatible", &board.compatible);
    w.kv_bool("btrfs_installed", btrfs_installed);

    w.key_arr("disks");
    for d in &disks {
        w.begin_obj();
        w.kv_str("name", &d.name);
        w.kv_str("device", &d.device);
        w.kv_u64("size_bytes", d.size_bytes);
        w.kv_u64("blocks_kib", d.size_bytes / 1024);
        w.kv_str("fstype", &d.fstype);
        w.kv_str("label", &d.label);
        w.kv_str("model", &d.model);
        w.kv_str("mountpoint", &d.mountpoint);
        w.kv_bool("mounted", d.mounted);
        w.kv_str("type", &d.disk_type);
        w.end_obj();
    }
    w.end_arr();

    w.key_arr("mounts");
    for m in &mounts {
        w.begin_obj();
        w.kv_str("device", &m.device);
        w.kv_str("mountpoint", &m.mountpoint);
        w.kv_str("fstype", &m.fstype);
        w.kv_str("options", &m.options);
        w.end_obj();
    }
    w.end_arr();

    w.key_obj("ksmbd");
    w.kv_bool("installed", ksmbd_installed);
    w.kv_bool("enabled", ksmbd_enabled);
    w.kv_bool("running", ksmbd_pid.is_some());
    w.kv_u64("pid", ksmbd_pid.unwrap_or(0) as u64);
    w.kv_str("workgroup", workgroup);
    w.kv_str("name", server_name);
    w.kv_str("description", description);
    w.kv_str("interface", iface);
    w.key_arr("pwddb_users");
    for u in &pwddb_users {
        w.val_str(u);
    }
    w.end_arr();
    w.end_obj();

    w.key_arr("shares");
    for (idx, sec) in ksmbd_doc
        .sections
        .iter()
        .filter(|s| s.stype == "share")
        .enumerate()
    {
        let sname = sec
            .get_option("name")
            .or(sec.name.as_deref())
            .unwrap_or("");
        let spath = sec.get_option("path").unwrap_or("");
        let read_only = match sec.get_option("read_only") {
            Some(v) => is_uci_truthy(Some(v)),
            None => sec
                .get_option("writeable")
                .is_some_and(|v| !is_uci_truthy(Some(v))),
        };
        let guest_ok = is_uci_truthy(sec.get_option("guest_ok"));
        let browseable = sec
            .get_option("browseable")
            .map(|v| is_uci_truthy(Some(v)))
            .unwrap_or(true);
        let users_val = sec.get_option("users").unwrap_or("");
        let share_users: Vec<&str> = users_val
            .split(',')
            .map(|u| u.trim())
            .filter(|u| !u.is_empty())
            .collect();
        let has_password = !share_users.is_empty()
            && share_users.iter().all(|u| pwddb_users.contains(*u));
        w.begin_obj();
        w.kv_str("id", sec.name.as_deref().unwrap_or(&format!("share_{idx}")));
        w.kv_str("name", sname);
        w.kv_str("path", spath);
        w.kv_bool("read_only", read_only);
        w.kv_bool("guest_ok", guest_ok);
        w.kv_bool("browseable", browseable);
        w.kv_str("users", users_val);
        w.kv_bool("has_password", has_password);
        w.kv_bool("has_user", has_password);
        w.kv_str("comment", sec.get_option("comment").unwrap_or(""));
        w.end_obj();
    }
    w.end_arr();

    w.kv_bool("cifs_supported", cifs_supported);
    w.key_arr("cifs_mounts");
    for (idx, sec) in cifs_doc
        .sections
        .iter()
        .filter(|s| s.stype == "natshare" || s.stype == "share")
        .enumerate()
    {
        let cid = sec
            .name
            .clone()
            .unwrap_or_else(|| format!("cifs_{idx}"));
        let server = sec.get_option("server").unwrap_or("");
        let share = sec.get_option("share").unwrap_or("");
        let mp = sec
            .get_option("mountpoint")
            .or_else(|| sec.get_option("natpath"))
            .unwrap_or("");
        let username = sec
            .get_option("username")
            .or_else(|| sec.get_option("users"))
            .unwrap_or("");
        let has_password = sec
            .get_option("password")
            .or_else(|| sec.get_option("pwd"))
            .is_some_and(|p| !p.is_empty());
        let smbver = sec
            .get_option("smbver")
            .filter(|v| !v.is_empty())
            .unwrap_or("3.0");
        let iocharset = sec
            .get_option("iocharset")
            .filter(|v| !v.is_empty())
            .unwrap_or("utf8");
        let mode = sec
            .get_option("mode")
            .or_else(|| sec.get_option("agm"))
            .filter(|v| matches!(*v, "rw" | "ro"))
            .unwrap_or("rw");
        let is_mounted = !mp.is_empty()
            && mounts
                .iter()
                .any(|m| m.mountpoint == mp && (m.fstype == "cifs" || m.device.starts_with("//")));
        w.begin_obj();
        w.kv_str("id", &cid);
        w.kv_str("server", server);
        w.kv_str("share", share);
        w.kv_str("mountpoint", mp);
        w.kv_str("username", username);
        w.kv_bool("has_password", has_password);
        w.kv_str("smbver", smbver);
        w.kv_str("iocharset", iocharset);
        w.kv_str("mode", mode);
        w.kv_bool("mounted", is_mounted);
        w.end_obj();
    }
    w.end_arr();

    if let Some(act) = extra_action {
        w.kv_str("action", act);
    }
    if let Some(live) = applied_live {
        w.kv_bool("applied_live", live);
    }
    if let Some(msg) = message {
        w.kv_str("message", msg);
    }
    w.key("receipt");
    receipt.write_json(&mut w);
    w.end_obj();
    w.into_string()
}

/// `GET /api/services/storage` — live USB storage disks, mounts, and `ksmbd` share config.
pub fn handle_services_storage_get(
    sysroot: Option<&Path>,
    board: &BoardCapabilities,
) -> HttpResponse {
    HttpResponse::json(200, render_storage_json(sysroot, board, None, None, None))
}

/// `POST /api/services/storage` — mount/umount USB partitions & manage `ksmbd` shares.
pub fn handle_services_storage_post(
    req: &HttpRequest,
    sysroot: Option<&Path>,
    board: &BoardCapabilities,
    request_id: &str,
) -> HttpResponse {
    let body = String::from_utf8_lossy(&req.body);
    let action = extract_json_string(&body, "action")
        .unwrap_or_default()
        .trim()
        .to_ascii_lowercase();

    let _guard = STORAGE_LOCK.lock().unwrap();
    let cfg_path = resolve_in_sysroot(sysroot, "/etc/config/ksmbd");

    match action.as_str() {
        "mount" => {
            let device = extract_json_string(&body, "device").unwrap_or_default();
            let dev_trim = device.trim();
            if !is_valid_block_device(dev_trim) {
                return HttpResponse::error_json(
                    400,
                    "VALIDATION_ERROR",
                    "device must be a valid removable block device (/dev/sd*, /dev/nvme*, /dev/mmcblk*)",
                    request_id,
                );
            }
            let dev_short = dev_trim.trim_start_matches("/dev/");
            let mp = extract_json_string(&body, "mountpoint")
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| format!("/mnt/{dev_short}"));
            if !is_safe_mountpoint(&mp) {
                return HttpResponse::error_json(
                    400,
                    "VALIDATION_ERROR",
                    "mountpoint must be a safe path under /mnt/ without traversal",
                    request_id,
                );
            }

            let applied_live = if sysroot.is_none() {
                if let Err(e) = fs::create_dir_all(&mp) {
                    return HttpResponse::error_json(
                        500,
                        "MOUNT_ERROR",
                        &format!("failed creating mountpoint {mp}: {e}"),
                        request_id,
                    );
                }
                let Some(mount_bin) = find_system_bin("mount") else {
                    return HttpResponse::error_json(
                        409,
                        "NOT_INSTALLED",
                        "未找到系统 mount 命令 (/bin/mount 或 /usr/bin/mount)",
                        request_id,
                    );
                };
                if let Err(e) = run_clean_status(&mount_bin.to_string_lossy(), &[dev_trim, &mp]) {
                    return HttpResponse::error_json(500, "MOUNT_ERROR", &e, request_id);
                }
                true
            } else {
                let _ = fs::create_dir_all(resolve_in_sysroot(sysroot, &mp));
                false
            };

            HttpResponse::json(
                200,
                render_storage_json(
                    sysroot,
                    board,
                    Some("mount"),
                    Some(applied_live),
                    Some(&format!("已挂载 {dev_trim} 至 {mp}")),
                ),
            )
        }
        "umount" => {
            let mp = extract_json_string(&body, "mountpoint")
                .map(|s| s.trim().to_string())
                .unwrap_or_default();
            let dev = extract_json_string(&body, "device")
                .map(|s| s.trim().to_string())
                .unwrap_or_default();
            let target = if !mp.is_empty() {
                if !is_safe_mountpoint(&mp) {
                    return HttpResponse::error_json(
                        400,
                        "VALIDATION_ERROR",
                        "mountpoint must be a safe path under /mnt/",
                        request_id,
                    );
                }
                mp
            } else if is_valid_block_device(&dev) {
                dev
            } else {
                return HttpResponse::error_json(
                    400,
                    "VALIDATION_ERROR",
                    "missing valid mountpoint (/mnt/*) or removable device",
                    request_id,
                );
            };

            let applied_live = if sysroot.is_none() {
                let Some(umount_bin) = find_system_bin("umount") else {
                    return HttpResponse::error_json(
                        409,
                        "NOT_INSTALLED",
                        "未找到系统 umount 命令 (/bin/umount 或 /usr/bin/umount)",
                        request_id,
                    );
                };
                if let Err(e) = run_clean_status(&umount_bin.to_string_lossy(), &[&target]) {
                    return HttpResponse::error_json(500, "UMOUNT_ERROR", &e, request_id);
                }
                true
            } else {
                false
            };

            HttpResponse::json(
                200,
                render_storage_json(
                    sysroot,
                    board,
                    Some("umount"),
                    Some(applied_live),
                    Some(&format!("已安全卸载 {target}")),
                ),
            )
        }
        "set_global" => {
            let enabled = extract_bool_flexible(&body, "enabled");
            let workgroup = extract_json_string(&body, "workgroup").map(|s| s.trim().to_string());
            let name = extract_json_string(&body, "name").map(|s| s.trim().to_string());
            let description =
                extract_json_string(&body, "description").map(|s| s.trim().to_string());
            let iface = extract_json_string(&body, "interface").map(|s| s.trim().to_string());

            for v in [&workgroup, &name, &description, &iface].into_iter().flatten() {
                if has_control_chars(v) || v.len() > 96 {
                    return HttpResponse::error_json(
                        400,
                        "VALIDATION_ERROR",
                        "invalid ksmbd global field value",
                        request_id,
                    );
                }
            }

            let raw = fs::read_to_string(&cfg_path).unwrap_or_default();
            let mut doc = UciDoc::parse(&raw);
            {
                let g = ensure_globals_mut(&mut doc);
                if let Some(en) = enabled {
                    g.set_option("enabled", if en { "1" } else { "0" });
                }
                if let Some(ref wg) = workgroup {
                    if !wg.is_empty() {
                        g.set_option("workgroup", wg);
                    }
                }
                if let Some(ref n) = name {
                    if !n.is_empty() {
                        g.set_option("name", n);
                    }
                }
                if let Some(ref d) = description {
                    if d.is_empty() {
                        g.delete_option("description");
                    } else {
                        g.set_option("description", d);
                    }
                }
                if let Some(ref i) = iface {
                    if !i.is_empty() {
                        g.set_option("interface", i);
                    }
                }
            }
            let bundle = TxBundle::new("storage_ksmbd").with_file(TxFileChange::uci(
                "ksmbd",
                "/etc/config/ksmbd",
                doc.render(),
                0o644,
            ));
            if let Err(e) = apply_sync_bundle(sysroot, &bundle, |_| Ok(()), || {
                if sysroot.is_none() && Path::new("/etc/init.d/ksmbd").exists() {
                    if enabled == Some(false) {
                        let _ = run_clean_status("/etc/init.d/ksmbd", &["disable"]);
                        let _ = run_clean_status("/etc/init.d/ksmbd", &["stop"]);
                    } else {
                        if enabled == Some(true) {
                            let _ = run_clean_status("/etc/init.d/ksmbd", &["enable"]);
                        }
                        run_clean_status("/etc/init.d/ksmbd", &["restart"])?;
                    }
                }
                Ok(())
            }) {
                return e.to_http_response(request_id);
            }
            let applied_live = sysroot.is_none();

            HttpResponse::json(
                200,
                render_storage_json(
                    sysroot,
                    board,
                    Some("set_global"),
                    Some(applied_live),
                    Some("SMB (ksmbd) 全局设置已保存并应用"),
                ),
            )
        }
        "add_share" => {
            let name = extract_json_string(&body, "name")
                .map(|s| s.trim().to_string())
                .unwrap_or_default();
            let path = extract_json_string(&body, "path")
                .map(|s| s.trim().to_string())
                .unwrap_or_default();
            if name.is_empty()
                || name.len() > 64
                || has_control_chars(&name)
                || name.contains('/')
                || name.contains('\\')
            {
                return HttpResponse::error_json(
                    400,
                    "VALIDATION_ERROR",
                    "invalid share name",
                    request_id,
                );
            }
            if !is_safe_share_path_in_sysroot(&path, sysroot) {
                return HttpResponse::error_json(
                    400,
                    "VALIDATION_ERROR",
                    "invalid or forbidden share path (must resolve under /mnt, /media, or /tmp/mounts)",
                    request_id,
                );
            }
            let read_only = extract_bool_flexible(&body, "read_only").unwrap_or(false);
            let guest_ok = extract_bool_flexible(&body, "guest_ok").unwrap_or(true);
            let browseable = extract_bool_flexible(&body, "browseable").unwrap_or(true);
            let users_raw = extract_json_string(&body, "users")
                .map(|s| s.trim().to_string())
                .unwrap_or_default();
            let mut password_bytes = extract_json_string(&body, "password")
                .unwrap_or_default()
                .into_bytes();
            let password_is_empty = password_bytes.is_empty();
            if let Ok(pw_str) = std::str::from_utf8(&password_bytes) {
                if let Err(msg) = validate_smb_password(pw_str) {
                    password_bytes.fill(0);
                    return HttpResponse::error_json(400, "VALIDATION_ERROR", msg, request_id);
                }
            } else {
                password_bytes.fill(0);
                return HttpResponse::error_json(
                    400,
                    "VALIDATION_ERROR",
                    "SMB password must be valid UTF-8",
                    request_id,
                );
            }

            let parsed_users = if guest_ok {
                if !password_is_empty {
                    password_bytes.fill(0);
                    return HttpResponse::error_json(
                        400,
                        "VALIDATION_ERROR",
                        "关闭访客免密并指定允许用户后才可设置 SMB 密码",
                        request_id,
                    );
                }
                Vec::new()
            } else {
                match parse_smb_users(&users_raw) {
                    Ok(list) => list,
                    Err(msg) => {
                        password_bytes.fill(0);
                        return HttpResponse::error_json(400, "VALIDATION_ERROR", msg, request_id);
                    }
                }
            };
            if !password_is_empty && parsed_users.is_empty() {
                password_bytes.fill(0);
                return HttpResponse::error_json(
                    400,
                    "VALIDATION_ERROR",
                    "设置 SMB 密码时必须指定至少一个允许用户",
                    request_id,
                );
            }
            let normalized_users = parsed_users.join(",");

            let raw = fs::read_to_string(&cfg_path).unwrap_or_default();
            let mut doc = UciDoc::parse(&raw);
            let existing_idx = doc
                .sections
                .iter()
                .position(|s| s.stype == "share" && s.get_option("name") == Some(name.as_str()));
            let sec = if let Some(idx) = existing_idx {
                &mut doc.sections[idx]
            } else {
                doc.sections.push(UciSection::new_unnamed("share"));
                doc.sections.last_mut().unwrap()
            };
            sec.set_option("name", &name);
            sec.set_option("path", &path);
            sec.set_option("read_only", if read_only { "yes" } else { "no" });
            sec.set_option("guest_ok", if guest_ok { "yes" } else { "no" });
            sec.set_option("browseable", if browseable { "yes" } else { "no" });
            sec.set_option("create_mask", "0666");
            sec.set_option("dir_mask", "0777");
            if guest_ok || normalized_users.is_empty() {
                sec.delete_option("users");
            } else {
                sec.set_option("users", &normalized_users);
            }

            let ksmbd_enabled = ksmbd_should_restart(&doc, sysroot);

            let mut bundle = TxBundle::new("storage_ksmbd").with_file(TxFileChange::uci(
                "ksmbd",
                "/etc/config/ksmbd",
                doc.render(),
                0o644,
            ));

            // Atomically upsert NT password hashes into `/etc/ksmbd/ksmbdpwd.db` (0600)
            // within the same Wave 3 Class B transaction bundle (zero argv exposure, zero
            // ksmbd.adduser `-a` EEXIST failure on updates, zero non-TTY termios UB).
            let mut updated_users_count = 0usize;
            if !password_is_empty {
                let pwddb_path = resolve_in_sysroot(sysroot, KSMBD_PWDDB_PATH);
                let existing_db = fs::read_to_string(&pwddb_path).unwrap_or_default();
                let mut entries = parse_ksmbd_pwddb(&existing_db);
                let nt_b64 = {
                    let pw_str = std::str::from_utf8(&password_bytes).unwrap_or("");
                    ksmbd_nt_hash_b64(pw_str)
                };
                password_bytes.fill(0);
                for user in &parsed_users {
                    entries.insert(user.clone(), nt_b64.clone());
                    updated_users_count += 1;
                }
                bundle = bundle.with_file(TxFileChange::file(
                    KSMBD_PWDDB_PATH,
                    render_ksmbd_pwddb(&entries).into_bytes(),
                    0o600,
                ));
            } else {
                password_bytes.fill(0);
            }

            if let Err(e) = apply_sync_bundle(sysroot, &bundle, |_| Ok(()), || {
                if sysroot.is_none() && ksmbd_enabled && Path::new("/etc/init.d/ksmbd").exists() {
                    run_clean_status("/etc/init.d/ksmbd", &["restart"])?;
                }
                Ok(())
            }) {
                return e.to_http_response(request_id);
            }
            let applied_live = sysroot.is_none();

            let msg = if updated_users_count > 0 {
                format!(
                    "共享目录「{name}」已保存，并已更新 {} 个 SMB 账号密码",
                    updated_users_count
                )
            } else {
                format!("共享目录「{name}」已保存")
            };
            HttpResponse::json(
                200,
                render_storage_json(
                    sysroot,
                    board,
                    Some("add_share"),
                    Some(applied_live),
                    Some(&msg),
                ),
            )
        }
        "del_share" => {
            let name = extract_json_string(&body, "name")
                .map(|s| s.trim().to_string())
                .unwrap_or_default();
            let path = extract_json_string(&body, "path")
                .map(|s| s.trim().to_string())
                .unwrap_or_default();
            if name.is_empty() && path.is_empty() {
                return HttpResponse::error_json(
                    400,
                    "VALIDATION_ERROR",
                    "del_share requires name or path",
                    request_id,
                );
            }

            let raw = fs::read_to_string(&cfg_path).unwrap_or_default();
            let mut doc = UciDoc::parse(&raw);
            let before = doc.sections.len();
            doc.sections.retain(|s| {
                if s.stype != "share" {
                    return true;
                }
                let match_name = !name.is_empty()
                    && (s.get_option("name") == Some(name.as_str())
                        || s.name.as_deref() == Some(name.as_str()));
                let match_path = !path.is_empty() && s.get_option("path") == Some(path.as_str());
                !(match_name || (name.is_empty() && match_path))
            });
            if doc.sections.len() == before {
                return HttpResponse::error_json(
                    404,
                    "NOT_FOUND",
                    "share not found in /etc/config/ksmbd",
                    request_id,
                );
            }

            let ksmbd_enabled = ksmbd_should_restart(&doc, sysroot);

            let bundle = TxBundle::new("storage_ksmbd").with_file(TxFileChange::uci(
                "ksmbd",
                "/etc/config/ksmbd",
                doc.render(),
                0o644,
            ));
            if let Err(e) = apply_sync_bundle(sysroot, &bundle, |_| Ok(()), || {
                if sysroot.is_none() && ksmbd_enabled && Path::new("/etc/init.d/ksmbd").exists() {
                    run_clean_status("/etc/init.d/ksmbd", &["restart"])?;
                }
                Ok(())
            }) {
                return e.to_http_response(request_id);
            }
            let applied_live = sysroot.is_none();

            HttpResponse::json(
                200,
                render_storage_json(
                    sysroot,
                    board,
                    Some("del_share"),
                    Some(applied_live),
                    Some("共享目录已删除"),
                ),
            )
        }
        "restart" => {
            let applied_live = if sysroot.is_none() {
                if !Path::new("/etc/init.d/ksmbd").exists() {
                    return HttpResponse::error_json(
                        409,
                        "NOT_INSTALLED",
                        "未找到 /etc/init.d/ksmbd 服务脚本",
                        request_id,
                    );
                }
                if let Err(e) = run_clean_status("/etc/init.d/ksmbd", &["restart"]) {
                    return HttpResponse::error_json(500, "SERVICE_CONTROL_ERROR", &e, request_id);
                }
                true
            } else {
                false
            };
            HttpResponse::json(
                200,
                render_storage_json(
                    sysroot,
                    board,
                    Some("restart"),
                    Some(applied_live),
                    Some("SMB (ksmbd) 服务已重启"),
                ),
            )
        }
        "cifs_save" => {
            let server = extract_json_string(&body, "server")
                .map(|s| s.trim().to_string())
                .unwrap_or_default();
            let share = extract_json_string(&body, "share")
                .map(|s| s.trim().trim_start_matches('/').to_string())
                .unwrap_or_default();
            let mountpoint = extract_json_string(&body, "mountpoint")
                .map(|s| s.trim().to_string())
                .unwrap_or_default();
            let username = extract_json_string(&body, "username")
                .map(|s| s.trim().to_string())
                .unwrap_or_default();
            let password = extract_json_string(&body, "password").unwrap_or_default();
            let clear_password = extract_bool_flexible(&body, "clear_password").unwrap_or(false);
            let smbver = extract_json_string(&body, "smbver")
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| "3.0".to_string());
            let iocharset = extract_json_string(&body, "iocharset")
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| "utf8".to_string());
            let mode = extract_json_string(&body, "mode")
                .map(|s| s.trim().to_ascii_lowercase())
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| "rw".to_string());

            if !is_valid_cifs_server(&server) {
                return HttpResponse::error_json(
                    400,
                    "VALIDATION_ERROR",
                    "invalid CIFS server host or IP",
                    request_id,
                );
            }
            if !is_valid_cifs_share(&share) {
                return HttpResponse::error_json(
                    400,
                    "VALIDATION_ERROR",
                    "invalid CIFS share name",
                    request_id,
                );
            }
            if !is_safe_mountpoint(&mountpoint) {
                return HttpResponse::error_json(
                    400,
                    "VALIDATION_ERROR",
                    "mountpoint must be a safe path under /mnt/ without traversal",
                    request_id,
                );
            }
            if has_control_chars(&username)
                || username.len() > 96
                || has_control_chars(&password)
                || password.len() > 128
                || !matches!(smbver.as_str(), "3.1.1" | "3.0" | "2.1" | "2.0" | "1.0")
                || !matches!(mode.as_str(), "rw" | "ro")
                || !iocharset
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
            {
                return HttpResponse::error_json(
                    400,
                    "VALIDATION_ERROR",
                    "invalid CIFS credentials, smbver, iocharset, or mode",
                    request_id,
                );
            }

            let cifs_path = resolve_in_sysroot(sysroot, "/etc/config/cifs");
            let raw = fs::read_to_string(&cifs_path).unwrap_or_default();
            let mut doc = UciDoc::parse(&raw);
            let req_id_opt = extract_json_string(&body, "id")
                .map(|s| s.trim().to_string())
                .filter(|s| is_valid_cifs_id(s));

            let existing_idx = if let Some(ref id) = req_id_opt {
                let by_id = doc.sections.iter().position(|s| {
                    (s.stype == "natshare" || s.stype == "share")
                        && s.name.as_deref() == Some(id.as_str())
                });
                let mp_conflict = doc.sections.iter().enumerate().any(|(idx, s)| {
                    Some(idx) != by_id
                        && (s.stype == "natshare" || s.stype == "share")
                        && s.get_option("mountpoint")
                            .or_else(|| s.get_option("natpath"))
                            == Some(mountpoint.as_str())
                });
                if mp_conflict {
                    return HttpResponse::error_json(
                        409,
                        "CONFLICT",
                        "挂载点已被其他远程共享占用",
                        request_id,
                    );
                }
                by_id
            } else {
                doc.sections.iter().position(|s| {
                    (s.stype == "natshare" || s.stype == "share")
                        && s.get_option("mountpoint")
                            .or_else(|| s.get_option("natpath"))
                            == Some(mountpoint.as_str())
                })
            };
            let sec = if let Some(idx) = existing_idx {
                &mut doc.sections[idx]
            } else {
                let cid = req_id_opt
                    .unwrap_or_else(|| format!("cifs_{}", &random_hex_token()[..8]));
                doc.sections.push(UciSection::new_named("natshare", &cid));
                doc.sections.last_mut().unwrap()
            };
            sec.set_option("server", &server);
            sec.set_option("share", &share);
            sec.set_option("mountpoint", &mountpoint);
            if username.is_empty() {
                sec.delete_option("username");
            } else {
                sec.set_option("username", &username);
            }
            if clear_password {
                sec.delete_option("password");
                sec.delete_option("pwd");
            } else if !password.is_empty() {
                sec.set_option("password", &password);
                sec.delete_option("pwd");
            }
            sec.set_option("smbver", &smbver);
            sec.set_option("iocharset", &iocharset);
            sec.set_option("mode", &mode);

            if let Err(e) = write_atomic_mode(&cifs_path, doc.render().as_bytes(), 0o600) {
                return HttpResponse::error_json(500, "UCI_WRITE_ERROR", &e, request_id);
            }
            let applied_live = if sysroot.is_none() {
                if let Err(e) = run_clean_status("uci", &["commit", "cifs"]) {
                    return HttpResponse::error_json(500, "UCI_APPLY_ERROR", &e, request_id);
                }
                true
            } else {
                false
            };

            HttpResponse::json(
                200,
                render_storage_json(
                    sysroot,
                    board,
                    Some("cifs_save"),
                    Some(applied_live),
                    Some(&format!("远程共享 //{server}/{share} 已保存")),
                ),
            )
        }
        "cifs_del" => {
            let id = extract_json_string(&body, "id")
                .map(|s| s.trim().to_string())
                .unwrap_or_default();
            let mp = extract_json_string(&body, "mountpoint")
                .map(|s| s.trim().to_string())
                .unwrap_or_default();
            if id.is_empty() && mp.is_empty() {
                return HttpResponse::error_json(
                    400,
                    "VALIDATION_ERROR",
                    "cifs_del requires id or mountpoint",
                    request_id,
                );
            }
            let cifs_path = resolve_in_sysroot(sysroot, "/etc/config/cifs");
            let raw = fs::read_to_string(&cifs_path).unwrap_or_default();
            let mut doc = UciDoc::parse(&raw);
            let has_exact_id = !id.is_empty()
                && doc.sections.iter().any(|s| {
                    (s.stype == "natshare" || s.stype == "share")
                        && s.name.as_deref() == Some(id.as_str())
                });
            let mut removed_mp: Option<String> = None;
            let before = doc.sections.len();
            doc.sections.retain(|s| {
                if s.stype != "natshare" && s.stype != "share" {
                    return true;
                }
                let sec_mp = s
                    .get_option("mountpoint")
                    .or_else(|| s.get_option("natpath"));
                let matched = if has_exact_id {
                    s.name.as_deref() == Some(id.as_str())
                } else {
                    !mp.is_empty() && sec_mp == Some(mp.as_str())
                };
                if matched {
                    removed_mp = sec_mp.map(|v| v.to_string());
                    false
                } else {
                    true
                }
            });
            if doc.sections.len() == before {
                return HttpResponse::error_json(
                    404,
                    "NOT_FOUND",
                    "CIFS mount entry not found",
                    request_id,
                );
            }
            if let Err(e) = write_atomic_mode(&cifs_path, doc.render().as_bytes(), 0o600) {
                return HttpResponse::error_json(500, "UCI_WRITE_ERROR", &e, request_id);
            }
            let applied_live = if sysroot.is_none() {
                if let Some(ref target_mp) = removed_mp {
                    if is_safe_mountpoint(target_mp) {
                        if let Some(umount_bin) = find_system_bin("umount") {
                            let _ = run_clean_status(&umount_bin.to_string_lossy(), &[target_mp]);
                        }
                    }
                }
                let _ = run_clean_status("uci", &["commit", "cifs"]);
                true
            } else {
                false
            };

            HttpResponse::json(
                200,
                render_storage_json(
                    sysroot,
                    board,
                    Some("cifs_del"),
                    Some(applied_live),
                    Some("远程共享配置已删除"),
                ),
            )
        }
        "cifs_mount" => {
            let id = extract_json_string(&body, "id")
                .map(|s| s.trim().to_string())
                .unwrap_or_default();
            let mp_req = extract_json_string(&body, "mountpoint")
                .map(|s| s.trim().to_string())
                .unwrap_or_default();
            let cifs_path = resolve_in_sysroot(sysroot, "/etc/config/cifs");
            let doc = UciDoc::parse(&fs::read_to_string(&cifs_path).unwrap_or_default());
            let Some(sec) = doc.sections.iter().find(|s| {
                (s.stype == "natshare" || s.stype == "share")
                    && ((!id.is_empty() && s.name.as_deref() == Some(id.as_str()))
                        || (!mp_req.is_empty()
                            && s.get_option("mountpoint")
                                .or_else(|| s.get_option("natpath"))
                                == Some(mp_req.as_str())))
            }) else {
                return HttpResponse::error_json(
                    404,
                    "NOT_FOUND",
                    "CIFS mount entry not found",
                    request_id,
                );
            };
            let server = sec.get_option("server").unwrap_or("");
            let share = sec.get_option("share").unwrap_or("");
            let mountpoint = sec
                .get_option("mountpoint")
                .or_else(|| sec.get_option("natpath"))
                .unwrap_or("");
            let username = sec
                .get_option("username")
                .or_else(|| sec.get_option("users"))
                .unwrap_or("");
            let password = sec
                .get_option("password")
                .or_else(|| sec.get_option("pwd"))
                .unwrap_or("");
            let smbver = sec.get_option("smbver").unwrap_or("3.0");
            let iocharset = sec.get_option("iocharset").unwrap_or("utf8");
            let read_only = sec
                .get_option("mode")
                .or_else(|| sec.get_option("agm"))
                == Some("ro");

            if !is_valid_cifs_server(server)
                || !is_valid_cifs_share(share)
                || !is_safe_mountpoint(mountpoint)
            {
                return HttpResponse::error_json(
                    400,
                    "VALIDATION_ERROR",
                    "stored CIFS entry has invalid server, share, or mountpoint",
                    request_id,
                );
            }

            let applied_live = if sysroot.is_none() {
                if !detect_cifs_supported(None) {
                    return HttpResponse::error_json(
                        409,
                        "NOT_SUPPORTED",
                        "内核未启用 CIFS 文件系统支持 (kmod-fs-cifs)",
                        request_id,
                    );
                }
                if let Err(e) = mount_cifs_live(
                    server, share, mountpoint, username, password, smbver, iocharset, read_only,
                ) {
                    return HttpResponse::error_json(500, "CIFS_MOUNT_ERROR", &e, request_id);
                }
                true
            } else {
                let _ = fs::create_dir_all(resolve_in_sysroot(sysroot, mountpoint));
                false
            };

            HttpResponse::json(
                200,
                render_storage_json(
                    sysroot,
                    board,
                    Some("cifs_mount"),
                    Some(applied_live),
                    Some(&format!("已挂载 //{server}/{share} 至 {mountpoint}")),
                ),
            )
        }
        "cifs_umount" => {
            let id = extract_json_string(&body, "id")
                .map(|s| s.trim().to_string())
                .unwrap_or_default();
            let mp_req = extract_json_string(&body, "mountpoint")
                .map(|s| s.trim().to_string())
                .unwrap_or_default();
            let mountpoint = if !mp_req.is_empty() {
                mp_req
            } else {
                let cifs_path = resolve_in_sysroot(sysroot, "/etc/config/cifs");
                let doc = UciDoc::parse(&fs::read_to_string(&cifs_path).unwrap_or_default());
                doc.sections
                    .iter()
                    .find(|s| {
                        (s.stype == "natshare" || s.stype == "share")
                            && s.name.as_deref() == Some(id.as_str())
                    })
                    .and_then(|s| {
                        s.get_option("mountpoint")
                            .or_else(|| s.get_option("natpath"))
                    })
                    .unwrap_or("")
                    .to_string()
            };
            if !is_safe_mountpoint(&mountpoint) {
                return HttpResponse::error_json(
                    400,
                    "VALIDATION_ERROR",
                    "valid /mnt/* mountpoint is required",
                    request_id,
                );
            }
            let applied_live = if sysroot.is_none() {
                let Some(umount_bin) = find_system_bin("umount") else {
                    return HttpResponse::error_json(
                        409,
                        "NOT_INSTALLED",
                        "未找到系统 umount 命令 (/bin/umount 或 /usr/bin/umount)",
                        request_id,
                    );
                };
                if let Err(e) = run_clean_status(&umount_bin.to_string_lossy(), &[&mountpoint]) {
                    return HttpResponse::error_json(500, "CIFS_UMOUNT_ERROR", &e, request_id);
                }
                true
            } else {
                false
            };
            HttpResponse::json(
                200,
                render_storage_json(
                    sysroot,
                    board,
                    Some("cifs_umount"),
                    Some(applied_live),
                    Some(&format!("已卸载远程共享 {mountpoint}")),
                ),
            )
        }
        "smart_info" => {
            let raw_dev = extract_json_string(&body, "device").unwrap_or_default();
            let Some(disk) = normalize_smart_disk_device(&raw_dev) else {
                return HttpResponse::error_json(
                    400,
                    "VALIDATION_ERROR",
                    "SMART 仅支持外接磁盘 (/dev/sd[a-z] 或 /dev/nvme[0-9]+n[0-9]+)",
                    request_id,
                );
            };
            let (exit_code, output, applied_live) = if let Some(root) = sysroot {
                let txt = fs::read_to_string(root.join("tmp/smartctl.txt")).unwrap_or_default();
                (0, txt, false)
            } else {
                let Some(bin) = find_system_bin("smartctl") else {
                    return HttpResponse::error_json(
                        409,
                        "NOT_INSTALLED",
                        "未安装 smartctl (smartmontools)",
                        request_id,
                    );
                };
                let bin_str = bin.to_string_lossy().into_owned();
                match run_capture_both_clean(&bin_str, &["-H", "-A", &disk]) {
                    Ok((c, out)) => {
                        let parsed0 = parse_smartctl_output(&out);
                        if c != 0 && parsed0.health == "unknown" && disk.starts_with("/dev/sd") {
                            if let Ok((c2, out2)) =
                                run_capture_both_clean(&bin_str, &["-d", "sat", "-H", "-A", &disk])
                            {
                                (c2, out2, true)
                            } else {
                                (c, out, true)
                            }
                        } else {
                            (c, out, true)
                        }
                    }
                    Err(e) => return HttpResponse::error_json(500, "SMART_ERROR", &e, request_id),
                }
            };

            let parsed = parse_smartctl_output(&output);
            let mut cut = output.len().min(8192);
            while cut > 0 && !output.is_char_boundary(cut) {
                cut -= 1;
            }
            let summary_text = &output[..cut];
            let mut w = JsonWriter::with_capacity(summary_text.len() + 320);
            w.begin_obj();
            w.kv_bool("ok", true);
            w.kv_str("board_id", &board.board_id);
            w.kv_str("compatible", &board.compatible);
            w.kv_str("action", "smart_info");
            w.kv_str("device", &disk);
            w.kv_str("health", &parsed.health);
            match parsed.health.as_str() {
                "passed" => w.kv_bool("passed", true),
                "failed" => w.kv_bool("passed", false),
                _ => w.kv_null("passed"),
            }
            match parsed.temperature_c {
                Some(t) => w.kv_i64("temperature_c", t),
                None => w.kv_null("temperature_c"),
            }
            match parsed.power_on_hours {
                Some(h) => w.kv_u64("power_on_hours", h),
                None => w.kv_null("power_on_hours"),
            }
            w.kv_i64("exit_code", exit_code as i64);
            w.kv_bool("applied_live", applied_live);
            w.kv_str("summary", summary_text);
            w.kv_str("output", summary_text);
            w.end_obj();
            HttpResponse::json(200, w.into_string())
        }
        "format_part" => {
            let dev = extract_json_string(&body, "device")
                .map(|s| s.trim().to_string())
                .unwrap_or_default();
            let fstype = extract_json_string(&body, "fstype")
                .map(|s| s.trim().to_ascii_lowercase())
                .unwrap_or_default();
            let confirm = extract_json_string(&body, "confirm").unwrap_or_default();

            if confirm != "FORMAT" {
                return HttpResponse::error_json(
                    400,
                    "CONFIRMATION_REQUIRED",
                    "格式化分区必须传入 confirm='FORMAT' 二次确认",
                    request_id,
                );
            }
            if !is_safe_format_partition(&dev) {
                return HttpResponse::error_json(
                    400,
                    "VALIDATION_ERROR",
                    "仅允许格式化外接 USB/NVMe 分区 (/dev/sd[a-z][0-9]+ 或 /dev/nvme*p[0-9]+)，严禁操作内置闪存或整盘",
                    request_id,
                );
            }
            if !matches!(fstype.as_str(), "ext4" | "exfat" | "btrfs") {
                return HttpResponse::error_json(
                    400,
                    "VALIDATION_ERROR",
                    "fstype must be ext4, exfat, or btrfs",
                    request_id,
                );
            }

            // Hard guard: NEVER format a currently mounted partition!
            let mounts_raw =
                fs::read_to_string(resolve_in_sysroot(sysroot, "/proc/mounts")).unwrap_or_default();
            if parse_proc_mounts(&mounts_raw)
                .iter()
                .any(|m| m.device == dev)
            {
                return HttpResponse::error_json(
                    409,
                    "CONFLICT",
                    "该分区当前已挂载，请先安全卸载后再执行格式化",
                    request_id,
                );
            }

            let (exit_code, output, applied_live) = if sysroot.is_none() {
                let tool_name = format!("mkfs.{fstype}");
                let Some(bin) = find_system_bin(&tool_name) else {
                    return HttpResponse::error_json(
                        409,
                        "NOT_INSTALLED",
                        &format!("系统未安装 {tool_name} 工具"),
                        request_id,
                    );
                };
                let args: Vec<&str> = match fstype.as_str() {
                    "ext4" => vec!["-F", &dev],
                    "btrfs" => vec!["-f", &dev],
                    _ => vec![&dev],
                };
                match run_capture_both_clean(&bin.to_string_lossy(), &args) {
                    Ok((c, out)) => (c, out, true),
                    Err(e) => return HttpResponse::error_json(500, "FORMAT_ERROR", &e, request_id),
                }
            } else {
                (
                    0,
                    format!("OK: offline sysroot simulated mkfs.{fstype} {dev}"),
                    false,
                )
            };

            if exit_code != 0 {
                let detail = output.trim();
                let msg = if detail.is_empty() {
                    format!("mkfs.{fstype} 格式化 {dev} 失败 (exit {exit_code})")
                } else {
                    format!("mkfs.{fstype} 格式化失败 (exit {exit_code}): {detail}")
                };
                return HttpResponse::error_json(500, "FORMAT_ERROR", &msg, request_id);
            }

            let mut w = JsonWriter::with_capacity(output.len() + 256);
            w.begin_obj();
            w.kv_bool("ok", true);
            w.kv_str("board_id", &board.board_id);
            w.kv_str("compatible", &board.compatible);
            w.kv_str("action", "format_part");
            w.kv_str("device", &dev);
            w.kv_str("fstype", &fstype);
            w.kv_i64("exit_code", 0);
            w.kv_bool("applied_live", applied_live);
            w.kv_str("output", &output);
            w.kv_str("message", "外接分区格式化完成");
            w.end_obj();
            HttpResponse::json(200, w.into_string())
        }
        _ => HttpResponse::error_json(
            400,
            "VALIDATION_ERROR",
            "action must be mount, umount, set_global, add_share, del_share, restart, cifs_save, cifs_del, cifs_mount, cifs_umount, smart_info, or format_part",
            request_id,
        ),
    }
}

// ---------------------------------------------------------------------------
// Universal File Transfer (`/tmp/upload`) — replaces `luci-app-filetransfer`
// ---------------------------------------------------------------------------

struct UploadEntry {
    name: String,
    size_bytes: u64,
    mtime_sec: u64,
    is_apk: bool,
}

fn list_upload_dir(dir: &Path) -> Vec<UploadEntry> {
    let Ok(rd) = fs::read_dir(dir) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for ent in rd.flatten() {
        let name = ent.file_name().to_string_lossy().into_owned();
        if !is_safe_upload_filename(&name) {
            continue;
        }
        let Ok(ft) = ent.file_type() else { continue };
        if !ft.is_file() {
            continue;
        }
        let Ok(meta) = fs::symlink_metadata(ent.path()) else {
            continue;
        };
        let mtime_sec = meta
            .modified()
            .ok()
            .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
            .map(|d| d.as_secs())
            .unwrap_or(0);
        out.push(UploadEntry {
            is_apk: name.to_ascii_lowercase().ends_with(".apk"),
            name,
            size_bytes: meta.len(),
            mtime_sec,
        });
    }
    out.sort_by(|a, b| b.mtime_sec.cmp(&a.mtime_sec).then_with(|| a.name.cmp(&b.name)));
    out
}

fn render_filetransfer_list_json(
    dir: &Path,
    board: &BoardCapabilities,
    extra_action: Option<&str>,
    extra_name: Option<&str>,
    message: Option<&str>,
) -> String {
    let files = list_upload_dir(dir);
    let mut w = JsonWriter::with_capacity(512 + files.len() * 96);
    w.begin_obj();
    w.kv_bool("ok", true);
    w.kv_str("board_id", &board.board_id);
    w.kv_str("compatible", &board.compatible);
    w.kv_str("upload_dir", DEFAULT_UPLOAD_DIR);
    w.kv_u64("max_bytes", MAX_FILETRANSFER_BYTES as u64);
    w.kv_u64("count", files.len() as u64);
    if let Some(a) = extra_action {
        w.kv_str("action", a);
    }
    if let Some(n) = extra_name {
        w.kv_str("name", n);
    }
    if let Some(m) = message {
        w.kv_str("message", m);
    }
    w.key_arr("files");
    for f in &files {
        w.begin_obj();
        w.kv_str("name", &f.name);
        w.kv_u64("size_bytes", f.size_bytes);
        w.kv_u64("mtime_sec", f.mtime_sec);
        w.kv_bool("is_apk", f.is_apk);
        w.end_obj();
    }
    w.end_arr();
    w.end_obj();
    w.into_string()
}

/// `GET /api/services/filetransfer` — list `/tmp/upload` files or download `?download=<name>`.
pub fn handle_services_filetransfer_get(
    req: &HttpRequest,
    sysroot: Option<&Path>,
    board: &BoardCapabilities,
    request_id: &str,
) -> HttpResponse {
    let upload_dir = resolve_in_sysroot(sysroot, DEFAULT_UPLOAD_DIR);
    let _ = fs::create_dir_all(&upload_dir);
    let _ = fs::set_permissions(&upload_dir, fs::Permissions::from_mode(0o755));

    if let Some(name) = req.query_param_decoded("download") {
        let trimmed = name.trim();
        if !is_safe_upload_filename(trimmed) {
            return HttpResponse::error_json(
                400,
                "VALIDATION_ERROR",
                "invalid download filename",
                request_id,
            );
        }
        let target = upload_dir.join(trimmed);
        let Ok(meta) = fs::symlink_metadata(&target) else {
            return HttpResponse::error_json(404, "NOT_FOUND", "file not found", request_id);
        };
        if !meta.file_type().is_file() {
            return HttpResponse::error_json(400, "VALIDATION_ERROR", "not a regular file", request_id);
        }
        if meta.len() > MAX_FILETRANSFER_BYTES as u64 {
            return HttpResponse::error_json(
                413,
                "PAYLOAD_TOO_LARGE",
                "file exceeds 16 MiB download limit",
                request_id,
            );
        }
        match fs::read(&target) {
            Ok(bytes) => {
                let ascii_safe: String = trimmed
                    .chars()
                    .map(|c| {
                        if c.is_ascii_graphic()
                            && !matches!(c, '"' | '\\' | ';')
                        {
                            c
                        } else {
                            '_'
                        }
                    })
                    .collect();
                let mut rfc5987 = String::with_capacity(trimmed.len() * 3);
                for b in trimmed.as_bytes() {
                    if b.is_ascii_alphanumeric() || matches!(*b, b'-' | b'_' | b'.' | b'~') {
                        rfc5987.push(*b as char);
                    } else {
                        rfc5987.push_str(&format!("%{:02X}", b));
                    }
                }
                return HttpResponse::binary(200, bytes)
                    .with_header("Content-Type", "application/octet-stream")
                    .with_header(
                        "Content-Disposition",
                        format!("attachment; filename=\"{ascii_safe}\"; filename*=UTF-8''{rfc5987}"),
                    );
            }
            Err(e) => {
                return HttpResponse::error_json(
                    500,
                    "IO_ERROR",
                    &format!("failed reading file: {e}"),
                    request_id,
                );
            }
        }
    }

    HttpResponse::json(
        200,
        render_filetransfer_list_json(&upload_dir, board, None, None, None),
    )
}

/// `POST /api/services/filetransfer` — upload raw binary (`?filename=<name>`, `<= 16 MiB`),
/// delete (`{ action: "delete", name }`), or install local APK (`{ action: "install_apk", name }`).
pub fn handle_services_filetransfer_post(
    req: &HttpRequest,
    sysroot: Option<&Path>,
    board: &BoardCapabilities,
    request_id: &str,
) -> HttpResponse {
    let _guard = FILETRANSFER_LOCK.lock().unwrap();
    let upload_dir = resolve_in_sysroot(sysroot, DEFAULT_UPLOAD_DIR);
    if let Err(e) = fs::create_dir_all(&upload_dir) {
        return HttpResponse::error_json(
            500,
            "IO_ERROR",
            &format!("failed creating /tmp/upload: {e}"),
            request_id,
        );
    }
    let _ = fs::set_permissions(&upload_dir, fs::Permissions::from_mode(0o755));

    // Branch 1: Raw binary upload via `?filename=<name>` (or `?name=<name>`).
    if let Some(raw_name) = req
        .query_param_decoded("filename")
        .or_else(|| req.query_param_decoded("name"))
    {
        let fname = raw_name.trim();
        if !is_safe_upload_filename(fname) {
            return HttpResponse::error_json(
                400,
                "VALIDATION_ERROR",
                "invalid upload filename (single segment only, no /, \\, .., or leading dot)",
                request_id,
            );
        }
        if req.body.len() > MAX_FILETRANSFER_BYTES {
            return HttpResponse::error_json(
                413,
                "PAYLOAD_TOO_LARGE",
                "file upload exceeds 16 MiB",
                request_id,
            );
        }
        if sysroot.is_none() {
            if let Some(avail) = fs_avail_bytes(&upload_dir) {
                let needed = (req.body.len() as u64).saturating_add(MIN_UPLOAD_TMPFS_HEADROOM_BYTES);
                if avail < needed {
                    return HttpResponse::error_json(
                        507,
                        "INSUFFICIENT_STORAGE",
                        "insufficient free space in /tmp for upload",
                        request_id,
                    );
                }
            }
        }
        let target = upload_dir.join(fname);
        if let Err(e) = write_atomic_mode(&target, &req.body, 0o644) {
            return HttpResponse::error_json(500, "IO_ERROR", &e, request_id);
        }
        return HttpResponse::json(
            200,
            render_filetransfer_list_json(
                &upload_dir,
                board,
                Some("upload"),
                Some(fname),
                Some(&format!("文件 {fname} 已上传至 /tmp/upload")),
            ),
        );
    }

    // Branch 2: JSON control actions (`delete` | `install_apk`).
    let body = String::from_utf8_lossy(&req.body);
    let action = extract_json_string(&body, "action")
        .unwrap_or_default()
        .trim()
        .to_ascii_lowercase();
    let name = extract_json_string(&body, "name")
        .or_else(|| extract_json_string(&body, "filename"))
        .unwrap_or_default()
        .trim()
        .to_string();

    if !is_safe_upload_filename(&name) {
        return HttpResponse::error_json(
            400,
            "VALIDATION_ERROR",
            "invalid filename",
            request_id,
        );
    }
    let target = upload_dir.join(&name);

    match action.as_str() {
        "delete" => {
            let Ok(meta) = fs::symlink_metadata(&target) else {
                return HttpResponse::error_json(404, "NOT_FOUND", "file not found", request_id);
            };
            if !meta.file_type().is_file() {
                return HttpResponse::error_json(
                    400,
                    "VALIDATION_ERROR",
                    "not a regular file",
                    request_id,
                );
            }
            if let Err(e) = fs::remove_file(&target) {
                return HttpResponse::error_json(
                    500,
                    "IO_ERROR",
                    &format!("failed deleting file: {e}"),
                    request_id,
                );
            }
            HttpResponse::json(
                200,
                render_filetransfer_list_json(
                    &upload_dir,
                    board,
                    Some("delete"),
                    Some(&name),
                    Some(&format!("已删除文件 {name}")),
                ),
            )
        }
        "install_apk" => {
            if !name.to_ascii_lowercase().ends_with(".apk") {
                return HttpResponse::error_json(
                    400,
                    "VALIDATION_ERROR",
                    "仅允许安装 .apk 软件包文件",
                    request_id,
                );
            }
            let Ok(meta) = fs::symlink_metadata(&target) else {
                return HttpResponse::error_json(
                    404,
                    "NOT_FOUND",
                    "apk file not found",
                    request_id,
                );
            };
            if !meta.file_type().is_file() {
                return HttpResponse::error_json(
                    400,
                    "VALIDATION_ERROR",
                    "apk target is not a regular file",
                    request_id,
                );
            }
            let (exit_code, output, applied_live) = if sysroot.is_none() {
                let target_s = target.to_string_lossy().into_owned();
                match run_capture_both_clean(
                    "/usr/bin/apk",
                    &["add", "--allow-untrusted", &target_s],
                ) {
                    Ok((c, out)) => (c, out, true),
                    Err(e) => return HttpResponse::error_json(500, "APK_ERROR", &e, request_id),
                }
            } else {
                (0, format!("OK: offline sysroot installed {name}"), false)
            };

            if exit_code != 0 {
                let detail = output.trim();
                let msg = if detail.is_empty() {
                    format!("本地 APK 安装失败 (exit {exit_code})")
                } else {
                    format!("本地 APK 安装失败 (exit {exit_code}): {detail}")
                };
                return HttpResponse::error_json(500, "APK_ERROR", &msg, request_id);
            }

            let mut w = JsonWriter::with_capacity(output.len() + 256);
            w.begin_obj();
            w.kv_bool("ok", true);
            w.kv_str("board_id", &board.board_id);
            w.kv_str("compatible", &board.compatible);
            w.kv_str("action", "install_apk");
            w.kv_str("name", &name);
            w.kv_i64("exit_code", 0);
            w.kv_bool("applied_live", applied_live);
            w.kv_str("output", &output);
            w.kv_str("message", "本地 APK 安装完成");
            w.end_obj();
            HttpResponse::json(200, w.into_string())
        }
        _ => HttpResponse::error_json(
            400,
            "VALIDATION_ERROR",
            "action must be delete or install_apk (or pass ?filename= for raw upload)",
            request_id,
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;

    fn make_req(body: &str) -> HttpRequest {
        HttpRequest {
            method: "POST".to_string(),
            target: "/api/services/storage".to_string(),
            path: "/api/services/storage".to_string(),
            query: String::new(),
            headers: BTreeMap::new(),
            body: body.as_bytes().to_vec(),
        }
    }

    #[test]
    fn storage_ksmbd_disks_mounts_shares_crud_and_path_traversal_guards() {
        let dir = PathBuf::from(format!("/tmp/ferro_storage_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(dir.join("etc/config")).unwrap();
        fs::create_dir_all(dir.join("proc/2222")).unwrap();
        fs::create_dir_all(dir.join("usr/sbin")).unwrap();
        fs::create_dir_all(dir.join("tmp")).unwrap();

        fs::write(dir.join("usr/sbin/ksmbd.mountd"), b"stub").unwrap();
        fs::write(dir.join("proc/2222/comm"), "ksmbd.mountd\n").unwrap();
        fs::write(
            dir.join("proc/mounts"),
            "/dev/sda1 /mnt/usb1 ext4 rw,relatime 0 0\n\
             tmpfs /tmp tmpfs rw 0 0\n",
        )
        .unwrap();
        fs::write(
            dir.join("tmp/lsblk.txt"),
            "NAME=\"mtdblock8\" SIZE=\"486539264\" FSTYPE=\"ubi\" LABEL=\"\" MODEL=\"\" MOUNTPOINT=\"\" TYPE=\"disk\"\n\
             NAME=\"sda1\" SIZE=\"64424509440\" FSTYPE=\"ext4\" LABEL=\"USB64\" MODEL=\"SanDisk\" MOUNTPOINT=\"/mnt/usb1\" TYPE=\"part\"\n",
        )
        .unwrap();
        fs::write(
            dir.join("etc/config/ksmbd"),
            "config globals\n\toption workgroup 'WORKGROUP'\n\toption description 'Ksmbd on OpenWrt'\n",
        )
        .unwrap();

        let board = BoardCapabilities::g100s_17n3();
        let g0 = handle_services_storage_get(Some(&dir), &board);
        assert_eq!(g0.status, 200);
        let s0 = String::from_utf8_lossy(&g0.body);
        assert!(s0.contains("\"device\":\"/dev/sda1\""));
        assert!(!s0.contains("mtdblock8"), "internal MTD must be filtered out");
        assert!(s0.contains("\"running\":true"));
        assert!(s0.contains("\"receipt\":{"));

        // Guard against traversal & dangerous share paths.
        assert_eq!(
            handle_services_storage_post(
                &make_req("{\"action\":\"mount\",\"device\":\"/dev/sda1\",\"mountpoint\":\"/mnt/../etc\"}"),
                Some(&dir),
                &board,
                "r1"
            )
            .status,
            400
        );
        assert_eq!(
            handle_services_storage_post(
                &make_req("{\"action\":\"add_share\",\"name\":\"bad\",\"path\":\"/etc\"}"),
                Some(&dir),
                &board,
                "r2"
            )
            .status,
            400
        );
        for forbidden_p in ["/overlay", "/overlay/upper", "/root", "/var", "/var/log", "/bin", "/usr/bin", "/mnt/../etc"] {
            assert!(!is_safe_share_path(forbidden_p), "{forbidden_p} must be rejected");
        }
        fs::create_dir_all(dir.join("mnt/usb1")).unwrap();
        fs::create_dir_all(dir.join("overlay")).unwrap();
        std::os::unix::fs::symlink(dir.join("overlay"), dir.join("mnt/escape_link")).unwrap();
        assert_eq!(
            handle_services_storage_post(
                &make_req("{\"action\":\"add_share\",\"name\":\"sym\",\"path\":\"/mnt/escape_link/sub\"}"),
                Some(&dir),
                &board,
                "r2sym"
            )
            .status,
            400
        );
        // Switching share to guest_ok=true clears legacy users option.
        assert_eq!(
            handle_services_storage_post(
                &make_req("{\"action\":\"add_share\",\"name\":\"Priv\",\"path\":\"/mnt/usb1\",\"guest_ok\":false,\"users\":\"alice\"}"),
                Some(&dir),
                &board,
                "r2u1"
            )
            .status,
            200
        );
        let p_guest = handle_services_storage_post(
            &make_req("{\"action\":\"add_share\",\"name\":\"Priv\",\"path\":\"/mnt/usb1\",\"guest_ok\":true,\"users\":\"alice\"}"),
            Some(&dir),
            &board,
            "r2u2",
        );
        assert_eq!(p_guest.status, 200);
        assert!(String::from_utf8_lossy(&p_guest.body).contains("\"users\":\"\""));
        assert_eq!(
            handle_services_storage_post(
                &make_req("{\"action\":\"del_share\",\"name\":\"Priv\"}"),
                Some(&dir),
                &board,
                "r2u3"
            )
            .status,
            200
        );

        // Update global + add share + delete share roundtrip.
        let p_glob = handle_services_storage_post(
            &make_req(
                "{\"action\":\"set_global\",\"enabled\":true,\"workgroup\":\"HOME\",\"name\":\"G100S-NAS\",\"description\":\"Ferro NAS\",\"interface\":\"lan\"}",
            ),
            Some(&dir),
            &board,
            "r3",
        );
        assert_eq!(p_glob.status, 200);
        assert!(String::from_utf8_lossy(&p_glob.body).contains("\"workgroup\":\"HOME\""));

        let p_add = handle_services_storage_post(
            &make_req(
                "{\"action\":\"add_share\",\"name\":\"Media\",\"path\":\"/mnt/usb1/media\",\"read_only\":false,\"guest_ok\":true,\"browseable\":true}",
            ),
            Some(&dir),
            &board,
            "r4",
        );
        assert_eq!(p_add.status, 200);
        let s_add = String::from_utf8_lossy(&p_add.body);
        assert!(s_add.contains("\"name\":\"Media\""));
        assert!(s_add.contains("\"path\":\"/mnt/usb1/media\""));

        let p_del = handle_services_storage_post(
            &make_req("{\"action\":\"del_share\",\"name\":\"Media\"}"),
            Some(&dir),
            &board,
            "r5",
        );
        assert_eq!(p_del.status, 200);
        assert!(!String::from_utf8_lossy(&p_del.body).contains("\"name\":\"Media\""));

        // CIFS remote mount CRUD + password redaction + 0600 file perms.
        fs::write(dir.join("proc/filesystems"), "nodev\tcifs\n\text4\n").unwrap();
        let p_cifs = handle_services_storage_post(
            &make_req(
                "{\"action\":\"cifs_save\",\"server\":\"192.168.10.200\",\"share\":\"movies\",\"mountpoint\":\"/mnt/nas_movies\",\"username\":\"nasuser\",\"password\":\"NasPass!88\",\"smbver\":\"3.0\",\"iocharset\":\"utf8\",\"mode\":\"rw\"}",
            ),
            Some(&dir),
            &board,
            "r6",
        );
        assert_eq!(p_cifs.status, 200);
        let s_cifs = String::from_utf8_lossy(&p_cifs.body);
        assert!(s_cifs.contains("\"cifs_supported\":true"));
        assert!(s_cifs.contains("\"server\":\"192.168.10.200\""));
        assert!(s_cifs.contains("\"has_password\":true"));
        assert!(!s_cifs.contains("NasPass!88"), "CIFS password must never leak");
        assert_eq!(
            fs::metadata(dir.join("etc/config/cifs")).unwrap().permissions().mode() & 0o777,
            0o600
        );
        // Edit without password preserves existing password; clear_password=true removes it.
        let p_cifs_keep = handle_services_storage_post(
            &make_req(
                "{\"action\":\"cifs_save\",\"server\":\"192.168.10.200\",\"share\":\"movies\",\"mountpoint\":\"/mnt/nas_movies\",\"username\":\"nasuser\",\"smbver\":\"3.0\",\"mode\":\"ro\"}",
            ),
            Some(&dir),
            &board,
            "r6b",
        );
        assert_eq!(p_cifs_keep.status, 200);
        assert!(String::from_utf8_lossy(&p_cifs_keep.body).contains("\"has_password\":true"));
        let p_cifs_clr = handle_services_storage_post(
            &make_req(
                "{\"action\":\"cifs_save\",\"server\":\"192.168.10.200\",\"share\":\"movies\",\"mountpoint\":\"/mnt/nas_movies\",\"username\":\"nasuser\",\"clear_password\":true,\"smbver\":\"3.0\",\"mode\":\"rw\"}",
            ),
            Some(&dir),
            &board,
            "r6c",
        );
        assert_eq!(p_cifs_clr.status, 200);
        assert!(String::from_utf8_lossy(&p_cifs_clr.body).contains("\"has_password\":false"));
        assert_eq!(
            handle_services_storage_post(
                &make_req(
                    "{\"action\":\"cifs_save\",\"id\":\"cifs_a\",\"server\":\"192.168.10.200\",\"share\":\"movies\",\"mountpoint\":\"/mnt/nas_a\",\"smbver\":\"3.0\",\"mode\":\"rw\"}"
                ),
                Some(&dir),
                &board,
                "r6d"
            )
            .status,
            200
        );
        assert_eq!(
            handle_services_storage_post(
                &make_req(
                    "{\"action\":\"cifs_save\",\"id\":\"cifs_a\",\"server\":\"192.168.10.200\",\"share\":\"movies\",\"mountpoint\":\"/mnt/nas_movies\",\"smbver\":\"3.0\",\"mode\":\"rw\"}"
                ),
                Some(&dir),
                &board,
                "r6e"
            )
            .status,
            409
        );
        assert_eq!(
            handle_services_storage_post(
                &make_req("{\"action\":\"cifs_del\",\"id\":\"cifs_a\"}"),
                Some(&dir),
                &board,
                "r6f"
            )
            .status,
            200
        );
        assert_eq!(
            handle_services_storage_post(
                &make_req("{\"action\":\"cifs_mount\",\"mountpoint\":\"/mnt/nas_movies\"}"),
                Some(&dir),
                &board,
                "r7"
            )
            .status,
            200
        );
        assert_eq!(
            handle_services_storage_post(
                &make_req("{\"action\":\"cifs_del\",\"mountpoint\":\"/mnt/nas_movies\"}"),
                Some(&dir),
                &board,
                "r8"
            )
            .status,
            200
        );

        // SMART info parsing + whitelist enforcement.
        fs::write(
            dir.join("tmp/smartctl.txt"),
            "SMART overall-health self-assessment test result: PASSED\n\
             9 Power_On_Hours          0x0032   099   099   000    Old_age   Always       -       1420\n\
             194 Temperature_Celsius     0x0022   062   055   000    Old_age   Always       -       38\n",
        )
        .unwrap();
        let sm = handle_services_storage_post(
            &make_req("{\"action\":\"smart_info\",\"device\":\"/dev/sda1\"}"),
            Some(&dir),
            &board,
            "r9",
        );
        assert_eq!(sm.status, 200);
        let sms = String::from_utf8_lossy(&sm.body);
        assert!(sms.contains("\"device\":\"/dev/sda\""));
        assert!(sms.contains("\"health\":\"passed\""));
        assert!(sms.contains("\"passed\":true"));
        assert!(sms.contains("\"temperature_c\":38"));
        assert!(sms.contains("\"power_on_hours\":1420"));
        assert_eq!(
            handle_services_storage_post(
                &make_req("{\"action\":\"smart_info\",\"device\":\"/dev/mtdblock8\"}"),
                Some(&dir),
                &board,
                "r10"
            )
            .status,
            400
        );

        // Safe USB partition format guards: require FORMAT, reject mtd/mmcblk/whole disk/mounted sda1, allow unmounted sdb1.
        assert_eq!(
            handle_services_storage_post(
                &make_req("{\"action\":\"format_part\",\"device\":\"/dev/sdb1\",\"fstype\":\"ext4\",\"confirm\":\"yes\"}"),
                Some(&dir),
                &board,
                "r11"
            )
            .status,
            400
        );
        for forbidden in ["/dev/mtdblock8", "/dev/ubi0_0", "/dev/zram0", "/dev/mmcblk0p1", "/dev/sdb"] {
            assert_eq!(
                handle_services_storage_post(
                    &make_req(&format!("{{\"action\":\"format_part\",\"device\":\"{forbidden}\",\"fstype\":\"ext4\",\"confirm\":\"FORMAT\"}}")),
                    Some(&dir),
                    &board,
                    "r12"
                )
                .status,
                400,
                "forbidden device {forbidden} must be blocked"
            );
        }
        // Mounted /dev/sda1 MUST be refused with 409 CONFLICT.
        assert_eq!(
            handle_services_storage_post(
                &make_req("{\"action\":\"format_part\",\"device\":\"/dev/sda1\",\"fstype\":\"ext4\",\"confirm\":\"FORMAT\"}"),
                Some(&dir),
                &board,
                "r13"
            )
            .status,
            409
        );
        // Unmounted /dev/sdb1 with confirm=FORMAT succeeds cleanly.
        let fmt_ok = handle_services_storage_post(
            &make_req("{\"action\":\"format_part\",\"device\":\"/dev/sdb1\",\"fstype\":\"btrfs\",\"confirm\":\"FORMAT\"}"),
            Some(&dir),
            &board,
            "r14",
        );
        assert_eq!(fmt_ok.status, 200);
        assert!(String::from_utf8_lossy(&fmt_ok.body).contains("\"fstype\":\"btrfs\""));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn filetransfer_upload_list_download_install_apk_delete_and_traversal_guards() {
        let dir = PathBuf::from(format!("/tmp/ferro_ft_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let board = BoardCapabilities::g100s_17n3();

        // 1. Traversal / hidden filename rejected.
        let bad_up = HttpRequest {
            method: "POST".to_string(),
            target: "/api/services/filetransfer?filename=../evil.apk".to_string(),
            path: "/api/services/filetransfer".to_string(),
            query: "filename=../evil.apk".to_string(),
            headers: BTreeMap::new(),
            body: b"bad".to_vec(),
        };
        assert_eq!(
            handle_services_filetransfer_post(&bad_up, Some(&dir), &board, "ft1").status,
            400
        );

        // 2. Upload valid .apk file.
        let ok_up = HttpRequest {
            method: "POST".to_string(),
            target: "/api/services/filetransfer?filename=demo-tool.apk".to_string(),
            path: "/api/services/filetransfer".to_string(),
            query: "filename=demo-tool.apk".to_string(),
            headers: BTreeMap::new(),
            body: b"APK_TEST_BYTES_12345".to_vec(),
        };
        let r_up = handle_services_filetransfer_post(&ok_up, Some(&dir), &board, "ft2");
        assert_eq!(r_up.status, 200);
        let s_up = String::from_utf8_lossy(&r_up.body);
        assert!(s_up.contains("\"name\":\"demo-tool.apk\""));
        assert!(s_up.contains("\"is_apk\":true"));
        assert!(s_up.contains("\"size_bytes\":20"));

        // 3. List & download return exact uploaded bytes.
        let dl_req = HttpRequest {
            method: "GET".to_string(),
            target: "/api/services/filetransfer?download=demo-tool.apk".to_string(),
            path: "/api/services/filetransfer".to_string(),
            query: "download=demo-tool.apk".to_string(),
            headers: BTreeMap::new(),
            body: Vec::new(),
        };
        let r_dl = handle_services_filetransfer_get(&dl_req, Some(&dir), &board, "ft3");
        assert_eq!(r_dl.status, 200);
        assert_eq!(r_dl.body, b"APK_TEST_BYTES_12345");

        // 4. Install local .apk succeeds in offline sysroot; non-.apk & symlink rejected.
        let inst_req = HttpRequest {
            method: "POST".to_string(),
            target: "/api/services/filetransfer".to_string(),
            path: "/api/services/filetransfer".to_string(),
            query: String::new(),
            headers: BTreeMap::new(),
            body: b"{\"action\":\"install_apk\",\"name\":\"demo-tool.apk\"}".to_vec(),
        };
        let r_inst = handle_services_filetransfer_post(&inst_req, Some(&dir), &board, "ft4");
        assert_eq!(r_inst.status, 200);
        assert!(String::from_utf8_lossy(&r_inst.body).contains("\"exit_code\":0"));

        let bad_ext_req = HttpRequest {
            method: "POST".to_string(),
            target: "/api/services/filetransfer".to_string(),
            path: "/api/services/filetransfer".to_string(),
            query: String::new(),
            headers: BTreeMap::new(),
            body: b"{\"action\":\"install_apk\",\"name\":\"not-an-apk.txt\"}".to_vec(),
        };
        assert_eq!(
            handle_services_filetransfer_post(&bad_ext_req, Some(&dir), &board, "ft4b").status,
            400
        );

        std::os::unix::fs::symlink(
            dir.join("tmp/upload/demo-tool.apk"),
            dir.join("tmp/upload/evil-link.apk"),
        )
        .unwrap();
        let sym_dl = HttpRequest {
            method: "GET".to_string(),
            target: "/api/services/filetransfer?download=evil-link.apk".to_string(),
            path: "/api/services/filetransfer".to_string(),
            query: "download=evil-link.apk".to_string(),
            headers: BTreeMap::new(),
            body: Vec::new(),
        };
        assert_eq!(
            handle_services_filetransfer_get(&sym_dl, Some(&dir), &board, "ft4c").status,
            400
        );
        let sym_inst = HttpRequest {
            method: "POST".to_string(),
            target: "/api/services/filetransfer".to_string(),
            path: "/api/services/filetransfer".to_string(),
            query: String::new(),
            headers: BTreeMap::new(),
            body: b"{\"action\":\"install_apk\",\"name\":\"evil-link.apk\"}".to_vec(),
        };
        assert_eq!(
            handle_services_filetransfer_post(&sym_inst, Some(&dir), &board, "ft4d").status,
            400
        );

        // 5. Delete removes uploaded file cleanly.
        let del_req = HttpRequest {
            method: "POST".to_string(),
            target: "/api/services/filetransfer".to_string(),
            path: "/api/services/filetransfer".to_string(),
            query: String::new(),
            headers: BTreeMap::new(),
            body: b"{\"action\":\"delete\",\"name\":\"demo-tool.apk\"}".to_vec(),
        };
        let r_del = handle_services_filetransfer_post(&del_req, Some(&dir), &board, "ft5");
        assert_eq!(r_del.status, 200);
        assert!(!dir.join("tmp/upload/demo-tool.apk").exists());

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn ksmbd_md4_and_nt_hash_match_rfc1320_and_ksmbd_tools_vectors() {
        let hex = |bytes: [u8; 16]| -> String {
            let mut s = String::with_capacity(32);
            for b in bytes {
                s.push_str(&format!("{b:02x}"));
            }
            s
        };
        // RFC 1320 MD4 official test suite
        assert_eq!(hex(md4_digest(b"")), "31d6cfe0d16ae931b73c59d7e0c089c0");
        assert_eq!(hex(md4_digest(b"a")), "bde52cb31de33e46245e05fbdbd6fb24");
        assert_eq!(hex(md4_digest(b"abc")), "a448017aaf21d8525fc10ae87aa6729d");
        assert_eq!(hex(md4_digest(b"message digest")), "d9130a8164549fe818874806e1c7014b");
        assert_eq!(
            hex(md4_digest(b"abcdefghijklmnopqrstuvwxyz")),
            "d79e1c308aa5bbcdeea8ed63df412da9"
        );
        assert_eq!(
            hex(md4_digest(b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789")),
            "043f8582f241db351ce627e153e7f0e4"
        );
        assert_eq!(
            hex(md4_digest(
                b"12345678901234567890123456789012345678901234567890123456789012345678901234567890"
            )),
            "e33b4ddc9c38f2199c3e7b164fcc0536"
        );

        // NTLM / ksmbdpwd.db Base64(MD4(UTF-16LE(pw))) vectors
        assert_eq!(ksmbd_nt_hash_b64(""), "MdbP4NFq6TG3PFnX4MCJwA==");
        assert_eq!(ksmbd_nt_hash_b64("password"), "iEb36u6PsRetBr3YMLdYbA==");
        assert_eq!(ksmbd_nt_hash_b64("SecREt01"), "zQbKfH4QyZsdM7dIWi7YCA==");
        // Non-ASCII UTF-8 produces valid 24-char Base64 without panicking
        let utf8_hash = ksmbd_nt_hash_b64("铁核密码#60");
        assert_eq!(utf8_hash.len(), 24);
        assert!(utf8_hash.ends_with("=="));
    }

    #[test]
    fn ksmbd_smb_username_and_password_validation_guards() {
        for ok in ["root", "alice", "bob_1", "user.name", "nas-01", "A0_.-z"] {
            assert!(is_valid_smb_username(ok), "{ok} should be valid");
        }
        for bad in [
            "",
            "-evil",
            ".",
            "..",
            "alice bob",
            "alice:bob",
            "alice;id",
            "alice$(id)",
            "alice`id`",
            "alice/bob",
            "alice\\bob",
            "alice\nbob",
            "alice\0bob",
            "用户名",
            &"a".repeat(33),
        ] {
            assert!(!is_valid_smb_username(bad), "{bad:?} must be rejected");
        }

        assert_eq!(
            parse_smb_users("alice, bob_1, alice").unwrap(),
            vec!["alice".to_string(), "bob_1".to_string()]
        );
        assert!(parse_smb_users("alice,-bad").is_err());
        assert!(parse_smb_users("alice;rm -rf /").is_err());
        assert!(parse_smb_users("alice bob").is_err());

        assert!(validate_smb_password("").is_ok());
        assert!(validate_smb_password("a").is_ok());
        assert!(validate_smb_password("P@ss word 123!").is_ok());
        assert!(validate_smb_password(&"x".repeat(128)).is_ok());
        assert!(validate_smb_password(&"x".repeat(129)).is_err());
        assert!(validate_smb_password("bad\0pw").is_err());
        assert!(validate_smb_password("bad\npw").is_err());
        assert!(validate_smb_password("bad\rpw").is_err());
        assert!(validate_smb_password("bad\tpw").is_err());
        assert!(validate_smb_password("bad\x1bpw").is_err());
        assert!(validate_smb_password("bad\x7fpw").is_err());
    }

    #[test]
    fn ksmbd_share_password_sysroot_roundtrip_and_zero_leak() {
        let dir = PathBuf::from(format!("/tmp/ferro_ksmbd_pw_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(dir.join("etc/config")).unwrap();
        fs::create_dir_all(dir.join("etc/ksmbd")).unwrap();
        fs::create_dir_all(dir.join("mnt/usb1")).unwrap();
        fs::write(
            dir.join("etc/config/ksmbd"),
            "config globals\n\toption workgroup 'WORKGROUP'\n",
        )
        .unwrap();
        // Pre-seed mock ksmbdpwd.db with one existing user & one corrupt empty-hash line.
        fs::write(
            dir.join("etc/ksmbd/ksmbdpwd.db"),
            "existing:iEb36u6PsRetBr3YMLdYbA==\nbroken:\n",
        )
        .unwrap();

        let board = BoardCapabilities::g100s_17n3();

        // 1. Reject invalid username, control chars in password, password on guest share,
        //    and password with empty users BEFORE writing anything.
        for bad_body in [
            r#"{"action":"add_share","name":"Priv","path":"/mnt/usb1","guest_ok":false,"users":"-evil","password":"GoodPass1"}"#,
            r#"{"action":"add_share","name":"Priv","path":"/mnt/usb1","guest_ok":false,"users":"alice;id","password":"GoodPass1"}"#,
            r#"{"action":"add_share","name":"Priv","path":"/mnt/usb1","guest_ok":false,"users":"alice","password":"bad\npass"}"#,
            r#"{"action":"add_share","name":"Priv","path":"/mnt/usb1","guest_ok":true,"users":"alice","password":"GoodPass1"}"#,
            r#"{"action":"add_share","name":"Priv","path":"/mnt/usb1","guest_ok":false,"users":"","password":"GoodPass1"}"#,
        ] {
            let r = handle_services_storage_post(&make_req(bad_body), Some(&dir), &board, "pw_bad");
            assert_eq!(r.status, 400, "must reject {bad_body}");
            let txt = String::from_utf8_lossy(&r.body);
            assert!(!txt.contains("GoodPass1"), "error must never echo password");
            assert!(!txt.contains("bad\npass"), "error must never echo password");
        }

        // 2. Create share referencing pre-seeded `existing` user without password -> has_password=true.
        let r_pre = handle_services_storage_post(
            &make_req(
                r#"{"action":"add_share","name":"Pre","path":"/mnt/usb1","guest_ok":false,"users":"existing"}"#,
            ),
            Some(&dir),
            &board,
            "pw_pre",
        );
        assert_eq!(r_pre.status, 200);
        let s_pre = String::from_utf8_lossy(&r_pre.body);
        assert!(s_pre.contains("\"has_password\":true"), "{s_pre}");
        assert!(s_pre.contains("\"has_user\":true"), "{s_pre}");
        assert!(!s_pre.contains("iEb36u6PsRetBr3YMLdYbA=="), "hash must never leak in GET/POST JSON");

        // 3. Create share with new users `alice, bob` and password -> writes ksmbdpwd.db (0600)
        //    atomically alongside /etc/config/ksmbd and NEVER leaks plaintext or hash!
        let r_set = handle_services_storage_post(
            &make_req(
                r#"{"action":"add_share","name":"Vault","path":"/mnt/usb1","guest_ok":false,"users":"alice, bob","password":"password"}"#,
            ),
            Some(&dir),
            &board,
            "pw_set",
        );
        assert_eq!(r_set.status, 200);
        let s_set = String::from_utf8_lossy(&r_set.body);
        assert!(s_set.contains("\"users\":\"alice,bob\""), "{s_set}");
        assert!(s_set.contains("\"has_password\":true"), "{s_set}");
        assert!(s_set.contains("\"pwddb_users\":[\"alice\",\"bob\",\"existing\"]"), "{s_set}");
        assert!(!s_set.contains("\"password\""), "plaintext password key must not echo");
        assert!(!s_set.contains("iEb36u6PsRetBr3YMLdYbA=="), "NT hash must never leak in JSON");

        let db_path = dir.join("etc/ksmbd/ksmbdpwd.db");
        assert_eq!(fs::metadata(&db_path).unwrap().permissions().mode() & 0o777, 0o600);
        let db_content = fs::read_to_string(&db_path).unwrap();
        assert!(db_content.contains("alice:iEb36u6PsRetBr3YMLdYbA==\n"));
        assert!(db_content.contains("bob:iEb36u6PsRetBr3YMLdYbA==\n"));
        assert!(db_content.contains("existing:iEb36u6PsRetBr3YMLdYbA==\n"));

        // 4. Update existing user's password (verifying upsert works — PR #40 `-a` bug fixed!)
        let r_upd = handle_services_storage_post(
            &make_req(
                r#"{"action":"add_share","name":"Vault","path":"/mnt/usb1","guest_ok":false,"users":"alice","password":"SecREt01"}"#,
            ),
            Some(&dir),
            &board,
            "pw_upd",
        );
        assert_eq!(r_upd.status, 200);
        let db_after_upd = fs::read_to_string(&db_path).unwrap();
        assert!(db_after_upd.contains("alice:zQbKfH4QyZsdM7dIWi7YCA==\n"));
        assert!(!String::from_utf8_lossy(&r_upd.body).contains("SecREt01"));

        // 5. Edit share with empty password preserves existing hash untouched.
        let r_keep = handle_services_storage_post(
            &make_req(
                r#"{"action":"add_share","name":"Vault","path":"/mnt/usb1","read_only":true,"guest_ok":false,"users":"alice","password":""}"#,
            ),
            Some(&dir),
            &board,
            "pw_keep",
        );
        assert_eq!(r_keep.status, 200);
        assert!(fs::read_to_string(&db_path)
            .unwrap()
            .contains("alice:zQbKfH4QyZsdM7dIWi7YCA==\n"));

        // 6. GET /api/services/storage reports has_password=false when user is not in ksmbdpwd.db.
        let r_miss = handle_services_storage_post(
            &make_req(
                r#"{"action":"add_share","name":"NoPwd","path":"/mnt/usb1","guest_ok":false,"users":"ghost"}"#,
            ),
            Some(&dir),
            &board,
            "pw_miss",
        );
        assert_eq!(r_miss.status, 200);
        let g = handle_services_storage_get(Some(&dir), &board);
        assert_eq!(g.status, 200);
        let gs = String::from_utf8_lossy(&g.body);
        assert!(gs.contains("\"name\":\"NoPwd\""));
        assert!(gs.contains("\"users\":\"ghost\",\"has_password\":false,\"has_user\":false"));
        assert!(!gs.contains("zQbKfH4QyZsdM7dIWi7YCA=="));
        assert!(!gs.contains("SecREt01"));

        let _ = fs::remove_dir_all(&dir);
    }
}
