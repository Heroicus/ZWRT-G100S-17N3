// SPDX-License-Identifier: GPL-2.0-only
//! Hardware board, MTD flash layout (`compat_version`), and RAM headroom guard detection.

use std::fs;
use std::path::{Path, PathBuf};

use crate::semver::detect_current_version;

/// Required free RAM headroom above firmware image size (48 MiB for `/tmp` tmpfs + sysupgrade stage2 ramroot).
pub const RAM_GUARD_HEADROOM_BYTES: u64 = 48 * 1024 * 1024;
/// Fixed kernel MTD partition size across supported ZX279133 boards (16 MiB).
pub const KERNEL_PARTITION_BYTES: u64 = 16 * 1024 * 1024;
/// Hard FIT kernel image ceiling enforced by U-Boot / `zte-g100-image.sh` (15 MiB).
pub const FIT_HARD_LIMIT_BYTES: u64 = 15 * 1024 * 1024;

/// Physical NAND/UBI flash layout class determining firmware rollback capability.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FlashTopology {
    /// Production three-board single-UBI layout (no separate rescue partition).
    /// Once sysupgrade removes old `rootfs`/`rootfs_data` volumes, automatic hardware
    /// dual-slot OS rollback is NOT physically available; recovery relies on RAM stage2
    /// recovery shell, config rollback, or external console/transit recovery.
    SingleUbiNoRescue,
    /// Legacy G100S compat 3.0 layout with an explicit 16 MiB `rescue` MTD partition.
    SingleUbiWithRescue,
    /// Unrecognized or unsupported flash geometry.
    Unsupported,
}

impl FlashTopology {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::SingleUbiNoRescue => "single_ubi_no_rescue",
            Self::SingleUbiWithRescue => "single_ubi_with_rescue",
            Self::Unsupported => "unsupported",
        }
    }

    /// True ONLY when a dedicated physical rescue/rollback partition exists in `/proc/mtd`.
    pub const fn supports_automatic_slot_rollback(self) -> bool {
        matches!(self, Self::SingleUbiWithRescue)
    }

    pub const fn is_single_ubi(self) -> bool {
        matches!(self, Self::SingleUbiNoRescue | Self::SingleUbiWithRescue)
    }
}

/// Verified board + flash `compat_version` + `single-ubi` anti-brick invariant.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CompatInvariant {
    pub board: String,
    pub compat_version: String,
    pub flash_topology: FlashTopology,
    pub kernel_partition_bytes: u64,
    pub fit_hard_limit_bytes: u64,
    pub supports_automatic_slot_rollback: bool,
}

/// Return true if a filename identifies a RAM transit/recovery `.itb` artifact that must NEVER
/// enter the normal daily `-sysupgrade.bin` OTA pipeline.
pub fn is_transit_image_filename(filename: &str) -> bool {
    let lower = filename.trim().to_ascii_lowercase();
    lower.ends_with(".itb") || lower.contains("transit")
}

/// Validate exact board identity, immutable `compat_version`, `single-ubi` topology, and
/// separation between formal `-sysupgrade.bin` OTA images and `-transit.itb` RAM recovery images.
pub fn validate_compat_invariant(
    device: &DeviceInfo,
    target_board: &str,
    target_compat: &str,
    artifact_filename: &str,
) -> Result<CompatInvariant, String> {
    if is_transit_image_filename(artifact_filename) {
        return Err(format!(
            "RAM transit image '{}' cannot be flashed via routine OTA; use the dedicated recovery workflow.",
            artifact_filename
        ));
    }
    let norm_target = normalize_board(target_board);
    if device.board != norm_target {
        return Err(format!(
            "Board identity mismatch: device is '{}', artifact targets '{}' (even when compat_version matches, cross-board flashing is forbidden).",
            device.board, norm_target
        ));
    }
    let Some(local_compat) = device.compat_version.as_deref() else {
        return Err("Unable to verify local MTD compat_version invariant; upgrade blocked.".to_string());
    };
    if local_compat != target_compat.trim() {
        return Err(format!(
            "Flash compat_version invariant violated: device requires '{}', artifact provides '{}'.",
            local_compat, target_compat
        ));
    }
    if device.flash_topology == FlashTopology::Unsupported {
        return Err(format!(
            "Unsupported flash topology on board '{}'; refusing OTA.",
            device.board
        ));
    }
    Ok(CompatInvariant {
        board: device.board.clone(),
        compat_version: local_compat.to_string(),
        flash_topology: device.flash_topology,
        kernel_partition_bytes: KERNEL_PARTITION_BYTES,
        fit_hard_limit_bytes: FIT_HARD_LIMIT_BYTES,
        supports_automatic_slot_rollback: device.flash_topology.supports_automatic_slot_rollback(),
    })
}

/// Parsed entry from `/proc/mtd`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MtdPartition {
    pub dev: String,
    pub size: u64,
    pub erasesize: u64,
    pub name: String,
}

/// RAM safety evaluation result (Anti-Brick Layer 3).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RamGuard {
    pub mem_total_bytes: u64,
    pub mem_available_bytes: u64,
    pub image_size_bytes: u64,
    pub headroom_bytes: u64,
    pub required_bytes: u64,
    pub enough_ram: bool,
    pub message: String,
}

/// Detected live hardware & firmware identity.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeviceInfo {
    pub board: String,
    pub board_raw: String,
    pub board_label: String,
    pub compat_version: Option<String>,
    pub flash_topology: FlashTopology,
    pub layout_description: String,
    pub current_version: String,
    pub mem_total_bytes: u64,
    pub mem_available_bytes: u64,
}

/// Resolve an absolute Linux path against an optional test `sysroot`.
pub fn resolve_sysroot(sysroot: Option<&Path>, abs_path: &str) -> PathBuf {
    match sysroot {
        Some(root) if root != Path::new("/") => root.join(abs_path.trim_start_matches('/')),
        Some(_) => PathBuf::from(abs_path),
        None => PathBuf::from(abs_path),
    }
}

/// Normalize board compatible string to canonical ZWRT OTA key.
/// Specifically normalizes `zte,zxen-g100s-17n3` (and underscore variants) -> `zte,g100s-17n3`.
pub fn normalize_board(raw: &str) -> String {
    let trimmed = raw.trim().trim_matches('\0').trim();
    if trimmed.is_empty() {
        return "unknown".to_string();
    }
    let lowered = trimmed.to_ascii_lowercase();
    match lowered.as_str() {
        "zte,zxen-g100s-17n3" | "zte_zxen-g100s-17n3" | "zte_g100s-17n3" => {
            "zte,g100s-17n3".to_string()
        }
        "zte_g100p-17n3-256m" => "zte,g100p-17n3-256m".to_string(),
        "zte_g100p-17n6" | "zte,zxen-g100p-17n6" | "zte_zxen-g100p-17n6" => {
            "zte,g100p-17n6".to_string()
        }
        "zte_f7715tv3" => "zte,f7715tv3".to_string(),
        _ => lowered,
    }
}

/// Human-friendly device label for status output.
pub fn board_display_label(board: &str) -> &'static str {
    match board {
        "zte,g100s-17n3" => "ZTE G100S/P-17N3",
        "zte,g100p-17n3-256m" => "ZTE G100P-17N3 (256M Legacy)",
        "zte,g100p-17n6" => "ZTE G100P-17N6",
        "zte,f7715tv3" => "ZTE F7715TV3 (256M)",
        _ => "Unknown ZTE Device",
    }
}

/// Detect raw board identifier from `/proc/device-tree/compatible` (first NUL-delimited entry)
/// with fallback to `/tmp/sysinfo/board_name`.
pub fn detect_board_raw(sysroot: Option<&Path>) -> Option<String> {
    let dt_path = resolve_sysroot(sysroot, "/proc/device-tree/compatible");
    if let Ok(raw) = fs::read(&dt_path) {
        if let Some(first) = raw
            .split(|&b| b == 0)
            .filter_map(|slice| std::str::from_utf8(slice).ok())
            .map(str::trim)
            .find(|s| !s.is_empty())
        {
            return Some(first.to_string());
        }
    }

    let sysinfo_path = resolve_sysroot(sysroot, "/tmp/sysinfo/board_name");
    if let Ok(text) = fs::read_to_string(&sysinfo_path) {
        let trimmed = text.trim();
        if !trimmed.is_empty() {
            return Some(trimmed.to_string());
        }
    }

    None
}

/// Parse `/proc/mtd` lines into `MtdPartition` entries.
pub fn parse_proc_mtd(text: &str) -> Vec<MtdPartition> {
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
        let Some(size_hex) = fields.next() else {
            continue;
        };
        let Some(erase_hex) = fields.next() else {
            continue;
        };
        let Ok(size) = u64::from_str_radix(size_hex, 16) else {
            continue;
        };
        let Ok(erasesize) = u64::from_str_radix(erase_hex, 16) else {
            continue;
        };
        let name = rest
            .split('"')
            .nth(1)
            .unwrap_or("")
            .trim()
            .to_string();
        out.push(MtdPartition {
            dev: dev.trim().to_string(),
            size,
            erasesize,
            name,
        });
    }
    out
}

fn read_mtd_offset(sysroot: Option<&Path>, dev: &str) -> Option<u64> {
    let path = resolve_sysroot(sysroot, &format!("/sys/class/mtd/{dev}/offset"));
    let raw = fs::read_to_string(path).ok()?;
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

/// Infer exact MTD flash layout `compat_version` and description for a normalized board,
/// optionally reading authoritative `/sys/class/mtd/mtdX/offset` values from `sysroot`.
pub fn infer_compat_version_with_sysroot(
    sysroot: Option<&Path>,
    board: &str,
    parts: &[MtdPartition],
) -> (Option<String>, String) {
    infer_compat_version_inner(Some(sysroot), board, parts)
}

/// Infer exact MTD flash layout `compat_version` and description for a normalized board.
///
/// Strict dynamic hardware mapping:
/// - `zte,g100p-17n6`: 16 MiB kernel, >=464 MiB (128K/256K PEB) or >=460 MiB (512K PEB) PEB-aligned UBI, matching PEB in 128K/256K/512K, no rescue => "2.0"
/// - `zte,g100s-17n3`:
///   - `kernel=0x01000000` + `ubi >= 0x0d500000` (128K/256K PEB) or `>= 0x0d100000` (512K PEB), matching PEB in 128K/256K/512K, no `rescue` => `"2.0"` (256M/512M/1G/2G+ auto-detected)
///   - `kernel=0x01000000` + `rescue=0x01000000` + `ubi=0x1c000000` => `"3.0"` (448 MiB UBI + Rescue)
/// - `zte,g100p-17n3-256m`:
///   - `kernel=0x01000000` + `ubi >= 0x0d500000` (128K/256K PEB) or `>= 0x0d100000` (512K PEB), matching PEB in 128K/256K/512K, no `rescue` => `"1.0"` (legacy 256M+)
/// - `zte,f7715tv3`:
///   - `kernel=0x01000000` + `ubi=0x0d500000` (no `rescue`) => `"1.0"` (256 MiB Flash / 213 MiB UBI)
pub fn infer_compat_version(board: &str, parts: &[MtdPartition]) -> (Option<String>, String) {
    infer_compat_version_inner(None, board, parts)
}

fn infer_compat_version_inner(
    sysfs_root: Option<Option<&Path>>,
    board: &str,
    parts: &[MtdPartition],
) -> (Option<String>, String) {
    let kernel = parts.iter().find(|p| p.name == "kernel");
    let ubi = parts.iter().find(|p| p.name == "ubi");
    let rescue = parts.iter().find(|p| p.name == "rescue");

    let (Some(k), Some(u)) = (kernel, ubi) else {
        return (None, "Unrecognized MTD partition table".to_string());
    };

    if k.size != 0x0100_0000 {
        return (
            None,
            format!("Unsupported kernel partition size (0x{:08x})", k.size),
        );
    }

    let valid_g100_peb =
        k.erasesize == u.erasesize && matches!(k.erasesize, 0x20000 | 0x40000 | 0x80000);
    let min_256m_ubi = if u.erasesize == 0x80000 {
        0x0d10_0000
    } else {
        0x0d50_0000
    };
    let min_512m_ubi = if u.erasesize == 0x80000 {
        0x1cc0_0000
    } else {
        0x1d00_0000
    };

    let koff = sysfs_root.and_then(|sr| read_mtd_offset(sr, &k.dev));
    let uoff = sysfs_root.and_then(|sr| read_mtd_offset(sr, &u.dev));

    match board {
        "zte,g100p-17n6" => {
            let offsets_ok = match (koff, uoff) {
                (Some(ko), Some(uo)) => ko == 0x01c0_0000 && uo == 0x02c0_0000,
                _ => true,
            };
            if rescue.is_none()
                && valid_g100_peb
                && offsets_ok
                && u.size >= min_512m_ubi
                && u.size % u.erasesize == 0
            {
                (
                    Some("2.0".to_string()),
                    format!(
                        "{} MiB UBI layout (auto-detected, compat 2.0)",
                        u.size / (1024 * 1024)
                    ),
                )
            } else {
                (None, "Unsupported G100P-17N6 flash layout".to_string())
            }
        }
        "zte,g100s-17n3" => {
            let valid_ubi_span = match (koff, uoff) {
                (Some(ko), Some(uo)) => {
                    (ko == 0x0170_0000 && uo == 0x0270_0000 && u.size >= min_256m_ubi)
                        || (ko == 0x01c0_0000 && uo == 0x02c0_0000 && u.size >= min_512m_ubi)
                }
                _ => {
                    let kernel_prefix: u64 = koff.unwrap_or_else(|| {
                        parts
                            .iter()
                            .take_while(|p| p.name != "kernel")
                            .map(|p| p.size)
                            .sum()
                    });
                    if kernel_prefix == 0x01c0_0000 {
                        u.size >= min_512m_ubi
                    } else {
                        u.size >= min_256m_ubi
                    }
                }
            };
            if rescue.is_none()
                && valid_g100_peb
                && valid_ubi_span
                && u.size % u.erasesize == 0
            {
                (
                    Some("2.0".to_string()),
                    format!(
                        "{} MiB UBI layout (auto-detected, compat 2.0)",
                        u.size / (1024 * 1024)
                    ),
                )
            } else if let Some(r) = rescue {
                if valid_g100_peb && r.size == 0x0100_0000 && u.size == 0x1c00_0000 {
                    (
                        Some("3.0".to_string()),
                        "448 MiB UBI + 16 MiB Rescue layout (compat 3.0)".to_string(),
                    )
                } else {
                    (
                        None,
                        format!(
                            "Unsupported G100S rescue/ubi layout (rescue=0x{:08x}, ubi=0x{:08x})",
                            r.size, u.size
                        ),
                    )
                }
            } else {
                (
                    None,
                    format!("Unsupported G100S UBI size (0x{:08x})", u.size),
                )
            }
        }
        "zte,g100p-17n3-256m" => {
            let offsets_ok = match (koff, uoff) {
                (Some(ko), Some(uo)) => ko == 0x0170_0000 && uo == 0x0270_0000,
                _ => true,
            };
            if rescue.is_none()
                && valid_g100_peb
                && offsets_ok
                && u.size >= min_256m_ubi
                && u.size % u.erasesize == 0
            {
                (
                    Some("1.0".to_string()),
                    format!(
                        "{} MiB UBI layout (legacy 256M+, compat 1.0)",
                        u.size / (1024 * 1024)
                    ),
                )
            } else {
                (
                    None,
                    format!("Unsupported 256M UBI layout (ubi=0x{:08x})", u.size),
                )
            }
        }
        "zte,f7715tv3" => {
            if rescue.is_none() && u.size == 0x0d50_0000 {
                (
                    Some("1.0".to_string()),
                    "256 MiB Flash / 213 MiB UBI layout (compat 1.0)".to_string(),
                )
            } else {
                (
                    None,
                    format!("Unsupported 256M UBI layout (ubi=0x{:08x})", u.size),
                )
            }
        }
        _ => (None, "Unsupported device board".to_string()),
    }
}

/// Parse `/proc/meminfo` and return `(mem_total_bytes, mem_available_bytes)`.
pub fn parse_proc_meminfo(text: &str) -> (u64, u64) {
    let mut mem_total_kib: Option<u64> = None;
    let mut mem_avail_kib: Option<u64> = None;
    let mut mem_free_kib: u64 = 0;
    let mut buffers_kib: u64 = 0;
    let mut cached_kib: u64 = 0;

    for line in text.lines() {
        let Some((key, rest)) = line.split_once(':') else {
            continue;
        };
        let Some(val_str) = rest.split_whitespace().next() else {
            continue;
        };
        let Ok(kib) = val_str.parse::<u64>() else {
            continue;
        };
        match key.trim() {
            "MemTotal" => mem_total_kib = Some(kib),
            "MemAvailable" => mem_avail_kib = Some(kib),
            "MemFree" => mem_free_kib = kib,
            "Buffers" => buffers_kib = kib,
            "Cached" => cached_kib = kib,
            _ => {}
        }
    }

    let total_bytes = mem_total_kib.unwrap_or(0).saturating_mul(1024);
    let avail_kib =
        mem_avail_kib.unwrap_or_else(|| mem_free_kib.saturating_add(buffers_kib).saturating_add(cached_kib));
    let avail_bytes = avail_kib.saturating_mul(1024);
    (total_bytes, avail_bytes)
}

/// Evaluate RAM guard: reserve the staged archive, extracted parts and the recovery ramroot.
pub fn evaluate_ram_guard(
    mem_total_bytes: u64,
    mem_available_bytes: u64,
    image_size_bytes: u64,
) -> RamGuard {
    let required_bytes = image_size_bytes.saturating_mul(2).saturating_add(RAM_GUARD_HEADROOM_BYTES);
    let enough_ram = mem_available_bytes >= required_bytes;
    let avail_mib = mem_available_bytes / (1024 * 1024);
    let mib = 1024 * 1024;
    let req_mib = required_bytes.saturating_add(mib - 1) / mib;
    let message = if enough_ram {
        format!("可用内存 {avail_mib} MiB，需要 {req_mib} MiB。")
    } else {
        format!(
            "可用 {avail_mib} MiB，升级需要 {req_mib} MiB（含 48 MiB 系统预留）。请释放内存后重试。"
        )
    };
    RamGuard {
        mem_total_bytes,
        mem_available_bytes,
        image_size_bytes,
        headroom_bytes: RAM_GUARD_HEADROOM_BYTES,
        required_bytes,
        enough_ram,
        message,
    }
}

/// Classify `FlashTopology` alongside `compat_version` so callers explicitly distinguish
/// `single-ubi` no-rescue layouts from legacy compat 3.0 rescue layouts.
pub fn infer_flash_topology(board: &str, parts: &[MtdPartition]) -> FlashTopology {
    match infer_compat_version(board, parts).0.as_deref() {
        Some("1.0") | Some("2.0") => FlashTopology::SingleUbiNoRescue,
        Some("3.0") => FlashTopology::SingleUbiWithRescue,
        _ => FlashTopology::Unsupported,
    }
}

/// Detect complete board, MTD `compat_version`, current version, and RAM telemetry.
pub fn detect_device(sysroot: Option<&Path>) -> DeviceInfo {
    let board_raw = detect_board_raw(sysroot).unwrap_or_else(|| "unknown".to_string());
    let board = normalize_board(&board_raw);
    let board_label = board_display_label(&board).to_string();

    let mtd_path = resolve_sysroot(sysroot, "/proc/mtd");
    let (compat_version, flash_topology, layout_description) = match fs::read_to_string(&mtd_path) {
        Ok(text) => {
            let parts = parse_proc_mtd(&text);
            let (compat, desc) = infer_compat_version_with_sysroot(sysroot, &board, &parts);
            let topo = match compat.as_deref() {
                Some("1.0") | Some("2.0") => FlashTopology::SingleUbiNoRescue,
                Some("3.0") => FlashTopology::SingleUbiWithRescue,
                _ => FlashTopology::Unsupported,
            };
            (compat, topo, desc)
        }
        Err(_) => (
            None,
            FlashTopology::Unsupported,
            "Unable to read /proc/mtd".to_string(),
        ),
    };

    let meminfo_path = resolve_sysroot(sysroot, "/proc/meminfo");
    let (mem_total_bytes, mem_available_bytes) = match fs::read_to_string(&meminfo_path) {
        Ok(text) => parse_proc_meminfo(&text),
        Err(_) => (0, 0),
    };

    let current_version = detect_current_version(sysroot);

    DeviceInfo {
        board,
        board_raw,
        board_label,
        compat_version,
        flash_topology,
        layout_description,
        current_version,
        mem_total_bytes,
        mem_available_bytes,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};

    static SEQ: AtomicU64 = AtomicU64::new(0);

    fn temp_root(tag: &str) -> PathBuf {
        let id = SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "zte-ota-board-{tag}-{}-{id}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(dir.join("proc/device-tree")).unwrap();
        fs::create_dir_all(dir.join("tmp/sysinfo")).unwrap();
        fs::create_dir_all(dir.join("etc")).unwrap();
        dir
    }

    #[test]
    fn n6_requires_dynamic_valid_geometry_and_no_rescue() {
        let id = "zte,g100p-17n6";
        assert_eq!(normalize_board("ZTE_G100P-17N6"), id);
        assert_eq!(normalize_board("zte,zxen-g100p-17n6"), id);
        assert_eq!(board_display_label(id), "ZTE G100P-17N6");
        for (ubi_hex, peb_hex, expect_mib) in [
            ("1cc00000", "00080000", "460 MiB"),
            ("1d000000", "00040000", "464 MiB"),
            ("3d000000", "00020000", "976 MiB"),
            ("7cc00000", "00080000", "1996 MiB"),
            ("7d000000", "00080000", "2000 MiB"),
        ] {
            let mtd = format!("mtd6: 01000000 {peb_hex} \"kernel\"\nmtd7: {ubi_hex} {peb_hex} \"ubi\"\n");
            let (compat, desc) = infer_compat_version(id, &parse_proc_mtd(&mtd));
            assert_eq!(compat.as_deref(), Some("2.0"), "{mtd}");
            assert!(desc.contains(expect_mib), "{desc}");
        }
        let base = "mtd6: 01000000 00040000 \"kernel\"\nmtd7: 1d000000 00040000 \"ubi\"\n";
        for bad in [
            "mtd6: 01000000 00040000 \"kernel\"\nmtd7: 1d000000 00020000 \"ubi\"\n".to_string(),
            "mtd6: 01000000 00040000 \"kernel\"\nmtd7: 1cc00000 00040000 \"ubi\"\n".to_string(),
            "mtd6: 01000000 00080000 \"kernel\"\nmtd7: 1cb80000 00080000 \"ubi\"\n".to_string(),
            base.replace("00040000", "00010000"),
            base.replace("1d000000", "0d500000"),
            base.replace("1d000000", "1d001000"),
            format!("{base}mtd8: 01000000 00040000 \"rescue\"\n"),
        ] {
            assert_eq!(infer_compat_version(id, &parse_proc_mtd(&bad)).0, None, "{bad}");
        }
    }

    #[test]
    fn unified_17n3_accepts_256m_512m_1g_2g_and_legacy_label() {
        let id = "zte,g100s-17n3";
        assert_eq!(board_display_label(id), "ZTE G100S/P-17N3");
        assert_eq!(board_display_label("zte,g100p-17n3-256m"), "ZTE G100P-17N3 (256M Legacy)");
        for (ubi_hex, peb_hex, expect_mib) in [
            ("0d100000", "00080000", "209 MiB"),
            ("0d500000", "00020000", "213 MiB"),
            ("1cc00000", "00080000", "460 MiB"),
            ("1d000000", "00040000", "464 MiB"),
            ("3d000000", "00040000", "976 MiB"),
            ("7cc00000", "00080000", "1996 MiB"),
            ("7d000000", "00080000", "2000 MiB"),
        ] {
            let mtd = format!("mtd4: 01000000 {peb_hex} \"kernel\"\nmtd5: {ubi_hex} {peb_hex} \"ubi\"\n");
            let (compat, desc) = infer_compat_version(id, &parse_proc_mtd(&mtd));
            assert_eq!(compat.as_deref(), Some("2.0"), "{mtd}");
            assert!(desc.contains(expect_mib), "{desc}");
        }
        assert_eq!(
            infer_compat_version(
                "zte,g100p-17n3-256m",
                &parse_proc_mtd("mtd4: 01000000 00080000 \"kernel\"\nmtd5: 0d100000 00080000 \"ubi\"\n")
            )
            .0
            .as_deref(),
            Some("1.0")
        );
        for bad in [
            "mtd4: 01000000 00020000 \"kernel\"\nmtd5: 0d400000 00020000 \"ubi\"\n",
            "mtd4: 01000000 00020000 \"kernel\"\nmtd5: 0d100000 00020000 \"ubi\"\n",
            "mtd4: 01000000 00080000 \"kernel\"\nmtd5: 0d080000 00080000 \"ubi\"\n",
            "mtd4: 01000000 00010000 \"kernel\"\nmtd5: 1d000000 00010000 \"ubi\"\n",
            "mtd4: 01000000 00040000 \"kernel\"\nmtd5: 1d000000 00020000 \"ubi\"\n",
            "mtd4: 01000000 00020000 \"kernel\"\nmtd5: 1d001000 00020000 \"ubi\"\n",
        ] {
            assert_eq!(infer_compat_version(id, &parse_proc_mtd(bad)).0, None, "{bad}");
        }
        for bad in [
            "mtd4: 01000000 00010000 \"kernel\"\nmtd5: 0d500000 00010000 \"ubi\"\n",
            "mtd4: 01000000 00040000 \"kernel\"\nmtd5: 0d500000 00020000 \"ubi\"\n",
            "mtd4: 01000000 00020000 \"kernel\"\nmtd5: 0d100000 00020000 \"ubi\"\n",
        ] {
            assert_eq!(
                infer_compat_version("zte,g100p-17n3-256m", &parse_proc_mtd(bad)).0,
                None,
                "{bad}"
            );
        }
    }

    #[test]
    fn detects_g100s_464m_compat_2_0_and_normalizes_zxen() {
        let root = temp_root("g100s-20");
        fs::write(
            root.join("proc/device-tree/compatible"),
            b"zte,zxen-g100s-17n3\0zte,zx279133\0",
        )
        .unwrap();
        fs::write(
            root.join("proc/mtd"),
            "dev:    size   erasesize  name\n\
             mtd0: 00100000 00020000 \"u-boot\"\n\
             mtd4: 01000000 00020000 \"kernel\"\n\
             mtd5: 1d000000 00020000 \"ubi\"\n",
        )
        .unwrap();
        fs::write(
            root.join("proc/meminfo"),
            "MemTotal:        475136 kB\nMemFree:         200000 kB\nMemAvailable:    280000 kB\n",
        )
        .unwrap();

        let dev = detect_device(Some(&root));
        assert_eq!(dev.board, "zte,g100s-17n3");
        assert_eq!(dev.board_raw, "zte,zxen-g100s-17n3");
        assert_eq!(dev.compat_version.as_deref(), Some("2.0"));
        assert_eq!(dev.mem_available_bytes, 280_000 * 1024);

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn detects_g100s_448m_rescue_compat_3_0() {
        let root = temp_root("g100s-30");
        fs::write(
            root.join("proc/device-tree/compatible"),
            b"zte,g100s-17n3\0zte,zx279133\0",
        )
        .unwrap();
        fs::write(
            root.join("proc/mtd"),
            "dev:    size   erasesize  name\n\
             mtd4: 01000000 00020000 \"kernel\"\n\
             mtd5: 01000000 00020000 \"rescue\"\n\
             mtd6: 1c000000 00020000 \"ubi\"\n",
        )
        .unwrap();

        let dev = detect_device(Some(&root));
        assert_eq!(dev.board, "zte,g100s-17n3");
        assert_eq!(dev.compat_version.as_deref(), Some("3.0"));
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn detects_g100p_and_f7715tv3_256m_compat_1_0_with_sysinfo_fallback() {
        let root_p = temp_root("g100p-10");
        // No /proc/device-tree/compatible -> falls back to /tmp/sysinfo/board_name
        fs::write(root_p.join("tmp/sysinfo/board_name"), "zte,g100p-17n3-256m\n").unwrap();
        fs::write(
            root_p.join("proc/mtd"),
            "dev:    size   erasesize  name\n\
             mtd4: 01000000 00020000 \"kernel\"\n\
             mtd5: 0d500000 00020000 \"ubi\"\n",
        )
        .unwrap();
        let dev_p = detect_device(Some(&root_p));
        assert_eq!(dev_p.board, "zte,g100p-17n3-256m");
        assert_eq!(dev_p.compat_version.as_deref(), Some("1.0"));
        let _ = fs::remove_dir_all(&root_p);

        let root_f = temp_root("f7715-10");
        fs::write(
            root_f.join("proc/device-tree/compatible"),
            b"zte,f7715tv3\0zte,zx279133\0",
        )
        .unwrap();
        fs::write(
            root_f.join("proc/mtd"),
            "dev:    size   erasesize  name\n\
             mtd4: 01000000 00020000 \"kernel\"\n\
             mtd5: 0d500000 00020000 \"ubi\"\n",
        )
        .unwrap();
        let dev_f = detect_device(Some(&root_f));
        assert_eq!(dev_f.board, "zte,f7715tv3");
        assert_eq!(dev_f.compat_version.as_deref(), Some("1.0"));
        let _ = fs::remove_dir_all(&root_f);
    }

    #[test]
    fn ram_guard_reserves_archive_and_extraction_plus_headroom() {
        let image_size = 35 * 1024 * 1024; // 35 MiB
        let required = 2 * image_size + RAM_GUARD_HEADROOM_BYTES; // 118 MiB

        let pass = evaluate_ram_guard(256 * 1024 * 1024, required, image_size);
        assert!(pass.enough_ram);
        assert_eq!(pass.required_bytes, required);

        let fail = evaluate_ram_guard(256 * 1024 * 1024, required - 1, image_size);
        assert!(!fail.enough_ram);
        assert!(fail.message.contains("48 MiB"));

        for total_gib in [1u64, 2, 4] {
            let total = total_gib * 1024 * 1024 * 1024;
            let avail = total / 2;
            let guard = evaluate_ram_guard(total, avail, image_size);
            assert!(guard.enough_ram, "{total_gib}G RAM should pass guard");
            assert_eq!(guard.mem_total_bytes, total);
        }
    }

    #[test]
    fn harmonized_256m_plus_ubi_and_sysfs_mtd_offsets() {
        // Unified 17N3 with 256M+ UBI (e.g. 0x0e000000 = 224 MiB, strictly > min_256m)
        // must be accepted (harmonized `>=` with zte-g100-image.sh).
        let root_256 = temp_root("17n3-256m-sysfs");
        fs::write(
            root_256.join("proc/device-tree/compatible"),
            b"zte,g100s-17n3\0zte,zx279133\0",
        )
        .unwrap();
        fs::write(
            root_256.join("proc/mtd"),
            "dev:    size   erasesize  name\n\
             mtd4: 01000000 00020000 \"kernel\"\n\
             mtd5: 0e000000 00020000 \"ubi\"\n",
        )
        .unwrap();
        fs::create_dir_all(root_256.join("sys/class/mtd/mtd4")).unwrap();
        fs::create_dir_all(root_256.join("sys/class/mtd/mtd5")).unwrap();
        fs::write(
            root_256.join("sys/class/mtd/mtd4/offset"),
            format!("{}\n", 0x0170_0000u64),
        )
        .unwrap();
        fs::write(
            root_256.join("sys/class/mtd/mtd5/offset"),
            format!("{}\n", 0x0270_0000u64),
        )
        .unwrap();

        let dev_256 = detect_device(Some(&root_256));
        assert_eq!(dev_256.compat_version.as_deref(), Some("2.0"));
        assert!(dev_256.layout_description.contains("224 MiB"));
        let _ = fs::remove_dir_all(&root_256);

        // Authoritative /sys/class/mtd/mtdX/offset = 0x01c00000 (512M+ layout) must
        // reject a 256M UBI even if preceding /proc/mtd entries don't sum to 0x01c00000.
        let root_512_bad = temp_root("17n3-512m-offset-mismatch");
        fs::write(
            root_512_bad.join("proc/device-tree/compatible"),
            b"zte,g100s-17n3\0zte,zx279133\0",
        )
        .unwrap();
        fs::write(
            root_512_bad.join("proc/mtd"),
            "dev:    size   erasesize  name\n\
             mtd4: 01000000 00040000 \"kernel\"\n\
             mtd5: 0d500000 00040000 \"ubi\"\n",
        )
        .unwrap();
        fs::create_dir_all(root_512_bad.join("sys/class/mtd/mtd4")).unwrap();
        fs::create_dir_all(root_512_bad.join("sys/class/mtd/mtd5")).unwrap();
        fs::write(
            root_512_bad.join("sys/class/mtd/mtd4/offset"),
            format!("{}\n", 0x01c0_0000u64),
        )
        .unwrap();
        fs::write(
            root_512_bad.join("sys/class/mtd/mtd5/offset"),
            format!("{}\n", 0x02c0_0000u64),
        )
        .unwrap();

        let dev_bad = detect_device(Some(&root_512_bad));
        assert_eq!(dev_bad.compat_version, None);
        assert_eq!(dev_bad.flash_topology, FlashTopology::Unsupported);
        let _ = fs::remove_dir_all(&root_512_bad);
    }
}
