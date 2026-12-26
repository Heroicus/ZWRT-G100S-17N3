// SPDX-License-Identifier: GPL-2.0-only
//! Atomic archive unpacker for `preinit` (`80_mount_root`) and `live-restore` (`sysupgrade -r` / `ferro-apid`).

use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use ferro_common::atomic_io::{os_sync, sync_dir, write_atomic, write_atomic_str};
use ferro_common::gzip::GunzipStreamReader;
use ferro_common::manifest::{ConfigRestoredMarker, PKG_RESTORE_STATE_REL_PATH};
use ferro_common::tar::{TarEntryKind, TarReader};
use ferro_common::uci::UciPackage;

use crate::policy::validate_archive_entry;
use crate::sysinfo::{detect_boot_id, detect_hw_compat_version, resolve_sysroot, set_file_mtime};
use crate::verify::verify_archive_inner;
use crate::{UnpackMode, UnpackOptions, UnpackSummary, VerifyMode, VerifyOptions, VerifyReport};

static EXTRACT_TMP_SEQ: AtomicU64 = AtomicU64::new(0);

const ACCOUNT_FILES: &[(&str, u32)] = &[
    ("etc/passwd", 0o644),
    ("etc/group", 0o644),
    ("etc/shadow", 0o600),
];

const STALE_RESTORE_MARKERS: &[&str] = &[
    PKG_RESTORE_STATE_REL_PATH,
    "etc/backup/restore-user-packages.done",
    "etc/backup/restore-user-packages.failed",
];

/// Verify and atomically unpack a `.tar.gz` backup archive into `opts.target`.
pub fn unpack_archive(archive: &Path, opts: &UnpackOptions) -> Result<UnpackSummary, String> {
    unpack_archive_inner(archive, opts, false)
}

/// Internal variant supporting uncompressed `/tmp/sysupgrade.tar` in preinit.
pub(crate) fn unpack_archive_inner(
    archive: &Path,
    opts: &UnpackOptions,
    uncompressed: bool,
) -> Result<UnpackSummary, String> {
    let verify_mode = match opts.mode {
        UnpackMode::Preinit => VerifyMode::Upgrade,
        UnpackMode::LiveRestore => VerifyMode::WebRestore,
    };
    let verify_opts = VerifyOptions {
        mode: verify_mode,
        max_uncompressed: opts.max_uncompressed,
        ubi_avail_bytes: None,
        rootfs_bytes: None,
        leb_bytes: None,
    };

    // 1. Verify FIRST: zero filesystem writes into target if archive is invalid!
    let report = match verify_archive_inner(archive, &verify_opts, uncompressed) {
        Ok(r) => r,
        Err(e) => {
            write_restore_markers(opts, "failed", "");
            return Err(e);
        }
    };

    // 2. Snapshot pre-existing ROM + target account files BEFORE extraction
    let account_baselines = snapshot_account_baselines(&opts.target);

    // 3. Extract validated entries atomically
    let extract_res = (|| -> Result<(usize, BTreeSet<String>), String> {
        if uncompressed {
            let file = File::open(archive)
                .map_err(|e| format!("failed opening archive '{}': {e}", archive.display()))?;
            extract_tar_stream(file, opts, verify_mode, &report, |_| Ok(()))
        } else {
            let gz = GunzipStreamReader::from_file(archive, opts.max_uncompressed)
                .map_err(|e| format!("failed reopening gzip archive '{}': {e}", archive.display()))?;
            extract_tar_stream(gz, opts, verify_mode, &report, |r| {
                r.finish()
                    .map(|_| ())
                    .map_err(|e| format!("gzip verification failed during unpack: {e}"))
            })
        }
    })();

    let (extracted_files, extracted_paths) = match extract_res {
        Ok(pair) => pair,
        Err(e) => {
            write_restore_markers(opts, "failed", &report.archive_sha256);
            return Err(e);
        }
    };

    // 4. Safe newline-aware, zero-glob ROM account merge for passwd/group/shadow
    let merged_accounts = match merge_account_files(&opts.target, &account_baselines, &extracted_paths)
    {
        Ok(merged) => merged,
        Err(e) => {
            write_restore_markers(opts, "failed", &report.archive_sha256);
            return Err(e);
        }
    };

    // 5. Clear stale package-restore state/markers so restored world packages can reinstall cleanly
    for rel in STALE_RESTORE_MARKERS {
        let p = resolve_sysroot(&opts.target, rel);
        if let Err(e) = fs::remove_file(&p) {
            if e.kind() != io::ErrorKind::NotFound {
                write_restore_markers(opts, "failed", &report.archive_sha256);
                return Err(format!("failed removing stale marker '{}': {e}", p.display()));
            }
        }
    }

    // 6. Resync `system.@system[0].compat_version` to live hardware MTD/DT in LiveRestore
    let compat_synced_to = if opts.sync_compat {
        match sync_live_compat_version(&opts.target) {
            Ok(v) => v,
            Err(e) => {
                write_restore_markers(opts, "failed", &report.archive_sha256);
                return Err(e);
            }
        }
    } else {
        None
    };

    // 7. Fsync key directories + OS sync + write status markers
    let etc_dir = resolve_sysroot(&opts.target, "/etc");
    if etc_dir.is_dir() {
        let _ = sync_dir(&etc_dir);
    }
    let etc_cfg = resolve_sysroot(&opts.target, "/etc/config");
    if etc_cfg.is_dir() {
        let _ = sync_dir(&etc_cfg);
    }
    os_sync();

    write_restore_markers(opts, "ok", &report.archive_sha256);

    Ok(UnpackSummary {
        report,
        extracted_files,
        compat_synced_to,
        merged_accounts,
    })
}

fn extract_tar_stream<R: Read, F>(
    reader: R,
    opts: &UnpackOptions,
    verify_mode: VerifyMode,
    report: &VerifyReport,
    finalize_stream: F,
) -> Result<(usize, BTreeSet<String>), String>
where
    F: FnOnce(R) -> Result<(), String>,
{
    let mut tar = TarReader::new(reader).with_allow_lone_zero_blocks(report.legacy);
    let mut extracted_files = 0usize;
    let mut extracted_paths = BTreeSet::new();

    while let Some(mut entry) = tar
        .next_entry()
        .map_err(|e| format!("tar read error during unpack: {e}"))?
    {
        let hdr = entry.header().clone();
        let Some(norm_path) = validate_archive_entry(
            &hdr.path,
            hdr.kind,
            hdr.mode,
            hdr.link_target.as_deref(),
            verify_mode,
        )?
        else {
            continue;
        };

        let dest = ensure_safe_parent_dirs(&opts.target, &norm_path)?;

        match hdr.kind {
            TarEntryKind::Dir => {
                if let Ok(meta) = fs::symlink_metadata(&dest) {
                    if meta.file_type().is_symlink() {
                        // Never unlink a pre-existing symlink pointing to a directory
                        // (e.g. OpenWrt's standard `/var -> tmp` symlink!).
                        if is_allowed_var_tmp_symlink(&opts.target, &dest, &norm_path)
                            || fs::metadata(&dest).is_ok_and(|m| m.is_dir())
                        {
                            continue;
                        }
                        return Err(format!(
                            "refusing to replace non-directory symlink '{}' with directory",
                            dest.display()
                        ));
                    }
                }
                fs::create_dir_all(&dest)
                    .map_err(|e| format!("failed creating dir '{}': {e}", dest.display()))?;
                let safe_mode = sanitize_dir_mode(hdr.mode);
                let _ = fs::set_permissions(&dest, fs::Permissions::from_mode(safe_mode));
            }
            TarEntryKind::Symlink => {
                let link_target = hdr
                    .link_target
                    .as_deref()
                    .ok_or_else(|| format!("symlink '{norm_path}' missing target"))?;
                if let Ok(meta) = fs::symlink_metadata(&dest) {
                    if meta.file_type().is_dir() {
                        return Err(format!(
                            "refusing to replace directory '{}' with symlink",
                            dest.display()
                        ));
                    }
                    fs::remove_file(&dest)
                        .map_err(|e| format!("failed removing old path '{}': {e}", dest.display()))?;
                }
                std::os::unix::fs::symlink(link_target, &dest).map_err(|e| {
                    format!(
                        "failed creating symlink '{}' -> '{}': {e}",
                        dest.display(),
                        link_target
                    )
                })?;
                extracted_files += 1;
                extracted_paths.insert(norm_path);
            }
            TarEntryKind::File => {
                let mut safe_mode = hdr.mode & 0o0777;
                if safe_mode == 0 {
                    safe_mode = 0o644;
                }
                if norm_path == "etc/shadow" {
                    safe_mode = 0o600;
                }
                write_entry_atomic(
                    &dest,
                    &mut entry,
                    safe_mode,
                    hdr.mtime,
                    opts.mode != UnpackMode::Preinit,
                )?;
                extracted_files += 1;
                extracted_paths.insert(norm_path);
            }
            _ => {
                return Err(format!("unexpected tar kind for '{norm_path}'"));
            }
        }
    }

    let inner = tar.into_inner();
    finalize_stream(inner)?;
    Ok((extracted_files, extracted_paths))
}

/// Check whether `cur` is OpenWrt's standard root `/var -> tmp` (or `/tmp`) symlink
/// being traversed strictly for allowed persistent app paths (`var/lib/tailscale/...`,
/// `var/lib/zerotier-one/...`, or ancestor `var` / `var/lib`).
fn is_allowed_var_tmp_symlink(target: &Path, cur: &Path, full_rel: &str) -> bool {
    if cur != target.join("var") {
        return false;
    }
    let allowed_rel = full_rel == "var"
        || full_rel == "var/lib"
        || full_rel == "var/lib/tailscale"
        || full_rel == "var/lib/zerotier-one"
        || full_rel.starts_with("var/lib/tailscale/")
        || full_rel.starts_with("var/lib/zerotier-one/");
    if !allowed_rel {
        return false;
    }
    let Ok(link) = fs::read_link(cur) else {
        return false;
    };
    let link_s = link.to_string_lossy();
    if link_s != "tmp" && link_s != "/tmp" {
        return false;
    }
    // Target `<target>/tmp` MUST be a real non-symlink directory
    fs::symlink_metadata(target.join("tmp")).is_ok_and(|m| m.file_type().is_dir())
}

/// Ensure every intermediate directory between `target` and `rel` exists and is NOT a symlink
/// (with a narrow, verified exception for OpenWrt's pre-existing `<target>/var -> tmp` symlink
/// when unpacking `var/lib/{tailscale,zerotier-one}/...`), returning the resolved safe destination path.
fn ensure_safe_parent_dirs(target: &Path, rel: &str) -> Result<PathBuf, String> {
    let Some((parent_rel, leaf)) = rel.rsplit_once('/') else {
        return Ok(resolve_sysroot(target, rel));
    };
    let mut cur = target.to_path_buf();
    for seg in parent_rel.split('/') {
        if seg.is_empty() || seg == "." {
            continue;
        }
        cur.push(seg);
        match fs::symlink_metadata(&cur) {
            Ok(meta) => {
                if meta.file_type().is_symlink() {
                    if is_allowed_var_tmp_symlink(target, &cur, rel) {
                        // Confine traversal inside `<target>/tmp` even if the symlink target is `/tmp`
                        cur = target.join("tmp");
                        continue;
                    }
                    return Err(format!(
                        "refusing to extract '{rel}' through symlink directory '{}'",
                        cur.display()
                    ));
                }
                if !meta.file_type().is_dir() {
                    return Err(format!(
                        "parent component '{}' for '{rel}' is not a directory",
                        cur.display()
                    ));
                }
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                fs::create_dir(&cur)
                    .map_err(|e| format!("failed creating dir '{}': {e}", cur.display()))?;
            }
            Err(e) => {
                return Err(format!("failed stat dir '{}': {e}", cur.display()));
            }
        }
    }
    Ok(cur.join(leaf))
}

fn sanitize_dir_mode(raw: u32) -> u32 {
    let m = raw & 0o0777;
    if m == 0 {
        0o755
    } else {
        m | 0o700
    }
}

fn write_entry_atomic<R: Read>(
    dest: &Path,
    reader: &mut R,
    mode: u32,
    mtime: u64,
    sync_each_file: bool,
) -> Result<(), String> {
    let parent = dest.parent().unwrap_or_else(|| Path::new("."));
    let fname = dest
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("ferro");
    let pid = std::process::id();
    let seq = EXTRACT_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp = dest.with_file_name(format!(".{fname}.{pid}.{seq}.unpack.tmp"));

    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(mode)
        .open(&tmp)
        .map_err(|e| format!("failed creating temp file '{}': {e}", tmp.display()))?;

    let copy_res = (|| -> io::Result<()> {
        file.set_permissions(fs::Permissions::from_mode(mode))?;
        let mut buf = vec![0u8; 32 * 1024];
        loop {
            let n = reader.read(&mut buf)?;
            if n == 0 {
                break;
            }
            file.write_all(&buf[..n])?;
        }
        if sync_each_file {
            file.sync_all()?;
        }
        Ok(())
    })();

    drop(file);
    if let Err(e) = copy_res {
        let _ = fs::remove_file(&tmp);
        return Err(format!("failed writing '{}': {e}", dest.display()));
    }

    if mtime > 0 {
        set_file_mtime(&tmp, mtime);
    }

    // Never follow an existing symlink at dest; rename atomically replaces files/symlinks
    if let Ok(meta) = fs::symlink_metadata(dest) {
        if meta.file_type().is_dir() {
            let _ = fs::remove_file(&tmp);
            return Err(format!(
                "refusing to overwrite directory '{}' with regular file",
                dest.display()
            ));
        }
    }

    if let Err(e) = fs::rename(&tmp, dest) {
        let _ = fs::remove_file(&tmp);
        return Err(format!(
            "failed atomically placing '{}': {e}",
            dest.display()
        ));
    }
    if sync_each_file {
        let _ = sync_dir(parent);
    }
    Ok(())
}

/// Snapshot pre-existing ROM + target `/etc/{passwd,group,shadow}` lines BEFORE extraction.
fn snapshot_account_baselines(target: &Path) -> BTreeMap<&'static str, Vec<String>> {
    let mut map = BTreeMap::new();
    for &(rel, _) in ACCOUNT_FILES {
        let mut lines = Vec::new();
        let mut seen_keys = BTreeSet::new();

        // Check /rom/<rel> first (authoritative new firmware system users), then live <target>/<rel>
        let candidates = [
            resolve_sysroot(target, &format!("/rom/{rel}")),
            resolve_sysroot(target, rel),
        ];
        for path in candidates {
            if let Ok(text) = fs::read_to_string(&path) {
                for raw in text.lines() {
                    let line = raw.strip_suffix('\r').unwrap_or(raw);
                    if line.is_empty() {
                        continue;
                    }
                    if let Some((key, _)) = line.split_once(':') {
                        if !key.is_empty() && seen_keys.insert(key.to_string()) {
                            lines.push(line.to_string());
                        }
                    }
                }
            }
        }
        if !lines.is_empty() {
            map.insert(rel, lines);
        }
    }
    map
}

/// Safely merge missing ROM/baseline account lines into restored `passwd`/`group`/`shadow`.
/// - Handles missing trailing newlines without concatenating lines
/// - Preserves `*`, `!`, `$6$...`, and special characters verbatim (zero shell globbing!)
/// - Writes atomically preserving safe modes (`0600` for `shadow`)
fn merge_account_files(
    target: &Path,
    baselines: &BTreeMap<&'static str, Vec<String>>,
    extracted_paths: &BTreeSet<String>,
) -> Result<bool, String> {
    let mut any_merged = false;

    for &(rel, default_mode) in ACCOUNT_FILES {
        if !extracted_paths.contains(rel) {
            continue;
        }
        let Some(base_lines) = baselines.get(rel) else {
            continue;
        };
        let dest = resolve_sysroot(target, rel);
        let Ok(current_raw) = fs::read_to_string(&dest) else {
            continue;
        };

        let mut existing_keys = BTreeSet::new();
        let mut merged_lines: Vec<String> = Vec::new();
        for raw in current_raw.lines() {
            let line = raw.strip_suffix('\r').unwrap_or(raw);
            if line.is_empty() {
                continue;
            }
            if let Some((key, _)) = line.split_once(':') {
                if !key.is_empty() {
                    existing_keys.insert(key.to_string());
                }
            }
            merged_lines.push(line.to_string());
        }

        let mut file_merged = false;
        for base_line in base_lines {
            if let Some((key, _)) = base_line.split_once(':') {
                if !key.is_empty() && existing_keys.insert(key.to_string()) {
                    merged_lines.push(base_line.clone());
                    file_merged = true;
                }
            }
        }

        if file_merged {
            let mut rendered = merged_lines.join("\n");
            rendered.push('\n');
            let mode = if rel == "etc/shadow" {
                0o600
            } else {
                default_mode
            };
            write_atomic(&dest, rendered.as_bytes(), mode)
                .map_err(|e| format!("failed writing merged '{}': {e}", dest.display()))?;
            any_merged = true;
        }
    }

    Ok(any_merged)
}

/// Sync `system.@system[0].compat_version` to live hardware MTD/DT geometry after `LiveRestore`.
fn sync_live_compat_version(target: &Path) -> Result<Option<String>, String> {
    let Some(hw_compat) = detect_hw_compat_version(target) else {
        return Ok(None);
    };
    let sys_cfg = resolve_sysroot(target, "/etc/config/system");
    if !sys_cfg.is_file() {
        return Ok(None);
    }
    let mut pkg = UciPackage::load(target, "system")
        .map_err(|e| format!("failed loading etc/config/system for compat_version sync: {e}"))?;

    if pkg.sections_of_type("system").is_empty() {
        return Ok(None);
    }

    let current = pkg
        .get("@system[0]", "compat_version")
        .unwrap_or("")
        .trim()
        .to_string();
    if current != hw_compat {
        if !pkg.set("@system[0]", "compat_version", &hw_compat) {
            return Err("failed setting system.@system[0].compat_version".to_string());
        }
        pkg.save_if_dirty()
            .map_err(|e| format!("failed saving etc/config/system: {e}"))?;
        return Ok(Some(hw_compat));
    }
    Ok(Some(hw_compat))
}

fn write_restore_markers(opts: &UnpackOptions, status: &str, archive_sha256: &str) {
    if let Some(ref state_path) = opts.state_file {
        let _ = write_atomic_str(state_path, &format!("{status}\n"), 0o644);
    }
    if let Some(ref marker_path) = opts.persistent_marker {
        let marker = ConfigRestoredMarker {
            status: status.to_string(),
            boot_id: detect_boot_id(&opts.target),
            archive_sha256: archive_sha256.to_string(),
        };
        let _ = write_atomic_str(marker_path, &format!("{}\n", marker.to_json_string()), 0o644);
    }
}

/// Resolve a potentially relative path for CLI helpers without leaking unused imports.
#[allow(dead_code)]
fn _keep_pathbuf(_: PathBuf) {}
