// SPDX-License-Identifier: GPL-2.0-only
//! Single-pass streaming backup packer (`upgrade` and `web-config` profiles).

use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File};
use std::io::{self, Read, Write};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use ferro_common::atomic_io;
use ferro_common::manifest::{
    BackupProfile, CustomApkKey, FerroBackupManifest, GeoAssetEntry, ManifestEntry,
    PkgRestoreManifest, RawBinaryEntry, RestoreSource, SkippedItem, FERRO_MANIFEST_REL_PATH,
    FERRO_MANIFEST_SCHEMA, PKG_RESTORE_MANIFEST_REL_PATH, PKG_RESTORE_MANIFEST_SCHEMA,
    is_valid_pkg_name,
};
use ferro_common::sha256::{sha256_file, sha256_hex, Sha256};
use ferro_common::tar::{TarEntryKind, TarWriter};

use crate::policy::{
    is_always_excluded, is_bare_binary_init_or_rc, is_geo_asset_path, is_raw_binary_path,
    is_real_config_entry, is_web_config_excluded, normalize_rel_path, validate_archive_entry,
    GEO_ASSET_REL_PATHS, NPU_MCODE_REL_PATH, RAW_BINARY_INIT_REL_PATHS, RAW_BINARY_SPECS,
    UBIFS_RESERVED_LEBS, UPGRADE_PER_FILE_MAX_BYTES, UPGRADE_TMPFS_RESERVE_BYTES,
    WEB_CONFIG_MAX_COMPRESSED_BYTES, WEB_CONFIG_MAX_UNCOMPRESSED_BYTES,
};
use crate::sysinfo::{
    detect_board, detect_compat_version_for_manifest, detect_ferro_version, detect_kernel_release,
    detect_kernel_vermagic, detect_staged_firmware_bytes, files_identical, fs_avail_bytes,
    is_init_service_enabled, now_unix_sec, parse_apk_db_names_and_provides,
    read_mem_available_bytes, read_ubi_data_budget_bytes, resolve_sysroot,
};
use crate::{PackOptions, PackSummary, VerifyMode};

const SMALL_FILE_INMEM_LIMIT: u64 = 1024 * 1024;
const GZIP_MAGIC: [u8; 2] = [0x1f, 0x8b];

#[derive(Debug, Clone)]
struct PlannedFile {
    rel: String,
    deref_symlink: bool,
}

#[derive(Debug)]
struct PackPlan {
    files: Vec<PlannedFile>,
    custom_apk_keys: Vec<String>,
    raw_binaries: Vec<RawBinaryEntry>,
    geo_assets: Vec<GeoAssetEntry>,
    skipped: Vec<SkippedItem>,
    preserved_binary_paths: Vec<String>,
}

/// Return sorted deduplicated `/path` entries matching `pack` 1:1.
pub fn list_files(opts: &PackOptions) -> Result<Vec<String>, String> {
    let plan = build_pack_plan(opts, false)?;
    let mut out: BTreeSet<String> = BTreeSet::new();
    for f in plan.files {
        out.insert(format!("/{}", f.rel));
    }
    for k in plan.custom_apk_keys {
        out.insert(format!("/{k}"));
    }
    Ok(out.into_iter().collect())
}

/// Stream a compressed `.tar.gz` backup atomically to `output`.
pub fn pack_to_file(output: &Path, opts: &PackOptions) -> Result<PackSummary, String> {
    let parent = match output.parent() {
        Some(p) if !p.as_os_str().is_empty() => p,
        _ => Path::new("."),
    };
    if parent != Path::new(".") {
        fs::create_dir_all(parent)
            .map_err(|e| format!("failed to create output directory '{}': {e}", parent.display()))?;
    }

    let fname = output
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("sysupgrade.tgz");
    let pid = std::process::id();
    let tmp_path = output.with_file_name(format!(".{fname}.{pid}.{}.tmp", now_unix_sec()));
    let _ = fs::remove_file(&tmp_path);

    let res = (|| -> Result<PackSummary, String> {
        let tmp_file = File::create(&tmp_path)
            .map_err(|e| format!("failed creating temp archive '{}': {e}", tmp_path.display()))?;
        #[cfg(unix)]
        {
            let _ = tmp_file.set_permissions(fs::Permissions::from_mode(0o600));
        }
        let summary = pack_to_writer(tmp_file, opts)?;
        // Sync temp file before atomic rename
        if let Ok(f) = File::open(&tmp_path) {
            let _ = f.sync_all();
        }
        fs::rename(&tmp_path, output).map_err(|e| {
            format!(
                "failed atomically renaming '{}' -> '{}': {e}",
                tmp_path.display(),
                output.display()
            )
        })?;
        let _ = atomic_io::sync_dir(parent);
        Ok(summary)
    })();

    if res.is_err() {
        let _ = fs::remove_file(&tmp_path);
    }
    res
}

/// Stream a compressed `.tar.gz` backup directly into any `W: std::io::Write` without
/// requiring `W: Send + 'static` and without buffering the entire archive in RAM.
pub fn pack_to_writer<W: Write>(mut writer: W, opts: &PackOptions) -> Result<PackSummary, String> {
    let plan = build_pack_plan(opts, true)?;

    let mut child = spawn_gzip_encoder()?;
    let stdin = child
        .stdin
        .take()
        .ok_or_else(|| "gzip child missing stdin".to_string())?;
    let mut stdout = child
        .stdout
        .take()
        .ok_or_else(|| "gzip child missing stdout".to_string())?;

    let mut tar_result: Result<(FerroBackupManifest, PkgRestoreManifest), String> =
        Err("tar producer did not run".to_string());
    let mut pump_result: Result<u64, String> = Err("gzip consumer did not run".to_string());

    let compressed_cap = if opts.profile == BackupProfile::WebConfig {
        Some(WEB_CONFIG_MAX_COMPRESSED_BYTES)
    } else {
        None
    };

    std::thread::scope(|scope| {
        let producer = scope.spawn(move || {
            let mut tar = TarWriter::new(stdin);
            let res = write_tar_stream(&mut tar, opts, plan);
            match res {
                Ok(manifests) => {
                    let mut stdin_back = tar
                        .finish()
                        .map_err(|e| format!("failed finalizing tar stream: {e}"))?;
                    let _ = stdin_back.flush();
                    drop(stdin_back);
                    Ok(manifests)
                }
                Err(e) => Err(e),
            }
        });

        pump_result = (|| -> Result<u64, String> {
            let mut buf = vec![0u8; 32 * 1024];
            let mut total: u64 = 0;
            let mut magic = [0u8; 2];
            let mut magic_len = 0usize;
            let mut cap_exceeded = false;

            loop {
                let n = stdout
                    .read(&mut buf)
                    .map_err(|e| format!("failed reading gzip stdout: {e}"))?;
                if n == 0 {
                    break;
                }
                if magic_len < 2 {
                    let take = (2 - magic_len).min(n);
                    magic[magic_len..magic_len + take].copy_from_slice(&buf[..take]);
                    magic_len += take;
                }
                total = total.saturating_add(n as u64);
                if let Some(cap) = compressed_cap {
                    if total > cap {
                        cap_exceeded = true;
                        break;
                    }
                }
                writer
                    .write_all(&buf[..n])
                    .map_err(|e| format!("failed writing compressed archive: {e}"))?;
            }
            drop(stdout);
            if cap_exceeded {
                return Err(format!(
                    "web-config backup exceeds {} MiB compressed limit",
                    WEB_CONFIG_MAX_COMPRESSED_BYTES / (1024 * 1024)
                ));
            }
            writer
                .flush()
                .map_err(|e| format!("failed flushing compressed archive: {e}"))?;
            if total < 2 || magic_len < 2 || magic != GZIP_MAGIC {
                return Err("gzip produced empty or invalid output".to_string());
            }
            Ok(total)
        })();

        tar_result = match producer.join() {
            Ok(r) => r,
            Err(_) => Err("tar producer thread panicked".to_string()),
        };
    });

    let mut stderr_buf = Vec::new();
    if let Some(mut err) = child.stderr.take() {
        let _ = err.by_ref().take(4096).read_to_end(&mut stderr_buf);
    }
    if pump_result.is_err() || tar_result.is_err() {
        let _ = child.kill();
    }
    let status = child
        .wait()
        .map_err(|e| format!("failed waiting for gzip process: {e}"))?;

    let compressed_bytes = pump_result?;
    let (manifest, pkg_manifest) = tar_result?;

    if !status.success() {
        let msg = String::from_utf8_lossy(&stderr_buf).trim().to_string();
        return Err(format!("gzip exited with {status}: {msg}"));
    }

    Ok(PackSummary {
        manifest,
        pkg_manifest,
        compressed_bytes,
    })
}

fn spawn_gzip_encoder() -> Result<std::process::Child, String> {
    let mut cmd = if Path::new("/bin/busybox").exists() {
        let mut c = Command::new("/bin/busybox");
        c.arg("gzip").arg("-c");
        c
    } else {
        let mut c = Command::new("gzip");
        c.arg("-c");
        c
    };
    cmd.env_remove("LD_PRELOAD")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| format!("failed to spawn gzip: {e}"))
}

fn build_pack_plan(opts: &PackOptions, emit_warnings: bool) -> Result<PackPlan, String> {
    let sysroot = &opts.sysroot;
    let mut base_rels: BTreeSet<String> = if let Some(ref list_path) = opts.conffiles_list {
        collect_from_conffiles_list(list_path)?
    } else if let Some(ref overlay_path) = opts.overlay_dir {
        collect_overlay_files(sysroot, overlay_path, opts.skip_unchanged)?
    } else {
        collect_standard_config_files(sysroot, opts.skip_unchanged)
    };

    // Strip always-excluded paths, ROM-identical NPU microcode, and raw-binary/geo items
    // (the latter are evaluated cleanly under the profile & unified budget below).
    base_rels.retain(|rel| {
        if is_always_excluded(rel)
            || is_raw_binary_path(rel)
            || is_geo_asset_path(rel)
            || is_bare_binary_init_or_rc(rel)
        {
            return false;
        }
        if rel == NPU_MCODE_REL_PATH {
            let live = resolve_sysroot(sysroot, rel);
            let rom = resolve_sysroot(sysroot, &format!("/rom/{rel}"));
            if rom.exists() && files_identical(&live, &rom) {
                return false;
            }
        }
        if opts.profile == BackupProfile::WebConfig && is_web_config_excluded(rel) {
            return false;
        }
        true
    });

    // Discover custom APK signing keys NOT present in /rom/etc/apk/keys/
    let custom_apk_keys = collect_custom_apk_keys(sysroot);

    let mut planned: BTreeMap<String, bool> = BTreeMap::new();
    for rel in &base_rels {
        planned.insert(rel.clone(), false);
    }

    let mut raw_binaries = Vec::new();
    let mut geo_assets = Vec::new();
    let mut skipped = Vec::new();
    let mut preserved_binary_paths = Vec::new();

    match opts.profile {
        BackupProfile::WebConfig => {
            // Record existing raw binaries & geo assets as excluded_web_backup in pkg-restore-manifest
            for &(id, rel, init_script) in RAW_BINARY_SPECS {
                let full = resolve_sysroot(sysroot, rel);
                let Ok(meta) = fs::metadata(&full) else {
                    continue;
                };
                if !meta.is_file() || meta.len() == 0 {
                    continue;
                }
                let rom = resolve_sysroot(sysroot, &format!("/rom/{rel}"));
                if rom.exists() && files_identical(&full, &rom) {
                    continue;
                }
                raw_binaries.push(RawBinaryEntry {
                    id: id.to_string(),
                    path: format!("/{rel}"),
                    sha256: None,
                    size: meta.len(),
                    status: "excluded_web_backup".to_string(),
                    skip_reason: Some("web_config_profile".to_string()),
                    init_script: if resolve_sysroot(sysroot, init_script).exists() {
                        Some(init_script.to_string())
                    } else {
                        None
                    },
                    enabled: is_init_service_enabled(sysroot, id),
                });
            }
            for &rel in GEO_ASSET_REL_PATHS {
                let full = resolve_sysroot(sysroot, rel);
                let Ok(meta) = fs::metadata(&full) else {
                    continue;
                };
                if !meta.is_file() || meta.len() == 0 {
                    continue;
                }
                let rom = resolve_sysroot(sysroot, &format!("/rom/{rel}"));
                if rom.exists() && files_identical(&full, &rom) {
                    continue;
                }
                geo_assets.push(GeoAssetEntry {
                    path: format!("/{rel}"),
                    sha256: None,
                    size: meta.len(),
                    status: "excluded_web_backup".to_string(),
                    skip_reason: Some("web_config_profile".to_string()),
                });
            }
        }
        BackupProfile::Upgrade => {
            // Preserve bare-binary init scripts & BOTH S* and K* rc.d links
            for &rel in RAW_BINARY_INIT_REL_PATHS {
                let full = resolve_sysroot(sysroot, rel);
                if fs::symlink_metadata(&full).is_ok() {
                    let rom = resolve_sysroot(sysroot, &format!("/rom/{rel}"));
                    if !rom.exists() || !files_identical(&full, &rom) {
                        planned.insert(rel.to_string(), false);
                    }
                }
            }
            if let Ok(entries) = fs::read_dir(resolve_sysroot(sysroot, "/etc/rc.d")) {
                let mut rc_names: Vec<String> = entries
                    .flatten()
                    .filter_map(|e| e.file_name().into_string().ok())
                    .collect();
                rc_names.sort();
                for name in rc_names {
                    let rel = format!("etc/rc.d/{name}");
                    if !is_bare_binary_init_or_rc(&rel) {
                        continue;
                    }
                    let rom = resolve_sysroot(sysroot, &format!("/rom/{rel}"));
                    if fs::symlink_metadata(&rom).is_err() {
                        planned.insert(rel, false);
                    }
                }
            }

            // Compute unified single-pass tmpfs/RAM + UBIFS headroom budget
            let base_uncompressed: u64 = planned
                .keys()
                .chain(custom_apk_keys.iter())
                .filter_map(|rel| {
                    let full = resolve_sysroot(sysroot, rel);
                    let meta = fs::symlink_metadata(&full).ok()?;
                    if meta.is_file() {
                        Some(meta.len())
                    } else {
                        None
                    }
                })
                .sum();

            let tmp_avail = fs_avail_bytes(&resolve_sysroot(sysroot, "/tmp"));
            let mem_avail = read_mem_available_bytes(sysroot);
            let staged_fw = if opts.staged_fw_bytes > 0 {
                opts.staged_fw_bytes
            } else {
                detect_staged_firmware_bytes(sysroot)
            };
            let min_ram_tmp = match (tmp_avail, mem_avail) {
                (Some(a), Some(b)) => Some(a.min(b)),
                (Some(a), None) => Some(a),
                (None, Some(b)) => Some(b),
                (None, None) => None,
            };
            let avail_tmp_budget = min_ram_tmp.map(|m| {
                m.saturating_sub(staged_fw)
                    .saturating_sub(UPGRADE_TMPFS_RESERVE_BYTES)
            });
            let avail_ubi_budget = read_ubi_data_budget_bytes(sysroot, UBIFS_RESERVED_LEBS);

            let mut selected_bytes: u64 = 0;

            let check_budget = |size: u64, selected: u64| -> Option<String> {
                if size > UPGRADE_PER_FILE_MAX_BYTES {
                    return Some(format!(
                        "size {} MiB exceeds {} MiB limit",
                        size / (1024 * 1024),
                        UPGRADE_PER_FILE_MAX_BYTES / (1024 * 1024)
                    ));
                }
                if let Some(tmp_b) = avail_tmp_budget {
                    let needed_tmp = base_uncompressed
                        .saturating_add(selected)
                        .saturating_add(size);
                    if needed_tmp > tmp_b {
                        return Some("low_tmp_budget".to_string());
                    }
                }
                if let Some(ubi_b) = avail_ubi_budget {
                    // First-boot UBIFS holds BOTH compressed sysupgrade.tgz AND uncompressed files
                    // simultaneously until S95done removes /sysupgrade.tgz.
                    let worst_case_ubi = base_uncompressed
                        .saturating_add(selected)
                        .saturating_add(size)
                        .saturating_mul(2);
                    if worst_case_ubi > ubi_b {
                        return Some("low_ubi_budget".to_string());
                    }
                }
                None
            };

            for &(id, rel, init_script) in RAW_BINARY_SPECS {
                let full = resolve_sysroot(sysroot, rel);
                // Dereference safe regular symlinks via metadata()
                let Ok(meta) = fs::metadata(&full) else {
                    continue;
                };
                if !meta.is_file() || meta.len() == 0 {
                    continue;
                }
                let rom = resolve_sysroot(sysroot, &format!("/rom/{rel}"));
                if rom.exists() && files_identical(&full, &rom) {
                    continue;
                }
                let size = meta.len();
                let enabled = is_init_service_enabled(sysroot, id);
                let init_opt = if resolve_sysroot(sysroot, init_script).exists() {
                    Some(init_script.to_string())
                } else {
                    None
                };

                if let Some(reason) = check_budget(size, selected_bytes) {
                    if emit_warnings {
                        eprintln!("ferro-upgrade: Skipping offline preserve for /{rel}: {reason}");
                    }
                    skipped.push(SkippedItem {
                        path: format!("/{rel}"),
                        reason: reason.clone(),
                    });
                    raw_binaries.push(RawBinaryEntry {
                        id: id.to_string(),
                        path: format!("/{rel}"),
                        sha256: None,
                        size,
                        status: "skipped".to_string(),
                        skip_reason: Some(reason),
                        init_script: init_opt,
                        enabled,
                    });
                    continue;
                }

                selected_bytes = selected_bytes.saturating_add(size);
                planned.insert(rel.to_string(), true);
                preserved_binary_paths.push(format!("/{rel}"));
                raw_binaries.push(RawBinaryEntry {
                    id: id.to_string(),
                    path: format!("/{rel}"),
                    sha256: None, // filled during streaming tar pass
                    size,
                    status: "preserved".to_string(),
                    skip_reason: None,
                    init_script: init_opt,
                    enabled,
                });
            }

            for &rel in GEO_ASSET_REL_PATHS {
                let full = resolve_sysroot(sysroot, rel);
                let Ok(meta) = fs::metadata(&full) else {
                    continue;
                };
                if !meta.is_file() || meta.len() == 0 {
                    continue;
                }
                let rom = resolve_sysroot(sysroot, &format!("/rom/{rel}"));
                if rom.exists() && files_identical(&full, &rom) {
                    continue;
                }
                let size = meta.len();
                if let Some(reason) = check_budget(size, selected_bytes) {
                    if emit_warnings {
                        eprintln!("ferro-upgrade: Skipping offline preserve for /{rel}: {reason}");
                    }
                    skipped.push(SkippedItem {
                        path: format!("/{rel}"),
                        reason: reason.clone(),
                    });
                    geo_assets.push(GeoAssetEntry {
                        path: format!("/{rel}"),
                        sha256: None,
                        size,
                        status: "skipped".to_string(),
                        skip_reason: Some(reason),
                    });
                    continue;
                }
                selected_bytes = selected_bytes.saturating_add(size);
                planned.insert(rel.to_string(), true);
                geo_assets.push(GeoAssetEntry {
                    path: format!("/{rel}"),
                    sha256: None, // filled during streaming tar pass
                    size,
                    status: "preserved".to_string(),
                    skip_reason: None,
                });
            }
        }
    }

    let verify_mode = profile_verify_mode(opts.profile);
    let mut files: Vec<PlannedFile> = Vec::with_capacity(planned.len());
    for (rel, deref_symlink) in planned {
        match validate_planned_entry(sysroot, &rel, deref_symlink, verify_mode) {
            Ok(()) => files.push(PlannedFile { rel, deref_symlink }),
            Err(reason) => {
                if emit_warnings {
                    eprintln!("ferro-upgrade: skipping disallowed entry '/{rel}': {reason}");
                }
            }
        }
    }

    Ok(PackPlan {
        files,
        custom_apk_keys,
        raw_binaries,
        geo_assets,
        skipped,
        preserved_binary_paths,
    })
}

fn profile_verify_mode(profile: BackupProfile) -> VerifyMode {
    match profile {
        BackupProfile::WebConfig => VerifyMode::WebRestore,
        BackupProfile::Upgrade => VerifyMode::Upgrade,
    }
}

fn validate_planned_entry(
    sysroot: &Path,
    rel: &str,
    deref_symlink: bool,
    verify_mode: VerifyMode,
) -> Result<(), String> {
    let full = resolve_sysroot(sysroot, rel);
    match fs::symlink_metadata(&full) {
        Ok(lmeta) if lmeta.file_type().is_symlink() && !deref_symlink => {
            match fs::read_link(&full) {
                Ok(target) => {
                    let target_str = target.to_string_lossy();
                    validate_archive_entry(
                        rel,
                        TarEntryKind::Symlink,
                        0o777,
                        Some(&target_str),
                        verify_mode,
                    )?;
                }
                Err(e) if e.kind() == io::ErrorKind::NotFound => {}
                Err(e) => return Err(format!("readlink failed: {e}")),
            }
            Ok(())
        }
        Ok(_) | Err(_) => {
            validate_archive_entry(rel, TarEntryKind::File, 0o644, None, verify_mode)?;
            Ok(())
        }
    }
}

fn write_tar_stream<W: Write>(
    tar: &mut TarWriter<W>,
    opts: &PackOptions,
    mut plan: PackPlan,
) -> Result<(FerroBackupManifest, PkgRestoreManifest), String> {
    let sysroot = &opts.sysroot;
    let now = now_unix_sec();
    let verify_mode = profile_verify_mode(opts.profile);
    let max_uncompressed = if opts.profile == BackupProfile::WebConfig {
        Some(WEB_CONFIG_MAX_UNCOMPRESSED_BYTES)
    } else {
        None
    };

    let mut entries: Vec<ManifestEntry> = Vec::new();
    let mut total_uncompressed_bytes: u64 = 0;
    let mut config_entry_count: u64 = 0;
    let mut hashed_paths: BTreeMap<String, String> = BTreeMap::new();

    let check_uncompressed = |total: u64| -> Result<(), String> {
        if let Some(cap) = max_uncompressed {
            if total > cap {
                return Err(format!(
                    "web-config backup exceeds {} MiB uncompressed limit",
                    cap / (1024 * 1024)
                ));
            }
        }
        Ok(())
    };

    // 1. Write all real files & symlinks (and custom APK keys) in deterministic sorted order
    let mut all_files = plan.files;
    for k in &plan.custom_apk_keys {
        all_files.push(PlannedFile {
            rel: k.clone(),
            deref_symlink: false,
        });
    }
    all_files.sort_by(|a, b| a.rel.cmp(&b.rel));
    all_files.dedup_by(|a, b| a.rel == b.rel);

    for item in &all_files {
        let full = resolve_sysroot(sysroot, &item.rel);
        let lmeta = match fs::symlink_metadata(&full) {
            Ok(m) => m,
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                // Vanishing file TOCTOU: skip gracefully instead of aborting backup
                eprintln!(
                    "ferro-upgrade: skipping vanished file '/{}' during pack",
                    item.rel
                );
                continue;
            }
            Err(e) => {
                return Err(format!("failed stat '/{}': {e}", item.rel));
            }
        };

        let ftype = lmeta.file_type();
        if ftype.is_symlink() && !item.deref_symlink {
            let target = match fs::read_link(&full) {
                Ok(t) => t.to_string_lossy().into_owned(),
                Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
                Err(e) => return Err(format!("failed readlink '/{}': {e}", item.rel)),
            };
            if let Err(reason) = validate_archive_entry(
                &item.rel,
                TarEntryKind::Symlink,
                0o777,
                Some(&target),
                verify_mode,
            ) {
                eprintln!(
                    "ferro-upgrade: skipping disallowed symlink '/{}': {reason}",
                    item.rel
                );
                continue;
            }
            let mtime = meta_mtime(&lmeta).unwrap_or(now);
            tar.append_symlink(&item.rel, &target, mtime)
                .map_err(|e| format!("failed writing symlink '{}': {e}", item.rel))?;
            entries.push(ManifestEntry {
                path: item.rel.clone(),
                kind: "symlink".to_string(),
                mode: 0o777,
                size: 0,
                sha256: None,
                link_target: Some(target),
            });
            if is_real_config_entry(&item.rel, TarEntryKind::Symlink) {
                config_entry_count += 1;
            }
            continue;
        }

        if !ftype.is_file() && !(ftype.is_symlink() && item.deref_symlink) {
            continue;
        }
        if let Err(reason) =
            validate_archive_entry(&item.rel, TarEntryKind::File, 0o644, None, verify_mode)
        {
            eprintln!(
                "ferro-upgrade: skipping disallowed file '/{}': {reason}",
                item.rel
            );
            continue;
        }

        let mut file = match File::open(&full) {
            Ok(f) => f,
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                eprintln!(
                    "ferro-upgrade: skipping vanished file '/{}' during pack",
                    item.rel
                );
                continue;
            }
            Err(e) => return Err(format!("failed opening '/{}': {e}", item.rel)),
        };

        let meta = file
            .metadata()
            .map_err(|e| format!("failed fstat '/{}': {e}", item.rel))?;
        if !meta.is_file() {
            continue;
        }
        // Strip setuid/setgid bits on pack too so backups are always clean
        let mode = (meta.permissions().mode() & 0o0777) as u32;
        let mode = if mode == 0 { 0o644 } else { mode };
        let mtime = meta_mtime(&meta).unwrap_or(now);

        let (size, digest) = if meta.len() <= SMALL_FILE_INMEM_LIMIT {
            // Read small config files in one shot so concurrent atomic updates never truncate
            let mut data = Vec::with_capacity(meta.len() as usize);
            file.read_to_end(&mut data)
                .map_err(|e| format!("failed reading '/{}': {e}", item.rel))?;
            let sz = data.len() as u64;
            check_uncompressed(total_uncompressed_bytes.saturating_add(sz))?;
            let digest = sha256_hex(&data);
            tar.append_bytes(&item.rel, mode, mtime, &data)
                .map_err(|e| format!("failed archiving '{}': {e}", item.rel))?;
            (sz, digest)
        } else {
            // Stream large files (raw binaries / GeoIP) without buffering in RAM
            let sz = meta.len();
            check_uncompressed(total_uncompressed_bytes.saturating_add(sz))?;
            let mut hashing = HashingReader::new(file);
            tar.append_reader(&item.rel, mode, mtime, sz, &mut hashing)
                .map_err(|e| format!("failed streaming '{}': {e}", item.rel))?;
            (sz, hashing.finalize_hex())
        };

        total_uncompressed_bytes = total_uncompressed_bytes.saturating_add(size);
        hashed_paths.insert(item.rel.clone(), digest.clone());
        entries.push(ManifestEntry {
            path: item.rel.clone(),
            kind: "file".to_string(),
            mode,
            size,
            sha256: Some(digest),
            link_target: None,
        });
        if is_real_config_entry(&item.rel, TarEntryKind::File) {
            config_entry_count += 1;
        }
    }

    // Helper closure to emit synthetic in-memory files & track them in manifest
    let mut emit_synthetic =
        |rel: &str, mode: u32, mtime: u64, content: &[u8]| -> Result<(), String> {
            let sz = content.len() as u64;
            check_uncompressed(total_uncompressed_bytes.saturating_add(sz))?;
            let digest = sha256_hex(content);
            tar.append_bytes(rel, mode, mtime, content)
                .map_err(|e| format!("failed writing synthetic '{rel}': {e}"))?;
            total_uncompressed_bytes = total_uncompressed_bytes.saturating_add(sz);
            entries.push(ManifestEntry {
                path: rel.to_string(),
                kind: "file".to_string(),
                mode,
                size: sz,
                sha256: Some(digest),
                link_target: None,
            });
            Ok(())
        };

    // 2. Synthetic: etc/uci-defaults/10_disable_services (executable /etc/init.d/* only)
    let disabled_services = collect_disabled_services(sysroot);
    let disable_script = render_disable_services_script(&disabled_services);
    let rcd_mtime = fs::metadata(resolve_sysroot(sysroot, "/etc/rc.d"))
        .ok()
        .and_then(|m| meta_mtime(&m))
        .unwrap_or(now);
    emit_synthetic(
        "etc/uci-defaults/10_disable_services",
        0o644,
        rcd_mtime,
        disable_script.as_bytes(),
    )?;

    // 3. Synthetic: etc/backup/installed_packages.txt & user_world_packages.txt
    let installed_txt = build_installed_packages_txt(sysroot);
    emit_synthetic(
        "etc/backup/installed_packages.txt",
        0o644,
        now,
        installed_txt.as_bytes(),
    )?;

    let apk_world = collect_user_world_packages(sysroot);
    if !apk_world.is_empty() {
        let mut world_txt = apk_world.join("\n");
        world_txt.push('\n');
        emit_synthetic(
            "etc/backup/user_world_packages.txt",
            0o644,
            now,
            world_txt.as_bytes(),
        )?;
    }

    // 4. Synthetic: etc/backup/upgrade-preserved-skipped.txt (in-memory ONLY, never writes /overlay)
    if !plan.skipped.is_empty() {
        let mut skip_txt = String::new();
        for s in &plan.skipped {
            skip_txt.push_str(&format!(
                "Skipping offline preserve for {}: {}\n",
                s.path, s.reason
            ));
        }
        emit_synthetic(
            "etc/backup/upgrade-preserved-skipped.txt",
            0o644,
            now,
            skip_txt.as_bytes(),
        )?;
    }

    // Fill computed SHA-256 hashes into raw_binaries, geo_assets, and custom_apk_keys
    for rb in &mut plan.raw_binaries {
        let rel = rb.path.trim_start_matches('/');
        if rb.status == "preserved" {
            rb.sha256 = hashed_paths.get(rel).cloned();
        }
    }
    for ga in &mut plan.geo_assets {
        let rel = ga.path.trim_start_matches('/');
        if ga.status == "preserved" {
            ga.sha256 = hashed_paths.get(rel).cloned();
        }
    }
    let custom_keys_manifest: Vec<CustomApkKey> = plan
        .custom_apk_keys
        .iter()
        .filter_map(|rel| {
            let name = rel.rsplit('/').next()?.to_string();
            let sha256 = hashed_paths.get(rel)?.clone();
            Some(CustomApkKey { name, sha256 })
        })
        .collect();

    let board = detect_board(sysroot);
    let ferro_version = detect_ferro_version(sysroot);
    let compat_version = detect_compat_version_for_manifest(sysroot);

    // 5. Synthetic: etc/backup/pkg-restore-manifest.json
    let pkg_manifest = PkgRestoreManifest {
        schema: PKG_RESTORE_MANIFEST_SCHEMA,
        source: match opts.profile {
            BackupProfile::Upgrade => RestoreSource::Sysupgrade,
            BackupProfile::WebConfig => RestoreSource::WebBackup,
        },
        created_at: now,
        from_version: ferro_version.clone(),
        from_kernel: detect_kernel_release(sysroot),
        from_vermagic: detect_kernel_vermagic(sysroot),
        board: board.clone(),
        apk_world,
        disabled_services,
        custom_apk_keys: custom_keys_manifest,
        raw_binaries: plan.raw_binaries,
        geo_assets: plan.geo_assets,
    };
    let pkg_manifest_bytes = format!("{}\n", pkg_manifest.to_json_pretty()).into_bytes();
    emit_synthetic(
        PKG_RESTORE_MANIFEST_REL_PATH,
        0o644,
        now,
        &pkg_manifest_bytes,
    )?;

    // 6. Synthetic (LAST): etc/backup/ferro-manifest.json
    let manifest = FerroBackupManifest {
        schema: FERRO_MANIFEST_SCHEMA.to_string(),
        profile: opts.profile,
        board,
        compat_version,
        ferro_version,
        created_at: now,
        config_entry_count,
        total_uncompressed_bytes,
        preserved_binaries: plan.preserved_binary_paths,
        skipped: plan.skipped,
        entries,
    };
    let manifest_bytes = format!("{}\n", manifest.to_json_pretty()).into_bytes();
    check_uncompressed(total_uncompressed_bytes.saturating_add(manifest_bytes.len() as u64))?;
    tar.append_bytes(FERRO_MANIFEST_REL_PATH, 0o644, now, &manifest_bytes)
        .map_err(|e| format!("failed writing ferro-manifest.json: {e}"))?;

    Ok((manifest, pkg_manifest))
}

struct HashingReader<R: Read> {
    inner: R,
    hasher: Sha256,
}

impl<R: Read> HashingReader<R> {
    fn new(inner: R) -> Self {
        Self {
            inner,
            hasher: Sha256::new(),
        }
    }

    fn finalize_hex(self) -> String {
        self.hasher.finalize_hex()
    }
}

impl<R: Read> Read for HashingReader<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let n = self.inner.read(buf)?;
        if n > 0 {
            self.hasher.update(&buf[..n]);
        }
        Ok(n)
    }
}

fn meta_mtime(meta: &fs::Metadata) -> Option<u64> {
    meta.modified()
        .ok()?
        .duration_since(std::time::UNIX_EPOCH)
        .ok()
        .map(|d| d.as_secs())
}

fn collect_from_conffiles_list(list_path: &Path) -> Result<BTreeSet<String>, String> {
    let raw = fs::read_to_string(list_path)
        .map_err(|e| format!("failed reading conffiles list '{}': {e}", list_path.display()))?;
    let mut out = BTreeSet::new();
    for line in raw.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        if let Some(rel) = normalize_rel_path(trimmed) {
            out.insert(rel);
        }
    }
    Ok(out)
}

fn collect_standard_config_files(sysroot: &Path, skip_unchanged: bool) -> BTreeSet<String> {
    let mut out = BTreeSet::new();

    // 1. Static keep lists: /etc/sysupgrade.conf + /lib/upgrade/keep.d/*
    for rel in collect_static_keep_files(sysroot) {
        out.insert(rel);
    }

    // 1b. Local kernel entropy seed (/etc/urandom.seed): preserved across local sysupgrade
    // (`Upgrade` profile) and stripped for external exports by `is_web_config_excluded`.
    if resolve_sysroot(sysroot, "etc/urandom.seed").is_file() {
        out.insert("etc/urandom.seed".to_string());
    }

    // 2. Changed package conffiles (OPKG or APK)
    for rel in collect_changed_conffiles(sysroot) {
        out.insert(rel);
    }

    if skip_unchanged {
        out.retain(|rel| {
            let live = resolve_sysroot(sysroot, rel);
            let rom = resolve_sysroot(sysroot, &format!("/rom/{rel}"));
            !(rom.exists() && files_identical(&live, &rom))
        });
    }
    out
}

fn collect_static_keep_files(sysroot: &Path) -> BTreeSet<String> {
    let mut spec_paths = Vec::new();
    let sysupgrade_conf = resolve_sysroot(sysroot, "/etc/sysupgrade.conf");
    if sysupgrade_conf.is_file() {
        spec_paths.push(sysupgrade_conf);
    }
    let keep_dir = resolve_sysroot(sysroot, "/lib/upgrade/keep.d");
    if let Ok(entries) = fs::read_dir(&keep_dir) {
        let mut children: Vec<PathBuf> = entries.flatten().map(|e| e.path()).collect();
        children.sort();
        for p in children {
            if p.is_file() {
                spec_paths.push(p);
            }
        }
    }

    let mut out = BTreeSet::new();
    for spec in spec_paths {
        let Ok(text) = fs::read_to_string(&spec) else {
            continue;
        };
        for line in text.lines() {
            let trimmed = line.trim();
            if trimmed.is_empty() || trimmed.starts_with('#') {
                continue;
            }
            let Some(rel) = normalize_rel_path(trimmed) else {
                continue;
            };
            let full = resolve_sysroot(sysroot, &rel);
            let Ok(meta) = fs::symlink_metadata(&full) else {
                continue;
            };
            if meta.file_type().is_dir() {
                walk_files_and_symlinks(sysroot, &full, &rel, &mut out);
            } else if meta.file_type().is_file() || meta.file_type().is_symlink() {
                out.insert(rel);
            }
        }
    }
    out
}

fn walk_files_and_symlinks(
    sysroot: &Path,
    dir: &Path,
    rel_prefix: &str,
    out: &mut BTreeSet<String>,
) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    let mut items: Vec<_> = entries.flatten().collect();
    items.sort_by_key(|e| e.file_name());
    for entry in items {
        let Ok(name) = entry.file_name().into_string() else {
            continue;
        };
        let child_rel = if rel_prefix.is_empty() {
            name
        } else {
            format!("{rel_prefix}/{name}")
        };
        let path = entry.path();
        let Ok(meta) = fs::symlink_metadata(&path) else {
            continue;
        };
        if meta.file_type().is_dir() {
            walk_files_and_symlinks(sysroot, &path, &child_rel, out);
        } else if meta.file_type().is_file() || meta.file_type().is_symlink() {
            out.insert(child_rel);
        }
    }
}

fn collect_all_package_conffiles(sysroot: &Path) -> Vec<(String, String)> {
    let mut out = Vec::new();
    let opkg_status = resolve_sysroot(sysroot, "/usr/lib/opkg/status");
    if opkg_status.is_file() {
        if let Ok(text) = fs::read_to_string(&opkg_status) {
            let mut in_conf = false;
            for line in text.lines() {
                if line.starts_with("Conffiles:") {
                    in_conf = true;
                    continue;
                }
                if !line.starts_with(' ') {
                    in_conf = false;
                    continue;
                }
                if in_conf {
                    if let Some((path, hash)) = split_conffile_line(line.trim()) {
                        out.push((path, hash));
                    }
                }
            }
        }
        return out;
    }

    let apk_pkgs = resolve_sysroot(sysroot, "/lib/apk/packages");
    if apk_pkgs.is_dir() {
        if let Ok(entries) = fs::read_dir(&apk_pkgs) {
            let mut paths: Vec<PathBuf> = entries
                .flatten()
                .map(|e| e.path())
                .filter(|p| {
                    p.file_name()
                        .and_then(|s| s.to_str())
                        .is_some_and(|n| n.ends_with(".conffiles_static"))
                })
                .collect();
            paths.sort();
            for p in paths {
                if let Ok(text) = fs::read_to_string(&p) {
                    for line in text.lines() {
                        if let Some((path, hash)) = split_conffile_line(line.trim()) {
                            out.push((path, hash));
                        }
                    }
                }
            }
        }
    }
    out
}

/// Split `<path> <checksum>` from the right so paths containing spaces are parsed safely.
fn split_conffile_line(line: &str) -> Option<(String, String)> {
    if line.is_empty() {
        return None;
    }
    let idx = line.rfind(|c: char| c.is_ascii_whitespace())?;
    let path_raw = line[..idx].trim();
    let hash = line[idx..].trim();
    let rel = normalize_rel_path(path_raw)?;
    if hash.is_empty() {
        return None;
    }
    Some((rel, hash.to_ascii_lowercase()))
}

fn collect_changed_conffiles(sysroot: &Path) -> BTreeSet<String> {
    let mut out = BTreeSet::new();
    for (rel, expected_hash) in collect_all_package_conffiles(sysroot) {
        let full = resolve_sysroot(sysroot, &rel);
        if !full.is_file() {
            continue;
        }
        if expected_hash.len() == 64 && expected_hash.bytes().all(|b| b.is_ascii_hexdigit()) {
            if let Ok((actual, _)) = sha256_file(&full) {
                if actual != expected_hash {
                    out.insert(rel);
                }
            }
        } else {
            // Non-SHA256 (e.g. legacy MD5 in OPKG): compare against /rom if available, else keep
            let rom = resolve_sysroot(sysroot, &format!("/rom/{rel}"));
            if !rom.exists() || !files_identical(&full, &rom) {
                out.insert(rel);
            }
        }
    }
    out
}

fn collect_overlay_files(
    sysroot: &Path,
    overlay_path: &Path,
    skip_unchanged: bool,
) -> Result<BTreeSet<String>, String> {
    let upper_etc = resolve_sysroot(sysroot, "/overlay/upper/etc");
    if !upper_etc.is_dir() {
        return Err("Cannot find '/overlay/upper/etc', required for '-c' or '-o'".to_string());
    }
    let upper_root = resolve_sysroot(sysroot, "/overlay/upper");
    let sub = overlay_path
        .to_string_lossy()
        .trim()
        .trim_start_matches('/')
        .to_string();

    let mut excluded_pkg_files: BTreeSet<String> = BTreeSet::new();
    if sub.is_empty() {
        // `-o` full overlay mode: exclude package-owned files except conffiles & static keep lists
        let conffiles: BTreeSet<String> = if skip_unchanged {
            collect_changed_conffiles(sysroot)
        } else {
            collect_all_package_conffiles(sysroot)
                .into_iter()
                .map(|(p, _)| p)
                .collect()
        };
        let keepfiles = collect_static_keep_files(sysroot);

        for pkg_file in collect_all_package_owned_files(sysroot) {
            if !conffiles.contains(&pkg_file) && !keepfiles.contains(&pkg_file) {
                excluded_pkg_files.insert(pkg_file);
            }
        }
    }

    let scan_root = if sub.is_empty() {
        upper_root
    } else {
        upper_root.join(&sub)
    };
    let mut found = BTreeSet::new();
    if scan_root.is_dir() {
        walk_files_and_symlinks(sysroot, &scan_root, &sub, &mut found);
    }

    found.retain(|rel| {
        if excluded_pkg_files.contains(rel) {
            return false;
        }
        if skip_unchanged {
            let live = resolve_sysroot(sysroot, rel);
            let rom = resolve_sysroot(sysroot, &format!("/rom/{rel}"));
            if rom.exists() && files_identical(&live, &rom) {
                return false;
            }
        }
        true
    });
    Ok(found)
}

fn collect_all_package_owned_files(sysroot: &Path) -> BTreeSet<String> {
    let mut out = BTreeSet::new();
    let opkg_info = resolve_sysroot(sysroot, "/usr/lib/opkg/info");
    if opkg_info.is_dir() {
        if let Ok(entries) = fs::read_dir(&opkg_info) {
            for e in entries.flatten() {
                let p = e.path();
                let name = e.file_name().to_string_lossy().into_owned();
                if name.ends_with(".list") {
                    if let Ok(txt) = fs::read_to_string(&p) {
                        for line in txt.lines() {
                            if let Some(rel) = normalize_rel_path(line) {
                                out.insert(rel);
                            }
                        }
                    }
                } else if name.ends_with(".control") {
                    if let Ok(txt) = fs::read_to_string(&p) {
                        for line in txt.lines() {
                            if let Some(rest) = line.strip_prefix("Alternatives:") {
                                for item in rest.split(',') {
                                    if let Some(target) = item.trim().split(':').nth(1) {
                                        if let Some(rel) = normalize_rel_path(target) {
                                            out.insert(rel);
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
        return out;
    }

    let apk_pkgs = resolve_sysroot(sysroot, "/lib/apk/packages");
    if apk_pkgs.is_dir() {
        if let Ok(entries) = fs::read_dir(&apk_pkgs) {
            for e in entries.flatten() {
                let p = e.path();
                let name = e.file_name().to_string_lossy().into_owned();
                if name.ends_with(".list") {
                    if let Ok(txt) = fs::read_to_string(&p) {
                        for line in txt.lines() {
                            if let Some(rel) = normalize_rel_path(line) {
                                out.insert(rel);
                            }
                        }
                    }
                } else if name.ends_with(".alternatives") {
                    if let Ok(txt) = fs::read_to_string(&p) {
                        for tok in txt.split_whitespace() {
                            if let Some(target) = tok.split(':').nth(1) {
                                if let Some(rel) = normalize_rel_path(target) {
                                    out.insert(rel);
                                }
                            }
                        }
                    }
                }
            }
        }
    }
    out
}

/// Collect `/etc/apk/keys/*.pem` files that do NOT exist in `/rom/etc/apk/keys/`.
fn collect_custom_apk_keys(sysroot: &Path) -> Vec<String> {
    let keys_dir = resolve_sysroot(sysroot, "/etc/apk/keys");
    let rom_keys_dir = resolve_sysroot(sysroot, "/rom/etc/apk/keys");
    let Ok(entries) = fs::read_dir(&keys_dir) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for entry in entries.flatten() {
        let Ok(name) = entry.file_name().into_string() else {
            continue;
        };
        if !name.ends_with(".pem") || name.contains('/') || name.starts_with('.') {
            continue;
        }
        let Ok(meta) = fs::symlink_metadata(entry.path()) else {
            continue;
        };
        if !meta.is_file() {
            continue;
        }
        if fs::symlink_metadata(rom_keys_dir.join(&name)).is_ok() {
            // Never shadow ROM signing keys!
            continue;
        }
        out.push(format!("etc/apk/keys/{name}"));
    }
    out.sort();
    out
}

/// Collect names of all disabled executable `/etc/init.d/*` scripts.
fn collect_disabled_services(sysroot: &Path) -> Vec<String> {
    let init_dir = resolve_sysroot(sysroot, "/etc/init.d");
    let Ok(entries) = fs::read_dir(&init_dir) else {
        return Vec::new();
    };
    let mut names = Vec::new();
    for entry in entries.flatten() {
        let Ok(name) = entry.file_name().into_string() else {
            continue;
        };
        if name.starts_with('.') || name.contains('/') {
            continue;
        }
        let Ok(meta) = fs::metadata(entry.path()) else {
            continue;
        };
        if !meta.is_file() {
            continue;
        }
        // Only inspect executable init scripts (fixes `#1208` P0-5)
        if (meta.permissions().mode() & 0o111) == 0 {
            continue;
        }
        if !is_init_service_enabled(sysroot, &name) {
            names.push(name);
        }
    }
    names.sort();
    names
}

fn render_disable_services_script(disabled: &[String]) -> String {
    let mut out = String::new();
    for svc in disabled {
        let escaped = svc.replace('\'', "'\\''");
        out.push_str(&format!("'/etc/init.d/{escaped}' disable\n"));
    }
    out.push_str("\nexit 0\n");
    out
}

fn build_installed_packages_txt(sysroot: &Path) -> String {
    let apk_db = resolve_sysroot(sysroot, "/lib/apk/db/installed");
    let rom_apk_db = resolve_sysroot(sysroot, "/rom/lib/apk/db/installed");
    if apk_db.is_file() {
        let (rom_names, _) = parse_apk_db_names_and_provides(&rom_apk_db);
        let Ok(text) = fs::read_to_string(&apk_db) else {
            return String::new();
        };
        let mut seen = BTreeSet::new();
        let mut out = String::new();
        for line in text.lines() {
            if let Some(pkg) = line.strip_prefix("P:") {
                let p = pkg.trim();
                if !p.is_empty() && seen.insert(p.to_string()) {
                    let origin = if rom_names.contains(p) {
                        "rom"
                    } else {
                        "overlay"
                    };
                    out.push_str(&format!("{p}\t{origin}\n"));
                }
            }
        }
        return out;
    }

    let opkg_info = resolve_sysroot(sysroot, "/usr/lib/opkg/info");
    if opkg_info.is_dir() {
        return build_dir_pkg_list(sysroot, &opkg_info, ".control", "/usr/lib/opkg/info");
    }

    let apk_pkgs = resolve_sysroot(sysroot, "/lib/apk/packages");
    if apk_pkgs.is_dir() {
        return build_dir_pkg_list(sysroot, &apk_pkgs, ".list", "/lib/apk/packages");
    }

    String::new()
}

fn build_dir_pkg_list(sysroot: &Path, dir: &Path, suffix: &str, rel_dir: &str) -> String {
    let Ok(entries) = fs::read_dir(dir) else {
        return String::new();
    };
    let mut items = Vec::new();
    for e in entries.flatten() {
        let Ok(fname) = e.file_name().into_string() else {
            continue;
        };
        let Some(pkg) = fname.strip_suffix(suffix) else {
            continue;
        };
        let origin = if resolve_sysroot(sysroot, &format!("/rom{rel_dir}/{fname}")).is_file() {
            "rom"
        } else if resolve_sysroot(sysroot, &format!("/overlay/upper{rel_dir}/{fname}")).is_file() {
            "overlay"
        } else {
            "unknown"
        };
        items.push((pkg.to_string(), origin));
    }
    items.sort_by(|a, b| a.0.cmp(&b.0));
    let mut out = String::new();
    for (pkg, origin) in items {
        out.push_str(&format!("{pkg}\t{origin}\n"));
    }
    out
}

/// Parse `/etc/apk/world` cleanly per `#1207` Sec 3A:
/// - skip `#` comments and `!negations`
/// - strip `[<>=~@].*` version constraints and `@tag`
/// - validate with `is_valid_pkg_name`
/// - exclude names matching ROM `P:` OR ROM `p:` virtual provides
fn collect_user_world_packages(sysroot: &Path) -> Vec<String> {
    let world_path = resolve_sysroot(sysroot, "/etc/apk/world");
    let Ok(text) = fs::read_to_string(&world_path) else {
        return Vec::new();
    };
    let rom_apk_db = resolve_sysroot(sysroot, "/rom/lib/apk/db/installed");
    let (rom_names, rom_provides) = parse_apk_db_names_and_provides(&rom_apk_db);

    let mut seen = BTreeSet::new();
    let mut out = Vec::new();
    for raw_line in text.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') || line.starts_with('!') {
            continue;
        }
        let clean = line
            .split(['<', '>', '=', '~', '@'])
            .next()
            .unwrap_or("")
            .trim();
        if !is_valid_pkg_name(clean) {
            continue;
        }
        if rom_names.contains(clean) || rom_provides.contains(clean) {
            continue;
        }
        if seen.insert(clean.to_string()) {
            out.push(clean.to_string());
        }
    }
    out
}
