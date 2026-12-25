// SPDX-License-Identifier: GPL-2.0-only
//! Archive verification engine: full gzip CRC+EOF, tar framing, manifest SHA-256,
//! adversarial security checks, legacy lone-zero compatibility, and UBIFS headroom guard.

use std::collections::BTreeSet;
use std::fs::{self, File};
use std::io::Read;
use std::path::Path;

use ferro_common::gzip::GunzipStreamReader;
use ferro_common::manifest::{
    FerroBackupManifest, ManifestEntry, FERRO_MANIFEST_REL_PATH,
};
use ferro_common::sha256::{sha256_file, Sha256};
use ferro_common::tar::{TarEntryKind, TarReader};

use crate::policy::{is_real_config_entry, validate_archive_entry, UBIFS_RESERVED_LEBS};
use crate::{VerifyOptions, VerifyReport};

const MAX_MANIFEST_BYTES: usize = 4 * 1024 * 1024;
pub const INSUFFICIENT_SPACE_PREFIX: &str = "insufficient space:";

#[derive(Debug, Clone)]
struct ObservedEntry {
    path: String,
    kind: String,
    size: u64,
    sha256: Option<String>,
    link_target: Option<String>,
}

/// Verify a `.tar.gz` backup archive against security, integrity, manifest, and UBIFS space rules.
pub fn verify_archive(archive: &Path, opts: &VerifyOptions) -> Result<VerifyReport, String> {
    verify_archive_inner(archive, opts, false)
}

/// Internal variant supporting uncompressed `/tmp/sysupgrade.tar` (preinit legacy path only).
pub(crate) fn verify_archive_inner(
    archive: &Path,
    opts: &VerifyOptions,
    uncompressed: bool,
) -> Result<VerifyReport, String> {
    let meta = fs::metadata(archive)
        .map_err(|e| format!("failed to stat archive '{}': {e}", archive.display()))?;
    if !meta.is_file() || meta.len() == 0 {
        return Err(format!("archive '{}' is missing or empty", archive.display()));
    }
    let compressed_size = meta.len();
    let (archive_sha256, _) = sha256_file(archive)
        .map_err(|e| format!("failed hashing archive '{}': {e}", archive.display()))?;

    let report = if uncompressed {
        let file = File::open(archive)
            .map_err(|e| format!("failed opening archive '{}': {e}", archive.display()))?;
        let limited = BoundedReader::new(file, opts.max_uncompressed);
        scan_tar_stream(limited, opts, compressed_size, archive_sha256, |r| {
            r.check_within_limit()
        })?
    } else {
        let gz = GunzipStreamReader::from_file(archive, opts.max_uncompressed)
            .map_err(|e| format!("invalid gzip archive '{}': {e}", archive.display()))?;
        scan_tar_stream(gz, opts, compressed_size, archive_sha256, |r| {
            r.finish()
                .map(|_| ())
                .map_err(|e| format!("gzip integrity verification failed: {e}"))
        })?
    };

    Ok(report)
}

fn scan_tar_stream<R: Read, F>(
    reader: R,
    opts: &VerifyOptions,
    compressed_size: u64,
    archive_sha256: String,
    finalize_stream: F,
) -> Result<VerifyReport, String>
where
    F: FnOnce(R) -> Result<(), String>,
{
    let mut tar = TarReader::new(reader).with_allow_lone_zero_blocks(true);

    let mut observed: Vec<ObservedEntry> = Vec::new();
    let mut seen_paths: BTreeSet<String> = BTreeSet::new();
    let mut non_dir_paths: BTreeSet<String> = BTreeSet::new();
    let mut dir_ancestors: BTreeSet<String> = BTreeSet::new();
    let mut parsed_manifest: Option<FerroBackupManifest> = None;
    let mut total_uncompressed_bytes: u64 = 0;
    let mut config_entry_count: usize = 0;
    let mut total_entries: usize = 0;
    let mut buf = vec![0u8; 32 * 1024];

    while let Some(mut entry) = tar
        .next_entry()
        .map_err(|e| format!("corrupt tar archive: {e}"))?
    {
        let hdr = entry.header().clone();

        // Reject non-zero payload size on non-regular entries (prevents PAX size=u64::MAX
        // drain overflow/forgery on Dir/Symlink headers).
        if hdr.kind != TarEntryKind::File && hdr.size != 0 {
            return Err(format!(
                "non-regular tar entry '{}' ({}) has non-zero size {}",
                hdr.path,
                hdr.kind.as_str(),
                hdr.size
            ));
        }
        if hdr.size > opts.max_uncompressed {
            return Err("uncompressed size limit exceeded".to_string());
        }

        let Some(norm_path) = validate_archive_entry(
            &hdr.path,
            hdr.kind,
            hdr.mode,
            hdr.link_target.as_deref(),
            opts.mode,
        )?
        else {
            continue;
        };

        // Reject duplicate paths and Dir / File / Symlink ancestor conflicts in either order
        if !seen_paths.insert(norm_path.clone()) {
            return Err(format!("duplicate path rejected in archive: '{norm_path}'"));
        }
        register_and_check_ancestors(&norm_path, hdr.kind, &mut non_dir_paths, &mut dir_ancestors)?;

        total_entries += 1;

        if norm_path == FERRO_MANIFEST_REL_PATH && hdr.kind == TarEntryKind::File {
            if parsed_manifest.is_some() {
                return Err("duplicate etc/backup/ferro-manifest.json in archive".to_string());
            }
            let text = entry
                .read_to_string(MAX_MANIFEST_BYTES)
                .map_err(|e| format!("failed reading ferro-manifest.json: {e}"))?;
            let m = FerroBackupManifest::parse(&text)
                .map_err(|e| format!("invalid ferro-manifest.json: {e}"))?;
            total_uncompressed_bytes = total_uncompressed_bytes.saturating_add(hdr.size);
            if total_uncompressed_bytes > opts.max_uncompressed {
                return Err("uncompressed size limit exceeded".to_string());
            }
            parsed_manifest = Some(m);
            continue;
        }

        let sha_opt = if hdr.kind == TarEntryKind::File {
            total_uncompressed_bytes = total_uncompressed_bytes.saturating_add(hdr.size);
            if total_uncompressed_bytes > opts.max_uncompressed {
                return Err("uncompressed size limit exceeded".to_string());
            }
            let mut hasher = Sha256::new();
            let mut read_total: u64 = 0;
            loop {
                let n = entry
                    .read(&mut buf)
                    .map_err(|e| format!("failed reading tar member '{norm_path}': {e}"))?;
                if n == 0 {
                    break;
                }
                hasher.update(&buf[..n]);
                read_total = read_total.saturating_add(n as u64);
            }
            if read_total != hdr.size {
                return Err(format!(
                    "truncated tar member '{norm_path}' ({read_total} of {} bytes)",
                    hdr.size
                ));
            }
            Some(hasher.finalize_hex())
        } else {
            None
        };

        if is_real_config_entry(&norm_path, hdr.kind) {
            config_entry_count += 1;
        }

        observed.push(ObservedEntry {
            path: norm_path,
            kind: hdr.kind.as_str().to_string(),
            size: hdr.size,
            sha256: sha_opt,
            link_target: hdr.link_target,
        });
    }

    let skipped_lone_zeros = tar.skipped_lone_zero_blocks();
    let mut inner = tar.into_inner();
    // Drain any trailing bytes after the 2-zero-block EOF trailer: allow standard tar
    // zero-padding (e.g. 10 KiB blocking factor) but strictly reject any non-zero trailing
    // garbage or smuggled second tar archive.
    loop {
        let n = inner
            .read(&mut buf)
            .map_err(|e| format!("failed verifying archive trailer: {e}"))?;
        if n == 0 {
            break;
        }
        if buf[..n].iter().any(|&b| b != 0) {
            return Err("trailing non-zero data after tar EOF rejected".to_string());
        }
    }
    finalize_stream(inner)?;

    if config_entry_count == 0 {
        return Err(
            "archive contains no valid configuration files (empty or metadata-only backup)"
                .to_string(),
        );
    }

    let (legacy, profile) = if let Some(ref manifest) = parsed_manifest {
        if skipped_lone_zeros > 0 {
            return Err(
                "ferro-manifest archive unexpectedly contains lone 512-byte zero blocks"
                    .to_string(),
            );
        }
        verify_manifest_matches_observed(manifest, &observed, config_entry_count)?;
        (false, Some(manifest.profile))
    } else {
        (true, None)
    };

    // Enforce UBIFS headroom when UBI geometry is supplied (fixes `#1208` P0-3)
    if let Some(ubi_avail) = opts.ubi_avail_bytes {
        let required = match (opts.rootfs_bytes, opts.leb_bytes) {
            (Some(rsz), Some(leb)) if leb > 0 => {
                let rootfs_lebs = rsz.div_ceil(leb);
                let rootfs_rounded = rootfs_lebs.saturating_mul(leb);
                let overhead = UBIFS_RESERVED_LEBS.saturating_mul(leb);
                rootfs_rounded
                    .saturating_add(compressed_size)
                    .saturating_add(total_uncompressed_bytes)
                    .saturating_add(overhead)
            }
            _ => compressed_size.saturating_add(total_uncompressed_bytes),
        };
        if required > ubi_avail {
            return Err(format!(
                "{INSUFFICIENT_SPACE_PREFIX} UBIFS headroom check failed (need {required} bytes for rounded rootfs + compressed {compressed_size} + uncompressed {total_uncompressed_bytes} + overhead, only {ubi_avail} bytes available)"
            ));
        }
    }

    Ok(VerifyReport {
        legacy,
        profile,
        config_entry_count,
        total_entries,
        total_uncompressed_bytes,
        archive_sha256,
        manifest: parsed_manifest,
    })
}

fn register_and_check_ancestors(
    path: &str,
    kind: TarEntryKind,
    non_dir_paths: &mut BTreeSet<String>,
    dir_ancestors: &mut BTreeSet<String>,
) -> Result<(), String> {
    let mut cur = path;
    while let Some((parent, _)) = cur.rsplit_once('/') {
        if non_dir_paths.contains(parent) {
            return Err(format!(
                "archive entry '{path}' conflicts with non-directory ancestor '{parent}'"
            ));
        }
        dir_ancestors.insert(parent.to_string());
        cur = parent;
    }

    match kind {
        TarEntryKind::Dir => {
            if non_dir_paths.contains(path) {
                return Err(format!(
                    "directory entry '{path}' conflicts with existing non-directory entry"
                ));
            }
            dir_ancestors.insert(path.to_string());
        }
        TarEntryKind::File | TarEntryKind::Symlink => {
            if dir_ancestors.contains(path) {
                return Err(format!(
                    "non-directory entry '{path}' conflicts with existing directory ancestor"
                ));
            }
            non_dir_paths.insert(path.to_string());
        }
        _ => {}
    }
    Ok(())
}

fn verify_manifest_matches_observed(
    manifest: &FerroBackupManifest,
    observed: &[ObservedEntry],
    actual_config_count: usize,
) -> Result<(), String> {
    if manifest.entries.len() != observed.len() {
        return Err(format!(
            "manifest entry count mismatch: manifest has {}, archive contains {}",
            manifest.entries.len(),
            observed.len()
        ));
    }
    if manifest.config_entry_count != actual_config_count as u64 {
        return Err(format!(
            "manifest config_entry_count mismatch: manifest={}, actual={actual_config_count}",
            manifest.config_entry_count
        ));
    }

    let mut sum_sizes: u64 = 0;
    for (m_entry, obs) in manifest.entries.iter().zip(observed.iter()) {
        verify_single_entry(m_entry, obs)?;
        sum_sizes = sum_sizes.saturating_add(obs.size);
    }

    if manifest.total_uncompressed_bytes != sum_sizes {
        return Err(format!(
            "manifest total_uncompressed_bytes mismatch: manifest={}, actual={sum_sizes}",
            manifest.total_uncompressed_bytes
        ));
    }
    Ok(())
}

fn verify_single_entry(m: &ManifestEntry, obs: &ObservedEntry) -> Result<(), String> {
    if m.path != obs.path || m.kind != obs.kind || m.size != obs.size {
        return Err(format!(
            "manifest entry mismatch for '{}' (expected kind={} size={}, got path='{}' kind={} size={})",
            m.path, m.kind, m.size, obs.path, obs.kind, obs.size
        ));
    }
    if m.kind == "file" {
        match (&m.sha256, &obs.sha256) {
            (Some(exp), Some(act)) if exp.eq_ignore_ascii_case(act) => {}
            (Some(exp), Some(act)) => {
                return Err(format!(
                    "SHA-256 mismatch for '{}' (manifest={}, actual={})",
                    m.path, exp, act
                ));
            }
            _ => {
                return Err(format!("missing SHA-256 digest for file '{}'", m.path));
            }
        }
    } else if m.kind == "symlink" && m.link_target != obs.link_target {
        return Err(format!(
            "symlink target mismatch for '{}': manifest={:?}, actual={:?}",
            m.path, m.link_target, obs.link_target
        ));
    }
    Ok(())
}

struct BoundedReader<R: Read> {
    inner: R,
    limit: u64,
    read: u64,
}

impl<R: Read> BoundedReader<R> {
    fn new(inner: R, limit: u64) -> Self {
        Self {
            inner,
            limit,
            read: 0,
        }
    }

    fn check_within_limit(self) -> Result<(), String> {
        if self.read > self.limit {
            Err("uncompressed size limit exceeded".to_string())
        } else {
            Ok(())
        }
    }
}

impl<R: Read> Read for BoundedReader<R> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        if self.read >= self.limit {
            let mut probe = [0u8; 1];
            let n = self.inner.read(&mut probe)?;
            if n > 0 {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    "uncompressed size limit exceeded",
                ));
            }
            return Ok(0);
        }
        let max_now = (self.limit - self.read).min(buf.len() as u64) as usize;
        let n = self.inner.read(&mut buf[..max_now])?;
        self.read = self.read.saturating_add(n as u64);
        Ok(n)
    }
}
