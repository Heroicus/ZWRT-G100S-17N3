// SPDX-License-Identifier: GPL-2.0-only
//! Zero-byte `/tmp` streaming sysupgrade image inspector for `zte-g100-image.sh`.

use std::collections::BTreeSet;
use std::fs::{self, File};
use std::io::{Read, Write};
use std::path::Path;

use ferro_common::json::JsonValue;
use ferro_common::sha256::Sha256;
use ferro_common::tar::{TarEntryKind, TarReader};

use crate::sysinfo::normalize_board;

const FIT_HARD_LIMIT_BYTES: u64 = 15 * 1024 * 1024; // 15_728_640
const MAGIC_FIT: [u8; 4] = [0xd0, 0x0d, 0xfe, 0xed];
const MAGIC_SQUASHFS: [u8; 4] = [0x68, 0x73, 0x71, 0x73];
const MAX_RELEASE_BYTES: u64 = 16 * 1024;
const MAX_SIG_BYTES: u64 = 4 * 1024;
const MAX_CONTROL_BYTES: usize = 4096;

fn expected_board_dir(board: &str) -> Result<String, String> {
    let norm = normalize_board(board);
    match norm.as_str() {
        "zte,g100p-17n3-256m" => Ok("zte_g100p-17n3-256m".to_string()),
        "zte,g100p-17n6" => Ok("zte_g100p-17n6".to_string()),
        "zte,g100s-17n3" => Ok("zte_g100s-17n3".to_string()),
        other => Ok(other.replace(',', "_")),
    }
}

/// Inspect a sysupgrade tar firmware image in a single streaming pass.
///
/// - When `extract_dir` is `None` (`sysupgrade -T` check mode), writes **0 bytes** to disk
///   for `kernel` and `root` while verifying tar member allowlist, `CONTROL`, FIT/SquashFS
///   magics, 15 MiB kernel ceiling, and streaming SHA-256 digests.
/// - When `extract_dir` is `Some(dir)` (`write` mode), extracts `kernel`, `root`, `release`,
///   and `sig` into `dir` in the same single pass.
/// - `extract_sig_dir` (internal helper for CLI `check` mode) extracts ONLY the tiny
///   `ZWRT.release` (<=16 KiB) and `ZWRT.release.sig` (<=4 KiB) files for `/usr/bin/usign`
///   verification without writing `kernel` or `root` to `/tmp`.
pub fn inspect_image_impl(
    image: &Path,
    board: Option<&str>,
    extract_dir: Option<&Path>,
    extract_sig_dir: Option<&Path>,
) -> Result<JsonValue, String> {
    let file = File::open(image)
        .map_err(|e| format!("failed to open firmware image '{}': {e}", image.display()))?;
    let mut reader = TarReader::new(file);

    let expected_prefix = match board {
        Some(b) if !b.trim().is_empty() => Some(format!("sysupgrade-{}/", expected_board_dir(b)?)),
        _ => None,
    };
    let require_control = board
        .map(normalize_board)
        .is_some_and(|b| b == "zte,g100p-17n6");

    let mut detected_prefix: Option<String> = expected_prefix.clone();
    let mut seen: BTreeSet<String> = BTreeSet::new();
    let mut entries_list: Vec<String> = Vec::new();
    let mut control_text: Option<String> = None;

    let mut kernel_size: Option<u64> = None;
    let mut kernel_sha256: Option<String> = None;
    let mut root_size: Option<u64> = None;
    let mut root_sha256: Option<String> = None;
    let mut has_release = false;
    let mut has_sig = false;

    if let Some(dir) = extract_dir {
        fs::create_dir_all(dir)
            .map_err(|e| format!("failed creating extract dir '{}': {e}", dir.display()))?;
    }
    if let Some(dir) = extract_sig_dir {
        fs::create_dir_all(dir)
            .map_err(|e| format!("failed creating sig dir '{}': {e}", dir.display()))?;
    }

    while let Some(mut entry) = reader
        .next_entry()
        .map_err(|e| format!("invalid sysupgrade tar archive: {e}"))?
    {
        let raw_path = entry.path().to_string();
        let kind = entry.header().kind;
        let size = entry.size();

        if raw_path.starts_with('/') || raw_path.contains("..") || raw_path.contains('\\') {
            return Err(format!("unsafe path in firmware tar: '{raw_path}'"));
        }

        let prefix = match detected_prefix {
            Some(ref p) => p.clone(),
            None => {
                let first_seg = raw_path.split('/').next().unwrap_or("");
                if !first_seg.starts_with("sysupgrade-") || first_seg.len() <= "sysupgrade-".len() {
                    return Err(format!(
                        "unexpected top-level firmware tar entry '{raw_path}'"
                    ));
                }
                let p = format!("{first_seg}/");
                detected_prefix = Some(p.clone());
                p
            }
        };

        if !raw_path.starts_with(&prefix) {
            return Err(format!(
                "firmware entry '{raw_path}' does not match prefix '{prefix}'"
            ));
        }
        if !seen.insert(raw_path.clone()) {
            return Err(format!("duplicate firmware tar entry '{raw_path}'"));
        }
        entries_list.push(raw_path.clone());

        let rest = &raw_path[prefix.len()..];
        if rest.is_empty() {
            if kind != TarEntryKind::Dir {
                return Err(format!("prefix entry '{raw_path}' must be a directory"));
            }
            continue;
        }

        if kind != TarEntryKind::File {
            return Err(format!(
                "firmware member '{raw_path}' must be a regular file"
            ));
        }

        match rest {
            "CONTROL" => {
                let text = entry
                    .read_to_string(MAX_CONTROL_BYTES)
                    .map_err(|e| format!("failed reading CONTROL: {e}"))?;
                let trimmed = text.trim_end_matches(['\r', '\n']);
                let board_suffix = prefix
                    .strip_prefix("sysupgrade-")
                    .unwrap_or("")
                    .trim_end_matches('/');
                let expected = format!("BOARD={board_suffix}");
                if trimmed != expected {
                    return Err(format!(
                        "CONTROL mismatch: expected '{expected}', got '{trimmed}'"
                    ));
                }
                control_text = Some(trimmed.to_string());
            }
            "kernel" => {
                if size == 0 || size > FIT_HARD_LIMIT_BYTES {
                    return Err(format!(
                        "kernel size {size} out of bounds (1..={FIT_HARD_LIMIT_BYTES})"
                    ));
                }
                let out_path = extract_dir.map(|d| d.join("kernel"));
                let (magic, sha) = stream_hash_and_maybe_write(&mut entry, size, out_path.as_deref())?;
                if magic != MAGIC_FIT {
                    return Err(format!(
                        "invalid kernel magic {:02x}{:02x}{:02x}{:02x} (expected d00dfeed)",
                        magic[0], magic[1], magic[2], magic[3]
                    ));
                }
                kernel_size = Some(size);
                kernel_sha256 = Some(sha);
            }
            "root" => {
                if size == 0 {
                    return Err("root image is empty".to_string());
                }
                let out_path = extract_dir.map(|d| d.join("root"));
                let (magic, sha) = stream_hash_and_maybe_write(&mut entry, size, out_path.as_deref())?;
                if magic != MAGIC_SQUASHFS {
                    return Err(format!(
                        "invalid root magic {:02x}{:02x}{:02x}{:02x} (expected 68737173)",
                        magic[0], magic[1], magic[2], magic[3]
                    ));
                }
                root_size = Some(size);
                root_sha256 = Some(sha);
            }
            "dtb" => {
                // Allowed optional member; drained automatically by TarReader
            }
            "ZWRT.release" => {
                if size == 0 || size > MAX_RELEASE_BYTES {
                    return Err(format!(
                        "ZWRT.release size {size} out of bounds (1..={MAX_RELEASE_BYTES})"
                    ));
                }
                let bytes = entry
                    .read_to_vec(MAX_RELEASE_BYTES as usize)
                    .map_err(|e| format!("failed reading ZWRT.release: {e}"))?;
                if let Some(dir) = extract_dir.or(extract_sig_dir) {
                    fs::write(dir.join("release"), &bytes)
                        .map_err(|e| format!("failed writing release metadata: {e}"))?;
                }
                has_release = true;
            }
            "ZWRT.release.sig" => {
                if size == 0 || size > MAX_SIG_BYTES {
                    return Err(format!(
                        "ZWRT.release.sig size {size} out of bounds (1..={MAX_SIG_BYTES})"
                    ));
                }
                let bytes = entry
                    .read_to_vec(MAX_SIG_BYTES as usize)
                    .map_err(|e| format!("failed reading ZWRT.release.sig: {e}"))?;
                if let Some(dir) = extract_dir.or(extract_sig_dir) {
                    fs::write(dir.join("sig"), &bytes)
                        .map_err(|e| format!("failed writing signature metadata: {e}"))?;
                }
                has_sig = true;
            }
            other => {
                return Err(format!("unexpected firmware tar member '{other}'"));
            }
        }
    }

    let prefix = detected_prefix
        .ok_or_else(|| "firmware tar archive contains no entries".to_string())?;
    let (Some(ksz), Some(ksha)) = (kernel_size, kernel_sha256) else {
        return Err("firmware tar missing kernel member".to_string());
    };
    let (Some(rsz), Some(rsha)) = (root_size, root_sha256) else {
        return Err("firmware tar missing root member".to_string());
    };
    if require_control && control_text.is_none() {
        return Err("firmware tar missing required CONTROL member".to_string());
    }
    if has_sig && !has_release {
        return Err("firmware tar has ZWRT.release.sig without ZWRT.release".to_string());
    }

    let prefix_trimmed = prefix.trim_end_matches('/').to_string();
    let board_dir = prefix_trimmed
        .strip_prefix("sysupgrade-")
        .unwrap_or("")
        .to_string();

    Ok(JsonValue::Object(vec![
        ("prefix".to_string(), JsonValue::Str(prefix_trimmed)),
        ("board_dir".to_string(), JsonValue::Str(board_dir)),
        (
            "has_control".to_string(),
            JsonValue::Bool(control_text.is_some()),
        ),
        (
            "control".to_string(),
            match control_text {
                Some(s) => JsonValue::Str(s),
                None => JsonValue::Null,
            },
        ),
        ("kernel_size".to_string(), JsonValue::Uint(ksz)),
        ("kernel_sha256".to_string(), JsonValue::Str(ksha)),
        ("root_size".to_string(), JsonValue::Uint(rsz)),
        ("root_sha256".to_string(), JsonValue::Str(rsha)),
        ("signed".to_string(), JsonValue::Bool(has_sig)),
        (
            "entries".to_string(),
            JsonValue::Array(entries_list.into_iter().map(JsonValue::Str).collect()),
        ),
    ]))
}

fn stream_hash_and_maybe_write<R: Read>(
    reader: &mut R,
    expected_size: u64,
    out_path: Option<&Path>,
) -> Result<([u8; 4], String), String> {
    let mut out_file = match out_path {
        Some(p) => Some(
            File::create(p)
                .map_err(|e| format!("failed creating '{}': {e}", p.display()))?,
        ),
        None => None,
    };

    let mut hasher = Sha256::new();
    let mut buf = vec![0u8; 32 * 1024];
    let mut magic = [0u8; 4];
    let mut magic_len = 0usize;
    let mut total = 0u64;

    loop {
        let n = reader
            .read(&mut buf)
            .map_err(|e| format!("error reading firmware payload: {e}"))?;
        if n == 0 {
            break;
        }
        if magic_len < 4 {
            let take = (4 - magic_len).min(n);
            magic[magic_len..magic_len + take].copy_from_slice(&buf[..take]);
            magic_len += take;
        }
        hasher.update(&buf[..n]);
        if let Some(ref mut f) = out_file {
            f.write_all(&buf[..n])
                .map_err(|e| format!("error writing extracted firmware payload: {e}"))?;
        }
        total = total.saturating_add(n as u64);
    }

    if let Some(ref mut f) = out_file {
        f.flush()
            .map_err(|e| format!("error flushing extracted firmware payload: {e}"))?;
    }

    if total != expected_size {
        return Err(format!(
            "truncated firmware payload: read {total} of {expected_size} bytes"
        ));
    }
    if magic_len < 4 {
        return Err(format!("firmware payload too short ({total} bytes)"));
    }
    Ok((magic, hasher.finalize_hex()))
}
