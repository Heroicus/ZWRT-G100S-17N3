// SPDX-License-Identifier: GPL-2.0-only
//! FerroOS 6.0 sysupgrade backup, verification, atomic unpack, and firmware image
//! inspection engine (shared by `ferro-apid`, multicall `zte-core`, and standalone `transit.itb`).

mod cli;
mod image;
mod pack;
mod policy;
mod sysinfo;
mod unpack;
mod verify;

use std::path::{Path, PathBuf};

use ferro_common::json::JsonValue;
use ferro_common::manifest::{
    BackupProfile, FerroBackupManifest, PkgRestoreManifest, CONFIG_RESTORED_MARKER_PATH,
};

pub const WEB_RESTORE_MAX_UNCOMPRESSED_BYTES: u64 = policy::WEB_CONFIG_MAX_UNCOMPRESSED_BYTES;
pub const UPGRADE_MAX_UNCOMPRESSED_BYTES: u64 = policy::UPGRADE_MAX_UNCOMPRESSED_BYTES;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VerifyMode {
    Upgrade,
    WebRestore,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UnpackMode {
    Preinit,
    LiveRestore,
}

#[derive(Debug, Clone)]
pub struct PackOptions {
    pub sysroot: PathBuf,
    pub profile: BackupProfile,
    pub conffiles_list: Option<PathBuf>,
    pub overlay_dir: Option<PathBuf>,
    pub skip_unchanged: bool,
    pub staged_fw_bytes: u64,
}

impl Default for PackOptions {
    fn default() -> Self {
        Self {
            sysroot: PathBuf::from("/"),
            profile: BackupProfile::Upgrade,
            conffiles_list: None,
            overlay_dir: None,
            skip_unchanged: false,
            staged_fw_bytes: 0,
        }
    }
}

#[derive(Debug, Clone)]
pub struct PackSummary {
    pub manifest: FerroBackupManifest,
    pub pkg_manifest: PkgRestoreManifest,
    pub compressed_bytes: u64,
}

#[derive(Debug, Clone)]
pub struct VerifyOptions {
    pub mode: VerifyMode,
    pub max_uncompressed: u64,
    pub ubi_avail_bytes: Option<u64>,
    pub rootfs_bytes: Option<u64>,
    pub leb_bytes: Option<u64>,
}

impl VerifyOptions {
    pub fn for_mode(mode: VerifyMode) -> Self {
        let max_uncompressed = match mode {
            VerifyMode::WebRestore => WEB_RESTORE_MAX_UNCOMPRESSED_BYTES,
            VerifyMode::Upgrade => UPGRADE_MAX_UNCOMPRESSED_BYTES,
        };
        Self {
            mode,
            max_uncompressed,
            ubi_avail_bytes: None,
            rootfs_bytes: None,
            leb_bytes: None,
        }
    }
}

#[derive(Debug, Clone)]
pub struct VerifyReport {
    pub legacy: bool,
    pub profile: Option<BackupProfile>,
    pub config_entry_count: usize,
    pub total_entries: usize,
    pub total_uncompressed_bytes: u64,
    pub archive_sha256: String,
    pub manifest: Option<FerroBackupManifest>,
}

#[derive(Debug, Clone)]
pub struct UnpackOptions {
    pub target: PathBuf,
    pub mode: UnpackMode,
    pub max_uncompressed: u64,
    pub sync_compat: bool,
    pub state_file: Option<PathBuf>,
    pub persistent_marker: Option<PathBuf>,
}

impl UnpackOptions {
    pub fn for_mode(mode: UnpackMode) -> Self {
        match mode {
            UnpackMode::Preinit => Self {
                target: PathBuf::from("/"),
                mode,
                max_uncompressed: UPGRADE_MAX_UNCOMPRESSED_BYTES,
                sync_compat: false,
                state_file: Some(PathBuf::from("/tmp/zwrt-config-restored")),
                persistent_marker: Some(PathBuf::from(CONFIG_RESTORED_MARKER_PATH)),
            },
            UnpackMode::LiveRestore => Self {
                target: PathBuf::from("/"),
                mode,
                max_uncompressed: WEB_RESTORE_MAX_UNCOMPRESSED_BYTES,
                sync_compat: true,
                state_file: None,
                persistent_marker: None,
            },
        }
    }
}

#[derive(Debug, Clone)]
pub struct UnpackSummary {
    pub report: VerifyReport,
    pub extracted_files: usize,
    pub compat_synced_to: Option<String>,
    pub merged_accounts: bool,
}

pub fn pack_to_file(output: &Path, opts: &PackOptions) -> Result<PackSummary, String> {
    pack::pack_to_file(output, opts)
}

pub fn pack_to_writer<W: std::io::Write>(
    writer: W,
    opts: &PackOptions,
) -> Result<PackSummary, String> {
    pack::pack_to_writer(writer, opts)
}

pub fn list_files(opts: &PackOptions) -> Result<Vec<String>, String> {
    pack::list_files(opts)
}

pub fn verify_archive(archive: &Path, opts: &VerifyOptions) -> Result<VerifyReport, String> {
    verify::verify_archive(archive, opts)
}

pub fn unpack_archive(archive: &Path, opts: &UnpackOptions) -> Result<UnpackSummary, String> {
    unpack::unpack_archive(archive, opts)
}

pub fn inspect_image(
    image: &Path,
    board: Option<&str>,
    extract_dir: Option<&Path>,
) -> Result<JsonValue, String> {
    image::inspect_image_impl(image, board, extract_dir, None)
}

pub fn run_cli(args: &[String]) -> i32 {
    cli::run_cli(args)
}
