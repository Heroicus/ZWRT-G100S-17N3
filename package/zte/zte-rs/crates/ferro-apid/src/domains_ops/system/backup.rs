// SPDX-License-Identifier: GPL-2.0-only
//! Full OpenWrt `.tar.gz` system backup & upload restore
//! (`GET /api/system/backup/archive`, `POST /api/system/backup/restore`).
//!
//! Uses in-process `ferro_upgrade` streaming pack/verify/unpack (zero `sysupgrade` /
//! `tar -tvzf` subprocesses, eliminating the 512 KiB stdout truncation bypass and ensuring
//! 32 MiB decompression-bomb cap, strict path/type/symlink security checks, safe ROM
//! account merge, stale restore-marker cleanup, and hardware `compat_version` resync).

use std::fs::{self, OpenOptions};
use std::io::Write;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::sync::Mutex;
use std::thread;
use std::time::Duration;

use ferro_common::atomic_io::os_sync;
use ferro_common::manifest::BackupProfile;
use ferro_upgrade::{
    pack_to_file, unpack_archive, verify_archive, PackOptions, UnpackMode, UnpackOptions,
    VerifyMode, VerifyOptions,
};
use zte_sys::json::JsonWriter;
use zte_sys::libc_ffi::monotonic_ms;

use super::ota::{is_ota_handoff_active, truncate_utf8, try_acquire_ota_tx_lock};
use super::super::shared::{is_live_openwrt_sysroot, spawn_detached_shell_cmd};
use crate::domains_net::write_board_header;
use crate::http::{HttpRequest, HttpResponse};
use crate::receipt::{
    EvidenceLevel, ExecutionStage, Freshness, HealthStatus, HwProgrammed, Receipt5D,
};
use crate::snapshot::BoardCapabilities;

pub(super) const BACKUP_ARCHIVE_TMP_NAME: &str = "ferro-backup.tar.gz";
pub(super) const BACKUP_RESTORE_TMP_NAME: &str = "ferro-restore.tar.gz";
const BACKUP_RESTORE_PART_NAME: &str = ".ferro-restore.tar.gz.part";
const REBOOT_AFTER_RESTORE_CMD: &str = "sync && sleep 2 && /sbin/reboot";

static BACKUP_OP_LOCK: Mutex<()> = Mutex::new(());

pub(super) fn has_gzip_magic(bytes: &[u8]) -> bool {
    bytes.len() >= 2 && bytes[0] == 0x1f && bytes[1] == 0x8b
}

pub(super) fn pack_web_config_for_sysroot(
    out_path: &Path,
    sysroot: &Path,
) -> Result<ferro_upgrade::PackSummary, String> {
    let opts = PackOptions {
        sysroot: sysroot.to_path_buf(),
        profile: BackupProfile::WebConfig,
        ..Default::default()
    };
    let summary = pack_to_file(out_path, &opts)?;
    if summary.compressed_bytes > crate::http::MAX_BACKUP_RESTORE_BYTES as u64 {
        let _ = fs::remove_file(out_path);
        return Err(
            "PAYLOAD_TOO_LARGE: 生成的配置备份包超过 8 MiB 恢复上限，请先清理大文件（如 geoip/cache）后重试"
                .to_string(),
        );
    }
    Ok(summary)
}

fn run_inprocess_web_backup(out_path: &Path) -> Result<(), String> {
    pack_web_config_for_sysroot(out_path, Path::new("/")).map(|_| ())
}

fn run_inprocess_live_restore(archive_path: &Path) -> Result<(), String> {
    let opts = UnpackOptions::for_mode(UnpackMode::LiveRestore);
    unpack_archive(archive_path, &opts).map(|_| ())
}

fn is_payload_too_large_err(msg: &str) -> bool {
    let lower = msg.to_ascii_lowercase();
    msg.contains("PAYLOAD_TOO_LARGE")
        || msg.contains("8 MiB")
        || lower.contains("exceeds")
        || lower.contains("too large")
        || lower.contains("limit")
}

pub(super) fn backup_archive_impl(
    request_id: &str,
    work_dir: &Path,
    archive_builder: fn(&Path) -> Result<(), String>,
) -> HttpResponse {
    let _guard = BACKUP_OP_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let tmp_path = work_dir.join(BACKUP_ARCHIVE_TMP_NAME);
    let _ = fs::remove_file(&tmp_path);

    if let Err(msg) = archive_builder(&tmp_path) {
        let _ = fs::remove_file(&tmp_path);
        if is_payload_too_large_err(&msg) {
            return HttpResponse::error_json(
                413,
                "PAYLOAD_TOO_LARGE",
                "生成的配置备份包超过 8 MiB 恢复上限，请先清理大文件（如 geoip/cache）后重试",
                request_id,
            );
        }
        let status = if msg.contains("不存在") { 501 } else { 500 };
        let code = if status == 501 {
            "NOT_SUPPORTED"
        } else {
            "INTERNAL_ERROR"
        };
        return HttpResponse::error_json(status, code, &msg, request_id);
    }

    if let Ok(meta) = fs::metadata(&tmp_path) {
        if meta.len() > crate::http::MAX_BACKUP_RESTORE_BYTES as u64 {
            let _ = fs::remove_file(&tmp_path);
            return HttpResponse::error_json(
                413,
                "PAYLOAD_TOO_LARGE",
                "生成的配置备份包超过 8 MiB 恢复上限，请先清理大文件（如 geoip/cache）后重试",
                request_id,
            );
        }
    }

    let bytes = match fs::read(&tmp_path) {
        Ok(b) => b,
        Err(e) => {
            let _ = fs::remove_file(&tmp_path);
            return HttpResponse::error_json(
                500,
                "INTERNAL_ERROR",
                &format!("读取临时配置备份包失败: {e}"),
                request_id,
            );
        }
    };
    let _ = fs::remove_file(&tmp_path);

    if bytes.len() > crate::http::MAX_BACKUP_RESTORE_BYTES {
        return HttpResponse::error_json(
            413,
            "PAYLOAD_TOO_LARGE",
            "生成的配置备份包超过 8 MiB 恢复上限，请先清理大文件（如 geoip/cache）后重试",
            request_id,
        );
    }

    if !has_gzip_magic(&bytes) {
        return HttpResponse::error_json(
            500,
            "INTERNAL_ERROR",
            "生成的配置备份包格式无效（缺少 GZIP 文件头）",
            request_id,
        );
    }

    HttpResponse::binary_with_type(200, "application/gzip", bytes)
        .with_header(
            "Content-Disposition",
            "attachment; filename=\"ferroos-backup.tar.gz\"",
        )
        .with_header("X-Request-Id", request_id)
}

pub(super) fn backup_restore_impl(
    req: &HttpRequest,
    board: &BoardCapabilities,
    request_id: &str,
    work_dir: &Path,
    restore_runner: fn(&Path) -> Result<(), String>,
    allow_live_restore: bool,
) -> HttpResponse {
    if board.nand_read_only_guard {
        return HttpResponse::error_json_reason(
            403,
            "NAND_READ_ONLY_GUARD",
            "当前主板启用了 NAND 只读防砖保护，禁止恢复系统配置",
            request_id,
            "heyang_nand_read_only",
        );
    }
    if req.body.is_empty() {
        return HttpResponse::error_json(
            400,
            "VALIDATION_ERROR",
            "上传的 .tar.gz 配置备份包为空",
            request_id,
        );
    }
    if req.body.len() > crate::http::MAX_BACKUP_RESTORE_BYTES {
        return HttpResponse::error_json(
            413,
            "PAYLOAD_TOO_LARGE",
            "配置备份包大小不能超过 8 MiB",
            request_id,
        );
    }
    if !has_gzip_magic(&req.body) {
        return HttpResponse::error_json(
            400,
            "VALIDATION_ERROR",
            "无效的 .tar.gz 备份文件（缺少 GZIP 魔数 0x1f 0x8b）",
            request_id,
        );
    }

    let _guard = BACKUP_OP_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let ota_tx_lock = match try_acquire_ota_tx_lock(work_dir) {
        Ok(Some(lock)) => lock,
        Ok(None) => {
            return HttpResponse::error_json(
                409,
                "FLASH_IN_PROGRESS",
                "固件升级正在执行中，禁止同时恢复系统配置并重启",
                request_id,
            );
        }
        Err(e) => return HttpResponse::error_json(500, "INTERNAL_ERROR", &e, request_id),
    };
    if is_ota_handoff_active(work_dir) {
        return HttpResponse::error_json(
            409,
            "FLASH_IN_PROGRESS",
            "固件升级正在执行中，禁止同时恢复系统配置并重启",
            request_id,
        );
    }
    let part_path = work_dir.join(BACKUP_RESTORE_PART_NAME);
    let restore_path = work_dir.join(BACKUP_RESTORE_TMP_NAME);
    let _ = fs::remove_file(&part_path);
    let _ = fs::remove_file(&restore_path);

    let write_res = (|| -> std::io::Result<()> {
        let mut f = OpenOptions::new()
            .create(true)
            .truncate(true)
            .write(true)
            .open(&part_path)?;
        let _ = fs::set_permissions(&part_path, fs::Permissions::from_mode(0o600));
        f.write_all(&req.body)?;
        f.sync_all()?;
        fs::rename(&part_path, &restore_path)?;
        let _ = fs::set_permissions(&restore_path, fs::Permissions::from_mode(0o600));
        Ok(())
    })();
    if let Err(e) = write_res {
        let _ = fs::remove_file(&part_path);
        let _ = fs::remove_file(&restore_path);
        return HttpResponse::error_json(
            500,
            "INTERNAL_ERROR",
            &format!("写入临时配置恢复包失败: {e}"),
            request_id,
        );
    }

    // In-process streaming verification via `ferro-upgrade` (32 MiB bomb cap, strict prefix
    // allowlist rejecting /bin, /sbin, /usr, /lib, setuid, devices, FIFOs, hardlinks, and
    // escaping symlinks, with native legacy v4.6.3-v5.0.3 lone-zero-block compatibility).
    let verify_opts = VerifyOptions::for_mode(VerifyMode::WebRestore);
    let report = match verify_archive(&restore_path, &verify_opts) {
        Ok(rep) => rep,
        Err(reason) => {
            let _ = fs::remove_file(&restore_path);
            return HttpResponse::error_json_reason(
                400,
                "VALIDATION_ERROR",
                "备份压缩包校验失败，不是合法或安全的 .tar.gz 配置归档文件",
                request_id,
                &truncate_utf8(&reason, 512),
            );
        }
    };
    let entries_count = report.total_entries.max(report.config_entry_count);

    if allow_live_restore {
        if let Err(msg) = restore_runner(&restore_path) {
            let _ = fs::remove_file(&restore_path);
            return HttpResponse::error_json(500, "INTERNAL_ERROR", &msg, request_id);
        }
        let _ = fs::remove_file(&restore_path);
        os_sync();
        if let Err(e) = spawn_detached_shell_cmd(REBOOT_AFTER_RESTORE_CMD) {
            return HttpResponse::error_json(500, "INTERNAL_ERROR", &e, request_id);
        }
        // Hold the unified OTA transaction lock across the 2s pre-reboot window so no
        // concurrent OTA upload/flash can race the scheduled reboot.
        let _ = thread::Builder::new()
            .name("ferro-restore-reboot-hold".to_string())
            .stack_size(128 * 1024)
            .spawn(move || {
                let _held = ota_tx_lock;
                thread::sleep(Duration::from_secs(15));
            });
    } else {
        let _ = fs::remove_file(&restore_path);
    }

    let size_bytes = req.body.len() as u64;
    let receipt = Receipt5D {
        config_saved: true,
        runtime_applied: allow_live_restore,
        hw_programmed: HwProgrammed::NotApplicable,
        evidence_verified: EvidenceLevel::Direct,
        rollback_ready: true,
        stage: ExecutionStage::Accepted,
        health: HealthStatus::Healthy,
        evidence: EvidenceLevel::Direct,
        freshness: Freshness::Fresh,
        support: board.board_maturity,
        sampled_mono_ms: monotonic_ms(),
        ttl_ms: 2000,
        summary: format!(
            "system config backup restored ({entries_count} entries, {size_bytes} bytes); reboot scheduled"
        ),
    };

    let mut w = JsonWriter::with_capacity(512);
    w.begin_obj();
    write_board_header(&mut w, board);
    w.kv_bool("ok", true);
    w.kv_bool("restored", true);
    w.kv_bool("rebooting", true);
    w.kv_u64("entries_count", entries_count as u64);
    w.kv_u64("size_bytes", size_bytes);
    w.key("receipt");
    receipt.write_json(&mut w);
    w.end_obj();
    HttpResponse::json(200, w.into_string())
}

/// `GET /api/system/backup/archive`
pub fn handle_system_backup_archive(
    _board: &BoardCapabilities,
    request_id: &str,
) -> HttpResponse {
    backup_archive_impl(request_id, Path::new("/tmp"), run_inprocess_web_backup)
}

/// `POST /api/system/backup/restore`
pub fn handle_system_backup_restore(
    req: &HttpRequest,
    board: &BoardCapabilities,
    request_id: &str,
) -> HttpResponse {
    let allow_live_restore = is_live_openwrt_sysroot(None);
    backup_restore_impl(
        req,
        board,
        request_id,
        Path::new("/tmp"),
        run_inprocess_live_restore,
        allow_live_restore,
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn write_oversized_gzip(path: &Path) -> Result<(), String> {
        let mut buf = vec![0u8; crate::http::MAX_BACKUP_RESTORE_BYTES + 1];
        buf[0] = 0x1f;
        buf[1] = 0x8b;
        fs::write(path, &buf).map_err(|e| e.to_string())
    }

    fn write_small_gzip(path: &Path) -> Result<(), String> {
        fs::write(path, [0x1f, 0x8b, 0x08, 0x00]).map_err(|e| e.to_string())
    }

    #[test]
    fn backup_archive_rejects_oversized_archive_matching_restore_limit() {
        let dir = std::env::temp_dir().join(format!("fa4_backup_size_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();

        let resp_big = backup_archive_impl("bk-big", &dir, write_oversized_gzip);
        assert_eq!(resp_big.status, 413);
        let body_big = String::from_utf8_lossy(&resp_big.body);
        assert!(body_big.contains("PAYLOAD_TOO_LARGE"), "{body_big}");
        assert!(!dir.join(BACKUP_ARCHIVE_TMP_NAME).exists());

        let resp_ok = backup_archive_impl("bk-ok", &dir, write_small_gzip);
        assert_eq!(resp_ok.status, 200);
        assert_eq!(resp_ok.body, vec![0x1f, 0x8b, 0x08, 0x00]);
        assert!(!dir.join(BACKUP_ARCHIVE_TMP_NAME).exists());

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn reboot_command_flushes_filesystem_with_sync_before_reboot() {
        assert!(REBOOT_AFTER_RESTORE_CMD.starts_with("sync && "));
        assert!(REBOOT_AFTER_RESTORE_CMD.contains("/sbin/reboot"));
    }
}
