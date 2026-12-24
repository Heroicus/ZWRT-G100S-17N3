// SPDX-License-Identifier: GPL-2.0-only
//! Full OpenWrt `.tar.gz` system backup & upload restore
//! (`GET /api/system/backup/archive`, `POST /api/system/backup/restore`).

use std::fs::{self, OpenOptions};
use std::io::Write;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::sync::Mutex;

use zte_sys::json::JsonWriter;
use zte_sys::libc_ffi::monotonic_ms;

use super::ota::truncate_utf8;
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

static BACKUP_OP_LOCK: Mutex<()> = Mutex::new(());

pub(super) fn has_gzip_magic(bytes: &[u8]) -> bool {
    bytes.len() >= 2 && bytes[0] == 0x1f && bytes[1] == 0x8b
}

pub(super) fn is_gnu_tar_bin(tar_bin: &str) -> bool {
    matches!(
        crate::live_hw::run_cmd_capture_timeout(tar_bin, &["--version"], 3_000),
        Ok((0, stdout, _)) if stdout.contains("GNU tar")
    )
}

pub(super) fn tar_list_args(restore_str: &str, gnu_tar: bool) -> Vec<&str> {
    if gnu_tar {
        vec!["--ignore-zeros", "-tvzf", restore_str]
    } else {
        vec!["-tvzf", restore_str]
    }
}

fn is_unsafe_tar_path(path: &str) -> bool {
    path.is_empty()
        || path.starts_with('/')
        || path.starts_with('\\')
        || path.split(['/', '\\']).any(|seg| seg == "..")
}

fn is_safe_etc_symlink(src: &str, dst: &str) -> bool {
    let src_t = src.trim();
    let dst_t = dst.trim();
    if is_unsafe_tar_path(src_t) || !src_t.starts_with("etc/") {
        return false;
    }
    if dst_t.is_empty()
        || dst_t.contains('\\')
        || dst_t.split('/').any(|seg| seg == "..")
    {
        return false;
    }
    const FORBIDDEN_ROOTS: &[&str] = &[
        "/bin", "/sbin", "/usr", "/lib", "/proc", "/sys", "/dev", "/overlay", "/root",
    ];
    if dst_t.starts_with('/') {
        if FORBIDDEN_ROOTS
            .iter()
            .any(|p| dst_t == *p || dst_t.starts_with(&format!("{p}/")))
        {
            return false;
        }
        if !(dst_t == "/etc" || dst_t.starts_with("/etc/")) {
            return false;
        }
    }
    let dst_lower = dst_t.to_ascii_lowercase();
    let dst_norm = dst_lower.strip_prefix("/etc/").unwrap_or(&dst_lower);
    const SENSITIVE_TARGETS: &[&str] = &[
        "shadow",
        "shadow-",
        "passwd",
        "passwd-",
        "gshadow",
        "dropbear",
        "authorized_keys",
        "uhttpd.key",
    ];
    if SENSITIVE_TARGETS.iter().any(|s| {
        dst_norm == *s
            || dst_norm.starts_with(&format!("{s}/"))
            || dst_norm.ends_with(&format!("/{s}"))
            || dst_norm.contains(&format!("/{s}/"))
    }) {
        return false;
    }
    true
}

/// Inspect `tar -tvzf` (or plain path list) stdout and reject empty archives, control
/// characters, hardlinks (`h`), device nodes (`b`/`c`), FIFOs/sockets (`p`/`s`),
/// absolute paths, `..` parent traversal, and symlinks whose target escapes `/etc/`.
pub(super) fn validate_tar_entries(tar_list_output: &str) -> Result<usize, String> {
    let mut count = 0usize;
    for raw_line in tar_list_output.lines() {
        let line = raw_line.trim_end_matches('\r');
        if line.is_empty() {
            continue;
        }
        if line.bytes().any(|b| b < 0x20 || b == 0x7f) {
            return Err("备份包条目包含非法控制字符".to_string());
        }
        let b = line.as_bytes();
        let is_verbose = b.len() >= 11
            && matches!(b[0], b'-' | b'd' | b'l' | b'h' | b'b' | b'c' | b'p' | b's')
            && b[1..10]
                .iter()
                .all(|&c| matches!(c, b'r' | b'w' | b'x' | b'-' | b's' | b'S' | b't' | b'T'))
            && b[10].is_ascii_whitespace();
        let entry = if is_verbose {
            let ftype = b[0] as char;
            if matches!(ftype, 'h' | 'b' | 'c' | 'p' | 's') {
                return Err(format!("拒绝含危险特殊文件类型 ({ftype}) 的备份包条目: {line}"));
            }
            // BusyBox/GNU `tar -tvzf` formats:
            //   perms owner/group size YYYY-MM-DD HH:MM:SS path [-> target]
            //   perms owner/group size YYYY-MM-DD HH:MM path [-> target]
            //   perms owner/group size Mon DD HH:MM path [-> target]
            let mut toks = line.split_ascii_whitespace();
            let _perms = toks.next();
            let _owner = toks.next();
            let _size = toks.next();
            let date_tok = toks.next().unwrap_or("");
            let rest_str = if date_tok.contains('-') {
                // Skip time token (`HH:MM` or `HH:MM:SS`), take remainder of line.
                let after_date = line.find(date_tok).map(|i| &line[i + date_tok.len()..]).unwrap_or("");
                let trimmed = after_date.trim_start();
                trimmed
                    .find(|c: char| c.is_ascii_whitespace())
                    .map(|i| trimmed[i..].trim_start())
                    .unwrap_or("")
            } else {
                // BSD/classic format: Mon DD HH:MM path
                let after_date = line.find(date_tok).map(|i| &line[i + date_tok.len()..]).unwrap_or("");
                let after_day = after_date.trim_start();
                let after_day_rest = after_day
                    .find(|c: char| c.is_ascii_whitespace())
                    .map(|i| after_day[i..].trim_start())
                    .unwrap_or("");
                after_day_rest
                    .find(|c: char| c.is_ascii_whitespace())
                    .map(|i| after_day_rest[i..].trim_start())
                    .unwrap_or("")
            };
            if ftype == 'l' {
                let Some((src, dst)) = rest_str.split_once(" -> ") else {
                    return Err(format!("拒绝无法解析目标的符号链接条目: {line}"));
                };
                if !is_safe_etc_symlink(src, dst) {
                    return Err(format!("拒绝逃逸 /etc/ 或包含危险目标的符号链接条目: {line}"));
                }
                src.trim()
            } else if let Some((src, dst)) = rest_str.split_once(" -> ") {
                if !is_safe_etc_symlink(src, dst) {
                    return Err(format!("拒绝含不安全链接目标的备份包条目: {line}"));
                }
                src.trim()
            } else {
                rest_str
            }
        } else if let Some((src, dst)) = line.split_once(" -> ") {
            if !is_safe_etc_symlink(src, dst) {
                return Err(format!("拒绝含不安全链接目标的备份包条目: {line}"));
            }
            src.trim()
        } else {
            line
        };
        if is_unsafe_tar_path(entry) {
            return Err(format!("拒绝含绝对路径或 '..' 穿越的恶意备份包条目: {entry}"));
        }
        count += 1;
    }
    if count == 0 {
        return Err("备份压缩包内不含任何配置文件".to_string());
    }
    Ok(count)
}

fn run_live_sysupgrade_backup(out_path: &Path) -> Result<(), String> {
    if !Path::new("/sbin/sysupgrade").exists() {
        return Err("/sbin/sysupgrade 不存在，无法生成完整配置备份包".to_string());
    }
    let Some(path_str) = out_path.to_str() else {
        return Err("备份路径非有效 UTF-8".to_string());
    };
    let (code, stdout, stderr) =
        crate::live_hw::run_cmd_capture_timeout("/sbin/sysupgrade", &["-b", path_str], 30_000)?;
    if code != 0 {
        let detail = if !stderr.trim().is_empty() {
            stderr.trim().to_string()
        } else if !stdout.trim().is_empty() {
            stdout.trim().to_string()
        } else {
            format!("exit {code}")
        };
        return Err(format!("sysupgrade -b 生成备份失败: {detail}"));
    }
    Ok(())
}

fn run_live_sysupgrade_restore(archive_path: &Path) -> Result<(), String> {
    if !Path::new("/sbin/sysupgrade").exists() {
        return Err("/sbin/sysupgrade 不存在，无法执行配置恢复".to_string());
    }
    let Some(path_str) = archive_path.to_str() else {
        return Err("恢复包路径非有效 UTF-8".to_string());
    };
    let (code, stdout, stderr) =
        crate::live_hw::run_cmd_capture_timeout("/sbin/sysupgrade", &["-r", path_str], 30_000)?;
    if code != 0 {
        let detail = if !stderr.trim().is_empty() {
            stderr.trim().to_string()
        } else if !stdout.trim().is_empty() {
            stdout.trim().to_string()
        } else {
            format!("exit {code}")
        };
        return Err(format!("sysupgrade -r 恢复配置失败: {detail}"));
    }
    Ok(())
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
        f.flush()?;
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

    let Some(restore_str) = restore_path.to_str() else {
        let _ = fs::remove_file(&restore_path);
        return HttpResponse::error_json(
            500,
            "INTERNAL_ERROR",
            "临时配置恢复路径非有效 UTF-8",
            request_id,
        );
    };

    // Inspect archive with `tar -tvzf` (LD_PRELOAD stripped) to verify integrity & block
    // traversal/links/devices. On GNU tar, pass `--ignore-zeros` so historical FerroOS
    // 4.6.3-5.0.3 backups containing a lone zero block before `/etc/config/*` still list
    // and validate all members instead of stopping early at synthetic metadata.
    let list_args = tar_list_args(restore_str, is_gnu_tar_bin("tar"));
    let tar_list = match crate::live_hw::run_cmd_capture_timeout("tar", &list_args, 15_000) {
        Ok((0, stdout, _)) => stdout,
        Ok((code, _, stderr)) => {
            let _ = fs::remove_file(&restore_path);
            let reason = if !stderr.trim().is_empty() {
                truncate_utf8(stderr.trim(), 512)
            } else {
                format!("tar -tvzf exit {code}")
            };
            return HttpResponse::error_json_reason(
                400,
                "VALIDATION_ERROR",
                "备份压缩包校验失败，不是合法的 .tar.gz 归档文件",
                request_id,
                &reason,
            );
        }
        Err(e) => {
            let _ = fs::remove_file(&restore_path);
            return HttpResponse::error_json(
                500,
                "INTERNAL_ERROR",
                &format!("执行 tar -tvzf 校验失败: {e}"),
                request_id,
            );
        }
    };

    let entries_count = match validate_tar_entries(&tar_list) {
        Ok(n) => n,
        Err(msg) => {
            let _ = fs::remove_file(&restore_path);
            return HttpResponse::error_json(400, "VALIDATION_ERROR", &msg, request_id);
        }
    };

    if allow_live_restore {
        if let Err(msg) = restore_runner(&restore_path) {
            let _ = fs::remove_file(&restore_path);
            return HttpResponse::error_json(500, "INTERNAL_ERROR", &msg, request_id);
        }
        let _ = fs::remove_file(&restore_path);
        if let Err(e) = spawn_detached_shell_cmd("sleep 2 && /sbin/reboot") {
            return HttpResponse::error_json(500, "INTERNAL_ERROR", &e, request_id);
        }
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
    backup_archive_impl(request_id, Path::new("/tmp"), run_live_sysupgrade_backup)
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
        run_live_sysupgrade_restore,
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
    fn tar_list_args_enables_ignore_zeros_only_for_gnu_tar() {
        assert_eq!(
            tar_list_args("/tmp/ferro-restore.tar.gz", true),
            vec!["--ignore-zeros", "-tvzf", "/tmp/ferro-restore.tar.gz"]
        );
        assert_eq!(
            tar_list_args("/tmp/ferro-restore.tar.gz", false),
            vec!["-tvzf", "/tmp/ferro-restore.tar.gz"]
        );

        let dir = std::env::temp_dir().join(format!("fa4_tar_probe_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();

        let gnu_stub = dir.join("gnu-tar");
        fs::write(&gnu_stub, "#!/bin/sh\necho 'tar (GNU tar) 1.35'\n").unwrap();
        fs::set_permissions(&gnu_stub, fs::Permissions::from_mode(0o755)).unwrap();
        assert!(is_gnu_tar_bin(gnu_stub.to_str().unwrap()));

        let busybox_stub = dir.join("bb-tar");
        fs::write(&busybox_stub, "#!/bin/sh\nexit 1\n").unwrap();
        fs::set_permissions(&busybox_stub, fs::Permissions::from_mode(0o755)).unwrap();
        assert!(!is_gnu_tar_bin(busybox_stub.to_str().unwrap()));

        let bsd_stub = dir.join("bsd-tar");
        fs::write(&bsd_stub, "#!/bin/sh\necho 'bsdtar 3.5.3 - libarchive 3.7.4'\n").unwrap();
        fs::set_permissions(&bsd_stub, fs::Permissions::from_mode(0o755)).unwrap();
        assert!(!is_gnu_tar_bin(bsd_stub.to_str().unwrap()));

        let _ = fs::remove_dir_all(&dir);
    }
}
