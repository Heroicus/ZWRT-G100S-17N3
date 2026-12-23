// SPDX-License-Identifier: GPL-2.0-only
//! Manual local firmware upload, `sysupgrade --test`, and safe flash
//! (`/api/system/ota/upload`, `/api/system/ota/flash`).

use std::collections::BTreeMap;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::os::unix::fs::PermissionsExt;
use std::os::unix::process::CommandExt;
use std::path::Path;
use std::process::{Command, Stdio};
use std::sync::Mutex;

use zte_ota::sha256::{is_valid_sha256_hex, sha256_file, sha256_hex_eq};
use zte_sys::json::JsonWriter;
use zte_sys::libc_ffi::monotonic_ms;

use super::super::shared::{extract_json_bool_flex, is_live_openwrt_sysroot};
use crate::domains_net::{build_write_receipt, save_tsv_map, write_board_header};
use crate::http::{extract_json_string, HttpRequest, HttpResponse};
use crate::receipt::{
    EvidenceLevel, ExecutionStage, Freshness, HealthStatus, HwProgrammed, Receipt5D,
};
use crate::snapshot::BoardCapabilities;

pub(super) const OTA_UPLOAD_MAX_TOTAL_BYTES: u64 = 64 * 1024 * 1024;
const OTA_UPLOAD_HEADROOM_BYTES: u64 = 32 * 1024 * 1024;
const OTA_MEM_AVAIL_HEADROOM_BYTES: u64 = 48 * 1024 * 1024;
const OTA_FLASH_ERR_LOG_PATH: &str = "/tmp/ferro-flash-err.log";
pub(super) const OTA_UPLOAD_PART_NAME: &str = "ferro-upload.bin.part";
pub(super) const OTA_UPLOAD_FINAL_NAME: &str = "ferro-firmware.bin";
pub(super) const OTA_UPLOAD_META_NAME: &str = "ferro-firmware.meta";
pub(super) const OTA_FLASH_LOCK_NAME: &str = "ferro-ota-flashing.lock";

static OTA_UPLOAD_LOCK: Mutex<()> = Mutex::new(());

fn read_mem_available_bytes() -> Option<u64> {
    let raw = fs::read_to_string("/proc/meminfo").ok()?;
    for line in raw.lines() {
        if let Some(rest) = line.strip_prefix("MemAvailable:") {
            let kib = rest.split_ascii_whitespace().next()?.parse::<u64>().ok()?;
            return Some(kib.saturating_mul(1024));
        }
    }
    None
}

fn sanitize_upload_filename(raw: &str) -> Result<String, &'static str> {
    let name = raw.trim();
    if name.is_empty() || name.len() > 128 {
        return Err("固件文件名无效或长度超过 128 字符");
    }
    if name.contains('/') || name.contains('\\') || name.contains("..") {
        return Err("固件文件名不允许包含路径分隔符或相对路径");
    }
    if name.bytes().any(|b| b < 0x20 || b == 0x7f) {
        return Err("固件文件名包含非法控制字符");
    }
    Ok(name.to_string())
}

fn is_forbidden_itb_filename(name: &str) -> bool {
    name.to_ascii_lowercase().ends_with(".itb")
}

pub(super) fn truncate_utf8(s: &str, max_bytes: usize) -> String {
    if s.len() <= max_bytes {
        return s.to_string();
    }
    let mut end = max_bytes;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    s[..end].to_string()
}

fn run_live_sysupgrade_test_with_mode(firmware_path: &Path, keep_config: bool) -> (bool, String) {
    if !Path::new("/sbin/sysupgrade").exists() {
        return (false, "/sbin/sysupgrade 不存在，无法执行兼容性校验".to_string());
    }
    let Some(path_str) = firmware_path.to_str() else {
        return (false, "固件路径非有效 UTF-8".to_string());
    };
    let args: Vec<&str> = if keep_config {
        vec!["--test", path_str]
    } else {
        vec!["--test", "-n", path_str]
    };
    match crate::live_hw::run_cmd_capture_timeout(
        "/sbin/sysupgrade",
        &args,
        30_000,
    ) {
        Ok((code, stdout, stderr)) => {
            let mut combined = String::new();
            let o = stdout.trim();
            let e = stderr.trim();
            if !o.is_empty() {
                combined.push_str(o);
            }
            if !e.is_empty() {
                if !combined.is_empty() {
                    combined.push('\n');
                }
                combined.push_str(e);
            }
            if combined.is_empty() {
                combined = if code == 0 {
                    "sysupgrade --test passed".to_string()
                } else {
                    format!("sysupgrade --test failed (exit {code})")
                };
            }
            (code == 0, truncate_utf8(&combined, 4096))
        }
        Err(e) => (false, format!("执行 sysupgrade --test 失败: {e}")),
    }
}

fn run_live_sysupgrade_test(firmware_path: &Path) -> (bool, String) {
    run_live_sysupgrade_test_with_mode(firmware_path, true)
}

/// Spawn detached session-isolated delayed `/sbin/sysupgrade [-n] <firmware>` without `-F`.
fn spawn_detached_sysupgrade(
    firmware_path: &Path,
    lock_path: &Path,
    keep_config: bool,
) -> Result<(), String> {
    extern "C" {
        fn setsid() -> std::os::raw::c_int;
    }
    let Some(path_str) = firmware_path.to_str() else {
        return Err("固件路径非有效 UTF-8".to_string());
    };
    let Some(lock_str) = lock_path.to_str() else {
        return Err("刷写锁路径非有效 UTF-8".to_string());
    };
    // STRICT ANTI-BRICK INVARIANT: NEVER pass `-F` / `--force` to sysupgrade!
    // Clear the flash lock file only if sysupgrade exits without rebooting.
    let shell_cmd = if keep_config {
        format!(
            "sleep 2 && /sbin/sysupgrade \"$1\" 2>{OTA_FLASH_ERR_LOG_PATH}; rc=$?; rm -f \"$2\"; exit $rc"
        )
    } else {
        format!(
            "sleep 2 && /sbin/sysupgrade -n \"$1\" 2>{OTA_FLASH_ERR_LOG_PATH}; rc=$?; rm -f \"$2\"; exit $rc"
        )
    };
    let mut cmd = Command::new("sh");
    cmd.args(["-c", &shell_cmd, "_", path_str, lock_str])
        .env_remove("LD_PRELOAD")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    // Detach into its own session so procd stopping ferro-apid during flash cannot interrupt sysupgrade.
    unsafe {
        cmd.pre_exec(|| {
            let _ = setsid();
            Ok(())
        });
    }
    cmd.spawn()
        .map(|_| ())
        .map_err(|e| format!("启动 sysupgrade 失败: {e}"))
}

pub(super) fn ota_upload_impl(
    req: &HttpRequest,
    board: &BoardCapabilities,
    request_id: &str,
    work_dir: &Path,
    avail_bytes_override: Option<u64>,
    sysupgrade_tester: fn(&Path) -> (bool, String),
) -> HttpResponse {
    if board.nand_read_only_guard {
        return HttpResponse::error_json(
            403,
            "NAND_READ_ONLY_GUARD",
            "当前主板启用了 NAND 只读防砖保护，禁止本地固件上传与刷写",
            request_id,
        );
    }
    if req.body.len() > crate::http::MAX_OTA_UPLOAD_CHUNK_BYTES {
        return HttpResponse::error_json(
            413,
            "PAYLOAD_TOO_LARGE",
            "单次上传分片不能超过 2 MiB",
            request_id,
        );
    }

    let offset = match req.query_param("offset") {
        Some(raw) => match raw.parse::<u64>() {
            Ok(v) => v,
            Err(_) => {
                return HttpResponse::error_json(
                    400,
                    "VALIDATION_ERROR",
                    "无效的 offset 参数",
                    request_id,
                );
            }
        },
        None => 0,
    };

    let total = match req.query_param("total").and_then(|s| s.parse::<u64>().ok()) {
        Some(v) if v > 0 => v,
        _ => {
            return HttpResponse::error_json(
                400,
                "VALIDATION_ERROR",
                "缺少或无效的 total 固件大小参数",
                request_id,
            );
        }
    };
    if total > OTA_UPLOAD_MAX_TOTAL_BYTES {
        return HttpResponse::error_json(
            413,
            "PAYLOAD_TOO_LARGE",
            "固件总大小超过 64 MiB 安全上限",
            request_id,
        );
    }

    let filename_raw = req
        .query_param_decoded("filename")
        .unwrap_or_else(|| "firmware.bin".to_string());
    let filename = match sanitize_upload_filename(&filename_raw) {
        Ok(n) => n,
        Err(msg) => return HttpResponse::error_json(400, "VALIDATION_ERROR", msg, request_id),
    };
    if is_forbidden_itb_filename(&filename) {
        return HttpResponse::error_json(
            400,
            "VALIDATION_ERROR",
            "禁止直接刷入 .itb 内核镜像，请上传完整的 sysupgrade.bin 固件包",
            request_id,
        );
    }

    let is_final = match req.query_param("final") {
        Some("1") | Some("true") => true,
        Some("0") | Some("false") | None => false,
        Some(_) => {
            return HttpResponse::error_json(
                400,
                "VALIDATION_ERROR",
                "final 参数仅支持 0 或 1",
                request_id,
            );
        }
    };

    let chunk_len = req.body.len() as u64;
    if chunk_len == 0 && !is_final {
        return HttpResponse::error_json(
            400,
            "VALIDATION_ERROR",
            "非末片上传分片不能为空",
            request_id,
        );
    }
    let next_offset = offset.saturating_add(chunk_len);
    if next_offset > total {
        return HttpResponse::error_json(
            400,
            "VALIDATION_ERROR",
            "分片偏移加上分片长度超过 total 固件大小",
            request_id,
        );
    }

    let _guard = OTA_UPLOAD_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    if work_dir.join(OTA_FLASH_LOCK_NAME).exists() {
        return HttpResponse::error_json(
            409,
            "FLASH_IN_PROGRESS",
            "固件刷写正在启动或执行中，禁止重新上传覆盖暂存镜像",
            request_id,
        );
    }
    let part_path = work_dir.join(OTA_UPLOAD_PART_NAME);
    let final_path = work_dir.join(OTA_UPLOAD_FINAL_NAME);
    let meta_path = work_dir.join(OTA_UPLOAD_META_NAME);

    if offset == 0 {
        let needed = total.saturating_add(OTA_UPLOAD_HEADROOM_BYTES);
        let avail_opt = avail_bytes_override.or_else(|| crate::live_hw::fs_avail_bytes(work_dir));
        if let Some(avail) = avail_opt {
            if avail < needed {
                let need_mib = (needed + (1024 * 1024 - 1)) / (1024 * 1024);
                let avail_mib = avail / (1024 * 1024);
                return HttpResponse::error_json(
                    503,
                    "INSUFFICIENT_SPACE",
                    &format!(
                        "/tmp 可用空间不足（当前 {avail_mib} MiB，需至少 {need_mib} MiB 含 32 MiB 安全余量）"
                    ),
                    request_id,
                );
            }
        }
        if avail_bytes_override.is_none() {
            let mem_needed = total.saturating_add(OTA_MEM_AVAIL_HEADROOM_BYTES);
            if let Some(mem_avail) = read_mem_available_bytes() {
                if mem_avail < mem_needed {
                    let need_mib = (mem_needed + (1024 * 1024 - 1)) / (1024 * 1024);
                    let avail_mib = mem_avail / (1024 * 1024);
                    return HttpResponse::error_json(
                        503,
                        "INSUFFICIENT_MEMORY",
                        &format!(
                            "可用内存不足（当前 {avail_mib} MiB，需至少 {need_mib} MiB 含 48 MiB 安全余量）"
                        ),
                        request_id,
                    );
                }
            }
        }
        let _ = fs::remove_file(&part_path);
        let _ = fs::remove_file(&final_path);
        let _ = fs::remove_file(&meta_path);

        let mut f = match OpenOptions::new()
            .create(true)
            .truncate(true)
            .write(true)
            .open(&part_path)
        {
            Ok(f) => f,
            Err(e) => {
                return HttpResponse::error_json(
                    500,
                    "INTERNAL_ERROR",
                    &format!("创建临时固件分片文件失败: {e}"),
                    request_id,
                );
            }
        };
        let _ = fs::set_permissions(&part_path, fs::Permissions::from_mode(0o600));
        if !req.body.is_empty() {
            if let Err(e) = f.write_all(&req.body) {
                let _ = fs::remove_file(&part_path);
                let _ = fs::remove_file(&final_path);
                let _ = fs::remove_file(&meta_path);
                return HttpResponse::error_json(
                    500,
                    "INTERNAL_ERROR",
                    &format!("写入固件分片失败: {e}"),
                    request_id,
                );
            }
        }
        let _ = f.flush();
    } else {
        let cur_len = match fs::metadata(&part_path) {
            Ok(m) => m.len(),
            Err(_) => {
                return HttpResponse::error_json(
                    409,
                    "UPLOAD_STATE_CONFLICT",
                    "未找到进行中的固件上传会话，请从 offset=0 重新上传",
                    request_id,
                );
            }
        };
        if cur_len != offset {
            return HttpResponse::error_json(
                409,
                "UPLOAD_OFFSET_MISMATCH",
                &format!("分片偏移不匹配（期望 {cur_len}，收到 {offset}），请重新上传"),
                request_id,
            );
        }
        let mut f = match OpenOptions::new().append(true).open(&part_path) {
            Ok(f) => f,
            Err(e) => {
                return HttpResponse::error_json(
                    500,
                    "INTERNAL_ERROR",
                    &format!("打开固件分片文件失败: {e}"),
                    request_id,
                );
            }
        };
        if !req.body.is_empty() {
            if let Err(e) = f.write_all(&req.body) {
                let _ = fs::remove_file(&part_path);
                let _ = fs::remove_file(&final_path);
                let _ = fs::remove_file(&meta_path);
                return HttpResponse::error_json(
                    500,
                    "INTERNAL_ERROR",
                    &format!("追加写入固件分片失败: {e}"),
                    request_id,
                );
            }
        }
        let _ = f.flush();
    }

    if !is_final {
        let mut w = JsonWriter::with_capacity(256);
        w.begin_obj();
        write_board_header(&mut w, board);
        w.kv_bool("ok", true);
        w.kv_bool("final", false);
        w.kv_str("filename", &filename);
        w.kv_u64("offset", offset);
        w.kv_u64("received_bytes", next_offset);
        w.kv_u64("total_bytes", total);
        w.end_obj();
        return HttpResponse::json(200, w.into_string());
    }

    let final_len = fs::metadata(&part_path).map(|m| m.len()).unwrap_or(0);
    if final_len != total {
        let _ = fs::remove_file(&part_path);
        let _ = fs::remove_file(&final_path);
        let _ = fs::remove_file(&meta_path);
        return HttpResponse::error_json(
            400,
            "VALIDATION_ERROR",
            &format!("固件总字节数不匹配（声明 {total} 字节，实收 {final_len} 字节）"),
            request_id,
        );
    }

    if let Err(e) = fs::rename(&part_path, &final_path) {
        let _ = fs::remove_file(&part_path);
        let _ = fs::remove_file(&final_path);
        let _ = fs::remove_file(&meta_path);
        return HttpResponse::error_json(
            500,
            "INTERNAL_ERROR",
            &format!("固件落盘原子重命名失败: {e}"),
            request_id,
        );
    }
    let _ = fs::set_permissions(&final_path, fs::Permissions::from_mode(0o600));

    let (sha256_hex, size_bytes) = match sha256_file(&final_path) {
        Ok(res) => res,
        Err(e) => {
            let _ = fs::remove_file(&part_path);
            let _ = fs::remove_file(&final_path);
            let _ = fs::remove_file(&meta_path);
            return HttpResponse::error_json(
                500,
                "INTERNAL_ERROR",
                &format!("计算固件 SHA-256 失败: {e}"),
                request_id,
            );
        }
    };

    let (sysupgrade_test_ok, test_output) = sysupgrade_tester(&final_path);

    let mut meta = BTreeMap::new();
    meta.insert("filename".to_string(), filename.clone());
    meta.insert("size_bytes".to_string(), size_bytes.to_string());
    meta.insert("sha256".to_string(), sha256_hex.clone());
    meta.insert(
        "sysupgrade_test_ok".to_string(),
        if sysupgrade_test_ok { "1" } else { "0" }.to_string(),
    );
    let _ = save_tsv_map(&meta_path, &meta);

    let receipt = build_write_receipt(
        board,
        HwProgrammed::NotApplicable,
        if sysupgrade_test_ok {
            format!("local firmware uploaded and sysupgrade --test passed ({size_bytes} bytes)")
        } else {
            format!("local firmware uploaded ({size_bytes} bytes) but sysupgrade --test failed")
        },
    );

    let mut w = JsonWriter::with_capacity(1024);
    w.begin_obj();
    write_board_header(&mut w, board);
    w.kv_bool("ok", true);
    w.kv_bool("final", true);
    w.kv_str("filename", &filename);
    w.kv_u64("size_bytes", size_bytes);
    w.kv_str("sha256", &sha256_hex);
    w.kv_bool("sysupgrade_test_ok", sysupgrade_test_ok);
    w.kv_str("test_output", &test_output);
    w.kv_str("board", &board.board_id);
    w.kv_str("compat_version", &board.compat_version);
    w.key("receipt");
    receipt.write_json(&mut w);
    w.end_obj();
    HttpResponse::json(200, w.into_string())
}

pub(super) fn ota_upload_clear_impl(request_id: &str, work_dir: &Path) -> HttpResponse {
    let _guard = OTA_UPLOAD_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    if work_dir.join(OTA_FLASH_LOCK_NAME).exists() {
        return HttpResponse::error_json(
            409,
            "FLASH_IN_PROGRESS",
            "固件刷写正在启动或执行中，禁止取消或删除暂存镜像",
            request_id,
        );
    }
    let _ = fs::remove_file(work_dir.join(OTA_UPLOAD_PART_NAME));
    let _ = fs::remove_file(work_dir.join(OTA_UPLOAD_FINAL_NAME));
    let _ = fs::remove_file(work_dir.join(OTA_UPLOAD_META_NAME));
    let mut w = JsonWriter::with_capacity(160);
    w.begin_obj();
    w.kv_bool("ok", true);
    w.kv_bool("cleared", true);
    w.kv_str("request_id", request_id);
    w.end_obj();
    HttpResponse::json(200, w.into_string())
}

fn ota_flash_impl_with_mode_dyn(
    req: &HttpRequest,
    board: &BoardCapabilities,
    request_id: &str,
    work_dir: &Path,
    sysupgrade_tester: &dyn Fn(&Path, bool) -> (bool, String),
    allow_live_flash: bool,
) -> HttpResponse {
    if board.nand_read_only_guard {
        return HttpResponse::error_json(
            403,
            "NAND_READ_ONLY_GUARD",
            "当前主板启用了 NAND 只读防砖保护，禁止刷写固件",
            request_id,
        );
    }
    let Ok(body) = std::str::from_utf8(&req.body) else {
        return HttpResponse::error_json(400, "VALIDATION_ERROR", "请求体不是有效 UTF-8", request_id);
    };
    let expected_sha = extract_json_string(body, "expected_sha256")
        .or_else(|| extract_json_string(body, "sha256"))
        .unwrap_or_default();
    if !is_valid_sha256_hex(&expected_sha) {
        return HttpResponse::error_json(
            400,
            "VALIDATION_ERROR",
            "expected_sha256 必须为 64 位十六进制 SHA-256 摘要",
            request_id,
        );
    }
    let keep_config = extract_json_bool_flex(body, "keep_config").unwrap_or(true);

    let _guard = OTA_UPLOAD_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let lock_path = work_dir.join(OTA_FLASH_LOCK_NAME);
    if lock_path.exists() {
        return HttpResponse::error_json(
            409,
            "FLASH_IN_PROGRESS",
            "已有固件刷写任务正在启动或执行中",
            request_id,
        );
    }
    let final_path = work_dir.join(OTA_UPLOAD_FINAL_NAME);
    if !final_path.is_file() {
        return HttpResponse::error_json(
            404,
            "NOT_FOUND",
            "未找到已上传的临时固件文件，请先重新上传",
            request_id,
        );
    }

    let (actual_sha, size_bytes) = match sha256_file(&final_path) {
        Ok(res) => res,
        Err(e) => {
            return HttpResponse::error_json(
                500,
                "INTERNAL_ERROR",
                &format!("复核固件 SHA-256 失败: {e}"),
                request_id,
            );
        }
    };
    if !sha256_hex_eq(&actual_sha, &expected_sha) {
        return HttpResponse::error_json(
            409,
            "SHA256_MISMATCH",
            "临时固件 SHA-256 校验不一致，已拒绝刷写，请重新上传",
            request_id,
        );
    }

    // Re-verify sysupgrade --test immediately before flashing (NEVER bypass compat_version with -F)
    let (test_ok, test_output) = sysupgrade_tester(&final_path, keep_config);
    if !test_ok {
        return HttpResponse::error_json_reason(
            409,
            "COMPAT_CHECK_FAILED",
            "sysupgrade --test 兼容性校验未通过，严禁强制刷入（防砖保护已拦截）",
            request_id,
            &test_output,
        );
    }

    if allow_live_flash {
        let mem_needed = size_bytes.saturating_add(OTA_MEM_AVAIL_HEADROOM_BYTES);
        if let Some(mem_avail) = read_mem_available_bytes() {
            if mem_avail < mem_needed {
                let need_mib = (mem_needed + (1024 * 1024 - 1)) / (1024 * 1024);
                let avail_mib = mem_avail / (1024 * 1024);
                return HttpResponse::error_json(
                    503,
                    "INSUFFICIENT_MEMORY",
                    &format!(
                        "刷写前可用内存不足（当前 {avail_mib} MiB，需至少 {need_mib} MiB 含 48 MiB 安全余量）"
                    ),
                    request_id,
                );
            }
        }
        match OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&lock_path)
        {
            Ok(mut f) => {
                let _ = writeln!(f, "{}", monotonic_ms());
                let _ = fs::set_permissions(&lock_path, fs::Permissions::from_mode(0o600));
            }
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                return HttpResponse::error_json(
                    409,
                    "FLASH_IN_PROGRESS",
                    "已有固件刷写任务正在启动或执行中",
                    request_id,
                );
            }
            Err(e) => {
                return HttpResponse::error_json(
                    500,
                    "INTERNAL_ERROR",
                    &format!("创建刷写锁文件失败: {e}"),
                    request_id,
                );
            }
        }
        if let Err(e) = spawn_detached_sysupgrade(&final_path, &lock_path, keep_config) {
            let _ = fs::remove_file(&lock_path);
            return HttpResponse::error_json(500, "INTERNAL_ERROR", &e, request_id);
        }
    }

    let receipt = Receipt5D {
        config_saved: true,
        runtime_applied: allow_live_flash,
        hw_programmed: HwProgrammed::NotApplicable,
        evidence_verified: EvidenceLevel::Direct,
        rollback_ready: board.supports_automatic_slot_rollback,
        stage: ExecutionStage::Accepted,
        health: HealthStatus::Healthy,
        evidence: EvidenceLevel::Direct,
        freshness: Freshness::Fresh,
        support: board.board_maturity,
        sampled_mono_ms: monotonic_ms(),
        ttl_ms: 2000,
        summary: format!(
            "local firmware flash accepted ({size_bytes} bytes, keep_config={keep_config}, compat_version={}, no -F)",
            board.compat_version
        ),
    };

    let mut w = JsonWriter::with_capacity(512);
    w.begin_obj();
    write_board_header(&mut w, board);
    w.kv_bool("ok", true);
    w.kv_bool("flashing", true);
    w.kv_bool("keep_config", keep_config);
    w.kv_str("sha256", &actual_sha);
    w.kv_str("compat_version", &board.compat_version);
    w.key("receipt");
    receipt.write_json(&mut w);
    w.end_obj();
    HttpResponse::json(200, w.into_string())
}

#[cfg(test)]
pub(super) fn ota_flash_impl(
    req: &HttpRequest,
    board: &BoardCapabilities,
    request_id: &str,
    work_dir: &Path,
    sysupgrade_tester: fn(&Path) -> (bool, String),
    allow_live_flash: bool,
) -> HttpResponse {
    // Re-use inner implementation via a thin wrapper to keep existing test signatures intact.
    ota_flash_impl_with_mode_dyn(
        req,
        board,
        request_id,
        work_dir,
        &|p, _keep| sysupgrade_tester(p),
        allow_live_flash,
    )
}

/// `POST /api/system/ota/upload?offset=<n>&total=<n>&filename=<name>&final=<0|1>`
pub fn handle_system_ota_upload(
    req: &HttpRequest,
    board: &BoardCapabilities,
    request_id: &str,
) -> HttpResponse {
    ota_upload_impl(
        req,
        board,
        request_id,
        Path::new("/tmp"),
        None,
        run_live_sysupgrade_test,
    )
}

/// `DELETE /api/system/ota/upload`
pub fn handle_system_ota_upload_clear(request_id: &str) -> HttpResponse {
    ota_upload_clear_impl(request_id, Path::new("/tmp"))
}

/// `POST /api/system/ota/flash`
pub fn handle_system_ota_flash(
    req: &HttpRequest,
    board: &BoardCapabilities,
    request_id: &str,
) -> HttpResponse {
    let allow_live_flash = is_live_openwrt_sysroot(None);
    ota_flash_impl_with_mode_dyn(
        req,
        board,
        request_id,
        Path::new("/tmp"),
        &run_live_sysupgrade_test_with_mode,
        allow_live_flash,
    )
}
