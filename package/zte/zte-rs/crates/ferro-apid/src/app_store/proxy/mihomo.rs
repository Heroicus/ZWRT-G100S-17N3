// SPDX-License-Identifier: GPL-2.0-only
//! Bounded offline upload and the common atomic online/offline installer.

use super::{
    control_proxy_engine_locked, ensure_mihomo_init_script, ensure_proxy_config_nonempty,
    first_existing_path, gunzip_file_bounded, load_proxy_meta, lock_proxy_ctl,
    proxy_engine_defaults, random_hex_token, resolve_path, run_capture_clean, scan_proc_for_names,
    verify_elf64_aarch64, ProxyEngineMeta, TempPathGuard, MAX_MIHOMO_BIN_BYTES,
};
use crate::http::{HttpRequest, HttpResponse, MAX_BODY_BYTES};
use crate::live_hw::fs_avail_bytes;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Mutex;
use std::time::{Duration, Instant};
use zte_sys::json::JsonWriter;

const MIN_BIN: usize = 100 * 1024;
const MIB: u64 = 1024 * 1024;

pub(super) fn probe_version(bin: &Path) -> Result<String, String> {
    run_capture_clean(bin.to_str().unwrap_or_default(), &["-v"])
        .and_then(|out| {
            let line = out.lines().next()?.trim();
            let name = line.split_whitespace().next()?;
            if !name.eq_ignore_ascii_case("mihomo") {
                return None;
            }
            // Never forward arbitrary command output or log lines to the Web UI.
            Some(
                line.split_whitespace()
                    .find(|word| super::is_valid_release_tag(word))
                    .unwrap_or("Mihomo")
                    .to_string(),
            )
        })
        .ok_or_else(|| "Mihomo -v 版本验证失败".to_string())
}

fn read_header(src: &Path) -> Result<[u8; 64], String> {
    let mut header = [0; 64];
    File::open(src)
        .and_then(|mut f| f.read_exact(&mut header))
        .map_err(|_| "内核文件过短或不可读".to_string())?;
    Ok(header)
}

// Caller owns the proxy control lock. Only one compressed/raw input is kept in tmpfs.
// Decompress straight into a non-executable sibling on the overlay, never into a Vec.
pub(super) fn install_file(
    src: &Path,
    sysroot: Option<&Path>,
    probe: impl FnOnce(&Path) -> Result<String, String>,
) -> Result<String, String> {
    let target = resolve_path(sysroot, "/usr/bin/mihomo");
    let bin_dir = target.parent().unwrap();
    let limit = fs_avail_bytes(bin_dir)
        .map(|free| free.saturating_sub(4 * MIB))
        .unwrap_or(u64::MAX)
        .min(MAX_MIHOMO_BIN_BYTES as u64);
    let stage = TempPathGuard(bin_dir.join(format!(".mihomo.new.{}", random_hex_token())));
    let header = read_header(src)?;
    let size = if header.starts_with(&[0x1f, 0x8b]) {
        gunzip_file_bounded(src, &stage.0, limit as usize, 30_000)?
    } else {
        verify_elf64_aarch64(&header)?;
        let mut input = File::open(src).map_err(|e| e.to_string())?;
        if input.metadata().map_err(|e| e.to_string())?.len() > limit {
            return Err("内核超过 80 MiB 或可用闪存空间不足".into());
        }
        let mut out = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&stage.0)
            .map_err(|e| format!("创建内核暂存文件失败：{e}"))?;
        io::copy(&mut input, &mut out).map_err(|e| format!("写入内核失败：{e}"))? as usize
    };
    if size < MIN_BIN || size as u64 > limit {
        return Err("Mihomo 内核大小异常".into());
    }
    verify_elf64_aarch64(&read_header(&stage.0)?)?;
    fs::set_permissions(&stage.0, fs::Permissions::from_mode(0o755))
        .and_then(|_| File::open(&stage.0)?.sync_all())
        .map_err(|e| format!("保存 Mihomo 内核失败：{e}"))?;

    // Preserve a previous online installation without allocating a second full copy.
    let old = if target.exists() {
        let backup = bin_dir.join(format!(".mihomo.previous.{}", random_hex_token()));
        fs::hard_link(&target, &backup).map_err(|e| format!("保留旧内核失败：{e}"))?;
        Some(TempPathGuard(backup))
    } else {
        None
    };
    fs::rename(&stage.0, &target).map_err(|e| format!("原子安装 Mihomo 失败：{e}"))?;
    let result = probe(&target).and_then(|version| {
        fs::create_dir_all(resolve_path(sysroot, "/etc/mihomo")).map_err(|e| e.to_string())?;
        ensure_mihomo_init_script(sysroot)?;
        Ok(version)
    });
    if let Err(reason) = result {
        if let Some(backup) = old {
            if let Err(e) = fs::rename(&backup.0, &target) {
                // Do not delete the last usable binary if the filesystem itself failed.
                let path = backup.0.display().to_string();
                std::mem::forget(backup);
                return Err(format!("{reason}；回滚失败：{e}（旧内核保留于 {path}）"));
            }
        } else {
            fs::remove_file(&target).map_err(|e| format!("{reason}；清理失败：{e}"))?;
        }
        return Err(reason);
    }
    result
}

struct Upload {
    // In-memory binding only. The non-secret generation number distinguishes tabs.
    owner: [u8; 32],
    file: File,
    path: TempPathGuard,
    generation: u64,
    total: u64,
    received: u64,
    updated: Instant,
}

static UPLOAD: Mutex<Option<Upload>> = Mutex::new(None);
static SEQUENCE: AtomicU64 = AtomicU64::new(1);

// Called by the existing maintenance tick. No extra daemon or blocking on writes.
pub(crate) fn expire_mihomo_upload() {
    if let Ok(mut slot) = UPLOAD.try_lock() {
        if slot
            .as_ref()
            .is_some_and(|u| u.updated.elapsed() >= Duration::from_secs(300))
        {
            *slot = None;
        }
    }
}

fn has_space(dir: &Path, remaining: u64) -> bool {
    let mem = fs::read_to_string("/proc/meminfo").ok().and_then(|info| {
        info.lines().find_map(|line| {
            line.strip_prefix("MemAvailable:")?
                .split_whitespace()
                .next()?
                .parse::<u64>()
                .ok()
        })
    });
    !fs_avail_bytes(dir).is_some_and(|free| free < remaining + 32 * MIB)
        && !mem.is_some_and(|kb| kb.saturating_mul(1024) < remaining + 48 * MIB)
}

fn upload_chunk(
    slot: &mut Option<Upload>,
    req: &HttpRequest,
    sysroot: Option<&Path>,
    req_id: &str,
    owner: [u8; 32],
    finish: impl FnOnce(&Path) -> Result<(String, String, bool), String>,
) -> HttpResponse {
    let error = |status, code: &str, msg: &str| HttpResponse::error_json(status, code, msg, req_id);
    let number = |key| req.query_param(key).and_then(|v| v.parse::<u64>().ok());
    let (Some(offset), Some(total)) = (number("offset"), number("total")) else {
        return error(400, "VALIDATION_ERROR", "请指定分片偏移量和总字节数");
    };
    if total > MAX_MIHOMO_BIN_BYTES as u64 || req.body.len() > MAX_BODY_BYTES {
        return error(
            413,
            "PAYLOAD_TOO_LARGE",
            "内核文件上限 80 MiB，单片上限 1 MiB",
        );
    }
    let next = offset.saturating_add(req.body.len() as u64);
    if req.body.is_empty()
        || next > total
        || !matches!(
            (req.query_param("final"), next == total),
            (Some("0"), false) | (Some("1"), true)
        )
    {
        return error(400, "VALIDATION_ERROR", "分片长度或结束标志不匹配");
    }

    let dir = resolve_path(sysroot, "/tmp");
    if slot.as_ref().is_some_and(|upload| upload.owner != owner) {
        return error(409, "UPLOAD_BUSY", "另一个管理会话正在上传内核");
    }
    if offset == 0 {
        *slot = None;
        let path = dir.join(".ferro-mihomo-upload.part");
        // Remove an interrupted upload left by a previous service process only.
        let _ = fs::remove_file(&path);
        let Ok(file) = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&path)
        else {
            return error(507, "UPLOAD_ERROR", "创建临时上传文件失败");
        };
        *slot = Some(Upload {
            owner,
            file,
            path: TempPathGuard(path),
            generation: SEQUENCE.fetch_add(1, Ordering::Relaxed),
            total,
            received: 0,
            updated: Instant::now(),
        });
    }
    let Some(upload) = slot.as_mut() else {
        return error(409, "UPLOAD_CONFLICT", "上传已过期，请重新选择文件");
    };
    if upload.received != offset
        || upload.total != total
        || (offset != 0 && number("generation") != Some(upload.generation))
    {
        return error(
            409,
            "UPLOAD_CONFLICT",
            "分片顺序或上传批次不匹配，请重新上传",
        );
    }
    if !has_space(&dir, total - offset) {
        *slot = None;
        return error(507, "INSUFFICIENT_SPACE", "/tmp 或可用内存不足，已中止上传");
    }
    if upload.file.write_all(&req.body).is_err() {
        *slot = None;
        return error(507, "UPLOAD_ERROR", "写入上传分片失败");
    }
    upload.received = next;
    upload.updated = Instant::now();
    let mut w = JsonWriter::with_capacity(256);
    w.begin_obj();
    w.kv_bool("ok", true);
    w.kv_bool("final", next == total);
    w.kv_u64("received_bytes", next);
    w.kv_u64("generation", upload.generation);
    if next == total {
        let upload = slot.take().unwrap();
        if !upload.file.metadata().is_ok_and(|m| m.len() == total) {
            return error(400, "UPLOAD_ERROR", "暂存内核长度与声明不符");
        }
        drop(upload.file);
        match finish(&upload.path.0) {
            Ok((version, message, start_failed)) => {
                w.kv_str("version", &version);
                w.kv_str("message", &message);
                w.kv_bool("start_failed", start_failed);
            }
            Err(e) => return error(422, "INSTALL_ERROR", &e),
        }
    }
    w.end_obj();
    HttpResponse::json(200, w.into_string())
}

fn resume_after_upload(
    sysroot: Option<&Path>,
    start: impl FnOnce(&ProxyEngineMeta) -> Result<Option<String>, String>,
) -> (String, bool) {
    let meta = load_proxy_meta(sysroot, "mihomo");
    let (_, _, procs, _, _) = proxy_engine_defaults("mihomo");
    if meta.enabled
        && ensure_proxy_config_nonempty(sysroot, "mihomo").is_ok()
        && scan_proc_for_names(&resolve_path(sysroot, "/proc"), procs).is_none()
    {
        return match start(&meta) {
            Ok(_) => ("Mihomo 内核已恢复，已按保留配置自动启动".into(), false),
            Err(_) => (
                "内核已恢复，自动启动失败；配置已保留，请检查代理日志后重试".into(),
                true,
            ),
        };
    }
    ("Mihomo 内核已恢复，原有配置未改动".into(), false)
}

pub(crate) fn handle_mihomo_upload(
    req: &HttpRequest,
    sysroot: Option<&Path>,
    req_id: &str,
    owner: [u8; 32],
) -> HttpResponse {
    // Never execute an uploaded file in an offline sysroot or on the build host.
    if !crate::infra::sys::is_live_openwrt_sysroot(sysroot) {
        return HttpResponse::error_json(409, "NOT_LIVE", "请在运行中的设备上恢复内核", req_id);
    }
    let Ok(mut slot) = UPLOAD.try_lock() else {
        return HttpResponse::error_json(
            409,
            "UPLOAD_BUSY",
            "正在处理其他上传，请稍后再试",
            req_id,
        );
    };
    upload_chunk(&mut slot, req, None, req_id, owner, |src| {
        let _ctl = lock_proxy_ctl();
        let (_, bins, _, _, _) = proxy_engine_defaults("mihomo");
        if first_existing_path(None, bins).is_some() {
            return Err("已检测到 Mihomo 内核，请刷新页面确认状态".into());
        }
        let version = install_file(src, None, probe_version)?;
        // Return the tmpfs pages before bringing up the Go runtime and its Geo data.
        let _ = fs::remove_file(src);
        let (message, failed) = resume_after_upload(None, |meta| {
            control_proxy_engine_locked("mihomo", "start", meta)
        });
        Ok((version, message, failed))
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::app_store::shared::{make_post, make_sysroot};
    use crate::http::extract_json_u64;
    use std::process::Command;

    fn elf() -> Vec<u8> {
        let mut binary = vec![0; MIN_BIN + 17];
        binary[..6].copy_from_slice(b"\x7fELF\x02\x01");
        binary[18..20].copy_from_slice(&183u16.to_le_bytes());
        binary
    }

    fn compressed(dir: &Path, bytes: &[u8]) -> Vec<u8> {
        let path = dir.join("fixture");
        fs::write(&path, bytes).unwrap();
        let out = Command::new("gzip").arg("-c").arg(path).output().unwrap();
        assert!(out.status.success());
        out.stdout
    }

    fn chunk(data: &[u8], offset: usize, total: usize, generation: u64) -> HttpRequest {
        let mut req = make_post("");
        let last = usize::from(offset + data.len() == total);
        req.query = format!("offset={offset}&total={total}&generation={generation}&final={last}");
        req.body = data.to_vec();
        req
    }

    #[test]
    fn offline_raw_and_gzip_restore_without_rewriting_settings() {
        let dir = make_sysroot("offline_upload");
        let target = dir.join("usr/bin/mihomo");
        let meta = dir.join("etc/ferro/proxy-mihomo.json");
        let cfg = dir.join("etc/mihomo/config.yaml");
        let init = dir.join("etc/init.d/mihomo");
        let original = r#"{"enabled":true,"mode":"tun","other":42}"#;
        fs::write(&meta, original).unwrap();
        fs::write(&cfg, "mode: rule\n").unwrap();
        let mut binary = elf();
        binary.resize(MAX_BODY_BYTES + 27, 0);
        for data in [binary.clone(), compressed(&dir, &binary)] {
            let mut slot = None;
            let cut = (data.len() - 1).min(MAX_BODY_BYTES);
            let req = chunk(&data[..cut], 0, data.len(), 0);
            let first = upload_chunk(&mut slot, &req, Some(&dir), "one", [0; 32], |_| panic!());
            assert_eq!(first.status, 200);
            let gen =
                extract_json_u64(&String::from_utf8(first.body).unwrap(), "generation").unwrap();
            assert!(!target.exists());
            let req = chunk(&data[cut..], cut, data.len(), gen);
            let mut started = false;
            let last = upload_chunk(&mut slot, &req, Some(&dir), "two", [0; 32], |src| {
                let version = install_file(src, Some(&dir), |installed| {
                    assert_eq!(installed, target);
                    assert_eq!(
                        fs::metadata(installed).unwrap().permissions().mode() & 0o777,
                        0o755
                    );
                    assert_eq!(fs::read(installed).unwrap(), binary);
                    Ok("v1".into())
                })?;
                let (msg, failed) = resume_after_upload(Some(&dir), |m| {
                    assert_eq!(m.mode, "tun");
                    started = true;
                    Ok(None)
                });
                Ok((version, msg, failed))
            });
            assert_eq!(last.status, 200);
            assert!(started && slot.is_none());
            assert!(String::from_utf8_lossy(&last.body).contains("自动启动"));
            assert_eq!(
                fs::metadata(&init).unwrap().permissions().mode() & 0o777,
                0o755
            );
            assert_eq!(fs::read_to_string(&cfg).unwrap(), "mode: rule\n");
            assert_eq!(fs::read_to_string(&meta).unwrap(), original);
            assert_eq!(fs::read_dir(dir.join("tmp")).unwrap().count(), 0);
            fs::remove_file(&target).unwrap();
        }
        let (_, failed) = resume_after_upload(Some(&dir), |_| Err("start failed".into()));
        assert!(failed);
        fs::write(&cfg, " \n").unwrap();
        resume_after_upload(Some(&dir), |_| panic!());
        fs::write(&cfg, "mode: rule\n").unwrap();
        fs::write(&meta, r#"{"enabled":false}"#).unwrap();
        resume_after_upload(Some(&dir), |_| panic!());
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn streams_large_arm64_fixture_in_one_mib_requests() {
        let dir = make_sysroot("mihomo_large");
        let mut slot = None;
        let mut generation = 0;
        let total = 55 * MAX_BODY_BYTES;
        let mut req = make_post("");
        req.body = elf();
        req.body.resize(MAX_BODY_BYTES, 0);
        for offset in (0..total).step_by(MAX_BODY_BYTES) {
            let last = offset + MAX_BODY_BYTES == total;
            req.query = format!(
                "offset={offset}&total={total}&generation={generation}&final={}",
                u8::from(last)
            );
            let response = upload_chunk(&mut slot, &req, Some(&dir), "large", [0; 32], |src| {
                assert!(last);
                let version = install_file(src, Some(&dir), |installed| {
                    assert_eq!(fs::metadata(installed).unwrap().len(), total as u64);
                    Ok("v1".into())
                })?;
                Ok((version, "installed".into(), false))
            });
            assert_eq!(response.status, 200);
            let json = String::from_utf8(response.body).unwrap();
            assert_eq!(
                extract_json_u64(&json, "received_bytes"),
                Some((offset + MAX_BODY_BYTES) as u64)
            );
            generation = extract_json_u64(&json, "generation").unwrap();
            req.body[..64].fill(0);
        }
        assert!(slot.is_none());
        assert_eq!(fs::read_dir(dir.join("tmp")).unwrap().count(), 0);
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn version_probe_checks_exit_status_and_program_identity() {
        let dir = make_sysroot("mihomo_version");
        let stub = dir.join("usr/bin/mihomo");
        for (line, status, expected) in [
            ("Mihomo Meta v1.2.3 linux arm64", 0, Some("v1.2.3")),
            ("Mihomo Meta v1.2.3", 1, None),
            ("other program v1.2.3", 0, None),
            ("", 0, None),
        ] {
            let script =
                format!("#!/bin/sh\n[ \"$1\" = -v ] || exit 2\necho '{line}'\nexit {status}\n");
            fs::write(&stub, script).unwrap();
            fs::set_permissions(&stub, fs::Permissions::from_mode(0o755)).unwrap();
            assert_eq!(probe_version(&stub).ok().as_deref(), expected);
        }
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn rejection_and_version_probe_rollback_keep_the_previous_binary() {
        let dir = make_sysroot("offline_rollback");
        let target = dir.join("usr/bin/mihomo");
        let src = dir.join("tmp/input");
        let mut bad = elf();
        bad[18] = 62;
        fs::write(&target, b"previous").unwrap();
        for data in [
            bad.clone(),
            compressed(&dir, &bad),
            vec![0u8; 128],
            vec![0x1f, 0x8b],
        ] {
            fs::write(&src, data).unwrap();
            assert!(install_file(&src, Some(&dir), |_| panic!()).is_err());
            assert_eq!(fs::read(&target).unwrap(), b"previous");
        }
        let mut truncated = compressed(&dir, &elf());
        truncated.truncate(truncated.len() - 6);
        fs::write(&src, truncated).unwrap();
        assert!(install_file(&src, Some(&dir), |_| panic!()).is_err());
        fs::write(&src, compressed(&dir, &elf())).unwrap();
        let bounded = dir.join("tmp/small");
        assert!(gunzip_file_bounded(&src, &bounded, 1024, 5_000).is_err());
        assert!(fs::metadata(bounded).unwrap().len() <= 1024);
        fs::write(&src, elf()).unwrap();
        for existing in [true, false] {
            if !existing {
                fs::remove_file(&target).unwrap();
            }
            let res = install_file(&src, Some(&dir), |p| {
                assert_eq!(p, target);
                Err("invalid version".into())
            });
            assert!(res.is_err());
            assert_eq!(target.exists(), existing);
            if existing {
                assert_eq!(fs::read(&target).unwrap(), b"previous");
            }
            assert_eq!(
                fs::read_dir(dir.join("usr/bin")).unwrap().count(),
                usize::from(existing)
            );
        }
        assert!(!dir.join("etc/init.d/mihomo").exists());
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn rejects_wrong_offset_total_generation_and_oversize_before_install() {
        let dir = make_sysroot("offline_bounds");
        let mut slot = None;
        let mut send = |req: HttpRequest| {
            upload_chunk(&mut slot, &req, Some(&dir), "bounds", [0; 32], |_| panic!()).status
        };
        assert_eq!(send(chunk(&[1], 0, MAX_MIHOMO_BIN_BYTES + 1, 0)), 413);
        assert_eq!(send(chunk(&[], 0, 0, 0)), 400);
        assert_eq!(send(chunk(&[1], 1, 3, 0)), 409);
        assert_eq!(send(chunk(&[1], 0, 3, 0)), 200);
        assert_eq!(send(chunk(&[2], 2, 3, 0)), 409);
        assert_eq!(send(chunk(&[2], 1, 4, 0)), 409);
        assert_eq!(send(chunk(&[2], 1, 3, 0)), 409);
        let mut early = chunk(&[2], 1, 3, 0);
        early.query = early.query.replace("final=0", "final=1");
        assert_eq!(send(early), 400);
        assert_eq!(slot.as_ref().unwrap().received, 1);
        let generation = slot.as_ref().unwrap().generation;
        let other = chunk(&[2, 3], 1, 3, generation);
        assert_eq!(
            upload_chunk(
                &mut slot,
                &other,
                Some(&dir),
                "other",
                [1; 32],
                |_| panic!()
            )
            .status,
            409
        );
        assert_eq!(slot.as_ref().unwrap().received, 1);
        drop(slot);
        assert_eq!(fs::read_dir(dir.join("tmp")).unwrap().count(), 0);
        fs::remove_dir_all(dir).unwrap();
    }
}
