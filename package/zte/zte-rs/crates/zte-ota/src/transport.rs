// SPDX-License-Identifier: GPL-2.0-only
//! curl never opens the destination. Even for chunked bodies, write at most the
//! signed byte count and read one extra byte only to distinguish overflow from EOF.
use std::fs::OpenOptions;
use std::io::{Read, Write};
use std::path::Path;
use std::process::{Command, Stdio};
use std::time::Instant;

use crate::config::CandidateUrl;
use crate::engine::DownloadProgressContext;
use crate::transaction;

pub const MAX_MANIFEST_BYTES: u64 = 256 * 1024;
pub const MAX_SIGNATURE_BYTES: u64 = 4096;
pub const MAX_IMAGE_BYTES: u64 = 64 * 1024 * 1024;
pub const PROBE_RANGE_BYTES: u64 = 128 * 1024;
pub const FAST_SPEED_LIMIT_BPS: u64 = 65_536;
pub const FAST_SPEED_TIME_SEC: u64 = 10;
pub const SLOW_SPEED_LIMIT_BPS: u64 = 1_024;
pub const SLOW_SPEED_TIME_SEC: u64 = 15;

fn bounded<R: Read, W: Write>(
    mut input: R, output: &mut W, limit: u64, mut progress: impl FnMut(u64) -> Result<(), String>,
) -> Result<u64, String> {
    let mut buf = [0u8; 16384];
    let mut written = 0;
    loop {
        let remaining = limit - written;
        let cap = remaining.min(buf.len() as u64 - 1) as usize + 1;
        let n = input.read(&mut buf[..cap]).map_err(|e| e.to_string())?;
        if n == 0 {
            return Ok(written);
        }
        if n as u64 > remaining {
            return Err("下载内容超出允许大小，已停止".into());
        }
        output.write_all(&buf[..n]).map_err(|e| e.to_string())?;
        written += n as u64;
        progress(written)?;
    }
}

fn transfer(
    url: &str,
    limit: u64,
    timeout: &str,
    speed_limit_bps: u64,
    speed_time_sec: u64,
    output: &mut impl Write,
    progress: impl FnMut(u64) -> Result<(), String>,
) -> Result<u64, String> {
    let mut child = Command::new("/usr/bin/curl")
        .args([
            "--disable", "--fail", "--silent", "--location", "--globoff",
            "--proto", "=https", "--proto-redir", "=https", "--max-redirs", "5",
            "--connect-timeout", "6", "--max-time", timeout,
            "--speed-limit", &speed_limit_bps.to_string(),
            "--speed-time", &speed_time_sec.to_string(),
            "--max-filesize",
        ])
        .arg(limit.to_string()).arg("--").arg(url)
        .stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::null())
        .spawn().map_err(|_| "无法启动下载程序".to_string())?;
    let result = match child.stdout.take() {
        Some(pipe) => bounded(pipe, output, limit, progress),
        None => Err("无法读取下载内容".into()),
    };
    if result.is_err() {
        let _ = child.kill();
    }
    let status = child.wait().map_err(|e| e.to_string())?;
    let size = result?;
    if !status.success() {
        return Err("下载失败，请检查网络或稍后重试".into());
    }
    Ok(size)
}

pub fn fetch_text(url: &str) -> Result<String, String> {
    let limit = if url.ends_with(".sig") { MAX_SIGNATURE_BYTES } else { MAX_MANIFEST_BYTES };
    let mut data = Vec::new();
    transfer(url, limit, "15", 1, 15, &mut data, |_| Ok(()))?;
    String::from_utf8(data).map_err(|_| "更新信息的编码有误".into())
}

pub fn download(url: &str, dest: &Path, ctx: &mut DownloadProgressContext<'_>) -> Result<(), String> {
    download_with_speed(url, dest, ctx, FAST_SPEED_LIMIT_BPS, FAST_SPEED_TIME_SEC)
}

pub fn download_with_speed(
    url: &str,
    dest: &Path,
    ctx: &mut DownloadProgressContext<'_>,
    speed_limit_bps: u64,
    speed_time_sec: u64,
) -> Result<(), String> {
    let expected = ctx.expected_bytes;
    if !(1..=MAX_IMAGE_BYTES).contains(&expected) {
        return Err("固件大小超出允许范围".into());
    }
    let mut file = OpenOptions::new().write(true).create_new(true).open(dest)
        .map_err(|e| e.to_string())?;
    let start = Instant::now();
    let mut last = start;
    let got = transfer(url, expected, "900", speed_limit_bps, speed_time_sec, &mut file, |done| {
        if last.elapsed().as_millis() >= 250 || done == expected {
            if transaction::cancelled(ctx.sysroot) {
                return Err("已取消下载".into());
            }
            let state = &mut *ctx.state;
            state.bytes_done = done;
            state.percent = (done * 100 / expected) as u8;
            state.speed_bps = done * 1000 / (start.elapsed().as_millis() as u64).max(1);
            state.eta_sec = (expected - done).checked_div(state.speed_bps);
            state.updated_at = crate::engine::OtaOps::now_sec(&crate::engine::LinuxOtaOps);
            state.save(ctx.sysroot).map_err(|e| e.to_string())?;
            last = Instant::now();
        }
        Ok(())
    })?;
    if got != expected {
        return Err("固件下载不完整".into());
    }
    Ok(())
}

/// Bounded in-memory probe of up to `PROBE_RANGE_BYTES` (128 KiB) via HTTPS range request.
/// Never touches disk; kills & reaps curl immediately once the cap is reached.
pub fn probe_mirror_speed(url: &str) -> Option<(u64, u64)> {
    let start = Instant::now();
    let mut child = Command::new("/usr/bin/curl")
        .args([
            "--disable", "--fail", "--silent", "--location", "--globoff",
            "--proto", "=https", "--proto-redir", "=https", "--max-redirs", "5",
            "--connect-timeout", "3", "--max-time", "5",
            "--range", "0-131071", "--", url,
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .ok()?;
    let mut bytes: u64 = 0;
    let mut capped = false;
    if let Some(mut pipe) = child.stdout.take() {
        let mut buf = [0u8; 8192];
        while bytes < PROBE_RANGE_BYTES {
            let want = (PROBE_RANGE_BYTES - bytes).min(buf.len() as u64) as usize;
            match pipe.read(&mut buf[..want]) {
                Ok(0) => break,
                Ok(n) => bytes += n as u64,
                Err(_) => break,
            }
        }
        if bytes >= PROBE_RANGE_BYTES {
            capped = true;
        }
    }
    if capped {
        let _ = child.kill();
    }
    let status = child.wait().ok()?;
    let elapsed_ms = (start.elapsed().as_millis() as u64).max(1);
    if bytes > 0 && (capped || status.success()) {
        Some((bytes, elapsed_ms))
    } else {
        None
    }
}

/// Races candidates in parallel (zero extra crates, `std::thread::scope`) and ranks
/// reachable mirrors by highest throughput (`bytes * 1000 / elapsed_ms`), appending
/// failed/timed-out candidates at the end in original priority order.
pub fn rank_candidates_by_probe<F>(candidates: &[CandidateUrl], probe: F) -> Vec<CandidateUrl>
where
    F: Fn(&str) -> Option<(u64, u64)> + Sync,
{
    if candidates.len() <= 1 {
        return candidates.to_vec();
    }
    let results: Vec<(usize, Option<u64>)> = std::thread::scope(|s| {
        let handles: Vec<_> = candidates
            .iter()
            .enumerate()
            .map(|(idx, cand)| {
                let url = cand.url.as_str();
                let probe_ref = &probe;
                s.spawn(move || {
                    let bps = probe_ref(url)
                        .filter(|(b, _)| *b > 0)
                        .map(|(b, ms)| b.saturating_mul(1000) / ms.max(1));
                    (idx, bps)
                })
            })
            .collect();
        handles
            .into_iter()
            .map(|h| h.join().unwrap_or((usize::MAX, None)))
            .collect()
    });

    let mut ok: Vec<(usize, u64)> = Vec::new();
    let mut failed: Vec<usize> = Vec::new();
    for (idx, bps) in results {
        if idx >= candidates.len() {
            continue;
        }
        match bps {
            Some(speed) => ok.push((idx, speed)),
            None => failed.push(idx),
        }
    }
    ok.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
    failed.sort_unstable();

    let mut ranked = Vec::with_capacity(candidates.len());
    for (idx, _) in ok {
        ranked.push(candidates[idx].clone());
    }
    for idx in failed {
        ranked.push(candidates[idx].clone());
    }
    ranked
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn exact_size_is_ok_and_extra_byte_never_hits_disk() {
        let mut output = Vec::new();
        assert_eq!(bounded(&b"12345"[..], &mut output, 5, |_| Ok(())), Ok(5));
        output.clear();
        assert!(bounded(&b"123456"[..], &mut output, 5, |_| Ok(())).is_err());
        assert!(output.len() <= 5);
        let mut stream = std::io::repeat(0);
        assert!(bounded(&mut stream, &mut output, 65536, |_| Ok(())).is_err());
        assert!(output.len() <= 65536);
    }

    #[test]
    fn rank_candidates_orders_by_throughput_and_keeps_failed_as_fallback() {
        let cands = vec![
            CandidateUrl::new("direct", "https://github.com/a/fw.bin"),
            CandidateUrl::new("proxy", "https://gh-proxy.com/https://github.com/a/fw.bin"),
            CandidateUrl::new("proxy", "https://v6.gh-proxy.com/https://github.com/a/fw.bin"),
            CandidateUrl::new("proxy", "https://hk.gh-proxy.com/https://github.com/a/fw.bin"),
        ];
        let ranked = rank_candidates_by_probe(&cands, |url| {
            if url.contains("v6.gh-proxy.com") {
                Some((131_072, 100)) // fastest: ~1.31 MB/s
            } else if url.contains("gh-proxy.com") && !url.contains("hk.") {
                Some((131_072, 400)) // second: ~327 KB/s
            } else if url.contains("github.com") && !url.contains("hk.") {
                None // direct timed out
            } else {
                Some((65_536, 500)) // third: ~131 KB/s
            }
        });
        assert_eq!(ranked.len(), 4);
        assert!(ranked[0].url.contains("v6.gh-proxy.com"));
        assert!(ranked[1].url.starts_with("https://gh-proxy.com/"));
        assert!(ranked[2].url.contains("hk.gh-proxy.com"));
        assert_eq!(ranked[3].source, "direct"); // timed-out preserved at end
    }
}
