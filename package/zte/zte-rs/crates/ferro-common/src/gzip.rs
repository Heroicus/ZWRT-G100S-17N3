// SPDX-License-Identifier: GPL-2.0-only
//! Streaming gzip encoder & decoder via `/bin/busybox gzip|gunzip` (when present) or
//! `gzip|gunzip` in `PATH` — zero `libz.so` dependency, works in preinit, stage2 RAMFS,
//! `transit.itb`, full ROM, and macOS/Linux hosts.

use std::fs::File;
use std::io::{self, Read, Write};
use std::path::Path;
use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread::{self, JoinHandle};

const GZIP_MAGIC: [u8; 2] = [0x1f, 0x8b];
const STREAM_CHUNK: usize = 32 * 1024;
const MAX_STDERR_BYTES: usize = 4096;

fn spawn_gzip_child(decompress: bool) -> io::Result<Child> {
    let mut cmd = if Path::new("/bin/busybox").exists() {
        let mut c = Command::new("/bin/busybox");
        c.arg(if decompress { "gunzip" } else { "gzip" }).arg("-c");
        c
    } else {
        let mut c = Command::new(if decompress { "gunzip" } else { "gzip" });
        c.arg("-c");
        c
    };
    cmd.env_remove("LD_PRELOAD")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
}

fn reap_child(child: &mut Child) {
    let _ = child.kill();
    let _ = child.wait();
}

fn take_stdio_or_reap<T>(child: &mut Child, pipe: Option<T>, msg: &str) -> io::Result<T> {
    match pipe {
        Some(p) => Ok(p),
        None => {
            reap_child(child);
            Err(io::Error::other(msg))
        }
    }
}

fn finalize_spawn_or_reap<T>(
    child: &mut Child,
    spawned: io::Result<JoinHandle<T>>,
) -> io::Result<JoinHandle<T>> {
    match spawned {
        Ok(handle) => Ok(handle),
        Err(e) => {
            reap_child(child);
            Err(e)
        }
    }
}

fn read_bounded_stderr(child: &mut Child) -> String {
    let Some(mut err) = child.stderr.take() else {
        return String::new();
    };
    let mut buf = Vec::new();
    let _ = err.by_ref().take(MAX_STDERR_BYTES as u64).read_to_end(&mut buf);
    String::from_utf8_lossy(&buf).trim().to_string()
}

/// Streaming gzip compressor writing compressed output into `W` via a background pump thread
/// (eliminates pipe deadlocks for arbitrarily large streams).
pub struct GzipStreamWriter<W: Write + Send + 'static> {
    child: Option<Child>,
    stdin: Option<ChildStdin>,
    pump: Option<JoinHandle<io::Result<(W, u64, [u8; 2], usize)>>>,
}

impl<W: Write + Send + 'static> GzipStreamWriter<W> {
    pub fn new(mut writer: W) -> io::Result<Self> {
        let mut child = spawn_gzip_child(false)?;
        let stdin_pipe = child.stdin.take();
        let stdin = take_stdio_or_reap(&mut child, stdin_pipe, "gzip child missing stdin pipe")?;
        let stdout_pipe = child.stdout.take();
        let mut stdout =
            take_stdio_or_reap(&mut child, stdout_pipe, "gzip child missing stdout pipe")?;

        let spawned = thread::Builder::new()
            .name("ferro-gzip-out".to_string())
            .stack_size(64 * 1024)
            .spawn(move || -> io::Result<(W, u64, [u8; 2], usize)> {
                let mut buf = vec![0u8; STREAM_CHUNK];
                let mut total: u64 = 0;
                let mut magic = [0u8; 2];
                let mut magic_len = 0usize;
                loop {
                    let n = stdout.read(&mut buf)?;
                    if n == 0 {
                        break;
                    }
                    if magic_len < 2 {
                        let take = (2 - magic_len).min(n);
                        magic[magic_len..magic_len + take].copy_from_slice(&buf[..take]);
                        magic_len += take;
                    }
                    writer.write_all(&buf[..n])?;
                    total = total.saturating_add(n as u64);
                }
                writer.flush()?;
                Ok((writer, total, magic, magic_len))
            });
        let pump = finalize_spawn_or_reap(&mut child, spawned)?;

        Ok(Self {
            child: Some(child),
            stdin: Some(stdin),
            pump: Some(pump),
        })
    }

    /// Close stdin, verify gzip exited `0` and produced non-empty `1f 8b` output,
    /// returning `(writer, compressed_byte_count)`.
    pub fn finish_with_bytes(mut self) -> io::Result<(W, u64)> {
        if let Some(mut stdin) = self.stdin.take() {
            let _ = stdin.flush();
            drop(stdin);
        }

        let pump_res = self
            .pump
            .take()
            .ok_or_else(|| io::Error::other("gzip writer already finished"))?
            .join()
            .map_err(|_| io::Error::other("gzip stdout thread panicked"))?;

        let mut child = self
            .child
            .take()
            .ok_or_else(|| io::Error::other("gzip child already reaped"))?;
        let stderr_msg = read_bounded_stderr(&mut child);
        let status = child.wait()?;

        if !status.success() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("gzip compression failed ({status}): {stderr_msg}"),
            ));
        }

        let (writer, total, magic, magic_len) = pump_res?;
        if total < 2 || magic_len < 2 || magic != GZIP_MAGIC {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "gzip produced empty or invalid magic output",
            ));
        }
        Ok((writer, total))
    }

    /// Close stdin, verify gzip exited `0` and produced valid `1f 8b` output,
    /// returning the inner writer `W`.
    pub fn finish(self) -> io::Result<W> {
        self.finish_with_bytes().map(|(w, _)| w)
    }
}

impl GzipStreamWriter<File> {
    /// Create a streaming gzip writer writing directly to a newly created file at `path`.
    pub fn to_file(path: &Path) -> io::Result<Self> {
        let file = File::create(path)?;
        Self::new(file)
    }
}

impl<W: Write + Send + 'static> Write for GzipStreamWriter<W> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let stdin = self
            .stdin
            .as_mut()
            .ok_or_else(|| io::Error::new(io::ErrorKind::BrokenPipe, "gzip writer already closed"))?;
        stdin.write(buf)
    }

    fn flush(&mut self) -> io::Result<()> {
        if let Some(stdin) = self.stdin.as_mut() {
            stdin.flush()?;
        }
        Ok(())
    }
}

impl<W: Write + Send + 'static> Drop for GzipStreamWriter<W> {
    fn drop(&mut self) {
        drop(self.stdin.take());
        if let Some(mut child) = self.child.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
        if let Some(handle) = self.pump.take() {
            let _ = handle.join();
        }
    }
}

/// Streaming gzip decompressor with upfront `1f 8b` magic check, hard `max_uncompressed`
/// decompression-bomb cap, and strict gzip CRC32/ISIZE/EOF exit-status enforcement.
pub struct GunzipStreamReader {
    child: Option<Child>,
    stdout: Option<ChildStdout>,
    feeder: Option<JoinHandle<io::Result<()>>>,
    cancelled: Arc<AtomicBool>,
    max_uncompressed: u64,
    bytes_read: u64,
    completed: Option<Result<(), (io::ErrorKind, String)>>,
}

impl GunzipStreamReader {
    /// Validate the `1f 8b` gzip magic from `reader` before spawning `gunzip -c`,
    /// enforcing a hard `max_uncompressed` cap on decompressed bytes.
    pub fn new<R: Read + Send + 'static>(mut reader: R, max_uncompressed: u64) -> io::Result<Self> {
        let mut magic = [0u8; 2];
        let mut got = 0usize;
        while got < 2 {
            let n = reader.read(&mut magic[got..])?;
            if n == 0 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "input too short for gzip magic (expected 1f 8b)",
                ));
            }
            got += n;
        }
        if magic != GZIP_MAGIC {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!(
                    "invalid gzip magic {:02x} {:02x} (expected 1f 8b)",
                    magic[0], magic[1]
                ),
            ));
        }

        let mut child = spawn_gzip_child(true)?;
        let stdin_pipe = child.stdin.take();
        let mut stdin =
            take_stdio_or_reap(&mut child, stdin_pipe, "gunzip child missing stdin pipe")?;
        let stdout_pipe = child.stdout.take();
        let stdout =
            take_stdio_or_reap(&mut child, stdout_pipe, "gunzip child missing stdout pipe")?;
        let cancelled = Arc::new(AtomicBool::new(false));
        let cancelled_bg = Arc::clone(&cancelled);

        let spawned = thread::Builder::new()
            .name("ferro-gunzip-in".to_string())
            .stack_size(64 * 1024)
            .spawn(move || -> io::Result<()> {
                if let Err(e) = stdin.write_all(&magic) {
                    if e.kind() == io::ErrorKind::BrokenPipe || cancelled_bg.load(Ordering::Relaxed)
                    {
                        return Ok(());
                    }
                    return Err(e);
                }
                let mut buf = vec![0u8; STREAM_CHUNK];
                loop {
                    if cancelled_bg.load(Ordering::Relaxed) {
                        return Ok(());
                    }
                    let n = reader.read(&mut buf)?;
                    if n == 0 {
                        break;
                    }
                    if let Err(e) = stdin.write_all(&buf[..n]) {
                        if e.kind() == io::ErrorKind::BrokenPipe
                            || cancelled_bg.load(Ordering::Relaxed)
                        {
                            return Ok(());
                        }
                        return Err(e);
                    }
                }
                let _ = stdin.flush();
                Ok(())
            });
        let feeder = finalize_spawn_or_reap(&mut child, spawned)?;

        Ok(Self {
            child: Some(child),
            stdout: Some(stdout),
            feeder: Some(feeder),
            cancelled,
            max_uncompressed,
            bytes_read: 0,
            completed: None,
        })
    }

    /// Open a gzip file at `path` for bounded streaming decompression.
    pub fn from_file(path: &Path, max_uncompressed: u64) -> io::Result<Self> {
        let file = File::open(path)?;
        Self::new(file, max_uncompressed)
    }

    pub fn bytes_read(&self) -> u64 {
        self.bytes_read
    }

    /// Drain any remaining decompressed bytes (still enforcing `max_uncompressed`) and
    /// verify `gunzip` exited `0` (full gzip CRC32 + ISIZE + EOF check).
    pub fn finish(mut self) -> io::Result<u64> {
        if let Some(ref res) = self.completed {
            return match res {
                Ok(()) => Ok(self.bytes_read),
                Err((k, msg)) => Err(io::Error::new(*k, msg.clone())),
            };
        }
        let mut sink = vec![0u8; 16 * 1024];
        loop {
            let n = self.read(&mut sink)?;
            if n == 0 {
                break;
            }
        }
        Ok(self.bytes_read)
    }

    fn abort_bomb(&mut self) -> io::Error {
        self.cancelled.store(true, Ordering::Relaxed);
        drop(self.stdout.take());
        if let Some(mut child) = self.child.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
        if let Some(handle) = self.feeder.take() {
            let _ = handle.join();
        }
        let msg = "uncompressed size limit exceeded".to_string();
        self.completed = Some(Err((io::ErrorKind::InvalidData, msg.clone())));
        io::Error::new(io::ErrorKind::InvalidData, msg)
    }

    fn complete_and_check(&mut self) -> io::Result<()> {
        if let Some(ref res) = self.completed {
            return match res {
                Ok(()) => Ok(()),
                Err((k, msg)) => Err(io::Error::new(*k, msg.clone())),
            };
        }

        drop(self.stdout.take());

        let feeder_res = match self.feeder.take() {
            Some(handle) => handle
                .join()
                .map_err(|_| io::Error::other("gunzip feeder thread panicked"))?,
            None => Ok(()),
        };

        let mut child = match self.child.take() {
            Some(c) => c,
            None => {
                self.completed = Some(Ok(()));
                return Ok(());
            }
        };
        let stderr_msg = read_bounded_stderr(&mut child);
        let status = child.wait()?;

        if !status.success() {
            let msg = if stderr_msg.is_empty() {
                format!("gunzip verification failed ({status})")
            } else {
                format!("gunzip verification failed ({status}): {stderr_msg}")
            };
            self.completed = Some(Err((io::ErrorKind::InvalidData, msg.clone())));
            return Err(io::Error::new(io::ErrorKind::InvalidData, msg));
        }

        if let Err(e) = feeder_res {
            let kind = e.kind();
            let msg = format!("gunzip input read error: {e}");
            self.completed = Some(Err((kind, msg.clone())));
            return Err(io::Error::new(kind, msg));
        }

        self.completed = Some(Ok(()));
        Ok(())
    }
}

impl Read for GunzipStreamReader {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if let Some(ref res) = self.completed {
            return match res {
                Ok(()) => Ok(0),
                Err((k, msg)) => Err(io::Error::new(*k, msg.clone())),
            };
        }
        if buf.is_empty() {
            return Ok(0);
        }

        if self.bytes_read >= self.max_uncompressed {
            let mut probe = [0u8; 1];
            let n = {
                let stdout = self
                    .stdout
                    .as_mut()
                    .ok_or_else(|| io::Error::other("gunzip stdout unavailable"))?;
                stdout.read(&mut probe)?
            };
            if n > 0 {
                return Err(self.abort_bomb());
            }
            self.complete_and_check()?;
            return Ok(0);
        }

        let remaining = self.max_uncompressed - self.bytes_read;
        let cap = buf.len().min(remaining as usize);
        let n = {
            let stdout = self
                .stdout
                .as_mut()
                .ok_or_else(|| io::Error::other("gunzip stdout unavailable"))?;
            stdout.read(&mut buf[..cap])?
        };
        if n == 0 {
            self.complete_and_check()?;
            return Ok(0);
        }
        self.bytes_read += n as u64;
        Ok(n)
    }
}

impl Drop for GunzipStreamReader {
    fn drop(&mut self) {
        self.cancelled.store(true, Ordering::Relaxed);
        drop(self.stdout.take());
        if let Some(mut child) = self.child.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
        if let Some(handle) = self.feeder.take() {
            let _ = handle.join();
        }
    }
}

/// Convenience helper: compress an in-memory byte slice to gzip format.
pub fn gzip_bytes(data: &[u8]) -> io::Result<Vec<u8>> {
    let mut w = GzipStreamWriter::new(Vec::new())?;
    w.write_all(data)?;
    w.finish()
}

/// Convenience helper: decompress a gzip byte slice with a hard `max_uncompressed` cap.
pub fn gunzip_bytes(data: &[u8], max_uncompressed: u64) -> io::Result<Vec<u8>> {
    let mut r = GunzipStreamReader::new(io::Cursor::new(data.to_vec()), max_uncompressed)?;
    let mut out = Vec::new();
    r.read_to_end(&mut out)?;
    r.finish()?;
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    #[test]
    fn gzip_roundtrip_and_exact_limit_succeeds() {
        let mut payload = Vec::with_capacity(100_000);
        for i in 0..100_000usize {
            payload.push(((i * 13 + 7) & 0xff) as u8);
        }

        let compressed = gzip_bytes(&payload).expect("compress");
        assert!(compressed.len() >= 20);
        assert_eq!(&compressed[..2], &GZIP_MAGIC);

        // Exact limit == payload.len() must succeed
        let decompressed =
            gunzip_bytes(&compressed, payload.len() as u64).expect("decompress at exact cap");
        assert_eq!(decompressed, payload);

        // Empty payload roundtrip
        let empty_gz = gzip_bytes(b"").unwrap();
        assert_eq!(gunzip_bytes(&empty_gz, 0).unwrap(), b"");
    }

    #[test]
    fn rejects_invalid_magic_corrupted_crc_and_truncated_stream() {
        // Non-gzip magic rejected before spawning gunzip
        let err = GunzipStreamReader::new(Cursor::new(b"not-a-gzip".to_vec()), 1024)
            .err()
            .expect("bad magic");
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);

        let compressed = gzip_bytes(b"FerroOS 6.0 gzip integrity test payload").unwrap();

        // Flip a bit in the trailing CRC32 (last 8 bytes are CRC32 + ISIZE)
        let mut bad_crc = compressed.clone();
        let idx = bad_crc.len() - 6;
        bad_crc[idx] ^= 0x01;
        let err = gunzip_bytes(&bad_crc, 4096).expect_err("corrupted CRC must fail");
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);

        // Truncated gzip stream must fail
        let truncated = compressed[..compressed.len() - 5].to_vec();
        let err = gunzip_bytes(&truncated, 4096).expect_err("truncated stream must fail");
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
    }

    #[test]
    fn rejects_decompression_bomb_at_limit_plus_one() {
        // Highly compressible 1 MiB zero buffer -> tiny gzip (~1 KiB)
        let bomb_plain = vec![0u8; 1024 * 1024];
        let bomb_gz = gzip_bytes(&bomb_plain).unwrap();
        assert!(bomb_gz.len() < 4096);

        // Cap at 4096 bytes -> must abort immediately on byte 4097
        let err = gunzip_bytes(&bomb_gz, 4096).expect_err("bomb must be rejected");
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
        assert!(err.to_string().contains("uncompressed size limit exceeded"));

        // Exact limit+1 boundary test: 4097B payload with 4096B cap
        let edge_plain = vec![b'x'; 4097];
        let edge_gz = gzip_bytes(&edge_plain).unwrap();
        assert!(gunzip_bytes(&edge_gz, 4097).is_ok());
        let err = gunzip_bytes(&edge_gz, 4096).expect_err("limit+1 must fail");
        assert!(err.to_string().contains("uncompressed size limit exceeded"));

        // Even if caller stops reading early and calls finish(), bomb is still caught!
        let mut reader = GunzipStreamReader::new(Cursor::new(bomb_gz), 4096).unwrap();
        let mut head = [0u8; 16];
        reader.read_exact(&mut head).unwrap();
        let err = reader
            .finish()
            .expect_err("finish() must catch unread bomb tail");
        assert!(err.to_string().contains("uncompressed size limit exceeded"));
    }

    #[test]
    fn spawn_failure_kills_and_reaps_gzip_children() {
        for decompress in [false, true] {
            let mut child = spawn_gzip_child(decompress).expect("spawn gzip/gunzip");
            assert!(
                child.try_wait().unwrap().is_none(),
                "child should remain running while stdin pipe is open"
            );
            let err = finalize_spawn_or_reap::<()>(
                &mut child,
                Err(io::Error::new(
                    io::ErrorKind::WouldBlock,
                    "simulated thread spawn EAGAIN",
                )),
            )
            .expect_err("spawn error must propagate");
            assert_eq!(err.kind(), io::ErrorKind::WouldBlock);
            let status = child
                .try_wait()
                .expect("try_wait after reap")
                .expect("child must already be killed and reaped");
            assert!(!status.success());
        }
    }
}
