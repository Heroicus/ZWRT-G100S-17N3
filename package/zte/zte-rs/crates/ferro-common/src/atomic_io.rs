// SPDX-License-Identifier: GPL-2.0-only
//! Atomic file I/O, directory creation, directory fsync, and OS sync primitives.

use std::fs::{self, File, OpenOptions};
use std::io::{self, Write};
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

static TMP_SEQ: AtomicU64 = AtomicU64::new(0);

/// Atomically write `bytes` to `path` with explicit Unix permission bits `mode`.
///
/// Writes to a sibling temporary file in the same directory (`create_new`), sets `mode`,
/// calls `sync_all()`, atomically `rename()`s into place, and calls `sync_dir()` on the
/// parent directory. Removes the temp file on any error.
pub fn write_atomic(path: &Path, bytes: &[u8], mode: u32) -> io::Result<()> {
    let parent = match path.parent() {
        Some(p) if !p.as_os_str().is_empty() => p,
        _ => Path::new("."),
    };
    if parent != Path::new(".") {
        fs::create_dir_all(parent)?;
    }

    let fname = path
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("ferro");
    let pid = std::process::id();
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.subsec_nanos())
        .unwrap_or(0);

    let mut last_err = None;
    let mut opened: Option<(std::path::PathBuf, File)> = None;
    for _ in 0..16 {
        let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let tmp = path.with_file_name(format!(".{fname}.{pid}.{nanos:08x}.{seq}.tmp"));
        let mut opts = OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(mode);
        }
        match opts.open(&tmp) {
            Ok(f) => {
                opened = Some((tmp, f));
                break;
            }
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {
                last_err = Some(e);
            }
            Err(e) => return Err(e),
        }
    }

    let (tmp, mut file) = match opened {
        Some(pair) => pair,
        None => {
            return Err(last_err.unwrap_or_else(|| {
                io::Error::new(io::ErrorKind::AlreadyExists, "failed allocating temp file")
            }));
        }
    };

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if let Err(e) = file.set_permissions(fs::Permissions::from_mode(mode)) {
            drop(file);
            let _ = fs::remove_file(&tmp);
            return Err(e);
        }
    }
    #[cfg(not(unix))]
    {
        let _ = mode;
    }

    if let Err(e) = file.write_all(bytes).and_then(|()| file.sync_all()) {
        drop(file);
        let _ = fs::remove_file(&tmp);
        return Err(e);
    }
    drop(file);

    if let Err(e) = fs::rename(&tmp, path) {
        let _ = fs::remove_file(&tmp);
        return Err(e);
    }

    sync_dir(parent)?;
    Ok(())
}

/// Atomically write UTF-8 string `text` to `path` with explicit Unix permission bits `mode`.
pub fn write_atomic_str(path: &Path, text: &str, mode: u32) -> io::Result<()> {
    write_atomic(path, text.as_bytes(), mode)
}

/// Ensure directory `path` (and missing ancestors) exists and set Unix permission bits `mode`
/// on `path`.
pub fn ensure_dir(path: &Path, mode: u32) -> io::Result<()> {
    fs::create_dir_all(path)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(mode))?;
    }
    #[cfg(not(unix))]
    {
        let _ = mode;
    }
    Ok(())
}

/// Fsync a directory to make renames/creations durable.
/// Tolerates filesystems that do not support directory fsync (`EBADF`, `EINVAL`, `EROFS`, `EOPNOTSUPP`).
pub fn sync_dir(path: &Path) -> io::Result<()> {
    let dir = if path.as_os_str().is_empty() {
        Path::new(".")
    } else {
        path
    };
    let df = File::open(dir)?;
    if let Err(e) = df.sync_all() {
        let raw = e.raw_os_error().unwrap_or(0);
        #[cfg(target_os = "macos")]
        let ignorable = matches!(raw, 9 | 22 | 30 | 45);
        #[cfg(not(target_os = "macos"))]
        let ignorable = matches!(raw, 9 | 22 | 30 | 95);
        if !ignorable {
            return Err(e);
        }
    }
    Ok(())
}

/// Invoke OS-wide `sync(2)` to flush kernel filesystem buffers to storage.
pub fn os_sync() {
    #[cfg(unix)]
    {
        extern "C" {
            fn sync();
        }
        unsafe {
            sync();
        }
    }
}

/// Return the Unix permission bits (`mode & 0o7777`) of `path` if readable.
pub fn file_mode(path: &Path) -> Option<u32> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::metadata(path)
            .ok()
            .map(|m| m.permissions().mode() & 0o7777)
    }
    #[cfg(not(unix))]
    {
        let _ = path;
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    fn test_dir(tag: &str) -> std::path::PathBuf {
        let id = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "ferro-common-atomic-{tag}-{}-{id}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        dir
    }

    #[test]
    fn write_atomic_creates_parents_sets_mode_and_replaces() {
        let base = test_dir("basic");
        let target = base.join("nested/dir/secret.json");

        write_atomic_str(&target, "{\"v\":1}\n", 0o600).unwrap();
        assert_eq!(fs::read_to_string(&target).unwrap(), "{\"v\":1}\n");
        assert_eq!(file_mode(&target), Some(0o600));

        // Replace atomically with different mode and content
        write_atomic(&target, b"{\"v\":2}\n", 0o644).unwrap();
        assert_eq!(fs::read_to_string(&target).unwrap(), "{\"v\":2}\n");
        assert_eq!(file_mode(&target), Some(0o644));

        // Ensure no sibling .tmp files remain
        let entries: Vec<_> = fs::read_dir(target.parent().unwrap())
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        assert_eq!(entries, vec!["secret.json"]);

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn ensure_dir_sets_mode_and_sync_dir_succeeds() {
        let base = test_dir("dir");
        let sub = base.join("a/b");
        ensure_dir(&sub, 0o700).unwrap();
        let meta = fs::metadata(&sub).unwrap();
        assert!(meta.is_dir());
        assert_eq!(meta.permissions().mode() & 0o777, 0o700);
        sync_dir(&sub).unwrap();
        os_sync();
        let _ = fs::remove_dir_all(&base);
    }
}
