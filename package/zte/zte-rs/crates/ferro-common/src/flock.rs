// SPDX-License-Identifier: GPL-2.0-only
//! RAII advisory file locking via POSIX/BSD `flock(2)` (Linux musl & macOS).

use std::fs::{self, File, OpenOptions};
use std::io;
use std::os::raw::c_int;
use std::os::unix::io::AsRawFd;
use std::path::{Path, PathBuf};

#[cfg(any(target_os = "linux", target_os = "macos"))]
const LOCK_EX: c_int = 2;
#[cfg(any(target_os = "linux", target_os = "macos"))]
const LOCK_NB: c_int = 4;
#[cfg(any(target_os = "linux", target_os = "macos"))]
const LOCK_UN: c_int = 8;

const EINTR: c_int = 4;

#[cfg(target_os = "macos")]
const EWOULDBLOCK: c_int = 35;
#[cfg(not(target_os = "macos"))]
const EWOULDBLOCK: c_int = 11;

extern "C" {
    fn flock(fd: c_int, operation: c_int) -> c_int;
}

/// RAII exclusive advisory file lock backed by `flock(2)`.
/// Automatically unlocks and closes the underlying descriptor on `Drop`.
#[derive(Debug)]
pub struct FileLock {
    file: File,
    path: PathBuf,
}

impl FileLock {
    fn open_lock_file(path: &Path) -> io::Result<File> {
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent)?;
            }
        }
        let mut opts = OpenOptions::new();
        opts.read(true).write(true).create(true).truncate(false);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        opts.open(path)
    }

    /// Acquire an exclusive advisory lock on `path`, blocking until available.
    /// Automatically retries on `EINTR`.
    pub fn lock(path: &Path) -> io::Result<Self> {
        let file = Self::open_lock_file(path)?;
        let fd = file.as_raw_fd();
        loop {
            let rc = unsafe { flock(fd, LOCK_EX) };
            if rc == 0 {
                return Ok(Self {
                    file,
                    path: path.to_path_buf(),
                });
            }
            let err = io::Error::last_os_error();
            if err.raw_os_error() == Some(EINTR) {
                continue;
            }
            return Err(err);
        }
    }

    /// Attempt to acquire an exclusive advisory lock without blocking (`LOCK_EX | LOCK_NB`).
    /// Returns `Ok(None)` when another open file description currently holds the lock.
    pub fn try_lock(path: &Path) -> io::Result<Option<Self>> {
        let file = Self::open_lock_file(path)?;
        let fd = file.as_raw_fd();
        loop {
            let rc = unsafe { flock(fd, LOCK_EX | LOCK_NB) };
            if rc == 0 {
                return Ok(Some(Self {
                    file,
                    path: path.to_path_buf(),
                }));
            }
            let err = io::Error::last_os_error();
            if err.raw_os_error() == Some(EINTR) {
                continue;
            }
            if err.kind() == io::ErrorKind::WouldBlock || err.raw_os_error() == Some(EWOULDBLOCK) {
                return Ok(None);
            }
            return Err(err);
        }
    }

    pub fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for FileLock {
    fn drop(&mut self) {
        let fd = self.file.as_raw_fd();
        unsafe {
            let _ = flock(fd, LOCK_UN);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::sync::mpsc;
    use std::thread;
    use std::time::Duration;

    static SEQ: AtomicU64 = AtomicU64::new(0);

    #[test]
    fn flock_contention_and_release_on_drop() {
        let id = SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "ferro-common-flock-{}-{id}",
            std::process::id()
        ));
        let lock_path = dir.join("sub/test.lock");

        let guard = FileLock::lock(&lock_path).expect("acquire initial lock");
        assert_eq!(guard.path(), lock_path.as_path());

        // Second non-blocking attempt while held must return Ok(None)
        assert!(FileLock::try_lock(&lock_path).unwrap().is_none());

        // Blocking attempt on another thread must wait until `guard` is dropped
        let p2 = lock_path.clone();
        let (tx, rx) = mpsc::channel();
        let handle = thread::spawn(move || {
            let g2 = FileLock::lock(&p2).expect("blocking acquire after drop");
            tx.send(()).unwrap();
            drop(g2);
        });

        assert!(rx.recv_timeout(Duration::from_millis(80)).is_err());
        drop(guard);
        rx.recv_timeout(Duration::from_secs(2))
            .expect("waiter should acquire after drop");
        handle.join().unwrap();

        // After waiter exits, try_lock succeeds immediately
        let guard3 = FileLock::try_lock(&lock_path).unwrap();
        assert!(guard3.is_some());
        drop(guard3);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn flock_sets_fd_cloexec() {
        const F_GETFD: c_int = 1;
        const FD_CLOEXEC: c_int = 1;
        extern "C" {
            fn fcntl(fd: c_int, cmd: c_int, ...) -> c_int;
        }

        let id = SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "ferro-common-flock-cloexec-{}-{id}",
            std::process::id()
        ));
        let lock_path = dir.join("cloexec.lock");

        let guard = FileLock::lock(&lock_path).expect("acquire lock");
        let flags = unsafe { fcntl(guard.file.as_raw_fd(), F_GETFD) };
        assert!(flags >= 0, "fcntl(F_GETFD) failed: {}", io::Error::last_os_error());
        assert_ne!(
            flags & FD_CLOEXEC,
            0,
            "FileLock descriptor must have FD_CLOEXEC set (flags={flags:#x})"
        );
        drop(guard);

        let _ = fs::remove_dir_all(&dir);
    }
}
