// SPDX-License-Identifier: GPL-2.0-only
//! Cross-process advisory locking enforcing strict global lock order:
//! `FERRO_IPSEC_LOCK` (`/var/lock/ipsec-gw.lock`) -> `FERRO_PROXY_CTL_LOCK` (`/var/lock/ferro-proxy-ctl.lock`).
//!
//! Combines per-path in-process serialization with kernel `flock(2)` (`O_CLOEXEC`)
//! and same-thread re-entrancy tracking so `ferro-apid` and `ferro-ipsec` can compose
//! nested locked operations safely without self-deadlock while preserving strict cross-thread
//! and cross-process mutual exclusion.

use std::cell::RefCell;
use std::collections::HashSet;
use std::marker::PhantomData;
use std::path::{Path, PathBuf};
use std::sync::{Condvar, Mutex, OnceLock};

use ferro_common::flock::FileLock;
use ferro_common::locks::{resolve_path, FERRO_IPSEC_LOCK, FERRO_PROXY_CTL_LOCK};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum LockKind {
    Ipsec,
    ProxyCtl,
}

struct PathMutexPool {
    locked: Mutex<HashSet<PathBuf>>,
    cv: Condvar,
}

impl PathMutexPool {
    fn new() -> Self {
        Self {
            locked: Mutex::new(HashSet::new()),
            cv: Condvar::new(),
        }
    }

    fn lock(&self, path: PathBuf) -> PathMutexGuard<'_> {
        let mut set = self.locked.lock().unwrap_or_else(|e| e.into_inner());
        while set.contains(&path) {
            set = self.cv.wait(set).unwrap_or_else(|e| e.into_inner());
        }
        set.insert(path.clone());
        PathMutexGuard { pool: self, path }
    }

    fn try_lock(&self, path: PathBuf) -> Option<PathMutexGuard<'_>> {
        let mut set = self.locked.lock().unwrap_or_else(|e| e.into_inner());
        if set.contains(&path) {
            return None;
        }
        set.insert(path.clone());
        Some(PathMutexGuard { pool: self, path })
    }
}

struct PathMutexGuard<'a> {
    pool: &'a PathMutexPool,
    path: PathBuf,
}

impl Drop for PathMutexGuard<'_> {
    fn drop(&mut self) {
        let mut set = self.pool.locked.lock().unwrap_or_else(|e| e.into_inner());
        set.remove(&self.path);
        self.pool.cv.notify_all();
    }
}

fn lock_pool() -> &'static PathMutexPool {
    static POOL: OnceLock<PathMutexPool> = OnceLock::new();
    POOL.get_or_init(PathMutexPool::new)
}

thread_local! {
    static HELD_IPSEC: RefCell<Vec<PathBuf>> = const { RefCell::new(Vec::new()) };
    static HELD_PROXY: RefCell<Vec<PathBuf>> = const { RefCell::new(Vec::new()) };
}

fn is_held_in_tls(kind: LockKind, path: &Path) -> bool {
    match kind {
        LockKind::Ipsec => HELD_IPSEC.with(|v| v.borrow().iter().any(|p| p == path)),
        LockKind::ProxyCtl => HELD_PROXY.with(|v| v.borrow().iter().any(|p| p == path)),
    }
}

fn push_tls(kind: LockKind, path: PathBuf) {
    match kind {
        LockKind::Ipsec => HELD_IPSEC.with(|v| v.borrow_mut().push(path)),
        LockKind::ProxyCtl => HELD_PROXY.with(|v| v.borrow_mut().push(path)),
    }
}

fn pop_tls(kind: LockKind, path: &Path) {
    let pop_from = |v: &RefCell<Vec<PathBuf>>| {
        let mut list = v.borrow_mut();
        if let Some(pos) = list.iter().rposition(|p| p == path) {
            list.remove(pos);
        }
    };
    match kind {
        LockKind::Ipsec => HELD_IPSEC.with(pop_from),
        LockKind::ProxyCtl => HELD_PROXY.with(pop_from),
    }
}

/// RAII lock guard for a single canonical lock path (non-`Send` due to thread-local re-entrancy).
pub struct SingleLockGuard {
    kind: LockKind,
    path: PathBuf,
    reentrant: bool,
    // Drop order matters: release kernel flock before releasing in-process pool slot.
    file_lock: Option<FileLock>,
    _pool_guard: Option<PathMutexGuard<'static>>,
    _not_send: PhantomData<*const ()>,
}

impl Drop for SingleLockGuard {
    fn drop(&mut self) {
        if !self.reentrant {
            let _ = self.file_lock.take();
            pop_tls(self.kind, &self.path);
        }
    }
}

/// RAII guard holding `/var/lock/ipsec-gw.lock` (resolved under `root`).
pub struct IpsecLockGuard {
    _inner: SingleLockGuard,
}

/// RAII guard holding `/var/lock/ferro-proxy-ctl.lock` (resolved under `root`).
pub struct ProxyCtlLockGuard {
    _inner: SingleLockGuard,
}

/// RAII guard holding BOTH locks in strict canonical order:
/// `FERRO_IPSEC_LOCK` -> `FERRO_PROXY_CTL_LOCK` (dropped in reverse order).
pub struct IpsecAndProxyGuard {
    // Rust drops struct fields in declaration order: drop proxy first, then ipsec!
    _proxy: ProxyCtlLockGuard,
    _ipsec: IpsecLockGuard,
}

fn acquire_single(root: &Path, kind: LockKind) -> Result<SingleLockGuard, String> {
    let lock_const = match kind {
        LockKind::Ipsec => FERRO_IPSEC_LOCK,
        LockKind::ProxyCtl => FERRO_PROXY_CTL_LOCK,
    };
    let path = resolve_path(root, lock_const);

    if is_held_in_tls(kind, &path) {
        return Ok(SingleLockGuard {
            kind,
            path,
            reentrant: true,
            file_lock: None,
            _pool_guard: None,
            _not_send: PhantomData,
        });
    }

    // Enforce strict global lock ordering: ipsec-gw.lock MUST precede ferro-proxy-ctl.lock.
    if kind == LockKind::Ipsec {
        let proxy_path = resolve_path(root, FERRO_PROXY_CTL_LOCK);
        if is_held_in_tls(LockKind::ProxyCtl, &proxy_path) {
            return Err(
                "lock order violation: ipsec-gw.lock must be acquired before ferro-proxy-ctl.lock"
                    .to_string(),
            );
        }
    }

    let pool_guard = lock_pool().lock(path.clone());
    let file_lock = FileLock::lock(&path)
        .map_err(|e| format!("failed acquiring flock {}: {e}", path.display()))?;
    push_tls(kind, path.clone());

    Ok(SingleLockGuard {
        kind,
        path,
        reentrant: false,
        file_lock: Some(file_lock),
        _pool_guard: Some(pool_guard),
        _not_send: PhantomData,
    })
}

/// Acquire exclusive `FERRO_IPSEC_LOCK` (`/var/lock/ipsec-gw.lock` under `root`).
pub fn acquire_ipsec_lock(root: &Path) -> Result<IpsecLockGuard, String> {
    acquire_single(root, LockKind::Ipsec).map(|inner| IpsecLockGuard { _inner: inner })
}

/// Try to acquire exclusive `FERRO_IPSEC_LOCK` without blocking.
pub fn try_acquire_ipsec_lock(root: &Path) -> Result<Option<IpsecLockGuard>, String> {
    let path = resolve_path(root, FERRO_IPSEC_LOCK);
    if is_held_in_tls(LockKind::Ipsec, &path) {
        return Ok(Some(IpsecLockGuard {
            _inner: SingleLockGuard {
                kind: LockKind::Ipsec,
                path,
                reentrant: true,
                file_lock: None,
                _pool_guard: None,
                _not_send: PhantomData,
            },
        }));
    }
    let proxy_path = resolve_path(root, FERRO_PROXY_CTL_LOCK);
    if is_held_in_tls(LockKind::ProxyCtl, &proxy_path) {
        return Err(
            "lock order violation: ipsec-gw.lock must be acquired before ferro-proxy-ctl.lock"
                .to_string(),
        );
    }
    let Some(pool_guard) = lock_pool().try_lock(path.clone()) else {
        return Ok(None);
    };
    let Some(file_lock) = FileLock::try_lock(&path)
        .map_err(|e| format!("failed try_lock {}: {e}", path.display()))?
    else {
        return Ok(None);
    };
    push_tls(LockKind::Ipsec, path.clone());
    Ok(Some(IpsecLockGuard {
        _inner: SingleLockGuard {
            kind: LockKind::Ipsec,
            path,
            reentrant: false,
            file_lock: Some(file_lock),
            _pool_guard: Some(pool_guard),
            _not_send: PhantomData,
        },
    }))
}

/// Acquire exclusive `FERRO_PROXY_CTL_LOCK` (`/var/lock/ferro-proxy-ctl.lock` under `root`).
pub fn acquire_proxy_ctl_lock(root: &Path) -> Result<ProxyCtlLockGuard, String> {
    acquire_single(root, LockKind::ProxyCtl).map(|inner| ProxyCtlLockGuard { _inner: inner })
}

/// Acquire BOTH locks in strict canonical order (`FERRO_IPSEC_LOCK` -> `FERRO_PROXY_CTL_LOCK`).
pub fn acquire_ipsec_and_proxy_locks(root: &Path) -> Result<IpsecAndProxyGuard, String> {
    let ipsec = acquire_ipsec_lock(root)?;
    let proxy = acquire_proxy_ctl_lock(root)?;
    Ok(IpsecAndProxyGuard {
        _proxy: proxy,
        _ipsec: ipsec,
    })
}

/// Execute `f` while holding `FERRO_IPSEC_LOCK`.
pub fn with_ipsec_lock<T>(root: &Path, f: impl FnOnce() -> T) -> Result<T, String> {
    let _g = acquire_ipsec_lock(root)?;
    Ok(f())
}

/// Execute `f` while holding `FERRO_PROXY_CTL_LOCK`.
pub fn with_proxy_ctl_lock<T>(root: &Path, f: impl FnOnce() -> T) -> Result<T, String> {
    let _g = acquire_proxy_ctl_lock(root)?;
    Ok(f())
}

/// Execute `f` while holding `FERRO_IPSEC_LOCK` -> `FERRO_PROXY_CTL_LOCK` in canonical order.
pub fn with_ipsec_and_proxy_locks<T>(root: &Path, f: impl FnOnce() -> T) -> Result<T, String> {
    let _g = acquire_ipsec_and_proxy_locks(root)?;
    Ok(f())
}
