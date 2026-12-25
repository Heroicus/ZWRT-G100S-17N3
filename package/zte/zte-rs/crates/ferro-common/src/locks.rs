// SPDX-License-Identifier: GPL-2.0-only
//! Canonical cross-process advisory lock paths and `FileLock` helpers for FerroOS 6.0.
//!
//! # Canonical Lock Ordering
//! When acquiring more than one lock in the same execution path, always acquire in
//! this fixed order to prevent cross-process AB-BA deadlocks:
//! 1. [`FERRO_IPSEC_LOCK`] -> [`FERRO_PROXY_CTL_LOCK`]
//! 2. `zte-pon-mgr` `MgrLock` -> [`FERRO_NET_TX_LOCK`]

use std::io;
use std::path::{Path, PathBuf};

use crate::flock::FileLock;

pub const FERRO_IPSEC_LOCK: &str = "/var/lock/ipsec-gw.lock";
pub const FERRO_PROXY_CTL_LOCK: &str = "/var/lock/ferro-proxy-ctl.lock";
pub const FERRO_NET_TX_LOCK: &str = "/tmp/ferro-net-tx.lock";
pub const FERRO_OLT_OWNER_LOCK: &str = "/var/lock/ferro-olt-owner.lock";
pub const FERRO_OLT_OWNER_FLOCK: &str = "/var/lock/ferro-olt-owner.lock.flock";
pub const FERRO_BOOT_CONFIRM_LOCK: &str = "/var/lock/ferro-boot-confirm.lock";
pub const FERRO_UBOOT_ENV_LOCK: &str = "/var/lock/ferro-uboot-env.lock";
pub const FERRO_OTA_CHECK_LOCK: &str = "/var/lock/zte-ota-check.lock";
pub const FERRO_WAN_PORTS_LOCK: &str = "/var/lock/zx279133-wan-ports.lock";
pub const FERRO_WIFI_FW4_LOCK: &str = "/var/lock/ferro-wifi-fw4.lock";
pub const FERRO_SQM_HOTPLUG_LOCK: &str = "/var/lock/sqm-npu-hotplug.lock";
pub const FERRO_BLOCKMOUNT_LOCK: &str = "/var/lock/ferro-blockmount.lock";
pub const FERRO_DHCP_FP_LOCK: &str = "/var/lock/ferro-dhcp-fp.lock";
pub const FERRO_CPUFREQ_LOCK: &str = "/var/lock/ferro-cpufreq.lock";
pub const FERRO_IPTV_LOCK: &str = "/var/lock/zte-iptv.flock";

/// Resolve a canonical absolute lock path under an optional alternate sysroot.
///
/// When `root` is `"/"` or empty, returns `lock_path` verbatim; otherwise joins
/// the leading-slash-trimmed path under `root` (for `--root` / `ZTE_SYSROOT` tests).
pub fn resolve_path(root: &Path, lock_path: &str) -> PathBuf {
    if root.as_os_str().is_empty() || root == Path::new("/") {
        PathBuf::from(lock_path)
    } else {
        root.join(lock_path.trim_start_matches('/'))
    }
}

/// Acquire a blocking exclusive advisory lock on a canonical lock path.
pub fn acquire(lock_path: &str) -> io::Result<FileLock> {
    FileLock::lock(Path::new(lock_path))
}

/// Try to acquire a non-blocking exclusive advisory lock on a canonical lock path.
pub fn try_acquire(lock_path: &str) -> io::Result<Option<FileLock>> {
    FileLock::try_lock(Path::new(lock_path))
}

/// Acquire a blocking exclusive advisory lock resolved under `root`.
pub fn acquire_under(root: &Path, lock_path: &str) -> io::Result<FileLock> {
    FileLock::lock(&resolve_path(root, lock_path))
}

/// Try to acquire a non-blocking exclusive advisory lock resolved under `root`.
pub fn try_acquire_under(root: &Path, lock_path: &str) -> io::Result<Option<FileLock>> {
    FileLock::try_lock(&resolve_path(root, lock_path))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeSet;
    use std::fs;
    use std::sync::atomic::{AtomicU64, Ordering};

    static SEQ: AtomicU64 = AtomicU64::new(0);

    #[test]
    fn all_canonical_lock_paths_are_unique_and_absolute() {
        let all = [
            FERRO_IPSEC_LOCK,
            FERRO_PROXY_CTL_LOCK,
            FERRO_NET_TX_LOCK,
            FERRO_OLT_OWNER_LOCK,
            FERRO_OLT_OWNER_FLOCK,
            FERRO_BOOT_CONFIRM_LOCK,
            FERRO_UBOOT_ENV_LOCK,
            FERRO_OTA_CHECK_LOCK,
            FERRO_WAN_PORTS_LOCK,
            FERRO_WIFI_FW4_LOCK,
            FERRO_SQM_HOTPLUG_LOCK,
            FERRO_BLOCKMOUNT_LOCK,
            FERRO_DHCP_FP_LOCK,
            FERRO_CPUFREQ_LOCK,
            FERRO_IPTV_LOCK,
        ];
        let set: BTreeSet<&str> = all.iter().copied().collect();
        assert_eq!(set.len(), 15);
        for p in all {
            assert!(
                p.starts_with("/var/lock/") || p.starts_with("/tmp/"),
                "unexpected lock path prefix: {p}"
            );
        }
    }

    #[test]
    fn resolve_path_handles_root_and_custom_sysroot() {
        assert_eq!(
            resolve_path(Path::new("/"), FERRO_IPSEC_LOCK),
            PathBuf::from("/var/lock/ipsec-gw.lock")
        );
        assert_eq!(
            resolve_path(Path::new(""), FERRO_NET_TX_LOCK),
            PathBuf::from("/tmp/ferro-net-tx.lock")
        );
        assert_eq!(
            resolve_path(Path::new("/tmp/sysroot-test"), FERRO_IPTV_LOCK),
            PathBuf::from("/tmp/sysroot-test/var/lock/zte-iptv.flock")
        );
    }

    #[test]
    fn acquire_under_serializes_in_sysroot() {
        let id = SEQ.fetch_add(1, Ordering::Relaxed);
        let root = std::env::temp_dir().join(format!(
            "ferro-common-locks-{}-{id}",
            std::process::id()
        ));

        let g1 = acquire_under(&root, FERRO_BLOCKMOUNT_LOCK).expect("first acquire");
        assert_eq!(g1.path(), root.join("var/lock/ferro-blockmount.lock").as_path());
        assert!(
            try_acquire_under(&root, FERRO_BLOCKMOUNT_LOCK)
                .expect("contended try_acquire")
                .is_none()
        );
        drop(g1);

        let g2 = try_acquire_under(&root, FERRO_BLOCKMOUNT_LOCK)
            .expect("re-acquire after drop");
        assert!(g2.is_some());
        drop(g2);

        let _ = fs::remove_dir_all(&root);
    }
}
