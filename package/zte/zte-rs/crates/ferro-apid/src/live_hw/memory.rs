// SPDX-License-Identifier: GPL-2.0-only
//! Board RAM and non-reusable DT carveouts, separate from Linux MemTotal.

use std::fs;
use std::io::ErrorKind;
use std::path::Path;
use std::sync::OnceLock;

use zte_sys::json::JsonWriter;

use crate::snapshot::resolve_in_sysroot;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct MemoryLayout {
    pub physical_kb: Option<u64>,
    pub hw_reserved_kb: Option<u64>,
}

impl MemoryLayout {
    pub(crate) fn detect(sysroot: Option<&Path>, visible_kb: u64) -> Self {
        // DT is fixed at boot. Never share the live cache with a fixture.
        static LIVE: OnceLock<MemoryLayout> = OnceLock::new();
        let read = || {
            ["/sys/firmware/devicetree/base", "/proc/device-tree"]
                .iter()
                .find_map(|dir| read_tree(&resolve_in_sysroot(sysroot, dir)))
                .unwrap_or_default()
        };
        let mut layout = if sysroot.is_none() {
            *LIVE.get_or_init(read)
        } else {
            read()
        };
        if let Some(physical) = layout.physical_kb {
            if physical < visible_kb {
                return Self::default();
            }
            layout.hw_reserved_kb = layout
                .hw_reserved_kb
                .filter(|&kb| kb <= physical - visible_kb);
        }
        layout
    }

    pub(crate) fn write_json(self, w: &mut JsonWriter) {
        for (key, value) in [
            ("physical_kb", self.physical_kb),
            ("hw_reserved_kb", self.hw_reserved_kb),
        ] {
            match value {
                Some(kb) => w.kv_u64(key, kb),
                None => w.kv_null(key),
            }
        }
    }
}

fn number(bytes: &[u8]) -> Option<u64> {
    match bytes.len() {
        4 => Some(u32::from_be_bytes(bytes.try_into().ok()?) as u64),
        8 => Some(u64::from_be_bytes(bytes.try_into().ok()?)),
        _ => None,
    }
}

fn cell_bytes(dir: &Path, key: &str, fallback: usize) -> Option<usize> {
    match fs::read(dir.join(key)) {
        Ok(raw) => match number(&raw)? {
            1 => Some(4),
            2 => Some(8),
            _ => None,
        },
        Err(e) if e.kind() == ErrorKind::NotFound => Some(fallback),
        _ => None,
    }
}

fn read_tree(dt: &Path) -> Option<MemoryLayout> {
    // ZX27913x uses two 32-bit cells for addresses and sizes.
    let addr = cell_bytes(dt, "#address-cells", 8)?;
    let size = cell_bytes(dt, "#size-cells", 8)?;
    let physical = total_kb(dt, addr, size, false)?;
    let reserved = dt.join("reserved-memory");
    let hw_reserved_kb = cell_bytes(&reserved, "#address-cells", addr)
        .zip(cell_bytes(&reserved, "#size-cells", size))
        .and_then(|(a, s)| total_kb(&reserved, a, s, true));
    Some(MemoryLayout {
        physical_kb: Some(physical),
        hw_reserved_kb,
    })
}

fn total_kb(dir: &Path, addr: usize, size: usize, reserved: bool) -> Option<u64> {
    let mut total = 0u64;
    for entry in fs::read_dir(dir).ok()? {
        let entry = entry.ok()?;
        if !entry.file_type().ok()?.is_dir() {
            continue;
        }
        let node = entry.path();
        let name = entry.file_name();
        if !reserved && name != "memory" && !name.to_string_lossy().starts_with("memory@") {
            continue;
        }
        if reserved && (node.join("reusable").exists() || node.join("linux,cma-default").exists()) {
            continue;
        }
        match fs::read_to_string(node.join("status")) {
            Ok(s) if !matches!(s.trim_end_matches('\0').trim(), "okay" | "ok") => continue,
            Err(e) if e.kind() != ErrorKind::NotFound => return None,
            _ => {}
        }
        // Fixed allocations use address/length tuples; dynamic pools use size
        // alone. A reg property always wins, even if both are present.
        match fs::read(node.join("reg")) {
            Ok(reg) if !reg.is_empty() && reg.len() % (addr + size) == 0 => {
                for region in reg.chunks_exact(addr + size) {
                    total = total.checked_add(number(&region[addr..])?)?;
                }
            }
            Err(e) if reserved && e.kind() == ErrorKind::NotFound => {
                let raw = fs::read(node.join("size")).ok()?;
                if raw.len() != size {
                    return None;
                }
                total = total.checked_add(number(&raw)?)?;
            }
            _ => return None,
        }
    }
    (total >= 1024).then_some(total / 1024)
}
