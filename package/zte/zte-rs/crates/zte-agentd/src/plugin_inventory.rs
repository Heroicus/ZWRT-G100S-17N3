// SPDX-License-Identifier: GPL-2.0-only
//! The original catalog's installed-only read slice. It starts no process,
//! consults no package feed, installs nothing, and has no browser route.
use std::{
    collections::BTreeMap,
    ffi::{c_char, c_int, CStr},
    fs::{File, Metadata, OpenOptions},
    io::{BufRead, BufReader, Read},
    os::{
        fd::{AsRawFd, FromRawFd},
        unix::fs::{MetadataExt, OpenOptionsExt},
    },
    path::Path,
};

use zte_sys::{json::JsonWriter, libc_ffi};

const MAX_DATABASE: u64 = 4 * 1024 * 1024;
const MAX_LINE: u64 = 16 * 1024;
const MAX_ROWS: usize = 2_048;
const PAGE_SIZE: usize = 32;

// Match the original native openat gate. Linux ARM/ARM64 override asm-generic
// directory flag positions. Keep unsupported OS builds out at the module boundary.
const DIRECTORY_FLAGS: (c_int, c_int) = if cfg!(target_os = "macos") {
    (0x0010_0000, 0x0000_0100)
} else if cfg!(any(target_arch = "arm", target_arch = "aarch64")) {
    (1 << 14, 1 << 15)
} else {
    (1 << 16, 1 << 17)
};

extern "C" {
    fn openat(directory: c_int, path: *const c_char, flags: c_int, ...) -> c_int;
}

struct Row {
    version: String,
    arch: String,
}

type Rows = BTreeMap<String, Row>;

/// Immutable installed-inventory observation. Failure means unknown, never
/// that a device has no packages. This result confers no ability to write.
pub struct PluginInventory(Option<Rows>);

fn field(raw: &str, key: &str) -> Option<String> {
    let first = raw.as_bytes().first()?;
    let (limit, extra): (usize, &[u8]) = match key {
        "P" => (96, b"_.+-"),
        "V" if first.is_ascii_digit() => (96, b"_.+~-"),
        "A" => (48, b"_-"),
        _ => return None,
    };
    (raw.len() <= limit
        && first.is_ascii_alphanumeric()
        && raw
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || extra.contains(&c)))
    .then(|| raw.to_owned())
}

fn installed(reader: impl Read) -> Option<Rows> {
    // Stream the APK database, not its ownership records or hook content.
    let mut source = BufReader::new(reader.take(MAX_DATABASE + 1));
    let mut rows = Rows::new();
    let mut line = String::new();
    let (mut name, mut version, mut arch) = (None, None, None);
    let mut consumed = 0;
    let mut in_record = false;
    loop {
        line.clear();
        let n = source
            .by_ref()
            .take(MAX_LINE + 1)
            .read_line(&mut line)
            .ok()? as u64;
        if n == 0 {
            return (!in_record && !rows.is_empty()).then_some(rows);
        }
        consumed += n;
        if n > MAX_LINE || consumed > MAX_DATABASE || line.contains(['\r', '\0']) {
            return None;
        }
        let text = line.strip_suffix('\n')?;
        if text.is_empty() {
            if !in_record || rows.len() >= MAX_ROWS {
                return None;
            }
            let row = Row {
                version: version.take()?,
                // APK 3 omits the architecture field when it is not recorded.
                arch: arch.take().unwrap_or_else(|| "unknown".to_owned()),
            };
            if rows.insert(name.take()?, row).is_some() {
                return None;
            }
            in_record = false;
            continue;
        }
        in_record = true;
        let (key, value) = text.split_once(':')?;
        let slot = match key {
            "P" => &mut name,
            "V" => &mut version,
            "A" => &mut arch,
            _ if key.len() == 1 && key.as_bytes()[0].is_ascii_alphabetic() => continue,
            _ => return None,
        };
        if slot.replace(field(value, key)?).is_some() {
            return None;
        }
    }
}

fn trusted(meta: &Metadata, owner: u32) -> bool {
    meta.uid() == owner && meta.mode() & 0o022 == 0
}

fn child(parent: &File, name: &CStr, directory: bool) -> Option<File> {
    let (o_directory, o_nofollow) = DIRECTORY_FLAGS;
    let flags = libc_ffi::O_RDONLY
        | libc_ffi::O_CLOEXEC
        | libc_ffi::O_NONBLOCK
        | o_nofollow
        | if directory { o_directory } else { 0 };
    // SAFETY: the directory is borrowed for the whole call, the name is
    // a static C string, and this call does not use creation or write flags.
    let fd = unsafe { openat(parent.as_raw_fd(), name.as_ptr(), flags) };
    if fd < 0 {
        return None;
    }
    // SAFETY: a successful openat returned a fresh fd owned by this call.
    Some(unsafe { File::from_raw_fd(fd) })
}

fn database(root: &Path, owner: u32) -> Option<File> {
    let (o_directory, o_nofollow) = DIRECTORY_FLAGS;
    let mut dir = OpenOptions::new()
        .read(true)
        .custom_flags(o_directory | o_nofollow | libc_ffi::O_NONBLOCK)
        .open(root)
        .ok()?;
    if !trusted(&dir.metadata().ok()?, owner) {
        return None;
    }
    for component in [c"lib", c"apk", c"db"] {
        dir = child(&dir, component, true)?;
        if !trusted(&dir.metadata().ok()?, owner) {
            return None;
        }
    }
    let file = child(&dir, c"installed", false)?;
    let meta = file.metadata().ok()?;
    (trusted(&meta, owner)
        && meta.is_file()
        && meta.nlink() == 1
        && (1..=MAX_DATABASE).contains(&meta.len()))
    .then_some(file)
}

fn load(root: &Path, owner: u32) -> Option<Rows> {
    let identity = |m: Metadata| {
        (
            m.dev(),
            m.ino(),
            m.len(),
            m.mtime(),
            m.mtime_nsec(),
            m.ctime(),
            m.ctime_nsec(),
        )
    };
    let file = database(root, owner)?;
    let before = identity(file.metadata().ok()?);
    let rows = installed(&file)?;
    let after = identity(database(root, owner)?.metadata().ok()?);
    (before == after).then_some(rows)
}

fn kind(name: &str) -> &'static str {
    match name {
        "kernel" => "kernel",
        n if n.starts_with("kmod-") => "module",
        n if n.starts_with("luci-app-") || n.starts_with("ferro-app-") => "app",
        _ => "package",
    }
}

impl PluginInventory {
    /// Call after authorization on an existing worker, not the main event loop.
    /// The application must not choose a path or user id from request data.
    pub fn capture() -> Self {
        if !cfg!(target_os = "linux") {
            return Self(None);
        }
        Self(load(Path::new("/"), 0))
    }

    /// Ordered pages of a single captured inventory. No feed, version offered,
    /// architecture compatibility or usable application UI is inferred.
    pub fn page(&self, offset: usize) -> Option<String> {
        let total = self.0.as_ref().map_or(0, Rows::len);
        if offset != 0 && (offset >= total || offset % PAGE_SIZE != 0) {
            return None;
        }
        let mut json = JsonWriter::with_capacity(4096);
        json.begin_obj();
        json.kv_u64("schema", 1);
        json.kv_str("mode", "read_only");
        json.kv_str(
            "inventory",
            if self.0.is_some() {
                "present"
            } else {
                "unknown"
            },
        );
        json.kv_str("feed", "unknown");
        json.kv_u64("total", total as u64);
        json.kv_u64("offset", offset as u64);
        json.key_arr("items");
        if let Some(rows) = &self.0 {
            for (name, row) in rows.iter().skip(offset).take(PAGE_SIZE) {
                json.begin_obj();
                json.kv_str("name", name);
                json.kv_str("installed", &row.version);
                json.kv_null("available");
                json.kv_str("arch", &row.arch);
                json.kv_str("abi", "unknown");
                json.kv_str("kind", kind(name));
                json.end_obj();
            }
        }
        json.end_arr();
        json.end_obj();
        Some(json.into_string())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        fs,
        os::unix::fs::{symlink, DirBuilderExt, PermissionsExt},
        path::PathBuf,
        sync::atomic::{AtomicU64, Ordering},
    };

    struct Fixture(PathBuf);
    impl Fixture {
        fn new() -> Self {
            static NEXT: AtomicU64 = AtomicU64::new(0);
            let path = std::env::temp_dir().join(format!(
                "ferro-apk-inventory-{}-{}",
                std::process::id(),
                NEXT.fetch_add(1, Ordering::Relaxed)
            ));
            fs::DirBuilder::new().mode(0o700).create(&path).unwrap();
            Self(path)
        }
    }
    impl Drop for Fixture {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    const SAMPLE: &str = "P:luci-app-example\nV:1.0-r1\nA:noarch\nR:omitted-owner-data\n\n";

    #[test]
    fn one_immutable_page_retains_only_authorized_inventory_fields() {
        let inventories = [
            PluginInventory(installed(SAMPLE.as_bytes())),
            PluginInventory(None),
        ];
        assert_eq!(
            inventories[0].page(0).unwrap(),
            r#"{"schema":1,"mode":"read_only","inventory":"present","feed":"unknown","total":1,"offset":0,"items":[{"name":"luci-app-example","installed":"1.0-r1","available":null,"arch":"noarch","abi":"unknown","kind":"app"}]}"#
        );
        assert!(inventories[0].page(32).is_none());
        assert!(inventories[1]
            .page(0)
            .unwrap()
            .contains(r#""inventory":"unknown""#));
    }

    #[test]
    fn truncated_ambiguous_and_oversized_observations_are_not_empty_inventories() {
        for text in [
            "",
            "P:x\nV:1\nA:noarch\n",
            "P:x\nV:1\nV:2\nA:noarch\n\n",
            "P:x\nV:1\nA:noarch\n\nP:x\nV:2\nA:noarch\n\n",
            "P:x\nV:1\nA:noarch\nR:\0\n\n",
        ] {
            assert!(installed(text.as_bytes()).is_none());
        }
        let large = format!(
            "P:x\nV:1\nA:noarch\nR:{}\n\n",
            "x".repeat(MAX_LINE as usize)
        );
        assert!(installed(large.as_bytes()).is_none());
    }

    #[test]
    fn apk3_installed_metadata_keeps_only_public_inventory() {
        // apk-tools 3 writes installed-only records after each package header
        // (tags, replacement metadata, directory/file names, ACLs, hashes).
        let apk3 = concat!(
            "P:luci-app-example\nV:1.0-r1\nA:noarch\n",
            "g:test\nr:old-package\nq:1\ns:testing\nf:S\n",
            "F:usr/lib/example\nM:0:0:755\nR:owned-file\n",
            "a:0:0:644\nZ:Q1AAAAAAAAAAAAAAAAAAAAAAAAAAA=\n\n",
            "P:kernel\nV:7.3.8-r1\nA:aarch64_cortex-a53\n\n",
            "P:kmod-mt7996e\nV:7.3.8-r1\nA:aarch64_cortex-a53\n\n",
        );
        let view = PluginInventory(installed(apk3.as_bytes()));
        assert_eq!(
            view.page(0).unwrap(),
            concat!(
                r#"{"schema":1,"mode":"read_only","inventory":"present","feed":"unknown","total":3,"offset":0,"items":["#,
                r#"{"name":"kernel","installed":"7.3.8-r1","available":null,"arch":"aarch64_cortex-a53","abi":"unknown","kind":"kernel"},"#,
                r#"{"name":"kmod-mt7996e","installed":"7.3.8-r1","available":null,"arch":"aarch64_cortex-a53","abi":"unknown","kind":"module"},"#,
                r#"{"name":"luci-app-example","installed":"1.0-r1","available":null,"arch":"noarch","abi":"unknown","kind":"app"}]}"#,
            ),
        );
    }

    #[test]
    fn apk3_optional_arch_does_not_hide_a_mixed_inventory() {
        // apk_pkg_write_index_header in apk-tools 3 omits A when it is empty.
        let apk3 = concat!(
            "P:legacy-package\nV:1.0-r1\nT:legacy metadata\n\n",
            "P:current-package\nV:2.0-r1\nA:aarch64_cortex-a53\n\n",
        );
        let view = PluginInventory(installed(apk3.as_bytes()));
        assert_eq!(
            view.page(0).unwrap(),
            concat!(
                r#"{"schema":1,"mode":"read_only","inventory":"present","feed":"unknown","total":2,"offset":0,"items":["#,
                r#"{"name":"current-package","installed":"2.0-r1","available":null,"arch":"aarch64_cortex-a53","abi":"unknown","kind":"package"},"#,
                r#"{"name":"legacy-package","installed":"1.0-r1","available":null,"arch":"unknown","abi":"unknown","kind":"package"}]}"#,
            ),
        );
        for invalid in ["A:\n", "A:invalid arch\n", "A:noarch\nA:noarch\n"] {
            let apk3 = format!("P:p\nV:1\n{invalid}\n");
            assert!(installed(apk3.as_bytes()).is_none());
        }
    }

    #[test]
    fn pagination_uses_exact_native_name_order() {
        let s = (0..33)
            .rev()
            .map(|i| format!("P:p{i:02}\nV:1\nA:noarch\n\n"))
            .collect::<String>();
        let view = PluginInventory(installed(s.as_bytes()));
        let first = view.page(0).unwrap();
        assert!(first.find("p00").unwrap() < first.find("p31").unwrap());
        assert!(!first.contains("p32"));
        assert!(view.page(32).unwrap().contains("p32"));
        assert!(view.page(1).is_none());
        assert!(view.page(64).is_none());
    }

    #[test]
    fn disk_adapter_requires_same_owner_and_rejects_unsafe_metadata() {
        let fixture = Fixture::new();
        let d = fixture.0.join("lib/apk/db");
        fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(&d)
            .unwrap();
        let leaf = d.join("installed");
        let owner = fs::metadata(&fixture.0).unwrap().uid();
        assert!(load(&fixture.0, owner).is_none());
        fs::write(&leaf, SAMPLE).unwrap();
        fs::set_permissions(&leaf, fs::Permissions::from_mode(0o600)).unwrap();
        assert_eq!(load(&fixture.0, owner).unwrap().len(), 1);
        assert!(load(&fixture.0, owner.wrapping_add(1)).is_none());
        fs::set_permissions(&leaf, fs::Permissions::from_mode(0o620)).unwrap();
        assert!(load(&fixture.0, owner).is_none());
        fs::set_permissions(&leaf, fs::Permissions::from_mode(0o600)).unwrap();
        let alternate = d.join("alternate-fixture");
        fs::hard_link(&leaf, &alternate).unwrap();
        assert!(load(&fixture.0, owner).is_none());
        fs::remove_file(&leaf).unwrap();
        symlink(&alternate, &leaf).unwrap();
        assert!(load(&fixture.0, owner).is_none());
    }
}
