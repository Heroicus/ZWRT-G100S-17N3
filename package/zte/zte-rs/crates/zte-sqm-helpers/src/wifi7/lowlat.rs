// SPDX-License-Identifier: GPL-2.0-only
//! Low-latency (`dtim_period`/`uapsd`) migration journal and crash recovery.

use std::fs;
use std::io::Write;
use std::os::unix::fs::MetadataExt;
use std::path::Path;

use super::atomic_io::{
    has_staged_uci, install_file_atomic, matches_snapshot, run_cmd_status_timeout, sync_directory,
};
use super::probe::{current_existing_aps, hostapd_lowlat_matches, iw_dev_info_ok, lowlat_settings};
use super::state::{
    FileId, PreservedCheck, Wifi7Context, BACKUP_DIR, BACKUP_FILES, CFG_PATH, MIGRATION_SWAP,
    MIGRATION_UNDO, WIFI_TIMEOUT_MS,
};
use crate::common::{create_temp_file, fs_sync, resolve_path, sha256_bytes};
use crate::uci_compat::UciDoc;
use crate::wifi7::parsers::{IFNAME, SECTION};

impl Wifi7Context {
    /// Upgrade only an existing, verified in-place AP under the normal Wi-Fi lock.
    pub fn migrate_lowlat(&mut self) -> Result<(), &'static str> {
        const INVALID: &str = "托管热点或恢复快照不匹配，未更改配置";
        const BUSY: &str = "存在待提交的配置或无线操作，请稍后重试";
        let cfg = resolve_path(CFG_PATH);
        if self.state.pending
            || has_staged_uci()
            || !matches_snapshot(&cfg, self.plan.snapshot_id, &self.plan.snapshot_bytes)
        {
            return Err(BUSY);
        }
        // prepare() checks owner, type, ifname, mode and MLO. Reject ambiguous identities.
        let mut matches = self.plan.snapshot_doc.sections.iter().enumerate().filter(|(_, s)| {
            s.name.as_deref() == Some(SECTION) || s.get_option("ifname") == Some(IFNAME)
        });
        let (idx, sec) = matches.next().ok_or(INVALID)?;
        if !self.state.supported
            || !self.state.managed
            || self.state.legacy
            || matches.next().is_some()
            || !self.valid_backup(sec)
        {
            return Err(INVALID);
        }
        // Radio sections are outside the managed AP digest. Check that the
        // two referenced radios still identify one 2.4 GHz and one 5 GHz link.
        let devices = sec.get_str_joined("device").ok_or(INVALID)?;
        let bands = devices.split_ascii_whitespace().map(|id| {
            self.plan.snapshot_doc.section_by_id(id)
                .filter(|radio| radio.stype == "wifi-device")
                .and_then(|radio| radio.get_option("band"))
        }).collect::<Vec<_>>();
        if !matches!(bands.as_slice(), [Some("2g"), Some("5g")] | [Some("5g"), Some("2g")]) {
            return Err(INVALID);
        }
        let mut additions = String::new();
        if sec.get_entry("dtim_period").is_none() {
            additions.push_str("\toption dtim_period '2'\n");
        }
        let has_uapsd_long = sec.get_entry("uapsd_advertisement_enabled").is_some();
        let need_uapsd_upgrade = !has_uapsd_long && sec.get_option("uapsd") == Some("0");
        if sec.get_entry("uapsd").is_none() && !has_uapsd_long {
            additions.push_str("\toption uapsd '1'\n");
        }
        // Before netifd starts there is no interface to verify. A partially live
        // MLD is not that case: do not claim success or restart a link in CAC.
        if !self.state.active
            && (iw_dev_info_ok(IFNAME) || resolve_path(&format!("/sys/class/net/{IFNAME}")).exists())
        {
            return Err("双频热点尚未就绪，请稍后重试");
        }
        if additions.is_empty() && !need_uapsd_upgrade {
            let settings = lowlat_settings(sec).ok_or(INVALID)?;
            if self.state.active && !hostapd_lowlat_matches(settings) {
                return Err("热点运行参数与配置不一致，请稍后重试");
            }
            return Ok(());
        }

        // Update only the managed AP section [sec_start..sec_end], retaining comments and unrelated bytes.
        let original = self.plan.snapshot_bytes.clone();
        let mut text = String::from_utf8(original.clone()).map_err(|_| INVALID)?;
        let mut headers = 0;
        let mut sec_start = 0;
        let mut end = 0;
        let mut found_start = false;
        for line in text.split_inclusive('\n') {
            if line.split_ascii_whitespace().next() == Some("config") {
                if headers == idx {
                    sec_start = end;
                    found_start = true;
                } else if headers == idx + 1 {
                    break;
                }
                headers += 1;
            }
            end += line.len();
        }
        if !found_start {
            return Err(INVALID);
        }
        if need_uapsd_upgrade {
            let mut updated_section = String::with_capacity(end - sec_start);
            let mut replaced = false;
            for line in text[sec_start..end].split_inclusive('\n') {
                if !replaced {
                    let mut parts = line.split_ascii_whitespace();
                    if let (Some("option"), Some(key_tok)) = (parts.next(), parts.next()) {
                        if matches!(key_tok, "uapsd" | "'uapsd'" | "\"uapsd\"") {
                            if let Some(key_pos) = line.find(key_tok) {
                                let (prefix, rest) = line.split_at(key_pos + key_tok.len());
                                if let Some(val_off) = rest.find('0') {
                                    let (gap, tail) = rest.split_at(val_off);
                                    let q = gap.trim_start_matches([' ', '\t']);
                                    let valid_quote = q.is_empty()
                                        || (q == "'" && tail.starts_with("0'"))
                                        || (q == "\"" && tail.starts_with("0\""));
                                    if gap.starts_with([' ', '\t']) && valid_quote {
                                        updated_section.push_str(prefix);
                                        updated_section.push_str(gap);
                                        updated_section.push('1');
                                        updated_section.push_str(&tail[1..]);
                                        replaced = true;
                                        continue;
                                    }
                                }
                            }
                        }
                    }
                }
                updated_section.push_str(line);
            }
            if !replaced {
                return Err(INVALID);
            }
            let delta = updated_section.len() as isize - (end - sec_start) as isize;
            text.replace_range(sec_start..end, &updated_section);
            end = (end as isize + delta) as usize;
        }
        if !additions.is_empty() {
            if !text[..end].ends_with('\n') {
                additions.insert(0, '\n');
            }
            text.insert_str(end, &additions);
        }
        let doc = UciDoc::parse_strict(&text).map_err(|_| INVALID)?;
        let migrated = doc.section_by_name(SECTION).ok_or(INVALID)?;
        let settings = lowlat_settings(migrated).ok_or(INVALID)?;

        let backup = resolve_path(BACKUP_DIR);
        let owner = backup.join("owner");
        let manifest = backup.join("manifest");
        let old_owner = fs::read(&owner).map_err(|_| INVALID)?;
        let old_manifest = fs::read(&manifest).map_err(|_| INVALID)?;
        let digest = format!("{}\n", Self::owner_digest(migrated));
        let include_merged = Self::manifest_has_merged_creds(&old_manifest);
        let updated = Self::backup_manifest(&backup, digest.as_bytes(), include_merged)
            .map_err(|_| INVALID)?;
        let files: [(&Path, &[u8], &[u8]); 3] = [
            (&cfg, &original, text.as_bytes()),
            (&owner, &old_owner, digest.as_bytes()),
            (&manifest, &old_manifest, updated.as_bytes()),
        ];

        if !self.valid_backup(sec) || !save_migration(&backup, &files) {
            return Err("无法保存无线迁移记录，未更改配置");
        }
        let mut installed = self.plan.snapshot_id;
        let committed = files.iter().all(|&(path, old, new)| {
            if has_staged_uci() {
                return false;
            }
            let wireless = path == cfg.as_path();
            let Some(id) = install_file_atomic(path, new, old, wireless.then_some(installed)) else {
                return false;
            };
            if wireless {
                installed = id;
            }
            true
        }) && fs_sync()
            && self.valid_backup(migrated)
            && matches_snapshot(&cfg, installed, text.as_bytes())
            && !has_staged_uci();

        // uci-defaults runs before netifd. Never start radios at boot.
        let reload = committed && self.state.active;
        let other_aps = if reload { current_existing_aps() } else { Vec::new() };
        let ok = committed
            && (!reload
                || (run_cmd_status_timeout("wifi", &["reload"], WIFI_TIMEOUT_MS) == 0
                    && self.check_running(1, text.as_bytes(), PreservedCheck::Exact(&other_aps), Some(settings))
                    && self.valid_backup(migrated)
                    && matches_snapshot(&cfg, installed, text.as_bytes())
                    && !has_staged_uci()));
        if !ok {
            if !recover_migration(reload.then_some(other_aps.as_slice()), Some(installed)) {
                return Err("无线配置或运行参数尚未恢复，已保留迁移记录");
            }
            if fs::read(&cfg).ok().as_deref() != Some(original.as_slice()) {
                return Err("无线配置被并发修改，已保留新配置和匹配的恢复快照");
            }
            return Err("无线配置迁移失败，已恢复原配置");
        }
        if !finish_migration(&backup) {
            return Err("无法确认无线迁移已完成，请稍后重试");
        }
        self.plan.snapshot_doc = doc;
        self.plan.snapshot_bytes = text.into_bytes();
        self.plan.snapshot_id = installed;
        Ok(())
    }
}

// The six text fields are the old/new pairs for wireless, owner and manifest.
// Publish one checksummed, private undo record before changing any of them.
pub(super) fn save_migration(backup: &Path, files: &[(&Path, &[u8], &[u8]); 3]) -> bool {
    let journal = backup.join(MIGRATION_UNDO);
    let fields: Vec<_> = files.iter().flat_map(|&(_, old, new)| [old, new]).collect();
    if fields.iter().any(|v| v.contains(&0)) || fs::symlink_metadata(&journal).is_ok() {
        return false;
    }
    let data = fields.join(&0);
    let Some(dir) = backup.parent() else { return false };
    let Ok((tmp, mut f)) = create_temp_file(dir, ".zte-mlo-undo.", 0o600) else {
        return false;
    };
    let ok = f.write_all(&sha256_bytes(&data)).is_ok()
        && f.write_all(&data).is_ok()
        && f.sync_all().is_ok()
        && fs::rename(&tmp, &journal).is_ok()
        && sync_directory(backup);
    if !ok {
        let _ = fs::remove_file(tmp);
    }
    ok
}

fn finish_migration(backup: &Path) -> bool {
    fs::remove_file(backup.join(MIGRATION_UNDO)).is_ok() && sync_directory(backup)
}

pub(super) fn recover_migration(reload: Option<&[(String, u8)]>, installed: Option<FileId>) -> bool {
    let backup = resolve_path(BACKUP_DIR);
    let journal = backup.join(MIGRATION_UNDO);
    match fs::symlink_metadata(&backup) {
        Ok(meta) if meta.is_dir() => {}
        Ok(_) => return false,
        Err(e) => return e.kind() == std::io::ErrorKind::NotFound,
    }
    match fs::symlink_metadata(&journal) {
        Ok(meta) if meta.is_file() => {}
        Ok(_) => return false,
        Err(e) => return e.kind() == std::io::ErrorKind::NotFound,
    }
    let Ok(data) = fs::read(&journal) else { return false };
    if data.len() < 32 || data[..32] != sha256_bytes(&data[32..]) {
        return false;
    }
    let fields = data[32..].split(|&b| b == 0).collect::<Vec<_>>();
    let Ok([old, new, owner0, owner1, manifest0, manifest1]): Result<[&[u8]; 6], _> =
        fields.try_into()
    else {
        return false;
    };

    let cfg = resolve_path(CFG_PATH);
    let Ok(cfg_meta) = fs::symlink_metadata(&cfg) else { return false };
    if !cfg_meta.is_file()
        || !BACKUP_FILES.iter().all(|name| {
            fs::symlink_metadata(backup.join(name)).is_ok_and(|m| m.is_file() && m.len() > 0)
        })
    {
        return false;
    }
    // Validate the *entire* replacement set before the first rollback rename.
    // An interrupted rollback can itself leave any mix of old and new files.
    let owner = backup.join("owner");
    let manifest = backup.join("manifest");
    let (Ok(live), Ok(own), Ok(meta)) = (fs::read(&cfg), fs::read(&owner), fs::read(&manifest))
    else {
        return false;
    };
    if (own != owner0 && own != owner1) || (meta != manifest0 && meta != manifest1) {
        return false;
    }
    // Never overwrite a concurrent edit. Only repair metadata for a
    // managed AP whose digest is one of the two journalled identities.
    let live_id = (cfg_meta.dev(), cfg_meta.ino());
    let edited = live != old && (live != new || installed.is_some_and(|id| id != live_id));
    let wanted = if edited { live.as_slice() } else { old };
    let Ok(text) = std::str::from_utf8(wanted) else { return false };
    let Ok(doc) = UciDoc::parse_strict(text) else { return false };
    let Some(sec) = doc.section_by_name(SECTION) else { return false };
    let actual = Wifi7Context::owner_digest(sec);
    let (digest, record) = if actual == String::from_utf8_lossy(owner0).trim() {
        (owner0, manifest0)
    } else if edited && actual == String::from_utf8_lossy(owner1).trim() {
        (owner1, manifest1)
    } else {
        return false;
    };
    let include_merged = Wifi7Context::manifest_has_merged_creds(record);
    if !Wifi7Context::backup_manifest(&backup, digest, include_merged)
        .is_ok_and(|m| m.as_bytes() == record)
    {
        return false;
    }
    let restore: [(&Path, &[u8], &[u8]); 3] = [
        (&cfg, &live, wanted),
        (&owner, &own, digest),
        (&manifest, &meta, record),
    ];
    // An interrupted exchange may hold a displaced external edit. Never
    // discard it or remove the journal unless it is one of our two versions.
    let swap = backup.join(MIGRATION_SWAP);
    match fs::symlink_metadata(&swap) {
        Ok(m) if m.is_file() && fs::read(&swap).is_ok_and(|v| v == old || v == new)
            && fs::remove_file(&swap).is_ok() => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        _ => return false,
    }
    let matches = || restore.iter().all(|&(path, _, target)| {
        fs::read(path).ok().as_deref() == Some(target)
    });
    if !restore.iter().all(|&(path, current, target)| {
        let id = (path == cfg.as_path()).then_some(live_id);
        current == target || install_file_atomic(path, target, current, id).is_some()
    }) || !fs_sync() || !matches() {
        return false;
    }
    if let Some(other_aps) = reload {
        let Some(settings) = lowlat_settings(sec) else { return false };
        // Do not apply another writer's changes. In that case only attest
        // the already running AP, retaining the journal on a mismatch.
        if has_staged_uci()
            || (!edited && run_cmd_status_timeout("wifi", &["reload"], WIFI_TIMEOUT_MS) != 0)
            || !Wifi7Context::new().check_running(
                1,
                wanted,
                PreservedCheck::Exact(other_aps),
                Some(settings),
            )
            || !matches()
            || has_staged_uci()
        {
            return false;
        }
    }
    finish_migration(&backup)
}
