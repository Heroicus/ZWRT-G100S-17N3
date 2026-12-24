// SPDX-License-Identifier: GPL-2.0-only
//! Runtime `iw`/`hostapd_cli`/`ubus` probes, DFS/U-APSD checks, and backup snapshot verification.

use std::fs;
use std::io;
use std::path::Path;

use super::atomic_io::{poll_sleep_tick, run_cmd_status_timeout};
use super::state::{
    DfsState, ExpectedAp, MldPresence, PreservedCheck, Wifi7Context, BACKUP_DIR, BACKUP_FILES,
    CFG_PATH, CMD_TIMEOUT_MS, DFS_POLL_MAX_TICKS, MERGED_CREDS_FILE, OP_DFS_EXTEND_SECS,
    POLL_MAX_TICKS,
};
use crate::common::{resolve_path, run_cmd_timeout, sha256_hex};
use crate::uci_compat::{UciDoc, UciOrderedSection, UciValue};
use crate::wifi7::parsers::{
    check_hostapd_original_ap, format_sha256_manifest, normalize_uci_bool, parse_dtim_period,
    parse_existing_aps, parse_iw_mld_links, IFNAME,
};

impl Wifi7Context {
    pub fn refresh_runtime(&mut self) {
        self.state.links = 0;
        self.state.active = false;
        if !self.state.managed {
            return;
        }
        let links = run_cmd_timeout("iw", &["dev", IFNAME, "info"], CMD_TIMEOUT_MS)
            .map(|s| parse_iw_mld_links(&s))
            .unwrap_or(0);
        self.state.links = links;
        if links == 2
            && self.state.configured
            && hostapd_link_enabled(IFNAME, "0")
            && hostapd_link_enabled(IFNAME, "1")
        {
            self.state.active = true;
        }
    }

    pub(super) fn owner_digest(sec: &UciOrderedSection) -> String {
        let shown = UciDoc::show_section("snapshot", sec);
        sha256_hex(shown.as_bytes())
    }

    pub fn intact_snapshot() -> bool {
        let backup = resolve_path(BACKUP_DIR);
        let Ok(meta) = fs::symlink_metadata(&backup) else {
            return false;
        };
        if !meta.is_dir() || meta.file_type().is_symlink() {
            return false;
        }
        for name in BACKUP_FILES {
            let p = backup.join(name);
            let Ok(m) = fs::symlink_metadata(&p) else {
                return false;
            };
            if !m.is_file() || m.file_type().is_symlink() || m.len() == 0 {
                return false;
            }
        }
        let Ok(owner) = fs::read(backup.join("owner")) else {
            return false;
        };
        let Ok(manifest) = fs::read(backup.join("manifest")) else {
            return false;
        };
        let has_merged = Self::manifest_has_merged_creds(&manifest);
        let merged_path = backup.join(MERGED_CREDS_FILE);
        match fs::symlink_metadata(&merged_path) {
            Ok(m) if has_merged && m.is_file() && !m.file_type().is_symlink() && m.len() > 0 => {}
            Err(e) if !has_merged && e.kind() == io::ErrorKind::NotFound => {}
            _ => return false,
        }
        Self::backup_manifest(&backup, &owner, has_merged)
            .is_ok_and(|expected| manifest == expected.as_bytes())
    }

    pub(super) fn manifest_has_merged_creds(manifest: &[u8]) -> bool {
        manifest
            .split(|&b| b == b'\n')
            .any(|line| line.ends_with(b"  merged_creds"))
    }

    pub(super) fn backup_manifest(backup: &Path, owner: &[u8], include_merged: bool) -> std::io::Result<String> {
        let original = fs::read(backup.join("original"))?;
        let aps = fs::read(backup.join("aps"))?;
        let enabled = fs::read(backup.join("enabled"))?;
        if include_merged {
            let merged = fs::read(backup.join(MERGED_CREDS_FILE))?;
            Ok(format_sha256_manifest(&[
                ("original", &original),
                ("aps", &aps),
                ("enabled", &enabled),
                ("owner", owner),
                (MERGED_CREDS_FILE, &merged),
            ]))
        } else {
            Ok(format_sha256_manifest(&[
                ("original", &original),
                ("aps", &aps),
                ("enabled", &enabled),
                ("owner", owner),
            ]))
        }
    }

    pub(super) fn owner_matches(sec: &UciOrderedSection) -> bool {
        let backup = resolve_path(BACKUP_DIR);
        let Ok(stored_owner) = fs::read_to_string(backup.join("owner")) else {
            return false;
        };
        Self::owner_digest(sec) == stored_owner.trim()
    }

    // Only automatic migration requires the AP itself to be unedited.
    pub(super) fn valid_backup(&self, sec: &UciOrderedSection) -> bool {
        Self::intact_snapshot() && Self::owner_matches(sec)
    }

    /// Verify both restored primary APs (and any preserved APs) are live and `state=ENABLED`
    /// on the right band/BSSID/SSID with 1-to-1 matching.
    pub fn original_aps_ready(&self, after_aps: &[(String, u8)]) -> bool {
        // Keep release verification marker live against LTO + strip.
        let _ = std::hint::black_box(b"zte-wifi7-v2 original_aps_ready");
        let (Some(e2), Some(e5)) = (&self.expect_2, &self.expect_5) else {
            return false;
        };
        let preserved = if self.use_rollback_preserved {
            &self.rollback_preserved_aps
        } else {
            &self.preserved_aps
        };
        let mut expected = Vec::with_capacity(2 + preserved.len());
        if self.expect_2_live {
            expected.push(e2.clone());
        }
        if self.expect_5_live {
            expected.push(e5.clone());
        }
        expected.extend(preserved.iter().cloned());
        match_expected_aps_ready(after_aps, &expected)
    }

    pub(super) fn check_running(
        &mut self,
        target: u8,
        expected_cfg: &[u8],
        other_aps: PreservedCheck<'_>,
        lowlat: Option<(u16, bool)>,
    ) -> bool {
        let cfg = resolve_path(CFG_PATH);
        let mld_net = resolve_path(&format!("/sys/class/net/{IFNAME}"));
        let mut max_ticks = POLL_MAX_TICKS;
        let mut tick = 0usize;
        while tick < max_ticks {
            if fs::read(&cfg).ok().as_deref() != Some(expected_cfg) {
                return false;
            }
            let after = current_existing_aps();
            if target == 1 {
                self.state.managed = true;
                self.state.configured = true;
                self.refresh_runtime();
                let preserved_ok = if self.state.legacy {
                    true
                } else {
                    match other_aps {
                        PreservedCheck::Exact(list) => after.as_slice() == list,
                        PreservedCheck::Expected(list) if list.is_empty() => after.is_empty(),
                        PreservedCheck::Expected(list) => {
                            after.len() == list.len() && match_expected_aps_ready(&after, list)
                        }
                    }
                };
                if self.state.active
                    && preserved_ok
                    && lowlat.map_or(true, hostapd_lowlat_matches)
                {
                    return true;
                }
                // Extend wait gracefully (up to DFS_POLL_MAX_TICKS) while explicit DFS CAC runs.
                if hostapd_dfs_state(IFNAME) == DfsState::Active && max_ticks < DFS_POLL_MAX_TICKS {
                    max_ticks = DFS_POLL_MAX_TICKS;
                    self.extend_op_deadline(OP_DFS_EXTEND_SECS);
                }
            } else if probe_mld_presence(IFNAME) == MldPresence::Absent && !mld_net.exists() {
                if let Some(after_checked) = current_existing_aps_checked() {
                    let has_2g = after_checked.iter().any(|(_, b)| *b == 2);
                    let has_5g = after_checked.iter().any(|(_, b)| *b == 5);
                    if self.state.legacy {
                        if has_2g && has_5g && self.original_aps_ready(&after_checked) {
                            return true;
                        }
                    } else if self.original_aps_ready(&after_checked) {
                        return true;
                    }
                    if hostapd_any_ap_dfs_cac(&after_checked) && max_ticks < DFS_POLL_MAX_TICKS {
                        max_ticks = DFS_POLL_MAX_TICKS;
                        self.extend_op_deadline(OP_DFS_EXTEND_SECS);
                    }
                }
            }
            tick += 1;
            poll_sleep_tick();
        }
        false
    }
}

fn is_dfs_cac_status(status: &str) -> bool {
    status.lines().any(|l| {
        matches!(
            l,
            "state=DFS" | "state=COUNTRY_UPDATE" | "state=HT_SCAN" | "cac_time_left_seconds=1"
        ) || (l.starts_with("cac_time_left_seconds=") && l != "cac_time_left_seconds=0")
    })
}

pub(super) fn hostapd_dfs_state(ifname: &str) -> DfsState {
    let mut got_any_status = false;
    for link_id in ["0", "1"] {
        if let Some(status) = run_cmd_timeout(
            "hostapd_cli",
            &["-i", ifname, "-l", link_id, "status"],
            CMD_TIMEOUT_MS,
        ) {
            got_any_status = true;
            if is_dfs_cac_status(&status) {
                return DfsState::Active;
            }
        }
    }
    if got_any_status {
        DfsState::Clear
    } else {
        DfsState::Unknown
    }
}

pub(super) fn hostapd_any_dfs_cac(ifname: &str) -> bool {
    hostapd_dfs_state(ifname) != DfsState::Clear
}

pub(super) fn lowlat_settings(sec: &UciOrderedSection) -> Option<(u16, bool)> {
    // The original managed AP can omit either option. Use the same defaults
    // as wifi-scripts' wireless.wifi-iface schema, not the migration values.
    let dtim = match sec.get_entry("dtim_period") {
        None => 2,
        Some(_) => parse_dtim_period(sec.get_option("dtim_period")?)?,
    };
    let uapsd = match extract_ap_uapsd(sec).ok()? {
        Some((_, _, value)) => value,
        None if sec.get_entry("uapsd").is_none()
            && sec.get_entry("uapsd_advertisement_enabled").is_none() => true,
        None => return None,
    };
    Some((dtim, uapsd))
}

pub(super) fn hostapd_lowlat_matches((dtim, uapsd): (u16, bool)) -> bool {
    // Query each running BSS, not netifd's input files or an old ENABLED AP.
    ["", ".link1"].iter().enumerate().all(|(id, suffix)| {
        let object = format!("hostapd.{IFNAME}{suffix}");
        let Some(status) = run_cmd_timeout("ubus", &["call", &object, "get_status"], CMD_TIMEOUT_MS)
        else {
            return false;
        };
        let values = run_cmd_timeout(
            "jsonfilter",
            &[
                "-s",
                &status,
                "-e",
                "@.ifname",
                "-e",
                "@.mld_link_id",
                "-e",
                "@.status",
                "-e",
                "@.dtim_period",
                "-e",
                "@.uapsd_advertisement_enabled",
            ],
            CMD_TIMEOUT_MS,
        );
        let expected = format!("{IFNAME}\n{id}\nENABLED\n{dtim}\n{}", u8::from(uapsd));
        values.is_some_and(|s| s.trim_end() == expected)
    })
}

pub(super) fn extract_ap_uapsd(
    sec: &UciOrderedSection,
) -> Result<Option<(String, String, bool)>, &'static str> {
    let u_short = sec.get_str_joined("uapsd").unwrap_or_default();
    let u_long = sec
        .get_str_joined("uapsd_advertisement_enabled")
        .unwrap_or_default();

    let parsed_short = if u_short.is_empty() {
        None
    } else {
        let Some(b) = normalize_uci_bool(&u_short) else {
            return Err("存在不支持的热点选项值");
        };
        Some((u_short, b))
    };

    let parsed_long = if u_long.is_empty() {
        None
    } else {
        let Some(b) = normalize_uci_bool(&u_long) else {
            return Err("存在不支持的热点选项值");
        };
        Some((u_long, b))
    };

    match (parsed_short, parsed_long) {
        (None, None) => Ok(None),
        (Some((v, b)), None) => Ok(Some(("uapsd".to_string(), v, b))),
        (None, Some((v, b))) => Ok(Some(("uapsd_advertisement_enabled".to_string(), v, b))),
        (Some((_, bs)), Some((vl, bl))) => {
            if bs != bl {
                Err("同一热点的 U-APSD 选项存在冲突，无法无损合并")
            } else {
                Ok(Some(("uapsd_advertisement_enabled".to_string(), vl, bl)))
            }
        }
    }
}

pub(super) fn is_single_line_option(sec: &UciOrderedSection, key: &str) -> bool {
    match sec.get_entry(key) {
        Some(UciValue::Option(s)) => !s.contains('\n'),
        _ => false,
    }
}

pub(super) fn ubus_has_mld_set() -> bool {
    run_cmd_timeout("ubus", &["-v", "list", "hostapd"], CMD_TIMEOUT_MS)
        .map(|s| s.contains("\"mld_set\""))
        .unwrap_or(false)
}

pub(super) fn expected_ap_from_section(doc: &UciDoc, sec: &UciOrderedSection) -> Option<ExpectedAp> {
    let band = match doc.section_by_id(sec.get_option("device")?)?.get_option("band")? { "2g" => 2, "5g" => 5, _ => return None };
    let addr_raw = sec.get_option("macaddr").unwrap_or("");
    let addr_lower = if matches!(addr_raw, "" | "random" | "auto") { String::new() } else { addr_raw.to_ascii_lowercase() };
    Some(ExpectedAp { band, ssid: sec.get_option("ssid")?.to_string(), addr_lower })
}

pub(super) fn expected_pre_enable_aps(doc: &UciDoc, low_ap_idx: Option<usize>, source_ap_idx: Option<usize>, preserved_indices: &[usize]) -> Option<Vec<ExpectedAp>> {
    let mut out = vec![expected_ap_from_section(doc, doc.sections.get(low_ap_idx?)?)?, expected_ap_from_section(doc, doc.sections.get(source_ap_idx?)?)?];
    out.extend(preserved_indices.iter().filter_map(|&i| doc.sections.get(i).and_then(|s| expected_ap_from_section(doc, s))));
    Some(out)
}

pub(super) fn match_expected_aps_ready(after_aps: &[(String, u8)], expected: &[ExpectedAp]) -> bool {
    if after_aps.len() < expected.len() { return false; }
    let statuses: Vec<Option<String>> = after_aps.iter().map(|(dev, _)| run_cmd_timeout("hostapd_cli", &["-i", dev, "status"], CMD_TIMEOUT_MS)).collect();
    let mut used = vec![false; after_aps.len()];
    let mut order: Vec<usize> = (0..expected.len()).collect();
    order.sort_by_key(|&i| usize::from(expected[i].addr_lower.is_empty()));
    for exp_idx in order {
        let exp = &expected[exp_idx];
        let Some(ap_idx) = after_aps.iter().enumerate().find_map(|(i, (dev, band))| {
            (!used[i] && *band == exp.band && statuses[i].as_deref().is_some_and(|st| check_hostapd_original_ap(st, dev, *band, &exp.ssid, &exp.addr_lower))).then_some(i)
        }) else { return false };
        used[ap_idx] = true;
    }
    true
}

pub(super) fn probe_mld_presence(ifname: &str) -> MldPresence {
    if resolve_path(&format!("/sys/class/net/{ifname}")).exists() {
        return MldPresence::Present;
    }
    match run_cmd_status_timeout("iw", &["dev", ifname, "info"], CMD_TIMEOUT_MS) {
        0 => MldPresence::Present,
        124 | 127 => MldPresence::Unknown,
        _ => MldPresence::Absent,
    }
}

pub(super) fn iw_dev_info_ok(ifname: &str) -> bool {
    probe_mld_presence(ifname) == MldPresence::Present
}

pub(super) fn hostapd_any_ap_dfs_cac(aps: &[(String, u8)]) -> bool {
    aps.iter().any(|(dev, band)| {
        *band == 5
            && run_cmd_timeout("hostapd_cli", &["-i", dev, "status"], CMD_TIMEOUT_MS)
                .is_some_and(|status| is_dfs_cac_status(&status))
    })
}

pub(super) fn hostapd_link_enabled(ifname: &str, link_id: &str) -> bool {
    run_cmd_timeout(
        "hostapd_cli",
        &["-i", ifname, "-l", link_id, "status"],
        CMD_TIMEOUT_MS,
    )
    .map(|s| s.lines().any(|l| l == "state=ENABLED"))
    .unwrap_or(false)
}

pub(super) fn current_existing_aps_checked() -> Option<Vec<(String, u8)>> {
    run_cmd_timeout("iw", &["dev"], CMD_TIMEOUT_MS).map(|s| parse_existing_aps(&s, IFNAME))
}

pub(super) fn current_existing_aps() -> Vec<(String, u8)> {
    current_existing_aps_checked().unwrap_or_default()
}
