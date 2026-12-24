// SPDX-License-Identifier: GPL-2.0-only
//! Write-side recovery entry, backup release, apply/rollback transaction lifecycle, and MLO heal.

use std::fs;

use crate::common::{command_exists, fs_sync, resolve_path};
use crate::uci_compat::UciDoc;
use crate::wifi7::parsers::{ApplyOptions, IFNAME, SECTION};

use super::atomic_io::{
    has_staged_uci, install_cfg_atomic, install_file_atomic, poll_sleep_tick,
    quarantine_backup_dir, run_cmd_status_timeout,
};
use super::lowlat::recover_migration;
use super::plan::{find_eht_radio_pair, select_primary_ap_pair};
use super::probe::{
    current_existing_aps, current_existing_aps_checked, expected_ap_from_section,
    expected_pre_enable_aps, hostapd_any_ap_dfs_cac, hostapd_any_dfs_cac, hostapd_dfs_state,
    iw_dev_info_ok, match_expected_aps_ready, probe_mld_presence,
};
use super::state::{
    write_op_state_atomic, DfsState, MldPresence, OpState, PreservedCheck, Wifi7Context,
    BACKUP_DIR, BACKUP_FILES, CFG_PATH, MERGED_CREDS_FILE, MIGRATION_UNDO,
    OP_DEFAULT_DEADLINE_SECS, STATE_DIR, WIFI_TIMEOUT_MS,
};

impl Wifi7Context {
    // Only a mutating command holding the controller lock may undo a migration.
    #[cfg(test)]
    pub(super) fn prepare_for_write(&mut self) {
        self.prepare_for_write_with_options(&ApplyOptions::default());
    }

    pub(super) fn prepare_for_write_with_options(&mut self, opts: &ApplyOptions) {
        if resolve_path(BACKUP_DIR).join(MIGRATION_UNDO).exists() {
            // A crash can occur after reload but before journal removal. Do not
            // start radios on early boot when there is no running MLD.
            let running = iw_dev_info_ok(IFNAME)
                || resolve_path(&format!("/sys/class/net/{IFNAME}")).exists();
            let other_aps = running.then(current_existing_aps);
            if has_staged_uci() || !recover_migration(other_aps.as_deref(), None) {
                self.state.pending = true;
                self.state.reason = "无线配置或运行参数尚未恢复，已保留迁移记录".to_string();
                return;
            }
        }
        self.prepare_with_options(opts);
    }

    fn release_backup(&self) -> bool {
        if !Self::intact_snapshot() {
            return false;
        }
        let backup = resolve_path(BACKUP_DIR);
        let Some(ref expected_manifest) = self.saved_manifest else {
            return false;
        };
        if fs::read(backup.join("manifest")).ok().as_deref() != Some(expected_manifest.as_slice()) {
            return false;
        }
        if !fs_sync() {
            return false;
        }
        let merged_path = backup.join(MERGED_CREDS_FILE);
        if fs::symlink_metadata(&merged_path).is_ok() && fs::remove_file(&merged_path).is_err() {
            return false;
        }
        for name in BACKUP_FILES {
            if fs::remove_file(backup.join(name)).is_err() {
                return false;
            }
        }
        fs::remove_dir(&backup).is_ok()
    }

    /// Derive expected 2.4G/5G primary APs and preserved APs directly from the candidate
    /// UCI bytes to be installed (or rolled back to), never depending on `backup/aps`.
    fn prepare_original_aps(&mut self, cfg_bytes: &[u8], target: u8) -> bool {
        let Ok(cfg_str) = std::str::from_utf8(cfg_bytes) else {
            return false;
        };
        let Ok(doc) = UciDoc::parse_strict(cfg_str) else {
            return false;
        };

        let (id2, id5) = if let Some([ref a, ref b]) = self.plan.restored_ap_ids {
            let Some(sa) = doc.section_by_id(a) else {
                return false;
            };
            let Some(sb) = doc.section_by_id(b) else {
                return false;
            };
            let ba = sa
                .get_option("device")
                .and_then(|d| doc.section_by_id(d))
                .and_then(|r| r.get_option("band"));
            let bb = sb
                .get_option("device")
                .and_then(|d| doc.section_by_id(d))
                .and_then(|r| r.get_option("band"));
            match (ba, bb) {
                (Some("2g"), Some("5g")) => (a.clone(), b.clone()),
                (Some("5g"), Some("2g")) => (b.clone(), a.clone()),
                _ => return false,
            }
        } else if let Some([i2, i5]) = self.plan.restored_ap_indices {
            let Some(s2) = doc.sections.get(i2) else {
                return false;
            };
            let Some(s5) = doc.sections.get(i5) else {
                return false;
            };
            (s2.id().to_string(), s5.id().to_string())
        } else if let (Some(low_idx), Some(src_idx)) =
            (self.plan.low_ap_idx, self.plan.source_ap_idx)
        {
            let Some(s2) = doc.sections.get(low_idx) else {
                return false;
            };
            let Some(s5) = doc.sections.get(src_idx) else {
                return false;
            };
            (s2.id().to_string(), s5.id().to_string())
        } else {
            let Some((low_dev, high_dev)) = find_eht_radio_pair(&doc) else {
                return false;
            };
            let Ok((i2, i5)) = select_primary_ap_pair(&doc, &low_dev, &high_dev) else {
                return false;
            };
            (doc.sections[i2].id().to_string(), doc.sections[i5].id().to_string())
        };

        let Some(sec2) = doc.section_by_id(&id2) else {
            return false;
        };
        let Some(sec5) = doc.section_by_id(&id5) else {
            return false;
        };
        let Some(exp2) = expected_ap_from_section(&doc, sec2) else {
            return false;
        };
        let Some(exp5) = expected_ap_from_section(&doc, sec5) else {
            return false;
        };
        if exp2.band != 2 || exp5.band != 5 {
            return false;
        }

        let radio_enabled = |sec: &crate::uci_compat::UciOrderedSection| {
            sec.get_option("device")
                .and_then(|d| doc.section_by_id(d))
                .is_some_and(|r| r.is_enabled())
        };
        let mut preserved = Vec::new();
        let mut rollback_preserved = Vec::new();
        for sec in doc.sections_by_type("wifi-iface") {
            let sid = sec.id();
            if sid == id2 || sid == id5 || sid == SECTION {
                continue;
            }
            if !sec.is_enabled() || sec.get_option("mode") != Some("ap") {
                continue;
            }
            if let Some(exp) = expected_ap_from_section(&doc, sec) {
                let rad_on = radio_enabled(sec);
                let dev = sec.get_option("device").unwrap_or("");
                if target == 1 {
                    if rad_on || dev == self.plan.low_dev || dev == self.plan.high_dev {
                        preserved.push(exp.clone());
                    }
                    if rad_on {
                        rollback_preserved.push(exp);
                    }
                } else if rad_on {
                    preserved.push(exp.clone());
                    rollback_preserved.push(exp);
                }
            }
        }

        self.expect_2 = Some(exp2);
        self.expect_5 = Some(exp5);
        self.expect_2_live = sec2.is_enabled() && radio_enabled(sec2);
        self.expect_5_live = sec5.is_enabled() && radio_enabled(sec5);
        self.preserved_aps = preserved;
        self.rollback_preserved_aps = rollback_preserved;
        self.use_rollback_preserved = target == 1;
        true
    }

    /// Execute the full atomic apply + verify + rollback lifecycle (called inside background worker
    /// or directly in synchronous unit tests).
    pub fn run_apply(&mut self, target: u8, previous: u8) {
        if self.state.op_target.is_empty() {
            self.state.op_target = if target == 1 { "enable" } else { "disable" }.to_string();
        }
        self.failure = "无线配置准备失败，未应用变更".to_string();
        self.warning.clear();

        if !command_exists("iw") || !command_exists("wifi") || !command_exists("hostapd_cli") {
            self.failure = "缺少无线状态或重载工具，未应用配置".to_string();
            self.finish(previous);
            return;
        }

        self.original_bytes = self.plan.snapshot_bytes.clone();
        self.before_aps = current_existing_aps();

        let any_primary_originally_disabled = self.plan.enable_low_radio
            || self.plan.enable_high_radio
            || self.plan.low_ap_disabled
            || self.plan.source_ap_disabled;

        if target == 1 && !any_primary_originally_disabled {
            let expected_pre = match expected_pre_enable_aps(
                &self.plan.snapshot_doc,
                self.plan.low_ap_idx,
                self.plan.source_ap_idx,
                &self.plan.preserved_ap_indices,
            ) {
                Some(list) => list,
                None => {
                    self.failure = "请先确认现有 2.4 GHz 和 5 GHz 热点均在运行".to_string();
                    self.finish(previous);
                    return;
                }
            };
            let need2 = expected_pre.iter().filter(|a| a.band == 2).count();
            let need5 = expected_pre.iter().filter(|a| a.band == 5).count();
            let got2 = self.before_aps.iter().filter(|(_, b)| *b == 2).count();
            let got5 = self.before_aps.iter().filter(|(_, b)| *b == 5).count();
            if got2 < need2 || got5 < need5 || !match_expected_aps_ready(&self.before_aps, &expected_pre)
            {
                self.failure = "请先确认现有 2.4 GHz 和 5 GHz 热点均在运行".to_string();
                self.finish(previous);
                return;
            }
        }

        if !self.make_candidate(target) {
            self.finish(previous);
            return;
        }
        let check_bytes = if target == 0 {
            self.candidate_bytes.clone()
        } else {
            self.original_bytes.clone()
        };
        if !self.prepare_original_aps(&check_bytes, target) {
            self.failure = "预期双频热点配置与射频不匹配，未应用变更".to_string();
            self.finish(previous);
            return;
        }

        let cfg = resolve_path(CFG_PATH);
        if has_staged_uci() || !install_cfg_atomic(&self.candidate_bytes, &self.original_bytes) {
            self.failure = "检测到暂存或并发变更，未应用无线配置".to_string();
            self.finish(previous);
            return;
        }
        self.changed = true;

        // Apply side-config edits (zte_roam / zmesh / zte_mesh); rolled back from memory on failure.
        if !self.apply_side_edits() {
            if self.failure.is_empty() || self.failure == "无线配置准备失败，未应用变更" {
                self.failure = "辅助漫游配置写入失败，已准备回滚原配置".to_string();
            }
            self.finish(previous);
            return;
        }

        if run_cmd_status_timeout("wifi", &["reload"], WIFI_TIMEOUT_MS) != 0 {
            self.finish(previous);
            return;
        }

        let cand_clone = self.candidate_bytes.clone();
        let preserved_clone = self.preserved_aps.clone();
        let mut ready = self.check_running(
            target,
            &cand_clone,
            PreservedCheck::Expected(&preserved_clone),
            None,
        );
        // OpenWrt partial `wifi reload` can leave `zte-mld0` degraded at links=1;
        // escalate once to full `wifi down && wifi up` unless DFS CAC is active or status unknown.
        if !ready
            && target == 1
            && self.state.links == 1
            && hostapd_dfs_state(IFNAME) == DfsState::Clear
            && fs::read(&cfg).ok().as_deref() == Some(cand_clone.as_slice())
        {
            self.extend_op_deadline(OP_DEFAULT_DEADLINE_SECS);
            let _ = run_cmd_status_timeout("wifi", &["down"], WIFI_TIMEOUT_MS);
            if run_cmd_status_timeout("wifi", &["up"], WIFI_TIMEOUT_MS) == 0 {
                ready = self.check_running(
                    target,
                    &cand_clone,
                    PreservedCheck::Expected(&preserved_clone),
                    None,
                );
            }
        }
        let cfg_matches = fs::read(&cfg).ok().as_deref() == Some(cand_clone.as_slice());
        if !ready || !cfg_matches {
            if target == 0 {
                if !cfg_matches {
                    // External concurrent modification: never overwrite user's edit.
                    self.changed = false;
                    self.failure = "无线配置在切换期间被并发修改，已保留当前配置，请人工核对无线状态"
                        .to_string();
                } else {
                    match probe_mld_presence(IFNAME) {
                        MldPresence::Present => {}
                        MldPresence::Unknown => {
                            self.changed = false;
                            self.failure = "无线状态探测异常，无法确认 MLD 是否已移除，已保留当前配置，请通过有线连接核对"
                                .to_string();
                        }
                        MldPresence::Absent => match current_existing_aps_checked() {
                            None => {
                                self.changed = false;
                                self.failure = "MLD 已移除，但无法探测原热点状态（iw 异常），已保留当前配置，请通过有线连接核对"
                                    .to_string();
                            }
                            Some(after) if hostapd_any_ap_dfs_cac(&after) => {
                                self.changed = false;
                                self.failure = "MLD 已移除，原 5 GHz 热点正在进行 DFS 雷达检测，已保留当前配置，请稍后刷新状态核对"
                                    .to_string();
                            }
                            Some(after) => {
                                let n2 = after.iter().filter(|(_, b)| *b == 2).count();
                                let n5 = after.iter().filter(|(_, b)| *b == 5).count();
                                self.failure = format!(
                                    "MLD 已移除，但原双频热点未全部就绪（当前 2.4G: {n2}、5G: {n5}），正在回滚原 MLO 配置"
                                );
                            }
                        },
                    }
                }
            }
            self.finish(previous);
            return;
        }

        self.changed = false;
        self.failure.clear();
        if target == 0 && !self.state.legacy && !self.release_backup() {
            let bw = if quarantine_backup_dir() {
                "已恢复原热点；旧快照校验异常，已隔离备份至独立目录"
            } else {
                "已恢复原热点，快照未完全清理，请检查快照目录"
            };
            self.append_warning(bw);
        }
        self.finish(previous);
    }

    fn apply_side_edits(&mut self) -> bool {
        for edit in &mut self.side_edits {
            if edit.new_bytes == edit.orig_bytes {
                continue;
            }
            if install_file_atomic(&edit.path, &edit.new_bytes, &edit.orig_bytes, None).is_none()
                || fs::read(&edit.path).ok().as_deref() != Some(edit.new_bytes.as_slice())
            {
                return false;
            }
            edit.applied = true;
        }
        true
    }

    fn rollback_side_edits(&mut self) -> Result<(), String> {
        let mut errors = Vec::new();
        for edit in self.side_edits.iter_mut().rev() {
            if !edit.applied {
                continue;
            }
            if install_file_atomic(&edit.path, &edit.orig_bytes, &edit.new_bytes, None).is_some() {
                if fs::read(&edit.path).ok().as_deref() == Some(edit.orig_bytes.as_slice()) {
                    edit.applied = false;
                } else {
                    errors.push(format!("{} 回读校验失败", edit.path.display()));
                }
            } else if fs::read(&edit.path).ok().as_deref() == Some(edit.orig_bytes.as_slice()) {
                edit.applied = false;
            } else {
                errors.push(format!("{} 恢复失败或被并发修改", edit.path.display()));
            }
        }
        if errors.is_empty() {
            Ok(())
        } else {
            Err(errors.join("；"))
        }
    }

    pub(super) fn finish(&mut self, previous: u8) {
        let cfg = resolve_path(CFG_PATH);
        let mut side_rb_err: Option<String> = None;
        if self.changed {
            self.extend_op_deadline(OP_DEFAULT_DEADLINE_SECS);
            if let Err(msg) = self.rollback_side_edits() {
                side_rb_err = Some(msg);
            }
            let wireless_restored = install_cfg_atomic(&self.original_bytes, &self.candidate_bytes)
                && fs::read(&cfg).ok().as_deref() == Some(self.original_bytes.as_slice());
            if wireless_restored {
                self.changed = false;
                let orig_clone = self.original_bytes.clone();
                let preserved_clone = self.preserved_aps.clone();
                if run_cmd_status_timeout("wifi", &["reload"], WIFI_TIMEOUT_MS) == 0
                    && self.check_running(
                        previous,
                        &orig_clone,
                        PreservedCheck::Expected(&preserved_clone),
                        None,
                    )
                    && fs::read(&cfg).ok().as_deref() == Some(orig_clone.as_slice())
                {
                    self.failure = "未确认无线变更生效，已恢复原配置".to_string();
                } else {
                    self.failure =
                        "已恢复原配置，但无线运行状态尚未恢复，请通过有线连接检查".to_string();
                }
            } else {
                self.failure =
                    "无线配置被并发修改或恢复失败，未覆盖新配置，请人工检查".to_string();
            }
        }

        if self.saved
            && !self.changed
            && !self.failure.is_empty()
            && fs::read(&cfg).ok().as_deref() == Some(self.original_bytes.as_slice())
            && !self.release_backup()
        {
            self.failure = "已保留原配置，恢复快照发生变化，请检查快照目录".to_string();
        }

        if let Some(side_err) = side_rb_err {
            if self.failure.is_empty() {
                self.failure = format!("辅助配置回滚异常：{side_err}");
            } else {
                self.failure.push_str(&format!("；辅助配置回滚异常：{side_err}"));
            }
        }

        let op_phase = if self.failure.is_empty() {
            "succeeded"
        } else {
            "failed"
        };
        let op = OpState {
            operation_id: self.state.operation_id.clone(),
            op_target: self.state.op_target.clone(),
            op_phase: op_phase.to_string(),
            op_result: self.failure.clone(),
            warning: self.warning.clone(),
            op_deadline_sec: 0,
        };
        self.state.op_phase = op.op_phase.clone();
        self.state.op_result = op.op_result.clone();
        self.state.op_deadline_sec = 0;
        self.state.warning = op.warning.clone();
        self.state.last_error = if op_phase == "failed" {
            self.failure.clone()
        } else {
            String::new()
        };

        let state_dir = resolve_path(STATE_DIR);
        if let Err(e) = write_op_state_atomic(&state_dir, &op) {
            let msg = format!("无法写入切换状态文件：{e}");
            eprintln!("zte-wifi7: {msg}");
            if self.failure.is_empty() {
                self.failure = msg.clone();
            } else {
                self.failure.push('；');
                self.failure.push_str(&msg);
            }
            self.state.op_phase = "failed".to_string();
            self.state.op_result = self.failure.clone();
            self.state.last_error = self.failure.clone();
        }
    }

    /// Heal degraded MLO (`links < 2`) after partial `wifi reload` by issuing full
    /// `wifi down && wifi up`, refusing to interrupt active DFS CAC.
    pub fn heal_mlo(&mut self) -> Result<bool, &'static str> {
        if !self.state.configured || !self.state.managed {
            return Err("当前未启用受管 MLO，无需修复");
        }
        if has_staged_uci() {
            return Err("请先应用或撤销其他待提交的 UCI 配置");
        }
        if !command_exists("iw") || !command_exists("wifi") || !command_exists("hostapd_cli") {
            return Err("缺少无线状态或重载工具，无法执行 MLO 修复");
        }
        self.refresh_runtime();
        if self.state.active && self.state.links >= 2 {
            return Ok(false);
        }
        if hostapd_any_dfs_cac(IFNAME) {
            return Err("DFS 雷达检测进行中，暂不重启无线");
        }
        let _ = run_cmd_status_timeout("wifi", &["down"], WIFI_TIMEOUT_MS);
        if run_cmd_status_timeout("wifi", &["up"], WIFI_TIMEOUT_MS) != 0 {
            return Err("完整重启无线失败，请检查无线配置");
        }
        for _ in 0..40 {
            self.refresh_runtime();
            if self.state.active && self.state.links >= 2 {
                self.state.last_error.clear();
                return Ok(true);
            }
            if hostapd_any_dfs_cac(IFNAME) {
                return Err("已触发完整无线重启，5 GHz 正在进行 DFS 雷达检测");
            }
            poll_sleep_tick();
        }
        Err("完整重启无线后仍未恢复双链路，请检查射频信道与带宽配置")
    }
}
