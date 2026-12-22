// SPDX-License-Identifier: GPL-2.0-only
//! Discovery, preflight checks, candidate generation, split planning, and backup writing.

use std::collections::HashSet;
use std::fs;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};

use crate::common::{
    command_exists, create_temp_dir, fs_sync, list_dir_prefixed, resolve_path, run_cmd_timeout,
    set_mode, sha256_hex, write_file_mode,
};
use crate::uci_compat::{uci_quote, UciDoc, UciEntry, UciOrderedSection, UciValue};
use crate::wifi7::parsers::{
    allocate_addresses_from_seed, classify_ap_option, delete_uci_global_option, extract_macs_into,
    format_sha256_manifest, has_control_bytes, is_excluded_primary_name, is_ft_option,
    is_open_encryption, is_supported_encryption, is_supported_htmode, is_uci_bool_enabled,
    is_wpa2_upgradeable_encryption, normalize_uci_bool, parse_dtim_period, parse_valid_seed_mac,
    resolve_and_validate_radio_channel, set_uci_global_option, ApOptionClass, ApplyOptions,
    CONFIRM_DISABLE_80211R, CONFIRM_SELECT_SOURCE_BAND, CONFIRM_UPGRADE_WPA3, COPYABLE_OPTIONS,
    IFNAME, LEGACY_OWNER, OWNER, SECTION,
};

use super::atomic_io::{has_staged_uci, quarantine_backup_dir};
use super::probe::{extract_ap_uapsd, is_single_line_option, iw_dev_info_ok, ubus_has_mld_set};
use super::state::{
    canonical_uci_ref, merged_creds_digest, push_confirmation, MloState, PreflightPlan,
    SideFileEdit, Wifi7Context, BACKUP_DIR, BACKUP_FILES, CFG_PATH, CMD_TIMEOUT_MS,
    MERGED_CREDS_FILE, MIGRATION_UNDO, ZMESH_CFG, ZTE_MESH_CFG, ZTE_ROAM_CFG,
};

impl Wifi7Context {
    pub fn prepare(&mut self) {
        self.prepare_with_options(&ApplyOptions::default());
    }

    pub fn prepare_with_options(&mut self, opts: &ApplyOptions) {
        self.plan = PreflightPlan {
            opts: opts.clone(),
            ..PreflightPlan::default()
        };
        let prev_phase = if self.state.op_phase.is_empty() {
            "idle".to_string()
        } else {
            self.state.op_phase.clone()
        };
        self.state = MloState {
            pending: self.state.pending,
            restore_mode: "none".to_string(),
            operation_id: self.state.operation_id.clone(),
            op_target: self.state.op_target.clone(),
            op_phase: prev_phase,
            op_result: self.state.op_result.clone(),
            op_deadline_sec: self.state.op_deadline_sec,
            warning: self.state.warning.clone(),
            ..MloState::default()
        };
        self.preserved_aps.clear();
        self.expect_2 = None;
        self.expect_5 = None;
        self.side_edits.clear();
        self.warning.clear();

        if fs::symlink_metadata(resolve_path(BACKUP_DIR).join(MIGRATION_UNDO)).is_ok() {
            self.state.pending = true;
            self.state.reason = "无线迁移尚未完成，需恢复配置并核对热点运行参数".to_string();
            return;
        }
        let cfg = resolve_path(CFG_PATH);
        let Ok(meta) = fs::symlink_metadata(&cfg) else {
            self.state.reason = "无线配置不可读取或格式异常".to_string();
            return;
        };
        if !meta.is_file() || meta.file_type().is_symlink() {
            self.state.reason = "无线配置不可读取或格式异常".to_string();
            return;
        }
        let Ok(bytes) = fs::read(&cfg) else {
            self.state.reason = "无线配置不可读取或格式异常".to_string();
            return;
        };
        let Ok(text) = String::from_utf8(bytes.clone()) else {
            self.state.reason = "无线配置不可读取或格式异常".to_string();
            return;
        };
        let Ok(doc) = UciDoc::parse_strict(&text) else {
            self.state.reason = "无线配置不可读取或格式异常".to_string();
            return;
        };
        self.plan.snapshot_id = (meta.dev(), meta.ino());
        self.plan.snapshot_bytes = bytes;
        self.plan.snapshot_doc = doc;
        self.preflight();
        if has_staged_uci() {
            self.state.supported = false;
            self.state.can_enable = false;
            self.state.can_disable = false;
            self.state.required_confirmations.clear();
            self.state.reason = "请先应用或撤销其他待提交的 UCI 配置".to_string();
        }
    }

    pub(super) fn is_mlo_ap(sec: &UciOrderedSection) -> bool {
        sec.stype == "wifi-iface"
            && sec.get_option("ifname") == Some(IFNAME)
            && sec.get_option("mode") == Some("ap")
            && sec.get_option("mlo") == Some("1")
    }

    fn preflight(&mut self) {
        // Case 1: Managed (or conflicting) zte_wifi7_mlo section already exists.
        if let Some(sec) = self.plan.snapshot_doc.section_by_name(SECTION).cloned() {
            match sec.get_option("zte_owner") {
                Some(LEGACY_OWNER) => self.state.legacy = true,
                Some(OWNER) => {}
                _ => {
                    self.state.reason = "同名配置由其他工具管理，未修改".to_string();
                    return;
                }
            }
            if !Self::is_mlo_ap(&sec) {
                self.state.reason = "专用配置名称已被占用，未修改现有接口".to_string();
                return;
            }
            self.state.managed = true;
            self.state.configured = sec.is_enabled();
            self.state.ssid = sec.get_option("ssid").unwrap_or("").to_string();
            self.state.encryption = sec.get_option("encryption").unwrap_or("sae").to_string();
            self.refresh_runtime();

            if self.state.legacy {
                self.state.reason = "检测到旧版独立热点，只能关闭并移除旧配置".to_string();
                self.state.restore_mode = "legacy".to_string();
                self.state.can_disable = true;
                self.state.supported = true;
                return;
            }

            let split_check = validate_split_eligible(&self.plan.snapshot_doc, &sec);
            let intact = Self::intact_snapshot();

            if !intact {
                match split_check {
                    Ok(_) => {
                        self.state.can_disable = true;
                        self.state.supported = true;
                        self.state.restore_mode = "split".to_string();
                        self.state.reason =
                            "恢复快照缺失或损坏，关闭将从当前受管 MLO 安全拆分为双频普通热点"
                                .to_string();
                    }
                    Err(msg) => {
                        self.state.can_disable = false;
                        self.state.supported = false;
                        self.state.restore_mode = "none".to_string();
                        self.state.reason = msg;
                    }
                }
                return;
            }

            // Snapshot is intact. Compare current MLO credentials against merged_creds and both original APs.
            let backup = resolve_path(BACKUP_DIR);
            let creds_changed = snapshot_creds_differ(&backup, &sec);
            self.state.snapshot_available = true;
            self.state.credentials_changed = creds_changed;

            let auto_5g = !self.state.active
                && self
                    .plan
                    .snapshot_doc
                    .sections_by_type("wifi-device")
                    .any(|dev| {
                        dev.get_option("type") == Some("mac80211")
                            && dev.get_option("band") == Some("5g")
                            && dev.get_option("channel") == Some("auto")
                    });
            if creds_changed && self.plan.opts.keep_current_creds && split_check.is_ok() {
                self.state.restore_mode = "split".to_string();
                self.state.reason = if auto_5g {
                    "5G 信道设为 auto 会导致 MLO 5G 链路无法就绪，请改用固定信道（如 149）或关闭 MLO"
                } else {
                    "托管热点名称或密码已修改；关闭默认保留当前新凭据并拆分为双频，也可选择恢复开启前原配置"
                }
                .to_string();
            } else {
                self.state.restore_mode = "snapshot".to_string();
                if !self.state.active {
                    self.state.reason = if auto_5g {
                        "5G 信道设为 auto 会导致 MLO 5G 链路无法就绪，请改用固定信道（如 149）或关闭 MLO"
                    } else {
                        "双频 MLO 尚未就绪，请检查两条链路或关闭以恢复原热点"
                    }
                    .to_string();
                } else if !Self::owner_matches(&sec) {
                    self.state.reason =
                        "托管热点已被手动修改；关闭将恢复开启 MLO 前的原双频配置".to_string();
                }
            }
            self.state.can_disable = true;
            self.state.supported = true;
            return;
        }

        // Case 2: Candidate preflight for enabling in-place MLO.
        // Residual backup directory (without MIGRATION_UNDO or zte_wifi7_mlo) will be
        // atomically quarantined only after preflight and live dual-band checks pass.
        let backup = resolve_path(BACKUP_DIR);
        if fs::symlink_metadata(&backup).is_ok() {
            self.plan.stale_backup_present = true;
        }
        if !command_exists("hostapd_cli") {
            self.state.reason = "缺少无线状态或配置校验工具".to_string();
            return;
        }
        if !command_exists("iw") || !command_exists("wifi") || !ubus_has_mld_set() {
            self.state.reason = "无线服务尚未提供 MLD 接口，请先检查双频热点和 hostapd".to_string();
            return;
        }
        if iw_dev_info_ok(IFNAME) || resolve_path(&format!("/sys/class/net/{IFNAME}")).exists() {
            self.state.reason = "专用接口名已被占用，未修改现有接口".to_string();
            return;
        }

        // Discover unambiguous 2g & 5g mac80211 EHT radios.
        let mut low_sec: Option<&UciOrderedSection> = None;
        let mut high_sec: Option<&UciOrderedSection> = None;
        for dev in self.plan.snapshot_doc.sections_by_type("wifi-device") {
            if !dev.is_enabled() || dev.get_option("type") != Some("mac80211") {
                continue;
            }
            let Some(ht) = dev.get_option("htmode") else {
                continue;
            };
            if !is_supported_htmode(ht) {
                continue;
            }
            match dev.get_option("band") {
                Some("2g") => {
                    if low_sec.is_some() {
                        self.state.reason = "检测到多个 2.4 GHz 射频，无法安全选择".to_string();
                        return;
                    }
                    low_sec = Some(dev);
                }
                Some("5g") => {
                    if high_sec.is_some() {
                        self.state.reason = "检测到多个 5 GHz 射频，无法安全选择".to_string();
                        return;
                    }
                    high_sec = Some(dev);
                }
                _ => {}
            }
        }

        let (Some(low), Some(high)) = (low_sec, high_sec) else {
            self.state.reason =
                "请先开启 2.4 GHz 和 5 GHz，并将两路均设为 802.11be（EHT）".to_string();
            return;
        };
        let path2 = low.get_option("path").or_else(|| low.get_option("phy"));
        let path5 = high.get_option("path").or_else(|| high.get_option("phy"));
        let idx2 = low.get_option("radio");
        let idx5 = high.get_option("radio");
        let radios_pair_ok = matches!((idx2, idx5), (Some("0"), Some("1")) | (Some("1"), Some("0")));
        if path2.map_or(true, |s| s.is_empty()) || path2 != path5 || !radios_pair_ok {
            self.state.reason =
                "两路射频需要位于同一无线设备，且 radio 编号应分别为 0 和 1".to_string();
            return;
        }
        let low_name = low.id().to_string();
        let high_name = high.id().to_string();

        // Validate & plan radio channel pinning (pure in-memory, zero file writes).
        let low_ht = low.get_option("htmode").unwrap_or("EHT40");
        let low_cc = low.get_option("country").unwrap_or("CN");
        let low_raw_ch = low.get_option("channel").unwrap_or("");
        let low_resolved = match resolve_and_validate_radio_channel("2g", low_ht, low_cc, low_raw_ch)
        {
            Ok(ch) => ch,
            Err(err) => {
                self.state.reason = err;
                return;
            }
        };
        let high_ht = high.get_option("htmode").unwrap_or("EHT160");
        let high_cc = high.get_option("country").unwrap_or("CN");
        let high_raw_ch = high.get_option("channel").unwrap_or("");
        let high_resolved =
            match resolve_and_validate_radio_channel("5g", high_ht, high_cc, high_raw_ch) {
                Ok(ch) => ch,
                Err(err) => {
                    self.state.reason = err;
                    return;
                }
            };
        let low_needs_pin = is_auto_or_empty_channel(low_raw_ch);
        let high_needs_pin = is_auto_or_empty_channel(high_raw_ch);
        let high_is_cn_160 = high_ht.trim().to_ascii_uppercase().ends_with("160")
            && matches!(high_cc.trim().to_ascii_uppercase().as_str(), "" | "CN");
        let high_bg_radar_zero = high_is_cn_160
            && high_resolved == "36"
            && high.get_option("background_radar") != Some("0");

        // Refuse wifi-vlan / wifi-station policies.
        if self
            .plan
            .snapshot_doc
            .sections
            .iter()
            .any(|s| s.stype == "wifi-vlan" || s.stype == "wifi-station")
        {
            self.state.reason = "存在无线 VLAN 或单站策略，无法无损合并".to_string();
            return;
        }

        // Pass 1a: Detect any self-built MLD or occupied interface name across ALL wifi-iface
        // sections before band pairing so section ordering never masks a conflicting MLD.
        for sec in &self.plan.snapshot_doc.sections {
            if sec.stype != "wifi-iface" {
                continue;
            }
            let devices = sec.get_str_joined("device").unwrap_or_default();
            let occupied = matches!(
                sec.get_str_joined("mlo").as_deref(),
                Some("1" | "true" | "on" | "yes")
            ) || devices.contains(' ');
            if occupied || sec.get_option("ifname") == Some(IFNAME) {
                self.state.reason = "检测到自建多链路配置或同名接口，已保留原配置".to_string();
                return;
            }
        }

        // Pass 1b: Select unique primary 2g & 5g LAN APs by priority; keep other enabled APs in
        // `preserved_ap_indices` untouched instead of requiring exactly 2 APs globally.
        let (low_idx, src_idx) = match select_primary_ap_pair(
            &self.plan.snapshot_doc,
            &low_name,
            &high_name,
        ) {
            Ok(pair) => pair,
            Err(msg) => {
                self.state.reason = msg;
                return;
            }
        };

        self.state.primary_2g = canonical_uci_ref(&self.plan.snapshot_doc, low_idx);
        self.state.primary_5g = canonical_uci_ref(&self.plan.snapshot_doc, src_idx);

        let mut preserved_indices = Vec::new();
        for (idx, sec) in self.plan.snapshot_doc.sections.iter().enumerate() {
            if idx == low_idx || idx == src_idx || sec.stype != "wifi-iface" {
                continue;
            }
            if !sec.is_enabled() || sec.get_option("mode") != Some("ap") {
                continue;
            }
            let devices = sec.get_str_joined("device").unwrap_or_default();
            if devices == low_name || devices == high_name {
                preserved_indices.push(idx);
            }
        }

        // Pass 2: Validate per-AP option compatibility on the selected primary pair in doc order.
        // Confirmable conflicts are collected without returning early so all hard checks still run.
        let mut confirmations: Vec<String> = Vec::new();
        let mut first_confirm_reason: Option<String> = None;
        let mut pair = [low_idx, src_idx];
        pair.sort_unstable();
        for idx in pair {
            let sec = &self.plan.snapshot_doc.sections[idx];
            if sec.get_option("network") != Some("lan") {
                self.state.reason =
                    "两个主热点都必须直接接入 LAN，不能自动切换 VLAN 或访客网络".to_string();
                return;
            }
            match sec.get_option("ocv") {
                None | Some("") | Some("0") => {}
                _ => {
                    self.state.reason =
                        "已启用或无法识别 OCV，不能降低信道验证策略，未合并".to_string();
                    return;
                }
            }
            if is_uci_bool_enabled(sec.get_option("ieee80211r")) && !self.plan.opts.disable_80211r {
                push_confirmation(&mut confirmations, CONFIRM_DISABLE_80211R);
                if first_confirm_reason.is_none() {
                    first_confirm_reason =
                        Some("原热点启用了 802.11r，当前 MLO 无法保留快速漫游".to_string());
                }
            }
            for opt in sec.option_keys() {
                match classify_ap_option(opt) {
                    ApOptionClass::Allowed | ApOptionClass::Metadata => {}
                    ApOptionClass::Ft => {
                        if !self.plan.opts.disable_80211r {
                            push_confirmation(&mut confirmations, CONFIRM_DISABLE_80211R);
                            if first_confirm_reason.is_none() {
                                first_confirm_reason = Some(
                                    "原热点含 802.11r/FT 快速漫游参数，请确认关闭 802.11r 后再开启 MLO"
                                        .to_string(),
                                );
                            }
                        }
                    }
                    ApOptionClass::Incompatible(msg) => {
                        self.state.reason = msg.to_string();
                        return;
                    }
                }
            }
        }

        let src_sec = &self.plan.snapshot_doc.sections[src_idx];
        let low_sec = &self.plan.snapshot_doc.sections[low_idx];
        let src_ssid = src_sec.get_option("ssid").unwrap_or("");
        let src_key = src_sec.get_option("key").unwrap_or("");
        let src_enc = src_sec.get_option("encryption").unwrap_or("");
        let low_ssid = low_sec.get_option("ssid").unwrap_or("");
        let low_key = low_sec.get_option("key").unwrap_or("");
        let low_enc = low_sec.get_option("encryption").unwrap_or("");

        // Determine target SSID, key, and encryption source (never silently overwrite).
        let creds_differ = src_ssid != low_ssid || src_key != low_key;
        let need_source_band =
            creds_differ && !matches!(self.plan.opts.source_band.as_str(), "2g" | "5g");
        let (chosen_sec, chosen_ssid, chosen_key, chosen_enc) = if creds_differ {
            match self.plan.opts.source_band.as_str() {
                "2g" => (low_sec, low_ssid, low_key, low_enc),
                "5g" => (src_sec, src_ssid, src_key, src_enc),
                _ => {
                    push_confirmation(&mut confirmations, CONFIRM_SELECT_SOURCE_BAND);
                    if first_confirm_reason.is_none() {
                        first_confirm_reason = Some(
                            "两路热点名称和共享口令必须一致，口令长度为 8 至 63 字节；如需合并请选择以 2.4G 或 5G 为准"
                                .to_string(),
                        );
                    }
                    (src_sec, src_ssid, src_key, src_enc)
                }
            }
        } else {
            (src_sec, src_ssid, src_key, src_enc)
        };

        self.state.ssid = chosen_ssid.to_string();

        // Check encryption compatibility & explicit WPA2 -> WPA3 upgrade confirmation.
        let check_both_creds = !creds_differ || need_source_band;
        if is_open_encryption(chosen_enc)
            || (check_both_creds && (is_open_encryption(low_enc) || is_open_encryption(src_enc)))
        {
            self.state.reason = "开放热点不支持开启 MLO，请先设置 WPA2/WPA3 密码".to_string();
            return;
        }
        let chosen_wpa3 = is_supported_encryption(chosen_enc);
        let chosen_wpa2 = is_wpa2_upgradeable_encryption(chosen_enc);
        let other_wpa2 = check_both_creds
            && (is_wpa2_upgradeable_encryption(low_enc) || is_wpa2_upgradeable_encryption(src_enc));
        let other_bad = check_both_creds
            && ((!is_supported_encryption(low_enc) && !is_wpa2_upgradeable_encryption(low_enc))
                || (!is_supported_encryption(src_enc)
                    && !is_wpa2_upgradeable_encryption(src_enc)));

        if (!chosen_wpa3 && !chosen_wpa2) || other_bad {
            self.state.reason =
                "仅支持 WPA3-SAE、WPA2/WPA3 混合或经确认升级的 WPA2 热点".to_string();
            return;
        }

        let valid_ap_creds = |sec: &UciOrderedSection, ssid: &str, key: &str| {
            (8..=63).contains(&key.len())
                && !ssid.is_empty()
                && ssid.len() <= 32
                && !has_control_bytes(key)
                && !has_control_bytes(ssid)
                && is_single_line_option(sec, "key")
                && is_single_line_option(sec, "ssid")
        };
        if !valid_ap_creds(chosen_sec, chosen_ssid, chosen_key)
            || (check_both_creds
                && (!valid_ap_creds(low_sec, low_ssid, low_key)
                    || !valid_ap_creds(src_sec, src_ssid, src_key)))
        {
            self.state.reason = "热点名称长度须为 1 至 32 字节，共享口令长度须为 8 至 63 字节"
                .to_string();
            return;
        }

        if (chosen_wpa2 || other_wpa2) && !self.plan.opts.upgrade_wpa3 {
            push_confirmation(&mut confirmations, CONFIRM_UPGRADE_WPA3);
            if first_confirm_reason.is_none() {
                first_confirm_reason = Some(
                    "原热点为 WPA2 加密，开启 MLO 需确认升级为 WPA3-SAE 或 WPA2/WPA3 兼容模式 (RSN Override)"
                        .to_string(),
                );
            }
        }

        // Normalize `ieee80211v` -> `bss_transition` and compare copyable boolean options.
        let mut copy_opts = Vec::new();
        let eff_bss_src = match effective_bss_transition(src_sec) {
            Ok(v) => v,
            Err(msg) => {
                self.state.reason = msg.to_string();
                return;
            }
        };
        let eff_bss_low = match effective_bss_transition(low_sec) {
            Ok(v) => v,
            Err(msg) => {
                self.state.reason = msg.to_string();
                return;
            }
        };

        for opt in COPYABLE_OPTIONS {
            if matches!(opt, "dtim_period" | "uapsd" | "uapsd_advertisement_enabled") {
                continue;
            }
            if opt == "bss_transition" {
                match (eff_bss_src, eff_bss_low) {
                    (None, None) => {}
                    (Some(b), None) | (None, Some(b)) if !b => {
                        copy_opts.push((opt.to_string(), "0".to_string()));
                    }
                    (Some(bs), Some(bl)) if bs == bl => {
                        copy_opts.push((opt.to_string(), if bs { "1" } else { "0" }.to_string()));
                    }
                    _ => {
                        self.state.reason =
                            "两路热点的 OCV、可见性、隔离或漫游选项不一致，无法无损合并"
                                .to_string();
                        return;
                    }
                }
                continue;
            }
            let parse_opt_bool = |sec: &UciOrderedSection, opt: &str| -> Result<Option<bool>, ()> {
                let raw = sec.get_str_joined(opt).unwrap_or_default();
                if raw.is_empty() {
                    Ok(None)
                } else {
                    normalize_uci_bool(&raw).map(Some).ok_or(())
                }
            };
            if opt == "ocv" {
                let v_src = src_sec.get_str_joined(opt).unwrap_or_default();
                let v_low = low_sec.get_str_joined(opt).unwrap_or_default();
                if v_src.is_empty() != v_low.is_empty() {
                    self.state.reason =
                        "两路热点的 OCV、可见性、隔离或漫游选项不一致，无法无损合并".to_string();
                    return;
                }
                if !v_src.is_empty() {
                    let (Some(bs), Some(bl)) =
                        (normalize_uci_bool(&v_src), normalize_uci_bool(&v_low))
                    else {
                        self.state.reason = "存在不支持的热点选项值".to_string();
                        return;
                    };
                    if bs != bl {
                        self.state.reason =
                            "两路热点的 OCV、可见性、隔离或漫游选项不一致，无法无损合并"
                                .to_string();
                        return;
                    }
                    copy_opts.push((opt.to_string(), if bs { "1" } else { "0" }.to_string()));
                }
                continue;
            }
            let (Ok(ps), Ok(pl)) = (parse_opt_bool(src_sec, opt), parse_opt_bool(low_sec, opt))
            else {
                self.state.reason = "存在不支持的热点选项值".to_string();
                return;
            };
            match (ps, pl) {
                (None, None) => {}
                (Some(b), None) | (None, Some(b)) if !b => {
                    copy_opts.push((opt.to_string(), "0".to_string()));
                }
                (Some(bs), Some(bl)) if bs == bl => {
                    copy_opts.push((opt.to_string(), if bs { "1" } else { "0" }.to_string()));
                }
                _ => {
                    self.state.reason =
                        "两路热点的 OCV、可见性、隔离或漫游选项不一致，无法无损合并".to_string();
                    return;
                }
            }
        }
        match resolve_lowlat_copy_opts(src_sec, low_sec) {
            Ok(lowlat_opts) => copy_opts.extend(lowlat_opts),
            Err(msg) => {
                self.state.reason = msg.to_string();
                return;
            }
        }

        self.plan.low_dev = low_name;
        self.plan.high_dev = high_name;
        self.plan.low_ap_idx = Some(low_idx);
        self.plan.source_ap_idx = Some(src_idx);
        self.plan.preserved_ap_indices = preserved_indices;
        self.plan.copy_opts = copy_opts;
        let target_enc = match self.plan.opts.encryption.as_str() {
            "sae-compat" => "sae-compat",
            "sae" => "sae",
            _ => {
                if chosen_enc == "sae-compat" {
                    "sae-compat"
                } else {
                    "sae"
                }
            }
        };
        self.plan.target_ssid = chosen_ssid.to_string();
        self.plan.target_key = chosen_key.to_string();
        self.plan.target_encryption = target_enc.to_string();
        self.state.encryption = target_enc.to_string();
        self.plan.pin_low_channel = low_needs_pin.then_some(low_resolved);
        self.plan.pin_high_channel = high_needs_pin.then_some(high_resolved);
        self.plan.pin_high_bg_radar_zero = high_bg_radar_zero;
        self.state.required_confirmations = confirmations;
        self.state.can_enable = true;
        self.state.supported = self.state.required_confirmations.is_empty();
        self.state.restore_mode = "none".to_string();
        self.state.reason = first_confirm_reason.unwrap_or_else(|| {
            if target_enc == "sae-compat" {
                if self.plan.stale_backup_present {
                    "发现残留恢复快照，开启时将自动隔离旧快照并原位合并为双频 WPA2/WPA3 兼容热点（RSN Override 2），兼顾老旧 WPA2 终端与 Wi-Fi 7 MLO"
                } else {
                    "原位合并为双频 WPA2/WPA3 兼容热点（RSN Override 2），兼顾老旧 WPA2 终端与 Wi-Fi 7 MLO"
                }
            } else if self.plan.stale_backup_present {
                "发现残留恢复快照，开启时将自动隔离旧快照并原位合并为双频 WPA3-SAE 热点"
            } else {
                "原位合并为双频 WPA3-SAE 热点，强制 PMF；仅支持 WPA2 的终端将断开"
            }
            .to_string()
        });
    }

    fn save_backup(&mut self, candidate_sec: &UciOrderedSection) -> bool {
        let backup = resolve_path(BACKUP_DIR);
        if fs::symlink_metadata(&backup).is_ok() {
            return false;
        }
        let Some(cfg_dir) = backup.parent() else {
            return false;
        };
        let Ok(tmp_dir) = create_temp_dir(cfg_dir, ".zte-mlo-save.") else {
            return false;
        };

        let enabled_hex = format!("{}\n", sha256_hex(&self.candidate_bytes));
        let owner_hex = format!("{}\n", Self::owner_digest(candidate_sec));
        let merged_ssid = candidate_sec.get_option("ssid").unwrap_or("");
        let merged_key = candidate_sec.get_option("key").unwrap_or("");
        let merged_hex = format!("{}\n", merged_creds_digest(merged_ssid, merged_key));
        let manifest_str = format_sha256_manifest(&[
            ("original", &self.original_bytes),
            ("aps", &self.aps_bytes),
            ("enabled", enabled_hex.as_bytes()),
            ("owner", owner_hex.as_bytes()),
            (MERGED_CREDS_FILE, merged_hex.as_bytes()),
        ]);

        let ok = write_file_mode(&tmp_dir.join("original"), &self.original_bytes, 0o600).is_ok()
            && write_file_mode(&tmp_dir.join("aps"), &self.aps_bytes, 0o600).is_ok()
            && write_file_mode(&tmp_dir.join("enabled"), enabled_hex.as_bytes(), 0o600).is_ok()
            && write_file_mode(&tmp_dir.join("owner"), owner_hex.as_bytes(), 0o600).is_ok()
            && write_file_mode(&tmp_dir.join(MERGED_CREDS_FILE), merged_hex.as_bytes(), 0o600)
                .is_ok()
            && write_file_mode(&tmp_dir.join("manifest"), manifest_str.as_bytes(), 0o600).is_ok()
            && fs::create_dir(&backup).is_ok()
            && set_mode(&backup, 0o700).is_ok()
            && BACKUP_FILES
                .iter()
                .chain(std::iter::once(&MERGED_CREDS_FILE))
                .all(|f| fs::rename(tmp_dir.join(f), backup.join(f)).is_ok())
            && fs::remove_dir(&tmp_dir).is_ok();

        if ok {
            self.saved = true;
            self.saved_manifest = Some(manifest_str.into_bytes());
            return Self::intact_snapshot() && fs_sync();
        }
        let _ = fs::remove_dir_all(&tmp_dir);
        false
    }

    fn allocate_macs_for_section(
        &self,
        seed_sec: &UciOrderedSection,
        owner_tag: &str,
        include_sec_macs: bool,
    ) -> Option<[String; 3]> {
        let mut seed: Option<String> = seed_sec
            .get_option("macaddr")
            .and_then(parse_valid_seed_mac);
        if seed.is_none() {
            let mut candidates: Vec<PathBuf> = Vec::new();
            for phy in list_dir_prefixed("/sys/class/ieee80211", "phy") {
                candidates.push(phy.join("macaddress"));
            }
            for eth in list_dir_prefixed("/sys/class/net", "eth") {
                candidates.push(eth.join("address"));
            }
            for net in list_dir_prefixed("/sys/class/net", "") {
                candidates.push(net.join("address"));
            }
            for p in candidates {
                if let Ok(text) = fs::read_to_string(&p) {
                    for line in text.lines() {
                        if let Some(m) = parse_valid_seed_mac(line) {
                            seed = Some(m);
                            break;
                        }
                    }
                    if seed.is_some() {
                        break;
                    }
                }
            }
        }
        let seed = seed?;

        let mut used: HashSet<String> = HashSet::new();
        for sec in &self.plan.snapshot_doc.sections {
            for entry in &sec.entries {
                if matches!(
                    entry.key.as_str(),
                    "radio_macaddr" | "macaddr_base" | "macaddr" | "bssid"
                ) {
                    match &entry.value {
                        UciValue::Option(v) => extract_macs_into(v, &mut used),
                        UciValue::List(items) => {
                            for item in items {
                                extract_macs_into(item, &mut used);
                            }
                        }
                    }
                }
            }
        }
        if include_sec_macs {
            if let Some(m) = seed_sec.get_option("macaddr") {
                extract_macs_into(m, &mut used);
            }
            if let Some(rm) = seed_sec.get_str_joined("radio_macaddr") {
                extract_macs_into(&rm, &mut used);
            }
        }
        for net in list_dir_prefixed("/sys/class/net", "") {
            if let Ok(t) = fs::read_to_string(net.join("address")) {
                extract_macs_into(&t, &mut used);
            }
        }
        for phy in list_dir_prefixed("/sys/class/ieee80211", "phy") {
            for fname in ["macaddress", "addresses"] {
                if let Ok(t) = fs::read_to_string(phy.join(fname)) {
                    extract_macs_into(&t, &mut used);
                }
            }
        }
        if let Some(iw_out) = run_cmd_timeout("iw", &["dev"], CMD_TIMEOUT_MS) {
            for line in iw_out.lines() {
                let mut toks = line.split_ascii_whitespace();
                let t1 = toks.next();
                let t2 = toks.next();
                if t1 == Some("addr") || (t1 == Some("-") && t2 == Some("link")) {
                    extract_macs_into(line, &mut used);
                }
            }
        }

        allocate_addresses_from_seed(owner_tag, &seed, &used)
    }

    fn allocate_addresses(&self) -> Option<[String; 3]> {
        let src_sec = &self.plan.snapshot_doc.sections[self.plan.source_ap_idx?];
        self.allocate_macs_for_section(src_sec, OWNER, false)
    }

    pub(super) fn make_candidate(&mut self, target: u8) -> bool {
        self.side_edits.clear();
        self.plan.restored_ap_ids = None;
        self.plan.restored_ap_indices = None;
        if target == 1 {
            let Some([mld_addr, low_addr, high_addr]) = self.allocate_addresses() else {
                self.failure = "无法分配独立的 MLO 与链路地址，未更改配置".to_string();
                return false;
            };
            let (Some(low_idx), Some(src_idx)) = (self.plan.low_ap_idx, self.plan.source_ap_idx)
            else {
                return false;
            };
            let orig_ssid = if !self.plan.target_ssid.is_empty() {
                self.plan.target_ssid.clone()
            } else {
                self.plan.snapshot_doc.sections[src_idx]
                    .get_option("ssid")
                    .unwrap_or("")
                    .to_string()
            };
            let orig_key = if !self.plan.target_key.is_empty() {
                self.plan.target_key.clone()
            } else {
                self.plan.snapshot_doc.sections[src_idx]
                    .get_option("key")
                    .unwrap_or("")
                    .to_string()
            };

            // Preserve the two original AP blocks in their original file order.
            let mut aps_str = String::new();
            let mut ap_count = 0usize;
            for (idx, sec) in self.plan.snapshot_doc.sections.iter().enumerate() {
                if idx == low_idx || idx == src_idx {
                    if ap_count > 0 {
                        aps_str.push('\n');
                    }
                    aps_str.push_str(&UciDoc::export_section(sec));
                    ap_count += 1;
                }
            }
            if ap_count != 2 {
                return false;
            }
            self.aps_bytes = aps_str.into_bytes();

            // Build candidate document removing the 2 primary AP sections and appending zte_wifi7_mlo.
            let mut remaining = UciDoc::default();
            for (idx, sec) in self.plan.snapshot_doc.sections.iter().enumerate() {
                if idx == low_idx || idx == src_idx {
                    continue;
                }
                let mut sec = sec.clone();
                // MT7993 single-wiphy concurrent ACS can kill the 5 GHz link and stall 2.4 GHz.
                // Pin missing/'auto'/'0' channel on MLD radios to safe non-DFS fixed channels
                // and set background_radar='0' on CN EHT160 channel 36.
                if sec.stype == "wifi-device" {
                    if sec.id() == self.plan.high_dev {
                        if let Some(ref pinned) = self.plan.pin_high_channel {
                            set_section_option(&mut sec, "channel", pinned);
                        }
                        if self.plan.pin_high_bg_radar_zero {
                            set_section_option(&mut sec, "background_radar", "0");
                        }
                    } else if sec.id() == self.plan.low_dev {
                        if let Some(ref pinned) = self.plan.pin_low_channel {
                            set_section_option(&mut sec, "channel", pinned);
                        }
                    }
                } else if sec.stype == "wifi-iface" && self.plan.opts.disable_80211r {
                    let has_11r = is_uci_bool_enabled(sec.get_option("ieee80211r"))
                        || sec.option_keys().any(is_ft_option);
                    if has_11r {
                        scrub_ft_options(&mut sec);
                    }
                }
                remaining.sections.push(sec);
            }
            let mut cand = remaining.export_all();
            let quoted_ssid = uci_quote(&orig_ssid);
            let quoted_key = uci_quote(&orig_key);

            let target_enc = if self.plan.target_encryption == "sae-compat" {
                "sae-compat"
            } else {
                "sae"
            };
            // `sae-compat` keeps primary RSN IE at ieee80211w=0 for legacy WPA2 compatibility
            // while OpenWrt `ap.uc` enforces rsn_override_mfp=2 / rsn_override_mfp_2=2 for WPA3/MLO.
            let target_11w = if target_enc == "sae-compat" { "0" } else { "2" };

            cand.push_str(&format!(
                "\nconfig wifi-iface '{SECTION}'\n\
                 \toption zte_owner '{OWNER}'\n\
                 \toption ifname '{IFNAME}'\n\
                 \tlist device '{}'\n\
                 \tlist device '{}'\n\
                 \toption macaddr '{mld_addr}'\n\
                 \tlist radio_macaddr '{low_addr}'\n\
                 \tlist radio_macaddr '{high_addr}'\n\
                 \toption mode 'ap'\n\
                 \toption network 'lan'\n\
                 \toption mlo '1'\n\
                 \toption ssid {quoted_ssid}\n\
                 \toption encryption '{target_enc}'\n\
                 \toption key {quoted_key}\n\
                 \toption ieee80211w '{target_11w}'\n\
                 \toption ieee80211r '0'\n\
                 \toption gcmp256 '1'\n\
                 \toption sae_ext_key '1'\n\
                 \toption disabled '0'\n",
                self.plan.low_dev, self.plan.high_dev
            ));
            for (opt, val) in &self.plan.copy_opts {
                cand.push_str(&format!("\toption {opt} '{}'\n", val));
            }

            // Round-trip verify candidate UCI syntax, MLO critical fields, and preserved APs.
            let Ok(parsed_cand) = UciDoc::parse_strict(&cand) else {
                return false;
            };
            let Some(mlo_sec) = parsed_cand.section_by_name(SECTION) else {
                return false;
            };
            let expected_devs = format!("{} {}", self.plan.low_dev, self.plan.high_dev);
            let expected_rmacs = format!("{low_addr} {high_addr}");
            if mlo_sec.get_str_joined("device").as_deref() != Some(expected_devs.as_str())
                || mlo_sec.get_option("macaddr") != Some(mld_addr.as_str())
                || mlo_sec.get_str_joined("radio_macaddr").as_deref()
                    != Some(expected_rmacs.as_str())
                || mlo_sec.get_option("ssid") != Some(orig_ssid.as_str())
                || mlo_sec.get_option("key") != Some(orig_key.as_str())
                || mlo_sec.get_option("encryption") != Some(target_enc)
                || mlo_sec.get_option("ieee80211w") != Some(target_11w)
                || mlo_sec.get_option("ieee80211r") != Some("0")
                || mlo_sec.get_entry("ieee80211v").is_some()
            {
                return false;
            }
            if !verify_preserved_aps_in_doc(
                &self.plan.snapshot_doc,
                &self.plan.preserved_ap_indices,
                &parsed_cand,
            ) {
                self.failure = "保留的额外热点在候选配置中校验失败，未更改配置".to_string();
                return false;
            }

            // Prepare auxiliary config edits (zte_roam / zmesh / zte_mesh), including
            // zmesh.global.mlo_enable='1' (rolled back from memory on failure).
            match prepare_side_edits(self.plan.opts.disable_80211r, true, None) {
                Ok((edits, warn_opt)) => {
                    self.side_edits = edits;
                    if let Some(w) = warn_opt {
                        self.append_warning(&w);
                    }
                }
                Err(msg) => {
                    self.failure = msg;
                    return false;
                }
            }

            if self.plan.stale_backup_present && !quarantine_backup_dir() {
                self.failure = "无法隔离残留恢复快照，未更改配置".to_string();
                return false;
            }

            self.candidate_bytes = cand.into_bytes();
            return self.save_backup(mlo_sec);
        }

        if self.state.legacy {
            let mut doc = self.plan.snapshot_doc.clone();
            doc.sections.retain(|s| s.name.as_deref() != Some(SECTION));
            let cand = doc.export_all();
            if UciDoc::parse_strict(&cand).is_err() {
                return false;
            }
            match prepare_side_edits(false, false, None) {
                Ok((edits, warn_opt)) => {
                    self.side_edits = edits;
                    if let Some(w) = warn_opt {
                        self.append_warning(&w);
                    }
                }
                Err(msg) => {
                    self.failure = msg;
                    return false;
                }
            }
            self.candidate_bytes = cand.into_bytes();
            return true;
        }

        // Disable requires strictly valid managed MLD identity.
        let Some(cur_sec) = self.plan.snapshot_doc.section_by_name(SECTION).cloned() else {
            return false;
        };
        if cur_sec.get_option("zte_owner") != Some(OWNER) || !Self::is_mlo_ap(&cur_sec) {
            return false;
        }

        let intact = Self::intact_snapshot();
        let backup = resolve_path(BACKUP_DIR);
        let mut kept_creds: Option<(&str, &str, &str)> = None;
        let cand_bytes = if intact {
            let Ok(manifest_bytes) = fs::read(backup.join("manifest")) else {
                return false;
            };
            self.saved_manifest = Some(manifest_bytes);

            let cur_hash = sha256_hex(&self.plan.snapshot_bytes);
            let stored_enabled = fs::read_to_string(backup.join("enabled")).unwrap_or_default();
            let creds_changed = snapshot_creds_differ(&backup, &cur_sec);
            if creds_changed && self.plan.opts.keep_current_creds {
                let preferred = read_backup_ap_names(&backup, &self.plan.snapshot_doc);
                match self.build_split_candidate(&cur_sec, preferred) {
                    Ok((bytes, ids)) => {
                        self.plan.restored_ap_ids = Some(ids);
                        kept_creds = Some((
                            cur_sec.get_option("ssid").unwrap_or(""),
                            cur_sec.get_option("key").unwrap_or(""),
                            cur_sec.get_option("encryption").unwrap_or("sae"),
                        ));
                        bytes
                    }
                    Err(msg) => { self.failure = msg; return false; }
                }
            } else if cur_hash == stored_enabled.trim() {
                let Ok(orig) = fs::read(backup.join("original")) else { return false; };
                if let Ok(orig_doc) = std::str::from_utf8(&orig).map_err(|_| ()).and_then(|s| UciDoc::parse_strict(s).map_err(|_| ())) {
                    self.plan.restored_ap_ids = find_snapshot_restored_pair(&backup, &orig_doc);
                }
                orig
            } else {
                // Preserve independent edits by removing managed MLD and re-appending original APs.
                let mut merged = self.plan.snapshot_doc.clone();
                merged.sections.retain(|s| s.name.as_deref() != Some(SECTION));
                let mut used_names: HashSet<String> = merged.sections.iter().filter_map(|s| s.name.clone()).collect();
                let Ok(aps_text) = fs::read_to_string(backup.join("aps")) else { return false; };
                let Ok(restored_doc) = UciDoc::parse_strict(&aps_text) else { return false; };
                let base_len = merged.sections.len();
                let (mut id2, mut id5, mut idx2, mut idx5, mut appended) = (None, None, None, None, String::new());
                for (seq, orig_sec) in restored_doc.sections_by_type("wifi-iface").enumerate() {
                    let mut sec = orig_sec.clone();
                    if let Some(ref name) = sec.name {
                        let chosen = if used_names.contains(name) { alloc_unique_section_name(&used_names, name) } else { name.clone() };
                        used_names.insert(chosen.clone());
                        sec.name = Some(chosen);
                    }
                    let band = sec.get_option("device").and_then(|d| merged.section_by_id(d)).and_then(|d| d.get_option("band"));
                    match band {
                        Some("2g") => { idx2 = Some(base_len + seq); id2 = sec.name.clone(); }
                        Some("5g") => { idx5 = Some(base_len + seq); id5 = sec.name.clone(); }
                        _ => {}
                    }
                    if !appended.is_empty() { appended.push('\n'); }
                    appended.push_str(&UciDoc::export_section(&sec));
                }
                if let (Some(a), Some(b)) = (id2, id5) { self.plan.restored_ap_ids = Some([a, b]); }
                else if let (Some(a), Some(b)) = (idx2, idx5) { self.plan.restored_ap_indices = Some([a, b]); }
                let mut out = merged.export_all();
                if !out.is_empty() { if !out.ends_with('\n') { out.push('\n'); } out.push('\n'); }
                out.push_str(&appended);
                out.into_bytes()
            }
        } else {
            // Snapshot missing or corrupted: safely split managed MLD into two normal APs.
            match self.build_split_candidate(&cur_sec, None) {
                Ok((bytes, ids)) => {
                    self.plan.restored_ap_ids = Some(ids);
                    kept_creds = Some((
                        cur_sec.get_option("ssid").unwrap_or(""),
                        cur_sec.get_option("key").unwrap_or(""),
                        cur_sec.get_option("encryption").unwrap_or("sae"),
                    ));
                    bytes
                }
                Err(msg) => {
                    self.failure = msg;
                    return false;
                }
            }
        };

        let Ok(cand_str) = std::str::from_utf8(&cand_bytes) else {
            return false;
        };
        let Ok(parsed) = UciDoc::parse_strict(cand_str) else {
            return false;
        };
        if parsed.section_by_name(SECTION).is_some() {
            return false;
        }
        match prepare_side_edits(false, false, kept_creds) {
            Ok((edits, warn_opt)) => {
                self.side_edits = edits;
                if let Some(w) = warn_opt {
                    self.append_warning(&w);
                }
            }
            Err(msg) => {
                self.failure = msg;
                return false;
            }
        }
        self.candidate_bytes = cand_bytes;
        true
    }

    fn build_split_candidate(
        &self,
        cur_sec: &UciOrderedSection,
        preferred_names: Option<(Option<String>, Option<String>)>,
    ) -> Result<(Vec<u8>, [String; 2]), String> {
        let (low_dev, high_dev) = validate_split_eligible(&self.plan.snapshot_doc, cur_sec)?;
        let [addr_2g, addr_5g] = self
            .allocate_split_addresses(cur_sec)
            .ok_or_else(|| "无法为拆分后的双频热点分配独立合法 BSSID".to_string())?;

        let mut base_doc = self.plan.snapshot_doc.clone();
        base_doc
            .sections
            .retain(|s| s.name.as_deref() != Some(SECTION));
        let mut used_names: HashSet<String> = base_doc
            .sections
            .iter()
            .filter_map(|s| s.name.clone())
            .collect();

        let base_2g = preferred_names
            .as_ref()
            .and_then(|(p2, _)| p2.clone())
            .unwrap_or_else(|| format!("default_{low_dev}"));
        let base_5g = preferred_names
            .as_ref()
            .and_then(|(_, p5)| p5.clone())
            .unwrap_or_else(|| format!("default_{high_dev}"));

        let name_2g = alloc_unique_section_name(&used_names, &base_2g);
        used_names.insert(name_2g.clone());
        let ap2 = build_split_ap_section(&name_2g, &low_dev, &addr_2g, cur_sec)?;
        let name_5g = alloc_unique_section_name(&used_names, &base_5g);
        let ap5 = build_split_ap_section(&name_5g, &high_dev, &addr_5g, cur_sec)?;

        let mut out = base_doc.export_all();
        if !out.is_empty() && !out.ends_with('\n') {
            out.push('\n');
        }
        if !out.is_empty() {
            out.push('\n');
        }
        out.push_str(&UciDoc::export_section(&ap2));
        out.push('\n');
        out.push_str(&UciDoc::export_section(&ap5));

        let parsed = UciDoc::parse_strict(&out)
            .map_err(|_| "拆分后的无线配置语法校验失败".to_string())?;
        if parsed.section_by_name(SECTION).is_some()
            || parsed.section_by_name(&name_2g).is_none()
            || parsed.section_by_name(&name_5g).is_none()
        {
            return Err("拆分后的无线配置完整性校验失败".to_string());
        }
        Ok((out.into_bytes(), [name_2g, name_5g]))
    }

    fn allocate_split_addresses(&self, cur_sec: &UciOrderedSection) -> Option<[String; 2]> {
        let [m0, m1, _] =
            self.allocate_macs_for_section(cur_sec, &format!("{OWNER}:split"), true)?;
        Some([m0, m1])
    }
}

pub(super) fn resolve_lowlat_copy_opts(
    src_sec: &UciOrderedSection,
    low_sec: &UciOrderedSection,
) -> Result<Vec<(String, String)>, &'static str> {
    let mut out = Vec::with_capacity(2);

    let dtim_src = src_sec.get_str_joined("dtim_period").unwrap_or_default();
    let dtim_low = low_sec.get_str_joined("dtim_period").unwrap_or_default();
    let p_src = if dtim_src.is_empty() {
        None
    } else {
        let Some(n) = parse_dtim_period(&dtim_src) else {
            return Err("存在不支持的热点选项值");
        };
        Some(n)
    };
    let p_low = if dtim_low.is_empty() {
        None
    } else {
        let Some(n) = parse_dtim_period(&dtim_low) else {
            return Err("存在不支持的热点选项值");
        };
        Some(n)
    };
    let resolved_dtim = match (p_src, p_low) {
        (None, None) => "1".to_string(),
        (Some(n), None) | (None, Some(n)) => n.to_string(),
        (Some(n5), Some(n2)) if n5 == n2 => n5.to_string(),
        (Some(_), Some(_)) => {
            return Err("两路热点的 DTIM 周期或 U-APSD 选项不一致，无法无损合并");
        }
    };
    out.push(("dtim_period".to_string(), resolved_dtim));

    let u_src = extract_ap_uapsd(src_sec)?;
    let u_low = extract_ap_uapsd(low_sec)?;
    match (u_src, u_low) {
        (None, None) => out.push(("uapsd".to_string(), "0".to_string())),
        (Some((k, v, _)), None) | (None, Some((k, v, _))) => out.push((k, v)),
        (Some((k5, v5, b5)), Some((_, _, b2))) if b5 == b2 => out.push((k5, v5)),
        (Some(_), Some(_)) => {
            return Err("两路热点的 DTIM 周期或 U-APSD 选项不一致，无法无损合并");
        }
    }

    Ok(out)
}

fn is_auto_or_empty_channel(raw: &str) -> bool {
    let t = raw.trim();
    t.is_empty() || t.eq_ignore_ascii_case("auto") || t == "0"
}

fn set_section_option(sec: &mut UciOrderedSection, key: &str, val: &str) {
    sec.entries.retain(|entry| entry.key != key);
    sec.entries.push(UciEntry { key: key.into(), value: UciValue::Option(val.into()) });
}

fn scrub_ft_options(sec: &mut UciOrderedSection) {
    set_section_option(sec, "ieee80211r", "0");
    sec.entries.retain(|e| !is_ft_option(&e.key));
}

fn effective_bss_transition(sec: &UciOrderedSection) -> Result<Option<bool>, &'static str> {
    let parse = |k: &str| -> Result<Option<bool>, &'static str> {
        let raw = sec.get_str_joined(k).unwrap_or_default();
        if raw.is_empty() { Ok(None) } else { normalize_uci_bool(&raw).map(Some).ok_or("存在不支持的热点选项值") }
    };
    match (parse("bss_transition")?, parse("ieee80211v")?) {
        (None, None) => Ok(None),
        (Some(b), None) | (None, Some(b)) => Ok(Some(b)),
        (Some(a), Some(b)) if a == b => Ok(Some(a)),
        _ => Err("同一热点的 ieee80211v 与 bss_transition 选项存在冲突，无法无损合并"),
    }
}

fn primary_ap_priority(sec: &UciOrderedSection, radio_name: &str) -> Option<u8> {
    let is_true = |k: &str| normalize_uci_bool(sec.get_option(k).unwrap_or("")) == Some(true);
    let name = sec.name.as_deref().unwrap_or("");
    let role = sec.get_option("zte_role").or_else(|| sec.get_option("zmesh_role")).unwrap_or("").trim().to_ascii_lowercase();
    if sec.stype != "wifi-iface" || !sec.is_enabled() || sec.get_option("mode") != Some("ap") || sec.get_option("network") != Some("lan")
        || is_true("zmesh_suspended") || is_true("isolate") || is_true("guest") || is_true("backhaul") || sec.get_option("multi_ap") == Some("1")
        || is_excluded_primary_name(name) || matches!(role.as_str(), "guest" | "iot" | "extra" | "backhaul")
    {
        return None;
    }
    if is_true("zte_primary") || is_true("zmesh_primary") || role == "primary" { return Some(4); }
    if name == format!("zmesh_ap_{radio_name}") || name.starts_with("zmesh_ap_") { return Some(3); }
    if name == format!("default_{radio_name}") { return Some(2); }
    Some(1)
}

pub(super) fn select_primary_ap_pair(doc: &UciDoc, low_dev: &str, high_dev: &str) -> Result<(usize, usize), String> {
    let pick = |radio: &str, label: &str| -> Result<usize, String> {
        let (mut best_prio, mut best_idx, mut tied) = (0u8, None, false);
        for (idx, sec) in doc.sections.iter().enumerate() {
            if sec.stype != "wifi-iface" || sec.get_str_joined("device").as_deref() != Some(radio) { continue; }
            let Some(prio) = primary_ap_priority(sec, radio) else { continue };
            if prio > best_prio { best_prio = prio; best_idx = Some(idx); tied = false; }
            else if prio == best_prio { tied = true; }
        }
        if tied { return Err(format!("{label} 有多个候选主热点，无法唯一判定")); }
        best_idx.ok_or_else(|| "需启用一对接入 LAN 的 2.4 GHz 和 5 GHz 主热点".to_string())
    };
    Ok((pick(low_dev, "2.4 GHz")?, pick(high_dev, "5 GHz")?))
}

pub(super) fn find_eht_radio_pair(doc: &UciDoc) -> Option<(String, String)> {
    let (mut low, mut high) = (None, None);
    for dev in doc.sections_by_type("wifi-device").filter(|d| d.is_enabled() && d.get_option("type") == Some("mac80211")) {
        match dev.get_option("band") {
            Some("2g") if low.is_none() => low = Some(dev.id().to_string()),
            Some("5g") if high.is_none() => high = Some(dev.id().to_string()),
            _ => {}
        }
    }
    Some((low?, high?))
}

fn validate_split_eligible(doc: &UciDoc, sec: &UciOrderedSection) -> Result<(String, String), String> {
    if sec.name.as_deref() != Some(SECTION) || sec.get_option("zte_owner") != Some(OWNER)
        || sec.get_option("ifname") != Some(IFNAME) || sec.get_option("mode") != Some("ap") || sec.get_option("mlo") != Some("1")
    {
        return Err("受管 MLO 身份校验失败，已停止自动拆分".to_string());
    }
    let devices = sec.get_str_joined("device").ok_or("受管 MLO 缺少射频绑定，无法安全拆分")?;
    let dev_ids: Vec<&str> = devices.split_ascii_whitespace().collect();
    if dev_ids.len() != 2 || dev_ids[0] == dev_ids[1] {
        return Err("受管 MLO 射频绑定异常，无法安全拆分".to_string());
    }
    let (mut low_dev, mut high_dev) = (None, None);
    for id in dev_ids {
        let radio = doc.section_by_id(id).filter(|r| r.stype == "wifi-device")
            .ok_or_else(|| format!("受管 MLO 引用的射频 {id} 不存在，无法安全拆分"))?;
        if !radio.is_enabled() { return Err(format!("受管 MLO 绑定的射频 {id} 已禁用，无法安全拆分")); }
        if radio.get_option("type") != Some("mac80211") { return Err(format!("受管 MLO 绑定的射频 {id} 类型异常，无法安全拆分")); }
        let band = match radio.get_option("band") { Some(b @ ("2g" | "5g")) => b, _ => return Err("受管 MLO 未同时绑定有效的 2.4G 和 5G 射频".to_string()) };
        resolve_and_validate_radio_channel(band, radio.get_option("htmode").unwrap_or(if band == "2g" { "EHT40" } else { "EHT160" }), radio.get_option("country").unwrap_or("CN"), radio.get_option("channel").unwrap_or(""))?;
        if band == "2g" { low_dev = Some(id.to_string()); } else { high_dev = Some(id.to_string()); }
    }
    let (Some(low), Some(high)) = (low_dev, high_dev) else { return Err("受管 MLO 未同时绑定有效的 2.4G 和 5G 射频".to_string()) };
    if sec.get_option("network") != Some("lan") { return Err("受管 MLO 未接入 lan 网络，无法安全拆分".to_string()); }
    let (ssid, key, enc) = (sec.get_option("ssid").unwrap_or(""), sec.get_option("key").unwrap_or(""), sec.get_option("encryption").unwrap_or(""));
    if ssid.is_empty() || ssid.len() > 32 || has_control_bytes(ssid) || !(8..=63).contains(&key.len()) || has_control_bytes(key) || !is_single_line_option(sec, "ssid") || !is_single_line_option(sec, "key") {
        return Err("受管 MLO 当前名称或密码异常，无法安全拆分".to_string());
    }
    if is_open_encryption(enc) || !is_supported_encryption(enc) {
        return Err("受管 MLO 当前加密方式不支持安全拆分（禁止降级为开放或 WPA2）".to_string());
    }
    Ok((low, high))
}

fn build_split_ap_section(name: &str, radio: &str, bssid: &str, mlo_sec: &UciOrderedSection) -> Result<UciOrderedSection, String> {
    let enc = mlo_sec.get_option("encryption").unwrap_or("sae");
    if !is_supported_encryption(enc) { return Err("受管 MLO 加密方式异常，拒绝降级拆分".to_string()); }
    let pmf = match enc {
        "sae-compat" => "0",
        "sae-mixed" | "sae-mixed+ccmp" | "psk3-mixed" => mlo_sec.get_option("ieee80211w").unwrap_or("1"),
        _ => "2",
    };
    let kv = |k: &str, v: &str| UciEntry { key: k.into(), value: UciValue::Option(v.into()) };
    let mut entries = vec![
        kv("device", radio), kv("mode", "ap"), kv("network", mlo_sec.get_option("network").unwrap_or("lan")),
        kv("macaddr", bssid), kv("ssid", mlo_sec.get_option("ssid").unwrap_or("")), kv("encryption", enc),
        kv("key", mlo_sec.get_option("key").unwrap_or("")), kv("ieee80211w", pmf), kv("disabled", "0"),
    ];
    if enc == "sae-compat" {
        entries.push(kv("gcmp256", "1"));
        entries.push(kv("sae_ext_key", "1"));
    }
    for opt in COPYABLE_OPTIONS.into_iter().chain(std::iter::once("ieee80211r")) {
        if let Some(val) = mlo_sec.get_option(opt) { entries.push(kv(opt, val)); }
    }
    Ok(UciOrderedSection { stype: "wifi-iface".into(), name: Some(name.into()), anon_id: String::new(), entries })
}

fn alloc_unique_section_name(used_names: &HashSet<String>, base: &str) -> String {
    if !used_names.contains(base) { return base.to_string(); }
    let cand0 = format!("{base}_mlo_split");
    if !used_names.contains(&cand0) { return cand0; }
    (1..=999u32).map(|i| format!("{base}_mlo_split_{i}")).find(|c| !used_names.contains(c)).unwrap_or_else(|| format!("{base}_split_fallback"))
}

fn snapshot_creds_differ(backup: &Path, cur_sec: &UciOrderedSection) -> bool {
    let (cur_ssid, cur_key) = (cur_sec.get_option("ssid").unwrap_or(""), cur_sec.get_option("key").unwrap_or(""));
    if let Ok(stored) = fs::read_to_string(backup.join(MERGED_CREDS_FILE)) {
        if !stored.trim().is_empty() && stored.trim() != merged_creds_digest(cur_ssid, cur_key) {
            return true;
        }
    }
    let Some(aps_doc) = fs::read_to_string(backup.join("aps")).ok().and_then(|s| UciDoc::parse_strict(&s).ok()) else { return false };
    let differs = aps_doc.sections_by_type("wifi-iface").any(|s| s.get_option("ssid").unwrap_or("") != cur_ssid || s.get_option("key").unwrap_or("") != cur_key);
    differs
}

fn read_backup_ap_names(backup: &Path, doc: &UciDoc) -> Option<(Option<String>, Option<String>)> {
    let aps_doc = UciDoc::parse_strict(&fs::read_to_string(backup.join("aps")).ok()?).ok()?;
    let (mut p2, mut p5) = (None, None);
    for sec in aps_doc.sections_by_type("wifi-iface") {
        let band = sec.get_option("device").and_then(|d| doc.section_by_id(d)).and_then(|r| r.get_option("band"));
        match band { Some("2g") => p2 = sec.name.clone(), Some("5g") => p5 = sec.name.clone(), _ => {} }
    }
    Some((p2, p5))
}

fn find_snapshot_restored_pair(backup: &Path, orig_doc: &UciDoc) -> Option<[String; 2]> {
    let (p2, p5) = read_backup_ap_names(backup, orig_doc)?;
    let (id2, id5) = (p2?, p5?);
    orig_doc.section_by_name(&id2)?;
    orig_doc.section_by_name(&id5)?;
    Some([id2, id5])
}

fn verify_preserved_aps_in_doc(orig_doc: &UciDoc, preserved_indices: &[usize], cand_doc: &UciDoc) -> bool {
    preserved_indices.iter().all(|&idx| {
        let Some(orig_sec) = orig_doc.sections.get(idx) else { return false };
        let found = match orig_sec.name {
            Some(ref name) => cand_doc.section_by_name(name),
            None => cand_doc.sections_by_type("wifi-iface").find(|c| c.name.is_none() && c.get_option("device") == orig_sec.get_option("device") && c.get_option("ssid") == orig_sec.get_option("ssid") && c.get_option("macaddr") == orig_sec.get_option("macaddr")),
        };
        found.is_some_and(|c| ["device", "mode", "network", "ssid", "key", "encryption", "disabled"].iter().all(|k| c.get_option(k) == orig_sec.get_option(k)))
    })
}

fn build_side_edit(abs_path: &str, set_kvs: &[(&str, &str)], del_k: Option<&str>) -> Result<Option<SideFileEdit>, String> {
    let path = resolve_path(abs_path);
    if !path.is_file() { return Ok(None); }
    let orig_bytes = fs::read(&path).map_err(|_| format!("无法读取 {abs_path}"))?;
    let mut updated = String::from_utf8(orig_bytes.clone()).map_err(|_| format!("配置文件 {abs_path} 不是有效 UTF-8"))?;
    for &(k, v) in set_kvs {
        updated = set_uci_global_option(&updated, k, v).map_err(|e| format!("更新 {abs_path} 失败：{e}"))?;
    }
    if let Some(dk) = del_k { updated = delete_uci_global_option(&updated, dk); }
    UciDoc::parse_strict(&updated).map_err(|_| format!("更新后的 {abs_path} 语法校验失败"))?;
    Ok((updated.as_bytes() != orig_bytes.as_slice()).then(|| SideFileEdit { path, orig_bytes, new_bytes: updated.into_bytes(), applied: false }))
}

fn prepare_side_edits(
    disable_80211r: bool,
    mlo_enable: bool,
    kept_creds: Option<(&str, &str, &str)>,
) -> Result<(Vec<SideFileEdit>, Option<String>), String> {
    let mut edits = Vec::new();
    let mut warn_msg = None;
    if disable_80211r {
        for (abs_path, del_k) in [(ZTE_ROAM_CFG, Some("ieee80211v")), (ZTE_MESH_CFG, None)] {
            if let Some(edit) = build_side_edit(abs_path, &[("ieee80211r", "0")], del_k)? { edits.push(edit); }
        }
    }
    let mlo_val = if mlo_enable { "1" } else { "0" };
    let mut zmesh_kvs: Vec<(&str, &str)> = if disable_80211r {
        vec![("roam_11r", "0"), ("mlo_enable", mlo_val)]
    } else {
        vec![("mlo_enable", mlo_val)]
    };
    if let Some((ssid, key, enc)) = kept_creds {
        if let Ok(text) = fs::read_to_string(resolve_path(ZMESH_CFG)) {
            if let Ok(doc) = UciDoc::parse_strict(&text) {
                if let Some(g) = doc.section_by_name("global").filter(|s| s.stype == "zmesh") {
                    zmesh_kvs.extend([
                        ("ssid", ssid),
                        ("passphrase", key),
                        ("key", key),
                        ("encryption", enc),
                    ]);
                    for (k5, v) in [
                        ("ssid_5g", ssid),
                        ("passphrase_5g", key),
                        ("key_5g", key),
                        ("encryption_5g", enc),
                    ] {
                        if g.get_entry(k5).is_some() {
                            zmesh_kvs.push((k5, v));
                        }
                    }
                }
            }
        }
    }
    match build_side_edit(ZMESH_CFG, &zmesh_kvs, None) {
        Ok(Some(edit)) => edits.push(edit),
        Ok(None) => {}
        Err(e) if disable_80211r => return Err(e),
        Err(e) => warn_msg = Some(format!("未同步 {ZMESH_CFG} 的 mlo_enable：{e}")),
    }
    Ok((edits, warn_msg))
}
