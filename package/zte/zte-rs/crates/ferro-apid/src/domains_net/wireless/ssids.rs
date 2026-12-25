// SPDX-License-Identifier: GPL-2.0-only
//! Runtime `hostapd-*.conf` SSID discovery, `GET /api/wireless/ssids`,
//! UCI `wifi-iface` resolution, and live SSID CRUD mutation.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::Path;

use ferro_common::uci::UciPackage;
use zte_sys::json::JsonWriter;

use crate::http::{extract_json_bool, extract_json_string, HttpResponse};
use crate::infra::tx::{
    apply_sync_bundle, commit_timed_tx, ReloadHook, TxBundle, TxCommitResult, TxFileChange,
    DEFAULT_MIN_CONFIRM_MS,
};
use crate::infra::tx_schema::validate_wireless_uci;
use crate::receipt::HwProgrammed;
use crate::snapshot::{resolve_in_sysroot, BoardCapabilities};

use super::super::shared::{
    build_read_receipt, canonical_uci_ref, is_valid_netdev_name, is_valid_uci_section,
    is_valid_uci_value, parse_uci_file, write_board_header, UciSection,
};
use super::lock::{spawn_full_wifi_restart, try_lock_wifi_write, WIFI7_LOCK_PATH};
use super::mlo::{classify_wifi_iface_roles, is_managed_mlo_iface, section_is_mlo_iface};
use super::radios::{
    fetch_mru_status_json, probe_hostapd_candidates, push_unique_ifname, radio_band_ordinal,
};

/// Decode OpenWrt 25.12 `wifi-scripts` `ssid2=` value from `hostapd-*.conf`:
/// - quoted ASCII string (`ssid2="MySSID"`, unescaping `\"` and `\\`)
/// - even-length hex bytes (`ssid2=e79498e894973447`, UTF-8 decoded)
fn parse_hostapd_ssid2(raw: &str) -> Option<String> {
    let v = raw.trim();
    if v.is_empty() {
        return None;
    }
    if v.len() >= 2 && v.starts_with('"') && v.ends_with('"') {
        let inner = &v[1..v.len() - 1];
        let mut out = String::with_capacity(inner.len());
        let mut chars = inner.chars();
        while let Some(ch) = chars.next() {
            if ch == '\\' {
                match chars.next() {
                    Some('"') => out.push('"'),
                    Some('\\') => out.push('\\'),
                    Some(other) => {
                        out.push('\\');
                        out.push(other);
                    }
                    None => out.push('\\'),
                }
            } else {
                out.push(ch);
            }
        }
        return Some(out);
    }
    if v.len() % 2 == 0 && v.bytes().all(|b| b.is_ascii_hexdigit()) {
        let mut bytes = Vec::with_capacity(v.len() / 2);
        let raw_b = v.as_bytes();
        for pair in raw_b.chunks_exact(2) {
            let s = std::str::from_utf8(pair).ok()?;
            bytes.push(u8::from_str_radix(s, 16).ok()?);
        }
        return String::from_utf8(bytes).ok();
    }
    None
}

pub(super) fn parse_hostapd_runtime_ssid_conf(raw: &str, map: &mut BTreeMap<String, String>) {
    let mut cur_ifn: Option<String> = None;
    for line in raw.lines() {
        let t = line.trim();
        if t.is_empty() || t.starts_with('#') {
            continue;
        }
        if let Some(v) = t.strip_prefix("interface=").or_else(|| t.strip_prefix("bss=")) {
            let name = v.trim();
            cur_ifn = (!name.is_empty() && is_valid_netdev_name(name)).then(|| name.to_string());
        } else if let Some(v) = t.strip_prefix("ssid2=") {
            if let (Some(ref ifn), Some(decoded)) = (&cur_ifn, parse_hostapd_ssid2(v)) {
                map.entry(ifn.clone()).or_insert(decoded);
            }
        } else if let Some(v) = t.strip_prefix("ssid=") {
            if let Some(ref ifn) = cur_ifn {
                map.entry(ifn.clone()).or_insert_with(|| v.to_string());
            }
        }
    }
}

/// Discover runtime `ifname -> ssid` pairs from OpenWrt generated `hostapd-*.conf` files
/// (zero-fork direct file scan supporting multi-BSS `interface=` + `bss=` and `ssid=` / `ssid2=` blocks).
fn discover_hostapd_runtime_ssids(sysroot: Option<&Path>) -> BTreeMap<String, String> {
    let mut map: BTreeMap<String, String> = BTreeMap::new();
    for dir in ["/var/run", "/tmp/run", "/run"] {
        let p = resolve_in_sysroot(sysroot, dir);
        let Ok(rd) = fs::read_dir(&p) else {
            continue;
        };
        for ent in rd.flatten() {
            let fname = ent.file_name().to_string_lossy().to_string();
            if !fname.starts_with("hostapd") || !fname.ends_with(".conf") {
                continue;
            }
            let Ok(raw) = fs::read_to_string(ent.path()) else {
                continue;
            };
            parse_hostapd_runtime_ssid_conf(&raw, &mut map);
        }
    }
    map
}

/// Strict per-SSID candidate resolver (P1-2): never borrows another AP's status across BSSes,
/// keeps explicit `ifname` / MLO sections isolated, and matches runtime `hostapd-*.conf` SSIDs first.
pub(super) fn resolve_ssid_candidate_ifnames(
    radio_name: &str,
    band: Option<&str>,
    radio_idx: usize,
    ap_ord: usize,
    iface: &UciSection,
    runtime_ssids: &BTreeMap<String, String>,
    claimed: &BTreeSet<String>,
) -> Vec<String> {
    let mut cands = Vec::new();
    let want_ssid = iface.opt("ssid").filter(|s| !s.is_empty());
    let has_mismatch = |ifn: &str| -> bool {
        match (want_ssid, runtime_ssids.get(ifn)) {
            (Some(want), Some(live)) => live != want,
            _ => false,
        }
    };
    let is_mlo = iface.name == "zte_wifi7_mlo"
        || iface.opt_bool("mlo", false)
        || iface.opt("mld").is_some_and(|s| !s.is_empty())
        || iface.lists.get("device").is_some_and(|l| l.len() > 1);
    if is_mlo {
        for cand in [
            iface.opt("ifname").filter(|s| !s.is_empty()),
            iface.opt("mld").filter(|s| !s.is_empty()),
            Some("zte-mld0"),
        ] {
            if let Some(ifn) = cand {
                if !claimed.contains(ifn) && !has_mismatch(ifn) {
                    push_unique_ifname(&mut cands, ifn.to_string());
                }
            }
        }
        return cands;
    }
    if let Some(ifn) = iface.opt("ifname").filter(|s| !s.is_empty()) {
        if !claimed.contains(ifn) && !has_mismatch(ifn) {
            push_unique_ifname(&mut cands, ifn.to_string());
        }
        return cands;
    }
    let band_idx = radio_band_ordinal(radio_name, band, radio_idx);
    let pfx_single = format!("phy0.{band_idx}-ap");
    let pfx_multi = format!("phy{radio_idx}-ap");
    let pfx_band = format!("phy{band_idx}-ap");
    let pfx_full = format!("phy{radio_idx}.{band_idx}-ap");
    if let Some(want_ssid) = want_ssid {
        for (ifn, live_ssid) in runtime_ssids {
            if claimed.contains(ifn) {
                continue;
            }
            let band_match = ifn.starts_with(&pfx_single)
                || ifn.starts_with(&pfx_multi)
                || ifn.starts_with(&pfx_band)
                || ifn.starts_with(&pfx_full);
            if band_match && live_ssid == want_ssid {
                push_unique_ifname(&mut cands, ifn.clone());
                return cands;
            }
        }
    }
    for exact in [
        format!("phy0.{band_idx}-ap{ap_ord}"),
        format!("phy{radio_idx}-ap{ap_ord}"),
        format!("phy{band_idx}-ap{ap_ord}"),
        format!("phy{radio_idx}.{band_idx}-ap{ap_ord}"),
    ] {
        if !claimed.contains(&exact) && !has_mismatch(&exact) {
            push_unique_ifname(&mut cands, exact);
        }
    }
    if cands.is_empty() {
        let fb = format!("phy0.{band_idx}-ap{ap_ord}");
        if !claimed.contains(&fb) && !has_mismatch(&fb) {
            push_unique_ifname(&mut cands, fb);
        }
    }
    cands
}

pub fn handle_wireless_ssids_get(
    sysroot: Option<&Path>,
    board: &BoardCapabilities,
) -> HttpResponse {
    let uci = parse_uci_file(&resolve_in_sysroot(sysroot, "/etc/config/wireless"));
    let radios: Vec<&UciSection> = uci.iter().filter(|s| s.stype == "wifi-device").collect();
    let ifaces: Vec<(usize, &UciSection)> = uci
        .iter()
        .enumerate()
        .filter(|(_, s)| s.stype == "wifi-iface")
        .collect();
    let live_bands = crate::live_hw::fetch_live_wifi_bands(sysroot);
    let wifi7_json = crate::live_hw::fetch_wifi7_status_json(sysroot);
    if wifi7_json
        .as_deref()
        .is_some_and(|j| j.contains("\"pending\":true"))
    {
        crate::live_hw::invalidate_live_caches_for_pkg("wireless");
    }
    let mru_json = fetch_mru_status_json(sysroot);
    let runtime_ssids = discover_hostapd_runtime_ssids(sysroot);
    let receipt = build_read_receipt(
        board,
        !uci.is_empty(),
        HwProgrammed::NotApplicable,
        "SSID list parsed from /etc/config/wireless (keys strictly redacted)",
    );

    let roles = classify_wifi_iface_roles(&uci);
    let mut per_radio_ord: BTreeMap<String, usize> = BTreeMap::new();
    let mut claimed_ifnames: BTreeSet<String> = BTreeSet::new();
    let mut w = JsonWriter::with_capacity(2048);
    w.begin_obj();
    write_board_header(&mut w, board);
    w.key_arr("ssids");
    for (idx, (uci_idx, iface)) in ifaces.iter().enumerate() {
        let disabled = iface.opt_bool("disabled", false);
        let device_str = iface
            .opt("device")
            .map(|s| s.to_string())
            .or_else(|| iface.lists.get("device").map(|l| l.join(",")))
            .unwrap_or_else(|| "radio0".to_string());
        let primary_radio = device_str.split(',').next().unwrap_or("radio0");
        let is_ap = iface.opt("mode").unwrap_or("ap") == "ap";
        let is_mlo = section_is_mlo_iface(iface);
        let (ifname, ap_enabled, ready_state) = if !is_ap {
            let ifn = iface.opt("ifname").unwrap_or("").to_string();
            let st = if disabled { "DISABLED" } else { "NON_AP" };
            (ifn, false, st)
        } else {
            let ap_ord = if !disabled && !is_mlo {
                let entry = per_radio_ord.entry(primary_radio.to_string()).or_insert(0);
                let cur = *entry;
                *entry += 1;
                cur
            } else {
                0
            };
            let radio_pos = radios
                .iter()
                .position(|r| r.name == primary_radio)
                .unwrap_or(idx);
            let radio_band = radios.get(radio_pos).and_then(|r| r.opt("band"));
            let cands = resolve_ssid_candidate_ifnames(
                primary_radio,
                radio_band,
                radio_pos,
                ap_ord,
                iface,
                &runtime_ssids,
                &claimed_ifnames,
            );
            let (ifn, ok, st) = probe_hostapd_candidates(sysroot, &cands, disabled);
            if !disabled && !ifn.is_empty() {
                claimed_ifnames.insert(ifn.clone());
            }
            (ifn, ok, st)
        };
        let _ = &live_bands;
        let mld_str = iface
            .opt("mld")
            .map(|s| s.to_string())
            .unwrap_or_else(|| {
                if iface.opt_bool("mlo", false) {
                    ifname.clone()
                } else {
                    String::new()
                }
            });
        let uci_ref = canonical_uci_ref(&uci, *uci_idx);
        let (role, is_primary) = roles
            .get(*uci_idx)
            .copied()
            .unwrap_or(("extra", false));
        w.begin_obj();
        w.kv_str("name", &iface.name);
        w.kv_str("uci_section", &uci_ref);
        w.kv_str("device", &device_str);
        w.kv_str("ifname", &ifname);
        w.kv_str("ssid", iface.opt("ssid").unwrap_or(""));
        w.kv_str("mode", iface.opt("mode").unwrap_or("ap"));
        w.kv_str("network", iface.opt("network").unwrap_or("lan"));
        w.kv_str("encryption", iface.opt("encryption").unwrap_or("sae-mixed"));
        w.kv_bool("has_key", iface.opt("key").map(|k| !k.is_empty()).unwrap_or(false));
        w.kv_str("mld", &mld_str);
        w.kv_bool("mlo", iface.opt_bool("mlo", false) || !mld_str.is_empty());
        w.kv_bool("hidden", iface.opt_bool("hidden", false));
        w.kv_bool("isolate", iface.opt_bool("isolate", false));
        w.kv_bool("disabled", disabled);
        w.kv_bool("ap_enabled", ap_enabled);
        w.kv_str("ready_state", ready_state);
        let managed = role == "mlo";
        let readonly = matches!(role, "mlo" | "third_party_mlo");
        w.kv_str("role", role);
        w.kv_bool("is_primary", is_primary);
        w.kv_bool("readonly", readonly);
        w.kv_bool("managed", managed);
        w.end_obj();
    }
    w.end_arr();
    if let Some(ref w7) = wifi7_json {
        w.kv_raw("wifi7_live", w7);
    }
    if let Some(ref mj) = mru_json {
        w.kv_raw("mru_live", mj);
    }
    w.key("receipt");
    receipt.write_json(&mut w);
    w.end_obj();
    HttpResponse::json(200, w.into_string())
}

pub(super) fn resolve_wifi_iface_in_uci(
    uci: &[UciSection],
    name_opt: Option<&str>,
    ssid_opt: Option<&str>,
) -> Option<(usize, String)> {
    if let Some(req_name) = name_opt.filter(|s| !s.is_empty()) {
        // First pass: exact canonical UCI reference (`@wifi-iface[N]` or named section)
        for (idx, sec) in uci.iter().enumerate() {
            if sec.stype != "wifi-iface" {
                continue;
            }
            let uci_ref = canonical_uci_ref(uci, idx);
            if uci_ref == req_name {
                return Some((idx, uci_ref));
            }
        }
        // Second pass: unique named section or ifname match; NEVER return unresolved req_name!
        let mut hits: Vec<(usize, String)> = Vec::new();
        for (idx, sec) in uci.iter().enumerate() {
            if sec.stype != "wifi-iface" {
                continue;
            }
            if sec.name == req_name || sec.opt("ifname") == Some(req_name) {
                hits.push((idx, canonical_uci_ref(uci, idx)));
            }
        }
        if hits.len() == 1 {
            return hits.into_iter().next();
        }
        return None;
    }
    if let Some(ssid) = ssid_opt.filter(|s| !s.is_empty()) {
        let hits: Vec<(usize, String)> = uci
            .iter()
            .enumerate()
            .filter(|(_, sec)| sec.stype == "wifi-iface" && sec.opt("ssid") == Some(ssid))
            .map(|(idx, _)| (idx, canonical_uci_ref(uci, idx)))
            .collect();
        if hits.len() == 1 {
            return hits.into_iter().next();
        }
    }
    None
}

fn is_ssid_class_a(w_uci: &[UciSection], target_idx: usize, body: &str) -> bool {
    let roles = classify_wifi_iface_roles(w_uci);
    let (role, is_primary) = roles.get(target_idx).copied().unwrap_or(("extra", false));
    if is_primary || role == "primary" {
        return true;
    }
    let sec = &w_uci[target_idx];
    if matches!(role, "guest" | "iot" | "backhaul" | "extra")
        || sec.opt_bool("guest", false)
        || sec.opt_bool("isolate", false)
    {
        return false;
    }
    if sec.opt("mode").unwrap_or("ap") != "ap" {
        return false;
    }
    if sec.opt("network").unwrap_or("lan") == "lan" {
        return true;
    }
    extract_json_string(body, "network").as_deref() == Some("lan")
}

pub(super) fn apply_wireless_ssids_tx(
    body: &str,
    action: &str,
    sysroot: Option<&Path>,
    live: bool,
) -> Result<(bool, Option<TxCommitResult>), (u16, &'static str, String)> {
    let lock_path = resolve_in_sysroot(sysroot, WIFI7_LOCK_PATH);
    let _wifi_lock =
        try_lock_wifi_write(&lock_path, 250).map_err(|e| (409, "WIFI_BUSY", e))?;
    let name_opt = extract_json_string(body, "uci_section")
        .or_else(|| extract_json_string(body, "section"))
        .or_else(|| extract_json_string(body, "name"));
    let ssid_opt = extract_json_string(body, "ssid");
    let skip_reload = extract_json_bool(body, "skip_reload").unwrap_or(false);

    let root = sysroot.unwrap_or_else(|| Path::new("/"));
    let wireless_path = resolve_in_sysroot(sysroot, "/etc/config/wireless");
    let w_uci = parse_uci_file(&wireless_path);
    let mut pkg = UciPackage::load(root, "wireless")
        .map_err(|e| (500, "UCI_READ_ERROR", format!("读取 /etc/config/wireless 失败: {e}")))?;

    if action == "delete" {
        let (target_idx, sec_ref) =
            resolve_wifi_iface_in_uci(&w_uci, name_opt.as_deref(), ssid_opt.as_deref())
                .ok_or_else(|| (404, "SSID_NOT_FOUND", "target wifi-iface not found".to_string()))?;
        let target_sec = &w_uci[target_idx];
        if sec_ref == "zte_wifi7_mlo"
            || is_managed_mlo_iface(target_sec)
            || section_is_mlo_iface(target_sec)
        {
            return Err((
                409,
                "PROTECTED_MLO_IFACE",
                "受管或第三方 MLD 接口禁止通过通用热点 CRUD 删除，请通过 MLO 控制器或手动配置处理"
                    .to_string(),
            ));
        }
        let class_a = is_ssid_class_a(&w_uci, target_idx, body);
        pkg.delete_section(&sec_ref);

        let bundle = TxBundle::new("wireless_core")
            .with_file(TxFileChange::uci(
                "wireless",
                "/etc/config/wireless",
                pkg.render(),
                0,
            ))
            .with_hook(ReloadHook::Wireless)
            .with_min_confirm_ms(if live { DEFAULT_MIN_CONFIRM_MS } else { 0 });

        let reload_fn = || -> Result<(), String> {
            if live {
                crate::live_hw::invalidate_live_caches_for_pkg("wireless");
                if !skip_reload {
                    spawn_full_wifi_restart();
                }
            }
            Ok(())
        };

        return if class_a {
            let tx_res = commit_timed_tx(sysroot, &bundle, validate_wireless_uci, reload_fn)
                .map_err(|e| e.into_tuple())?;
            Ok((false, Some(tx_res)))
        } else {
            apply_sync_bundle(sysroot, &bundle, validate_wireless_uci, reload_fn)
                .map_err(|e| e.into_tuple())?;
            Ok((live, None))
        };
    }

    if action == "create"
        && (extract_json_string(body, "ifname").as_deref() == Some("zte-mld0")
            || extract_json_string(body, "mld").is_some_and(|s| !s.trim().is_empty()))
    {
        return Err((
            409,
            "PROTECTED_MLO_IFACE",
            "通用热点 CRUD 禁止创建 MLD/zte-mld0 接口，请通过 MLO 开关操作".to_string(),
        ));
    }

    let (existing_idx, sec_ref_planned, create_named) = if action == "create" {
        let custom = name_opt
            .as_deref()
            .filter(|s| is_valid_uci_section(s))
            .map(|s| s.to_string());
        if custom.as_deref() == Some("zte_wifi7_mlo") {
            return Err((
                409,
                "PROTECTED_MLO_IFACE",
                "保留接口名 zte_wifi7_mlo 由 MLO 控制器托管".to_string(),
            ));
        }
        if let Some(sec_name) = custom {
            if let Some(existing) = w_uci.iter().find(|s| s.name == sec_name) {
                if is_managed_mlo_iface(existing) || section_is_mlo_iface(existing) {
                    return Err((
                        409,
                        "PROTECTED_MLO_IFACE",
                        format!("目标接口 '{sec_name}' 为受管或第三方 MLD 接口，禁止覆盖创建"),
                    ));
                }
                return Err((
                    409,
                    "SECTION_EXISTS",
                    format!("目标配置节 '{sec_name}' 已存在，请使用 save 修改或更换名称"),
                ));
            }
            (None, Some(sec_name), true)
        } else {
            (None, None, false)
        }
    } else {
        let (idx, uref) =
            resolve_wifi_iface_in_uci(&w_uci, name_opt.as_deref(), ssid_opt.as_deref())
                .ok_or_else(|| (404, "SSID_NOT_FOUND", "target wifi-iface not found".to_string()))?;
        (Some(idx), Some(uref), false)
    };

    let existing_sec = existing_idx.map(|idx| &w_uci[idx]);
    let existing_is_mlo =
        existing_sec.is_some_and(|s| is_managed_mlo_iface(s) || section_is_mlo_iface(s));
    if existing_is_mlo {
        return Err((
            409,
            "PROTECTED_MLO_IFACE",
            "受管或第三方 MLD 接口为只读，禁止通过普通热点编辑器修改".to_string(),
        ));
    }
    let has_existing_key = existing_sec
        .and_then(|s| s.opt("key"))
        .is_some_and(|k| !k.is_empty());
    let req_mlo = extract_json_bool(body, "mlo").unwrap_or(false);

    let enc_opt = extract_json_string(body, "encryption");
    let key_opt = extract_json_string(body, "key");
    let eff_enc = enc_opt
        .as_deref()
        .or_else(|| existing_sec.and_then(|s| s.opt("encryption")))
        .unwrap_or(if req_mlo { "sae" } else { "sae-mixed" });

    // P0 MLO encryption guard: MLO requires pure WPA3-SAE (`sae`), NEVER `sae-mixed`/WPA2!
    if req_mlo && matches!(eff_enc, "sae-mixed" | "psk2" | "psk-mixed" | "psk2+ccmp") {
        return Err((
            400,
            "VALIDATION_ERROR",
            "Wi-Fi 7 MLO 网络必须使用 WPA3-SAE (sae) 加密，禁止写入 sae-mixed/WPA2".to_string(),
        ));
    }
    if req_mlo
        || extract_json_string(body, "ifname").as_deref() == Some("zte-mld0")
        || extract_json_string(body, "mld").is_some_and(|s| !s.trim().is_empty())
    {
        return Err((
            409,
            "PROTECTED_MLO_IFACE",
            "通用热点 CRUD 禁止创建或变更为 MLD 拓扑，请通过 MLO 开关操作".to_string(),
        ));
    }
    if let Some(ref dev_raw) = extract_json_string(body, "device") {
        let dev_count = dev_raw
            .split(|c: char| c == ',' || c.is_ascii_whitespace())
            .filter(|s| !s.trim().is_empty())
            .count();
        if dev_count > 1 {
            return Err((
                409,
                "PROTECTED_MLO_IFACE",
                "通用热点 CRUD 禁止写入多射频 MLD 设备列表".to_string(),
            ));
        }
    }
    if let Some(ref enc) = enc_opt {
        if !matches!(
            enc.as_str(),
            "sae" | "sae-compat" | "sae-mixed" | "psk2" | "psk-mixed" | "psk2+ccmp" | "none" | "owe"
        ) {
            return Err((
                400,
                "VALIDATION_ERROR",
                format!("不支持的 Wi-Fi 加密模式 '{enc}'"),
            ));
        }
    }

    // P0 Empty password guard when enabling/switching to encryption without an existing key
    if !matches!(eff_enc, "none" | "owe") {
        let provided_nonempty = key_opt.as_deref().is_some_and(|k| !k.is_empty());
        if !has_existing_key && !provided_nonempty {
            return Err((
                400,
                "VALIDATION_ERROR",
                "当前无线网络尚未设置密码，开启加密前请填写至少 8 位 Wi-Fi 密码".to_string(),
            ));
        }
        if let Some(ref k) = key_opt {
            if !k.is_empty() && (k.len() < 8 || !is_valid_uci_value(k)) {
                return Err((
                    400,
                    "VALIDATION_ERROR",
                    "Wi-Fi 密码长度至少为 8 位且不能包含控制字符".to_string(),
                ));
            }
        }
    }

    let class_a = match existing_idx {
        Some(idx) => is_ssid_class_a(&w_uci, idx, body),
        None => false,
    };

    let sec_ref = if action == "create" {
        if create_named {
            let name = sec_ref_planned.unwrap_or_default();
            pkg.ensure_named_section("wifi-iface", &name);
            name
        } else {
            let idx = pkg.add_unnamed_section("wifi-iface");
            format!("@wifi-iface[{idx}]")
        }
    } else {
        sec_ref_planned.unwrap_or_default()
    };

    if action == "create" {
        pkg.set(&sec_ref, "mode", "ap");
    }
    if let Some(dev_raw) = extract_json_string(body, "device") {
        if let Some(d) = dev_raw
            .split(|c: char| c == ',' || c.is_ascii_whitespace())
            .map(str::trim)
            .find(|s| !s.is_empty() && is_valid_uci_section(s))
        {
            pkg.set(&sec_ref, "device", d);
        }
    } else if action == "create" {
        let band = extract_json_string(body, "band").unwrap_or_default();
        let default_radio = if band == "2g" { "radio0" } else { "radio1" };
        pkg.set(&sec_ref, "device", default_radio);
    }

    if let Some(ref ssid) = ssid_opt {
        if !ssid.is_empty() && is_valid_uci_value(ssid) {
            pkg.set(&sec_ref, "ssid", ssid);
        }
    }
    if let Some(ref enc) = enc_opt {
        pkg.set(&sec_ref, "encryption", enc);
        if enc == "sae-compat" {
            pkg.set(&sec_ref, "ieee80211w", "0");
        } else if enc == "sae" {
            pkg.set(&sec_ref, "ieee80211w", "2");
            pkg.delete_option(&sec_ref, "gcmp256");
            pkg.delete_option(&sec_ref, "sae_ext_key");
        } else {
            pkg.delete_option(&sec_ref, "ieee80211w");
            pkg.delete_option(&sec_ref, "gcmp256");
            pkg.delete_option(&sec_ref, "sae_ext_key");
        }
        if enc == "none" || enc == "owe" {
            pkg.delete_option(&sec_ref, "key");
        }
    } else if action == "create" {
        pkg.set(
            &sec_ref,
            "encryption",
            if req_mlo { "sae" } else { "sae-mixed" },
        );
    }
    if let Some(ref key) = key_opt {
        if !key.is_empty() && is_valid_uci_value(key) && enc_opt.as_deref() != Some("none") {
            pkg.set(&sec_ref, "key", key);
        }
    }
    if let Some(net) = extract_json_string(body, "network") {
        if is_valid_uci_section(&net) {
            pkg.set(&sec_ref, "network", &net);
        }
    } else if action == "create" {
        pkg.set(&sec_ref, "network", "lan");
    }
    if let Some(hid) = extract_json_bool(body, "hidden") {
        pkg.set(&sec_ref, "hidden", if hid { "1" } else { "0" });
    }
    let isolate_opt = extract_json_bool(body, "isolate")
        .or_else(|| extract_json_bool(body, "guest").filter(|&g| g));
    if let Some(iso) = isolate_opt {
        pkg.set(&sec_ref, "isolate", if iso { "1" } else { "0" });
    }
    let disabled_opt = extract_json_bool(body, "disabled")
        .or_else(|| extract_json_bool(body, "enabled").map(|en| !en));
    if let Some(dis) = disabled_opt {
        pkg.set(&sec_ref, "disabled", if dis { "1" } else { "0" });
    }
    if let Some(mlo) = extract_json_bool(body, "mlo") {
        pkg.set(&sec_ref, "mlo", if mlo { "1" } else { "0" });
    }
    // NEVER write spurious `option mld` on OpenWrt 25.12 mt7996e (only clean up stale `mld` if present on MLO edit)
    if existing_is_mlo && existing_sec.and_then(|s| s.opt("mld")).is_some() {
        pkg.delete_option(&sec_ref, "mld");
    }

    let bundle = TxBundle::new("wireless_core")
        .with_file(TxFileChange::uci(
            "wireless",
            "/etc/config/wireless",
            pkg.render(),
            0,
        ))
        .with_hook(ReloadHook::Wireless)
        .with_min_confirm_ms(if live { DEFAULT_MIN_CONFIRM_MS } else { 0 });

    let reload_fn = || -> Result<(), String> {
        if live {
            crate::live_hw::invalidate_live_caches_for_pkg("wireless");
            if !skip_reload {
                spawn_full_wifi_restart();
            }
        }
        Ok(())
    };

    if class_a {
        let tx_res = commit_timed_tx(sysroot, &bundle, validate_wireless_uci, reload_fn)
            .map_err(|e| e.into_tuple())?;
        Ok((false, Some(tx_res)))
    } else {
        apply_sync_bundle(sysroot, &bundle, validate_wireless_uci, reload_fn)
            .map_err(|e| e.into_tuple())?;
        Ok((live, None))
    }
}
