// SPDX-License-Identifier: GPL-2.0-only
//! Preinit MRU preload (`preinit-mru`) and Phase `early` steps (`S01`, `S02`, `E1`).

use std::fs;

use ferro_common::atomic_io;
use zte_pon_core::types::{parse_mac_str, pon_label};

use crate::env::{format_mac_colon, format_mac_hex, Env};

/// Idempotently add `zte_mru=1` to `/etc/modules.d/mt7996e` when `zte_mru=` is absent.
/// Respects explicit `zte_mru=0` or `zte_mru=1` and skips symlinks or multi-line anomalies.
/// Returns `Ok(true)` if the file was modified.
pub fn patch_mt7996e_mru(env: &Env) -> Result<bool, String> {
    if !env.is_regular_file("/etc/modules.d/mt7996e") {
        return Ok(false);
    }
    let path = env.path("/etc/modules.d/mt7996e");
    let text = fs::read_to_string(&path)
        .map_err(|e| format!("read /etc/modules.d/mt7996e failed: {e}"))?;

    let mut mt_lines = 0usize;
    let mut already_has_mru = false;
    let mut out_lines: Vec<String> = Vec::new();

    for raw_line in text.lines() {
        let line = raw_line.strip_suffix('\r').unwrap_or(raw_line);
        let code_part = match line.find('#') {
            Some(idx) => &line[..idx],
            None => line,
        };
        let mut tokens = code_part.split_whitespace();
        if tokens.next() == Some("mt7996e") {
            mt_lines += 1;
            if tokens.any(|tok| tok.starts_with("zte_mru=")) {
                already_has_mru = true;
            }
            if let Some(hash_idx) = line.find('#') {
                let head = line[..hash_idx].trim_end_matches([' ', '\t', '\r']);
                let tail = &line[hash_idx..];
                out_lines.push(format!("{head} zte_mru=1 {tail}"));
            } else {
                let head = line.trim_end_matches([' ', '\t', '\r']);
                out_lines.push(format!("{head} zte_mru=1"));
            }
        } else {
            out_lines.push(line.to_string());
        }
    }

    if already_has_mru || mt_lines != 1 {
        return Ok(false);
    }

    let mut rendered = out_lines.join("\n");
    rendered.push('\n');
    atomic_io::write_atomic_str(&path, &rendered, 0o644)
        .map_err(|e| format!("write /etc/modules.d/mt7996e failed: {e}"))?;
    Ok(true)
}

/// Preinit entry (`91_zte_mru`): prepare `/etc/modules.d/mt7996e` before `kmodloader`.
/// Never mutates `/etc/config/ferroos` or `/etc/config/system`.
pub fn run_preinit_mru(env: &Env, schema_version: u32) -> Result<bool, String> {
    if !env.is_g100_board() {
        return Ok(false);
    }
    if schema_version >= 12 {
        return Ok(false);
    }
    if let Ok(sys) = env.load_uci("system") {
        if sys.get("@system[0]", "g100s_mt7996e_mru_init") == Some("1") {
            return Ok(false);
        }
    }
    patch_mt7996e_mru(env)
}

/// S01 — `pon_legacy_consolidate`:
/// Losslessly migrate `/etc/config/zte-pon` + `pon.{omci,oam,line0*}` + `pon.main.pon_mac`
/// + `network.@device[name=pon].macaddr` -> `pon.main`.
/// Commits and readback-verifies `pon` BEFORE unlinking `/etc/config/zte-pon` or deleting
/// the `network` mirror! Never overwrites non-empty `pon.main.*` fields.
pub fn step_s01_pon_legacy_consolidate(env: &Env) -> Result<(), String> {
    let has_pon_cfg = env.exists("/etc/config/pon");
    let has_legacy_file = env.exists("/etc/config/zte-pon");
    if !has_pon_cfg && !has_legacy_file && !env.has_pon_hardware() {
        return Ok(());
    }

    let mut pon = env
        .load_uci_or_empty("pon")
        .map_err(|e| format!("S01 load pon failed: {e}"))?;
    pon.ensure_named_section("pon", "main");

    let mut verify_pairs: Vec<(String, String)> = Vec::new();

    // 1. One-time migration from retired /etc/config/zte-pon -> pon.main
    const LEGACY_FILE_MAP: &[(&str, &str)] = &[
        ("enabled", "enabled"),
        ("mode", "mode"),
        ("gemport", "gemport"),
        ("auto_calibrate", "auto_calibrate"),
        ("i2c_bus", "i2c_bus"),
        ("sn", "serial_number"),
        ("serial_number", "serial_number"),
        ("regid", "registration_id"),
        ("registration_id", "registration_id"),
        ("loid", "loid"),
        ("loid_password", "loid_password"),
        ("operator_id", "operator_id"),
        ("oam_operator", "oam_operator"),
        ("ctc_oui", "ctc_oui"),
        ("vendor_id", "vendor_id"),
        ("equipment_id", "equipment_id"),
        ("hardware_version", "hardware_version"),
        ("software_version", "software_version"),
        ("ge_ports", "ge_ports"),
        ("omcc_version", "omcc_version"),
        ("disable_enhanced_security", "disable_enhanced_security"),
        ("enh_sec_mode", "enh_sec_mode"),
        ("enh_sec_psk", "enh_sec_psk"),
        ("omci_tx_mode", "omci_tx_mode"),
        ("omci_ik_mode", "omci_ik_mode"),
        ("macaddr", "macaddr"),
        ("pon_mac", "pon_mac"),
    ];

    if has_legacy_file {
        let legacy = env
            .load_uci("zte-pon")
            .map_err(|e| format!("S01 load zte-pon failed: {e}"))?;
        let src_sec = if legacy.resolve_section("pon").is_some() {
            Some("pon")
        } else if legacy.resolve_section("@pon[0]").is_some() {
            Some("@pon[0]")
        } else {
            None
        };
        if let Some(sec_name) = src_sec {
            for &(src_key, dst_key) in LEGACY_FILE_MAP {
                if let Some(val) = legacy.get(sec_name, src_key).filter(|v| !v.is_empty()) {
                    let cur_empty = pon
                        .get("main", dst_key)
                        .map(str::is_empty)
                        .unwrap_or(true);
                    if cur_empty {
                        pon.set("main", dst_key, val);
                        if dst_key != "pon_mac" && dst_key != "macaddr" {
                            verify_pairs.push((dst_key.to_string(), val.to_string()));
                        }
                    }
                }
            }
        }
    }

    // 2. Consolidate legacy split sections (pon.omci / pon.oam / pon.line0*) into pon.main
    const SPLIT_SECTIONS: &[&str] = &["omci", "oam", "line0", "line0_omci", "line0_oam"];
    const SPLIT_KEYS: &[(&str, &str)] = &[
        ("enabled", "enabled"),
        ("mode", "mode"),
        ("serial_number", "serial_number"),
        ("sn", "serial_number"),
        ("registration_id", "registration_id"),
        ("regid", "registration_id"),
        ("omci_tx_mode", "omci_tx_mode"),
        ("omci_ik_mode", "omci_ik_mode"),
        ("omcc_version", "omcc_version"),
        ("vendor_id", "vendor_id"),
        ("equipment_id", "equipment_id"),
        ("hardware_version", "hardware_version"),
        ("software_version", "software_version"),
        ("operator_id", "operator_id"),
        ("loid", "loid"),
        ("loid_password", "loid_password"),
        ("disable_enhanced_security", "disable_enhanced_security"),
        ("enh_sec_mode", "enh_sec_mode"),
        ("enh_sec_psk", "enh_sec_psk"),
        ("operator", "oam_operator"),
        ("profile", "oam_operator"),
        ("ctc_oui", "ctc_oui"),
        ("ge_ports", "ge_ports"),
    ];

    for &old_sec in SPLIT_SECTIONS {
        if pon.section_by_name(old_sec).is_none() {
            continue;
        }
        let extracted: Vec<(String, String)> = SPLIT_KEYS
            .iter()
            .filter_map(|&(src_k, dst_k)| {
                let v = pon.get(old_sec, src_k).filter(|s| !s.is_empty())?;
                Some((dst_k.to_string(), v.to_string()))
            })
            .collect();
        for (dst_k, val) in extracted {
            let cur_empty = pon
                .get("main", &dst_k)
                .map(str::is_empty)
                .unwrap_or(true);
            if cur_empty {
                pon.set("main", &dst_k, &val);
                verify_pairs.push((dst_k, val));
            }
        }
        pon.delete_section(old_sec);
    }

    // 3. Consolidate PON MAC override (pon.main.pon_mac / network.@device[name=pon].macaddr -> pon.main.macaddr)
    let base_mac = env.read_factory_mac();
    let label_mac = base_mac.map(pon_label);
    let cur_mac_raw = pon.get("main", "macaddr").unwrap_or("").to_string();
    let old_mac_raw = pon.get("main", "pon_mac").unwrap_or("").to_string();

    let mut chosen_override: Option<String> = None;
    let mut mac_parse_error = false;
    let mut net_had_pon_mac = false;

    for raw in [cur_mac_raw.as_str(), old_mac_raw.as_str()] {
        if raw.is_empty() {
            continue;
        }
        match parse_mac_str(raw) {
            Some(m) => {
                if Some(m) != base_mac && Some(m) != label_mac {
                    chosen_override = Some(format_mac_colon(&m));
                    break;
                }
            }
            None => {
                mac_parse_error = true;
                break;
            }
        }
    }

    if !mac_parse_error && cur_mac_raw.is_empty() && old_mac_raw.is_empty() {
        if let Ok(net) = env.load_uci("network") {
            for sec in net.sections_of_type("device") {
                if sec.get("name") == Some("pon") {
                    if let Some(raw) = sec.get("macaddr").filter(|s| !s.is_empty()) {
                        net_had_pon_mac = true;
                        match parse_mac_str(raw) {
                            Some(m) => {
                                if Some(m) != base_mac && Some(m) != label_mac {
                                    chosen_override = Some(format_mac_colon(&m));
                                    break;
                                }
                            }
                            None => {
                                mac_parse_error = true;
                                break;
                            }
                        }
                    }
                }
            }
        }
    } else if !mac_parse_error {
        if let Ok(net) = env.load_uci("network") {
            net_had_pon_mac = net.sections_of_type("device").iter().any(|sec| {
                sec.get("name") == Some("pon") && sec.get("macaddr").is_some()
            });
        }
    }

    if !mac_parse_error {
        if let Some(ref clone) = chosen_override {
            let cur_norm = parse_mac_str(&cur_mac_raw).map(|m| format_mac_colon(&m));
            if cur_norm.as_deref() != Some(clone.as_str()) {
                pon.set("main", "macaddr", clone);
            }
            verify_pairs.push(("macaddr".to_string(), clone.clone()));
        } else if base_mac.is_some() && !cur_mac_raw.is_empty() {
            // Redundant factory base/label default stored as macaddr: clear it.
            pon.delete_option("main", "macaddr");
        }
        if !old_mac_raw.is_empty() {
            pon.delete_option("main", "pon_mac");
        }
    }

    // 4. Normalize pon.main.device
    let cur_dev = pon.get("main", "device").unwrap_or("").to_string();
    let detected_dev = env.find_pon_netdev().unwrap_or_else(|| "pon".to_string());
    let cur_dev_missing_sysfs = !cur_dev.is_empty()
        && !env.path(&format!("/sys/class/net/{cur_dev}")).is_dir()
        && env.path(&format!("/sys/class/net/{detected_dev}")).is_dir();
    if cur_dev.is_empty() || cur_dev == "line0" || cur_dev == "omci0" || cur_dev_missing_sysfs {
        pon.set("main", "device", &detected_dev);
        verify_pairs.push(("device".to_string(), detected_dev));
    }

    // 5. ATOMIC COMMIT + READBACK VERIFY BEFORE UNLINKING /etc/config/zte-pon OR NETWORK MIRROR!
    pon.save_if_dirty()
        .map_err(|e| format!("S01 commit pon failed (preserving legacy sources): {e}"))?;

    if has_legacy_file || !verify_pairs.is_empty() || net_had_pon_mac {
        let reloaded = env
            .load_uci("pon")
            .map_err(|e| format!("S01 readback pon failed (preserving legacy sources): {e}"))?;
        if reloaded.section_by_name("main").is_none() {
            return Err("S01 readback verification failed: pon.main missing".to_string());
        }
        for (k, expected) in &verify_pairs {
            if reloaded.get("main", k) != Some(expected.as_str()) {
                return Err(format!(
                    "S01 readback verification mismatch for pon.main.{k}: expected '{expected}'"
                ));
            }
        }
        for &old_sec in SPLIT_SECTIONS {
            if reloaded.section_by_name(old_sec).is_some() {
                return Err(format!(
                    "S01 readback verification failed: legacy pon.{old_sec} still exists"
                ));
            }
        }
    }

    // Safe to remove legacy /etc/config/zte-pon now that pon is committed and verified on disk.
    if has_legacy_file {
        let zte_pon_path = env.path("/etc/config/zte-pon");
        fs::remove_file(&zte_pon_path)
            .map_err(|e| format!("S01 unlink /etc/config/zte-pon failed: {e}"))?;
        if let Some(parent) = zte_pon_path.parent() {
            let _ = atomic_io::sync_dir(parent);
        }
    }

    // Retire legacy network.@device[name=pon].macaddr mirror after pon commit verified.
    if !mac_parse_error && net_had_pon_mac {
        if let Ok(mut net) = env.load_uci("network") {
            let specs: Vec<String> = net
                .sections_of_type("device")
                .iter()
                .enumerate()
                .filter_map(|(idx, sec)| {
                    if sec.get("name") == Some("pon") && sec.get("macaddr").is_some() {
                        Some(
                            sec.name()
                                .map(str::to_string)
                                .unwrap_or_else(|| format!("@device[{idx}]")),
                        )
                    } else {
                        None
                    }
                })
                .collect();
            for spec in specs {
                net.delete_option(&spec, "macaddr");
            }
            let _ = net.save_if_dirty();
        }
    }

    Ok(())
}

/// Check whether `val` matches OpenWrt's auto-generated Type 4 DUID-UUID (`0004<32-hex>`).
pub fn is_auto_duid_uuid(val: &str) -> bool {
    val.len() == 36
        && val.starts_with("0004")
        && val[4..].bytes().all(|b| b.is_ascii_hexdigit())
}

/// S02 — `duid_ll_from_factory`:
/// Set `network.globals.dhcp_default_duid="00030001<mac>"` from real factory MAC
/// (never freezing ephemeral `eth_hw_addr_random()` netdev MACs).
pub fn step_s02_duid_ll_from_factory(env: &Env) -> Result<(), String> {
    let mut net = env
        .load_uci_or_empty("network")
        .map_err(|e| format!("S02 load network failed: {e}"))?;
    let migrated = env
        .load_uci("system")
        .ok()
        .and_then(|s| s.get("@system[0]", "zte_duid_ll_migrated").map(str::to_string));

    let globals_spec = if net.resolve_section("globals").is_some() {
        "globals"
    } else if net.resolve_section("@globals[0]").is_some() {
        "@globals[0]"
    } else {
        "globals"
    };

    let cur = net
        .get(globals_spec, "dhcp_default_duid")
        .unwrap_or("")
        .to_string();

    let need_set = match cur.as_str() {
        "" | "auto" => true,
        other => migrated.as_deref() != Some("1") && is_auto_duid_uuid(other),
    };

    if need_set {
        if let Some(mac) = env.discover_duid_mac() {
            let duid = format!("00030001{}", format_mac_hex(&mac));
            if net.resolve_section(globals_spec).is_none() {
                net.ensure_named_section("globals", "globals");
            }
            net.set(globals_spec, "dhcp_default_duid", &duid);
            net.save_if_dirty()
                .map_err(|e| format!("S02 commit network failed: {e}"))?;
        }
    }

    Ok(())
}

/// Compute target hardware `compat_version` (`3.0` / `1.0` / `2.0`) from live `/proc/mtd` + DT.
pub fn compute_compat_version(env: &Env) -> Option<&'static str> {
    if !env.is_g100_board() {
        return None;
    }
    let mtd = env.read_to_string("/proc/mtd").unwrap_or_default();
    let mut has_ubi_1c00 = false;
    let mut has_rescue_0100 = false;
    let mut has_any_ubi = false;

    for line in mtd.lines() {
        let trimmed = line.trim();
        let Some((dev, rest)) = trimmed.split_once(':') else {
            continue;
        };
        if !dev.starts_with("mtd") || !dev[3..].bytes().all(|b| b.is_ascii_digit()) || dev.len() <= 3
        {
            continue;
        }
        let mut parts = rest.split_whitespace();
        let Some(size_hex) = parts.next() else {
            continue;
        };
        if !size_hex.bytes().all(|b| b.is_ascii_hexdigit()) {
            continue;
        }
        if trimmed.ends_with("\"ubi\"") {
            has_any_ubi = true;
            if size_hex.eq_ignore_ascii_case("1c000000") {
                has_ubi_1c00 = true;
            }
        } else if trimmed.ends_with("\"rescue\"") && size_hex.eq_ignore_ascii_case("01000000") {
            has_rescue_0100 = true;
        }
    }

    if has_ubi_1c00 && has_rescue_0100 {
        Some("3.0")
    } else if env.is_g100p_256m() {
        Some("1.0")
    } else if has_any_ubi {
        Some("2.0")
    } else {
        None
    }
}

/// Reconciler E1 — `compat_version_sync`:
/// Keep `system.@system[0].compat_version` aligned with live MTD/DT on firmware change or missing.
pub fn reconcile_e1_compat_version_sync(env: &Env, firmware_changed: bool) -> Result<bool, String> {
    if !env.exists("/etc/config/system") {
        return Ok(false);
    }
    let mut sys = env
        .load_uci("system")
        .map_err(|e| format!("E1 load system failed: {e}"))?;
    if sys.resolve_section("@system[0]").is_none() {
        return Ok(false);
    }
    let cur = sys.get("@system[0]", "compat_version").unwrap_or("");
    if !firmware_changed && !cur.is_empty() {
        return Ok(false);
    }
    let Some(target) = compute_compat_version(env) else {
        return Ok(false);
    };
    if cur == target {
        return Ok(false);
    }
    sys.set("@system[0]", "compat_version", target);
    sys.save_if_dirty()
        .map_err(|e| format!("E1 commit system failed: {e}"))
}
