// SPDX-License-Identifier: GPL-2.0-only
//! PON status, configuration, optical DDM, and hardware capability detection.

use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

use ferro_common::uci::UciPackage;
use zte_pon_core::uci_cfg::parse_factory_cache_str;
use zte_sys::json::JsonWriter;
use zte_sys::libc_ffi::monotonic_ms;

use crate::http::{extract_json_bool, extract_json_string, HttpRequest, HttpResponse};
use crate::infra::tx::{
    apply_sync_bundle, commit_timed_tx, ReloadHook, TxBundle, TxCommitResult, TxFileChange,
    DEFAULT_MIN_CONFIRM_MS,
};
use crate::infra::tx_schema::validate_pon_uci;
use crate::receipt::{
    EvidenceLevel, ExecutionStage, Freshness, HealthStatus, HwProgrammed, Receipt5D, SupportLevel,
};
use crate::snapshot::{resolve_in_sysroot, BoardCapabilities};

use super::shared::{
    build_write_receipt, extract_json_str_flex, extract_json_u64_flex, is_live_openwrt_host,
    is_valid_mac_or_empty, is_valid_netdev_name, is_valid_uci_section, is_valid_uci_value,
    json_key_is_explicit_clear, load_tsv_map, parse_uci_file, read_sys_str, save_tsv_map,
    write_board_header, UciSection,
};

fn is_hex_len(s: &str, expected_len: usize) -> bool {
    s.len() == expected_len && s.bytes().all(|b| b.is_ascii_hexdigit())
}

fn is_plausible_json_container(s: &str) -> bool {
    let t = s.trim();
    let valid_delims =
        (t.starts_with('{') && t.ends_with('}')) || (t.starts_with('[') && t.ends_with(']'));
    valid_delims
        && !t
            .bytes()
            .any(|b| b < 0x20 && !matches!(b, b'\n' | b'\r' | b'\t'))
}

pub fn has_pon_hardware_node(sysroot: Option<&Path>) -> bool {
    let dev_node = resolve_in_sysroot(sysroot, "/dev/zte-pon");
    let net_pon = resolve_in_sysroot(sysroot, "/sys/class/net/pon");
    let dbg_pon = resolve_in_sysroot(sysroot, "/sys/kernel/debug/zx279133_pon");
    if dev_node.exists() || net_pon.exists() || dbg_pon.exists() {
        return true;
    }
    if PON_DT_CANDIDATE_DIRS
        .iter()
        .any(|p| resolve_in_sysroot(sysroot, p).exists())
    {
        return true;
    }
    let mut uci = parse_uci_file(&resolve_in_sysroot(sysroot, "/etc/config/pon"));
    if uci.is_empty() {
        uci = parse_uci_file(&resolve_in_sysroot(sysroot, "/etc/config/zte_pon"));
    }
    if let Some(dev) = uci
        .iter()
        .find(|s| s.name == "main")
        .or_else(|| uci.first())
        .and_then(|s| s.opt("device"))
        .map(str::trim)
        .filter(|d| !d.is_empty() && is_valid_netdev_name(d))
    {
        if resolve_in_sysroot(sysroot, &format!("/sys/class/net/{dev}")).exists() {
            return true;
        }
    }
    false
}

const PON_DT_CANDIDATE_DIRS: &[&str] = &[
    "/sys/firmware/devicetree/base/soc/ethernet@19000000/pon",
    "/sys/firmware/devicetree/base/soc/nppt@19000000/pon",
    "/proc/device-tree/soc/ethernet@19000000/pon",
    "/proc/device-tree/soc/nppt@19000000/pon",
];

fn detect_pon_capabilities(
    sysroot: Option<&Path>,
    sec: Option<&UciSection>,
) -> (bool, bool, Vec<&'static str>) {
    let dt_dir = PON_DT_CANDIDATE_DIRS
        .iter()
        .map(|p| resolve_in_sysroot(sysroot, p))
        .find(|p| p.is_dir());

    let dual_bob = dt_dir
        .as_ref()
        .is_some_and(|d| d.join("zte,gpon-i2c").exists() || d.join("gpon-txp-gpios").exists());

    let is_n6 = zte_sys::pon::is_n6(&resolve_in_sysroot(sysroot, "/proc/device-tree/compatible"));

    let mut sym10g = is_n6
        || sec.and_then(|s| s.opt("symmetric_10g")) == Some("1")
        || dt_dir
            .as_ref()
            .is_some_and(|d| d.join("zte,symmetric-10g-bosa").exists());
    if !sym10g {
        if let Ok(calib) =
            fs::read_to_string(resolve_in_sysroot(sysroot, "/var/run/zte-pon-calib.state"))
                .or_else(|_| {
                    fs::read_to_string(resolve_in_sysroot(sysroot, "/tmp/zte-pon-calib.state"))
                })
        {
            for line in calib.lines() {
                if let Some((k, v)) = line.split_once('=') {
                    if k.trim() == "calib_chip" {
                        let chip = v.trim();
                        if chip == "GN28L96"
                            || chip.starts_with("GN28L98")
                            || chip.starts_with("HN28L99")
                            || chip.starts_with("UX3362")
                        {
                            sym10g = true;
                        }
                        break;
                    }
                }
            }
        }
    }

    if let Some(ref d) = dt_dir {
        if let Ok(raw) = fs::read(d.join("zte,supported-pon-modes")) {
            let mut modes = Vec::new();
            for chunk in raw.split(|&b| b == 0 || b == b',' || b.is_ascii_whitespace()) {
                if chunk.is_empty() {
                    continue;
                }
                if let Ok(tok) = std::str::from_utf8(chunk) {
                    if let Some(m) = zte_sys::pon::parse_mode(tok) {
                        let name = zte_sys::pon::mode_name(m);
                        if !modes.contains(&name) {
                            modes.push(name);
                        }
                    }
                }
            }
            if !modes.is_empty() {
                return (dual_bob, sym10g, modes);
            }
        }
    }

    if is_n6 {
        return (dual_bob, true, vec!["xgpon", "xgspon", "10gepon_sym"]);
    }

    let aux_epon = dt_dir
        .as_ref()
        .is_some_and(|d| d.join("zte,aux-bob-epon").exists());
    let mut modes = vec!["xgpon"];
    if dual_bob {
        modes.push("gpon");
    }
    if sym10g {
        modes.push("xgspon");
    }
    if dual_bob && aux_epon {
        modes.push("epon");
    }
    modes.push("10gepon_asym");
    if sym10g {
        modes.push("10gepon_sym");
    }
    (dual_bob, sym10g, modes)
}

fn read_pon_apply_state(sysroot: Option<&Path>) -> String {
    let raw = read_sys_str(&resolve_in_sysroot(sysroot, "/var/run/zte-pon-apply.state"));
    match raw.as_deref() {
        Some("pending") => "pending".to_string(),
        Some("failed") => "failed".to_string(),
        _ => "idle".to_string(),
    }
}

fn resolve_pon_staged_or_uci(
    persisted: &BTreeMap<String, String>,
    key: &str,
    uci_val: Option<&str>,
    default: &str,
) -> String {
    match persisted.get(key) {
        Some(v) if v == "__CLEARED__" => String::new(),
        Some(v) => v.clone(),
        None => uci_val.unwrap_or(default).to_string(),
    }
}

fn classify_enh_sec_psk_kind(raw: &str) -> &'static str {
    let t = raw.trim();
    if t.is_empty() {
        ""
    } else if t.eq_ignore_ascii_case("sn_sn") {
        "sn_sn"
    } else if t.eq_ignore_ascii_case("zero") {
        "zero"
    } else {
        "custom"
    }
}

fn normalize_oam_operator_token(raw: &str) -> Option<&'static str> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "ctc" | "ct" => Some("ctc"),
        "cmcc" | "cm" => Some("cmcc"),
        "cucc" | "cu" => Some("cucc"),
        "standard" | "std" => Some("standard"),
        _ => None,
    }
}

pub fn handle_wan_pon_get(
    sysroot: Option<&Path>,
    tx_state_dir: &Path,
    board: &BoardCapabilities,
) -> HttpResponse {
    let mut uci = parse_uci_file(&resolve_in_sysroot(sysroot, "/etc/config/pon"));
    if uci.is_empty() {
        uci = parse_uci_file(&resolve_in_sysroot(sysroot, "/etc/config/zte_pon"));
    }
    let persisted = load_tsv_map(&tx_state_dir.join("pon_state.tsv"));
    let sec = uci
        .iter()
        .find(|s| s.name == "main")
        .or_else(|| uci.first());
    let pon_hw = has_pon_hardware_node(sysroot);
    let runtime_json = fs::read_to_string(resolve_in_sysroot(sysroot, "/tmp/zte_pon_status.json")).ok();
    let live_pon = crate::live_hw::fetch_pon_detail(sysroot);

    let enabled = match persisted.get("enabled").map(String::as_str) {
        Some("1" | "true") => true,
        Some("0" | "false") => false,
        _ => sec.map(|s| s.opt_bool("enabled", true)).unwrap_or(true),
    };
    let mode = persisted
        .get("mode")
        .filter(|v| !v.is_empty() && v.as_str() != "auto")
        .cloned()
        .or_else(|| {
            sec.and_then(|s| s.opt("mode"))
                .filter(|v| !v.is_empty() && *v != "auto")
                .map(|v| v.to_string())
        })
        .or_else(|| {
            live_pon
                .as_ref()
                .filter(|p| !p.mode.is_empty() && p.mode != "auto")
                .map(|p| p.mode.clone())
        })
        .unwrap_or_else(|| "xgpon".to_string());
    let gemport = sec
        .and_then(|s| s.opt("gemport"))
        .filter(|v| !v.is_empty())
        .unwrap_or("auto")
        .to_string();
    let loid = match persisted.get("loid") {
        Some(v) if v == "__CLEARED__" => String::new(),
        Some(v) => v.clone(),
        None => sec
            .and_then(|s| s.opt("loid").map(|v| v.to_string()))
            .or_else(|| {
                live_pon
                    .as_ref()
                    .filter(|p| !p.active_loid.is_empty())
                    .map(|p| p.active_loid.clone())
            })
            .unwrap_or_default(),
    };
    let sn = match persisted.get("serial_number") {
        Some(v) if v == "__CLEARED__" => String::new(),
        Some(v) => v.clone(),
        None => sec
            .and_then(|s| {
                s.opt("serial_number")
                    .or_else(|| s.opt("sn"))
                    .map(|v| v.to_string())
            })
            .or_else(|| {
                live_pon
                    .as_ref()
                    .filter(|p| !p.active_sn.is_empty())
                    .map(|p| p.active_sn.clone())
            })
            .unwrap_or_default(),
    };
    let macaddr = resolve_pon_staged_or_uci(
        &persisted,
        "macaddr",
        sec.and_then(|s| s.opt("macaddr").or_else(|| s.opt("pon_mac"))),
        "",
    );
    let operator_id = resolve_pon_staged_or_uci(
        &persisted,
        "operator_id",
        sec.and_then(|s| s.opt("operator_id")),
        "",
    );
    let oam_operator = resolve_pon_staged_or_uci(
        &persisted,
        "oam_operator",
        sec.and_then(|s| s.opt("oam_operator").or_else(|| s.opt("operator"))),
        "ctc",
    )
    .to_ascii_lowercase();
    let operator_compat = persisted
        .get("operator")
        .cloned()
        .unwrap_or_else(|| oam_operator.clone());

    let vendor_id = resolve_pon_staged_or_uci(
        &persisted,
        "vendor_id",
        sec.and_then(|s| s.opt("vendor_id")),
        "",
    );
    let equipment_id = resolve_pon_staged_or_uci(
        &persisted,
        "equipment_id",
        sec.and_then(|s| s.opt("equipment_id")),
        "",
    );
    let hardware_version = resolve_pon_staged_or_uci(
        &persisted,
        "hardware_version",
        sec.and_then(|s| s.opt("hardware_version")),
        "",
    );
    let software_version_a = resolve_pon_staged_or_uci(
        &persisted,
        "software_version_a",
        sec.and_then(|s| s.opt("software_version_a").or_else(|| s.opt("software_version"))),
        "",
    );
    let software_version_b = resolve_pon_staged_or_uci(
        &persisted,
        "software_version_b",
        sec.and_then(|s| s.opt("software_version_b").or_else(|| s.opt("software_version"))),
        "",
    );
    let omcc_version = resolve_pon_staged_or_uci(
        &persisted,
        "omcc_version",
        sec.and_then(|s| s.opt("omcc_version")),
        "",
    );
    let ge_ports_str = resolve_pon_staged_or_uci(
        &persisted,
        "ge_ports",
        sec.and_then(|s| s.opt("ge_ports")),
        "",
    );
    let ge_ports = ge_ports_str.parse::<u64>().ok().filter(|&v| (1..=8).contains(&v));
    let disable_enhanced_security = match persisted.get("disable_enhanced_security").map(String::as_str) {
        Some("1" | "true") => true,
        Some("0" | "false") => false,
        _ => sec
            .map(|s| s.opt_bool("disable_enhanced_security", false))
            .unwrap_or(false),
    };
    let enh_sec_mode = resolve_pon_staged_or_uci(
        &persisted,
        "enh_sec_mode",
        sec.and_then(|s| s.opt("enh_sec_mode")),
        "",
    );
    let omci_tx_mode = resolve_pon_staged_or_uci(
        &persisted,
        "omci_tx_mode",
        sec.and_then(|s| s.opt("omci_tx_mode")),
        "",
    );
    let omci_ik_mode = resolve_pon_staged_or_uci(
        &persisted,
        "omci_ik_mode",
        sec.and_then(|s| s.opt("omci_ik_mode")),
        "",
    );
    let auto_calibrate = match persisted.get("auto_calibrate").map(String::as_str) {
        Some("1" | "true") => true,
        Some("0" | "false") => false,
        _ => sec
            .map(|s| s.opt_bool("auto_calibrate", true))
            .unwrap_or(true),
    };
    let device = resolve_pon_staged_or_uci(
        &persisted,
        "device",
        sec.and_then(|s| s.opt("device")),
        "",
    );
    let i2c_bus_str = resolve_pon_staged_or_uci(
        &persisted,
        "i2c_bus",
        sec.and_then(|s| s.opt("i2c_bus")),
        "",
    );
    let i2c_bus = i2c_bus_str.parse::<u64>().ok().filter(|&v| v <= 15);
    let ctc_oui = resolve_pon_staged_or_uci(
        &persisted,
        "ctc_oui",
        sec.and_then(|s| s.opt("ctc_oui")),
        "",
    );
    let epon_auth_mode = resolve_pon_staged_or_uci(
        &persisted,
        "epon_auth_mode",
        sec.and_then(|s| s.opt("epon_auth_mode")),
        "",
    );

    // Strict secret presence booleans (NEVER echo plaintext credentials!)
    let has_loid_password = match persisted.get("has_loid_password").map(String::as_str) {
        Some("1") => true,
        Some("0") => false,
        _ => sec
            .and_then(|s| s.opt("loid_password").or_else(|| s.opt("loid_passwd")))
            .is_some_and(|v| !v.is_empty()),
    };
    let has_registration_id = match persisted.get("has_registration_id").map(String::as_str) {
        Some("1") => true,
        Some("0") => false,
        _ => sec
            .and_then(|s| {
                s.opt("registration_id")
                    .or_else(|| s.opt("reg_id"))
                    .or_else(|| s.opt("regid"))
            })
            .is_some_and(|v| !v.is_empty()),
    };
    let enh_sec_psk_kind = match persisted.get("enh_sec_psk_kind").map(String::as_str) {
        Some("__CLEARED__") => String::new(),
        Some(v) => v.to_string(),
        None => sec
            .and_then(|s| s.opt("enh_sec_psk").or_else(|| s.opt("enh_custom_psk")))
            .map(classify_enh_sec_psk_kind)
            .unwrap_or("")
            .to_string(),
    };
    let has_enh_sec_psk = match persisted.get("has_enh_sec_psk").map(String::as_str) {
        Some("1") => true,
        Some("0") => false,
        _ => !enh_sec_psk_kind.is_empty(),
    };

    // Zero-fork factory identity (NEVER emit factory regid/loid/loid_passwd!)
    let factory_cache = fs::read_to_string(resolve_in_sysroot(sysroot, "/tmp/zte-pon-factory"))
        .ok()
        .and_then(|txt| parse_factory_cache_str(&txt));
    let (dual_bob, sym10g, supported_modes) = detect_pon_capabilities(sysroot, sec);
    let apply_state = read_pon_apply_state(sysroot);

    let o_state = live_pon
        .as_ref()
        .filter(|p| !p.o_state.is_empty())
        .map(|p| p.o_state.clone())
        .or_else(|| runtime_json.as_deref().and_then(|j| extract_json_string(j, "o_state")))
        .unwrap_or_else(|| if pon_hw { "O1".to_string() } else { "NOT_PRESENT".to_string() });
    let o_state_label = live_pon
        .as_ref()
        .filter(|p| !p.o_state_label.is_empty())
        .map(|p| p.o_state_label.clone())
        .unwrap_or_else(|| o_state.clone());

    let has_direct = live_pon.as_ref().and_then(|p| p.rx_dbm).is_some() || runtime_json.is_some();
    let is_ready = o_state == "O5"
        || o_state.eq_ignore_ascii_case("EPON_LINK_UP")
        || o_state.eq_ignore_ascii_case("LINK_UP")
        || o_state.eq_ignore_ascii_case("REGISTERED")
        || o_state.eq_ignore_ascii_case("AUTHENTICATED");

    let receipt = Receipt5D {
        config_saved: !uci.is_empty() || !persisted.is_empty(),
        runtime_applied: pon_hw && has_direct,
        hw_programmed: if pon_hw && is_ready {
            HwProgrammed::True
        } else if pon_hw {
            HwProgrammed::Unknown
        } else {
            HwProgrammed::NotApplicable
        },
        evidence_verified: if has_direct {
            EvidenceLevel::Direct
        } else {
            EvidenceLevel::Unknown
        },
        rollback_ready: true,
        stage: if is_ready && has_direct {
            ExecutionStage::Proven
        } else {
            ExecutionStage::Observed
        },
        health: HealthStatus::Healthy,
        evidence: if has_direct {
            EvidenceLevel::Direct
        } else {
            EvidenceLevel::Unknown
        },
        freshness: Freshness::Fresh,
        support: if pon_hw {
            board.board_maturity
        } else {
            SupportLevel::Unsupported
        },
        sampled_mono_ms: monotonic_ms(),
        ttl_ms: 2000,
        summary: if pon_hw {
            format!("PON {mode} {o_state_label}")
        } else {
            "no PON hardware node present on this board/sysroot".to_string()
        },
    };

    let mut w = JsonWriter::with_capacity(4096);
    w.begin_obj();
    write_board_header(&mut w, board);
    w.kv_bool("pon_hardware_present", pon_hw);
    w.kv_bool("enabled", enabled);
    w.kv_str("mode", &mode);
    w.kv_str("gemport", &gemport);
    w.kv_str("apply_state", &apply_state);
    w.kv_str("o_state", &o_state);
    w.kv_str("o_state_label", &o_state_label);
    w.kv_str("loid", &loid);
    w.kv_bool("has_loid_password", has_loid_password);
    w.kv_str("serial_number", &sn);
    w.kv_bool("has_registration_id", has_registration_id);
    w.kv_str("macaddr", &macaddr);
    w.kv_str("operator_id", &operator_id);
    w.kv_str("oam_operator", &oam_operator);
    w.kv_str("operator", &operator_compat);
    w.kv_str("vendor_id", &vendor_id);
    w.kv_str("equipment_id", &equipment_id);
    w.kv_str("hardware_version", &hardware_version);
    w.kv_str("software_version_a", &software_version_a);
    w.kv_str("software_version_b", &software_version_b);
    w.kv_str("omcc_version", &omcc_version);
    match ge_ports {
        Some(v) => w.kv_u64("ge_ports", v),
        None => w.kv_null("ge_ports"),
    }
    w.kv_bool("disable_enhanced_security", disable_enhanced_security);
    w.kv_str("enh_sec_mode", &enh_sec_mode);
    w.kv_bool("has_enh_sec_psk", has_enh_sec_psk);
    w.kv_str("enh_sec_psk_kind", &enh_sec_psk_kind);
    w.kv_str("omci_tx_mode", &omci_tx_mode);
    w.kv_str("omci_ik_mode", &omci_ik_mode);
    w.kv_bool("auto_calibrate", auto_calibrate);
    w.kv_str("device", &device);
    match i2c_bus {
        Some(v) => w.kv_u64("i2c_bus", v),
        None => w.kv_null("i2c_bus"),
    }
    w.kv_str("ctc_oui", &ctc_oui);
    w.kv_str("epon_auth_mode", &epon_auth_mode);

    // Hardware capabilities
    w.key_obj("capabilities");
    w.kv_bool("dual_bob", dual_bob);
    w.kv_bool("symmetric_10g", sym10g);
    w.key_arr("supported_modes");
    for m in &supported_modes {
        w.val_str(m);
    }
    w.end_arr();
    w.end_obj();

    // Non-secret factory identity (zero regid/loid_passwd leakage)
    w.key_obj("factory");
    if let Some(ref fac) = factory_cache {
        let fac_pon_mac = zte_pon_core::types::pon_label_text(&fac.mac);
        w.kv_bool("valid", fac.valid);
        w.kv_str("sn", &fac.sn);
        w.kv_str("model", &fac.model);
        w.kv_str("hw_ver", &fac.hw_ver);
        w.kv_str("vendor_id", &fac.vendor_id);
        w.kv_str("vssn", &fac.vssn);
        w.kv_str("mac", &fac.mac);
        w.kv_str(
            "pon_mac",
            if fac_pon_mac.is_empty() {
                &fac.mac
            } else {
                &fac_pon_mac
            },
        );
        w.kv_str("param_part", &fac.param_part);
    } else {
        let fallback_sn = live_pon
            .as_ref()
            .map(|p| p.active_sn.as_str())
            .unwrap_or("");
        let fallback_mac = live_pon
            .as_ref()
            .map(|p| p.pon_mac.as_str())
            .unwrap_or("");
        w.kv_bool("valid", !fallback_sn.is_empty() || !fallback_mac.is_empty());
        w.kv_str("sn", fallback_sn);
        w.kv_str("model", "");
        w.kv_str("hw_ver", "");
        w.kv_str("vendor_id", "");
        w.kv_str("vssn", "");
        w.kv_str("mac", fallback_mac);
        w.kv_str("pon_mac", fallback_mac);
        w.kv_str("param_part", "");
    }
    w.end_obj();

    if let Some(ref lp) = live_pon {
        match lp.onu_id {
            Some(v) => w.kv_u64("onu_id", v),
            None => w.kv_null("onu_id"),
        }
        match lp.eqd {
            Some(v) => w.kv_u64("eqd", v),
            None => w.kv_null("eqd"),
        }
        match lp.los {
            Some(v) => w.kv_bool("los", v),
            None => w.kv_null("los"),
        }
        match lp.tx_laser {
            Some(v) => w.kv_bool("tx_laser", v),
            None => w.kv_null("tx_laser"),
        }
        match lp.pll_lock {
            Some(v) => w.kv_bool("pll_lock", v),
            None => w.kv_null("pll_lock"),
        }
        match lp.cdr_lock {
            Some(v) => w.kv_bool("cdr_lock", v),
            None => w.kv_null("cdr_lock"),
        }
        match lp.sync_lock {
            Some(v) => w.kv_bool("sync_lock", v),
            None => w.kv_null("sync_lock"),
        }
        w.kv_str("auth_status", &lp.auth_status);
        w.kv_str("bosa_model", &lp.bosa_model);
        w.kv_str("pon_mac", &lp.pon_mac);
        if let Some(v) = lp.pon_rx_pkts {
            w.kv_u64("pon_rx_pkts", v);
        }
        if let Some(v) = lp.pon_tx_pkts {
            w.kv_u64("pon_tx_pkts", v);
        }
        if let Some(ref omci_j) = lp.daemon_status_json {
            w.kv_raw("omci", omci_j);
        }
        if let Some(ref dp_j) = lp.daemon_datapath_json {
            w.kv_raw("datapath", dp_j);
        }
    }
    w.key_obj("optical_ddm");
    match live_pon.as_ref().and_then(|p| p.rx_dbm) {
        Some(v) => w.kv_f64("rx_dbm", v, 2),
        None => w.kv_null("rx_dbm"),
    }
    match live_pon.as_ref().and_then(|p| p.tx_dbm) {
        Some(v) => w.kv_f64("tx_dbm", v, 2),
        None => w.kv_null("tx_dbm"),
    }
    match live_pon.as_ref().and_then(|p| p.temp_c) {
        Some(v) => w.kv_f64("temp_c", v, 2),
        None => w.kv_null("temp_c"),
    }
    match live_pon.as_ref().and_then(|p| p.voltage_v) {
        Some(v) => w.kv_f64("voltage_v", v, 3),
        None => w.kv_null("voltage_v"),
    }
    match live_pon.as_ref().and_then(|p| p.bias_ma) {
        Some(v) => w.kv_f64("bias_ma", v, 2),
        None => w.kv_null("bias_ma"),
    }
    w.end_obj();
    let l2br = crate::live_hw::read_l2br_debugfs_state(sysroot);
    w.key_obj("l2br");
    w.kv_bool("present", l2br.present);
    w.kv_bool("ppu_armed", l2br.ppu_armed);
    w.kv_bool("d13u_armed", l2br.d13u_armed);
    match l2br.epon_untagged_param {
        Some(v) => w.kv_bool("epon_untagged", v),
        None => w.kv_null("epon_untagged"),
    }
    match l2br.gpon_untagged_param {
        Some(v) => w.kv_bool("gpon_untagged", v),
        None => w.kv_null("gpon_untagged"),
    }
    w.key_arr("pon_omci_unmapped");
    for dev in &l2br.reject_pon_omci_unmapped {
        w.val_str(dev);
    }
    w.end_arr();
    w.end_obj();
    w.key("receipt");
    receipt.write_json(&mut w);
    w.end_obj();
    HttpResponse::json(200, w.into_string())
}

#[cfg(test)]
fn rollback_pon_cfg(
    pon_uci_path: &Path,
    orig_raw: Option<&str>,
    existed: bool,
    pkg: &str,
    tsv_path: &Path,
    run_revert: bool,
) {
    match orig_raw {
        Some(raw) => {
            let _ = crate::wan_mode::write_atomic_preserve_mode(pon_uci_path, raw);
        }
        None if !existed => {
            let _ = fs::remove_file(pon_uci_path);
        }
        None => {}
    }
    if run_revert {
        let _ = super::shared::run_uci_quiet(&["revert", pkg]);
    }
    let _ = fs::remove_file(tsv_path);
}

fn select_pon_uci_pkg(sysroot: Option<&Path>) -> &'static str {
    let pon_p = resolve_in_sysroot(sysroot, "/etc/config/pon");
    let zte_pon_p = resolve_in_sysroot(sysroot, "/etc/config/zte_pon");
    if pon_p.exists() || !zte_pon_p.exists() {
        "pon"
    } else {
        "zte_pon"
    }
}

fn should_use_pon_uci_tx(sysroot: Option<&Path>, live: bool) -> bool {
    live || (sysroot.is_some()
        && (resolve_in_sysroot(sysroot, "/etc/config/pon").exists()
            || resolve_in_sysroot(sysroot, "/etc/config/zte_pon").exists()))
}

fn resolve_pon_uci_section(pkg_doc: &UciPackage) -> String {
    pkg_doc
        .section_by_name("main")
        .or_else(|| pkg_doc.sections().first())
        .and_then(|s| s.name())
        .filter(|n| !n.starts_with('@') && is_valid_uci_section(n))
        .map(str::to_string)
        .unwrap_or_else(|| "main".to_string())
}

fn pon_clear_option_keys(clear_reg_id: bool, clear_mac: bool) -> Vec<&'static str> {
    let mut keys = Vec::new();
    if clear_reg_id {
        keys.extend_from_slice(&["registration_id", "reg_id", "regid"]);
    }
    if clear_mac {
        keys.extend_from_slice(&["macaddr", "pon_mac"]);
    }
    keys
}

fn is_valid_registration_id(raw: &str) -> bool {
    let t = raw.trim();
    if t.is_empty() {
        return true;
    }
    if let Some(hex) = t.strip_prefix("0x").or_else(|| t.strip_prefix("0X")) {
        return !hex.is_empty()
            && hex.len() <= 72
            && hex.len() % 2 == 0
            && hex.bytes().all(|b| b.is_ascii_hexdigit());
    }
    t.len() <= 36 || (t.len() == 72 && t.bytes().all(|b| b.is_ascii_hexdigit()))
}

fn zte_pon_mgr_bin() -> &'static str {
    if Path::new("/usr/sbin/zte-pon-mgr").exists() {
        "/usr/sbin/zte-pon-mgr"
    } else {
        "zte-pon-mgr"
    }
}

fn apply_live_pon_mgr() -> Result<String, String> {
    if Path::new("/usr/sbin/zte-pon-mgr").exists() {
        let (code, stdout, stderr) =
            crate::live_hw::run_cmd_capture_timeout("/usr/sbin/zte-pon-mgr", &["apply"], 20_000)?;
        if code != 0 {
            let detail = stderr.trim();
            return Err(if detail.is_empty() {
                format!("zte-pon-mgr apply exited {code}")
            } else {
                format!("zte-pon-mgr apply failed (exit {code}): {detail}")
            });
        }
        Ok(stdout.trim().to_string())
    } else if Path::new("/etc/init.d/zte-pond").exists() {
        let (code, stdout, stderr) =
            crate::live_hw::run_cmd_capture_timeout("/etc/init.d/zte-pond", &["restart"], 15_000)?;
        if code != 0 {
            let detail = stderr.trim();
            return Err(if detail.is_empty() {
                format!("zte-pond restart exited {code}")
            } else {
                format!("zte-pond restart failed (exit {code}): {detail}")
            });
        }
        Ok(stdout.trim().to_string())
    } else {
        Ok(String::new())
    }
}

fn handle_wan_pon_action(
    action: &str,
    sysroot: Option<&Path>,
    tx_state_dir: &Path,
    board: &BoardCapabilities,
    request_id: &str,
) -> HttpResponse {
    let live = sysroot.is_none() && is_live_openwrt_host(tx_state_dir);

    if action == "clear_mac" {
        let path = tx_state_dir.join("pon_state.tsv");
        let use_uci = should_use_pon_uci_tx(sysroot, live);
        let mut applied_live = false;
        let mut tx_commit: Option<TxCommitResult> = None;
        if use_uci {
            let pkg = select_pon_uci_pkg(sysroot);
            let root = sysroot.unwrap_or_else(|| Path::new("/"));
            let mut pkg_doc = match UciPackage::load_or_empty(root, pkg) {
                Ok(p) => p,
                Err(e) => {
                    return HttpResponse::error_json(
                        500,
                        "UCI_READ_ERROR",
                        &format!("failed reading /etc/config/{pkg}: {e}"),
                        request_id,
                    );
                }
            };
            let sec = resolve_pon_uci_section(&pkg_doc);
            pkg_doc.ensure_named_section("pon", &sec);
            for key in pon_clear_option_keys(false, true) {
                pkg_doc.delete_option(&sec, key);
            }
            let new_raw = pkg_doc.render();
            let bundle = TxBundle::new("pon_uplink")
                .with_file(TxFileChange::uci(
                    pkg,
                    format!("/etc/config/{pkg}"),
                    new_raw,
                    0o600,
                ))
                .with_hook(ReloadHook::Pon)
                .with_min_confirm_ms(if live { DEFAULT_MIN_CONFIRM_MS } else { 0 });

            match commit_timed_tx(sysroot, &bundle, validate_pon_uci, || {
                if live {
                    if Path::new("/etc/init.d/zte-pon-mac").exists() {
                        let _ = crate::live_hw::run_cmd_capture_timeout(
                            "/etc/init.d/zte-pon-mac",
                            &["start"],
                            5000,
                        );
                    }
                    apply_live_pon_mgr()?;
                    crate::live_hw::invalidate_live_caches_for_pkg("pon");
                    let _ = fs::remove_file(&path);
                    applied_live = true;
                }
                Ok(())
            }) {
                Ok(res) => tx_commit = Some(res),
                Err(err) => return err.to_http_response(request_id),
            }
        } else {
            let mut map = load_tsv_map(&path);
            map.insert("macaddr".to_string(), "__CLEARED__".to_string());
            if let Err(e) = save_tsv_map(&path, &map) {
                return HttpResponse::error_json(500, "INTERNAL_ERROR", &e, request_id);
            }
        }
        let mut receipt = build_write_receipt(
            board,
            HwProgrammed::Unknown,
            if applied_live {
                "PON cloned MAC cleared, restored factory MAC, and zte-pon-mgr apply succeeded"
            } else if tx_commit.is_some() {
                "PON cloned MAC cleared under 90s auto-rollback transaction"
            } else {
                "PON cloned MAC clear staged"
            },
        );
        if tx_commit.is_some() && !applied_live {
            receipt.runtime_applied = false;
        }
        let mut w = JsonWriter::with_capacity(640);
        w.begin_obj();
        write_board_header(&mut w, board);
        w.kv_bool("ok", true);
        w.kv_bool("saved", true);
        w.kv_str("action", "clear_mac");
        w.kv_str("macaddr", "");
        w.kv_bool("applied_live", applied_live);
        if let Some(ref t) = tx_commit {
            t.to_json_fields(&mut w);
        }
        w.kv_str(
            "message",
            if applied_live {
                "已清除克隆 MAC 并恢复出厂 MAC，请在 90 秒内确认连通性"
            } else if tx_commit.is_some() {
                "已清除克隆 MAC（待确认，超时自动回滚）"
            } else {
                "已暂存清除克隆 MAC 操作"
            },
        );
        w.key("receipt");
        receipt.write_json(&mut w);
        w.end_obj();
        return HttpResponse::json(200, w.into_string());
    }

    let (subcmd, timeout_ms, invalidate_cache): (&str, u64, bool) = match action {
        "reregister" | "register" => ("register", 15_000, true),
        "reinit" => ("reinit", 20_000, true),
        "omci_capture" => ("capture-omci-json", 10_000, false),
        "events" => ("events", 10_000, false),
        "peers" => ("peers-json", 10_000, false),
        _ => {
            return HttpResponse::error_json(
                400,
                "VALIDATION_ERROR",
                "action must be save|reregister|register|reinit|omci_capture|events|peers|clear_mac",
                request_id,
            );
        }
    };

    let mut applied_live = false;
    let mut raw_output = String::new();
    if live {
        let bin = zte_pon_mgr_bin();
        match crate::live_hw::run_cmd_capture_timeout(bin, &[subcmd], timeout_ms) {
            Ok((0, stdout, _)) => {
                raw_output = stdout.trim().to_string();
                if invalidate_cache {
                    crate::live_hw::invalidate_live_caches_for_pkg("pon");
                }
                applied_live = true;
            }
            Ok((code, stdout, stderr)) => {
                let err_detail = if !stderr.trim().is_empty() {
                    stderr.trim()
                } else if !stdout.trim().is_empty() {
                    stdout.trim()
                } else {
                    "command exited non-zero"
                };
                return HttpResponse::error_json(
                    500,
                    "PON_ACTION_ERROR",
                    &format!("zte-pon-mgr {subcmd} failed (exit {code}): {err_detail}"),
                    request_id,
                );
            }
            Err(e) => {
                return HttpResponse::error_json(500, "PON_ACTION_ERROR", &e, request_id);
            }
        }
    }

    let receipt = build_write_receipt(
        board,
        HwProgrammed::Unknown,
        format!(
            "PON action '{action}' {}",
            if applied_live {
                "executed via zte-pon-mgr"
            } else {
                "staged (non-live test host)"
            }
        ),
    );
    let mut w = JsonWriter::with_capacity(1024);
    w.begin_obj();
    write_board_header(&mut w, board);
    w.kv_bool("ok", true);
    w.kv_str("action", action);
    w.kv_bool("applied_live", applied_live);
    let trimmed = raw_output.trim();
    if is_plausible_json_container(trimmed) {
        w.kv_raw("data", trimmed);
        if trimmed.starts_with('[') {
            match action {
                "omci_capture" => w.kv_raw("frames", trimmed),
                "events" => w.kv_raw("events", trimmed),
                "peers" => w.kv_raw("peers", trimmed),
                _ => {}
            }
        }
    } else {
        match action {
            "omci_capture" => {
                w.key_arr("frames");
                w.end_arr();
            }
            "events" => {
                w.key_arr("events");
                if !trimmed.is_empty() {
                    for line in trimmed.lines().filter(|l| !l.trim().is_empty()) {
                        w.val_str(line);
                    }
                }
                w.end_arr();
            }
            "peers" => {
                w.key_arr("peers");
                w.end_arr();
            }
            _ => {}
        }
    }
    w.kv_str("output", trimmed);
    w.kv_str(
        "message",
        if !trimmed.is_empty() && !is_plausible_json_container(trimmed) {
            trimmed
        } else if applied_live {
            "执行成功"
        } else {
            "离线模式已响应"
        },
    );
    w.key("receipt");
    receipt.write_json(&mut w);
    w.end_obj();
    HttpResponse::json(200, w.into_string())
}

pub fn handle_wan_pon_set(
    req: &HttpRequest,
    tx_state_dir: &Path,
    board: &BoardCapabilities,
    request_id: &str,
) -> HttpResponse {
    handle_wan_pon_set_with_sysroot(req, None, tx_state_dir, board, request_id)
}

pub(crate) fn handle_wan_pon_set_with_sysroot(
    req: &HttpRequest,
    sysroot: Option<&Path>,
    tx_state_dir: &Path,
    board: &BoardCapabilities,
    request_id: &str,
) -> HttpResponse {
    let body = std::str::from_utf8(&req.body).unwrap_or("");
    if let Some(act) = extract_json_string(body, "action") {
        let a = act.trim();
        if !a.is_empty() && a != "save" {
            return handle_wan_pon_action(a, sysroot, tx_state_dir, board, request_id);
        }
    }

    let enabled_opt = extract_json_bool(body, "enabled");
    let mode_opt = extract_json_string(body, "mode");
    let loid_opt = extract_json_string(body, "loid");
    let loid_pass_opt = extract_json_string(body, "loid_password");
    let clear_loid_pass = extract_json_bool(body, "clear_loid_password").unwrap_or(false);
    let sn_opt = extract_json_string(body, "serial_number");
    let reg_id_opt = extract_json_string(body, "registration_id");
    let clear_reg_id = extract_json_bool(body, "clear_registration_id").unwrap_or(false);
    let mac_opt = extract_json_string(body, "macaddr");
    let operator_id_opt = extract_json_string(body, "operator_id");
    let oam_operator_opt = extract_json_string(body, "oam_operator");
    let legacy_op_opt = extract_json_string(body, "operator");
    let vid_opt = extract_json_str_flex(body, "vlan_id");
    let vendor_opt = extract_json_string(body, "vendor_id");
    let equip_opt = extract_json_string(body, "equipment_id");
    let hw_ver_opt = extract_json_string(body, "hardware_version");
    let sw_ver_a_opt = extract_json_string(body, "software_version_a");
    let sw_ver_b_opt = extract_json_string(body, "software_version_b");
    let omcc_ver_opt = extract_json_string(body, "omcc_version");
    let ge_ports_clear = json_key_is_explicit_clear(body, "ge_ports");
    let ge_ports_opt = extract_json_u64_flex(body, "ge_ports");
    let disable_enh_sec_opt = extract_json_bool(body, "disable_enhanced_security");
    let enh_sec_mode_opt = extract_json_string(body, "enh_sec_mode");
    let enh_sec_psk_opt = extract_json_string(body, "enh_sec_psk");
    let clear_enh_sec_psk = extract_json_bool(body, "clear_enh_sec_psk").unwrap_or(false);
    let omci_tx_mode_opt = extract_json_str_flex(body, "omci_tx_mode");
    let omci_ik_mode_opt = extract_json_str_flex(body, "omci_ik_mode");
    let auto_cal_opt = extract_json_bool(body, "auto_calibrate");
    let device_opt = extract_json_string(body, "device");
    let i2c_bus_clear = json_key_is_explicit_clear(body, "i2c_bus");
    let i2c_bus_opt = extract_json_u64_flex(body, "i2c_bus");
    let ctc_oui_opt = extract_json_string(body, "ctc_oui");
    let epon_auth_opt = extract_json_string(body, "epon_auth_mode");

    // 1. Strict schema validation across all 23+ PON options
    if let Some(ref m) = mode_opt {
        let mt = m.trim();
        if !mt.is_empty()
            && !matches!(
                mt,
                "xgpon" | "gpon" | "xgspon" | "epon" | "10gepon_asym" | "10gepon_sym"
            )
        {
            return HttpResponse::error_json(
                400,
                "VALIDATION_ERROR",
                "mode must be xgpon|gpon|xgspon|epon|10gepon_asym|10gepon_sym (auto is not valid)",
                request_id,
            );
        }
    }
    if let Some(ref sn) = sn_opt {
        let t = sn.trim();
        if !t.is_empty() && !zte_sys::pon::valid_sn(t) {
            return HttpResponse::error_json(
                400,
                "VALIDATION_ERROR",
                "serial_number must be 12 chars (4 alnum + 8 hex) or 16 hex chars",
                request_id,
            );
        }
    }
    if let Some(ref loid) = loid_opt {
        if loid.trim().len() > 24 {
            return HttpResponse::error_json(
                400,
                "VALIDATION_ERROR",
                "loid exceeds 24 bytes",
                request_id,
            );
        }
    }
    if let Some(ref lpw) = loid_pass_opt {
        if lpw.len() > 12 {
            return HttpResponse::error_json(
                400,
                "VALIDATION_ERROR",
                "loid_password exceeds 12 bytes",
                request_id,
            );
        }
    }
    if let Some(ref reg_id) = reg_id_opt {
        if !is_valid_registration_id(reg_id) {
            return HttpResponse::error_json(
                400,
                "VALIDATION_ERROR",
                "registration_id must be <=36 bytes, 72 hex chars, or 0x-prefixed even hex (<=74 chars)",
                request_id,
            );
        }
    }
    if let Some(ref mac) = mac_opt {
        if !is_valid_mac_or_empty(mac.trim()) {
            return HttpResponse::error_json(
                400,
                "VALIDATION_ERROR",
                "invalid macaddr (pass empty string to clear cloned MAC)",
                request_id,
            );
        }
    }
    let norm_operator_id = if let Some(ref v) = operator_id_opt {
        let up = v.trim().to_ascii_uppercase();
        if !up.is_empty() && !matches!(up.as_str(), "CTC" | "CMCC" | "CUCC") {
            return HttpResponse::error_json(
                400,
                "VALIDATION_ERROR",
                "operator_id must be CTC|CMCC|CUCC or empty",
                request_id,
            );
        }
        Some(up)
    } else {
        None
    };
    let norm_oam_operator = if let Some(ref v) = oam_operator_opt {
        let t = v.trim();
        if t.is_empty() {
            Some(String::new())
        } else if let Some(norm) = normalize_oam_operator_token(t) {
            Some(norm.to_string())
        } else {
            return HttpResponse::error_json(
                400,
                "VALIDATION_ERROR",
                "oam_operator must be ctc|cmcc|cucc|standard",
                request_id,
            );
        }
    } else {
        None
    };
    if let Some(ref op) = legacy_op_opt {
        if !op.is_empty() && !is_valid_uci_section(op) {
            return HttpResponse::error_json(
                400,
                "VALIDATION_ERROR",
                "invalid operator",
                request_id,
            );
        }
    }
    let norm_omcc_ver = if let Some(ref v) = omcc_ver_opt {
        let lc = v.trim().to_ascii_lowercase();
        if !lc.is_empty()
            && !matches!(lc.as_str(), "0x86" | "0xa0" | "0xb0" | "0xb4" | "0xc0")
        {
            return HttpResponse::error_json(
                400,
                "VALIDATION_ERROR",
                "omcc_version must be 0x86|0xa0|0xb0|0xb4|0xc0 or empty",
                request_id,
            );
        }
        Some(lc)
    } else {
        None
    };
    if let Some(gp) = ge_ports_opt {
        if !(1..=8).contains(&gp) {
            return HttpResponse::error_json(
                400,
                "VALIDATION_ERROR",
                "ge_ports must be within 1..=8",
                request_id,
            );
        }
    }
    if let Some(bus) = i2c_bus_opt {
        if bus > 15 {
            return HttpResponse::error_json(
                400,
                "VALIDATION_ERROR",
                "i2c_bus must be within 0..=15",
                request_id,
            );
        }
    }
    let norm_enh_mode = if let Some(ref v) = enh_sec_mode_opt {
        let lc = v.trim().to_ascii_lowercase();
        if !lc.is_empty()
            && !matches!(lc.as_str(), "auto" | "itu-hmac-sha256" | "itu" | "zte")
        {
            return HttpResponse::error_json(
                400,
                "VALIDATION_ERROR",
                "enh_sec_mode must be auto|itu-hmac-sha256|itu|zte or empty",
                request_id,
            );
        }
        Some(lc)
    } else {
        None
    };
    if let Some(ref psk) = enh_sec_psk_opt {
        let t = psk.trim();
        if !t.is_empty()
            && !t.eq_ignore_ascii_case("sn_sn")
            && !t.eq_ignore_ascii_case("zero")
            && !is_hex_len(t, 32)
        {
            return HttpResponse::error_json(
                400,
                "VALIDATION_ERROR",
                "enh_sec_psk must be sn_sn, zero, or 32 hex characters",
                request_id,
            );
        }
    }
    if let Some(ref v) = omci_tx_mode_opt {
        let t = v.trim();
        if !t.is_empty() && !matches!(t, "5" | "0" | "1" | "2") {
            return HttpResponse::error_json(
                400,
                "VALIDATION_ERROR",
                "omci_tx_mode must be 5|0|1|2 or empty",
                request_id,
            );
        }
    }
    if let Some(ref v) = omci_ik_mode_opt {
        let t = v.trim();
        if !t.is_empty() && !matches!(t, "1" | "0" | "2") {
            return HttpResponse::error_json(
                400,
                "VALIDATION_ERROR",
                "omci_ik_mode must be 1|0|2 or empty",
                request_id,
            );
        }
    }
    if let Some(ref dev) = device_opt {
        let t = dev.trim();
        if !t.is_empty() && !is_valid_netdev_name(t) {
            return HttpResponse::error_json(
                400,
                "VALIDATION_ERROR",
                "invalid PON device name",
                request_id,
            );
        }
    }
    let norm_ctc_oui = if let Some(ref v) = ctc_oui_opt {
        let up = v.trim().to_ascii_uppercase();
        if !up.is_empty() && !is_hex_len(&up, 6) {
            return HttpResponse::error_json(
                400,
                "VALIDATION_ERROR",
                "ctc_oui must be 6 hex characters or empty",
                request_id,
            );
        }
        Some(up)
    } else {
        None
    };
    let norm_epon_auth = if let Some(ref v) = epon_auth_opt {
        let lc = v.trim().to_ascii_lowercase();
        if !lc.is_empty() && !matches!(lc.as_str(), "auto" | "loid" | "mac") {
            return HttpResponse::error_json(
                400,
                "VALIDATION_ERROR",
                "epon_auth_mode must be auto|loid|mac or empty",
                request_id,
            );
        }
        Some(lc)
    } else {
        None
    };
    if let Some(ref v) = vendor_opt {
        let t = v.trim();
        if !t.is_empty() && (t.len() > 4 || !t.bytes().all(|b| b.is_ascii_alphanumeric())) {
            return HttpResponse::error_json(
                400,
                "VALIDATION_ERROR",
                "vendor_id must be up to 4 ASCII alphanumeric characters",
                request_id,
            );
        }
    }
    if let Some(ref v) = equip_opt {
        if v.trim().len() > 20 {
            return HttpResponse::error_json(
                400,
                "VALIDATION_ERROR",
                "equipment_id exceeds 20 bytes",
                request_id,
            );
        }
    }
    for (fname, opt) in [
        ("hardware_version", &hw_ver_opt),
        ("software_version_a", &sw_ver_a_opt),
        ("software_version_b", &sw_ver_b_opt),
    ] {
        if let Some(v) = opt {
            if v.trim().len() > 14 {
                return HttpResponse::error_json(
                    400,
                    "VALIDATION_ERROR",
                    &format!("{fname} exceeds 14 bytes"),
                    request_id,
                );
            }
        }
    }
    for v in [
        &loid_opt,
        &loid_pass_opt,
        &sn_opt,
        &reg_id_opt,
        &vendor_opt,
        &equip_opt,
        &hw_ver_opt,
        &sw_ver_a_opt,
        &sw_ver_b_opt,
        &vid_opt,
    ]
    .into_iter()
    .flatten()
    {
        if !is_valid_uci_value(v) {
            return HttpResponse::error_json(
                400,
                "VALIDATION_ERROR",
                "invalid control character in PON parameter",
                request_id,
            );
        }
    }

    let live = sysroot.is_none() && is_live_openwrt_host(tx_state_dir);
    let use_uci = should_use_pon_uci_tx(sysroot, live);
    let path = tx_state_dir.join("pon_state.tsv");

    // 2. Commit atomic in-memory UCI bundle via `crate::infra::tx` when live or sysroot UCI present
    let mut applied_live = false;
    let mut tx_commit: Option<TxCommitResult> = None;
    if use_uci {
        let pkg = select_pon_uci_pkg(sysroot);
        let root = sysroot.unwrap_or_else(|| Path::new("/"));
        let mut pkg_doc = match UciPackage::load_or_empty(root, pkg) {
            Ok(p) => p,
            Err(e) => {
                return HttpResponse::error_json(
                    500,
                    "UCI_READ_ERROR",
                    &format!("failed reading /etc/config/{pkg}: {e}"),
                    request_id,
                );
            }
        };
        let sec = resolve_pon_uci_section(&pkg_doc);
        pkg_doc.ensure_named_section("pon", &sec);

        let uci_set_or_del = |doc: &mut UciPackage, opt: &str, val: &Option<String>| {
            if let Some(ref v) = val {
                let t = v.trim();
                if t.is_empty() {
                    doc.delete_option(&sec, opt);
                } else {
                    doc.set(&sec, opt, t);
                }
            }
        };

        if let Some(v) = enabled_opt {
            pkg_doc.set(&sec, "enabled", if v { "1" } else { "0" });
        }
        if let Some(ref v) = mode_opt {
            let t = v.trim();
            if !t.is_empty() {
                pkg_doc.set(&sec, "mode", t);
            }
        }
        uci_set_or_del(&mut pkg_doc, "loid", &loid_opt);
        if clear_loid_pass {
            pkg_doc.delete_option(&sec, "loid_password");
            pkg_doc.delete_option(&sec, "loid_passwd");
        } else if let Some(ref v) = loid_pass_opt {
            if !v.is_empty() {
                pkg_doc.set(&sec, "loid_password", v);
            }
        }
        uci_set_or_del(&mut pkg_doc, "serial_number", &sn_opt);
        if clear_reg_id {
            for key in pon_clear_option_keys(true, false) {
                pkg_doc.delete_option(&sec, key);
            }
        } else if let Some(ref v) = reg_id_opt {
            if !v.is_empty() {
                let norm_reg = if v.len() > 72 {
                    v.strip_prefix("0x")
                        .or_else(|| v.strip_prefix("0X"))
                        .unwrap_or(v.as_str())
                } else {
                    v.as_str()
                };
                pkg_doc.set(&sec, "registration_id", norm_reg);
            }
        }
        if let Some(ref v) = mac_opt {
            let t = v.trim();
            if t.is_empty() {
                for key in pon_clear_option_keys(false, true) {
                    pkg_doc.delete_option(&sec, key);
                }
            } else {
                pkg_doc.set(&sec, "macaddr", t);
            }
        }
        uci_set_or_del(&mut pkg_doc, "operator_id", &norm_operator_id);
        if let Some(ref v) = norm_oam_operator {
            if v.is_empty() {
                pkg_doc.delete_option(&sec, "oam_operator");
            } else {
                pkg_doc.set(&sec, "oam_operator", v);
            }
        } else if let Some(ref v) = legacy_op_opt {
            if let Some(norm) = normalize_oam_operator_token(v) {
                pkg_doc.set(&sec, "oam_operator", norm);
            }
        }
        uci_set_or_del(&mut pkg_doc, "vendor_id", &vendor_opt);
        uci_set_or_del(&mut pkg_doc, "equipment_id", &equip_opt);
        uci_set_or_del(&mut pkg_doc, "hardware_version", &hw_ver_opt);
        uci_set_or_del(&mut pkg_doc, "software_version_a", &sw_ver_a_opt);
        uci_set_or_del(&mut pkg_doc, "software_version_b", &sw_ver_b_opt);
        uci_set_or_del(&mut pkg_doc, "omcc_version", &norm_omcc_ver);
        if let Some(gp) = ge_ports_opt {
            pkg_doc.set(&sec, "ge_ports", &gp.to_string());
        } else if ge_ports_clear {
            pkg_doc.delete_option(&sec, "ge_ports");
        }
        if let Some(v) = disable_enh_sec_opt {
            pkg_doc.set(&sec, "disable_enhanced_security", if v { "1" } else { "0" });
        }
        uci_set_or_del(&mut pkg_doc, "enh_sec_mode", &norm_enh_mode);
        if clear_enh_sec_psk {
            pkg_doc.delete_option(&sec, "enh_sec_psk");
            pkg_doc.delete_option(&sec, "enh_custom_psk");
        } else if let Some(ref v) = enh_sec_psk_opt {
            let t = v.trim();
            if !t.is_empty() {
                pkg_doc.set(&sec, "enh_sec_psk", t);
            }
        }
        uci_set_or_del(&mut pkg_doc, "omci_tx_mode", &omci_tx_mode_opt);
        uci_set_or_del(&mut pkg_doc, "omci_ik_mode", &omci_ik_mode_opt);
        if let Some(v) = auto_cal_opt {
            pkg_doc.set(&sec, "auto_calibrate", if v { "1" } else { "0" });
        }
        uci_set_or_del(&mut pkg_doc, "device", &device_opt);
        if let Some(bus) = i2c_bus_opt {
            pkg_doc.set(&sec, "i2c_bus", &bus.to_string());
        } else if i2c_bus_clear {
            pkg_doc.delete_option(&sec, "i2c_bus");
        }
        uci_set_or_del(&mut pkg_doc, "ctc_oui", &norm_ctc_oui);
        uci_set_or_del(&mut pkg_doc, "epon_auth_mode", &norm_epon_auth);

        let new_raw = pkg_doc.render();
        let is_class_a = enabled_opt.is_some()
            || mode_opt.is_some()
            || loid_opt.is_some()
            || loid_pass_opt.is_some()
            || clear_loid_pass
            || sn_opt.is_some()
            || reg_id_opt.is_some()
            || clear_reg_id
            || mac_opt.is_some()
            || disable_enh_sec_opt.is_some()
            || enh_sec_mode_opt.is_some()
            || enh_sec_psk_opt.is_some()
            || clear_enh_sec_psk
            || omci_tx_mode_opt.is_some()
            || omci_ik_mode_opt.is_some()
            || omcc_ver_opt.is_some()
            || device_opt.is_some()
            || epon_auth_opt.is_some();

        let bundle = TxBundle::new("pon_uplink")
            .with_file(TxFileChange::uci(
                pkg,
                format!("/etc/config/{pkg}"),
                new_raw,
                0o600,
            ))
            .with_hook(ReloadHook::Pon)
            .with_min_confirm_ms(if live { DEFAULT_MIN_CONFIRM_MS } else { 0 });

        let mac_changed = mac_opt.is_some();
        let reload_fn = || -> Result<(), String> {
            if live {
                if mac_changed && Path::new("/etc/init.d/zte-pon-mac").exists() {
                    let _ = crate::live_hw::run_cmd_capture_timeout(
                        "/etc/init.d/zte-pon-mac",
                        &["start"],
                        5000,
                    );
                }
                apply_live_pon_mgr()?;
                crate::live_hw::invalidate_live_caches_for_pkg("pon");
                let _ = fs::remove_file(&path);
                applied_live = true;
            }
            Ok(())
        };

        if is_class_a {
            match commit_timed_tx(sysroot, &bundle, validate_pon_uci, reload_fn) {
                Ok(res) => tx_commit = Some(res),
                Err(err) => return err.to_http_response(request_id),
            }
        } else if let Err(err) = apply_sync_bundle(sysroot, &bundle, validate_pon_uci, reload_fn) {
            return err.to_http_response(request_id);
        }
    } else {
        // Offline non-sysroot staging TSV (NEVER write loid_password, registration_id, or custom PSK!)
        let mut map = load_tsv_map(&path);
        let stage_opt_str = |m: &mut BTreeMap<String, String>, k: &str, val: &Option<String>| {
            if let Some(ref v) = val {
                let trimmed = v.trim();
                if trimmed.is_empty() {
                    m.insert(k.to_string(), "__CLEARED__".to_string());
                } else {
                    m.insert(k.to_string(), trimmed.to_string());
                }
            }
        };
        if let Some(v) = enabled_opt {
            map.insert("enabled".to_string(), if v { "1" } else { "0" }.to_string());
        }
        if let Some(ref v) = mode_opt {
            if !v.trim().is_empty() {
                map.insert("mode".to_string(), v.trim().to_string());
            }
        }
        stage_opt_str(&mut map, "loid", &loid_opt);
        stage_opt_str(&mut map, "serial_number", &sn_opt);
        stage_opt_str(&mut map, "macaddr", &mac_opt);
        stage_opt_str(&mut map, "operator_id", &norm_operator_id);
        if let Some(ref v) = norm_oam_operator {
            if v.is_empty() {
                map.insert("oam_operator".to_string(), "__CLEARED__".to_string());
            } else {
                map.insert("oam_operator".to_string(), v.clone());
                map.insert("operator".to_string(), v.clone());
            }
        } else if let Some(ref v) = legacy_op_opt {
            let lc = v.trim().to_ascii_lowercase();
            if !lc.is_empty() {
                map.insert("operator".to_string(), lc.clone());
                if let Some(norm) = normalize_oam_operator_token(&lc) {
                    map.insert("oam_operator".to_string(), norm.to_string());
                }
            }
        }
        stage_opt_str(&mut map, "vendor_id", &vendor_opt);
        stage_opt_str(&mut map, "equipment_id", &equip_opt);
        stage_opt_str(&mut map, "hardware_version", &hw_ver_opt);
        stage_opt_str(&mut map, "software_version_a", &sw_ver_a_opt);
        stage_opt_str(&mut map, "software_version_b", &sw_ver_b_opt);
        stage_opt_str(&mut map, "omcc_version", &norm_omcc_ver);
        if let Some(gp) = ge_ports_opt {
            map.insert("ge_ports".to_string(), gp.to_string());
        } else if ge_ports_clear {
            map.insert("ge_ports".to_string(), "__CLEARED__".to_string());
        }
        if let Some(v) = disable_enh_sec_opt {
            map.insert(
                "disable_enhanced_security".to_string(),
                if v { "1" } else { "0" }.to_string(),
            );
        }
        stage_opt_str(&mut map, "enh_sec_mode", &norm_enh_mode);
        stage_opt_str(&mut map, "omci_tx_mode", &omci_tx_mode_opt);
        stage_opt_str(&mut map, "omci_ik_mode", &omci_ik_mode_opt);
        if let Some(v) = auto_cal_opt {
            map.insert(
                "auto_calibrate".to_string(),
                if v { "1" } else { "0" }.to_string(),
            );
        }
        stage_opt_str(&mut map, "device", &device_opt);
        if let Some(bus) = i2c_bus_opt {
            map.insert("i2c_bus".to_string(), bus.to_string());
        } else if i2c_bus_clear {
            map.insert("i2c_bus".to_string(), "__CLEARED__".to_string());
        }
        stage_opt_str(&mut map, "ctc_oui", &norm_ctc_oui);
        stage_opt_str(&mut map, "epon_auth_mode", &norm_epon_auth);
        if let Some(ref v) = vid_opt {
            map.insert("vlan_id".to_string(), v.clone());
        }

        // Secret presence flags ONLY (zero plaintext written to disk!)
        if clear_loid_pass {
            map.insert("has_loid_password".to_string(), "0".to_string());
        } else if let Some(ref pw) = loid_pass_opt {
            if !pw.is_empty() {
                map.insert("has_loid_password".to_string(), "1".to_string());
            }
        }
        if clear_reg_id {
            map.insert("has_registration_id".to_string(), "0".to_string());
        } else if let Some(ref r) = reg_id_opt {
            if !r.is_empty() {
                map.insert("has_registration_id".to_string(), "1".to_string());
            }
        }
        if clear_enh_sec_psk {
            map.insert("has_enh_sec_psk".to_string(), "0".to_string());
            map.insert("enh_sec_psk_kind".to_string(), "__CLEARED__".to_string());
        } else if let Some(ref psk) = enh_sec_psk_opt {
            let t = psk.trim();
            if !t.is_empty() {
                let kind = classify_enh_sec_psk_kind(t);
                map.insert("has_enh_sec_psk".to_string(), "1".to_string());
                map.insert("enh_sec_psk_kind".to_string(), kind.to_string());
            }
        }

        if let Err(e) = save_tsv_map(&path, &map) {
            return HttpResponse::error_json(500, "INTERNAL_ERROR", &e, request_id);
        }
    }

    let apply_state = if applied_live {
        read_pon_apply_state(sysroot)
    } else {
        "idle".to_string()
    };
    let mut receipt = build_write_receipt(
        board,
        HwProgrammed::Unknown,
        if applied_live {
            "PON parameters committed to UCI pon and applied via zte-pon-mgr apply"
        } else if tx_commit.is_some() {
            "PON parameters committed under 90s auto-rollback transaction"
        } else {
            "PON parameters staged for deterministic apply (OLT re-registration required)"
        },
    );
    if tx_commit.is_some() && !applied_live {
        receipt.runtime_applied = false;
    }
    let mut w = JsonWriter::with_capacity(640);
    w.begin_obj();
    write_board_header(&mut w, board);
    w.kv_bool("ok", true);
    w.kv_bool("saved", true);
    w.kv_bool("applied_live", applied_live);
    w.kv_str("apply_state", &apply_state);
    if let Some(ref t) = tx_commit {
        t.to_json_fields(&mut w);
    }
    w.key("receipt");
    receipt.write_json(&mut w);
    w.end_obj();
    HttpResponse::json(200, w.into_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use super::super::shared::test_support::{make_req, resp_body, temp_dir};

    #[test]
    fn pon_23_fields_roundtrip_secret_redaction_partial_enabled_and_actions() {
        let dir = temp_dir("pon_full_23");
        let sys = dir.join("sys");
        let tx = dir.join("tx");
        fs::create_dir_all(sys.join("etc/config")).unwrap();
        fs::create_dir_all(sys.join("tmp")).unwrap();
        fs::create_dir_all(sys.join("var/run")).unwrap();
        fs::create_dir_all(sys.join("proc/device-tree/soc/ethernet@19000000/pon")).unwrap();
        fs::create_dir_all(&tx).unwrap();
        fs::write(sys.join("proc/device-tree/compatible"), b"zte,g100s-17n3\0").unwrap();
        fs::write(
            sys.join("proc/device-tree/soc/ethernet@19000000/pon/zte,supported-pon-modes"),
            b"xgpon\0gpon\010gepon_asym\0",
        )
        .unwrap();
        fs::write(
            sys.join("tmp/zte-pon-factory"),
            "factory_param_part=mtd5\n\
             factory_model=ZXHN G100S\n\
             factory_hw_ver=V1.0\n\
             factory_sn=ZTEG12345678\n\
             factory_vendor_id=ZTEG\n\
             factory_vssn=12345678\n\
             factory_mac=10:22:33:44:55:66\n\
             factory_regid=FACTORY_SECRET_REGID_999\n\
             factory_loid_password=FACTORY_SECRET_LOID_PW\n",
        )
        .unwrap();
        fs::write(sys.join("var/run/zte-pon-apply.state"), "pending\n").unwrap();
        fs::write(
            sys.join("etc/config/pon"),
            "config pon 'main'\n\
             \toption enabled '1'\n\
             \toption mode 'xgpon'\n\
             \toption gemport 'auto'\n",
        )
        .unwrap();

        let board = BoardCapabilities::g100s_17n3();

        // 1. Reject invalid mode "auto"
        let bad_auto = handle_wan_pon_set(&make_req(r#"{"mode":"auto"}"#), &tx, &board, "p-auto");
        assert_eq!(bad_auto.status, 400, "{}", resp_body(&bad_auto));

        // 2. Save all 23+ fields with secrets & decoupled operator_id vs oam_operator
        let save_all = handle_wan_pon_set(
            &make_req(
                r#"{"enabled":true,"mode":"10gepon_asym","loid":"LOID9988","loid_password":"TopSecPw12!",
                    "serial_number":"ZTEG87654321","registration_id":"00112233445566778899AABBCCDD",
                    "macaddr":"AA:BB:CC:DD:EE:11","operator_id":"CMCC","oam_operator":"ctc",
                    "vendor_id":"ZTEG","equipment_id":"G100S-PRO","hardware_version":"V2.0",
                    "software_version_a":"V4.0.1A","software_version_b":"V4.0.1B",
                    "omcc_version":"0xa0","ge_ports":4,"disable_enhanced_security":false,
                    "enh_sec_mode":"itu-hmac-sha256","enh_sec_psk":"00112233445566778899aabbccddeeff",
                    "omci_tx_mode":"5","omci_ik_mode":"1","auto_calibrate":true,
                    "device":"pon","i2c_bus":2,"ctc_oui":"111111","epon_auth_mode":"loid"}"#,
            ),
            &tx,
            &board,
            "p-all",
        );
        assert_eq!(save_all.status, 200, "{}", resp_body(&save_all));

        // Zero plaintext secret written to staging TSV
        let tsv = fs::read_to_string(tx.join("pon_state.tsv")).unwrap();
        assert!(!tsv.contains("TopSecPw12!"));
        assert!(!tsv.contains("00112233445566778899AABBCCDD"));
        assert!(!tsv.contains("00112233445566778899aabbccddeeff"));

        let get_all = resp_body(&handle_wan_pon_get(Some(&sys), &tx, &board));
        assert!(get_all.contains(r#""enabled":true"#), "{get_all}");
        assert!(get_all.contains(r#""mode":"10gepon_asym""#), "{get_all}");
        assert!(get_all.contains(r#""operator_id":"CMCC""#), "{get_all}");
        assert!(get_all.contains(r#""oam_operator":"ctc""#), "{get_all}");
        assert!(get_all.contains(r#""has_loid_password":true"#), "{get_all}");
        assert!(get_all.contains(r#""has_registration_id":true"#), "{get_all}");
        assert!(get_all.contains(r#""has_enh_sec_psk":true"#), "{get_all}");
        assert!(get_all.contains(r#""enh_sec_psk_kind":"custom""#), "{get_all}");
        assert!(get_all.contains(r#""omcc_version":"0xa0""#), "{get_all}");
        assert!(get_all.contains(r#""ge_ports":4"#), "{get_all}");
        assert!(get_all.contains(r#""i2c_bus":2"#), "{get_all}");
        assert!(get_all.contains(r#""ctc_oui":"111111""#), "{get_all}");
        assert!(get_all.contains(r#""epon_auth_mode":"loid""#), "{get_all}");
        assert!(get_all.contains(r#""apply_state":"pending""#), "{get_all}");
        assert!(
            get_all.contains(r#""supported_modes":["xgpon","gpon","10gepon_asym"]"#),
            "{get_all}"
        );
        assert!(get_all.contains(r#""mac":"10:22:33:44:55:66""#), "{get_all}");
        assert!(get_all.contains(r#""pon_mac":"10:22:33:44:55:6e""#), "{get_all}");
        // Neither user secrets nor factory secrets may EVER appear in GET!
        assert!(!get_all.contains("TopSecPw12!"));
        assert!(!get_all.contains("00112233445566778899AABBCCDD"));
        assert!(!get_all.contains("00112233445566778899aabbccddeeff"));
        assert!(!get_all.contains("FACTORY_SECRET_REGID_999"));
        assert!(!get_all.contains("FACTORY_SECRET_LOID_PW"));

        // 3. Partial update `{ "enabled": false }` MUST NOT clear any of the other 22 PON fields (#917)!
        let toggle_off = handle_wan_pon_set(&make_req(r#"{"enabled":false}"#), &tx, &board, "p-off");
        assert_eq!(toggle_off.status, 200, "{}", resp_body(&toggle_off));
        let get_after_toggle = resp_body(&handle_wan_pon_get(Some(&sys), &tx, &board));
        assert!(get_after_toggle.contains(r#""enabled":false"#), "{get_after_toggle}");
        assert!(get_after_toggle.contains(r#""mode":"10gepon_asym""#), "{get_after_toggle}");
        assert!(get_after_toggle.contains(r#""loid":"LOID9988""#), "{get_after_toggle}");
        assert!(get_after_toggle.contains(r#""operator_id":"CMCC""#), "{get_after_toggle}");
        assert!(get_after_toggle.contains(r#""omcc_version":"0xa0""#), "{get_after_toggle}");
        assert!(get_after_toggle.contains(r#""has_loid_password":true"#), "{get_after_toggle}");
        assert!(get_after_toggle.contains(r#""has_registration_id":true"#), "{get_after_toggle}");

        // 4. Explicit secret clear flags + diagnostic actions
        let clear_sec = handle_wan_pon_set(
            &make_req(
                r#"{"clear_loid_password":true,"clear_registration_id":true,"clear_enh_sec_psk":true}"#,
            ),
            &tx,
            &board,
            "p-clr",
        );
        assert_eq!(clear_sec.status, 200);
        let get_cleared = resp_body(&handle_wan_pon_get(Some(&sys), &tx, &board));
        assert!(get_cleared.contains(r#""has_loid_password":false"#), "{get_cleared}");
        assert!(get_cleared.contains(r#""has_registration_id":false"#), "{get_cleared}");
        assert!(get_cleared.contains(r#""has_enh_sec_psk":false"#), "{get_cleared}");

        for act in ["reregister", "reinit", "omci_capture", "events", "peers", "clear_mac"] {
            let r = handle_wan_pon_set(
                &make_req(&format!(r#"{{"action":"{act}"}}"#)),
                &tx,
                &board,
                "p-act",
            );
            assert_eq!(r.status, 200, "action {act}: {}", resp_body(&r));
            assert!(resp_body(&r).contains(r#""ok":true"#));
        }
        assert!(resp_body(&handle_wan_pon_get(Some(&sys), &tx, &board)).contains(r#""macaddr":"""#));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn pon_hw_nodes_calib_fallback_validation_rollback_l2br_and_epon_ready() {
        let dir = temp_dir("pon_fixes");
        let sys = dir.join("sys");
        let tx = dir.join("tx");
        fs::create_dir_all(sys.join("etc/config")).unwrap();
        fs::create_dir_all(&tx).unwrap();
        let board = BoardCapabilities::g100s_17n3();

        // 1. Dead /proc/device-tree/soc/pon@17000000 is ignored; real nodes are detected
        fs::create_dir_all(sys.join("proc/device-tree/soc/pon@17000000")).unwrap();
        assert!(!has_pon_hardware_node(Some(&sys)));
        for node in [
            "dev/zte-pon",
            "sys/class/net/pon",
            "sys/kernel/debug/zx279133_pon",
            "proc/device-tree/soc/nppt@19000000/pon",
        ] {
            let sub = temp_dir("pon_node");
            let p = sub.join(node);
            fs::create_dir_all(&p).unwrap();
            assert!(has_pon_hardware_node(Some(&sub)), "expected true for {node}");
            let _ = fs::remove_dir_all(&sub);
        }
        // Configured device node in /etc/config/pon
        let sub_dev = temp_dir("pon_cfg_dev");
        fs::create_dir_all(sub_dev.join("etc/config")).unwrap();
        fs::create_dir_all(sub_dev.join("sys/class/net/epon0")).unwrap();
        fs::write(
            sub_dev.join("etc/config/pon"),
            "config pon 'main'\n\toption device 'epon0'\n",
        )
        .unwrap();
        assert!(has_pon_hardware_node(Some(&sub_dev)));
        let _ = fs::remove_dir_all(&sub_dev);

        // 2. detect_pon_capabilities reads /var/run/zte-pon-calib.state (fallback /tmp)
        fs::create_dir_all(sys.join("var/run")).unwrap();
        fs::write(sys.join("var/run/zte-pon-calib.state"), "calib_chip=GN28L96\n").unwrap();
        let (_, sym10g_run, modes_run) = detect_pon_capabilities(Some(&sys), None);
        assert!(sym10g_run && modes_run.contains(&"xgspon"));
        fs::remove_file(sys.join("var/run/zte-pon-calib.state")).unwrap();
        fs::create_dir_all(sys.join("tmp")).unwrap();
        fs::write(sys.join("tmp/zte-pon-calib.state"), "calib_chip=UX3362\n").unwrap();
        let (_, sym10g_tmp, _) = detect_pon_capabilities(Some(&sys), None);
        assert!(sym10g_tmp);

        // 3. Pre-commit validation for serial_number, loid, loid_password, registration_id
        for bad in [
            r#"{"serial_number":"BADSN"}"#,
            r#"{"loid":"1234567890123456789012345"}"#,
            r#"{"loid_password":"1234567890123"}"#,
            r#"{"registration_id":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"}"#,
            r#"{"registration_id":"00112233445566778899AABBCCDDEEFF00112233445566778899AABBCCDDEEFF0011223"}"#,
            r#"{"registration_id":"00112233445566778899AABBCCDDEEFF00112233"}"#,
            r#"{"registration_id":"0x"}"#,
            r#"{"registration_id":"0x123"}"#,
            r#"{"registration_id":"0xZZ"}"#,
        ] {
            let r = handle_wan_pon_set(&make_req(bad), &tx, &board, "p-val-bad");
            assert_eq!(r.status, 400, "{bad}: {}", resp_body(&r));
        }
        let hex72 = "00".repeat(36);
        for ok_reg in [
            hex72.clone(),
            format!("0x{hex72}"),
            "0X001122aabb".to_string(),
        ] {
            assert_eq!(
                handle_wan_pon_set(
                    &make_req(&format!(r#"{{"registration_id":"{ok_reg}"}}"#)),
                    &tx,
                    &board,
                    "p-val-ok"
                )
                .status,
                200,
                "{ok_reg}"
            );
        }

        // 4. Legacy clear keys include regid and pon_mac; GET falls back to legacy pon_mac
        assert_eq!(pon_clear_option_keys(true, false), vec!["registration_id", "reg_id", "regid"]);
        assert_eq!(pon_clear_option_keys(false, true), vec!["macaddr", "pon_mac"]);
        let legacy_pon_cfg = sys.join("etc/config/pon");
        fs::write(&legacy_pon_cfg, "config pon 'main'\n\toption pon_mac '00:11:22:33:44:55'\n").unwrap();
        let legacy_body = resp_body(&handle_wan_pon_get(Some(&sys), &tx, &board));
        assert!(legacy_body.contains(r#""macaddr":"00:11:22:33:44:55""#), "{legacy_body}");

        // 5. Rollback restores /etc/config/pon, never deletes existing file on read failure, and removes pon_state.tsv
        let pon_cfg = sys.join("etc/config/pon");
        let orig = "config pon 'main'\n\toption mode 'xgpon'\n";
        fs::write(&pon_cfg, "config pon 'main'\n\toption mode 'broken'\n").unwrap();
        let tsv = tx.join("pon_state.tsv");
        assert!(tsv.exists());
        rollback_pon_cfg(&pon_cfg, None, true, "pon", &tsv, false);
        assert!(pon_cfg.exists(), "must never delete existing file when orig_raw is None");
        fs::write(&tsv, "mode\txgpon\n").unwrap();
        rollback_pon_cfg(&pon_cfg, Some(orig), true, "pon", &tsv, false);
        assert_eq!(fs::read_to_string(&pon_cfg).unwrap(), orig);
        assert!(!tsv.exists());

        // 6. GET exposes l2br state and recognizes EPON_LINK_UP as ready in receipt
        fs::create_dir_all(sys.join("sys/class/net/pon")).unwrap();
        fs::create_dir_all(sys.join("sys/kernel/debug")).unwrap();
        fs::create_dir_all(sys.join("sys/module/npu_pon/parameters")).unwrap();
        fs::write(
            sys.join("sys/kernel/debug/zx279133-l2br"),
            "ppu_armed=1 d13u_armed=1 active_count=1\nreject[0] dev=br-wan-bridge reason=pon_omci_unmapped\n",
        )
        .unwrap();
        fs::write(sys.join("sys/module/npu_pon/parameters/l2br_epon_untagged"), "Y\n").unwrap();
        fs::write(sys.join("sys/module/npu_pon/parameters/l2br_gpon_untagged"), "N\n").unwrap();
        fs::write(sys.join("tmp/zte_pon_status.json"), r#"{"o_state":"EPON_LINK_UP"}"#).unwrap();

        let body = resp_body(&handle_wan_pon_get(Some(&sys), &tx, &board));
        assert!(
            body.contains(
                r#""l2br":{"present":true,"ppu_armed":true,"d13u_armed":true,"epon_untagged":true,"gpon_untagged":false,"pon_omci_unmapped":["br-wan-bridge"]}"#
            ),
            "{body}"
        );
        assert!(body.contains(r#""hw_programmed":"true""#), "{body}");
        assert!(body.contains(r#""stage":"Proven""#), "{body}");

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn wave3_pon_class_a_timed_tx_clear_mac_class_b_and_schema_rejection() {
        let dir = temp_dir("w3_pon_tx");
        let sys = dir.join("sys");
        let tx = dir.join("tx");
        fs::create_dir_all(sys.join("etc/config")).unwrap();
        fs::create_dir_all(&tx).unwrap();
        let pon_path = sys.join("etc/config/pon");
        let base_pon = "\
config pon 'main'
\toption enabled '1'
\toption mode 'xgpon'
\toption serial_number 'ZTEG1234ABCD'
\toption loid 'LOID0001'
\toption macaddr '02:11:22:33:44:55'
";
        fs::write(&pon_path, base_pon).unwrap();
        let board = BoardCapabilities::g100s_17n3();

        // 1. Pre-commit schema rejection (multicast MAC) -> 400 & 0 disk writes & no tx dir
        let bad = handle_wan_pon_set_with_sysroot(
            &make_req(r#"{"macaddr":"01:11:22:33:44:55"}"#),
            Some(&sys),
            &tx,
            &board,
            "pon-bad-mac",
        );
        assert_eq!(bad.status, 400, "{}", resp_body(&bad));
        assert_eq!(fs::read_to_string(&pon_path).unwrap(), base_pon);
        assert!(!ferro_common::tx::tx_dir_path(Some(&sys)).exists());

        // 2. Class B metadata-only edit (`ge_ports`) -> ZERO /tmp/ferro-net-tx!
        let meta = handle_wan_pon_set_with_sysroot(
            &make_req(r#"{"ge_ports":4}"#),
            Some(&sys),
            &tx,
            &board,
            "pon-meta",
        );
        assert_eq!(meta.status, 200, "{}", resp_body(&meta));
        assert!(!resp_body(&meta).contains(r#""confirm_required":true"#));
        assert!(!ferro_common::tx::tx_dir_path(Some(&sys)).exists());
        assert!(fs::read_to_string(&pon_path).unwrap().contains("option ge_ports '4'"));

        // Reset baseline for Class A tests
        fs::write(&pon_path, base_pon).unwrap();

        // 3. Class A save changing mode/LOID/SN -> commit_timed_tx with tx_id + nested tx -> rollback restores!
        let r_a = handle_wan_pon_set_with_sysroot(
            &make_req(r#"{"mode":"10gepon_asym","loid":"LOID9999","serial_number":"ZTEG87654321"}"#),
            Some(&sys),
            &tx,
            &board,
            "pon-a",
        );
        assert_eq!(r_a.status, 200, "{}", resp_body(&r_a));
        let ab = resp_body(&r_a);
        assert!(ab.contains(r#""confirm_required":true"#), "{ab}");
        assert!(ab.contains(r#""domains":["pon_uplink"]"#), "{ab}");
        assert!(ab.contains(r#""tx":{"id":""#), "{ab}");
        let tx_id = extract_json_string(&ab, "tx_id").expect("pon tx_id");
        assert!(fs::read_to_string(&pon_path).unwrap().contains("option mode '10gepon_asym'"));
        let rb = crate::infra::tx::rollback_tx(Some(&sys), Some(&tx_id), None).unwrap();
        assert_eq!(rb.tx_id, tx_id);
        assert_eq!(fs::read_to_string(&pon_path).unwrap(), base_pon);

        // 4. Class A clear_mac -> clears macaddr under 90s tx, rollback restores original MAC!
        let r_clr = handle_wan_pon_set_with_sysroot(
            &make_req(r#"{"action":"clear_mac"}"#),
            Some(&sys),
            &tx,
            &board,
            "pon-clr-mac",
        );
        assert_eq!(r_clr.status, 200, "{}", resp_body(&r_clr));
        let cb = resp_body(&r_clr);
        assert!(cb.contains(r#""confirm_required":true"#), "{cb}");
        assert!(!fs::read_to_string(&pon_path).unwrap().contains("macaddr"));
        let clr_id = extract_json_string(&cb, "tx_id").expect("clr tx_id");
        crate::infra::tx::rollback_tx(Some(&sys), Some(&clr_id), None).unwrap();
        assert_eq!(fs::read_to_string(&pon_path).unwrap(), base_pon);

        let _ = fs::remove_dir_all(&dir);
    }
}
