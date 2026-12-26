// SPDX-License-Identifier: GPL-2.0-only
//! FerroOS 6.0 deterministic schema-versioned UCI & boot migration engine (`ferro-migrate`).
//!
//! Replaces 23 fragmented `uci-defaults` shell scripts with a single atomic, idempotent,
//! schema-versioned engine stored in `/etc/config/ferroos` (`CURRENT_SCHEMA = 14`).

mod early;
mod env;
mod reconcile;
mod steps;
mod wifi;

#[cfg(test)]
mod tests;

use std::path::{Path, PathBuf};

use ferro_common::json::JsonValue;

use crate::env::Env;

pub const CURRENT_SCHEMA: u32 = 14;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Phase {
    Early,
    Main,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MigrationState {
    pub schema_version: u32,
    pub last_firmware: String,
    pub bootstrap_mode: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RunReport {
    pub phase: Phase,
    pub is_upgrade: bool,
    pub start_schema: u32,
    pub end_schema: u32,
    pub last_firmware: String,
    pub warnings: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MigrationStatus {
    pub schema_version: u32,
    pub current_schema: u32,
    pub up_to_date: bool,
    pub last_firmware: String,
    pub current_firmware: String,
    pub board: String,
    pub is_g100: bool,
}

impl MigrationStatus {
    pub fn to_json(&self) -> JsonValue {
        JsonValue::Object(vec![
            (
                "schema_version".to_string(),
                JsonValue::Uint(self.schema_version as u64),
            ),
            (
                "current_schema".to_string(),
                JsonValue::Uint(self.current_schema as u64),
            ),
            ("up_to_date".to_string(), JsonValue::Bool(self.up_to_date)),
            (
                "last_firmware".to_string(),
                JsonValue::Str(self.last_firmware.clone()),
            ),
            (
                "current_firmware".to_string(),
                JsonValue::Str(self.current_firmware.clone()),
            ),
            ("board".to_string(), JsonValue::Str(self.board.clone())),
            ("is_g100".to_string(), JsonValue::Bool(self.is_g100)),
        ])
    }
}

fn load_state(env: &Env) -> Result<MigrationState, String> {
    let pkg = env
        .load_uci_or_empty("ferroos")
        .map_err(|e| format!("load /etc/config/ferroos failed: {e}"))?;
    let schema_version = pkg
        .get("migration", "schema_version")
        .and_then(|s| s.parse::<u32>().ok())
        .unwrap_or(0);
    let last_firmware = pkg
        .get("migration", "last_firmware")
        .unwrap_or("")
        .to_string();
    let bootstrap_mode = pkg
        .get("migration", "bootstrap_mode")
        .filter(|s| !s.is_empty())
        .map(str::to_string);
    Ok(MigrationState {
        schema_version,
        last_firmware,
        bootstrap_mode,
    })
}

fn save_schema_version(
    env: &Env,
    version: u32,
    bootstrap_mode: Option<&str>,
) -> Result<(), String> {
    let mut pkg = env
        .load_uci_or_empty("ferroos")
        .map_err(|e| format!("load ferroos failed: {e}"))?;
    pkg.ensure_named_section("migration", "migration");
    pkg.set("migration", "schema_version", &version.to_string());
    if pkg.get("migration", "last_firmware").is_none() {
        pkg.set("migration", "last_firmware", "");
    }
    if let Some(mode) = bootstrap_mode {
        pkg.set("migration", "bootstrap_mode", mode);
    }
    pkg.save_if_dirty()
        .map_err(|e| format!("commit ferroos failed: {e}"))?;
    Ok(())
}

fn finalize_main_state(env: &Env, current_fw: &str) -> Result<(), String> {
    let mut pkg = env
        .load_uci_or_empty("ferroos")
        .map_err(|e| format!("load ferroos failed: {e}"))?;
    pkg.ensure_named_section("migration", "migration");
    pkg.delete_option("migration", "bootstrap_mode");
    if !current_fw.is_empty() && pkg.get("migration", "last_firmware") != Some(current_fw) {
        pkg.set("migration", "last_firmware", current_fw);
    }
    pkg.save_if_dirty()
        .map_err(|e| format!("commit ferroos failed: {e}"))?;
    Ok(())
}

/// Detect whether the target root represents a keep-config upgrade vs a fresh install.
fn detect_is_upgrade(env: &Env, state: &MigrationState) -> bool {
    match state.bootstrap_mode.as_deref() {
        Some("fresh") => return false,
        Some("upgrade") => return true,
        _ => {}
    }
    if state.schema_version >= CURRENT_SCHEMA || !state.last_firmware.is_empty() {
        return true;
    }
    if env.read_trimmed("/tmp/zwrt-config-restored").as_deref() == Some("ok") {
        return true;
    }
    if let Some(raw) = env.read_to_string("/overlay/.zwrt/config-restored.json") {
        if ferro_common::manifest::ConfigRestoredMarker::parse(&raw).is_ok_and(|m| m.is_ok()) {
            return true;
        }
    }
    if env.exists("/etc/config/zte-pon") {
        return true;
    }

    const LEGACY_SYS_SENTINELS: &[&str] = &[
        "zte_onu_net_init",
        "g100s_idle_svc_init",
        "istoreos_defaults_init",
        "ferro402_mem_slim_migrated",
        "ferro402_plugins_ondemand_migrated",
        "g100s_wifi_uapsd_v507",
        "g100s_wifi_mesh_init",
        "g100s_wifi_lowlat_v213",
        "g100s_wifi_mlo_lowlat_v221",
        "g100s_wifi_clean_v602",
        "g100s_mt7996e_mru_init",
        "ferro_apid_uhttpd_init",
        "zte_duid_ll_migrated",
        "istoreos_upnp_force_init",
        "zte_fttr_bridge_init",
        "zx279133_wan_ports_init",
        "sr1010_defaults",
        "g100s_dns_init",
    ];
    if let Ok(sys) = env.load_uci("system") {
        for &key in LEGACY_SYS_SENTINELS {
            if sys.get("@system[0]", key) == Some("1")
                || sys.get("@system[-1]", key) == Some("1")
            {
                return true;
            }
        }
    }

    if let Ok(cf) = env.load_uci("cpufreq") {
        for key in [
            "zwrt_gov_migrated",
            "ferro40_gov_migrated",
            "zwrt_maxfreq_migrated",
        ] {
            if cf.get("@cpufreq[0]", key) == Some("1") {
                return true;
            }
        }
    }

    if let Ok(zm) = env.load_uci("zmesh") {
        if zm.get("global", "_migrated_zte_mesh") == Some("1") {
            return true;
        }
    }

    if let Ok(net) = env.load_uci("network") {
        if let Some(ip) = net.get("lan", "ipaddr").filter(|s| !s.is_empty()) {
            if !matches!(ip, "192.168.1.1" | "192.168.1.1/24") {
                return true;
            }
        }
        if let Some(proto) = net.get("lan", "proto").filter(|s| !s.is_empty()) {
            if proto != "static" {
                return true;
            }
        }
    }

    false
}

/// Execute `preinit-mru` beneath `root`.
pub fn preinit_mru(root: &Path) -> Result<bool, String> {
    let env = Env::new(root);
    let state = load_state(&env)?;
    early::run_preinit_mru(&env, state.schema_version)
}

/// Query current migration state beneath `root`.
pub fn status(root: &Path) -> Result<MigrationStatus, String> {
    let env = Env::new(root);
    let state = load_state(&env)?;
    let current_firmware = env.current_firmware_version();
    Ok(MigrationStatus {
        schema_version: state.schema_version,
        current_schema: CURRENT_SCHEMA,
        up_to_date: state.schema_version >= CURRENT_SCHEMA,
        last_firmware: state.last_firmware,
        current_firmware,
        board: env.board_name(),
        is_g100: env.is_g100_board(),
    })
}

/// Execute migration phase (`Phase::Early` or `Phase::Main`) beneath `root`.
pub fn run_phase(root: &Path, phase: Phase) -> Result<RunReport, String> {
    let env = Env::new(root);
    let mut state = load_state(&env)?;
    let start_schema = state.schema_version;
    let is_upgrade = detect_is_upgrade(&env, &state);
    let current_fw = env.current_firmware_version();
    let firmware_changed =
        state.last_firmware.is_empty() || (!current_fw.is_empty() && state.last_firmware != current_fw);
    let mut warnings = Vec::new();

    let boot_mode_tag = if state.schema_version < CURRENT_SCHEMA {
        Some(if is_upgrade { "upgrade" } else { "fresh" })
    } else {
        None
    };

    match phase {
        Phase::Early => {
            if state.schema_version < 1 {
                early::step_s01_pon_legacy_consolidate(&env)?;
                save_schema_version(&env, 1, boot_mode_tag)?;
                state.schema_version = 1;
            }
            if state.schema_version < 2 {
                early::step_s02_duid_ll_from_factory(&env)?;
                save_schema_version(&env, 2, boot_mode_tag)?;
                state.schema_version = 2;
            }
            early::reconcile_e1_compat_version_sync(&env, firmware_changed)?;
        }
        Phase::Main => {
            if state.schema_version < 3 {
                steps::step_s03_onu_lan_fresh_defaults(&env, is_upgrade)?;
                save_schema_version(&env, 3, boot_mode_tag)?;
                state.schema_version = 3;
            }
            if state.schema_version < 4 {
                steps::step_s04_system_base_defaults(&env, is_upgrade)?;
                save_schema_version(&env, 4, boot_mode_tag)?;
                state.schema_version = 4;
            }
            if state.schema_version < 5 {
                steps::step_s05_firewall_offload_fullcone(&env)?;
                save_schema_version(&env, 5, boot_mode_tag)?;
                state.schema_version = 5;
            }
            if state.schema_version < 6 {
                steps::step_s06_cpufreq_v40_policy(&env)?;
                save_schema_version(&env, 6, boot_mode_tag)?;
                state.schema_version = 6;
            }
            if state.schema_version < 7 {
                steps::step_s07_idle_services_and_mem_slim(&env)?;
                save_schema_version(&env, 7, boot_mode_tag)?;
                state.schema_version = 7;
            }
            if state.schema_version < 8 {
                steps::step_s08_zmesh_and_fttr_bridge(&env)?;
                save_schema_version(&env, 8, boot_mode_tag)?;
                state.schema_version = 8;
            }
            if state.schema_version < 9 {
                steps::step_s09_ipsec_gw_dns_compact_once(&env)?;
                save_schema_version(&env, 9, boot_mode_tag)?;
                state.schema_version = 9;
            }
            if state.schema_version < 10 {
                steps::step_s10_wan_ports_fw4_include(&env)?;
                save_schema_version(&env, 10, boot_mode_tag)?;
                state.schema_version = 10;
            }
            if state.schema_version < 11 {
                steps::step_s11_ferro_apid_uhttpd_baseline(&env)?;
                save_schema_version(&env, 11, boot_mode_tag)?;
                state.schema_version = 11;
            }
            if state.schema_version < 12 {
                wifi::step_s12_wifi_mru_and_fresh_baseline(&env, is_upgrade)?;
                save_schema_version(&env, 12, boot_mode_tag)?;
                state.schema_version = 12;
            }
            if state.schema_version < 13 {
                wifi::step_s13_wifi_lowlat_radio_and_ap(&env)?;
                save_schema_version(&env, 13, boot_mode_tag)?;
                state.schema_version = 13;
            }
            if state.schema_version < 14 {
                wifi::step_s14_wifi_uapsd_v507_once(&env, is_upgrade, &mut warnings)?;
                save_schema_version(&env, 14, boot_mode_tag)?;
                state.schema_version = 14;
            }
            wifi::step_wifi_clean_v602(&env)?;

            // Per-upgrade / invariant reconcilers R1–R10 (strictly idempotent & non-destructive;
            // failures in non-critical reconcilers log warnings instead of blocking subsequent ones).
            for (name, res) in [
                ("R1", reconcile::reconcile_r1_zx201_conduit_guard(&env)),
                ("R2", reconcile::reconcile_r2_pon_wan_proto_repair(&env)),
                ("R3", reconcile::reconcile_r3_fw4_and_ota_mirror(&env)),
                ("R4", reconcile::reconcile_r4_kmods_and_distfeeds(&env)),
                ("R5", reconcile::reconcile_r5_unshadow_rc_local_and_keep(&env)),
                ("R6", reconcile::reconcile_r6_ota_crontab_ensure(&env)),
                ("R7", reconcile::reconcile_r7_uhttpd_http_mode(&env)),
            ] {
                if let Err(err) = res {
                    let msg = format!("{name} warning: {err}");
                    eprintln!("ferro-migrate: {msg}");
                    warnings.push(msg);
                }
            }
            let _ = reconcile::reconcile_r8_ttyd_init_guard_nonfatal(&env, &mut warnings);
            if let Err(err) = reconcile::reconcile_r9_leds(&env) {
                let msg = format!("R9 warning: {err}");
                eprintln!("ferro-migrate: {msg}");
                warnings.push(msg);
            }
            if let Err(err) = reconcile::reconcile_r11_v602_daemon_and_sysctl_hygiene(&env) {
                let msg = format!("R11 warning: {err}");
                eprintln!("ferro-migrate: {msg}");
                warnings.push(msg);
            }
            reconcile::reconcile_r10_lowlat_boot_kick(&env);

            finalize_main_state(&env, &current_fw)?;
            if !current_fw.is_empty() {
                state.last_firmware = current_fw;
            }
        }
    }

    Ok(RunReport {
        phase,
        is_upgrade,
        start_schema,
        end_schema: state.schema_version,
        last_firmware: state.last_firmware,
        warnings,
    })
}

fn print_usage() {
    eprintln!(
        "Usage: ferro-migrate <command> [options]\n\
         Commands:\n\
         \trun --phase early|main [--root <dir>]\n\
         \tpreinit-mru [--root <dir>]\n\
         \tstatus [--root <dir>]\n"
    );
}

fn parse_root_flag(args: &[String]) -> Result<PathBuf, String> {
    let mut root = PathBuf::from("/");
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--root" => {
                let val = args
                    .get(i + 1)
                    .ok_or_else(|| "missing value for --root".to_string())?;
                root = PathBuf::from(val);
                i += 2;
            }
            other if other.starts_with("--root=") => {
                root = PathBuf::from(&other["--root=".len()..]);
                i += 1;
            }
            other => return Err(format!("unknown argument: {other}")),
        }
    }
    Ok(root)
}

/// Multi-call applet CLI entry point (`argv[0] == "ferro-migrate"`).
pub fn run_cli(args: &[String]) -> i32 {
    let rest: &[String] = match args.first().map(String::as_str) {
        Some("run" | "preinit-mru" | "status" | "-h" | "--help") => args,
        Some(_) => &args[1..],
        None => &[],
    };

    let Some(cmd) = rest.first().map(String::as_str) else {
        print_usage();
        return 2;
    };

    match cmd {
        "-h" | "--help" => {
            print_usage();
            0
        }
        "preinit-mru" => match parse_root_flag(&rest[1..]) {
            Ok(root) => match preinit_mru(&root) {
                Ok(_) => 0,
                Err(e) => {
                    eprintln!("ferro-migrate: preinit-mru failed: {e}");
                    1
                }
            },
            Err(e) => {
                eprintln!("ferro-migrate: {e}");
                2
            }
        },
        "status" => match parse_root_flag(&rest[1..]) {
            Ok(root) => match status(&root) {
                Ok(st) => {
                    println!("{}", st.to_json().to_json_pretty());
                    0
                }
                Err(e) => {
                    eprintln!("ferro-migrate: status failed: {e}");
                    1
                }
            },
            Err(e) => {
                eprintln!("ferro-migrate: {e}");
                2
            }
        },
        "run" => {
            let mut phase: Option<Phase> = None;
            let mut root = PathBuf::from("/");
            let tail = &rest[1..];
            let mut i = 0;
            while i < tail.len() {
                match tail[i].as_str() {
                    "--phase" => {
                        let Some(val) = tail.get(i + 1) else {
                            eprintln!("ferro-migrate: missing value for --phase");
                            return 2;
                        };
                        phase = match val.as_str() {
                            "early" => Some(Phase::Early),
                            "main" => Some(Phase::Main),
                            other => {
                                eprintln!("ferro-migrate: invalid --phase '{other}' (expected early|main)");
                                return 2;
                            }
                        };
                        i += 2;
                    }
                    other if other.starts_with("--phase=") => {
                        let val = &other["--phase=".len()..];
                        phase = match val {
                            "early" => Some(Phase::Early),
                            "main" => Some(Phase::Main),
                            _ => {
                                eprintln!("ferro-migrate: invalid --phase '{val}' (expected early|main)");
                                return 2;
                            }
                        };
                        i += 1;
                    }
                    "--root" => {
                        let Some(val) = tail.get(i + 1) else {
                            eprintln!("ferro-migrate: missing value for --root");
                            return 2;
                        };
                        root = PathBuf::from(val);
                        i += 2;
                    }
                    other if other.starts_with("--root=") => {
                        root = PathBuf::from(&other["--root=".len()..]);
                        i += 1;
                    }
                    other => {
                        eprintln!("ferro-migrate: unknown argument '{other}'");
                        return 2;
                    }
                }
            }
            let Some(ph) = phase else {
                eprintln!("ferro-migrate: --phase early|main is required");
                return 2;
            };
            match run_phase(&root, ph) {
                Ok(_) => 0,
                Err(e) => {
                    eprintln!("ferro-migrate: {e}");
                    1
                }
            }
        }
        other => {
            eprintln!("ferro-migrate: unknown command '{other}'");
            print_usage();
            2
        }
    }
}
