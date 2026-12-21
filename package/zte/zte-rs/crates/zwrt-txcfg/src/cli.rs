// SPDX-License-Identifier: GPL-2.0-only
//! CLI entrypoint (`zwrt-cfg` / `zwrt-txcfg`): `show`, `validate`, `diff`, `commit`, `confirm`,
//! `rollback`, `recover`, `drift`, `authority`, `status`, `txguard`, `migrate-uci`, and `intent`.

use std::path::{Path, PathBuf};

use zte_sys::libc_ffi::realtime_sec;

use crate::authority::AuthorityRegistry;
use crate::diff::diff_configs;
use crate::intent::{compile_intent, INTENT_PRESETS};
use crate::schema::{ZwrtConfig, DEFAULT_CONFIG_PATH, DEFAULT_STATE_DIR};
use crate::tx::{
    begin_confirmed_for_path, check_expired, confirm, detect_external_drift,
    recover_incomplete_tx_at, rollback, run_txguard, tx_status, TxGuardRunOptions,
    DEFAULT_CONFIRM_TIMEOUT_SECS, DEFAULT_TXGUARD_POLL_MS,
};
use crate::uci_import::{import_legacy_uci, import_uci_lossless};
use crate::validate::preflight_check;

fn print_usage() {
    println!(
        "Usage: zwrt-cfg <subcommand> [options]\n\
         Subcommands:\n\
         \x20 show        [--config <path>] [--json]\n\
         \x20 validate    [--config <path>] [--json]\n\
         \x20 diff        <candidate.toml> [--config <path>] [--json]\n\
         \x20 commit      <candidate.toml> [--config <path>] [--state-dir <dir>] [--timeout <sec>] [--json]\n\
         \x20 confirm     [--state-dir <dir>] [--json]\n\
         \x20 rollback    [--state-dir <dir>] [--json]\n\
         \x20 recover     [--state-dir <dir>] [--force-boot-rollback] [--json]\n\
         \x20 drift       [--config <path>] [--state-dir <dir>] [--json]\n\
         \x20 authority   [--json]\n\
         \x20 status      [--state-dir <dir>] [--check-expired] [--json]\n\
         \x20 txguard     --tx-id <id> [--state-dir <dir>] [--timeout <sec>] [--generation <n>] [--expected-mgmt <url>] [--poll-ms <ms>] [--json]\n\
         \x20 migrate-uci [--uci-dir <dir>] [--out <path>] [--report] [--json]\n\
         \x20 intent      <preset|list> [--config <path>] [--out <path>] [--commit] [--state-dir <dir>] [--timeout <sec>] [--json]"
    );
}

fn load_or_default(path: &Path) -> Result<ZwrtConfig, String> {
    if path.exists() {
        ZwrtConfig::load_file(path)
    } else {
        Ok(ZwrtConfig::default())
    }
}

/// CLI entrypoint for `zwrt-cfg`.
pub fn run_cli(args: &[String]) -> i32 {
    let slice = match args.first().map(|s| s.as_str()) {
        Some(first) if first.ends_with("zwrt-cfg") || first.ends_with("zwrt-txcfg") => &args[1..],
        _ => args,
    };

    if slice.is_empty() {
        print_usage();
        return 0;
    }

    let sub = slice[0].as_str();
    if matches!(sub, "-h" | "--help" | "help") {
        print_usage();
        return 0;
    }

    let mut config_path = PathBuf::from(DEFAULT_CONFIG_PATH);
    let mut state_dir = PathBuf::from(DEFAULT_STATE_DIR);
    let mut uci_dir = PathBuf::from("/etc/config");
    let mut out_path: Option<PathBuf> = None;
    let mut timeout_secs = DEFAULT_CONFIRM_TIMEOUT_SECS;
    let mut tx_id: Option<String> = None;
    let mut generation: u64 = 0;
    let mut expected_mgmt = String::new();
    let mut poll_ms = DEFAULT_TXGUARD_POLL_MS;
    let mut json = false;
    let mut do_commit = false;
    let mut do_check_expired = false;
    let mut do_report = false;
    let mut force_boot_rollback = false;
    let mut positional: Vec<String> = Vec::new();

    let mut i = 1usize;
    while i < slice.len() {
        match slice[i].as_str() {
            "--json" => json = true,
            "--commit" => do_commit = true,
            "--check-expired" => do_check_expired = true,
            "--report" => do_report = true,
            "--force-boot-rollback" => force_boot_rollback = true,
            "--config" => {
                i += 1;
                if i >= slice.len() {
                    eprintln!("zwrt-cfg: --config requires a path");
                    return 2;
                }
                config_path = PathBuf::from(&slice[i]);
            }
            "--state-dir" => {
                i += 1;
                if i >= slice.len() {
                    eprintln!("zwrt-cfg: --state-dir requires a directory");
                    return 2;
                }
                state_dir = PathBuf::from(&slice[i]);
            }
            "--uci-dir" => {
                i += 1;
                if i >= slice.len() {
                    eprintln!("zwrt-cfg: --uci-dir requires a directory");
                    return 2;
                }
                uci_dir = PathBuf::from(&slice[i]);
            }
            "--out" => {
                i += 1;
                if i >= slice.len() {
                    eprintln!("zwrt-cfg: --out requires a path");
                    return 2;
                }
                out_path = Some(PathBuf::from(&slice[i]));
            }
            "--timeout" => {
                i += 1;
                if i >= slice.len() {
                    eprintln!("zwrt-cfg: --timeout requires seconds");
                    return 2;
                }
                match slice[i].parse::<u64>() {
                    Ok(v) if v >= 1 => timeout_secs = v,
                    _ => {
                        eprintln!("zwrt-cfg: invalid --timeout '{}'", slice[i]);
                        return 2;
                    }
                }
            }
            "--tx-id" => {
                i += 1;
                if i >= slice.len() {
                    eprintln!("zwrt-cfg: --tx-id requires an id");
                    return 2;
                }
                tx_id = Some(slice[i].clone());
            }
            "--generation" => {
                i += 1;
                if i >= slice.len() {
                    eprintln!("zwrt-cfg: --generation requires a number");
                    return 2;
                }
                match slice[i].parse::<u64>() {
                    Ok(v) => generation = v,
                    Err(_) => {
                        eprintln!("zwrt-cfg: invalid --generation '{}'", slice[i]);
                        return 2;
                    }
                }
            }
            "--expected-mgmt" => {
                i += 1;
                if i >= slice.len() {
                    eprintln!("zwrt-cfg: --expected-mgmt requires a URL");
                    return 2;
                }
                expected_mgmt = slice[i].clone();
            }
            "--poll-ms" => {
                i += 1;
                if i >= slice.len() {
                    eprintln!("zwrt-cfg: --poll-ms requires milliseconds");
                    return 2;
                }
                match slice[i].parse::<u64>() {
                    Ok(v) if v >= 1 => poll_ms = v,
                    _ => {
                        eprintln!("zwrt-cfg: invalid --poll-ms '{}'", slice[i]);
                        return 2;
                    }
                }
            }
            "-h" | "--help" => {
                print_usage();
                return 0;
            }
            other if other.starts_with('-') => {
                eprintln!("zwrt-cfg: unknown flag '{other}'");
                return 2;
            }
            other => positional.push(other.to_string()),
        }
        i += 1;
    }

    match sub {
        "show" => match load_or_default(&config_path) {
            Ok(cfg) => {
                if json {
                    println!("{}", cfg.to_json());
                } else {
                    print!("{}", cfg.to_toml());
                }
                0
            }
            Err(e) => {
                eprintln!("zwrt-cfg: {e}");
                1
            }
        },
        "validate" => {
            let target = positional
                .first()
                .map(PathBuf::from)
                .unwrap_or(config_path);
            let cfg = match ZwrtConfig::load_file(&target) {
                Ok(c) => c,
                Err(e) => {
                    eprintln!("zwrt-cfg: {e}");
                    return 1;
                }
            };
            let report = preflight_check(&cfg);
            if json {
                println!("{}", report.to_json());
            } else {
                print!("{}", report.to_text());
            }
            if report.ok { 0 } else { 1 }
        }
        "diff" => {
            let Some(cand_arg) = positional.first() else {
                eprintln!("zwrt-cfg: diff requires <candidate.toml>");
                return 2;
            };
            let old_cfg = match load_or_default(&config_path) {
                Ok(c) => c,
                Err(e) => {
                    eprintln!("zwrt-cfg: {e}");
                    return 1;
                }
            };
            let new_cfg = match ZwrtConfig::load_file(Path::new(cand_arg)) {
                Ok(c) => c,
                Err(e) => {
                    eprintln!("zwrt-cfg: {e}");
                    return 1;
                }
            };
            let diff = diff_configs(&old_cfg, &new_cfg);
            if json {
                println!("{}", diff.to_json());
            } else {
                print!("{}", diff.to_text());
            }
            0
        }
        "commit" => {
            let Some(cand_arg) = positional.first() else {
                eprintln!("zwrt-cfg: commit requires <candidate.toml>");
                return 2;
            };
            let new_cfg = match ZwrtConfig::load_file(Path::new(cand_arg)) {
                Ok(c) => c,
                Err(e) => {
                    eprintln!("zwrt-cfg: {e}");
                    return 1;
                }
            };
            match begin_confirmed_for_path(&state_dir, &config_path, &new_cfg, timeout_secs) {
                Ok(st) => {
                    let now = realtime_sec();
                    if json {
                        println!("{}", st.to_json(now));
                    } else {
                        println!(
                            "COMMIT PENDING tx_id={} timeout={}s changes={}",
                            st.tx_id, st.timeout_secs, st.diff_count
                        );
                    }
                    0
                }
                Err(e) => {
                    eprintln!("zwrt-cfg: {e}");
                    1
                }
            }
        }
        "confirm" => match confirm(&state_dir) {
            Ok(st) => {
                let now = realtime_sec();
                if json {
                    println!("{}", st.to_json(now));
                } else {
                    println!("CONFIRMED tx_id={}", st.tx_id);
                }
                0
            }
            Err(e) => {
                eprintln!("zwrt-cfg: {e}");
                1
            }
        },
        "rollback" => match rollback(&state_dir) {
            Ok(st) => {
                let now = realtime_sec();
                if json {
                    println!("{}", st.to_json(now));
                } else {
                    println!("ROLLED BACK tx_id={}", st.tx_id);
                }
                0
            }
            Err(e) => {
                eprintln!("zwrt-cfg: {e}");
                1
            }
        },
        "status" => {
            let state = if do_check_expired {
                match check_expired(&state_dir) {
                    Ok(Some(reverted)) => reverted,
                    Ok(None) => match tx_status(&state_dir) {
                        Ok(s) => s,
                        Err(e) => {
                            eprintln!("zwrt-cfg: {e}");
                            return 1;
                        }
                    },
                    Err(e) => {
                        eprintln!("zwrt-cfg: {e}");
                        return 1;
                    }
                }
            } else {
                match tx_status(&state_dir) {
                    Ok(s) => s,
                    Err(e) => {
                        eprintln!("zwrt-cfg: {e}");
                        return 1;
                    }
                }
            };
            let now = realtime_sec();
            if json {
                println!("{}", state.to_json(now));
            } else {
                println!(
                    "status={} tx_id={} remaining={}s ({})",
                    state.status.as_str(),
                    if state.tx_id.is_empty() { "-" } else { &state.tx_id },
                    state.remaining_secs(now),
                    state.message
                );
            }
            0
        }
        "recover" => match recover_incomplete_tx_at(&state_dir, realtime_sec(), force_boot_rollback) {
            Ok(rep) => {
                if json {
                    println!("{}", rep.to_json());
                } else {
                    println!(
                        "RECOVER action={} prev={} final={} ({})",
                        rep.action.as_str(),
                        rep.previous_phase.as_str(),
                        rep.final_phase.as_str(),
                        rep.message
                    );
                }
                0
            }
            Err(e) => {
                eprintln!("zwrt-cfg: {e}");
                1
            }
        },
        "drift" => match detect_external_drift(&state_dir, &config_path, &[]) {
            Ok(rep) => {
                if json {
                    println!("{}", rep.to_json());
                } else {
                    print!("{}", rep.to_text());
                }
                if rep.has_drift { 3 } else { 0 }
            }
            Err(e) => {
                eprintln!("zwrt-cfg: {e}");
                1
            }
        },
        "authority" => {
            let reg = AuthorityRegistry::ferro_default();
            if json {
                println!("{}", reg.to_json());
            } else {
                for spec in crate::authority::CANONICAL_UCI_DOMAINS {
                    println!(
                        "{:<14} {:<11} confirm={:<5} {}",
                        spec.canonical_name,
                        spec.authority.as_str(),
                        spec.requires_confirm,
                        spec.description
                    );
                }
            }
            0
        }
        "txguard" => {
            let Some(tx_id) = tx_id else {
                eprintln!("zwrt-cfg: txguard requires --tx-id <id>");
                return 2;
            };
            let mut opts = TxGuardRunOptions::new(tx_id, &state_dir, timeout_secs);
            opts.generation = generation;
            opts.expected_management_path = expected_mgmt;
            opts.poll_interval_ms = poll_ms;
            match run_txguard(&opts) {
                Ok(rep) => {
                    if json {
                        println!("{}", rep.to_json());
                    } else {
                        println!(
                            "TXGUARD {} tx_id={} phase={} state={} ({})",
                            rep.outcome.as_str().to_ascii_uppercase(),
                            rep.tx_id,
                            rep.final_phase.as_str(),
                            rep.state.as_str(),
                            rep.message
                        );
                    }
                    0
                }
                Err(e) => {
                    eprintln!("zwrt-cfg: {e}");
                    1
                }
            }
        }
        "migrate-uci" => {
            if do_report {
                match import_uci_lossless(&uci_dir) {
                    Ok(res) => {
                        if let Some(ref out) = out_path {
                            if let Err(e) = res.config.save_atomic(out) {
                                eprintln!("zwrt-cfg: {e}");
                                return 1;
                            }
                        }
                        if json {
                            println!("{}", res.report.to_json());
                        } else {
                            print!("{}", res.report.to_text());
                        }
                        0
                    }
                    Err(e) => {
                        eprintln!("zwrt-cfg: {e}");
                        1
                    }
                }
            } else {
                let cfg = import_legacy_uci(&uci_dir);
                if let Some(ref out) = out_path {
                    if let Err(e) = cfg.save_atomic(out) {
                        eprintln!("zwrt-cfg: {e}");
                        return 1;
                    }
                }
                if json {
                    println!("{}", cfg.to_json());
                } else {
                    print!("{}", cfg.to_toml());
                }
                0
            }
        }
        "intent" => {
            let Some(preset) = positional.first() else {
                eprintln!("zwrt-cfg: intent requires <preset|list>");
                return 2;
            };
            if preset == "list" {
                for (name, desc) in INTENT_PRESETS {
                    println!("{:<20} {}", name, desc);
                }
                return 0;
            }
            let base = match load_or_default(&config_path) {
                Ok(c) => c,
                Err(e) => {
                    eprintln!("zwrt-cfg: {e}");
                    return 1;
                }
            };
            let (compiled, summary) = match compile_intent(&base, preset) {
                Ok(pair) => pair,
                Err(e) => {
                    eprintln!("zwrt-cfg: {e}");
                    return 1;
                }
            };
            if let Some(ref out) = out_path {
                if let Err(e) = compiled.save_atomic(out) {
                    eprintln!("zwrt-cfg: {e}");
                    return 1;
                }
            }
            if do_commit {
                match begin_confirmed_for_path(&state_dir, &config_path, &compiled, timeout_secs) {
                    Ok(st) => {
                        let now = realtime_sec();
                        if json {
                            println!("{}", st.to_json(now));
                        } else {
                            println!("{summary}\nCOMMIT PENDING tx_id={}", st.tx_id);
                        }
                        return 0;
                    }
                    Err(e) => {
                        eprintln!("zwrt-cfg: {e}");
                        return 1;
                    }
                }
            }
            if json {
                println!("{}", compiled.to_json());
            } else {
                eprintln!("# {summary}");
                print!("{}", compiled.to_toml());
            }
            0
        }
        unknown => {
            eprintln!("zwrt-cfg: unknown subcommand '{unknown}'");
            print_usage();
            2
        }
    }
}
