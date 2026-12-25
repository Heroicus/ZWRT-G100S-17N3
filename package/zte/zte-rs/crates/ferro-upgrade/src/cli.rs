// SPDX-License-Identifier: GPL-2.0-only
//! Command-line interface for `ferro-upgrade` (`pack`, `list`, `verify`, `unpack`, `inspect-image`).

use std::fs::{self, File};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use ferro_common::json::JsonValue;
use ferro_common::manifest::BackupProfile;

use crate::image::inspect_image_impl;
use crate::unpack::unpack_archive_inner;
use crate::verify::{verify_archive_inner, INSUFFICIENT_SPACE_PREFIX};
use crate::{
    list_files, pack_to_file, pack_to_writer, PackOptions, UnpackMode, UnpackOptions, VerifyMode,
    VerifyOptions, VerifyReport,
};

static STDIN_TMP_SEQ: AtomicU64 = AtomicU64::new(0);

pub fn run_cli(args: &[String]) -> i32 {
    if args.len() < 2 {
        print_usage(true);
        return 1;
    }
    match args[1].as_str() {
        "-h" | "--help" | "help" => {
            print_usage(false);
            0
        }
        "-V" | "--version" => {
            println!("ferro-upgrade 6.0");
            0
        }
        "pack" => cmd_pack(&args[2..]),
        "list" => cmd_list(&args[2..]),
        "verify" => cmd_verify(&args[2..]),
        "unpack" => cmd_unpack(&args[2..]),
        "inspect-image" => cmd_inspect_image(&args[2..]),
        other => {
            eprintln!("ferro-upgrade: unknown subcommand '{other}'");
            print_usage(true);
            1
        }
    }
}

fn print_usage(to_stderr: bool) {
    let text = "\
Usage: ferro-upgrade <subcommand> [options]

Subcommands:
  pack          --profile <upgrade|web-config> [--output <path|->] [--conffiles <path>]
                [--overlay <path>] [--skip-unchanged] [--staged-fw-bytes <N>] [--sysroot <dir>]
  list          --profile <upgrade|web-config> [--conffiles <path>] [--overlay <path>]
                [--skip-unchanged] [--sysroot <dir>]
  verify        <archive> --mode <upgrade|web-restore> [--ubi-avail-bytes <N>]
                [--rootfs-bytes <N>] [--leb-bytes <N>] [--max-uncompressed <N>] [--json]
  unpack        <archive|-> --mode <preinit|live-restore> [--target <dir>]
                [--max-uncompressed <N>] [--sync-compat|--no-sync-compat]
                [--state-file <path>] [--persistent-marker <path>] [--uncompressed] [--json]
  inspect-image <image> [--board <id>] [--extract-dir <dir>] [--extract-sig-dir <dir>]
";
    if to_stderr {
        eprint!("{text}");
    } else {
        print!("{text}");
    }
}

fn next_arg<'a>(args: &'a [String], i: &mut usize, flag: &str) -> Result<&'a str, String> {
    *i += 1;
    args.get(*i)
        .map(String::as_str)
        .ok_or_else(|| format!("missing value for {flag}"))
}

fn parse_u64_arg(val: &str, flag: &str) -> Result<u64, String> {
    val.parse::<u64>()
        .map_err(|_| format!("invalid integer '{val}' for {flag}"))
}

fn cmd_pack(args: &[String]) -> i32 {
    let mut opts = PackOptions::default();
    let mut output: String = "-".to_string();
    let mut i = 0;

    while i < args.len() {
        match args[i].as_str() {
            "--profile" => {
                let Ok(v) = next_arg(args, &mut i, "--profile") else {
                    eprintln!("ferro-upgrade pack: missing value for --profile");
                    return 1;
                };
                match BackupProfile::from_str(v) {
                    Ok(p) => opts.profile = p,
                    Err(e) => {
                        eprintln!("ferro-upgrade pack: {e}");
                        return 1;
                    }
                }
            }
            "--output" | "-o" => {
                let Ok(v) = next_arg(args, &mut i, "--output") else {
                    eprintln!("ferro-upgrade pack: missing value for --output");
                    return 1;
                };
                output = v.to_string();
            }
            "--conffiles" => {
                let Ok(v) = next_arg(args, &mut i, "--conffiles") else {
                    eprintln!("ferro-upgrade pack: missing value for --conffiles");
                    return 1;
                };
                opts.conffiles_list = Some(PathBuf::from(v));
            }
            "--overlay" => {
                let Ok(v) = next_arg(args, &mut i, "--overlay") else {
                    eprintln!("ferro-upgrade pack: missing value for --overlay");
                    return 1;
                };
                opts.overlay_dir = Some(PathBuf::from(v));
            }
            "--skip-unchanged" => opts.skip_unchanged = true,
            "--staged-fw-bytes" => {
                let res = next_arg(args, &mut i, "--staged-fw-bytes")
                    .and_then(|v| parse_u64_arg(v, "--staged-fw-bytes"));
                match res {
                    Ok(n) => opts.staged_fw_bytes = n,
                    Err(e) => {
                        eprintln!("ferro-upgrade pack: {e}");
                        return 1;
                    }
                }
            }
            "--sysroot" => {
                let Ok(v) = next_arg(args, &mut i, "--sysroot") else {
                    eprintln!("ferro-upgrade pack: missing value for --sysroot");
                    return 1;
                };
                opts.sysroot = PathBuf::from(v);
            }
            "-h" | "--help" => {
                print_usage(false);
                return 0;
            }
            other => {
                eprintln!("ferro-upgrade pack: unknown argument '{other}'");
                return 1;
            }
        }
        i += 1;
    }

    let res = if output == "-" {
        let stdout = io::stdout();
        let lock = stdout.lock();
        pack_to_writer(lock, &opts)
    } else {
        pack_to_file(Path::new(&output), &opts)
    };

    match res {
        Ok(_) => 0,
        Err(e) => {
            eprintln!("ferro-upgrade pack: {e}");
            1
        }
    }
}

fn cmd_list(args: &[String]) -> i32 {
    let mut opts = PackOptions {
        profile: BackupProfile::WebConfig,
        ..PackOptions::default()
    };
    let mut i = 0;

    while i < args.len() {
        match args[i].as_str() {
            "--profile" => {
                let Ok(v) = next_arg(args, &mut i, "--profile") else {
                    eprintln!("ferro-upgrade list: missing value for --profile");
                    return 1;
                };
                match BackupProfile::from_str(v) {
                    Ok(p) => opts.profile = p,
                    Err(e) => {
                        eprintln!("ferro-upgrade list: {e}");
                        return 1;
                    }
                }
            }
            "--conffiles" => {
                let Ok(v) = next_arg(args, &mut i, "--conffiles") else {
                    eprintln!("ferro-upgrade list: missing value for --conffiles");
                    return 1;
                };
                opts.conffiles_list = Some(PathBuf::from(v));
            }
            "--overlay" => {
                let Ok(v) = next_arg(args, &mut i, "--overlay") else {
                    eprintln!("ferro-upgrade list: missing value for --overlay");
                    return 1;
                };
                opts.overlay_dir = Some(PathBuf::from(v));
            }
            "--skip-unchanged" => opts.skip_unchanged = true,
            "--sysroot" => {
                let Ok(v) = next_arg(args, &mut i, "--sysroot") else {
                    eprintln!("ferro-upgrade list: missing value for --sysroot");
                    return 1;
                };
                opts.sysroot = PathBuf::from(v);
            }
            "-h" | "--help" => {
                print_usage(false);
                return 0;
            }
            other => {
                eprintln!("ferro-upgrade list: unknown argument '{other}'");
                return 1;
            }
        }
        i += 1;
    }

    match list_files(&opts) {
        Ok(files) => {
            let stdout = io::stdout();
            let mut lock = stdout.lock();
            for f in files {
                if writeln!(lock, "{f}").is_err() {
                    return 1;
                }
            }
            0
        }
        Err(e) => {
            eprintln!("ferro-upgrade list: {e}");
            1
        }
    }
}

fn cmd_verify(args: &[String]) -> i32 {
    let mut mode = VerifyMode::Upgrade;
    let mut max_uncompressed_override: Option<u64> = None;
    let mut ubi_avail_bytes: Option<u64> = None;
    let mut rootfs_bytes: Option<u64> = None;
    let mut leb_bytes: Option<u64> = None;
    let mut emit_json = false;
    let mut uncompressed = false;
    let mut archive_arg: Option<String> = None;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--mode" => {
                let Ok(v) = next_arg(args, &mut i, "--mode") else {
                    eprintln!("ferro-upgrade verify: missing value for --mode");
                    return 1;
                };
                mode = match v {
                    "upgrade" => VerifyMode::Upgrade,
                    "web-restore" => VerifyMode::WebRestore,
                    other => {
                        eprintln!("ferro-upgrade verify: invalid mode '{other}'");
                        return 1;
                    }
                };
            }
            "--ubi-avail-bytes" => {
                match next_arg(args, &mut i, "--ubi-avail-bytes")
                    .and_then(|v| parse_u64_arg(v, "--ubi-avail-bytes"))
                {
                    Ok(n) => ubi_avail_bytes = Some(n),
                    Err(e) => {
                        eprintln!("ferro-upgrade verify: {e}");
                        return 1;
                    }
                }
            }
            "--rootfs-bytes" => {
                match next_arg(args, &mut i, "--rootfs-bytes")
                    .and_then(|v| parse_u64_arg(v, "--rootfs-bytes"))
                {
                    Ok(n) => rootfs_bytes = Some(n),
                    Err(e) => {
                        eprintln!("ferro-upgrade verify: {e}");
                        return 1;
                    }
                }
            }
            "--leb-bytes" => {
                match next_arg(args, &mut i, "--leb-bytes")
                    .and_then(|v| parse_u64_arg(v, "--leb-bytes"))
                {
                    Ok(n) => leb_bytes = Some(n),
                    Err(e) => {
                        eprintln!("ferro-upgrade verify: {e}");
                        return 1;
                    }
                }
            }
            "--max-uncompressed" => {
                match next_arg(args, &mut i, "--max-uncompressed")
                    .and_then(|v| parse_u64_arg(v, "--max-uncompressed"))
                {
                    Ok(n) => max_uncompressed_override = Some(n),
                    Err(e) => {
                        eprintln!("ferro-upgrade verify: {e}");
                        return 1;
                    }
                }
            }
            "--uncompressed" => uncompressed = true,
            "--json" => emit_json = true,
            "-h" | "--help" => {
                print_usage(false);
                return 0;
            }
            other if other.starts_with("--") => {
                eprintln!("ferro-upgrade verify: unknown option '{other}'");
                return 1;
            }
            other => {
                if archive_arg.is_some() {
                    eprintln!("ferro-upgrade verify: unexpected extra argument '{other}'");
                    return 1;
                }
                archive_arg = Some(other.to_string());
            }
        }
        i += 1;
    }

    let Some(archive_str) = archive_arg else {
        eprintln!("ferro-upgrade verify: missing archive path");
        return 1;
    };

    let mut opts = VerifyOptions::for_mode(mode);
    if let Some(m) = max_uncompressed_override {
        opts.max_uncompressed = m;
    }
    opts.ubi_avail_bytes = ubi_avail_bytes;
    opts.rootfs_bytes = rootfs_bytes;
    opts.leb_bytes = leb_bytes;

    let temp_guard = if archive_str == "-" {
        match spool_stdin_to_temp(opts.max_uncompressed) {
            Ok(g) => Some(g),
            Err(e) => {
                eprintln!("ferro-upgrade verify: {e}");
                return 1;
            }
        }
    } else {
        None
    };

    let path = temp_guard
        .as_ref()
        .map(|g| g.path.as_path())
        .unwrap_or_else(|| Path::new(&archive_str));

    match verify_archive_inner(path, &opts, uncompressed) {
        Ok(report) => {
            if emit_json {
                println!("{}", verify_report_to_json(&report).to_json_string());
            }
            0
        }
        Err(e) => {
            eprintln!("ferro-upgrade verify: {e}");
            if e.starts_with(INSUFFICIENT_SPACE_PREFIX) {
                2
            } else {
                1
            }
        }
    }
}

fn cmd_unpack(args: &[String]) -> i32 {
    let mut mode = UnpackMode::LiveRestore;
    let mut target_override: Option<PathBuf> = None;
    let mut max_uncompressed_override: Option<u64> = None;
    let mut sync_compat_override: Option<bool> = None;
    let mut state_file_override: Option<Option<PathBuf>> = None;
    let mut persistent_marker_override: Option<Option<PathBuf>> = None;
    let mut uncompressed = false;
    let mut emit_json = false;
    let mut archive_arg: Option<String> = None;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--mode" => {
                let Ok(v) = next_arg(args, &mut i, "--mode") else {
                    eprintln!("ferro-upgrade unpack: missing value for --mode");
                    return 1;
                };
                mode = match v {
                    "preinit" => UnpackMode::Preinit,
                    "live-restore" => UnpackMode::LiveRestore,
                    other => {
                        eprintln!("ferro-upgrade unpack: invalid mode '{other}'");
                        return 1;
                    }
                };
            }
            "--target" => {
                let Ok(v) = next_arg(args, &mut i, "--target") else {
                    eprintln!("ferro-upgrade unpack: missing value for --target");
                    return 1;
                };
                target_override = Some(PathBuf::from(v));
            }
            "--max-uncompressed" => {
                match next_arg(args, &mut i, "--max-uncompressed")
                    .and_then(|v| parse_u64_arg(v, "--max-uncompressed"))
                {
                    Ok(n) => max_uncompressed_override = Some(n),
                    Err(e) => {
                        eprintln!("ferro-upgrade unpack: {e}");
                        return 1;
                    }
                }
            }
            "--sync-compat" => sync_compat_override = Some(true),
            "--no-sync-compat" => sync_compat_override = Some(false),
            "--state-file" => {
                let Ok(v) = next_arg(args, &mut i, "--state-file") else {
                    eprintln!("ferro-upgrade unpack: missing value for --state-file");
                    return 1;
                };
                state_file_override = Some(if v.is_empty() || v == "none" {
                    None
                } else {
                    Some(PathBuf::from(v))
                });
            }
            "--persistent-marker" => {
                let Ok(v) = next_arg(args, &mut i, "--persistent-marker") else {
                    eprintln!("ferro-upgrade unpack: missing value for --persistent-marker");
                    return 1;
                };
                persistent_marker_override = Some(if v.is_empty() || v == "none" {
                    None
                } else {
                    Some(PathBuf::from(v))
                });
            }
            "--uncompressed" => uncompressed = true,
            "--json" => emit_json = true,
            "-h" | "--help" => {
                print_usage(false);
                return 0;
            }
            other if other.starts_with("--") => {
                eprintln!("ferro-upgrade unpack: unknown option '{other}'");
                return 1;
            }
            other => {
                if archive_arg.is_some() {
                    eprintln!("ferro-upgrade unpack: unexpected extra argument '{other}'");
                    return 1;
                }
                archive_arg = Some(other.to_string());
            }
        }
        i += 1;
    }

    let Some(archive_str) = archive_arg else {
        eprintln!("ferro-upgrade unpack: missing archive path");
        return 1;
    };

    let mut opts = UnpackOptions::for_mode(mode);
    if let Some(t) = target_override {
        opts.target = t;
    }
    if let Some(m) = max_uncompressed_override {
        opts.max_uncompressed = m;
    }
    if let Some(sc) = sync_compat_override {
        opts.sync_compat = sc;
    }
    if let Some(sf) = state_file_override {
        opts.state_file = sf;
    }
    if let Some(pm) = persistent_marker_override {
        opts.persistent_marker = pm;
    }

    let temp_guard = if archive_str == "-" {
        match spool_stdin_to_temp(opts.max_uncompressed) {
            Ok(g) => Some(g),
            Err(e) => {
                eprintln!("ferro-upgrade unpack: {e}");
                return 1;
            }
        }
    } else {
        None
    };

    let path = temp_guard
        .as_ref()
        .map(|g| g.path.as_path())
        .unwrap_or_else(|| Path::new(&archive_str));

    match unpack_archive_inner(path, &opts, uncompressed) {
        Ok(summary) => {
            if emit_json {
                let obj = JsonValue::Object(vec![
                    ("ok".to_string(), JsonValue::Bool(true)),
                    (
                        "extracted_files".to_string(),
                        JsonValue::Uint(summary.extracted_files as u64),
                    ),
                    (
                        "merged_accounts".to_string(),
                        JsonValue::Bool(summary.merged_accounts),
                    ),
                    (
                        "compat_synced_to".to_string(),
                        match summary.compat_synced_to {
                            Some(s) => JsonValue::Str(s),
                            None => JsonValue::Null,
                        },
                    ),
                    ("report".to_string(), verify_report_to_json(&summary.report)),
                ]);
                println!("{}", obj.to_json_string());
            }
            0
        }
        Err(e) => {
            eprintln!("ferro-upgrade unpack: {e}");
            1
        }
    }
}

fn cmd_inspect_image(args: &[String]) -> i32 {
    let mut board: Option<String> = None;
    let mut extract_dir: Option<PathBuf> = None;
    let mut extract_sig_dir: Option<PathBuf> = None;
    let mut image_arg: Option<String> = None;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--board" => {
                let Ok(v) = next_arg(args, &mut i, "--board") else {
                    eprintln!("ferro-upgrade inspect-image: missing value for --board");
                    return 1;
                };
                board = Some(v.to_string());
            }
            "--compat" => {
                // Accepted for CLI compatibility with spec; checked by caller/metadata
                if next_arg(args, &mut i, "--compat").is_err() {
                    eprintln!("ferro-upgrade inspect-image: missing value for --compat");
                    return 1;
                }
            }
            "--extract-dir" => {
                let Ok(v) = next_arg(args, &mut i, "--extract-dir") else {
                    eprintln!("ferro-upgrade inspect-image: missing value for --extract-dir");
                    return 1;
                };
                extract_dir = Some(PathBuf::from(v));
            }
            "--extract-sig-dir" => {
                let Ok(v) = next_arg(args, &mut i, "--extract-sig-dir") else {
                    eprintln!("ferro-upgrade inspect-image: missing value for --extract-sig-dir");
                    return 1;
                };
                extract_sig_dir = Some(PathBuf::from(v));
            }
            "-h" | "--help" => {
                print_usage(false);
                return 0;
            }
            other if other.starts_with("--") => {
                eprintln!("ferro-upgrade inspect-image: unknown option '{other}'");
                return 1;
            }
            other => {
                if image_arg.is_some() {
                    eprintln!("ferro-upgrade inspect-image: unexpected extra argument '{other}'");
                    return 1;
                }
                image_arg = Some(other.to_string());
            }
        }
        i += 1;
    }

    let Some(img) = image_arg else {
        eprintln!("ferro-upgrade inspect-image: missing image path");
        return 1;
    };

    match inspect_image_impl(
        Path::new(&img),
        board.as_deref(),
        extract_dir.as_deref(),
        extract_sig_dir.as_deref(),
    ) {
        Ok(json) => {
            println!("{}", json.to_json_string());
            0
        }
        Err(e) => {
            eprintln!("ferro-upgrade inspect-image: {e}");
            1
        }
    }
}

fn verify_report_to_json(r: &VerifyReport) -> JsonValue {
    JsonValue::Object(vec![
        ("legacy".to_string(), JsonValue::Bool(r.legacy)),
        (
            "profile".to_string(),
            match r.profile {
                Some(p) => JsonValue::Str(p.as_str().to_string()),
                None => JsonValue::Null,
            },
        ),
        (
            "config_entry_count".to_string(),
            JsonValue::Uint(r.config_entry_count as u64),
        ),
        (
            "total_entries".to_string(),
            JsonValue::Uint(r.total_entries as u64),
        ),
        (
            "total_uncompressed_bytes".to_string(),
            JsonValue::Uint(r.total_uncompressed_bytes),
        ),
        (
            "archive_sha256".to_string(),
            JsonValue::Str(r.archive_sha256.clone()),
        ),
    ])
}

struct TempFileGuard {
    path: PathBuf,
}

impl Drop for TempFileGuard {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.path);
    }
}

fn spool_stdin_to_temp(max_bytes: u64) -> Result<TempFileGuard, String> {
    let seq = STDIN_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let path = std::env::temp_dir().join(format!(
        "ferro-upgrade-stdin-{}-{seq}.tgz",
        std::process::id()
    ));
    let mut file = File::create(&path)
        .map_err(|e| format!("failed creating stdin spool file: {e}"))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = file.set_permissions(fs::Permissions::from_mode(0o600));
    }

    let stdin = io::stdin();
    let mut lock = stdin.lock();
    let mut buf = [0u8; 32 * 1024];
    let mut total: u64 = 0;
    loop {
        let n = lock
            .read(&mut buf)
            .map_err(|e| format!("failed reading stdin: {e}"))?;
        if n == 0 {
            break;
        }
        total = total.saturating_add(n as u64);
        if total > max_bytes {
            let _ = fs::remove_file(&path);
            return Err("stdin archive exceeds maximum size limit".to_string());
        }
        if let Err(e) = file.write_all(&buf[..n]) {
            let _ = fs::remove_file(&path);
            return Err(format!("failed spooling stdin archive: {e}"));
        }
    }
    let _ = file.flush();
    Ok(TempFileGuard { path })
}
