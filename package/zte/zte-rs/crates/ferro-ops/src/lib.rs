// SPDX-License-Identifier: GPL-2.0-only
//! FerroOS 6.0 host operations applets (`blockmount`, `dhcp-fp`, `cpufreq-apply`, `tx-watchdog`).

pub mod blockmount;
pub mod cpufreq;
pub mod dhcp_fp;
pub mod tx_watchdog;

use std::path::{Path, PathBuf};

fn usage() -> &'static str {
    "Usage: ferro-ops <subcommand> [options]\n\
\n\
Subcommands:\n\
  blockmount [detect | --dev <DEVNAME> | --event <block|mount> --action <add|remove|change>] [--root <dir>]\n\
  dhcp-fp [--root <dir>]\n\
  cpufreq-apply [--root <dir>]\n\
  tx-watchdog --tx-dir <dir> --tx-id <id> --lock <lock> [--root <dir>] [--timeout-ms <ms>] [--deadline-mono-ms <ms>] [--hook-log <file>] | --run-hook uhttpd-https [--delay-ms <ms>]\n"
}

pub(crate) fn resolve_root(root: &Path, abs_path: &str) -> PathBuf {
    if root.as_os_str().is_empty() || root == Path::new("/") {
        PathBuf::from(abs_path)
    } else {
        root.join(abs_path.trim_start_matches('/'))
    }
}

fn strip_applet_argv0(args: &[String]) -> &[String] {
    match args.first().map(String::as_str) {
        Some(first) if first == "ferro-ops" || first.ends_with("/ferro-ops") => &args[1..],
        _ => args,
    }
}

/// Multi-call CLI entrypoint wired into `zte-core` as applet `"ferro-ops"`.
pub fn run_cli(args: &[String]) -> i32 {
    let slice = strip_applet_argv0(args);
    let Some(subcmd) = slice.first().map(String::as_str) else {
        eprint!("{}", usage());
        return 2;
    };
    match subcmd {
        "-h" | "--help" | "help" => {
            print!("{}", usage());
            0
        }
        "blockmount" => blockmount::run_cli(&slice[1..]),
        "dhcp-fp" => dhcp_fp::run_cli(&slice[1..]),
        "cpufreq-apply" => cpufreq::run_cli(&slice[1..]),
        "tx-watchdog" => tx_watchdog::run_cli(&slice[1..]),
        other => {
            eprintln!("ferro-ops: unknown subcommand '{other}'\n{}", usage());
            2
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cli_help_and_unknown_subcommand_codes() {
        assert_eq!(run_cli(&["ferro-ops".into(), "--help".into()]), 0);
        assert_eq!(run_cli(&["/usr/sbin/ferro-ops".into(), "help".into()]), 0);
        assert_eq!(run_cli(&["ferro-ops".into()]), 2);
        assert_eq!(run_cli(&["ferro-ops".into(), "bogus".into()]), 2);
    }
}
