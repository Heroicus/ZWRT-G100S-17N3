// SPDX-License-Identifier: GPL-2.0-only
//! Unified FerroOS / ZTE ZX279133 & ZX279132 Pure-Rust multi-call binary
//! (`/usr/sbin/zte-core`, `/sbin/zwrt-core`).

mod dispatch;

use dispatch::{Action, Applet, ENGINE_BANNER};
use std::io::{self, Write};
use zte_sys as _;

static APPLETS: &[Applet] = include!(concat!(env!("OUT_DIR"), "/applets.rs"));

fn run(raw_args: &[String]) -> i32 {
    match dispatch::resolve(APPLETS, raw_args) {
        Action::Run { applet_index, argv } => {
            if APPLETS[applet_index].name == "zte-pond" {
                zte_pon_omci::shm::home::register_apps(zte_sqm_ctl::home_snapshot::collect);
            }
            (APPLETS[applet_index].entry)(&argv)
        }
        Action::List => {
            let _ = io::stdout().write_all(dispatch::format_list(APPLETS).as_bytes());
            0
        }
        Action::Version => {
            let mut out = String::with_capacity(ENGINE_BANNER.len() + 1);
            out.push_str(ENGINE_BANNER);
            out.push('\n');
            let _ = io::stdout().write_all(out.as_bytes());
            0
        }
        Action::Help { exit_code, unknown } => {
            let msg = dispatch::format_usage(APPLETS, unknown.as_deref());
            if exit_code == 0 {
                let _ = io::stdout().write_all(msg.as_bytes());
            } else {
                let _ = io::stderr().write_all(msg.as_bytes());
            }
            exit_code
        }
    }
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let code = run(&args);
    std::process::exit(code);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(not(feature = "ferro-api"))]
    #[test]
    fn production_has_no_alternate_init_or_flash_path() {
        assert_eq!(APPLETS.len(), 30);
        for name in [
            "init",
            "sysupgrade",
            "zwrt-netd",
            "zte-agentd",
            "zte-mcp",
            "zwrt-cockpit",
            "ferro-apid",
        ] {
            assert!(dispatch::find_applet(APPLETS, name).is_none());
        }
        assert!(dispatch::find_applet(APPLETS, "zwrt-olt").is_some());
        assert!(dispatch::find_applet(APPLETS, "ferro-upgrade").is_some());
        assert!(dispatch::find_applet(APPLETS, "ferro-migrate").is_some());
        assert!(dispatch::find_applet(APPLETS, "ferro-pkg-restore").is_some());
        assert!(dispatch::find_applet(APPLETS, "ferro-ipsec").is_some());
        assert!(dispatch::find_applet(APPLETS, "ferro-ops").is_some());
    }

    #[cfg(feature = "ferro-api")]
    #[test]
    fn ferro_api_registers_ferro_apid_and_excludes_ai_mcp_and_alternate_init() {
        assert_eq!(APPLETS.len(), 31);
        assert!(dispatch::find_applet(APPLETS, "ferro-apid").is_some());
        assert!(dispatch::find_applet(APPLETS, "ferro-upgrade").is_some());
        assert!(dispatch::find_applet(APPLETS, "ferro-migrate").is_some());
        assert!(dispatch::find_applet(APPLETS, "ferro-pkg-restore").is_some());
        assert!(dispatch::find_applet(APPLETS, "ferro-ipsec").is_some());
        assert!(dispatch::find_applet(APPLETS, "ferro-ops").is_some());
        assert!(dispatch::find_applet(APPLETS, "zwrt-olt").is_some());
        assert!(dispatch::find_applet(APPLETS, "zte-ota").is_some());
        for forbidden in [
            "init",
            "sysupgrade",
            "zwrt-netd",
            "zte-agentd",
            "zte-mcp",
            "zwrt-cockpit",
        ] {
            assert!(
                dispatch::find_applet(APPLETS, forbidden).is_none(),
                "ferro-api feature must never register {forbidden}"
            );
        }
        assert_eq!(run(&["/usr/sbin/ferro-apid".into(), "--help".into()]), 0);
        assert_eq!(run(&["/usr/sbin/ferro-apid".into(), "--version".into()]), 0);
        assert_eq!(
            run(&[
                "/usr/sbin/zte-core".into(),
                "ferro-apid".into(),
                "--check-config".into()
            ]),
            0
        );
    }

    #[test]
    fn master_dispatch_accepts_both_zwrt_core_and_zte_core() {
        assert_eq!(run(&["zwrt-core".into(), "--version".into()]), 0);
        assert_eq!(run(&["zte-core".into(), "--version".into()]), 0);
        assert_eq!(run(&["zwrt-core".into(), "--list".into()]), 0);
        assert_eq!(run(&["zte-core".into(), "--list".into()]), 0);
        assert_eq!(
            run(&["/usr/sbin/zte-ota".into(), "--help".into()]),
            0
        );
        assert_eq!(
            run(&["/usr/sbin/zwrt-olt".into(), "--help".into()]),
            0
        );
    }

    #[test]
    fn multicall_argv0_regression_all_safe_cli_applets() {
        // Every Wave 1/2/3 & safe CLI applet that supports `--help` must accept BOTH
        // symlink invocation (`/usr/sbin/<applet> --help`) and master subcommand invocation
        // (`/usr/sbin/zte-core <applet> --help`) with exit code 0 (never 2 / unknown subcommand).
        // Daemon-only applets such as `zte-pond` (which ignore `--help` and start unconditionally)
        // are intentionally excluded.
        let help_applets: &[&str] = &[
            "ferro-ipsec",
            "ferro-ops",
            "ferro-upgrade",
            "ferro-migrate",
            "ferro-pkg-restore",
            "zte-ota",
            "zwrt-olt",
            "zte-ponctl",
            "npu-qos",
            "client-limits",
            "cpupin",
            "zte-lowlat",
            "zte-diag",
            "zte-pon-calibrate",
        ];

        for &applet in help_applets {
            assert_eq!(
                run(&[format!("/usr/sbin/{applet}"), "--help".into()]),
                0,
                "symlink invocation '/usr/sbin/{applet} --help' must return 0"
            );
            assert_eq!(
                run(&[
                    "/usr/sbin/zte-core".into(),
                    applet.into(),
                    "--help".into()
                ]),
                0,
                "multicall invocation '/usr/sbin/zte-core {applet} --help' must return 0"
            );
        }

        #[cfg(feature = "ferro-api")]
        {
            assert_eq!(run(&["/usr/sbin/ferro-apid".into(), "--help".into()]), 0);
            assert_eq!(
                run(&[
                    "/usr/sbin/zte-core".into(),
                    "ferro-apid".into(),
                    "--help".into()
                ]),
                0
            );
        }

        // Safe read-only CLI applets whose parsers don't implement `--help` as exit 0:
        // exercise non-mutating read-only subcommands via both symlink and `zte-core <applet>`
        // so any argv[0] stripping regression immediately fails instead of returning 0.
        for &(applet, subcmd) in &[
            ("zte-iptv-ctl", "preview-opt60"),
            ("zte-pon-mgr", "capabilities"),
            ("sqm-npu-ctl", "status"),
        ] {
            assert_eq!(
                run(&[format!("/usr/sbin/{applet}"), subcmd.into()]),
                0,
                "symlink invocation '/usr/sbin/{applet} {subcmd}' must return 0"
            );
            assert_eq!(
                run(&[
                    "/usr/sbin/zte-core".into(),
                    applet.into(),
                    subcmd.into()
                ]),
                0,
                "multicall invocation '/usr/sbin/zte-core {applet} {subcmd}' must return 0"
            );
        }

        // Lock in ferro-ipsec d882b0ef for actual subcommand dispatch (not just `--help`).
        let root = std::env::temp_dir().join(format!(
            "zte-core-bin-ipsec-argv0-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).unwrap();
        let root_s = root.to_string_lossy().into_owned();
        assert_eq!(
            run(&[
                "/usr/sbin/ferro-ipsec".into(),
                "status".into(),
                "--root".into(),
                root_s.clone(),
                "--json".into(),
            ]),
            0
        );
        assert_eq!(
            run(&[
                "/usr/sbin/zte-core".into(),
                "ferro-ipsec".into(),
                "status".into(),
                "--root".into(),
                root_s,
                "--json".into(),
            ]),
            0
        );
        let _ = std::fs::remove_dir_all(&root);
    }
}
