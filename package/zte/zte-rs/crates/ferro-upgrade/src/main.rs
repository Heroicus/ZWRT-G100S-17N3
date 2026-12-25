// SPDX-License-Identifier: GPL-2.0-only
//! Standalone `ferro-upgrade` binary for minimal `transit.itb` rescue images.

fn main() {
    let args: Vec<String> = std::env::args().collect();
    std::process::exit(ferro_upgrade::run_cli(&args));
}
