// SPDX-License-Identifier: GPL-2.0-only
//! Standalone binary entrypoint for `ferro-ops` (mirrors `zte-core ferro-ops` multi-call applet).

fn main() {
    let args: Vec<String> = std::env::args().collect();
    std::process::exit(ferro_ops::run_cli(&args));
}
