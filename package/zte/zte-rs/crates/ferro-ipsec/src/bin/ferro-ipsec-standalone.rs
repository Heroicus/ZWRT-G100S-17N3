fn main() {
    // Preserve the canonical argv[0] contract expected by ferro_ipsec::run_cli.
    let mut args = vec!["ferro-ipsec".to_string()];
    args.extend(std::env::args().skip(1));
    std::process::exit(ferro_ipsec::run_cli(&args));
}
