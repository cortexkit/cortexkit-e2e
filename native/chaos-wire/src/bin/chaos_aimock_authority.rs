fn main() {
    if let Err(error) = chaos_wire::run_authority_cli(std::env::args_os().skip(1)) {
        eprintln!("{error}");
        std::process::exit(error.exit_code());
    }
}
