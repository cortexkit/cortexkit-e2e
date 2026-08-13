fn main() {
    if let Err(error) = chaos_wire::run_sidecar() {
        eprintln!("{error}");
        std::process::exit(1);
    }
}
