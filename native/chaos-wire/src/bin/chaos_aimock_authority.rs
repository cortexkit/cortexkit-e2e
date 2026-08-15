#[path = "../sidecar_exit.rs"]
mod sidecar_exit;

fn main() {
    if let Err(error) = chaos_wire::run_sidecar() {
        eprintln!("{error}");
        std::process::exit(sidecar_exit::exit_code_for_error(&error));
    }
}
