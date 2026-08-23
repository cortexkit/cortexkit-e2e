fn main() {
    if let Err(error) = chaos_wire::run_sidecar() {
        eprintln!("{error}");
        // One exit code, so no classification seam. Until R1 closed, a replacement sidecar
        // stopped at a documented refusal and exited 78 so an operator could tell "blocked by
        // design" apart from a transient fault in the last-termination view. A replacement now
        // reaches readiness like any other start, so that state no longer exists and neither
        // does the mapping. If a second terminal state ever appears, give it its own code
        // rather than folding it into 1 -- a shared exit code cannot be told apart from a crash.
        std::process::exit(1);
    }
}
