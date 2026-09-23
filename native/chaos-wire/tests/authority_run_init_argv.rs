//! The init container's command is the binary path alone, so every extra argument must be
//! refused with `EX_USAGE` before the fixed authority-run directory is touched. These tests only
//! pass arguments: running the binary without arguments would act on the real fixed path.

use std::process::Command;

const BINARY: &str = env!("CARGO_BIN_EXE_cortexkit-authority-run-init");

fn refused(args: &[&str]) {
    let output = Command::new(BINARY)
        .args(args)
        .output()
        .expect("spawn cortexkit-authority-run-init");
    assert_eq!(output.status.code(), Some(64), "args {args:?}");
    assert!(output.stdout.is_empty(), "args {args:?} wrote stdout");
    assert_eq!(
        String::from_utf8_lossy(&output.stderr),
        "cortexkit-authority-run-init: refusing arguments; this binary takes none\n",
        "args {args:?}"
    );
}

#[test]
fn refuses_any_argument() {
    refused(&["--nonsense"]);
    refused(&["--help"]);
    refused(&[""]);
    refused(&["a", "b"]);
}
