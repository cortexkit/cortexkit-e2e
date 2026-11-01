#[cfg(not(target_os = "linux"))]
use chaos_wire::aimock_v3_transport::{TransportError, harden_process_entry};

#[cfg(all(target_os = "linux", feature = "aimock-v3-transport-test-helper"))]
mod linux {
    use std::env;
    use std::fs::{File, OpenOptions};
    use std::io::Write;
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
    use std::process::{Command, Stdio};
    use std::sync::{Mutex, OnceLock};
    use std::time::{SystemTime, UNIX_EPOCH};

    const HELPER_MODE: &str = "CKE2E_AIMOCK_TRANSPORT_HELPER";
    const SENTINEL_PATH: &str = "CKE2E_AIMOCK_TRANSPORT_SENTINEL";

    #[test]
    fn inherited_memfd_and_socketpair_reject_before_secret_callback() {
        let _guard = exec_lock();
        let sentinel = temporary_path("inherited-sentinel");
        let mut secret = memfd("chaos-transport-secret");
        secret
            .write_all(b"must-not-be-retained")
            .expect("secret write");
        clear_cloexec(secret.as_raw_fd());
        let (left, right) = std::os::unix::net::UnixStream::pair().expect("socketpair");
        clear_cloexec(left.as_raw_fd());
        clear_cloexec(right.as_raw_fd());

        let output = helper_command(
            "inherited",
            &sentinel,
            &[secret.as_raw_fd(), left.as_raw_fd(), right.as_raw_fd()],
        )
        .output()
        .expect("run inherited descriptor helper");
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        assert!(
            String::from_utf8_lossy(&output.stdout).contains("HARDEN_RESULT:inherited-rejected")
        );
        assert!(!sentinel.exists());
        drop((secret, left, right));
    }

    #[test]
    fn multithreaded_entry_rejects_before_secret_callback() {
        let _guard = exec_lock();
        let sentinel = temporary_path("multithread-sentinel");
        let output = helper_command("multithread", &sentinel, &[])
            .output()
            .expect("run multithread helper");
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        assert!(
            String::from_utf8_lossy(&output.stdout).contains("HARDEN_RESULT:multithread-rejected")
        );
        assert!(!sentinel.exists());
    }

    #[test]
    fn process_hardening_sets_dumpability_core_limit_and_permanent_gate() {
        let _guard = exec_lock();
        let sentinel = temporary_path("clean-sentinel");
        let output = helper_command("clean", &sentinel, &[])
            .output()
            .expect("run clean hardening helper");
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        assert!(String::from_utf8_lossy(&output.stdout).contains("HARDEN_RESULT:accepted"));
        assert_eq!(
            std::fs::read(&sentinel).expect("sentinel bytes"),
            b"secret-key-generated"
        );
        std::fs::remove_file(sentinel).expect("remove sentinel");
    }

    #[test]
    fn diagnostics_reject_regular_stdout_and_socket_stdin() {
        let _guard = exec_lock();
        let sentinel = temporary_path("diagnostic-sentinel");
        let stdout_path = temporary_path("diagnostic-stdout");
        let stdout = OpenOptions::new()
            .create_new(true)
            .write(true)
            .open(&stdout_path)
            .expect("regular stdout");
        let output = helper_command("diagnostic", &sentinel, &[])
            .stdout(Stdio::from(stdout))
            .output()
            .expect("run regular stdout helper");
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        assert!(!sentinel.exists());
        std::fs::remove_file(stdout_path).expect("remove stdout file");

        let (socket_stdin, _peer) =
            std::os::unix::net::UnixStream::pair().expect("stdin socketpair");
        let output = helper_command("diagnostic", &sentinel, &[])
            .stdin(Stdio::from(OwnedFd::from(socket_stdin)))
            .output()
            .expect("run socket stdin helper");
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        assert!(!sentinel.exists());
    }

    // Serializes the helper runs, since several of them change descriptors this process
    // shares with its children. A test that fails while holding the lock poisons it; taking
    // the guard anyway keeps one failure from hiding the other tests' own results.
    fn exec_lock() -> std::sync::MutexGuard<'static, ()> {
        static LOCK: OnceLock<Mutex<()>> = OnceLock::new();
        LOCK.get_or_init(|| Mutex::new(()))
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    // Starts the helper with exactly the descriptors the test means it to inherit: stdio plus
    // `keep`. The production entry check refuses any other inherited descriptor, and a test
    // runner may leave some of its own open without close-on-exec (GitHub's hosted runner
    // does), which made the accepting and diagnostic cases fail for the wrong reason. So the
    // child closes everything else above stderr before exec.
    fn helper_command(mode: &str, sentinel: &std::path::Path, keep: &[i32]) -> Command {
        use std::os::unix::process::CommandExt;
        let mut command = Command::new(env!("CARGO_BIN_EXE_aimock_v3_transport_process_helper"));
        command
            .env(HELPER_MODE, mode)
            .env(SENTINEL_PATH, sentinel)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        let mut keep = keep.to_vec();
        keep.sort_unstable();
        // Only close_range runs after fork, which is async-signal-safe; the list is built here.
        unsafe {
            command.pre_exec(move || {
                let mut next: u32 = 3;
                for &fd in &keep {
                    let fd = fd as u32;
                    if fd > next && libc::close_range(next, fd - 1, 0) != 0 {
                        return Err(std::io::Error::last_os_error());
                    }
                    next = next.max(fd + 1);
                }
                if libc::close_range(next, u32::MAX, 0) != 0 {
                    return Err(std::io::Error::last_os_error());
                }
                Ok(())
            });
        }
        command
    }

    fn memfd(name: &str) -> File {
        let name = std::ffi::CString::new(name).expect("memfd name");
        let descriptor = unsafe { libc::syscall(libc::SYS_memfd_create, name.as_ptr(), 0) };
        assert!(descriptor >= 0, "memfd_create failed");
        unsafe { File::from_raw_fd(descriptor as i32) }
    }

    fn clear_cloexec(descriptor: i32) {
        let flags = unsafe { libc::fcntl(descriptor, libc::F_GETFD) };
        assert!(flags >= 0);
        assert_eq!(
            unsafe { libc::fcntl(descriptor, libc::F_SETFD, flags & !libc::FD_CLOEXEC) },
            0
        );
    }

    fn temporary_path(label: &str) -> std::path::PathBuf {
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("clock")
            .as_nanos();
        env::temp_dir().join(format!("chaos-wire-{label}-{}-{nonce}", std::process::id()))
    }
}

#[cfg(not(target_os = "linux"))]
#[test]
fn process_entry_fails_closed_without_post_hardening_action() {
    let result = harden_process_entry();
    assert!(matches!(result, Err(TransportError::UnsupportedPlatform)));
}
