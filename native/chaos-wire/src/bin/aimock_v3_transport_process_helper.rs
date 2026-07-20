#[cfg(target_os = "linux")]
fn main() {
    linux::run();
}

#[cfg(not(target_os = "linux"))]
fn main() {
    panic!("the transport process helper requires Linux");
}

#[cfg(target_os = "linux")]
mod linux {
    use std::env;
    use std::fs::File;
    use std::io::Write;
    use std::sync::mpsc;

    use chaos_wire::aimock_v3_transport::{TransportError, harden_process_entry};

    pub fn run() {
        let mode = env::var("CKE2E_AIMOCK_TRANSPORT_HELPER").expect("helper mode");
        let sentinel = env::var("CKE2E_AIMOCK_TRANSPORT_SENTINEL").expect("sentinel path");
        let (release_sender, release_receiver) = mpsc::channel();
        let worker = if mode == "multithread" {
            let (ready_sender, ready_receiver) = mpsc::channel();
            let worker = std::thread::spawn(move || {
                ready_sender.send(()).expect("announce worker");
                release_receiver.recv().expect("release worker");
            });
            ready_receiver.recv().expect("worker ready");
            Some(worker)
        } else {
            None
        };

        let result = harden_process_entry();
        let post_hardening_action_ran = result.is_ok();
        if post_hardening_action_ran {
            File::create(&sentinel)
                .expect("create sentinel")
                .write_all(b"secret-key-generated")
                .expect("write sentinel");
            verify_kernel_hardening();
        }
        if let Some(worker) = worker {
            release_sender.send(()).expect("release worker");
            worker.join().expect("join worker");
        }

        match mode.as_str() {
            "clean" => {
                assert!(result.is_ok());
                assert!(post_hardening_action_ran);
                println!("HARDEN_RESULT:accepted");
            }
            "inherited" => {
                assert!(matches!(
                    result,
                    Err(TransportError::UnexpectedInheritedDescriptor)
                ));
                assert!(!post_hardening_action_ran);
                assert!(!std::path::Path::new(&sentinel).exists());
                println!("HARDEN_RESULT:inherited-rejected");
            }
            "multithread" => {
                assert!(matches!(result, Err(TransportError::MultithreadedProcess)));
                assert!(!post_hardening_action_ran);
                assert!(!std::path::Path::new(&sentinel).exists());
                println!("HARDEN_RESULT:multithread-rejected");
            }
            "diagnostic" => {
                assert!(matches!(
                    result,
                    Err(TransportError::DiagnosticDescriptorPolicy)
                ));
                assert!(!post_hardening_action_ran);
                assert!(!std::path::Path::new(&sentinel).exists());
            }
            other => panic!("unknown helper mode {other}"),
        }
    }

    fn verify_kernel_hardening() {
        assert_eq!(unsafe { libc::prctl(libc::PR_GET_DUMPABLE, 0, 0, 0, 0) }, 0);
        let mut core = libc::rlimit {
            rlim_cur: u64::MAX,
            rlim_max: u64::MAX,
        };
        assert_eq!(unsafe { libc::getrlimit(libc::RLIMIT_CORE, &mut core) }, 0);
        assert_eq!(core.rlim_cur, 0);
        assert_eq!(core.rlim_max, 0);
    }
}
