use super::*;
use std::cell::RefCell;
use std::io::Cursor;

thread_local! {
    static AFTER_READ: RefCell<Option<Box<dyn FnOnce()>>> = RefCell::new(None);
}

pub(in crate::aimock_v3_authority) fn after_source_read() {
    let callback = AFTER_READ.with(|slot| slot.borrow_mut().take());
    if let Some(callback) = callback {
        callback();
    }
}

pub(super) struct DeniedRead;

impl Read for DeniedRead {
    fn read(&mut self, _: &mut [u8]) -> std::io::Result<usize> {
        Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            "test fdinfo denial",
        ))
    }
}

pub(super) fn metadata_header(metadata: &std::fs::Metadata) -> String {
    format!(
        "pos:\t0\nflags:\t02000002\nmnt_id:\t1\nino:\t{}\n",
        metadata.ino()
    )
}

fn row(metadata: &std::fs::Metadata, kind: &str, start: &str, end: &str) -> String {
    format!(
        "lock: 1: {kind} ADVISORY WRITE {} {:x}:{:x}:{} {start} {end}\n",
        unsafe { libc::getpid() },
        libc::major(metadata.dev()),
        libc::minor(metadata.dev()),
        metadata.ino()
    )
}

fn with_guard(label: &str, check: impl FnOnce(&ReceiverLockGuard)) {
    let _serial = serialize_hardening_proof_test();
    let (_cleanup, root, owner) = prepared_store(label);
    let directory = VerifiedStoreDirectory::open(&root).unwrap();
    let guard = ReceiverLockGuard::acquire(&directory, owner).unwrap();
    check(&guard);
}

#[test]
fn receiver_fdinfo_refuses_missing_flock_row() {
    with_guard("fdinfo-missing-flock", |guard| {
        assert_eq!(
            unsafe { libc::flock(guard.descriptor.as_raw_fd(), libc::LOCK_UN) },
            0
        );
        assert_eq!(
            observe_fcntl_lock(&guard.descriptor).unwrap().lock_type,
            libc::F_WRLCK as libc::c_short
        );
        assert_error_contains(
            guard.assert_identity_and_locks_held(),
            "has no held flock lock",
        );
    });
}

#[test]
fn receiver_fdinfo_refuses_missing_posix_row() {
    with_guard("fdinfo-missing-posix", |guard| {
        let mut unlock = whole_file_fcntl_lock(libc::F_UNLCK as libc::c_short);
        assert_eq!(
            unsafe { libc::fcntl(guard.descriptor.as_raw_fd(), libc::F_SETLK, &mut unlock) },
            0
        );
        assert_eq!(
            observe_flock_lock(&guard.descriptor).unwrap().lock_type,
            libc::F_WRLCK as libc::c_short
        );
        assert_error_contains(
            guard.assert_identity_and_locks_held(),
            "has no held fcntl lock",
        );
    });
}

#[test]
fn receiver_fdinfo_refuses_wrong_device() {
    with_guard("fdinfo-wrong-device", |guard| {
        let metadata = guard.descriptor.metadata().unwrap();
        for kind in ["POSIX", "FLOCK"] {
            for identity in [
                format!(
                    "{:x}:{:x}:{}",
                    libc::major(metadata.dev()) + 1,
                    libc::minor(metadata.dev()),
                    metadata.ino()
                ),
                format!(
                    "{:x}:{:x}:{}",
                    libc::major(metadata.dev()),
                    libc::minor(metadata.dev()) + 1,
                    metadata.ino()
                ),
            ] {
                let locks = format!(
                    "{}lock: 1: {kind} ADVISORY WRITE {} {identity} 0 EOF\n",
                    metadata_header(&metadata),
                    unsafe { libc::getpid() }
                );
                assert_eq!(
                    observe_proc_lock_in(&metadata, &locks, kind, "test")
                        .unwrap()
                        .lock_type,
                    libc::F_UNLCK as libc::c_short
                );
            }
        }
    });
}

#[test]
fn receiver_fdinfo_refuses_wrong_inode() {
    with_guard("fdinfo-wrong-inode", |guard| {
        let metadata = guard.descriptor.metadata().unwrap();
        for kind in ["POSIX", "FLOCK"] {
            let locks = format!(
                "{}lock: 1: {kind} ADVISORY WRITE {} {:x}:{:x}:{} 0 EOF\n",
                metadata_header(&metadata),
                unsafe { libc::getpid() },
                libc::major(metadata.dev()),
                libc::minor(metadata.dev()),
                metadata.ino() + 1
            );
            assert_eq!(
                observe_proc_lock_in(&metadata, &locks, kind, "test")
                    .unwrap()
                    .lock_type,
                libc::F_UNLCK as libc::c_short
            );
        }
    });
}

#[test]
fn receiver_fdinfo_refuses_not_whole_file() {
    with_guard("fdinfo-partial", |guard| {
        let metadata = guard.descriptor.metadata().unwrap();
        for kind in ["POSIX", "FLOCK"] {
            for (start, end) in [("1", "EOF"), ("0", "1")] {
                let locks = metadata_header(&metadata) + &row(&metadata, kind, start, end);
                assert_error_contains(
                    observe_proc_lock_in(&metadata, &locks, kind, "test"),
                    "lock is not whole-file",
                );
            }
        }
    });
}

#[test]
fn receiver_fdinfo_refuses_truncated_read() {
    with_guard("fdinfo-truncated", |guard| {
        let complete = read_receiver_fdinfo_once(&guard.descriptor).unwrap();
        let mut full = complete.as_bytes().to_vec();
        full.resize(RECEIVER_FDINFO_CAPACITY, b'\n');
        assert_error_contains(
            read_receiver_fdinfo_from(&mut Cursor::new(full)),
            "fdinfo is truncated",
        );
        let unfinished = complete.trim_end_matches('\n').as_bytes();
        assert_error_contains(
            read_receiver_fdinfo_from(&mut Cursor::new(unfinished)),
            "fdinfo is truncated",
        );
    });
}

#[test]
fn receiver_fdinfo_refuses_empty_malformed_and_incomplete_evidence() {
    with_guard("fdinfo-malformed", |guard| {
        let metadata = guard.descriptor.metadata().unwrap();
        let header = metadata_header(&metadata);
        for invalid in [
            String::new(),
            "not-fdinfo\n".to_owned(),
            header.clone() + "lock: broken\n",
            header.clone() + "flags:\t02\n",
            row(&metadata, "POSIX", "0", "EOF"),
            header.replace("mnt_id:\t1\n", ""),
        ] {
            assert_error_contains(
                observe_proc_lock_in(&metadata, &invalid, "POSIX", "fcntl"),
                "lock observation unavailable",
            );
        }
        assert_error_contains(
            read_receiver_fdinfo_from(&mut Cursor::new(b"\xff\n")),
            "fdinfo is malformed",
        );
        assert_eq!(
            observe_proc_lock_in(&metadata, &header, "POSIX", "fcntl")
                .unwrap()
                .lock_type,
            libc::F_UNLCK as libc::c_short
        );
    });
}

#[test]
fn receiver_fdinfo_reads_the_source_exactly_once() {
    struct CountedRead {
        content: Cursor<Vec<u8>>,
        calls: usize,
    }
    impl Read for CountedRead {
        fn read(&mut self, bytes: &mut [u8]) -> std::io::Result<usize> {
            self.calls += 1;
            assert_eq!(bytes.len(), RECEIVER_FDINFO_CAPACITY);
            self.content.read(bytes)
        }
    }
    with_guard("fdinfo-one-read", |guard| {
        let complete = read_receiver_fdinfo_once(&guard.descriptor).unwrap();
        let mut source = CountedRead {
            content: Cursor::new(complete.as_bytes().to_vec()),
            calls: 0,
        };
        assert_eq!(read_receiver_fdinfo_from(&mut source).unwrap(), complete);
        assert_eq!(source.calls, 1);
    });
}

fn unrelated_locks(root: &Path) -> Vec<File> {
    (0..16)
        .map(|index| {
            let file = File::create(root.join(format!("churn-{index}"))).unwrap();
            assert_eq!(
                unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) },
                0
            );
            file
        })
        .collect()
}

fn release_after_read(files: Vec<File>) {
    AFTER_READ.with(|slot| {
        assert!(slot.borrow().is_none());
        *slot.borrow_mut() = Some(Box::new(move || {
            for file in &files {
                assert_eq!(unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_UN) }, 0);
            }
        }));
    });
}

#[test]
fn receiver_fdinfo_survives_global_lock_position_shift() {
    let _serial = serialize_hardening_proof_test();
    let (_cleanup, root, owner) = prepared_store("fdinfo-position-shift");
    let directory = VerifiedStoreDirectory::open(&root).unwrap();
    let guard = ReceiverLockGuard::acquire(&directory, owner).unwrap();

    // The kernel numbers the rows of /proc/locks anew for each read, so a reader that needs
    // several reads can miss the guard's rows when other locks go away in between. Release
    // unrelated locks right after the witness's first read; it must still see both of the guard's.
    release_after_read(unrelated_locks(&root));
    let witnessed = guard.assert_identity_and_locks_held();
    assert!(
        AFTER_READ.with(|slot| slot.borrow().is_none()),
        "live witness did not reach the read hook"
    );
    witnessed.unwrap();
    assert_eq!(
        observe_fcntl_lock(&guard.descriptor).unwrap().lock_type,
        libc::F_WRLCK as libc::c_short
    );
    assert_eq!(
        observe_flock_lock(&guard.descriptor).unwrap().lock_type,
        libc::F_WRLCK as libc::c_short
    );
}
