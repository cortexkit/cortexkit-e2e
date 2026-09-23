//! `cortexkit-authority-run-init`: the terminating root init container of the chaos-aimock Pod.
//!
//! It prepares the shared `authority-run` emptyDir before either application container starts:
//! the directory becomes `65532:65531` mode `02750`, and every node the authority sidecar could
//! have left behind from an earlier run in the same Pod is removed.
//!
//! Why setgid: the sidecar runs as `65532:65532`, has no `CAP_CHOWN`, and binds its sockets under
//! `umask 0117`. The only way its sockets are born `65532:65531` mode `0660` (so the Bun listener's
//! group can connect) is that the directory's setgid bit makes new entries inherit the directory's
//! group. The sidecar verifies the directory is exactly `AUTHORITY_DIRECTORY_BIRTH_MODE` before it
//! binds, so a plain `0750` here makes the sidecar refuse to start.
//!
//! Why sweep: a socket node surviving from a dead sidecar would make the sidecar's own
//! no-replace bind fail, and a surviving probe socket would read as ALIVE to the probe contract.
//!
//! The Pod grants this process root with only `CAP_CHOWN`: no `CAP_FOWNER` and no
//! `CAP_DAC_OVERRIDE`. Root therefore may only `chmod` a directory it owns, and may only create or
//! unlink entries through the directory's owner permission bits. On a Pod restart the directory is
//! still owned by `65532` from the previous run, so the order below is forced: take ownership back
//! first (the one thing `CAP_CHOWN` allows), set the mode while our own group owns the directory
//! (the kernel silently drops setgid when the caller is not in the owning group and lacks
//! `CAP_FSETID`), sweep while we own it, and hand it to `65532:65531` last. Linux keeps setgid on
//! directories across `chown`; the final exact-mode check makes that a verified fact on every run
//! rather than an assumption.
//!
//! Every security input is a compiled constant. The process takes no arguments and clears its
//! environment before touching the filesystem.

use std::process::ExitCode;

/// `EX_USAGE`, the same code the authority sidecar uses for a refused argv.
const EXIT_USAGE: u8 = 64;
const EXIT_FAILURE: u8 = 1;

fn main() -> ExitCode {
    #[cfg(target_os = "linux")]
    init::clear_environment();

    // The chart's command is the binary path alone. Any extra argument (or an empty argv) is a
    // misconfiguration that must fail before the filesystem is touched.
    if std::env::args_os().len() != 1 {
        eprintln!("cortexkit-authority-run-init: refusing arguments; this binary takes none");
        return ExitCode::from(EXIT_USAGE);
    }

    run()
}

#[cfg(target_os = "linux")]
fn run() -> ExitCode {
    use chaos_wire::aimock_v3_transport::{BUN_AUTHORITY_DIRECTORY, BUN_GID, SIDECAR_UID};

    let target = init::Owner {
        uid: SIDECAR_UID,
        gid: BUN_GID,
    };
    match init::prepare(std::path::Path::new(BUN_AUTHORITY_DIRECTORY), target) {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("cortexkit-authority-run-init: {error}");
            ExitCode::from(EXIT_FAILURE)
        }
    }
}

/// The preparation depends on Linux semantics: BSD kernels (including macOS) clear a
/// directory's setgid bit on every `chown`, so the required order would silently end at `0750`.
/// Off Linux the binary still enforces its argv contract and then refuses to run.
#[cfg(not(target_os = "linux"))]
fn run() -> ExitCode {
    eprintln!("cortexkit-authority-run-init: unsupported platform; this binary runs only on Linux");
    ExitCode::from(EXIT_FAILURE)
}

#[cfg(target_os = "linux")]
mod init {
    use std::ffi::{CStr, CString, OsStr};
    use std::fmt::{Display, Formatter};
    use std::io;
    use std::mem::zeroed;
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
    use std::os::unix::ffi::OsStrExt;
    use std::path::{Component, Path};

    use chaos_wire::aimock_v3_transport::AUTHORITY_DIRECTORY_BIRTH_MODE;

    /// Every directory entry the authority sidecar creates in the shared directory: each socket is
    /// bound under its `.pending` name, then renamed to its published name. A crash can leave
    /// either name behind, so all four are swept. The matcher is name-anchored, so the probe
    /// socket and its pending name are listed explicitly rather than implied by a pattern.
    pub(crate) const STALE_NODE_NAMES: [&str; 4] = [
        "authority.sock",
        "authority.sock.pending",
        "authority-probe.sock",
        "authority-probe.sock.pending",
    ];

    #[derive(Clone, Copy, Debug, Eq, PartialEq)]
    pub(crate) struct Owner {
        pub(crate) uid: u32,
        pub(crate) gid: u32,
    }

    #[derive(Debug, Eq, PartialEq)]
    pub(crate) enum InitError {
        /// The configured path is not absolute and made only of plain components.
        PathNotNormalized,
        /// Opening a path component failed; a symlinked component fails here via `O_NOFOLLOW`.
        OpenComponent(Option<i32>),
        /// The opened directory's kernel path differs from the configured path.
        PathEscaped,
        NotADirectory,
        Syscall(&'static str, Option<i32>),
        /// A directory sits under a stale node name; it is never recursed into or removed.
        StaleNodeIsDirectory(&'static str),
        StaleNodeSurvived(&'static str),
        FinalStateMismatch {
            uid: u32,
            gid: u32,
            mode: u32,
        },
    }

    impl Display for InitError {
        fn fmt(&self, formatter: &mut Formatter<'_>) -> std::fmt::Result {
            match self {
                Self::PathNotNormalized => {
                    write!(formatter, "authority-run path is not normalized")
                }
                Self::OpenComponent(errno) => write!(
                    formatter,
                    "could not open an authority-run path component without following symlinks (errno {errno:?})"
                ),
                Self::PathEscaped => write!(
                    formatter,
                    "opened authority-run directory does not resolve to the fixed path"
                ),
                Self::NotADirectory => write!(formatter, "authority-run path is not a directory"),
                Self::Syscall(step, errno) => write!(formatter, "{step} failed (errno {errno:?})"),
                Self::StaleNodeIsDirectory(name) => {
                    write!(
                        formatter,
                        "refusing to sweep directory at stale node name {name}"
                    )
                }
                Self::StaleNodeSurvived(name) => {
                    write!(formatter, "stale node {name} still exists after unlink")
                }
                Self::FinalStateMismatch { uid, gid, mode } => write!(
                    formatter,
                    "authority-run directory ended as {uid}:{gid} mode {mode:04o}"
                ),
            }
        }
    }

    fn last_errno() -> Option<i32> {
        io::Error::last_os_error().raw_os_error()
    }

    /// Clears the process environment without reading it: runtime-injected variables are
    /// untrusted and nothing in this binary consults them.
    pub(crate) fn clear_environment() {
        // SAFETY: called first thing in `main`, before any thread exists, so nothing else can be
        // reading the environment concurrently.
        unsafe {
            libc::clearenv();
        }
    }

    /// Prepares `directory` as `target` owner with mode `02750` and removes every stale sidecar
    /// node, operating only through descriptors reached without following any symlink.
    pub(crate) fn prepare(directory: &Path, target: Owner) -> Result<(), InitError> {
        // An `O_PATH` descriptor needs no read permission on the directory itself. That matters
        // on a Pod restart: the directory is then `65532:65531` mode `0750`, which root without
        // `CAP_DAC_OVERRIDE` cannot open for reading until it has taken ownership back.
        let located = open_directory_without_symlinks(directory)?;
        let located_metadata = fstat(located.as_raw_fd())?;
        if located_metadata.st_mode & libc::S_IFMT != libc::S_IFDIR {
            return Err(InitError::NotADirectory);
        }

        // SAFETY: geteuid/getegid have no preconditions and cannot fail.
        let operator = Owner {
            uid: unsafe { libc::geteuid() },
            gid: unsafe { libc::getegid() },
        };
        chown_located(located.as_raw_fd(), operator)?;

        // Now that this process owns the directory, reopen that same inode for reading through
        // the located descriptor ("." names the directory itself, so no path is re-resolved).
        let descriptor = reopen_for_reading(located.as_raw_fd())?;
        let fd = descriptor.as_raw_fd();
        let opened = fstat(fd)?;
        if opened.st_dev != located_metadata.st_dev || opened.st_ino != located_metadata.st_ino {
            return Err(InitError::PathEscaped);
        }

        fchmod(fd, AUTHORITY_DIRECTORY_BIRTH_MODE)?;
        sweep_stale_nodes(fd)?;
        fchown(fd, target)?;

        let prepared = fstat(fd)?;
        let mode = permission_bits(prepared.st_mode);
        if prepared.st_uid != target.uid
            || prepared.st_gid != target.gid
            || mode != AUTHORITY_DIRECTORY_BIRTH_MODE
        {
            return Err(InitError::FinalStateMismatch {
                uid: prepared.st_uid,
                gid: prepared.st_gid,
                mode,
            });
        }
        Ok(())
    }

    /// Removes each fixed stale node name inside the directory. `unlinkat` acts on the directory
    /// entry itself, so a symlink planted under one of these names is removed without its target
    /// being touched; the names contain no `/`, so nothing outside the directory is reachable.
    fn sweep_stale_nodes(directory: RawFd) -> Result<(), InitError> {
        for name in STALE_NODE_NAMES {
            let c_name = CString::new(name).expect("fixed stale node name contains no NUL");
            let existing = match lstat_at(directory, &c_name) {
                Ok(metadata) => metadata,
                Err(Some(libc::ENOENT)) => continue,
                Err(errno) => return Err(InitError::Syscall("fstatat stale node", errno)),
            };
            if existing.st_mode & libc::S_IFMT == libc::S_IFDIR {
                return Err(InitError::StaleNodeIsDirectory(name));
            }
            // SAFETY: `directory` is an open descriptor and `c_name` a NUL-terminated name.
            if unsafe { libc::unlinkat(directory, c_name.as_ptr(), 0) } != 0 {
                return Err(InitError::Syscall("unlinkat stale node", last_errno()));
            }
            match lstat_at(directory, &c_name) {
                Err(Some(libc::ENOENT)) => {}
                _ => return Err(InitError::StaleNodeSurvived(name)),
            }
        }
        Ok(())
    }

    /// Opens an absolute, normalized path one component at a time with `O_PATH | O_NOFOLLOW`,
    /// so any symlinked ancestor or final component is refused rather than resolved. The opened
    /// descriptor's kernel-reported path must then equal the input exactly, the same
    /// lexical-plus-resolved containment rule `src/chaos/provenance.ts` applies to artifacts.
    fn open_directory_without_symlinks(path: &Path) -> Result<OwnedFd, InitError> {
        let mut components = path.components();
        if components.next() != Some(Component::RootDir) {
            return Err(InitError::PathNotNormalized);
        }
        let mut names = Vec::new();
        for component in components {
            match component {
                Component::Normal(name) => names.push(name),
                _ => return Err(InitError::PathNotNormalized),
            }
        }
        if names.is_empty() {
            return Err(InitError::PathNotNormalized);
        }

        let root = CString::new("/").expect("root path contains no NUL");
        // SAFETY: `root` is a NUL-terminated path.
        let raw = unsafe {
            libc::open(
                root.as_ptr(),
                libc::O_PATH | libc::O_DIRECTORY | libc::O_CLOEXEC,
            )
        };
        if raw < 0 {
            return Err(InitError::OpenComponent(last_errno()));
        }
        // SAFETY: `raw` is a freshly opened descriptor owned by nobody else.
        let mut current = unsafe { OwnedFd::from_raw_fd(raw) };
        for name in names {
            let c_name = component_cstring(name)?;
            // SAFETY: `current` is an open directory descriptor and `c_name` is NUL-terminated.
            let raw = unsafe {
                libc::openat(
                    current.as_raw_fd(),
                    c_name.as_ptr(),
                    libc::O_PATH | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
                )
            };
            if raw < 0 {
                return Err(InitError::OpenComponent(last_errno()));
            }
            // SAFETY: as above.
            current = unsafe { OwnedFd::from_raw_fd(raw) };
        }

        if descriptor_path(current.as_raw_fd())? != path.as_os_str().as_bytes() {
            return Err(InitError::PathEscaped);
        }
        Ok(current)
    }

    fn reopen_for_reading(located: RawFd) -> Result<OwnedFd, InitError> {
        let dot = CString::new(".").expect("dot contains no NUL");
        // SAFETY: `located` is an open directory descriptor and `dot` is NUL-terminated.
        let raw = unsafe {
            libc::openat(
                located,
                dot.as_ptr(),
                libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            )
        };
        if raw < 0 {
            return Err(InitError::Syscall(
                "reopen authority-run directory",
                last_errno(),
            ));
        }
        // SAFETY: `raw` is a freshly opened descriptor owned by nobody else.
        Ok(unsafe { OwnedFd::from_raw_fd(raw) })
    }

    /// `fchown` rejects `O_PATH` descriptors; `fchownat` with an empty path and `AT_EMPTY_PATH`
    /// changes the inode the descriptor refers to.
    fn chown_located(located: RawFd, owner: Owner) -> Result<(), InitError> {
        // SAFETY: `located` is an open descriptor and the empty path is NUL-terminated.
        if unsafe {
            libc::fchownat(
                located,
                c"".as_ptr(),
                owner.uid,
                owner.gid,
                libc::AT_EMPTY_PATH,
            )
        } != 0
        {
            return Err(InitError::Syscall("fchownat reclaim", last_errno()));
        }
        Ok(())
    }

    fn component_cstring(name: &OsStr) -> Result<CString, InitError> {
        CString::new(name.as_bytes()).map_err(|_| InitError::PathNotNormalized)
    }

    fn descriptor_path(descriptor: RawFd) -> Result<Vec<u8>, InitError> {
        std::fs::read_link(format!("/proc/self/fd/{descriptor}"))
            .map(|resolved| resolved.as_os_str().as_bytes().to_vec())
            .map_err(|error| InitError::Syscall("readlink /proc/self/fd", error.raw_os_error()))
    }

    /// Permission and special bits (setuid, setgid, sticky) of `st_mode`.
    fn permission_bits(mode: libc::mode_t) -> u32 {
        mode & 0o7777
    }

    fn fstat(descriptor: RawFd) -> Result<libc::stat, InitError> {
        // SAFETY: an all-zero `stat` is a valid value for the kernel to overwrite.
        let mut metadata: libc::stat = unsafe { zeroed() };
        // SAFETY: `descriptor` is open and `metadata` is a valid out-pointer.
        if unsafe { libc::fstat(descriptor, &mut metadata) } != 0 {
            return Err(InitError::Syscall("fstat", last_errno()));
        }
        Ok(metadata)
    }

    fn lstat_at(directory: RawFd, name: &CStr) -> Result<libc::stat, Option<i32>> {
        // SAFETY: an all-zero `stat` is a valid value for the kernel to overwrite.
        let mut metadata: libc::stat = unsafe { zeroed() };
        // SAFETY: `directory` is open, `name` is NUL-terminated, `metadata` is a valid out-pointer.
        let result = unsafe {
            libc::fstatat(
                directory,
                name.as_ptr(),
                &mut metadata,
                libc::AT_SYMLINK_NOFOLLOW,
            )
        };
        if result != 0 {
            return Err(last_errno());
        }
        Ok(metadata)
    }

    fn fchown(descriptor: RawFd, owner: Owner) -> Result<(), InitError> {
        // SAFETY: `descriptor` is an open descriptor.
        if unsafe { libc::fchown(descriptor, owner.uid, owner.gid) } != 0 {
            return Err(InitError::Syscall("fchown", last_errno()));
        }
        Ok(())
    }

    fn fchmod(descriptor: RawFd, mode: u32) -> Result<(), InitError> {
        // SAFETY: `descriptor` is an open descriptor.
        if unsafe { libc::fchmod(descriptor, mode) } != 0 {
            return Err(InitError::Syscall("fchmod", last_errno()));
        }
        Ok(())
    }
}

// Linux only, like the preparation itself: see the note on the non-Linux `run`.
#[cfg(all(test, target_os = "linux"))]
mod tests {
    use std::fs;
    use std::os::unix::fs::{FileTypeExt, MetadataExt, PermissionsExt, symlink};
    use std::os::unix::net::UnixListener;
    use std::path::{Path, PathBuf};
    use std::sync::atomic::{AtomicUsize, Ordering};

    use chaos_wire::aimock_v3_transport::{
        AUTHORITY_DIRECTORY_BIRTH_MODE, AUTHORITY_PROBE_SOCKET, BUN_AUTHORITY_DIRECTORY,
        BUN_AUTHORITY_SOCKET,
    };

    use super::init::{InitError, Owner, STALE_NODE_NAMES, prepare};

    static NEXT: AtomicUsize = AtomicUsize::new(0);

    /// A fresh directory under the canonical temp root (macOS's `/var` is itself a symlink, which
    /// the no-symlink open would rightly refuse). The name is kept short because Unix socket paths
    /// are limited to about 100 bytes.
    struct Scratch(PathBuf);

    impl Scratch {
        fn new() -> Self {
            let root = fs::canonicalize(std::env::temp_dir()).expect("canonical temp dir");
            let path = root.join(format!(
                "arinit{}-{}",
                std::process::id(),
                NEXT.fetch_add(1, Ordering::Relaxed)
            ));
            fs::create_dir(&path).expect("create scratch");
            Self(path)
        }

        fn run_directory(&self) -> PathBuf {
            let run = self.0.join("run");
            fs::create_dir(&run).expect("create run dir");
            fs::set_permissions(&run, fs::Permissions::from_mode(0o755)).expect("chmod run dir");
            run
        }
    }

    impl Drop for Scratch {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn current_owner() -> Owner {
        // SAFETY: geteuid/getegid have no preconditions.
        Owner {
            uid: unsafe { libc::geteuid() },
            gid: unsafe { libc::getegid() },
        }
    }

    /// Binds a real Unix socket and drops the listener, leaving the node on disk exactly as a
    /// killed sidecar would.
    fn plant_stale_socket(directory: &Path, name: &str) {
        drop(UnixListener::bind(directory.join(name)).expect("bind stale socket"));
        assert!(
            fs::symlink_metadata(directory.join(name))
                .expect("planted node")
                .file_type()
                .is_socket(),
            "planted node is a socket"
        );
    }

    fn absent(path: &Path) -> bool {
        matches!(fs::symlink_metadata(path), Err(error) if error.kind() == std::io::ErrorKind::NotFound)
    }

    #[test]
    fn prepared_directory_is_setgid_2750_owned_by_target() {
        let scratch = Scratch::new();
        let run = scratch.run_directory();
        let target = current_owner();

        prepare(&run, target).expect("prepare");

        let metadata = fs::symlink_metadata(&run).expect("stat prepared dir");
        assert!(metadata.is_dir());
        assert_eq!(
            metadata.mode() & 0o7777,
            0o2750,
            "exact mode including setgid"
        );
        assert_ne!(metadata.mode() & 0o2000, 0, "setgid bit set");
        assert_eq!(metadata.uid(), target.uid);
        assert_eq!(metadata.gid(), target.gid);
    }

    #[test]
    fn prepare_recovers_a_directory_left_in_sidecar_steady_mode() {
        // After the sidecar publishes its sockets it clears setgid, leaving 0750. A Pod restart
        // reruns init against that state, which must end at 02750 again.
        let scratch = Scratch::new();
        let run = scratch.run_directory();
        fs::set_permissions(&run, fs::Permissions::from_mode(0o750)).expect("chmod 0750");
        plant_stale_socket(&run, "authority.sock");

        prepare(&run, current_owner()).expect("prepare");

        let metadata = fs::symlink_metadata(&run).expect("stat prepared dir");
        assert_eq!(metadata.mode() & 0o7777, 0o2750);
        assert!(absent(&run.join("authority.sock")));
    }

    #[test]
    fn sweep_removes_every_stale_sidecar_socket_name() {
        let scratch = Scratch::new();
        let run = scratch.run_directory();
        for name in STALE_NODE_NAMES {
            plant_stale_socket(&run, name);
        }

        prepare(&run, current_owner()).expect("prepare");

        for name in STALE_NODE_NAMES {
            assert!(absent(&run.join(name)), "{name} survived the sweep");
        }
    }

    #[test]
    fn sweep_removes_stale_probe_socket_alone() {
        // The probe socket is the node whose survival reads as ALIVE; prove it is swept even when
        // it is the only stale node present.
        let scratch = Scratch::new();
        let run = scratch.run_directory();
        plant_stale_socket(&run, "authority-probe.sock");

        prepare(&run, current_owner()).expect("prepare");

        assert!(absent(&run.join("authority-probe.sock")));
    }

    #[test]
    fn sweep_unlinks_symlinks_without_touching_their_targets() {
        let scratch = Scratch::new();
        let run = scratch.run_directory();
        let outside_file = scratch.0.join("outside-file");
        fs::write(&outside_file, b"keep").expect("write outside file");
        let outside_dir = scratch.0.join("outside-dir");
        fs::create_dir(&outside_dir).expect("create outside dir");
        fs::write(outside_dir.join("inner"), b"keep").expect("write inner");
        symlink(&outside_file, run.join("authority.sock")).expect("symlink to file");
        symlink(&outside_dir, run.join("authority-probe.sock")).expect("symlink to dir");

        prepare(&run, current_owner()).expect("prepare");

        assert!(absent(&run.join("authority.sock")));
        assert!(absent(&run.join("authority-probe.sock")));
        assert_eq!(fs::read(&outside_file).expect("outside file"), b"keep");
        assert_eq!(fs::read(outside_dir.join("inner")).expect("inner"), b"keep");
    }

    #[test]
    fn sweep_refuses_a_directory_under_a_stale_name() {
        let scratch = Scratch::new();
        let run = scratch.run_directory();
        fs::create_dir(run.join("authority.sock.pending")).expect("plant dir");
        fs::write(run.join("authority.sock.pending").join("inner"), b"keep").expect("inner");

        assert_eq!(
            prepare(&run, current_owner()),
            Err(InitError::StaleNodeIsDirectory("authority.sock.pending"))
        );
        assert_eq!(
            fs::read(run.join("authority.sock.pending").join("inner")).expect("inner"),
            b"keep"
        );
    }

    #[test]
    fn sweep_leaves_entries_outside_the_fixed_name_set() {
        let scratch = Scratch::new();
        let run = scratch.run_directory();
        fs::write(run.join("authority.sock.bak"), b"keep").expect("unrelated file");

        prepare(&run, current_owner()).expect("prepare");

        assert_eq!(
            fs::read(run.join("authority.sock.bak")).expect("kept"),
            b"keep"
        );
    }

    #[test]
    fn refuses_a_symlinked_directory_without_changing_its_target() {
        let scratch = Scratch::new();
        let real = scratch.run_directory();
        plant_stale_socket(&real, "authority.sock");
        let link = scratch.0.join("link");
        symlink(&real, &link).expect("symlink dir");

        assert!(matches!(
            prepare(&link, current_owner()),
            Err(InitError::OpenComponent(_))
        ));
        assert_eq!(
            fs::symlink_metadata(&real).expect("stat").mode() & 0o7777,
            0o755
        );
        assert!(
            !absent(&real.join("authority.sock")),
            "no sweep through a symlink"
        );
    }

    #[test]
    fn refuses_a_symlinked_ancestor() {
        let scratch = Scratch::new();
        let real_parent = scratch.0.join("parent");
        fs::create_dir(&real_parent).expect("parent");
        let real_run = real_parent.join("run");
        fs::create_dir(&real_run).expect("run");
        fs::set_permissions(&real_run, fs::Permissions::from_mode(0o755)).expect("chmod");
        symlink(&real_parent, scratch.0.join("alias")).expect("symlink parent");

        assert!(matches!(
            prepare(&scratch.0.join("alias").join("run"), current_owner()),
            Err(InitError::OpenComponent(_))
        ));
        assert_eq!(
            fs::symlink_metadata(&real_run).expect("stat").mode() & 0o7777,
            0o755
        );
    }

    #[test]
    fn refuses_non_normalized_paths() {
        let scratch = Scratch::new();
        let run = scratch.run_directory();
        let parent = run.join("..").join("run");
        assert_eq!(
            prepare(Path::new("relative/run"), current_owner()),
            Err(InitError::PathNotNormalized)
        );
        assert_eq!(
            prepare(&parent, current_owner()),
            Err(InitError::PathNotNormalized)
        );
        assert_eq!(
            fs::symlink_metadata(&run).expect("stat").mode() & 0o7777,
            0o755
        );
    }

    #[test]
    fn refuses_a_non_directory() {
        let scratch = Scratch::new();
        let file = scratch.0.join("file");
        fs::write(&file, b"x").expect("file");
        assert!(matches!(
            prepare(&file, current_owner()),
            Err(InitError::OpenComponent(_))
        ));
    }

    #[test]
    fn stale_names_are_the_sidecar_socket_names() {
        let directory = Path::new(BUN_AUTHORITY_DIRECTORY);
        assert_eq!(
            directory.join(STALE_NODE_NAMES[0]).to_str(),
            Some(BUN_AUTHORITY_SOCKET)
        );
        assert_eq!(
            directory.join(STALE_NODE_NAMES[2]).to_str(),
            Some(AUTHORITY_PROBE_SOCKET)
        );
        // The sidecar's pending names are private to its transport module; they are the
        // published names with a `.pending` suffix.
        assert_eq!(
            STALE_NODE_NAMES[1],
            format!("{}.pending", STALE_NODE_NAMES[0])
        );
        assert_eq!(
            STALE_NODE_NAMES[3],
            format!("{}.pending", STALE_NODE_NAMES[2])
        );
        for name in STALE_NODE_NAMES {
            assert!(!name.contains('/') && !name.is_empty() && name != "." && name != "..");
        }
        assert_eq!(AUTHORITY_DIRECTORY_BIRTH_MODE, 0o2750);
    }
}
