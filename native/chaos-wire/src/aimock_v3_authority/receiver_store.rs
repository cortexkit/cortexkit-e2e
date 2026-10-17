use super::*;

impl DirectoryCapability {
    pub(super) fn open_child(
        parent: &File,
        entry_name: &str,
        role: &'static str,
        owner: RequiredStoreOwner,
    ) -> Result<Self, WireError> {
        let name = CString::new(entry_name).map_err(|_| failure("fixed directory name has NUL"))?;
        let parent = parent
            .try_clone()
            .map_err(|source| failure(format!("fixed {role} parent clone failed: {source}")))?;
        let descriptor = unsafe {
            libc::openat(
                parent.as_raw_fd(),
                name.as_ptr(),
                libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            )
        };
        if descriptor < 0 {
            return Err(failure(format!(
                "required fixed {role} directory open failed: {}",
                std::io::Error::last_os_error()
            )));
        }
        let descriptor = unsafe { File::from_raw_fd(descriptor) };
        let metadata = descriptor
            .metadata()
            .map_err(|source| failure(format!("fixed {role} directory fstat failed: {source}")))?;
        if metadata.mode() & 0o170000 != 0o040000
            || metadata.mode() & 0o7777 != 0o750
            || metadata.uid() != owner.uid
            || metadata.gid() != owner.gid
        {
            return Err(failure(format!(
                "fixed {role} directory type/mode/owner drift"
            )));
        }
        let flags = unsafe { libc::fcntl(descriptor.as_raw_fd(), libc::F_GETFD) };
        if flags < 0 || flags & libc::FD_CLOEXEC == 0 {
            return Err(failure(format!("fixed {role} directory lacks CLOEXEC")));
        }
        Ok(Self {
            device: metadata.dev(),
            inode: metadata.ino(),
            descriptor,
            parent,
            entry_name: name,
            role,
        })
    }

    pub(super) fn assert_live(&self, owner: RequiredStoreOwner) -> Result<(), WireError> {
        let metadata = self
            .descriptor
            .metadata()
            .map_err(|source| failure(format!("{} directory fstat failed: {source}", self.role)))?;
        let enrolled = unsafe {
            libc::openat(
                self.parent.as_raw_fd(),
                self.entry_name.as_ptr(),
                libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            )
        };
        if enrolled < 0 {
            return Err(failure(format!(
                "{} enrolled directory reopen failed: {}",
                self.role,
                std::io::Error::last_os_error()
            )));
        }
        let enrolled = unsafe { File::from_raw_fd(enrolled) };
        let enrolled_metadata = enrolled.metadata().map_err(|source| {
            failure(format!(
                "{} enrolled directory fstat failed: {source}",
                self.role
            ))
        })?;
        if metadata.dev() != self.device
            || metadata.ino() != self.inode
            || enrolled_metadata.dev() != self.device
            || enrolled_metadata.ino() != self.inode
            || metadata.mode() & 0o170000 != 0o040000
            || metadata.mode() & 0o7777 != 0o750
            || metadata.uid() != owner.uid
            || metadata.gid() != owner.gid
            || enrolled_metadata.mode() != metadata.mode()
            || enrolled_metadata.uid() != metadata.uid()
            || enrolled_metadata.gid() != metadata.gid()
        {
            return Err(failure(format!("{} directory capability drift", self.role)));
        }
        Ok(())
    }
}

impl FixedDirectoryCapabilities {
    pub(super) fn open(
        root: &VerifiedStoreDirectory,
        owner: RequiredStoreOwner,
    ) -> Result<Self, WireError> {
        let root_descriptor = root.duplicate_descriptor()?;
        let root_metadata = root_descriptor
            .metadata()
            .map_err(|source| failure(format!("fixed Store root fstat failed: {source}")))?;
        if root_metadata.mode() & 0o170000 != 0o040000
            || root_metadata.mode() & 0o7777 != 0o750
            || root_metadata.uid() != owner.uid
            || root_metadata.gid() != owner.gid
        {
            return Err(failure("fixed Store root type/mode/owner drift"));
        }
        let command_parent = DirectoryCapability::open_child(
            &root_descriptor,
            COMMAND_BUNDLES_ENTRY,
            "CommandBundleParent",
            owner,
        )?;
        let command_bundles = DirectoryCapability::open_child(
            &command_parent.descriptor,
            COMMAND_BUNDLE_SHA256_ENTRY,
            "CommandBundleDirectory",
            owner,
        )?;
        let ingress_bodies = DirectoryCapability::open_child(
            &root_descriptor,
            INGRESS_BODIES_ENTRY,
            "IngressBodyDirectory",
            owner,
        )?;
        let quarantine = DirectoryCapability::open_child(
            &root_descriptor,
            QUARANTINE_ENTRY,
            "QuarantineDirectory",
            owner,
        )?;
        Ok(Self {
            command_bundle_parent: command_parent,
            command_bundles,
            ingress_bodies,
            quarantine,
            owner,
        })
    }

    pub(super) fn assert_live(&self) -> Result<(), WireError> {
        self.command_bundle_parent.assert_live(self.owner)?;
        self.command_bundles.assert_live(self.owner)?;
        self.ingress_bodies.assert_live(self.owner)?;
        self.quarantine.assert_live(self.owner)
    }
}

impl ReceiverLockGuard {
    pub(super) fn acquire(
        root: &VerifiedStoreDirectory,
        owner: RequiredStoreOwner,
    ) -> Result<Self, WireError> {
        let root_descriptor = root.duplicate_descriptor()?;
        let name = CString::new(RECEIVER_LOCK_ENTRY).expect("fixed receiver lock name has no NUL");
        let existing = unsafe {
            libc::openat(
                root_descriptor.as_raw_fd(),
                name.as_ptr(),
                libc::O_RDWR | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            )
        };
        let (descriptor, created) = if existing >= 0 {
            (existing, false)
        } else {
            let source = std::io::Error::last_os_error();
            if source.raw_os_error() != Some(libc::ENOENT) {
                return Err(failure(format!("receiver.lock open failed: {source}")));
            }
            let created = unsafe {
                libc::openat(
                    root_descriptor.as_raw_fd(),
                    name.as_ptr(),
                    libc::O_RDWR
                        | libc::O_NOFOLLOW
                        | libc::O_CLOEXEC
                        | libc::O_CREAT
                        | libc::O_EXCL,
                    0o640,
                )
            };
            if created < 0 {
                return Err(failure(format!(
                    "receiver.lock create failed: {}",
                    std::io::Error::last_os_error()
                )));
            }
            (created, true)
        };
        let descriptor = unsafe { File::from_raw_fd(descriptor) };
        if created {
            if unsafe { libc::fchmod(descriptor.as_raw_fd(), 0o640) } != 0 {
                return Err(failure(format!(
                    "receiver.lock fchmod failed: {}",
                    std::io::Error::last_os_error()
                )));
            }
            descriptor
                .sync_all()
                .map_err(|source| failure(format!("receiver.lock fsync failed: {source}")))?;
            root_descriptor
                .sync_all()
                .map_err(|source| failure(format!("Store root fsync failed: {source}")))?;
        }
        let metadata = descriptor
            .metadata()
            .map_err(|source| failure(format!("receiver.lock fstat failed: {source}")))?;
        if metadata.mode() & 0o170000 != 0o100000
            || metadata.mode() & 0o7777 != 0o640
            || metadata.nlink() != 1
            || metadata.uid() != owner.uid
            || metadata.gid() != owner.gid
        {
            return Err(failure("receiver.lock type/link/mode/owner drift"));
        }
        // On Linux, a successful acquire must leave both FLOCK and POSIX entries for this inode.
        // The live assertion witnesses that pair, so changing either half here breaks its contract.
        if unsafe { libc::flock(descriptor.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0 {
            return Err(failure(format!(
                "receiver.lock is already held: {}",
                std::io::Error::last_os_error()
            )));
        }
        #[cfg(target_os = "linux")]
        {
            let mut fcntl_lock = whole_file_fcntl_lock(libc::F_WRLCK as libc::c_short);
            if unsafe { libc::fcntl(descriptor.as_raw_fd(), libc::F_SETLK, &mut fcntl_lock) } != 0 {
                unsafe {
                    libc::flock(descriptor.as_raw_fd(), libc::LOCK_UN);
                }
                return Err(failure(format!(
                    "receiver.lock fcntl exclusion failed: {}",
                    std::io::Error::last_os_error()
                )));
            }
        }
        Ok(Self {
            device: metadata.dev(),
            inode: metadata.ino(),
            descriptor,
            root_directory: root_descriptor,
            owner,
            created,
        })
    }

    pub(super) fn assert_identity(&self) -> Result<std::fs::Metadata, WireError> {
        let metadata = self
            .descriptor
            .metadata()
            .map_err(|source| failure(format!("receiver.lock live fstat failed: {source}")))?;
        let name = CString::new(RECEIVER_LOCK_ENTRY).expect("fixed receiver lock name has no NUL");
        let mut enrolled = unsafe { std::mem::zeroed::<libc::stat>() };
        if unsafe {
            libc::fstatat(
                self.root_directory.as_raw_fd(),
                name.as_ptr(),
                &mut enrolled,
                libc::AT_SYMLINK_NOFOLLOW,
            )
        } != 0
        {
            return Err(failure(format!(
                "receiver.lock enrolled entry fstat failed: {}",
                std::io::Error::last_os_error()
            )));
        }
        #[cfg(target_os = "linux")]
        let enrolled_device = widen_to_u64(enrolled.st_dev);
        #[cfg(not(target_os = "linux"))]
        let enrolled_device = u64::try_from(enrolled.st_dev)
            .map_err(|_| failure("receiver.lock enrolled device is negative"))?;
        if metadata.dev() != self.device
            || metadata.ino() != self.inode
            || enrolled_device != self.device
            || widen_to_u64(enrolled.st_ino) != self.inode
            || metadata.nlink() != 1
            || metadata.mode() & 0o170000 != 0o100000
            || metadata.mode() & 0o7777 != 0o640
            || metadata.uid() != self.owner.uid
            || metadata.gid() != self.owner.gid
            || widen_to_u64(enrolled.st_nlink) != metadata.nlink()
            || widen_to_u64(enrolled.st_mode) != widen_to_u64(metadata.mode())
            || enrolled.st_uid != metadata.uid()
            || enrolled.st_gid != metadata.gid()
        {
            return Err(failure("receiver.lock capability drift"));
        }
        Ok(metadata)
    }

    pub(super) fn assert_identity_and_locks_held(&self) -> Result<(), WireError> {
        // Identity checks detect replacement, unlinking (including nlink == 0), and relinking;
        // lock-state observations cannot detect those identity changes. Platform-specific lock
        // observations independently verify that the required locks remain held, so neither check
        // replaces the other.
        let _metadata = self.assert_identity()?;

        #[cfg(target_os = "linux")]
        {
            // Linux acquire adds a process-and-inode POSIX lock after the per-description flock.
            // Any close for this inode can drop only the POSIX half. Read both rows from the
            // retained descriptor's fdinfo: unrelated global lock-list churn can skip rows in
            // a chunked /proc/locks traversal even while both receiver locks remain held.
            let locks = read_receiver_fdinfo_once(&self.descriptor)?;
            let fcntl_observation = observe_proc_lock_in(&_metadata, &locks, "POSIX", "fcntl")?;
            if fcntl_observation.lock_type == libc::F_UNLCK as libc::c_short {
                return Err(failure("receiver.lock has no held fcntl lock"));
            }
            if fcntl_observation.lock_type != libc::F_WRLCK as libc::c_short {
                return Err(failure("receiver.lock fcntl lock is not exclusive"));
            }
            if fcntl_observation.owner_pid != unsafe { libc::getpid() } {
                return Err(failure(
                    "receiver.lock exclusive fcntl lock is not owned by this process",
                ));
            }

            let flock_observation = observe_proc_lock_in(&_metadata, &locks, "FLOCK", "flock")?;
            if flock_observation.lock_type == libc::F_UNLCK as libc::c_short {
                return Err(failure("receiver.lock has no held flock lock"));
            }
            if flock_observation.lock_type != libc::F_WRLCK as libc::c_short {
                return Err(failure("receiver.lock flock lock is not exclusive"));
            }
        }

        #[cfg(target_os = "macos")]
        {
            // Darwin acquire takes only the per-description flock, which an unrelated open and
            // close cannot drop. F_GETLK observes that flock without changing it and reports -1
            // because flock ownership is not attributable to a process.
            let flock_observation = observe_darwin_flock_lock(&self.descriptor)?;
            if flock_observation.lock_type == libc::F_UNLCK as libc::c_short {
                return Err(failure("receiver.lock has no held flock lock"));
            }
            if flock_observation.lock_type != libc::F_WRLCK as libc::c_short
                || flock_observation.owner_pid != -1
            {
                return Err(failure(
                    "receiver.lock Darwin flock witness is not an exclusive flock",
                ));
            }
        }

        #[cfg(not(any(target_os = "linux", target_os = "macos")))]
        {
            return Err(failure(
                "receiver.lock lock observation is unsupported on this platform",
            ));
        }

        Ok(())
    }

    pub(super) fn identity(&self) -> (u64, u64) {
        (self.device, self.inode)
    }
}

impl Drop for ReceiverLockGuard {
    fn drop(&mut self) {
        #[cfg(target_os = "linux")]
        {
            let mut fcntl_lock = whole_file_fcntl_lock(libc::F_UNLCK as libc::c_short);
            unsafe {
                libc::fcntl(self.descriptor.as_raw_fd(), libc::F_SETLK, &mut fcntl_lock);
            }
        }
        unsafe {
            libc::flock(self.descriptor.as_raw_fd(), libc::LOCK_UN);
        }
    }
}

pub(super) fn whole_file_fcntl_lock(lock_type: libc::c_short) -> libc::flock {
    let mut lock = unsafe { std::mem::zeroed::<libc::flock>() };
    lock.l_type = lock_type;
    lock.l_whence = libc::SEEK_SET as libc::c_short;
    lock.l_start = 0;
    lock.l_len = 0;
    lock
}

impl InheritedFdProcessHardeningProof {
    pub(super) fn observe(
        store_root: &VerifiedStoreDirectory,
        receiver_lock: &ReceiverLockGuard,
    ) -> Result<Self, WireError> {
        store_root.assert_live()?;
        receiver_lock.assert_identity_and_locks_held()?;
        assert_descriptor_cloexec(&receiver_lock.descriptor, "receiver.lock")?;

        let root_descriptor = store_root.duplicate_descriptor()?;
        let root_metadata = root_descriptor
            .metadata()
            .map_err(|source| failure(format!("hardening Store root fstat failed: {source}")))?;
        let lock_root_metadata = receiver_lock.root_directory.metadata().map_err(|source| {
            failure(format!("receiver.lock Store root fstat failed: {source}"))
        })?;
        if (lock_root_metadata.dev(), lock_root_metadata.ino())
            != (root_metadata.dev(), root_metadata.ino())
        {
            return Err(failure(
                "receiver.lock Store root differs from the hardening Store root",
            ));
        }

        let lock_metadata = receiver_lock
            .descriptor
            .metadata()
            .map_err(|source| failure(format!("hardening receiver.lock fstat failed: {source}")))?;
        let observation = observe_fcntl_lock(&receiver_lock.descriptor)?;
        if observation.lock_type == libc::F_UNLCK as libc::c_short {
            return Err(failure("receiver.lock has no held fcntl lock"));
        }
        if observation.lock_type != libc::F_WRLCK as libc::c_short {
            return Err(failure("receiver.lock fcntl lock is not exclusive"));
        }
        let process_pid = unsafe { libc::getpid() };
        if observation.owner_pid != process_pid {
            return Err(failure(
                "receiver.lock exclusive fcntl lock is not owned by this process",
            ));
        }

        let sidecar_process = json!({"pid": process_pid});
        let lock_device = lock_metadata.dev().to_string();
        let lock_inode = lock_metadata.ino().to_string();
        let root_device = root_metadata.dev().to_string();
        let root_inode = root_metadata.ino().to_string();
        Ok(Self {
            held_receiver_lock_evidence: json!({
                "lockDevice": lock_device,
                "lockInode": lock_inode,
                "ownerProcess": sidecar_process.clone(),
                "lockMode": "ExclusiveFcntl",
            }),
            store_mount_identity: json!({
                "mountDevice": root_device,
                "mountInode": root_inode,
                "rootDirectoryIdentity": {
                    "device": root_device,
                    "inode": root_inode,
                },
            }),
            sidecar_process,
        })
    }
}

pub(super) fn assert_descriptor_cloexec(descriptor: &File, label: &str) -> Result<(), WireError> {
    let flags = unsafe { libc::fcntl(descriptor.as_raw_fd(), libc::F_GETFD) };
    if flags < 0 {
        return Err(failure(format!(
            "{label} descriptor flags failed: {}",
            std::io::Error::last_os_error()
        )));
    }
    if flags & libc::FD_CLOEXEC == 0 {
        return Err(failure(format!("{label} descriptor lacks CLOEXEC")));
    }
    Ok(())
}

#[cfg(target_os = "linux")]
pub(super) fn read_receiver_fdinfo_once(descriptor: &File) -> Result<String, WireError> {
    let mut source =
        File::open(format!("/proc/self/fdinfo/{}", descriptor.as_raw_fd())).map_err(|source| {
            failure(format!(
                "receiver.lock lock observation unavailable: fdinfo open failed: {source}"
            ))
        })?;
    read_receiver_fdinfo_from(&mut source)
}

#[cfg(target_os = "linux")]
pub(super) fn read_receiver_fdinfo_from(source: &mut impl Read) -> Result<String, WireError> {
    // Regular-file fdinfo with the two whole-file locks is only a few hundred bytes. Leave
    // ample headroom, but reject a filled buffer or an unfinished line rather than parse a
    // possibly truncated witness. One read avoids resuming a proc iterator between chunks.
    let mut bytes = vec![0; RECEIVER_FDINFO_CAPACITY];
    let count = source.read(&mut bytes).map_err(|source| {
        failure(format!(
            "receiver.lock lock observation unavailable: fdinfo read failed: {source}"
        ))
    })?;
    #[cfg(test)]
    tests::receiver_fdinfo_tests::after_source_read();
    if count == bytes.len() || (count != 0 && bytes[count - 1] != b'\n') {
        return Err(failure(
            "receiver.lock lock observation unavailable: fdinfo is truncated",
        ));
    }
    bytes.truncate(count);
    String::from_utf8(bytes).map_err(|source| {
        failure(format!(
            "receiver.lock lock observation unavailable: fdinfo is malformed: {source}"
        ))
    })
}

#[cfg(target_os = "linux")]
pub(super) fn observe_proc_lock(
    descriptor: &File,
    expected_kind: &str,
    label: &str,
) -> Result<LockObservation, WireError> {
    let metadata = descriptor
        .metadata()
        .map_err(|source| failure(format!("receiver.lock live fstat failed: {source}")))?;
    let locks = read_receiver_fdinfo_once(descriptor)?;
    observe_proc_lock_in(&metadata, &locks, expected_kind, label)
}

#[cfg(target_os = "linux")]
pub(super) fn observe_proc_lock_in(
    metadata: &std::fs::Metadata,
    locks: &str,
    expected_kind: &str,
    label: &str,
) -> Result<LockObservation, WireError> {
    if !locks.lines().any(|line| !line.trim().is_empty()) {
        return Err(failure(
            "receiver.lock lock observation unavailable: fdinfo is empty",
        ));
    }

    let expected_device: libc::dev_t = metadata.dev();
    let expected_major = widen_to_u64(libc::major(expected_device));
    let expected_minor = widen_to_u64(libc::minor(expected_device));
    let expected_inode = metadata.ino();
    let mut observation = None;
    let mut headers = [false; 4];

    for (line_index, line) in locks.lines().enumerate() {
        if line.trim().is_empty() {
            continue;
        }
        let Some(row) = line.strip_prefix("lock:") else {
            // A readable fdinfo with metadata but no lock rows proves absence. Do not turn
            // arbitrary non-empty text into evidence that the descriptor has no locks.
            let valid_header = line.split_once(':').is_some_and(|(key, value)| {
                let (index, radix) = match key {
                    "pos" => (0, 10),
                    "flags" => (1, 8),
                    "mnt_id" => (2, 10),
                    "ino" => (3, 10),
                    _ => return false,
                };
                let unique = !headers[index];
                headers[index] = true;
                unique && u64::from_str_radix(value.trim(), radix).is_ok()
            });
            if !valid_header {
                return Err(failure(
                    "receiver.lock lock observation unavailable: fdinfo is malformed",
                ));
            }
            continue;
        };
        let fields = row.split_ascii_whitespace().collect::<Vec<_>>();
        let blocked = fields.get(1) == Some(&"->");
        let kind_index = usize::from(blocked) + 1;
        let malformed = || {
            failure(format!(
                "receiver.lock lock observation unavailable: fdinfo line {} is malformed",
                line_index + 1
            ))
        };
        if fields.len() != kind_index + 7
            || fields[0]
                .strip_suffix(':')
                .and_then(|value| value.parse::<u64>().ok())
                .is_none()
            || !matches!(fields[kind_index], "POSIX" | "FLOCK" | "OFDLCK")
            || !matches!(fields[kind_index + 1], "ADVISORY" | "MANDATORY")
            || !matches!(fields[kind_index + 2], "READ" | "WRITE")
        {
            return Err(malformed());
        }
        let owner_pid = fields[kind_index + 3]
            .parse::<libc::pid_t>()
            .map_err(|_| malformed())?;
        let identity = fields[kind_index + 4].split(':').collect::<Vec<_>>();
        if identity.len() != 3 {
            return Err(malformed());
        }
        let major = u64::from_str_radix(identity[0], 16).map_err(|_| malformed())?;
        let minor = u64::from_str_radix(identity[1], 16).map_err(|_| malformed())?;
        let inode = identity[2].parse::<u64>().map_err(|_| malformed())?;
        if fields[kind_index + 5].parse::<u64>().is_err()
            || (fields[kind_index + 6] != "EOF" && fields[kind_index + 6].parse::<u64>().is_err())
        {
            return Err(malformed());
        }
        if blocked {
            continue;
        }
        if fields[kind_index] != expected_kind
            || major != expected_major
            || minor != expected_minor
            || inode != expected_inode
        {
            continue;
        }
        if fields[kind_index + 5] != "0" || fields[kind_index + 6] != "EOF" {
            return Err(failure(format!(
                "receiver.lock {label} lock is not whole-file"
            )));
        }
        let lock_type = match fields[kind_index + 2] {
            "WRITE" => libc::F_WRLCK as libc::c_short,
            "READ" => libc::F_RDLCK as libc::c_short,
            _ => unreachable!("validated fdinfo lock mode"),
        };
        observation.get_or_insert(LockObservation {
            lock_type,
            owner_pid,
        });
    }

    if headers != [true; 4] {
        return Err(failure(
            "receiver.lock lock observation unavailable: fdinfo metadata is incomplete",
        ));
    }
    Ok(observation.unwrap_or(LockObservation {
        lock_type: libc::F_UNLCK as libc::c_short,
        owner_pid: 0,
    }))
}

#[cfg(target_os = "linux")]
pub(super) fn observe_fcntl_lock(descriptor: &File) -> Result<LockObservation, WireError> {
    observe_proc_lock(descriptor, "POSIX", "fcntl")
}

#[cfg(all(test, target_os = "linux"))]
pub(super) fn observe_flock_lock(descriptor: &File) -> Result<LockObservation, WireError> {
    observe_proc_lock(descriptor, "FLOCK", "flock")
}

#[cfg(target_os = "macos")]
pub(super) fn observe_darwin_flock_lock(descriptor: &File) -> Result<LockObservation, WireError> {
    let mut query = whole_file_fcntl_lock(libc::F_WRLCK as libc::c_short);
    if unsafe { libc::fcntl(descriptor.as_raw_fd(), libc::F_GETLK, &mut query) } < 0 {
        return Err(failure(format!(
            "receiver.lock Darwin flock observation failed: {}",
            std::io::Error::last_os_error()
        )));
    }
    Ok(LockObservation {
        lock_type: query.l_type,
        owner_pid: query.l_pid,
    })
}

#[cfg(not(target_os = "linux"))]
pub(super) fn observe_fcntl_lock(_descriptor: &File) -> Result<LockObservation, WireError> {
    Err(failure("fcntl lock observation requires Linux /proc/locks"))
}

pub(super) fn verify_hardening_capability_evidence(
    hardening: &InheritedFdProcessHardeningProof,
    store_root: &VerifiedStoreDirectory,
    receiver_lock: &ReceiverLockGuard,
) -> Result<(), WireError> {
    let (lock_device, lock_inode) = receiver_lock.identity();
    let held = object(
        &hardening.held_receiver_lock_evidence,
        "held receiver lock evidence",
    )?;
    if text(&hardening.held_receiver_lock_evidence, "lockDevice")? != lock_device.to_string()
        || text(&hardening.held_receiver_lock_evidence, "lockInode")? != lock_inode.to_string()
        || held.get("ownerProcess") != Some(&hardening.sidecar_process)
        || held.get("lockMode").and_then(Value::as_str) != Some("ExclusiveFcntl")
    {
        return Err(failure(
            "signed held-lock evidence differs from the live receiver.lock capability",
        ));
    }
    let (root_device, root_inode) = store_root.descriptor_identity();
    let mount = &hardening.store_mount_identity;
    if text(mount, "mountDevice")? != root_device
        || text(mount, "mountInode")? != root_inode
        || mount
            .pointer("/rootDirectoryIdentity/device")
            .and_then(Value::as_str)
            != Some(root_device)
        || mount
            .pointer("/rootDirectoryIdentity/inode")
            .and_then(Value::as_str)
            != Some(root_inode)
    {
        return Err(failure(
            "signed Store mount evidence differs from the live Store root capability",
        ));
    }
    Ok(())
}
