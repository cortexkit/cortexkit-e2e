use super::*;

pub(super) fn inventory_item_key(item: &Value) -> Result<Vec<u8>, WireError> {
    let tag = text(item, "tag")?;
    let key = match tag {
        "ImmutableBundleInventoryItem" => json!({
            "tag": tag,
            "contentSha256": text(field(item, "bundleContentIdentity")?, "contentSha256")?,
        }),
        "IngressBodyInventoryItem" => json!({
            "tag": tag,
            "contentSha256": text(field(item, "bodyContentIdentity")?, "contentSha256")?,
        }),
        "HandlerClosureInventoryItem" => json!({
            "tag": tag,
            "actionId": text(item, "actionId")?,
            "episode": field(item, "episode")?,
            "attempt": field(item, "attempt")?,
        }),
        "EpisodeBoundaryInventoryItem" => json!({
            "tag": tag,
            "actionId": text(item, "actionId")?,
            "episode": field(item, "episode")?,
        }),
        _ => return Err(failure("unknown inventory item tag")),
    };
    Ok(canonical(&key))
}

pub(super) fn verify_inventory_item(
    category: &str,
    item: &Value,
    journals: &StoreJournals,
    directories: &FixedDirectoryCapabilities,
) -> Result<(), WireError> {
    match category {
        "ImmutableBundles" => {
            let content = field(item, "bundleContentIdentity")?;
            let name = format!("{}.json", text(content, "contentSha256")?);
            let observed = observed_entry(
                &directories.command_bundles,
                &name,
                "ImmutableCommandBundleT0",
            )?;
            if field(&observed, "fileIdentity")? != field(item, "bundleFileIdentity")?
                || field(field(&observed, "fileIdentity")?, "contentIdentity")? != content
            {
                return Err(failure("immutable bundle inventory differs from disk"));
            }
            if field(item, "sourceT0Receipt")?.is_null()
                != (text(item, "referenceStatus")? == "Unreferenced")
            {
                return Err(failure(
                    "immutable bundle reference receipt nullability drift",
                ));
            }
            if !field(item, "sourceT0Receipt")?.is_null()
                && frame_for_receipt(journals, field(item, "sourceT0Receipt")?).is_none()
            {
                return Err(failure(
                    "immutable bundle source receipt is absent from replay",
                ));
            }
        }
        "IngressBodies" => {
            let snapshot = observe_directory_snapshot(&directories.ingress_bodies, None)?;
            let expected_file = field(item, "bodyFileIdentity")?;
            let content = field(item, "bodyContentIdentity")?;
            let matching = snapshot.entries.iter().filter(|entry| {
                entry.get("fileIdentity") == Some(expected_file)
                    && entry
                        .pointer("/fileIdentity/contentIdentity")
                        .is_some_and(|identity| identity == content)
            });
            if matching.count() != 1 {
                return Err(failure("ingress body inventory differs from disk"));
            }
            verify_reference_receipts(field(item, "auditReferenceReceipts")?, journals)?;
            verify_reference_receipts(field(item, "episodeReferenceReceipts")?, journals)?;
        }
        "HandlerClosures" => {
            let audit = frame_for_receipt(journals, field(item, "auditReceipt")?)
                .ok_or_else(|| failure("handler inventory audit receipt is absent"))?;
            let expected_schema = match text(item, "sourceKind")? {
                "HandlerClosed" => V3Schema::HandlerClosed,
                "ClientDeathAttested" => V3Schema::ClientDeathAttested,
                _ => return Err(failure("handler inventory source kind drift")),
            };
            if audit.schema != expected_schema
                || audit.receipt.journal_id() != AUDIT_JOURNAL_ID
                || audit.payload.len().to_string() != text(item, "payloadByteLength")?
                || audit.receipt.payload_sha256() != text(item, "payloadSha256")?
                || frame_for_receipt(journals, field(item, "terminalReceipt")?).is_none()
            {
                return Err(failure("handler inventory receipt/payload drift"));
            }
        }
        "EpisodeBoundaries" => {
            let boundary = frame_for_receipt(journals, field(item, "boundaryReceipt")?)
                .ok_or_else(|| failure("episode boundary inventory receipt is absent"))?;
            let closures = field(item, "closureReceiptVector")?
                .as_array()
                .ok_or_else(|| failure("boundary closure vector must be an array"))?;
            if boundary.schema != V3Schema::EpisodeBoundary
                || boundary.receipt.journal_id() != EPISODE_JOURNAL_ID
                || boundary.payload.len().to_string() != text(item, "payloadByteLength")?
                || boundary.receipt.payload_sha256() != text(item, "payloadSha256")?
                || canonical_decimal(text(item, "closureReceiptCount")?, "closureReceiptCount")?
                    != closures.len() as u64
                || frame_for_receipt(journals, field(item, "terminalReceipt")?).is_none()
                || closures
                    .iter()
                    .any(|receipt| frame_for_receipt(journals, receipt).is_none())
            {
                return Err(failure("episode boundary inventory receipt/payload drift"));
            }
        }
        _ => return Err(failure("unknown recovery inventory category")),
    }
    Ok(())
}

pub(super) fn directory_for_role<'a>(
    directories: &'a FixedDirectoryCapabilities,
    role: &str,
) -> Result<&'a DirectoryCapability, WireError> {
    match role {
        "CommandBundleDirectory" => Ok(&directories.command_bundles),
        "IngressBodyDirectory" => Ok(&directories.ingress_bodies),
        "QuarantineDirectory" => Ok(&directories.quarantine),
        _ => Err(failure("filesystem effect uses an unknown directory role")),
    }
}

pub(super) fn validate_entry_name(name: &str) -> Result<CString, WireError> {
    if name.is_empty()
        || name.len() > 255
        || name == "."
        || name == ".."
        || name
            .bytes()
            .any(|byte| byte == 0 || byte == b'/' || byte == b'\\' || byte.is_ascii_control())
    {
        return Err(failure("filesystem effect entry name is unsafe"));
    }
    CString::new(name).map_err(|_| failure("filesystem effect entry name has NUL"))
}

pub(super) fn allocation_unit(file: &File) -> Result<u64, WireError> {
    let mut value = std::mem::MaybeUninit::<libc::statvfs>::uninit();
    if unsafe { libc::fstatvfs(file.as_raw_fd(), value.as_mut_ptr()) } != 0 {
        return Err(failure(format!(
            "fstatvfs failed: {}",
            std::io::Error::last_os_error()
        )));
    }
    let value = unsafe { value.assume_init() };
    Ok(value.f_frsize)
}

pub(super) fn file_metadata_value(file: &File) -> Result<Value, WireError> {
    let metadata = file
        .metadata()
        .map_err(|source| failure(format!("recovery file fstat failed: {source}")))?;
    let allocation_unit = allocation_unit(file)?;
    let allocated_bytes = metadata
        .blocks()
        .checked_mul(512)
        .ok_or_else(|| failure("recovery file allocated byte count overflow"))?;
    let sparse_or_allocation_drift = if metadata.len() == 0 {
        metadata.blocks() != 0
    } else {
        metadata.len() > allocated_bytes
            || allocated_bytes
                >= metadata
                    .len()
                    .checked_add(allocation_unit)
                    .ok_or_else(|| failure("recovery allocation bound overflow"))?
    };
    if metadata.mode() & 0o170000 != 0o100000
        || metadata.mode() & 0o7777 != 0o640
        || metadata.nlink() != 1
        || allocation_unit == 0
        || allocation_unit % 512 != 0
        || sparse_or_allocation_drift
    {
        return Err(failure("recovery file type/mode/link/allocation drift"));
    }
    Ok(json!({
        "schemaVersion": "chaos.aimock-recovery-nested/v1",
        "tag": "FileMetadata",
        "device": metadata.dev().to_string(),
        "inode": metadata.ino().to_string(),
        "size": metadata.len().to_string(),
        "mtimeNs": (metadata.mtime() as i128 * 1_000_000_000_i128 + metadata.mtime_nsec() as i128).to_string(),
        "ctimeNs": (metadata.ctime() as i128 * 1_000_000_000_i128 + metadata.ctime_nsec() as i128).to_string(),
        "nlink": metadata.nlink().to_string(),
        "blocks": metadata.blocks().to_string(),
        "mode": metadata.mode().to_string(),
        "allocationUnit": allocation_unit.to_string(),
    }))
}

pub(super) fn directory_identity_value(
    capability: &DirectoryCapability,
) -> Result<Value, WireError> {
    let metadata = capability
        .descriptor
        .metadata()
        .map_err(|source| failure(format!("recovery directory fstat failed: {source}")))?;
    Ok(json!({
        "schemaVersion": "chaos.aimock-recovery-nested/v1",
        "tag": "ObservedDirectoryIdentity",
        "directoryRole": capability.role,
        "device": metadata.dev().to_string(),
        "inode": metadata.ino().to_string(),
        "size": metadata.len().to_string(),
        "mtimeNs": (metadata.mtime() as i128 * 1_000_000_000_i128 + metadata.mtime_nsec() as i128).to_string(),
        "ctimeNs": (metadata.ctime() as i128 * 1_000_000_000_i128 + metadata.ctime_nsec() as i128).to_string(),
        "nlink": metadata.nlink().to_string(),
        "blocks": metadata.blocks().to_string(),
        "mode": metadata.mode().to_string(),
        "allocationUnit": allocation_unit(&capability.descriptor)?.to_string(),
    }))
}

pub(super) fn open_entry(
    capability: &DirectoryCapability,
    name: &str,
) -> Result<Option<File>, WireError> {
    let name = validate_entry_name(name)?;
    let descriptor = unsafe {
        libc::openat(
            capability.descriptor.as_raw_fd(),
            name.as_ptr(),
            libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        )
    };
    if descriptor >= 0 {
        return Ok(Some(unsafe { File::from_raw_fd(descriptor) }));
    }
    let source = std::io::Error::last_os_error();
    if source.raw_os_error() == Some(libc::ENOENT) {
        Ok(None)
    } else {
        Err(failure(format!("recovery entry open failed: {source}")))
    }
}

pub(super) fn observed_entry(
    capability: &DirectoryCapability,
    name: &str,
    file_role: &str,
) -> Result<Value, WireError> {
    let directory_identity = directory_identity_value(capability)?;
    let file_identity = match open_entry(capability, name)? {
        Some(mut file) => {
            let before = file_metadata_value(&file)?;
            file.seek(SeekFrom::Start(0))
                .map_err(|source| failure(format!("recovery file seek failed: {source}")))?;
            let mut bytes = Vec::new();
            file.read_to_end(&mut bytes)
                .map_err(|source| failure(format!("recovery file read failed: {source}")))?;
            let after = file_metadata_value(&file)?;
            if before != after || text(&after, "size")? != bytes.len().to_string() {
                return Err(failure(
                    "recovery file changed during same-descriptor reread",
                ));
            }
            json!({
                "schemaVersion": "chaos.aimock-recovery-nested/v1",
                "tag": "ObservedFileIdentity",
                "fileRole": file_role,
                "metadata": after,
                "contentIdentity": {
                    "schemaVersion": "chaos.aimock-recovery-nested/v1",
                    "tag": "ContentIdentity",
                    "contentSha256": digest(&bytes),
                    "byteLength": bytes.len().to_string(),
                },
            })
        }
        None => Value::Null,
    };
    Ok(json!({
        "schemaVersion": "chaos.aimock-recovery-nested/v1",
        "tag": "DirectoryEntryIdentity",
        "directoryIdentity": directory_identity,
        "entryName": name,
        "fileIdentity": file_identity,
    }))
}

pub(super) fn filesystem_entry_sort_key(entry: &Value) -> Vec<u8> {
    let directory_role = entry
        .pointer("/directoryIdentity/directoryRole")
        .and_then(Value::as_str)
        .unwrap_or_default();
    let entry_name = entry
        .get("entryName")
        .and_then(Value::as_str)
        .unwrap_or_default();
    [directory_role.as_bytes(), &[0], entry_name.as_bytes()].concat()
}

pub(super) fn entry_parts(entry: &Value) -> Result<(&str, &str, &str), WireError> {
    let role = text(field(entry, "directoryIdentity")?, "directoryRole")?;
    let name = text(entry, "entryName")?;
    let file_role = entry
        .pointer("/fileIdentity/fileRole")
        .and_then(Value::as_str)
        .ok_or_else(|| failure("source entry lacks an observed file role"))?;
    Ok((role, name, file_role))
}

pub(super) fn destination_parts(
    destination: &Value,
) -> Result<(&Value, &str, &str, &str), WireError> {
    let entry = field(destination, "entry")?;
    let directory_role = text(destination, "directoryRole")?;
    if text(field(entry, "directoryIdentity")?, "directoryRole")? != directory_role {
        return Err(failure("content destination directory role drift"));
    }
    Ok((
        entry,
        directory_role,
        text(entry, "entryName")?,
        text(destination, "intendedFileRole")?,
    ))
}

pub(super) fn validate_role_entry_name(
    file_role: &str,
    entry_name: &str,
    content_sha256: &str,
    repair_id: &str,
) -> Result<(), WireError> {
    let valid = match file_role {
        "CommandBundleTemporary" => entry_name
            .strip_prefix(".cortexkit-tmp-")
            .is_some_and(is_lower_hex_64),
        "ImmutableCommandBundleT0" => entry_name
            .strip_suffix(".json")
            .is_some_and(|digest| digest == content_sha256 && is_lower_hex_64(digest)),
        "ImmutableIngressBody" => entry_name
            .strip_suffix(".bin")
            .and_then(|name| name.rsplit_once('-'))
            .is_some_and(|(ordinal, digest)| {
                canonical_decimal(ordinal, "ingress ordinal").is_ok()
                    && ordinal != "0"
                    && digest == content_sha256
                    && is_lower_hex_64(digest)
            }),
        "QuarantineArtifact" => entry_name
            .strip_suffix(".quarantine")
            .and_then(|name| {
                let (prefix, content) = name.rsplit_once('-')?;
                let (source, repair) = prefix.rsplit_once('-')?;
                Some((source, repair, content))
            })
            .is_some_and(|(source, repair, content)| {
                is_lower_hex_64(source)
                    && repair == repair_id
                    && is_lower_hex_64(repair)
                    && content == content_sha256
                    && is_lower_hex_64(content)
            }),
        _ => false,
    };
    if !valid {
        return Err(failure("filesystem entry name/role/content grammar drift"));
    }
    Ok(())
}

pub(super) fn clear_errno() {
    #[cfg(target_os = "linux")]
    unsafe {
        *libc::__errno_location() = 0;
    }
    #[cfg(not(target_os = "linux"))]
    unsafe {
        *libc::__error() = 0;
    }
}

pub(super) fn observe_directory_snapshot(
    directory: &DirectoryCapability,
    mut content_scan_budget: Option<&mut PreRecoveryInventoryContentScanBudgetForParity>,
) -> Result<DirectorySnapshot, WireError> {
    let duplicate =
        unsafe { libc::fcntl(directory.descriptor.as_raw_fd(), libc::F_DUPFD_CLOEXEC, 0) };
    if duplicate < 0 {
        return Err(failure(format!(
            "directory enumeration descriptor clone failed: {}",
            std::io::Error::last_os_error()
        )));
    }
    let stream = unsafe { libc::fdopendir(duplicate) };
    if stream.is_null() {
        unsafe {
            libc::close(duplicate);
        }
        return Err(failure(format!(
            "directory enumeration open failed: {}",
            std::io::Error::last_os_error()
        )));
    }
    unsafe {
        libc::rewinddir(stream);
    }
    let mut names = Vec::new();
    loop {
        clear_errno();
        let entry = unsafe { libc::readdir(stream) };
        if entry.is_null() {
            let source = std::io::Error::last_os_error();
            unsafe {
                libc::closedir(stream);
            }
            if source.raw_os_error().unwrap_or(0) != 0 {
                return Err(failure(format!("directory enumeration failed: {source}")));
            }
            break;
        }
        let name = unsafe { std::ffi::CStr::from_ptr((*entry).d_name.as_ptr()) }
            .to_str()
            .map_err(|_| failure("directory entry name is not UTF-8"))?;
        if name != "." && name != ".." {
            names.push(name.to_owned());
        }
    }
    names.sort_by(|left, right| left.as_bytes().cmp(right.as_bytes()));
    if names.windows(2).any(|pair| pair[0] == pair[1]) {
        return Err(failure("directory enumeration repeated an entry"));
    }
    let mut entries = Vec::with_capacity(names.len());
    for name in names {
        let file = open_entry(directory, &name)?
            .ok_or_else(|| failure("directory entry disappeared during enumeration"))?;
        let metadata = file_metadata_value(&file)?;
        let role = match directory.role {
            "CommandBundleDirectory" if name.starts_with(".cortexkit-tmp-") => {
                "CommandBundleTemporary"
            }
            "CommandBundleDirectory" => "ImmutableCommandBundleT0",
            "IngressBodyDirectory" => "ImmutableIngressBody",
            "QuarantineDirectory" => "QuarantineArtifact",
            _ => return Err(failure("enumerated directory role is not content-bearing")),
        };
        let file_size = usize::try_from(canonical_decimal(text(&metadata, "size")?, "entry size")?)
            .map_err(|_| failure("inventory entry size exceeds usize"))?;
        let (category, per_file_cap) = match directory.role {
            "CommandBundleDirectory" => (
                Some(PreRecoveryInventoryCategoryForParity::ImmutableBundles),
                MAX_COMMAND_BUNDLE_BYTES,
            ),
            "IngressBodyDirectory" => (
                Some(PreRecoveryInventoryCategoryForParity::IngressBodies),
                MAX_PROVIDER_BODY_BYTES,
            ),
            "QuarantineDirectory" => (None, MAX_COMMAND_BUNDLE_BYTES),
            _ => return Err(failure("enumerated directory role is not content-bearing")),
        };
        if file_size > per_file_cap {
            return Err(failure(format!(
                "PreRecoveryInventoryPerFileCapExceeded: {} entry has {file_size} bytes; maximum is {per_file_cap}",
                directory.role
            )));
        }
        if let (Some(budget), Some(category)) = (content_scan_budget.as_deref_mut(), category) {
            budget
                .admit_file_before_read(category, file_size)
                .map_err(|source| {
                    failure(format!(
                        "PreRecoveryInventoryContentScanCapExceeded: {source}"
                    ))
                })?;
        }
        let mut file = file;
        file.seek(SeekFrom::Start(0))
            .map_err(|source| failure(format!("directory entry seek failed: {source}")))?;
        let mut bytes = Vec::new();
        Read::by_ref(&mut file)
            .take((per_file_cap as u64) + 1)
            .read_to_end(&mut bytes)
            .map_err(|source| failure(format!("directory entry read failed: {source}")))?;
        if bytes.len() > per_file_cap {
            return Err(failure(format!(
                "PreRecoveryInventoryPerFileCapExceeded: {} entry grew while being read",
                directory.role
            )));
        }
        if file_metadata_value(&file)? != metadata
            || canonical_decimal(text(&metadata, "size")?, "entry size")? != bytes.len() as u64
        {
            return Err(failure("directory entry changed during inventory reread"));
        }
        entries.push(json!({
            "schemaVersion": "chaos.aimock-recovery-nested/v1",
            "tag": "DirectoryEntryIdentity",
            "directoryIdentity": directory_identity_value(directory)?,
            "entryName": name,
            "fileIdentity": {
                "schemaVersion": "chaos.aimock-recovery-nested/v1",
                "tag": "ObservedFileIdentity",
                "fileRole": role,
                "metadata": metadata,
                "contentIdentity": {
                    "schemaVersion": "chaos.aimock-recovery-nested/v1",
                    "tag": "ContentIdentity",
                    "contentSha256": digest(&bytes),
                    "byteLength": bytes.len().to_string(),
                },
            },
        }));
    }
    Ok(DirectorySnapshot {
        identity: directory_identity_value(directory)?,
        entries,
    })
}

pub(super) fn snapshot_entry(snapshot: &DirectorySnapshot, name: &str) -> Value {
    snapshot
        .entries
        .iter()
        .find(|entry| entry.get("entryName").and_then(Value::as_str) == Some(name))
        .cloned()
        .unwrap_or_else(|| {
            json!({
                "schemaVersion": "chaos.aimock-recovery-nested/v1",
                "tag": "DirectoryEntryIdentity",
                "directoryIdentity": snapshot.identity.clone(),
                "entryName": name,
                "fileIdentity": null,
            })
        })
}

pub(super) fn native_fsync_evidence(
    operation_id: &str,
    evidence_type: &str,
) -> Result<Value, WireError> {
    let bytes = canonical(&json!({
        "errno": 0,
        "nativeOperationId": operation_id,
        "return": 0,
        "syscall": "fsync",
    }));
    if bytes.len() > 64 * 1024 {
        return Err(failure("native fsync evidence exceeds its fixed cap"));
    }
    Ok(json!({
        "schemaVersion": "chaos.aimock-recovery-nested/v1",
        "tag": "NativeFsyncEvidence",
        "producer": "AuthoritySidecarNative",
        "evidenceType": evidence_type,
        "nativeOperationId": operation_id,
        "syscallReturn": 0,
        "errno": 0,
        "bytesBase64": BASE64.encode(&bytes),
        "byteLength": bytes.len().to_string(),
        "sha256": digest(&bytes),
    }))
}

pub(super) fn execute_required_fsyncs(
    plan: &[Value],
    directories: &FixedDirectoryCapabilities,
    operation_id: &str,
    process_activation_digest: &str,
    mutation: &str,
    pre_snapshots: &BTreeMap<String, DirectorySnapshot>,
) -> Result<Vec<Value>, WireError> {
    let mut receipts = Vec::with_capacity(plan.len());
    for (index, requirement) in plan.iter().enumerate() {
        if canonical_decimal(text(requirement, "operationSequence")?, "operationSequence")?
            != (index + 1) as u64
        {
            return Err(failure("required fsync plan sequence is not gapless"));
        }
        let directory_role = text(requirement, "directoryRole")?;
        let entry_name = text(requirement, "entryName")?;
        let directory = directory_for_role(directories, directory_role)?;
        let receipt = match text(requirement, "receiptTag")? {
            "FileFsyncReceipt" => {
                let file_role = field(requirement, "fileRole")?
                    .as_str()
                    .ok_or_else(|| failure("file fsync requirement lacks fileRole"))?;
                let mut file = open_entry(directory, entry_name)?
                    .ok_or_else(|| failure("required fsync file is absent after effect"))?;
                let pre_metadata = file_metadata_value(&file)?;
                file.seek(SeekFrom::Start(0))
                    .map_err(|source| failure(format!("recovery file seek failed: {source}")))?;
                let mut bytes = Vec::new();
                file.read_to_end(&mut bytes)
                    .map_err(|source| failure(format!("recovery file read failed: {source}")))?;
                file.sync_all()
                    .map_err(|source| failure(format!("recovery file fsync failed: {source}")))?;
                file.seek(SeekFrom::Start(0)).map_err(|source| {
                    failure(format!("recovery file reread seek failed: {source}"))
                })?;
                let mut reread = Vec::new();
                file.read_to_end(&mut reread)
                    .map_err(|source| failure(format!("recovery file reread failed: {source}")))?;
                let post_metadata = file_metadata_value(&file)?;
                if pre_metadata != post_metadata || bytes != reread {
                    return Err(failure("recovery file changed across its fsync/reread cut"));
                }
                json!({
                    "schemaVersion": "chaos.aimock-recovery-nested/v1",
                    "tag": "FileFsyncReceipt",
                    "nativeOperationId": operation_id,
                    "operationSequence": (index + 1).to_string(),
                    "processActivationDigest": process_activation_digest,
                    "directoryRole": directory_role,
                    "entryName": entry_name,
                    "fileRole": file_role,
                    "preMetadata": pre_metadata,
                    "postMetadata": post_metadata,
                    "contentIdentity": {
                        "schemaVersion": "chaos.aimock-recovery-nested/v1",
                        "tag": "ContentIdentity",
                        "contentSha256": digest(&reread),
                        "byteLength": reread.len().to_string(),
                    },
                    "sameDescriptorRereadSha256": digest(&reread),
                    "nativeEvidence": native_fsync_evidence(operation_id, "FileFsyncSyscall")?,
                    "syscall": "fsync",
                    "success": true,
                })
            }
            "DirectoryFsyncReceipt" => {
                let pre = pre_snapshots
                    .get(directory_role)
                    .ok_or_else(|| failure("directory fsync has no pre-mutation snapshot"))?;
                directory.descriptor.sync_all().map_err(|source| {
                    failure(format!("recovery directory fsync failed: {source}"))
                })?;
                let post = observe_directory_snapshot(directory, None)?;
                json!({
                    "schemaVersion": "chaos.aimock-recovery-nested/v1",
                    "tag": "DirectoryFsyncReceipt",
                    "nativeOperationId": operation_id,
                    "operationSequence": (index + 1).to_string(),
                    "processActivationDigest": process_activation_digest,
                    "directoryRole": directory_role,
                    "preDirectoryIdentity": pre.identity.clone(),
                    "postDirectoryIdentity": post.identity.clone(),
                    "mutation": mutation,
                    "entryName": entry_name,
                    "preEntry": snapshot_entry(pre, entry_name),
                    "postEntry": snapshot_entry(&post, entry_name),
                    "preEntryVectorDigest": digest(&canonical(&Value::Array(pre.entries.clone()))),
                    "postEntryVectorDigest": digest(&canonical(&Value::Array(post.entries))),
                    "nativeEvidence": native_fsync_evidence(operation_id, "DirectoryFsyncSyscall")?,
                    "syscall": "fsync",
                    "success": true,
                })
            }
            _ => return Err(failure("unknown required fsync receipt tag")),
        };
        receipts.push(receipt);
    }
    Ok(receipts)
}

pub(super) fn validate_fsync_plan(
    plan: &[Value],
    mutation: &str,
    source_role: &str,
    source_name: &str,
    destination_role: &str,
    destination_name: &str,
    destination_file_role: &str,
) -> Result<(), WireError> {
    let expected = match mutation {
        "PublishNoReplace" if source_role == destination_role => vec![
            (
                "FileFsyncReceipt",
                destination_role,
                destination_name,
                Some(destination_file_role),
            ),
            (
                "DirectoryFsyncReceipt",
                destination_role,
                destination_name,
                None,
            ),
        ],
        "QuarantineNoReplace" if source_role != destination_role => vec![
            (
                "FileFsyncReceipt",
                destination_role,
                destination_name,
                Some(destination_file_role),
            ),
            ("DirectoryFsyncReceipt", source_role, source_name, None),
            (
                "DirectoryFsyncReceipt",
                destination_role,
                destination_name,
                None,
            ),
        ],
        "RemoveTemporaryAfterDestinationProof" if source_role == destination_role => {
            vec![("DirectoryFsyncReceipt", source_role, source_name, None)]
        }
        _ => return Err(failure("filesystem mutation directory topology is illegal")),
    };
    if plan.len() != expected.len() {
        return Err(failure("filesystem mutation fsync plan cardinality drift"));
    }
    for (index, (requirement, expected)) in plan.iter().zip(expected).enumerate() {
        if canonical_decimal(text(requirement, "operationSequence")?, "operationSequence")?
            != (index + 1) as u64
            || text(requirement, "receiptTag")? != expected.0
            || text(requirement, "directoryRole")? != expected.1
            || text(requirement, "entryName")? != expected.2
            || field(requirement, "fileRole")?.as_str() != expected.3
        {
            return Err(failure("filesystem mutation fsync plan cut/order drift"));
        }
    }
    Ok(())
}

pub(super) fn no_replace_link(
    source_directory: &DirectoryCapability,
    source_name: &str,
    destination_directory: &DirectoryCapability,
    destination_name: &str,
) -> Result<(), WireError> {
    let source = validate_entry_name(source_name)?;
    let destination = validate_entry_name(destination_name)?;
    if open_entry(destination_directory, destination_name)?.is_some() {
        return Err(failure("recovery no-replace destination already exists"));
    }
    if unsafe {
        libc::linkat(
            source_directory.descriptor.as_raw_fd(),
            source.as_ptr(),
            destination_directory.descriptor.as_raw_fd(),
            destination.as_ptr(),
            0,
        )
    } != 0
    {
        return Err(failure(format!(
            "recovery no-replace link failed: {}",
            std::io::Error::last_os_error()
        )));
    }
    Ok(())
}

pub(super) fn unlink_entry(directory: &DirectoryCapability, name: &str) -> Result<(), WireError> {
    let name = validate_entry_name(name)?;
    if unsafe { libc::unlinkat(directory.descriptor.as_raw_fd(), name.as_ptr(), 0) } != 0 {
        return Err(failure(format!(
            "recovery unlink failed: {}",
            std::io::Error::last_os_error()
        )));
    }
    Ok(())
}

pub(super) fn execute_filesystem_effect(
    operation: &Value,
    directories: &FixedDirectoryCapabilities,
    process_activation_digest: &str,
    repair_id: &str,
) -> Result<PerformedFilesystemEffect, WireError> {
    directories.assert_live()?;
    let target = field(operation, "targetIdentity")?;
    let disposition = text(field(operation, "intendedLegalDisposition")?, "tag")?;
    let (source_entry, destination, mutation) = match disposition {
        "PublishExactTemporaryContent" => (
            field(field(target, "validation")?, "temporaryEntry")?,
            field(target, "publicationDestination")?,
            "PublishNoReplace",
        ),
        "RemoveTemporaryAfterExactDestinationProof" => (
            field(field(target, "validation")?, "temporaryEntry")?,
            field(target, "publicationDestination")?,
            "RemoveTemporaryAfterDestinationProof",
        ),
        "QuarantineBoundedInvalidTemporary" => (
            field(field(target, "validation")?, "temporaryEntry")?,
            field(target, "quarantineDestination")?,
            "QuarantineNoReplace",
        ),
        "ContradictoryIngressBodyQuarantined" => (
            field(field(target, "contentDestination")?, "entry")?,
            field(target, "quarantineDestination")?,
            "QuarantineNoReplace",
        ),
        "ContradictoryIngressReferenceQuarantined" => (
            field(target, "bodyEntry")?,
            field(target, "quarantineDestination")?,
            "QuarantineNoReplace",
        ),
        _ => {
            return Err(failure(
                "filesystem disposition is outside the exact mutation roster",
            ));
        }
    };
    let (source_role, source_name, source_file_role) = entry_parts(source_entry)?;
    let (destination_entry, destination_role, destination_name, destination_file_role) =
        destination_parts(destination)?;
    let source_content = source_entry
        .pointer("/fileIdentity/contentIdentity")
        .ok_or_else(|| failure("filesystem source has no observed content identity"))?;
    let destination_content = field(destination, "contentIdentity")?;
    if source_content != destination_content {
        return Err(failure(
            "filesystem destination content differs from the observed source",
        ));
    }
    let content_sha256 = text(source_content, "contentSha256")?;
    validate_role_entry_name(source_file_role, source_name, content_sha256, repair_id)?;
    validate_role_entry_name(
        destination_file_role,
        destination_name,
        content_sha256,
        repair_id,
    )?;
    let required_fsync_plan = field(operation, "requiredFsyncPlan")?
        .as_array()
        .ok_or_else(|| failure("filesystem effect requiredFsyncPlan must be an array"))?
        .clone();
    validate_fsync_plan(
        &required_fsync_plan,
        mutation,
        source_role,
        source_name,
        destination_role,
        destination_name,
        destination_file_role,
    )?;
    let source_directory = directory_for_role(directories, source_role)?;
    let destination_directory = directory_for_role(directories, destination_role)?;
    let mut pre_snapshots = BTreeMap::new();
    pre_snapshots.insert(
        source_role.to_owned(),
        observe_directory_snapshot(source_directory, None)?,
    );
    if source_role != destination_role {
        pre_snapshots.insert(
            destination_role.to_owned(),
            observe_directory_snapshot(destination_directory, None)?,
        );
    }
    let observed_source = observed_entry(source_directory, source_name, source_file_role)?;
    let observed_destination = observed_entry(
        destination_directory,
        destination_name,
        destination_file_role,
    )?;
    if &observed_source != source_entry || &observed_destination != destination_entry {
        return Err(failure(
            "filesystem target identity differs from live dirfd observation",
        ));
    }
    if let Some(source_directory_identity) = target.get("sourceDirectory")
        && source_directory_identity != field(source_entry, "directoryIdentity")?
    {
        return Err(failure("orphan source directory identity drift"));
    }
    if disposition == "RemoveTemporaryAfterExactDestinationProof" {
        let destination_observed_content = destination_entry
            .pointer("/fileIdentity/contentIdentity")
            .ok_or_else(|| failure("temporary removal lacks exact durable destination"))?;
        if destination_observed_content != source_content {
            return Err(failure(
                "temporary removal destination does not prove the exact source content",
            ));
        }
    } else if !destination_entry["fileIdentity"].is_null() {
        return Err(failure("no-replace destination is not absent"));
    }
    let mut pre_entries = vec![observed_source, observed_destination];
    pre_entries.sort_by_key(filesystem_entry_sort_key);
    match disposition {
        "RemoveTemporaryAfterExactDestinationProof" => {
            unlink_entry(source_directory, source_name)?;
        }
        _ => {
            no_replace_link(
                source_directory,
                source_name,
                destination_directory,
                destination_name,
            )?;
            unlink_entry(source_directory, source_name)?;
        }
    }
    let mut operation_bytes = Zeroizing::new([0_u8; 32]);
    getrandom::fill(operation_bytes.as_mut()).map_err(|source| {
        failure(format!(
            "filesystem operation ID generation failed: {source}"
        ))
    })?;
    let operation_id = hex::encode(*operation_bytes);
    let required_fsync_receipts = execute_required_fsyncs(
        &required_fsync_plan,
        directories,
        &operation_id,
        process_activation_digest,
        mutation,
        &pre_snapshots,
    )?;
    let mut post_entries = vec![
        observed_entry(source_directory, source_name, source_file_role)?,
        observed_entry(
            destination_directory,
            destination_name,
            destination_file_role,
        )?,
    ];
    post_entries.sort_by_key(filesystem_entry_sort_key);
    Ok(PerformedFilesystemEffect {
        operation_id,
        process_activation_digest: process_activation_digest.to_owned(),
        mutation: mutation.to_owned(),
        pre_entries,
        post_entries,
        required_fsync_plan,
        required_fsync_receipts,
    })
}
