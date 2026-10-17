use super::super::*;

impl BunSessionSnapshot {
    pub(crate) fn readiness_receipt(&self) -> &Value {
        &self.readiness_receipt
    }

    pub(crate) fn digests(&self) -> [&str; 5] {
        [
            &self.receiver_enrollment_digest,
            &self.process_activation_digest,
            &self.freshness_head_digest,
            &self.admission_head_digest,
            &self.volume_enrollment_head_digest,
        ]
    }
}

#[cfg(target_os = "linux")]
impl Drop for BunConnectionLease {
    fn drop(&mut self) {
        if let Some(authority) = self.authority.upgrade() {
            let mut streams = authority
                .bun_connections
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if let Some(index) = streams.iter().position(|(id, _)| *id == self.id) {
                let (_, stream) = streams.swap_remove(index);
                let _ = stream.shutdown(std::net::Shutdown::Both);
            }
        }
    }
}

impl SharedBunAuthority {
    pub(in crate::aimock_v3_authority) fn new(
        adapter: AuthorityLifecycleAdapter,
    ) -> std::sync::Arc<Self> {
        let lifecycle_phase = adapter.lifecycle.phase.clone();
        std::sync::Arc::new(Self {
            lifecycle_phase,
            #[cfg(target_os = "linux")]
            runner_shutdown: std::sync::Mutex::new(None),
            adapter: std::sync::Mutex::new(Some(adapter)),
            poisoned: std::sync::atomic::AtomicBool::new(false),
            #[cfg(target_os = "linux")]
            bun_connections: std::sync::Mutex::new(Vec::new()),
            #[cfg(target_os = "linux")]
            next_connection_id: std::sync::atomic::AtomicU64::new(0),
        })
    }

    pub(in crate::aimock_v3_authority) fn lock(
        &self,
    ) -> Result<std::sync::MutexGuard<'_, Option<AuthorityLifecycleAdapter>>, BunAuthorityError>
    {
        use std::sync::atomic::Ordering;
        if self.poisoned.load(Ordering::Acquire) {
            return Err(BunAuthorityError::AuthorityUnavailable);
        }
        let adapter = self.adapter.lock().map_err(|_| {
            self.poison();
            BunAuthorityError::AuthorityUnavailable
        })?;
        if self.poisoned.load(Ordering::Acquire) {
            return Err(BunAuthorityError::AuthorityUnavailable);
        }
        Ok(adapter)
    }

    pub(in crate::aimock_v3_authority) fn poison(&self) {
        self.poisoned
            .store(true, std::sync::atomic::Ordering::Release);
        // Transport failure makes serving unavailable, not a journaled Revocation.
        self.lifecycle_phase.mark_serving_failed();
        #[cfg(target_os = "linux")]
        {
            // Wake the driver's idle receive so the sidecar exits through its normal error path.
            if let Some(stream) = self
                .runner_shutdown
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .take()
            {
                let _ = stream.shutdown(std::net::Shutdown::Both);
            }
            let mut streams = self
                .bun_connections
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            for (_, stream) in streams.drain(..) {
                let _ = stream.shutdown(std::net::Shutdown::Both);
            }
        }
    }

    #[cfg(target_os = "linux")]
    pub(crate) fn register_bun_connection(
        self: &std::sync::Arc<Self>,
        stream: std::os::unix::net::UnixStream,
    ) -> Result<BunConnectionLease, BunAuthorityError> {
        use std::sync::atomic::Ordering;
        let id = self
            .next_connection_id
            .fetch_update(Ordering::AcqRel, Ordering::Acquire, |id| id.checked_add(1))
            .map_err(|_| BunAuthorityError::AuthorityUnavailable)?;
        let mut streams = match self.bun_connections.lock() {
            Ok(streams) => streams,
            Err(poisoned) => {
                drop(poisoned.into_inner());
                self.poison();
                return Err(BunAuthorityError::AuthorityUnavailable);
            }
        };
        if self.poisoned.load(Ordering::Acquire) {
            let _ = stream.shutdown(std::net::Shutdown::Both);
            return Err(BunAuthorityError::AuthorityUnavailable);
        }
        streams.push((id, stream));
        Ok(BunConnectionLease {
            authority: std::sync::Arc::downgrade(self),
            id,
        })
    }

    /// Session setup gets its five digests from adapter-verified state, not a caller-supplied prefix.
    pub(crate) fn session_snapshot(&self) -> Result<BunSessionSnapshot, BunAuthorityError> {
        let binding = self.lock()?;
        let adapter = binding
            .as_ref()
            .ok_or(BunAuthorityError::AuthorityUnavailable)?;
        adapter
            .assert_runtime_capabilities()
            .map_err(|_| BunAuthorityError::AuthorityUnavailable)?;
        if adapter.lifecycle.phase.get() != LifecyclePhase::AuthorityReady {
            return Err(BunAuthorityError::AuthorityUnavailable);
        }
        adapter
            .lifecycle
            .freshness
            .as_ref()
            .ok_or(BunAuthorityError::AuthorityUnavailable)?
            .2
            .assert_live(adapter.clock.as_ref())
            .map_err(|_| BunAuthorityError::FreshnessExpired)?;
        Self::snapshot_from_adapter(adapter)
    }

    pub(in crate::aimock_v3_authority) fn snapshot_from_adapter(
        adapter: &AuthorityLifecycleAdapter,
    ) -> Result<BunSessionSnapshot, BunAuthorityError> {
        let enrollment = adapter
            .lifecycle
            .enrollment
            .as_ref()
            .ok_or(BunAuthorityError::AuthorityUnavailable)?;
        let activation = adapter
            .lifecycle
            .activation
            .as_ref()
            .ok_or(BunAuthorityError::AuthorityUnavailable)?;
        let freshness = adapter
            .lifecycle
            .freshness
            .as_ref()
            .ok_or(BunAuthorityError::AuthorityUnavailable)?;
        Ok(BunSessionSnapshot {
            receiver_enrollment_digest: digest(&enrollment.0),
            process_activation_digest: digest(&activation.0),
            freshness_head_digest: digest(&freshness.0),
            admission_head_digest: adapter.roots.admission_head_digest().to_owned(),
            volume_enrollment_head_digest: adapter.roots.volume_enrollment_head_digest().to_owned(),
            readiness_receipt: adapter
                .lifecycle
                .readiness
                .as_ref()
                .ok_or(BunAuthorityError::AuthorityUnavailable)?
                .1
                .to_embedded_value(),
        })
    }

    /// The closure runs while the adapter holds its receiver lock. A newly admitted
    /// freshness head may supersede readiness, so check its current expiry (docs/chaos-suite-design.md L771).
    pub(crate) fn with_current_operation<T>(
        &self,
        operation: impl FnOnce(&BunSessionSnapshot, &mut BunOperationCapability<'_>) -> T,
    ) -> Result<T, BunAuthorityError> {
        let mut binding = self.lock()?;
        let adapter = binding
            .as_mut()
            .ok_or(BunAuthorityError::AuthorityUnavailable)?;
        adapter
            .assert_runtime_capabilities()
            .map_err(|_| BunAuthorityError::AuthorityUnavailable)?;
        if adapter.lifecycle.phase.get() != LifecyclePhase::AuthorityReady
            || adapter.lifecycle.revoked
        {
            return Err(BunAuthorityError::AuthorityUnavailable);
        }
        if adapter.lifecycle.activation.is_none() {
            return Err(BunAuthorityError::AuthorityUnavailable);
        }
        let freshness = adapter
            .lifecycle
            .freshness
            .as_ref()
            .ok_or(BunAuthorityError::AuthorityUnavailable)?;
        let freshness_payload = signed_lifecycle_payload(&freshness.0, V3Schema::FreshnessHead)
            .map_err(|_| BunAuthorityError::AuthorityUnavailable)?;
        if freshness_payload["admissionHeadDigest"] != adapter.roots.admission_head_digest() {
            return Err(BunAuthorityError::AdmissionMismatch);
        }
        freshness
            .2
            .assert_live(adapter.clock.as_ref())
            .map_err(|_| BunAuthorityError::FreshnessExpired)?;
        let snapshot = Self::snapshot_from_adapter(adapter)?;
        Ok(operation(
            &snapshot,
            &mut BunOperationCapability { adapter },
        ))
    }
}

impl BunOperationCapability<'_> {
    pub(crate) fn unmatched_ingress(
        &mut self,
        request: &Value,
        body: &[u8],
    ) -> Result<Value, BunAuthorityError> {
        self.write_unmatched_ingress(request, body)
            .map_err(|_| BunAuthorityError::AuthorityUnavailable)
    }

    pub(in crate::aimock_v3_authority) fn write_unmatched_ingress(
        &mut self,
        request: &Value,
        body: &[u8],
    ) -> Result<Value, WireError> {
        if body.len() > 4 * 1024 * 1024 {
            return Err(failure("ingress body exceeds the 4 MiB pre-write cap"));
        }
        let adapter = &mut self.adapter;
        adapter.assert_runtime_capabilities()?;
        let audit = adapter.journals.replay(AUDIT_JOURNAL_ID)?;
        let ordinal = audit
            .frames
            .iter()
            .filter_map(|frame| {
                frame
                    .value
                    .get("ingressOrdinal")
                    .and_then(Value::as_str)
                    .and_then(|value| value.parse::<u64>().ok())
            })
            .max()
            .unwrap_or(0)
            .checked_add(1)
            .ok_or_else(|| failure("ingress ordinal overflow"))?;
        let prior_receipt = audit.latest_receipt().cloned();
        let (device, inode) = adapter
            .journals
            .journal(AUDIT_JOURNAL_ID)?
            .descriptor_identity();
        let prior_head = json!({
            "schemaVersion": "chaos.aimock-journal-head-binding/v1", "tag": "JournalHeadBinding",
            "journalId": AUDIT_JOURNAL_ID,
            "fileIdentity": {"device": device, "inode": inode},
            "sequence": prior_receipt.as_ref().map_or("0", StoreAppendReceipt::sequence),
            "endOffset": prior_receipt.as_ref().map_or("0", StoreAppendReceipt::end_offset),
            "headDigest": prior_receipt.as_ref().map_or(ZERO_SHA256, StoreAppendReceipt::head_digest),
        });
        let body_digest = digest(body);
        let entry_name = format!("{ordinal}-{body_digest}.bin");
        let directory = &adapter.directories.ingress_bodies;
        let pre = observe_directory_snapshot(directory, None)?;
        let name = validate_entry_name(&entry_name)?;
        let descriptor = unsafe {
            libc::openat(
                directory.descriptor.as_raw_fd(),
                name.as_ptr(),
                libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL | libc::O_NOFOLLOW | libc::O_CLOEXEC,
                0o640,
            )
        };
        if descriptor < 0 {
            return Err(failure(format!(
                "ingress body create failed: {}",
                std::io::Error::last_os_error()
            )));
        }
        let mut file = unsafe { File::from_raw_fd(descriptor) };
        // openat applies the process umask to 0o640, so under a umask of 077 this file would
        // be created as 0o600. Every later read of a stored file checks for exactly 0o640
        // (file_metadata_value) and refuses anything else as tampering, so the mode is set
        // explicitly rather than left to the umask.
        if unsafe { libc::fchmod(file.as_raw_fd(), 0o640) } != 0 {
            return Err(failure(format!(
                "ingress body mode set failed: {}",
                std::io::Error::last_os_error()
            )));
        }
        file.write_all(body)
            .map_err(|error| failure(format!("ingress body write failed: {error}")))?;
        drop(file);
        let mut native_id = [0_u8; 32];
        getrandom::fill(&mut native_id)
            .map_err(|error| failure(format!("ingress operation ID failed: {error}")))?;
        let operation_id = hex::encode(native_id);
        let plan = vec![
            json!({"operationSequence":"1", "directoryRole":"IngressBodyDirectory", "entryName":entry_name,
                "fileRole":"ImmutableIngressBody", "receiptTag":"FileFsyncReceipt"}),
            json!({"operationSequence":"2", "directoryRole":"IngressBodyDirectory", "entryName":entry_name,
                "receiptTag":"DirectoryFsyncReceipt"}),
        ];
        let snapshots = BTreeMap::from([("IngressBodyDirectory".to_owned(), pre)]);
        let process_digest = digest(
            &adapter
                .lifecycle
                .activation
                .as_ref()
                .ok_or_else(|| failure("ingress lost activation"))?
                .0,
        );
        let receipts = execute_required_fsyncs(
            &plan,
            &adapter.directories,
            &operation_id,
            &process_digest,
            "PublishNoReplace",
            &snapshots,
        )?;
        let body_entry = observed_entry(directory, &entry_name, "ImmutableIngressBody")?;
        let content_identity =
            field(field(&body_entry, "fileIdentity")?, "contentIdentity")?.clone();
        if text(&content_identity, "contentSha256")? != body_digest
            || canonical_decimal(text(&content_identity, "byteLength")?, "byteLength")?
                != body.len() as u64
        {
            return Err(failure("ingress body reread differs from request bytes"));
        }
        let body_identity = json!({
            "schemaVersion": "chaos.aimock-provider-evidence/v1", "tag":"IngressBodyIdentity",
            "ingressOrdinal":ordinal.to_string(), "bodyEntry":body_entry,
            "contentIdentity":content_identity, "sameDescriptorRereadSha256":body_digest,
        });
        let mut provider = json!({
            "schemaVersion":"chaos.aimock-provider-evidence/v1", "tag":"ProviderRequestIdentity",
            "method":request["method"], "rawTarget":request["rawTarget"],
            "normalizedHeaders":request["normalizedHeaders"], "bodyIdentity":body_identity,
        });
        let provider_digest = domain_digest(
            "cortexkit-chaos-aimock-provider-request/v1",
            &json!({"method":request["method"], "rawTarget":request["rawTarget"],
                "normalizedHeaders":request["normalizedHeaders"], "bodyIdentity":body_identity}),
        )?;
        provider["providerRequestIdentitySha256"] = Value::String(provider_digest.clone());
        let readiness = adapter
            .lifecycle
            .readiness
            .as_ref()
            .ok_or_else(|| failure("ingress lost readiness"))?;
        let scope = signed_lifecycle_payload(&readiness.0, V3Schema::AuthorityReadiness)?;
        let outcome = json!({"tag":"Unmatched", "reason":"NoArmedMatcher"});
        let audit_record = json!({
            "schemaVersion":"chaos.aimock-ingress-audit-reference/v1", "tag":"IngressAuditReference",
            "campaignId":scope["campaignId"], "scenarioId":scope["scenarioId"],
            "universe":scope["universe"], "activeMarkerDigest":scope["activeMarkerDigest"],
            "admissionHeadDigest":adapter.roots.admission_head_digest(),
            "ingressOrdinal":ordinal.to_string(), "providerRequestIdentity":provider,
            "bodyFileFsyncReceipt":receipts[0], "bodyDirectoryFsyncReceipt":receipts[1],
            "bodyContentSha256":body_digest, "bodyByteLength":body.len().to_string(),
            "priorAuditReceipt":prior_receipt.as_ref().map(StoreAppendReceipt::to_embedded_value),
            "priorAuditHead":prior_head, "episodeReferenceReceipt":null,
            "matcherOutcome":outcome,
        });
        let audit_receipt = adapter.journals.append(
            AUDIT_JOURNAL_ID,
            canonical(&audit_record).as_slice(),
            V3Schema::IngressAuditReference,
        )?;
        Ok(json!({
            "tag":"ProviderIngressResult", "ingressOrdinal":ordinal.to_string(),
            "providerRequestIdentitySha256":provider_digest, "matcherOutcome":outcome,
            "auditReceipt":audit_receipt.to_embedded_value(), "episodeReceipt":null,
        }))
    }
}

impl BunSessionAcceptor for crate::aimock_v3_transport::SecureBunListener {
    #[cfg(target_os = "linux")]
    fn accept_session(
        &self,
    ) -> Result<
        crate::aimock_v3_transport::PreSessionBunConnection,
        crate::aimock_v3_transport::TransportError,
    > {
        crate::aimock_v3_transport::SecureBunListener::accept_session(self)
    }
}

// Serves Bun connections one at a time: the listener holds a single long-lived session and never
// reconnects in-process, so a second concurrent session has no legitimate client. A connection the
// acceptor refuses (for example a wrong peer UID) is already closed, and the loop accepts the next.
#[cfg(target_os = "linux")]
pub(in crate::aimock_v3_authority) fn run_bun_accept_loop<A: BunSessionAcceptor>(
    acceptor: &A,
    shared: &std::sync::Arc<SharedBunAuthority>,
) {
    use crate::aimock_v3_transport::TransportError;
    use std::time::Duration;

    let mut backoff = Duration::from_millis(10);
    loop {
        if shared.poisoned.load(std::sync::atomic::Ordering::Acquire) {
            return;
        }
        let connection = match acceptor.accept_session() {
            Ok(connection) => connection,
            // This rejection closes only the accepted peer, not the listening socket.
            Err(TransportError::PeerCredentialPolicy) => continue,
            Err(TransportError::AcceptIo(
                libc::EMFILE | libc::ENFILE | libc::ENOBUFS | libc::ENOMEM | libc::ECONNABORTED,
            )) => {
                // Even repeatedly aborted accepts must not consume a CPU core.
                std::thread::sleep(backoff);
                backoff = (backoff * 2).min(Duration::from_secs(1));
                continue;
            }
            Err(_) => {
                shared.poison();
                return;
            }
        };
        backoff = Duration::from_millis(10);
        let _ = crate::aimock_v3_bun_session::serve_connection(connection, shared);
    }
}

#[cfg(target_os = "linux")]
pub(in crate::aimock_v3_authority) fn spawn_bun_accept_loop<A: BunSessionAcceptor>(
    acceptor: A,
    shared: std::sync::Arc<SharedBunAuthority>,
) -> std::io::Result<()> {
    std::thread::Builder::new()
        .name("bun-authority-accept".to_owned())
        .spawn(move || run_bun_accept_loop(&acceptor, &shared))
        .map(|_| ())
}

#[cfg(not(target_os = "linux"))]
pub(in crate::aimock_v3_authority) fn spawn_bun_accept_loop<A: BunSessionAcceptor>(
    _acceptor: A,
    _shared: std::sync::Arc<SharedBunAuthority>,
) -> std::io::Result<()> {
    Err(std::io::Error::new(
        std::io::ErrorKind::Unsupported,
        "the Bun authority accept loop is available only on Linux",
    ))
}

#[cfg(test)]
pub(in crate::aimock_v3_authority) fn drive_runner_lifecycle_events(
    channel: crate::aimock_v3_transport::PostBootstrapRunnerChannel,
    adapter: AuthorityLifecycleAdapter,
) -> Result<(), RunnerLifecycleAdmissionRejection> {
    drive_runner_lifecycle_events_shared(channel, SharedBunAuthority::new(adapter))
}

#[cfg(test)]
pub(in crate::aimock_v3_authority) fn drive_runner_lifecycle_events_shared(
    channel: crate::aimock_v3_transport::PostBootstrapRunnerChannel,
    shared: std::sync::Arc<SharedBunAuthority>,
) -> Result<(), RunnerLifecycleAdmissionRejection> {
    drive_runner_lifecycle_events_with_bun_acceptor(
        channel,
        shared,
        None::<
            fn() -> Result<
                crate::aimock_v3_transport::SecureBunListener,
                crate::aimock_v3_transport::TransportError,
            >,
        >,
    )
}

/// Runs the runner lifecycle stream. `bun_acceptor_factory` binds the Bun authority socket: the
/// driver calls it exactly once, right after the lifecycle reaches `AuthorityReady` and after the
/// adapter guard is released, then serves accepted connections on a dedicated thread. Nothing is
/// bound before readiness (docs/chaos-suite-design.md L773), and a rejected readiness transition
/// never binds.
pub(in crate::aimock_v3_authority) fn drive_runner_lifecycle_events_with_bun_acceptor<F, A>(
    mut channel: crate::aimock_v3_transport::PostBootstrapRunnerChannel,
    shared: std::sync::Arc<SharedBunAuthority>,
    mut bun_acceptor_factory: Option<F>,
) -> Result<(), RunnerLifecycleAdmissionRejection>
where
    F: FnOnce() -> Result<A, crate::aimock_v3_transport::TransportError>,
    A: BunSessionAcceptor,
{
    let result = (|| {
        #[cfg(target_os = "linux")]
        {
            let handle = channel.shutdown_handle().map_err(|error| {
                runner_lifecycle_rejection(
                    RunnerLifecycleAdmissionRejectionCode::TransportFailure,
                    error.to_string(),
                )
            })?;
            let mut shutdown = shared.runner_shutdown.lock().map_err(|_| {
                runner_lifecycle_rejection(
                    RunnerLifecycleAdmissionRejectionCode::TransportFailure,
                    "runner shutdown lock poisoned",
                )
            })?;
            if shared.poisoned.load(std::sync::atomic::Ordering::Acquire) {
                return Err(runner_lifecycle_rejection(
                    RunnerLifecycleAdmissionRejectionCode::TransportFailure,
                    "authority is poisoned",
                ));
            }
            *shutdown = Some(handle);
        }
        let mut expected_sequence = 1_u64;
        loop {
            let transitioned = {
                let mut adapter = shared.adapter.lock().map_err(|_| {
                    runner_lifecycle_rejection(
                        RunnerLifecycleAdmissionRejectionCode::TransportFailure,
                        "authority state lock poisoned",
                    )
                })?;
                if adapter
                    .as_ref()
                    .expect("driver owns the adapter")
                    .lifecycle
                    .phase
                    .get()
                    == LifecyclePhase::Fresh
                {
                    let start = adapter
                        .as_ref()
                        .expect("driver owns the adapter")
                        .lifecycle
                        .current_start;
                    let owned = adapter.take().expect("driver owns the adapter");
                    let ready =
                        match start {
                            Some(
                                AuthorityRecordKind::NoPriorEnrollment
                                | AuthorityRecordKind::ReceiverSuperseded,
                            ) => owned.drive_recovery_to_readiness().map_err(|error| {
                                runner_lifecycle_rejection(
                                RunnerLifecycleAdmissionRejectionCode::ReadinessTransitionRejected,
                                error.to_string(),
                            )
                            })?,
                            _ => return Err(runner_lifecycle_rejection(
                                RunnerLifecycleAdmissionRejectionCode::ReadinessTransitionRejected,
                                "fresh lifecycle has no recognized genesis or replacement start",
                            )),
                        };
                    ready.use_authority().map_err(|error| {
                        runner_lifecycle_rejection(
                            RunnerLifecycleAdmissionRejectionCode::ReadinessTransitionRejected,
                            error.to_string(),
                        )
                    })?;
                    *adapter = Some(ready.into_lifecycle_adapter());
                    true
                } else {
                    false
                }
            };
            if transitioned {
                // The adapter guard is released at this point: the factory, and every Bun session
                // it serves, takes that guard itself. A later return to `Fresh` does not bind again.
                if let Some(factory) = bun_acceptor_factory.take() {
                    let acceptor = factory().map_err(|error| {
                        runner_lifecycle_rejection(
                            RunnerLifecycleAdmissionRejectionCode::TransportFailure,
                            format!("Bun authority socket bind failed: {error}"),
                        )
                    })?;
                    spawn_bun_accept_loop(acceptor, std::sync::Arc::clone(&shared)).map_err(
                        |error| {
                            runner_lifecycle_rejection(
                                RunnerLifecycleAdmissionRejectionCode::TransportFailure,
                                format!("Bun authority accept thread failed to start: {error}"),
                            )
                        },
                    )?;
                }
                continue;
            }
            // No mutex guard survives the blocking runner-channel receive.
            let frame = channel.receive_frame().map_err(|error| {
                runner_lifecycle_rejection(
                    RunnerLifecycleAdmissionRejectionCode::TransportFailure,
                    error.to_string(),
                )
            })?;
            let event = parse_runner_lifecycle_event(&frame, expected_sequence)?;
            let mut adapter = shared.adapter.lock().map_err(|_| {
                runner_lifecycle_rejection(
                    RunnerLifecycleAdmissionRejectionCode::TransportFailure,
                    "authority state lock poisoned",
                )
            })?;
            // Shutdown wakes an idle receive, but buffered frames can still be read afterward.
            if shared.poisoned.load(std::sync::atomic::Ordering::Acquire) {
                return Err(runner_lifecycle_rejection(
                    RunnerLifecycleAdmissionRejectionCode::TransportFailure,
                    "authority is poisoned",
                ));
            }
            let admitted = admit_runner_lifecycle_event(
                &mut channel,
                adapter.as_mut().expect("driver owns the adapter"),
                &mut expected_sequence,
                event,
            );
            if let Err(rejection) = admitted {
                if rejection.code
                    == RunnerLifecycleAdmissionRejectionCode::FreshnessLeasePhaseDeferred
                {
                    // stderr is the fixed inherited diagnostic descriptor, never a caller path.
                    eprintln!("{rejection}");
                    continue;
                }
                return Err(rejection);
            }
        }
    })();
    shared.poison();
    result
}
