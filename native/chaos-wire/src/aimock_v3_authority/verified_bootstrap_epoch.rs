use super::*;

/// The complete private output shape minted only after bootstrap-v2 verification succeeds.
///
/// The fields remain private to this submodule so sibling code cannot mint an epoch from parsed
/// or caller-supplied values. The module's projection function is the sole production entry.
pub(super) struct VerifiedBootstrapEpoch {
    current_controller: TrustedBootstrapKey,
    current_admission_signer: TrustedBootstrapKey,
    admission_signer_history: Vec<TrustedBootstrapKey>,
    local_provisioning_anchor: CanonicalBytesV2<
        HostPromotionProvisioningAnchorV2,
        CanonicalJsonV2,
        VerifiedLocalProvisioningAnchorProjection,
    >,
    local_provisioning_anchor_descriptor: DescriptorObservationV2<ProvisioningAnchorDescriptorRole>,
    accepted: AcceptedCarrierEpochProjectionV2,
    pre_marker_bundle_frame: CanonicalBytesV2<
        PreMarkerAuthorityBundleFrameV2,
        CanonicalJsonV2,
        VerifiedPreMarkerAuthorityBundleFrame,
    >,
    pre_marker_bundle_frame_sha256: Sha256,
    pre_marker_bundle: PreMarkerAuthorityBundleV2,
    verified_fence: VerifiedFence,
    campaign_declared: VerifiedAdmissionRecordRefV2,
    /// No verifier for `DeclaredCampaignLifecycleV1OneEntry` exists yet, so this slot honestly keeps
    /// the default `()` projection. A `Verified*` lifecycle type must trigger the tripwire test and
    /// an explicit field upgrade rather than an invented authority marker.
    declared_lifecycle: CanonicalBytesV2<DeclaredCampaignLifecycleV1OneEntry, CanonicalJsonV2>,
    final_epoch_manifest_sha256: Sha256,
    manifest_members: [CanonicalBytesV2<
        CampaignManifestMemberV2,
        NormativeManifestMemberEncoding,
        ManifestMemberAuthorityProjection,
    >; 15],
    manifest_member_digests: [Sha256; 16],
    roster_carriers: VerifiedBoundedVector<
        CanonicalBytesV2<
            BootstrapRosterCarrierV2,
            CanonicalJsonV2,
            RosterCarrierAuthorityProjection,
        >,
        1,
        4,
    >,
    roster_carrier_digests: VerifiedBoundedVector<Sha256, 1, 4>,
    status_carriers: VerifiedBoundedVector<
        CanonicalBytesV2<
            BootstrapStatusCarrierV2,
            CanonicalJsonV2,
            StatusCarrierAuthorityProjection,
        >,
        6,
        12,
    >,
    status_carrier_digests: VerifiedBoundedVector<Sha256, 6, 12>,
    ead_frames:
        [CanonicalBytesV2<BootstrapEadFrameV2, CanonicalJsonV2, VerifiedBootstrapEadFrame>; 12],
    ead_frame_digests: [Sha256; 12],
    volume_heads: VerifiedBoundedVector<
        CanonicalBytesV2<VolumeEnrollmentHeadV1, CanonicalJsonV2, VolumeHeadAuthorityProjection>,
        1,
        16,
    >,
    volume_head_digests: VerifiedBoundedVector<Sha256, 1, 16>,
    durable_decision: VerifiedAdmissionRecordRefV2,
    campaign_admitted: VerifiedAdmissionRecordRefV2,
    campaign_lifecycle: CanonicalBytesV2<
        AdmittedCampaignLifecycleV1TwoEntries,
        CanonicalJsonV2,
        CampaignLifecycleAuthorityProjection,
    >,
    runtime_observations: [CanonicalBytesV2<
        RuntimeProcessObservationV2,
        CanonicalJsonV2,
        VerifiedBootstrapRuntimeObservation,
    >; 2],
    hello: CanonicalBytesV2<
        PreLockSessionHelloV2,
        CanonicalJsonV2,
        VerifiedPreLockSessionHelloProjection,
    >,
    branch: CanonicalBytesV2<
        HostBootstrapBranchWitnessV2,
        CanonicalJsonV2,
        VerifiedBootstrapBranchWitnessProjection,
    >,
}

impl VerifiedBootstrapEpoch {
    pub(super) fn into_authority_parts(self) -> VerifiedBootstrapEpochAuthorityParts {
        let Self {
            current_controller,
            current_admission_signer,
            admission_signer_history,
            local_provisioning_anchor: _,
            local_provisioning_anchor_descriptor: _,
            accepted,
            pre_marker_bundle_frame: _,
            pre_marker_bundle_frame_sha256: _,
            pre_marker_bundle,
            verified_fence: _,
            campaign_declared: _,
            declared_lifecycle: _,
            final_epoch_manifest_sha256: _,
            manifest_members,
            manifest_member_digests: _,
            roster_carriers: _,
            roster_carrier_digests: _,
            status_carriers,
            status_carrier_digests: _,
            ead_frames: _,
            ead_frame_digests: _,
            volume_heads,
            volume_head_digests,
            durable_decision: _,
            campaign_admitted: _,
            campaign_lifecycle,
            runtime_observations: _,
            hello,
            branch: _,
        } = self;
        VerifiedBootstrapEpochAuthorityParts {
            current_controller,
            current_admission_signer,
            admission_signer_history,
            accepted,
            pre_marker_bundle,
            manifest_members,
            status_carriers,
            volume_heads,
            volume_head_digests,
            campaign_lifecycle,
            hello,
        }
    }
}

#[allow(clippy::too_many_arguments)]
pub(super) fn project_verified_bootstrap_epoch(
    local_anchor: VerifiedLocalProvisioningAnchor,
    accepted: AcceptedCarrierEpochProjectionV2,
    pre_marker_bundle: PreMarkerAuthorityBundleV2,
    verified_fence: VerifiedFence,
    campaign_declared: VerifiedAdmissionRecordRefV2,
    accumulated: AccumulatedBootstrapEpochFrames,
    manifest: VerifiedJsonManifestMembers,
    roster: VerifiedBootstrapRosterCarrierVectors,
    status: VerifiedBootstrapStatusCarrierVectors,
    ead: VerifiedBootstrapEadVectors,
    volume: VerifiedBootstrapVolumeHeadVectors,
    runtime: VerifiedBootstrapRuntimeObservations,
    hello: VerifiedPreLockSessionHello,
    branch: VerifiedBootstrapBranchWitness,
) -> (VerifiedBootstrapEpoch, VerifiedLocalActiveCampaignMarker) {
    let pre_marker_bundle_frame = pre_marker_bundle.verified_epoch_frame();
    let pre_marker_bundle_frame_sha256 = pre_marker_bundle.verified_epoch_frame_sha256();
    let declared_lifecycle = pre_marker_bundle.verified_declared_lifecycle();
    let VerifiedLocalProvisioningAnchor {
        canonical_bytes: local_provisioning_anchor,
        descriptor: local_provisioning_anchor_descriptor,
        ..
    } = local_anchor;
    let VerifiedJsonManifestMembers {
        local_marker,
        transmitted,
        manifest_member_digests,
    } = manifest;
    let VerifiedBootstrapRosterCarrierVectors {
        roster_carriers,
        roster_carrier_digests,
        final_roster,
    } = roster;
    let VerifiedBootstrapStatusCarrierVectors {
        status_carriers,
        status_carrier_digests,
    } = status;
    let VerifiedBootstrapEadVectors {
        ead_frames,
        ead_frame_digests,
        durable_decision,
        campaign_admitted,
        campaign_lifecycle,
    } = ead;
    let VerifiedBootstrapVolumeHeadVectors {
        volume_heads,
        volume_head_digests,
    } = volume;
    let VerifiedBootstrapRuntimeObservations {
        runtime_observations,
        ..
    } = runtime;
    let VerifiedPreLockSessionHello { hello, .. } = hello;
    let VerifiedBootstrapBranchWitness { branch, .. } = branch;

    (
        VerifiedBootstrapEpoch {
            current_controller: final_roster.current_controller().clone(),
            current_admission_signer: final_roster.admission_signer.key.clone(),
            admission_signer_history: final_roster
                .admission_roots
                .iter()
                .map(|root| root.key.clone())
                .collect(),
            local_provisioning_anchor,
            local_provisioning_anchor_descriptor,
            accepted,
            pre_marker_bundle_frame,
            pre_marker_bundle_frame_sha256,
            pre_marker_bundle,
            verified_fence,
            campaign_declared,
            declared_lifecycle,
            final_epoch_manifest_sha256: accumulated.final_manifest_sha256,
            manifest_members: transmitted.map(|member| member.exact_bytes),
            manifest_member_digests,
            roster_carriers,
            roster_carrier_digests,
            status_carriers,
            status_carrier_digests,
            ead_frames,
            ead_frame_digests,
            volume_heads,
            volume_head_digests,
            durable_decision,
            campaign_admitted,
            campaign_lifecycle,
            runtime_observations,
            hello,
            branch,
        },
        local_marker,
    )
}
