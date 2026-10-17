use super::*;

/// The fixed values this lifecycle machine compares every authority record against.
///
/// Named for its role rather than its origin: these are the anchors, the narrow read-scope of the
/// authority layer. The constructor below accepts a previously verified epoch and a separately
/// verified local-marker record so those trust states cannot be combined. The fields stay private
/// to this submodule so sibling code cannot construct anchors directly with a struct literal.
#[derive(Clone)]
pub(super) struct VerifiedAuthorityAnchors {
    current_controller: TrustedBootstrapKey,
    current_admission_signer: TrustedBootstrapKey,
    admission_signer_history: Vec<TrustedBootstrapKey>,
    pre_lock_session_hello_bytes: Vec<u8>,
    active_campaign_bytes: Vec<u8>,
    host_witness_enrollment_bytes: Vec<u8>,
    campaign_id: String,
    scenario_id: String,
    universe: u64,
    active_marker_digest: String,
    admission_head_digest: String,
    pvc_uid: String,
    volume_handle: String,
    volume_generation: u64,
    volume_enrollment_head_digest: String,
    // This value is deliberately retained even though no production consumer reads it yet: the
    // later acknowledged lifecycle must verify its envelope against these exact payload bytes.
    /// Exact direct unsigned CanonicalJson payload bytes for the current volume head.
    /// Bootstrap requires no per-head signature; VolumeEnrollmentHeadAcknowledged signs later,
    /// and its SingleSignerEnvelope must never be reconstructed here.
    current_volume_head_payload_bytes: Vec<u8>,
    connection_attempt_id: String,
    connection_challenge: [u8; 32],
    trusted_keys: Vec<TrustedBootstrapKey>,
}

/// Projects each attested source without letting one source stand in for another.
pub(super) fn project_verified_authority_anchors(
    epoch: VerifiedBootstrapEpoch,
    verified_local_marker: VerifiedLocalActiveCampaignMarker,
) -> VerifiedAuthorityAnchors {
    let VerifiedBootstrapEpochAuthorityParts {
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
    } = epoch.into_authority_parts();

    let ManifestAuthorityScope {
        scenario_id,
        universe,
    } = manifest_members
        .into_iter()
        .find_map(|member| match member.verified_projection {
            ManifestMemberAuthorityProjection::VerifiedWithScope(scope) => Some(scope),
            ManifestMemberAuthorityProjection::VerifiedWithoutScope
            | ManifestMemberAuthorityProjection::SemanticallyDeferred(_) => None,
        })
        .expect("a verified manifest vector has one authority scenario scope");
    let mut host_witness_enrollment_bytes = None;
    let mut trusted_keys = Vec::new();
    for carrier in status_carriers.into_vec() {
        let carries_host_witness_enrollment = carrier
            .verified_projection
            .carries_host_witness_enrollment();
        if let Some(key) = carrier.verified_projection.active_trusted_key {
            trusted_keys.push(key);
        }
        if carries_host_witness_enrollment && host_witness_enrollment_bytes.is_none() {
            host_witness_enrollment_bytes = Some(carrier.bytes);
        }
    }
    let host_witness_enrollment_bytes = host_witness_enrollment_bytes
        .expect("a verified enrollment/status vector has one host-witness enrollment");
    let current_volume_head = volume_heads
        .into_vec()
        .into_iter()
        .next_back()
        .expect("a verified volume-head vector is nonempty");
    let current_volume_head_digest = volume_head_digests
        .into_vec()
        .into_iter()
        .next_back()
        .expect("a verified volume-head digest vector is nonempty");
    let VolumeHeadAuthorityProjection {
        scenario_id: _,
        universe: _,
        pvc_uid,
        volume_handle,
        volume_generation,
    } = current_volume_head.verified_projection;

    VerifiedAuthorityAnchors {
        current_controller,
        current_admission_signer,
        admission_signer_history,
        pre_lock_session_hello_bytes: hello.bytes,
        active_campaign_bytes: verified_local_marker.exact_fixed_bytes,
        host_witness_enrollment_bytes,
        campaign_id: accepted.campaign_id,
        scenario_id,
        universe,
        active_marker_digest: pre_marker_bundle.into_active_marker_digest().into_hex(),
        admission_head_digest: campaign_lifecycle
            .verified_projection
            .admission_head_digest
            .into_hex(),
        pvc_uid,
        volume_handle,
        volume_generation,
        volume_enrollment_head_digest: current_volume_head_digest.into_hex(),
        current_volume_head_payload_bytes: current_volume_head.bytes,
        connection_attempt_id: accepted.connection_attempt_id,
        connection_challenge: accepted.connection_challenge,
        trusted_keys,
    }
}

impl VerifiedAuthorityAnchors {
    pub(super) fn current_controller(&self) -> &TrustedBootstrapKey {
        &self.current_controller
    }

    pub(super) fn current_admission_signer(&self) -> &TrustedBootstrapKey {
        &self.current_admission_signer
    }

    pub(super) fn admission_signer_history(&self) -> &[TrustedBootstrapKey] {
        &self.admission_signer_history
    }

    pub(super) fn pre_lock_session_hello_bytes(&self) -> &[u8] {
        &self.pre_lock_session_hello_bytes
    }

    pub(super) fn active_campaign_bytes(&self) -> &[u8] {
        &self.active_campaign_bytes
    }

    pub(super) fn host_witness_enrollment_bytes(&self) -> &[u8] {
        &self.host_witness_enrollment_bytes
    }

    pub(super) fn campaign_id(&self) -> &str {
        &self.campaign_id
    }

    pub(super) fn scenario_id(&self) -> &str {
        &self.scenario_id
    }

    pub(super) fn universe(&self) -> u64 {
        self.universe
    }

    pub(super) fn active_marker_digest(&self) -> &str {
        &self.active_marker_digest
    }

    pub(super) fn admission_head_digest(&self) -> &str {
        &self.admission_head_digest
    }

    pub(super) fn pvc_uid(&self) -> &str {
        &self.pvc_uid
    }

    pub(super) fn volume_handle(&self) -> &str {
        &self.volume_handle
    }

    pub(super) fn volume_generation(&self) -> u64 {
        self.volume_generation
    }

    pub(super) fn volume_enrollment_head_digest(&self) -> &str {
        &self.volume_enrollment_head_digest
    }

    pub(super) fn current_volume_head_payload_bytes(&self) -> &[u8] {
        &self.current_volume_head_payload_bytes
    }

    pub(super) fn connection_attempt_id(&self) -> &str {
        &self.connection_attempt_id
    }

    pub(super) fn connection_challenge(&self) -> [u8; 32] {
        self.connection_challenge
    }

    pub(super) fn trusted_keys(&self) -> &[TrustedBootstrapKey] {
        &self.trusted_keys
    }
}
