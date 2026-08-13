//! Production wiring that turns verified local roots and runner-supplied bytes into anchors.
//!
//! Each capability is produced by the verifier that owns it. Borrowed views are assembled at the
//! call site from those products; one source is never rewritten into another.

use std::fmt::{Display, Formatter};
use std::path::Path;

use super::sidecar_bootstrap_exchange::{
    BootstrapBoottimeClock, RunnerBootstrapPublicEvidence, SidecarBootstrapExchangeRejection,
    SidecarRunnerLedgerSource, SystemBootstrapBoottimeClock, VerifiedSidecarBootstrapChallenge,
    verify_runner_bootstrap_exchange,
};
use super::{
    ActiveCampaignMarkerRejection, AdmissionRecordResolutionRejection, BootstrapEadVectorRejection,
    BootstrapEpochFrameClass, BootstrapEpochRejection, BootstrapRosterCarrierVerificationRejection,
    BootstrapRuntimeObservationRejection, BootstrapStatusCarrierVectorRejection,
    BootstrapTrustRosterLocalAnchors, BootstrapVolumeHeadVectorRejection, LinuxBoottimeClock,
    ManifestMemberRejection, PreLockSessionHelloRejection, PreMarkerAuthorityVerificationRejection,
    ProvisioningAnchorRejection, TrustedMonotonicClock, VerifiedAuthorityAnchors,
    VerifiedLocalActiveCampaignMarker, VerifiedLocalProvisioningAnchor,
    accumulate_bootstrap_epoch_frames, bootstrap_ead_signer_keys, bootstrap_epoch_frame_class,
    project_verified_authority_anchors, project_verified_bootstrap_epoch,
    read_local_active_campaign_marker_before_bootstrap,
    read_local_provisioning_anchor_before_promotion, verify_bootstrap_branch_witness,
    verify_bootstrap_ead_frames, verify_bootstrap_roster_carriers,
    verify_bootstrap_runtime_observations, verify_bootstrap_status_carriers,
    verify_bootstrap_volume_heads, verify_json_manifest_members, verify_pre_lock_session_hello,
    verify_pre_marker_authority_bundle,
};

/// Assembled from the same directory as the other local sidecar roots and the session ledger name.
const LOCAL_SESSION_LEDGER_PATH: &str = "/var/lib/cortexkit-chaos/bootstrap-session.v2.jsonl";

#[derive(Debug)]
pub(crate) enum SidecarAuthorityRejection {
    ProvisioningAnchor(ProvisioningAnchorRejection),
    ActiveCampaignMarker(ActiveCampaignMarkerRejection),
    BootstrapEpoch(BootstrapEpochRejection),
    BootstrapExchange(SidecarBootstrapExchangeRejection),
    AcceptedEpochMissing,
    PreMarker(PreMarkerAuthorityVerificationRejection),
    Roster(BootstrapRosterCarrierVerificationRejection),
    Status(BootstrapStatusCarrierVectorRejection),
    EadSignerKeys(&'static str),
    Ead(BootstrapEadVectorRejection),
    Hello(PreLockSessionHelloRejection),
    Volume(BootstrapVolumeHeadVectorRejection),
    Runtime(BootstrapRuntimeObservationRejection),
    Branch(super::BootstrapBranchWitnessRejection),
    Manifest(ManifestMemberRejection),
    CampaignDeclared(AdmissionRecordResolutionRejection),
    /// Frames, challenge emission, and runner public evidence arrive on the runner channel.
    /// That acquisition is not part of this crate; the authority chain still sits behind this arm
    /// so reachability is computed from the production entry rather than from a test-only caller.
    RunnerChannelUnbuilt,
}

impl Display for SidecarAuthorityRejection {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::ProvisioningAnchor(error) => {
                write!(formatter, "local provisioning anchor rejected: {error:?}")
            }
            Self::ActiveCampaignMarker(error) => {
                write!(formatter, "local active-campaign marker rejected: {error:?}")
            }
            Self::BootstrapEpoch(error) => {
                write!(formatter, "bootstrap epoch frames rejected: {error:?}")
            }
            Self::BootstrapExchange(error) => {
                write!(formatter, "runner bootstrap exchange rejected: {error:?}")
            }
            Self::AcceptedEpochMissing => formatter.write_str(
                "runner bootstrap exchange verified a non-accepting response; no epoch can be minted",
            ),
            Self::PreMarker(error) => {
                write!(formatter, "pre-marker authority bundle rejected: {error:?}")
            }
            Self::Roster(error) => write!(formatter, "bootstrap roster carriers rejected: {error:?}"),
            Self::Status(error) => write!(formatter, "bootstrap status carriers rejected: {error:?}"),
            Self::EadSignerKeys(detail) => {
                write!(formatter, "EAD signer keys could not be assembled: {detail}")
            }
            Self::Ead(error) => write!(formatter, "bootstrap EAD frames rejected: {error:?}"),
            Self::Hello(error) => write!(formatter, "pre-lock session hello rejected: {error:?}"),
            Self::Volume(error) => write!(formatter, "bootstrap volume heads rejected: {error:?}"),
            Self::Runtime(error) => {
                write!(formatter, "bootstrap runtime observations rejected: {error:?}")
            }
            Self::Branch(error) => write!(formatter, "bootstrap branch witness rejected: {error:?}"),
            Self::Manifest(error) => write!(formatter, "json manifest members rejected: {error:?}"),
            Self::CampaignDeclared(error) => {
                write!(formatter, "CampaignDeclared admission rejected: {error:?}")
            }
            Self::RunnerChannelUnbuilt => formatter.write_str(
                "runner-channel acquisition of bootstrap frames and public evidence is not implemented",
            ),
        }
    }
}

/// Reads the two local descriptor roots, then runs the authority chain once the runner channel exists.
pub(crate) fn run_sidecar() -> Result<(), String> {
    run_sidecar_inner()
        .map(|_| ())
        .map_err(|error| error.to_string())
}

fn run_sidecar_inner() -> Result<VerifiedAuthorityAnchors, SidecarAuthorityRejection> {
    // Two independent descriptor reads: the pre-marker verifier consumes one anchor, and the mint
    // consumes another. Deriving the mint input from the first read would collapse that check.
    let pre_marker_anchor = read_local_provisioning_anchor_before_promotion()
        .map_err(SidecarAuthorityRejection::ProvisioningAnchor)?;
    let mint_anchor = read_local_provisioning_anchor_before_promotion()
        .map_err(SidecarAuthorityRejection::ProvisioningAnchor)?;
    let local_marker = read_local_active_campaign_marker_before_bootstrap()
        .map_err(SidecarAuthorityRejection::ActiveCampaignMarker)?;
    let (frame_bytes, challenge, runner_evidence) = acquire_runner_channel_inputs()?;
    verify_sidecar_bootstrap_authority(
        pre_marker_anchor,
        mint_anchor,
        local_marker,
        &frame_bytes,
        challenge,
        Path::new(LOCAL_SESSION_LEDGER_PATH),
        runner_evidence,
        &LinuxBoottimeClock,
        &mut SystemBootstrapBoottimeClock,
    )
}

fn acquire_runner_channel_inputs<'a>() -> Result<
    (
        Vec<Vec<u8>>,
        VerifiedSidecarBootstrapChallenge,
        RunnerBootstrapPublicEvidence<'a>,
    ),
    SidecarAuthorityRejection,
> {
    Err(SidecarAuthorityRejection::RunnerChannelUnbuilt)
}

/// Runs every mint producer in dependency order, then projects authority anchors.
#[allow(clippy::too_many_arguments)]
pub(super) fn verify_sidecar_bootstrap_authority(
    pre_marker_anchor: VerifiedLocalProvisioningAnchor,
    mint_anchor: VerifiedLocalProvisioningAnchor,
    local_marker: VerifiedLocalActiveCampaignMarker,
    frame_bytes: &[Vec<u8>],
    challenge: VerifiedSidecarBootstrapChallenge,
    session_ledger_path: &Path,
    runner_evidence: RunnerBootstrapPublicEvidence<'_>,
    monotonic_clock: &dyn TrustedMonotonicClock,
    boottime_clock: &mut dyn BootstrapBoottimeClock,
) -> Result<VerifiedAuthorityAnchors, SidecarAuthorityRejection> {
    let accumulated = accumulate_bootstrap_epoch_frames(frame_bytes)
        .map_err(SidecarAuthorityRejection::BootstrapEpoch)?;

    // Path and public records stay distinct: the sidecar selects the local ledger, the runner
    // supplies exact record bytes, and the exchange cross-checks them.
    let exchange = verify_runner_bootstrap_exchange(
        challenge,
        SidecarRunnerLedgerSource {
            path: session_ledger_path,
        },
        runner_evidence,
        &local_marker,
        boottime_clock,
    )
    .map_err(SidecarAuthorityRejection::BootstrapExchange)?;
    let accepted = exchange
        .accepted_epoch
        .ok_or(SidecarAuthorityRejection::AcceptedEpochMissing)?;

    let (pre_marker_bundle, verified_fence) =
        verify_pre_marker_authority_bundle(&accumulated, pre_marker_anchor, monotonic_clock)
            .map_err(SidecarAuthorityRejection::PreMarker)?;
    let campaign_declared = pre_marker_bundle
        .verified_campaign_declared(&exchange.admission_replay)
        .map_err(SidecarAuthorityRejection::CampaignDeclared)?;

    let roster = verify_bootstrap_roster_carriers(
        &accumulated,
        BootstrapTrustRosterLocalAnchors {
            active_marker: &local_marker,
            marker_ceremony_key: &mint_anchor.provisioner_key,
        },
    )
    .map_err(SidecarAuthorityRejection::Roster)?;
    let status =
        verify_bootstrap_status_carriers(&accumulated, &roster.final_roster, &verified_fence)
            .map_err(SidecarAuthorityRejection::Status)?;

    // AdmissionSigner is a roster control root. Verifier and HostWitness are the active enrolled
    // operational keys on the status vector. Post-mint trusted_keys cannot supply these: that
    // accessor exists only after the epoch has already been projected.
    let ead_signer_keys = bootstrap_ead_signer_keys(&roster, &status)
        .map_err(SidecarAuthorityRejection::EadSignerKeys)?;
    let pre_marker_bundle_frame_sha256 = pre_marker_bundle.verified_epoch_frame_sha256();
    let ead = verify_bootstrap_ead_frames(
        &accumulated,
        &ead_signer_keys,
        &exchange.admission_replay,
        &pre_marker_bundle_frame_sha256,
        &pre_marker_bundle,
    )
    .map_err(SidecarAuthorityRejection::Ead)?;

    // Hello covers raw volume-head bytes. Volume-head verification therefore follows hello.
    let hello = verify_pre_lock_session_hello(&accumulated, &roster, &status, &ead)
        .map_err(SidecarAuthorityRejection::Hello)?;
    let volume = verify_bootstrap_volume_heads(&accumulated, &hello)
        .map_err(SidecarAuthorityRejection::Volume)?;
    let runtime = verify_bootstrap_runtime_observations(&accumulated, &status)
        .map_err(SidecarAuthorityRejection::Runtime)?;
    let branch = verify_bootstrap_branch_witness(
        &accumulated,
        &status,
        &exchange.session_replay,
        &exchange.admission_replay,
        &roster.final_roster,
    )
    .map_err(SidecarAuthorityRejection::Branch)?;

    // Manifest scope is produced only by verified volume heads, so manifest cannot run earlier.
    let manifest_frames = accumulated
        .prior_frames
        .iter()
        .filter(|frame| {
            bootstrap_epoch_frame_class(&frame.frame_kind)
                == Some(BootstrapEpochFrameClass::ManifestMember)
        })
        .cloned()
        .collect::<Vec<_>>();
    let manifest = verify_json_manifest_members(
        &manifest_frames,
        local_marker,
        volume.manifest_authority_scope(),
    )
    .map_err(SidecarAuthorityRejection::Manifest)?;

    let (epoch, verified_local_marker) = project_verified_bootstrap_epoch(
        mint_anchor,
        accepted,
        pre_marker_bundle,
        verified_fence,
        campaign_declared,
        accumulated,
        manifest,
        roster,
        status,
        ead,
        volume,
        runtime,
        hello,
        branch,
    );
    Ok(project_verified_authority_anchors(
        epoch,
        verified_local_marker,
    ))
}
