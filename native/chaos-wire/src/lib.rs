pub mod aimock_bootstrap_v2;
pub mod aimock_v3;
/// The authority module is only partially reachable from production, leaving two authority
/// definitions and eleven recovery-compiler metadata definitions intentionally unused. The
/// temporary dead-code allowance is paired with `authority-reachability-baseline.txt`, which fails
/// when either exact set changes; remove the allowance once every definition is reachable.
#[allow(dead_code)]
mod aimock_v3_authority;
mod aimock_v3_bun_session;
pub mod aimock_v3_freshness_lease;
mod aimock_v3_operations;
#[cfg(test)]
mod aimock_v3_testsupport;
pub mod aimock_v3_transport;
mod authority_probe;

/// Production sidecar entry. The authority module stays private so its reachability remains measurable.
pub fn run_sidecar() -> Result<(), String> {
    aimock_v3_authority::run_sidecar()
}

#[derive(Debug)]
pub struct AuthorityCliError {
    message: String,
    exit_code: i32,
}

impl AuthorityCliError {
    pub fn exit_code(&self) -> i32 {
        self.exit_code
    }
}

impl std::fmt::Display for AuthorityCliError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(&self.message)
    }
}

impl std::error::Error for AuthorityCliError {}

#[derive(Clone, Copy)]
enum AuthorityCommand {
    Sidecar,
    Probe(authority_probe::AuthorityProbeKind),
}

/// Dispatches the authority process's closed command vocabulary.
pub fn run_authority_cli(
    arguments: impl IntoIterator<Item = std::ffi::OsString>,
) -> Result<(), AuthorityCliError> {
    run_authority_cli_with(
        arguments.into_iter().collect(),
        run_sidecar,
        authority_probe::run_probe,
    )
}

fn run_authority_cli_with<Sidecar, Probe>(
    arguments: Vec<std::ffi::OsString>,
    sidecar: Sidecar,
    probe: Probe,
) -> Result<(), AuthorityCliError>
where
    Sidecar: FnOnce() -> Result<(), String>,
    Probe: FnOnce(authority_probe::AuthorityProbeKind) -> Result<(), String>,
{
    let accepted = arguments.is_empty()
        || (arguments.len() == 1
            && matches!(arguments[0].to_str(), Some("readiness" | "liveness")));
    if !accepted {
        return Err(AuthorityCliError {
            message: format!(
                "unknown chaos-aimock-authority arguments {arguments:?}; expected no arguments, readiness, or liveness"
            ),
            exit_code: 64,
        });
    }

    let command = match arguments.first().and_then(|argument| argument.to_str()) {
        Some("readiness") => {
            AuthorityCommand::Probe(authority_probe::AuthorityProbeKind::Readiness)
        }
        Some("liveness") => AuthorityCommand::Probe(authority_probe::AuthorityProbeKind::Liveness),
        None | Some(_) => AuthorityCommand::Sidecar,
    };
    let result = match command {
        AuthorityCommand::Sidecar => sidecar(),
        AuthorityCommand::Probe(kind) => probe(kind),
    };
    result.map_err(|message| AuthorityCliError {
        message,
        exit_code: 1,
    })
}

#[cfg(test)]
mod authority_cli_tests {
    use std::cell::Cell;
    use std::ffi::OsString;

    use super::*;

    #[test]
    fn unknown_argv_exits_64_without_starting_a_second_sidecar() {
        let sidecar_calls = Cell::new(0_u32);
        let probe_calls = Cell::new(0_u32);
        let result = run_authority_cli_with(
            vec![OsString::from("readness")],
            || {
                sidecar_calls.set(sidecar_calls.get() + 1);
                Ok(())
            },
            |_| {
                probe_calls.set(probe_calls.get() + 1);
                Ok(())
            },
        );

        let error = result.expect_err("unknown argv must be rejected");
        assert_eq!(error.exit_code(), 64);
        assert_eq!(sidecar_calls.get(), 0);
        assert_eq!(probe_calls.get(), 0);
    }

    #[test]
    fn binary_forwards_argv_to_closed_dispatch_instead_of_starting_sidecar() {
        let entrypoint = include_str!("bin/chaos_aimock_authority.rs");
        assert!(entrypoint.contains("chaos_wire::run_authority_cli(std::env::args_os().skip(1))"));
        assert!(!entrypoint.contains("chaos_wire::run_sidecar()"));
    }

    #[test]
    fn empty_argv_is_the_only_sidecar_dispatch() {
        let sidecar_calls = Cell::new(0_u32);
        run_authority_cli_with(
            Vec::new(),
            || {
                sidecar_calls.set(sidecar_calls.get() + 1);
                Ok(())
            },
            |_| panic!("empty argv must not dispatch a probe"),
        )
        .expect("empty argv dispatches the sidecar");
        assert_eq!(sidecar_calls.get(), 1);
    }
}

use std::collections::{BTreeMap, HashMap};
use std::error::Error;
use std::fmt::{Display, Formatter};
use std::time::Instant;

use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64;
use curve25519_dalek::edwards::CompressedEdwardsY;
use ed25519_dalek::{Signature, VerifyingKey};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};

pub const SIGNING_DOMAIN: &[u8] = b"cortexkit-chaos-control-envelope/v2\0";
pub const GENERATION_GRANT_TOKEN_AUDIENCE: &str = "chaos.cortexkit.dev/generation-grant";
pub const EAD_TOKEN_AUDIENCE: &str = "chaos.cortexkit.dev/executor";
pub const CANONICAL_RFC3339_GRAMMAR: &str = "YYYY-MM-DDTHH:mm:ss[.1-9 digits](Z|+HH:MM|-HH:MM), uppercase T/Z, years 0001-9999, seconds 00-59, offsets 00:00-23:59, excluding -00:00 (unknown offset)";
const HOST_WITNESS_DOMAIN: &[u8] = b"cortexkit-chaos-host-witness\0";
const MAX_SIGNED_PAYLOAD_BYTES: usize = 1024 * 1024;
pub const MAX_CHAOS_AIMOCK_MATCHER_BYTES: usize = 128 * 1024;
pub const MAX_CHAOS_AIMOCK_RESPONSE_SCRIPT_BYTES: usize = 512 * 1024;
pub const MAX_CHAOS_AIMOCK_DEATH_PROOF_BYTES: usize = 256 * 1024;
pub const MAX_CHAOS_AIMOCK_COMMAND_BUNDLE_BYTES: usize = 10 * 1024 * 1024;
pub const CHAOS_AIMOCK_EPISODE_JOURNAL_ID: &str = "aimock-episodes.v2.jsonl";
const MAX_PAYLOAD_BASE64_LENGTH: usize = 1_398_104;
pub const MAX_ENVELOPE_BYTES: usize = 1_402_200;

const ENVELOPE_SCHEMA: &str =
    include_str!("../../../src/chaos/schema/signed-control-envelope.v2.schema.json");
const ACTION_SCHEMA: &str =
    include_str!("../../../src/chaos/schema/action-identity.v1.schema.json");
const AIMOCK_ACTION_SCHEMA: &str =
    include_str!("../../../src/chaos/schema/action-identity.v2.schema.json");
const AIMOCK_CLIENT_DEATH_SCHEMA: &str =
    include_str!("../../../src/chaos/schema/aimock-client-death.v1.schema.json");
const AIMOCK_CLIENT_REPLACEMENT_SCHEMA: &str =
    include_str!("../../../src/chaos/schema/aimock-client-replacement.v1.schema.json");
const AIMOCK_COMMAND_BUNDLE_SCHEMA: &str =
    include_str!("../../../src/chaos/schema/aimock-command-bundle.v2.schema.json");
const AIMOCK_COMMAND_RECORD_SCHEMA: &str =
    include_str!("../../../src/chaos/schema/aimock-command-record.v2.schema.json");
const AIMOCK_CONTROL_REQUEST_SCHEMA: &str =
    include_str!("../../../src/chaos/schema/aimock-control-request.v2.schema.json");
const AIMOCK_FRESHNESS_SCHEMA: &str =
    include_str!("../../../src/chaos/schema/aimock-freshness-lease.v1.schema.json");
const AIMOCK_WITNESS_SCHEMA: &str =
    include_str!("../../../src/chaos/schema/aimock-witness.v2.schema.json");
const REQUEST_SCHEMA: &str =
    include_str!("../../../src/chaos/schema/generation-grant-request.v1.schema.json");
const RESPONSE_SCHEMA: &str =
    include_str!("../../../src/chaos/schema/generation-grant-response.v1.schema.json");
const RECEIVER_SCHEMA: &str =
    include_str!("../../../src/chaos/schema/receiver-attestation.v1.schema.json");
const AIMOCK_RECEIVER_SCHEMA: &str =
    include_str!("../../../src/chaos/schema/receiver-attestation.v2.schema.json");
const HOST_WITNESS_SCHEMA: &str =
    include_str!("../../../src/chaos/schema/host-witness.v1.schema.json");

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq)]
#[serde(rename_all = "kebab-case")]
pub enum PayloadType {
    ActionIdentity,
    AimockClientDeath,
    AimockClientReplacement,
    AimockFreshnessLease,
    AimockWitness,
    GenerationGrantRequest,
    GenerationGrantResponse,
    ReceiverAttestation,
    SpawnLease,
}

impl PayloadType {
    fn wire_name(self) -> &'static str {
        match self {
            Self::ActionIdentity => "action-identity",
            Self::AimockClientDeath => "aimock-client-death",
            Self::AimockClientReplacement => "aimock-client-replacement",
            Self::AimockFreshnessLease => "aimock-freshness-lease",
            Self::AimockWitness => "aimock-witness",
            Self::GenerationGrantRequest => "generation-grant-request",
            Self::GenerationGrantResponse => "generation-grant-response",
            Self::ReceiverAttestation => "receiver-attestation",
            Self::SpawnLease => "spawn-lease",
        }
    }

    fn schema(self) -> &'static str {
        match self {
            Self::ActionIdentity => ACTION_SCHEMA,
            Self::AimockClientDeath => AIMOCK_CLIENT_DEATH_SCHEMA,
            Self::AimockClientReplacement => AIMOCK_CLIENT_REPLACEMENT_SCHEMA,
            Self::AimockFreshnessLease => AIMOCK_FRESHNESS_SCHEMA,
            Self::AimockWitness => AIMOCK_WITNESS_SCHEMA,
            Self::GenerationGrantRequest => REQUEST_SCHEMA,
            Self::GenerationGrantResponse => RESPONSE_SCHEMA,
            Self::ReceiverAttestation => RECEIVER_SCHEMA,
            Self::SpawnLease => SPAWN_LEASE_SCHEMA,
        }
    }
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum SignerRole {
    Controller,
    EffectExecutor,
    Stackd,
    HostWitness,
    Agent,
    ChaosAimock,
    AdmissionSigner,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct TrustedKeyEntry {
    pub role: SignerRole,
    pub public_key_base64: String,
    pub receiver_id: Option<String>,
    pub receiver_incarnation: Option<String>,
    pub witness_id: Option<String>,
    pub witness_enrollment_id: Option<String>,
    pub witness_incarnation: Option<String>,
    pub witness_validity_epoch: Option<u64>,
}

pub type TrustedKeyring = BTreeMap<String, TrustedKeyEntry>;

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SignedControlEnvelope {
    pub schema_version: String,
    pub protocol_version: u32,
    pub payload_type: PayloadType,
    pub payload_base64: String,
    pub payload_sha256: String,
    pub key_id: String,
    pub signature_base64: String,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq)]
#[serde(rename_all = "kebab-case")]
pub enum ActionType {
    ProcessSignal,
    ContainerRestart,
    PodKill,
    NetworkFault,
    StorageFault,
    ProviderFault,
    ResourcePressure,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ReceiverIdentity {
    pub role: SignerRole,
    pub id: String,
    pub incarnation: String,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct AttestedReceiverIdentity {
    pub role: SignerRole,
    pub id: String,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct PhaseTuple {
    pub scenario_id: String,
    pub universe: u64,
    pub episode: u64,
    pub phase: String,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub enum ChaosAimockOperation {
    ArmLatch,
    ReleaseLatch,
    AbortLatch,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub enum ChaosAimockEpisodeState {
    NoEpisode,
    Armed,
    Held,
    ReleaseAuthorized,
    AbortAuthorized,
    DeliveryStarted,
    Delivered,
    Aborted,
    Abandoned,
    DeliveryAmbiguous,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub enum ChaosAimockTerminalCause {
    ResponseFlushed,
    SignedAbortBeforeDelivery,
    UpstreamFailedBeforeDelivery,
    ClientLostBeforeDelivery,
    ServiceShutdownBeforeDelivery,
    CrashRecoveredBeforeDelivery,
    CrashRecoveredBeforeAbortTerminal,
    AuthorityRevokedBeforeDelivery,
    UpstreamFailedAfterDeliveryStarted,
    ClientLostAfterDeliveryStarted,
    ServiceShutdownAfterDeliveryStarted,
    CrashRecoveredAfterDeliveryStarted,
    AuthorityRevokedAfterDeliveryStarted,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ChaosAimockJournalFileIdentity {
    pub device: String,
    pub inode: String,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ChaosAimockDurablePosition {
    pub journal_id: String,
    pub file_identity: ChaosAimockJournalFileIdentity,
    pub sequence: u64,
    pub start_offset: String,
    pub end_offset: String,
    pub framed_length: u64,
    pub frame_digest: String,
    pub head_digest: String,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ChaosAimockJournalPosition {
    pub journal_id: String,
    pub file_identity: ChaosAimockJournalFileIdentity,
    pub sequence: u64,
    pub start_offset: String,
    pub end_offset: String,
    pub framed_length: u64,
    pub frame_digest: String,
    pub head_digest: String,
    pub episode_state: ChaosAimockEpisodeState,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ChaosAimockPhaseAdmission {
    pub phase: String,
    pub campaign_admission_sha256: String,
    pub phase_admission_sha256: String,
    pub admission_head_sha256: String,
    pub capability_manifest_sha256: String,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ChaosAimockWireProcessIdentity {
    pub pid: u64,
    pub start_ticks: String,
    pub executable_device: String,
    pub executable_inode: String,
    pub executable_size: String,
    pub executable_sha256: String,
    pub verified_container_id: String,
}

/// `client_binding_id` is the stable Arm target; process and incarnation are replaceable signed facts. Local `ProcessDeathProof` has no conversion into this wire type.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ChaosAimockBoundClientIdentity {
    pub role: String,
    pub client_binding_id: String,
    pub client_incarnation: String,
    pub pod_uid: String,
    pub canonical_container_id: String,
    pub process_identity: ChaosAimockWireProcessIdentity,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ChaosAimockArmSpec {
    pub matcher_bytes_base64: String,
    pub matcher_sha256: String,
    pub response_script_bytes_base64: String,
    pub response_script_sha256: String,
    pub bound_client: ChaosAimockBoundClientIdentity,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ChaosAimockCommandBundleV2 {
    pub schema_version: String,
    pub action_envelope_base64: String,
    pub action_envelope_sha256: String,
    pub control_request_base64: String,
    pub control_request_sha256: String,
    pub witness_envelope_base64: String,
    pub witness_envelope_sha256: String,
    pub freshness_lease_envelope_base64: String,
    pub freshness_lease_envelope_sha256: String,
    pub receiver_result_base64: String,
    pub receiver_result_sha256: String,
    pub receiver_disposition: String,
    pub resulting_state: ChaosAimockEpisodeState,
    pub terminal_cause: Option<ChaosAimockTerminalCause>,
    pub nonce: String,
    pub command_ordinal: u64,
    pub operation: ChaosAimockOperation,
    pub episode: u64,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ChaosAimockCommandRecordV2 {
    pub schema_version: String,
    pub command_bundle_sha256: String,
    pub action_identity_sha256: String,
    pub action_envelope_sha256: String,
    pub control_request_sha256: String,
    pub provider_request_identity_sha256: Option<String>,
    pub witness_envelope_sha256: String,
    pub freshness_lease_envelope_sha256: String,
    pub nonce: String,
    pub command_ordinal: u64,
    pub operation: ChaosAimockOperation,
    pub episode: u64,
    pub disposition: String,
    pub prior_journal: ChaosAimockJournalPosition,
    /// Exact initial CommandApplied episode-frame position, rather than the position of this containing command record.
    pub committed_journal: ChaosAimockJournalPosition,
    pub resulting_state: ChaosAimockEpisodeState,
    pub terminal_cause: Option<ChaosAimockTerminalCause>,
    pub persisted_result_sha256: String,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ChaosAimockControlRequestV2 {
    pub schema_version: String,
    pub action_id: String,
    pub episode: u64,
    pub operation: ChaosAimockOperation,
    pub nonce: String,
    pub command_ordinal: u64,
    pub provider_request_identity_sha256: Option<String>,
    pub expected_prior_journal: ChaosAimockJournalPosition,
    pub arm_spec: Option<ChaosAimockArmSpec>,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ChaosAimockGenerations {
    pub root_generation: u64,
    pub phase_generation: u64,
    pub mutation_generation: u64,
    pub network_generation: u64,
    pub storage_generation: Option<u64>,
    pub receiver_generation: u64,
    /// Stable wire name for exactly the runner admission-head revocationSequence, never another counter.
    pub revocation_epoch: u64,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ChaosAimockExecutorFence {
    pub executor_term: u64,
    pub lease_uid: String,
    pub holder_identity: String,
    pub lease_transitions: u64,
    pub observed_resource_version: String,
    pub acquisition_id: String,
    pub acquisition_token_sha256: String,
    pub fence_sha256: String,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ChaosAimockWitnessIdentity {
    pub envelope_sha256: String,
    pub payload_sha256: String,
    pub signer_id: String,
    pub key_id: String,
    pub signer_spki_sha256: String,
    pub enrollment_id: String,
    pub incarnation: String,
    pub validity_epoch: u64,
    pub proof_type: String,
    pub arm_spec_sha256: Option<String>,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ChaosAimockReceiverIdentity {
    pub role: SignerRole,
    pub id: String,
    pub incarnation: String,
    pub key_id: String,
    pub spki_sha256: String,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ChaosAimockFreshnessBinding {
    pub head_id: String,
    pub head_sha256: String,
    pub lease_id: String,
    pub lease_envelope_sha256: String,
    pub lease_payload_sha256: String,
    pub witness_validity_epoch: u64,
    pub root_generation: u64,
    /// Stable wire name for exactly the runner admission-head revocationSequence, never another counter.
    pub revocation_epoch: u64,
    pub receiver_incarnation: String,
    pub receiver_boot_id: String,
    pub max_age_ns: String,
    pub persisted_head_position: ChaosAimockDurablePosition,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ChaosAimockFreshnessLeasePayload {
    pub schema_version: String,
    pub campaign_id: String,
    pub head_id: String,
    pub head_sha256: String,
    pub admission_head_sha256: String,
    pub root_generation: u64,
    /// Stable wire name for exactly the runner admission-head revocationSequence, never another counter.
    pub revocation_epoch: u64,
    pub witness_validity_epoch: u64,
    pub receiver: ChaosAimockReceiverIdentity,
    pub receiver_boot_id: String,
    pub lease_id: String,
    pub monotonic_clock_id: String,
    pub issued_at_monotonic_ns: String,
    pub deadline_monotonic_ns: String,
    pub max_age_ns: String,
    pub persisted_head_position: ChaosAimockDurablePosition,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ActionIdentityPayloadV2 {
    pub schema_version: String,
    pub campaign_id: String,
    pub scenario_id: String,
    pub universe: u64,
    pub phase_admission: ChaosAimockPhaseAdmission,
    pub generations: ChaosAimockGenerations,
    pub executor_fence: ChaosAimockExecutorFence,
    pub action_id: String,
    pub episode: u64,
    pub operation: ChaosAimockOperation,
    pub nonce: String,
    pub command_ordinal: u64,
    pub control_request_sha256: String,
    pub provider_request_identity_sha256: Option<String>,
    pub witness: ChaosAimockWitnessIdentity,
    pub expected_receiver: ChaosAimockReceiverIdentity,
    pub freshness: ChaosAimockFreshnessBinding,
    pub expected_prior_journal: ChaosAimockJournalPosition,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ChaosAimockWitnessPayload {
    pub schema_version: String,
    pub campaign_id: String,
    pub scenario_id: String,
    pub universe: u64,
    pub phase_admission: ChaosAimockPhaseAdmission,
    pub generations: ChaosAimockGenerations,
    pub executor_fence: ChaosAimockExecutorFence,
    pub action_id: String,
    pub episode: u64,
    pub operation: ChaosAimockOperation,
    pub provider_request_identity_sha256: Option<String>,
    pub expected_prior_journal: ChaosAimockJournalPosition,
    pub expected_receiver: ChaosAimockReceiverIdentity,
    pub freshness: ChaosAimockFreshnessBinding,
    pub proof_type: String,
    pub signer_id: String,
    pub enrollment_id: String,
    pub signer_incarnation: String,
    pub validity_epoch: u64,
    pub evidence_sha256: String,
    pub arm_spec_sha256: Option<String>,
    pub bound_client: Option<ChaosAimockBoundClientIdentity>,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ChaosAimockClientDeathWitnessSigner {
    pub signer_id: String,
    pub key_id: String,
    pub signer_spki_sha256: String,
    pub enrollment_id: String,
    pub incarnation: String,
    pub validity_epoch: u64,
}

/// Signed host-witness attempt fact; unlike latch commands it has no nonce or command ordinal.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ChaosAimockClientDeathPayload {
    pub schema_version: String,
    pub campaign_id: String,
    pub scenario_id: String,
    pub universe: u64,
    pub phase_admission: ChaosAimockPhaseAdmission,
    pub generations: ChaosAimockGenerations,
    pub executor_fence: ChaosAimockExecutorFence,
    pub action_id: String,
    pub episode: u64,
    pub expected_prior_journal: ChaosAimockJournalPosition,
    pub attempt_ordinal: u64,
    pub attempt_identity: Option<String>,
    pub handler_identity: Option<String>,
    pub provider_request_identity_sha256: Option<String>,
    pub bound_client: ChaosAimockBoundClientIdentity,
    pub death_outcome: String,
    pub death_proof_base64: String,
    pub death_proof_sha256: String,
    pub witness_signer: ChaosAimockClientDeathWitnessSigner,
    pub freshness: ChaosAimockFreshnessBinding,
    pub expected_receiver: ChaosAimockReceiverIdentity,
}

/// Signed host-witness fact that closes attempt 1 and authorizes a replacement process as attempt 2; it is not a latch command.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ChaosAimockClientReplacementPayload {
    pub schema_version: String,
    pub campaign_id: String,
    pub scenario_id: String,
    pub universe: u64,
    pub phase_admission: ChaosAimockPhaseAdmission,
    pub generations: ChaosAimockGenerations,
    pub executor_fence: ChaosAimockExecutorFence,
    pub action_id: String,
    pub episode: u64,
    pub expected_prior_journal: ChaosAimockJournalPosition,
    pub provider_request_identity_sha256: String,
    pub old_attempt_ordinal: u64,
    pub old_attempt_identity: String,
    pub old_handler_identity: String,
    pub old_bound_client: ChaosAimockBoundClientIdentity,
    pub old_client_death_envelope_sha256: String,
    pub old_client_death_proof_sha256: String,
    /// Exact fsynced same-state death closure frame, not the death fact's pre-append position.
    pub old_death_committed_journal: ChaosAimockJournalPosition,
    pub client_binding_id: String,
    pub replacement_attempt_ordinal: u64,
    pub new_attempt_identity: String,
    pub new_handler_identity: String,
    pub new_bound_client: ChaosAimockBoundClientIdentity,
    pub witness_signer: ChaosAimockClientDeathWitnessSigner,
    pub freshness: ChaosAimockFreshnessBinding,
    pub expected_receiver: ChaosAimockReceiverIdentity,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ActionIdentityPayload {
    pub schema_version: String,
    pub campaign_id: String,
    pub scenario_id: String,
    pub action_id: String,
    pub episode: u64,
    pub phase: String,
    pub admission_head_sha256: String,
    pub root_generation: u64,
    pub storage_generation: Option<u64>,
    pub freshness_lease_id: String,
    pub freshness_lease_sha256: String,
    pub witness_validity_epoch: u64,
    pub capability_manifest_sha256: String,
    pub campaign_admission_sha256: String,
    pub phase_tuple: PhaseTuple,
    pub action_type: ActionType,
    pub expected_receiver: ReceiverIdentity,
    pub executor_term: u64,
    pub universe: u64,
    pub target: String,
    pub lease_holder_incarnation: String,
    pub lease_acquisition_id: String,
    pub lease_acquisition_token_sha256: String,
    pub evidence_template_sha256: String,
    pub binding_root_sha256: String,
    pub request_sha256: String,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct GenerationGrantRequestPayload {
    pub schema_version: String,
    pub campaign_id: String,
    pub universe: u64,
    pub pod_uid: String,
    pub namespace: String,
    pub service_account_name: String,
    pub container_name: String,
    pub ephemeral_public_key_base64: String,
    pub boot_nonce_base64: String,
    pub service_account_token_audience: String,
    pub service_account_token_sha256: String,
    pub request_id: String,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct NestedHostWitness {
    pub payload_base64: String,
    pub payload_sha256: String,
    pub key_id: String,
    pub signature_base64: String,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct GenerationGrantRequestContext {
    pub campaign_id: String,
    pub universe: u64,
    pub pod_uid: String,
    pub namespace: String,
    pub service_account_name: String,
    pub container_name: String,
    pub ephemeral_public_key_base64: String,
    pub boot_nonce_base64: String,
    pub request_id: String,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct GenerationGrantResponsePayload {
    pub schema_version: String,
    pub campaign_id: String,
    pub universe: u64,
    pub grant_id: String,
    pub request_id: String,
    pub pod_uid: String,
    pub container_name: String,
    pub ephemeral_public_key_base64: String,
    pub boot_nonce_base64: String,
    pub generation_epoch: u64,
    pub executor_term: u64,
    pub lease_holder_incarnation: String,
    pub lease_acquisition_id: String,
    pub lease_acquisition_token_sha256: String,
    pub request_sha256: String,
    pub grant_lifecycle_sha256: String,
    pub release_authorized_position: DurablePosition,
    pub state: GrantState,
    pub host_witness: NestedHostWitness,
}

#[derive(Debug, Deserialize, PartialEq, Eq)]
pub enum GrantState {
    ReleaseAuthorized,
    Prepared,
    Delivered,
    Consumed,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct DurablePosition {
    pub source_id: String,
    pub file_id: String,
    pub executor_term: u64,
    pub sequence: u64,
    pub offset: u64,
    pub record_sha256: String,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SpawnLeaseClockBinding {
    pub lease_id: String,
    pub digest_sha256: String,
    pub clock_id: String,
    pub boot_id: String,
    pub consume_epoch: u64,
    pub expires_at_ticks: u64,
    pub policy: String,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SpawnLeaseFileDescriptor {
    pub fd: u64,
    pub identity: String,
    pub sha256: String,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SpawnLeaseSingleUseRow {
    pub row_key: String,
    pub expected_state: String,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SpawnLeasePayload {
    pub schema_version: String,
    pub campaign_id: String,
    pub grant_id: String,
    pub spawn_lease_id: String,
    pub grant_consumed_sha256: String,
    pub release_manifest_sha256: String,
    pub machine_id: String,
    pub boot_id: String,
    pub node_id: String,
    pub host_incarnation: String,
    pub enrollment_epoch: u64,
    pub host_witness_signer_spki_sha256: String,
    pub freshness_lease: SpawnLeaseClockBinding,
    pub admission_head_sha256: String,
    pub witness_validity_epoch: u64,
    pub root_generation: u64,
    pub storage_generation: Option<u64>,
    pub executor_term: u64,
    pub monotonic_clock_id: String,
    pub consume_epoch: u64,
    pub executable_root_lease: SpawnLeaseClockBinding,
    pub container_id: String,
    pub launcher_fd: SpawnLeaseFileDescriptor,
    pub executable_fd: SpawnLeaseFileDescriptor,
    pub intended_child_identity: String,
    pub issued_position: DurablePosition,
    pub expires_at_ticks: u64,
    pub single_use_row: SpawnLeaseSingleUseRow,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct CredentialUnsealLeasePayload {
    pub schema_version: String,
    pub lease_id: String,
    pub campaign_id: String,
    pub ead_evidence_sha256: String,
    pub executor_pod_uid: String,
    pub canonical_container_id: String,
    pub root_generation: u64,
    pub admission_head_sha256: String,
    pub freshness_lease_sha256: String,
    pub credentialless_attestation_sha256: String,
    pub executor_epoch_admission_sha256: String,
    pub executor_epoch_admission_position: DurablePosition,
    pub token_audience: String,
    pub token_pod_uid: String,
    pub token_expires_at: String,
    pub token_response_sha256: String,
    pub generation_key_fingerprint_sha256: String,
    pub credential_state: String,
    pub receive_gate_state: String,
    pub cas_transition: String,
    pub issued_position: DurablePosition,
    pub consume_position: Option<DurablePosition>,
    pub release_position: Option<DurablePosition>,
    pub acknowledgement_state: String,
    pub ack_policy: String,
    pub crash_after_consume_outcome: String,
    pub executor_replacement_allowed: bool,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct HostWitnessPayload {
    pub schema_version: String,
    pub campaign_id: String,
    pub universe: u64,
    pub pod_uid: String,
    pub container_name: String,
    pub agent_incarnation_id: String,
    pub canonical_container_id: String,
    pub init_pid: u64,
    pub init_start_time_ticks: u64,
    pub boot_nonce_base64: String,
    pub ephemeral_public_key_base64: String,
    pub pod_resource_version: String,
    pub container_started_at: String,
    pub generation_epoch: u64,
    pub executor_term: u64,
    pub lease_holder_incarnation: String,
    pub lease_acquisition_id: String,
    pub lease_acquisition_token_sha256: String,
    pub request_sha256: String,
    pub witnessed_at: String,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ReceiverJournalPosition {
    pub file_id: String,
    pub sequence: u64,
    pub offset: u64,
    pub record_sha256: String,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ReceiverAttestationPayload {
    pub schema_version: String,
    pub campaign_id: String,
    pub scenario_id: String,
    pub universe: u64,
    pub episode: u64,
    pub phase: String,
    pub action_id: String,
    pub action_envelope_sha256: String,
    pub action_type: ActionType,
    pub executor_term: u64,
    pub admission_head_sha256: String,
    pub root_generation: u64,
    pub storage_generation: Option<u64>,
    pub freshness_lease_id: String,
    pub freshness_lease_sha256: String,
    pub witness_validity_epoch: u64,
    pub expected_receiver: AttestedReceiverIdentity,
    pub receiver_role: SignerRole,
    pub receiver_id: String,
    pub receiver_incarnation: String,
    pub lease_holder_incarnation: String,
    pub lease_acquisition_id: String,
    pub lease_acquisition_token_sha256: String,
    pub effect_sha256: String,
    pub request_sha256: String,
    pub result_sha256: String,
    pub journal: ReceiverJournalPosition,
    pub status: ReceiverStatus,
    pub observed_at_monotonic_ns: u64,
}

#[derive(Debug, Deserialize)]
pub enum ReceiverStatus {
    Accepted,
    Activated,
    Healed,
    Rejected,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ReceiverAttestationPayloadV2 {
    pub schema_version: String,
    pub campaign_id: String,
    pub scenario_id: String,
    pub universe: u64,
    pub phase_admission: ChaosAimockPhaseAdmission,
    pub generations: ChaosAimockGenerations,
    pub executor_fence: ChaosAimockExecutorFence,
    pub receiver: ChaosAimockReceiverIdentity,
    pub action_id: String,
    pub action_identity_sha256: String,
    pub action_envelope_sha256: String,
    pub control_request_sha256: String,
    pub provider_request_identity_sha256: Option<String>,
    pub witness_envelope_sha256: String,
    pub nonce: String,
    pub command_ordinal: u64,
    pub operation: ChaosAimockOperation,
    pub episode: u64,
    pub disposition: String,
    pub prior_journal: ChaosAimockJournalPosition,
    pub committed_journal: ChaosAimockJournalPosition,
    pub resulting_state: ChaosAimockEpisodeState,
    pub terminal_cause: Option<ChaosAimockTerminalCause>,
    pub persisted_result_sha256: String,
    pub command_record_sha256: String,
    pub freshness: ChaosAimockFreshnessBinding,
}

#[derive(Debug)]
pub enum ValidatedPayload {
    ActionIdentity(ActionIdentityPayload),
    ChaosAimockActionIdentity(Box<ActionIdentityPayloadV2>),
    ChaosAimockClientDeath(Box<ChaosAimockClientDeathPayload>),
    ChaosAimockClientReplacement(Box<ChaosAimockClientReplacementPayload>),
    ChaosAimockFreshnessLease(Box<ChaosAimockFreshnessLeasePayload>),
    ChaosAimockWitness(Box<ChaosAimockWitnessPayload>),
    GenerationGrantRequest(GenerationGrantRequestPayload),
    GenerationGrantResponse(GenerationGrantResponsePayload),
    ReceiverAttestation(ReceiverAttestationPayload),
    ChaosAimockReceiverAttestation(Box<ReceiverAttestationPayloadV2>),
    SpawnLease(Box<SpawnLeasePayload>),
}

#[derive(Debug)]
pub struct ValidatedEnvelope {
    envelope: SignedControlEnvelope,
    payload_bytes: Vec<u8>,
    payload: ValidatedPayload,
    host_witness: Option<HostWitnessPayload>,
    nested_host_witness_signer_spki_sha256: Option<String>,
    raw_bytes: Vec<u8>,
    signer_spki_sha256: String,
}

impl ValidatedEnvelope {
    pub fn envelope(&self) -> &SignedControlEnvelope {
        &self.envelope
    }
    pub fn payload_bytes(&self) -> &[u8] {
        &self.payload_bytes
    }
    pub fn payload(&self) -> &ValidatedPayload {
        &self.payload
    }
    pub fn host_witness(&self) -> Option<&HostWitnessPayload> {
        self.host_witness.as_ref()
    }
    pub fn nested_host_witness_signer_spki_sha256(&self) -> Option<&str> {
        self.nested_host_witness_signer_spki_sha256.as_deref()
    }
    pub fn raw_bytes(&self) -> &[u8] {
        &self.raw_bytes
    }
}

#[derive(Debug, PartialEq, Eq)]
pub struct WireError(String);

impl Display for WireError {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(&self.0)
    }
}

impl Error for WireError {}

fn parse_decimal(bytes: &[u8], start: usize, end: usize) -> Result<u32, WireError> {
    let digits = bytes.get(start..end).ok_or_else(|| {
        WireError(format!(
            "timestamp does not match {CANONICAL_RFC3339_GRAMMAR}"
        ))
    })?;
    if digits.iter().any(|byte| !byte.is_ascii_digit()) {
        return Err(WireError(format!(
            "timestamp does not match {CANONICAL_RFC3339_GRAMMAR}"
        )));
    }
    Ok(digits
        .iter()
        .fold(0_u32, |value, digit| value * 10 + u32::from(digit - b'0')))
}

fn is_gregorian_leap_year(year: u32) -> bool {
    year.is_multiple_of(4) && (!year.is_multiple_of(100) || year.is_multiple_of(400))
}

fn days_before_year(year: u32) -> i128 {
    let prior = i128::from(year - 1);
    365 * prior + prior / 4 - prior / 100 + prior / 400
}

pub fn parse_canonical_rfc3339_instant(value: &str) -> Result<i128, WireError> {
    let bytes = value.as_bytes();
    if bytes.len() < 20
        || bytes.get(4) != Some(&b'-')
        || bytes.get(7) != Some(&b'-')
        || bytes.get(10) != Some(&b'T')
        || bytes.get(13) != Some(&b':')
        || bytes.get(16) != Some(&b':')
    {
        return Err(WireError(format!(
            "timestamp does not match {CANONICAL_RFC3339_GRAMMAR}"
        )));
    }
    let year = parse_decimal(bytes, 0, 4)?;
    let month = parse_decimal(bytes, 5, 7)?;
    let day = parse_decimal(bytes, 8, 10)?;
    let hour = parse_decimal(bytes, 11, 13)?;
    let minute = parse_decimal(bytes, 14, 16)?;
    let second = parse_decimal(bytes, 17, 19)?;
    if year == 0 || month == 0 || month > 12 || hour > 23 || minute > 59 || second > 59 {
        return Err(WireError(format!(
            "timestamp does not match {CANONICAL_RFC3339_GRAMMAR}"
        )));
    }
    let month_lengths = [
        31_u32,
        if is_gregorian_leap_year(year) { 29 } else { 28 },
        31,
        30,
        31,
        30,
        31,
        31,
        30,
        31,
        30,
        31,
    ];
    if day == 0 || day > month_lengths[(month - 1) as usize] {
        return Err(WireError(
            "timestamp contains an impossible Gregorian date".to_owned(),
        ));
    }

    let mut cursor = 19;
    let mut fraction_nanoseconds = 0_i128;
    if bytes.get(cursor) == Some(&b'.') {
        cursor += 1;
        let fraction_start = cursor;
        while bytes.get(cursor).is_some_and(u8::is_ascii_digit) {
            cursor += 1;
        }
        let fraction_length = cursor - fraction_start;
        if !(1..=9).contains(&fraction_length) {
            return Err(WireError(format!(
                "timestamp does not match {CANONICAL_RFC3339_GRAMMAR}"
            )));
        }
        fraction_nanoseconds = i128::from(parse_decimal(bytes, fraction_start, cursor)?)
            * 10_i128.pow((9 - fraction_length) as u32);
    }

    let offset_seconds = match bytes.get(cursor) {
        Some(b'Z') if cursor + 1 == bytes.len() => 0_i128,
        Some(sign @ (b'+' | b'-')) if cursor + 6 == bytes.len() => {
            if bytes.get(cursor + 3) != Some(&b':') {
                return Err(WireError(format!(
                    "timestamp does not match {CANONICAL_RFC3339_GRAMMAR}"
                )));
            }
            let offset_hour = parse_decimal(bytes, cursor + 1, cursor + 3)?;
            let offset_minute = parse_decimal(bytes, cursor + 4, cursor + 6)?;
            if offset_hour > 23 || offset_minute > 59 {
                return Err(WireError(format!(
                    "timestamp does not match {CANONICAL_RFC3339_GRAMMAR}"
                )));
            }
            let magnitude = i128::from(offset_hour * 3600 + offset_minute * 60);
            if *sign == b'-' && magnitude == 0 {
                return Err(WireError(
                    "RFC3339 -00:00 denotes an unknown offset and cannot identify an authority instant"
                        .to_owned(),
                ));
            }
            if *sign == b'+' { magnitude } else { -magnitude }
        }
        _ => {
            return Err(WireError(format!(
                "timestamp does not match {CANONICAL_RFC3339_GRAMMAR}"
            )));
        }
    };
    let days_before_month: i128 = month_lengths[..(month - 1) as usize]
        .iter()
        .map(|days| i128::from(*days))
        .sum();
    let local_seconds = (days_before_year(year) + days_before_month + i128::from(day - 1)) * 86_400
        + i128::from(hour * 3600 + minute * 60 + second);
    let instant = (local_seconds - offset_seconds) * 1_000_000_000 + fraction_nanoseconds;
    let end_exclusive = days_before_year(10_000) * 86_400 * 1_000_000_000;
    if instant < 0 || instant >= end_exclusive {
        return Err(WireError(
            "timestamp offset normalizes outside years 0001-9999".to_owned(),
        ));
    }
    Ok(instant)
}

fn validate_schema(schema_source: &str, instance: &Value, label: &str) -> Result<(), WireError> {
    let schema: Value = serde_json::from_str(schema_source)
        .map_err(|error| WireError(format!("embedded {label} schema is malformed: {error}")))?;
    let validator = jsonschema::draft7::new(&schema)
        .map_err(|error| WireError(format!("embedded {label} schema cannot compile: {error}")))?;
    let errors: Vec<String> = validator
        .iter_errors(instance)
        .map(|error| format!("{} {error}", error.instance_path()))
        .collect();
    if errors.is_empty() {
        Ok(())
    } else {
        Err(WireError(format!(
            "{label} schema validation failed: {}",
            errors.join("; ")
        )))
    }
}

fn decode_canonical_base64(
    value: &str,
    field: &str,
    maximum_encoded_length: usize,
) -> Result<Vec<u8>, WireError> {
    if value.len() > maximum_encoded_length {
        return Err(WireError(format!("{field} exceeds its encoded size limit")));
    }
    let decoded = BASE64
        .decode(value)
        .map_err(|error| WireError(format!("{field} is malformed: {error}")))?;
    if BASE64.encode(&decoded) != value {
        return Err(WireError(format!("{field} is not canonical base64")));
    }
    Ok(decoded)
}

pub fn signing_preimage(
    schema_version: &str,
    protocol_version: u32,
    payload_type: PayloadType,
    key_id: &str,
    payload_bytes: &[u8],
) -> Vec<u8> {
    fn append_length_prefixed(preimage: &mut Vec<u8>, field: &[u8]) {
        let length = u32::try_from(field.len()).expect("signed envelope fields fit uint32 framing");
        preimage.extend_from_slice(&length.to_be_bytes());
        preimage.extend_from_slice(field);
    }

    let mut preimage = Vec::with_capacity(
        SIGNING_DOMAIN.len()
            + schema_version.len()
            + payload_type.wire_name().len()
            + key_id.len()
            + payload_bytes.len()
            + 20,
    );
    preimage.extend_from_slice(SIGNING_DOMAIN);
    append_length_prefixed(&mut preimage, schema_version.as_bytes());
    append_length_prefixed(&mut preimage, protocol_version.to_string().as_bytes());
    append_length_prefixed(&mut preimage, payload_type.wire_name().as_bytes());
    append_length_prefixed(&mut preimage, key_id.as_bytes());
    append_length_prefixed(&mut preimage, payload_bytes);
    preimage
}

pub fn chaos_aimock_signing_preimage(
    schema_version: &str,
    protocol_version: u32,
    payload_type: PayloadType,
    key_id: &str,
    payload_bytes: &[u8],
) -> Result<Vec<u8>, WireError> {
    if !matches!(
        payload_type,
        PayloadType::ActionIdentity
            | PayloadType::AimockClientDeath
            | PayloadType::AimockClientReplacement
            | PayloadType::AimockFreshnessLease
            | PayloadType::AimockWitness
            | PayloadType::ReceiverAttestation
    ) {
        return Err(WireError(
            "chaos-aimock signing preimages are defined only for registered chaos-aimock signed-control payloads"
                .to_owned(),
        ));
    }
    Ok(signing_preimage(
        schema_version,
        protocol_version,
        payload_type,
        key_id,
        payload_bytes,
    ))
}

fn assert_prime_order_point(encoded: &[u8], label: &str) -> Result<(), WireError> {
    let bytes: [u8; 32] = encoded
        .try_into()
        .map_err(|_| WireError(format!("{label} must contain exactly 32 bytes")))?;
    let point = CompressedEdwardsY(bytes)
        .decompress()
        .ok_or_else(|| WireError(format!("{label} is not a valid Edwards point")))?;
    if point.compress().to_bytes() != bytes {
        return Err(WireError(format!("{label} has a non-canonical encoding")));
    }
    if point.is_small_order() || !point.is_torsion_free() {
        return Err(WireError(format!(
            "{label} is small-order or outside the prime-order subgroup"
        )));
    }
    Ok(())
}

fn assert_canonical_signature(signature_bytes: &[u8]) -> Result<(), WireError> {
    assert_prime_order_point(&signature_bytes[..32], "Ed25519 signature R")?;
    const ED25519_GROUP_ORDER_LE: [u8; 32] = [
        0xed, 0xd3, 0xf5, 0x5c, 0x1a, 0x63, 0x12, 0x58, 0xd6, 0x9c, 0xf7, 0xa2, 0xde, 0xf9, 0xde,
        0x14, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x10,
    ];
    let scalar = &signature_bytes[32..];
    let scalar_is_canonical = (0..32)
        .rev()
        .find_map(|index| {
            (scalar[index] != ED25519_GROUP_ORDER_LE[index])
                .then(|| scalar[index] < ED25519_GROUP_ORDER_LE[index])
        })
        .unwrap_or(false);
    if scalar_is_canonical {
        Ok(())
    } else {
        Err(WireError(
            "Ed25519 signature scalar is non-canonical".to_owned(),
        ))
    }
}

struct PreparedKey {
    role: SignerRole,
    verifying_key: VerifyingKey,
    spki_sha256: String,
    receiver_id: Option<String>,
    receiver_incarnation: Option<String>,
    witness_id: Option<String>,
    witness_enrollment_id: Option<String>,
    witness_incarnation: Option<String>,
    witness_validity_epoch: Option<u64>,
}

type PreparedKeyring = BTreeMap<String, PreparedKey>;

fn prepare_keyring(trusted_keyring: &TrustedKeyring) -> Result<PreparedKeyring, WireError> {
    let mut prepared = BTreeMap::new();
    let mut key_owners: HashMap<[u8; 32], &str> = HashMap::new();
    for (key_id, entry) in trusted_keyring {
        let bytes = decode_canonical_base64(&entry.public_key_base64, "trusted public key", 44)?;
        let key_array: [u8; 32] = bytes.try_into().map_err(|_| {
            WireError(format!(
                "trusted public key {key_id} must contain exactly 32 bytes"
            ))
        })?;
        assert_prime_order_point(&key_array, &format!("trusted public key {key_id}"))?;
        if let Some(prior) = key_owners.insert(key_array, key_id) {
            return Err(WireError(format!(
                "trusted public key is duplicated by key IDs {prior} and {key_id}"
            )));
        }
        let verifying_key = VerifyingKey::from_bytes(&key_array).map_err(|error| {
            WireError(format!("trusted public key {key_id} is invalid: {error}"))
        })?;
        if verifying_key.is_weak() {
            return Err(WireError(format!(
                "trusted public key {key_id} is weak or small-order"
            )));
        }
        prepared.insert(
            key_id.clone(),
            PreparedKey {
                role: entry.role,
                verifying_key,
                spki_sha256: {
                    let mut spki =
                        hex::decode("302a300506032b6570032100").expect("fixed DER prefix");
                    spki.extend_from_slice(&key_array);
                    hex::encode(Sha256::digest(spki))
                },
                receiver_id: entry.receiver_id.clone(),
                receiver_incarnation: entry.receiver_incarnation.clone(),
                witness_id: entry.witness_id.clone(),
                witness_enrollment_id: entry.witness_enrollment_id.clone(),
                witness_incarnation: entry.witness_incarnation.clone(),
                witness_validity_epoch: entry.witness_validity_epoch,
            },
        );
    }
    Ok(prepared)
}

fn verify_signature(
    keyring: &PreparedKeyring,
    key_id: &str,
    required_role: SignerRole,
    preimage: &[u8],
    signature_base64: &str,
) -> Result<String, WireError> {
    let key = keyring
        .get(key_id)
        .ok_or_else(|| WireError(format!("unknown keyId: {key_id}")))?;
    if key.role != required_role {
        return Err(WireError(format!(
            "signer role mismatch for {key_id}: expected {required_role:?}, got {:?}",
            key.role
        )));
    }
    let signature_bytes = decode_canonical_base64(signature_base64, "signatureBase64", 88)?;
    if signature_bytes.len() != 64 {
        return Err(WireError(
            "signatureBase64 must contain exactly 64 signature bytes".to_owned(),
        ));
    }
    assert_canonical_signature(&signature_bytes)?;
    let signature = Signature::from_slice(&signature_bytes)
        .map_err(|error| WireError(format!("signature is malformed: {error}")))?;
    key.verifying_key
        .verify_strict(preimage, &signature)
        .map_err(|_| WireError("Ed25519 signature verification failed".to_owned()))?;
    Ok(key.spki_sha256.clone())
}

fn verify_grant_request_proof_of_possession(
    envelope: &SignedControlEnvelope,
    request: &GenerationGrantRequestPayload,
    payload_bytes: &[u8],
) -> Result<String, WireError> {
    let key_bytes = decode_canonical_base64(
        &request.ephemeral_public_key_base64,
        "ephemeralPublicKeyBase64",
        44,
    )?;
    let key_array: [u8; 32] = key_bytes.try_into().map_err(|_| {
        WireError("ephemeralPublicKeyBase64 must contain exactly 32 bytes".to_owned())
    })?;
    assert_prime_order_point(&key_array, "embedded ephemeral Ed25519 key")?;
    let verifying_key = VerifyingKey::from_bytes(&key_array).map_err(|error| {
        WireError(format!(
            "embedded ephemeral Ed25519 key is invalid: {error}"
        ))
    })?;
    if verifying_key.is_weak() {
        return Err(WireError(
            "embedded ephemeral Ed25519 key is weak or small-order".to_owned(),
        ));
    }
    let mut spki = hex::decode("302a300506032b6570032100").expect("fixed DER prefix");
    spki.extend_from_slice(&key_array);
    let spki_sha256 = hex::encode(Sha256::digest(spki));
    if envelope.key_id != format!("ed25519-spki-sha256:{spki_sha256}") {
        return Err(WireError(
            "generation grant request keyId must be the canonical embedded ephemeral key fingerprint"
                .to_owned(),
        ));
    }
    let signature_bytes =
        decode_canonical_base64(&envelope.signature_base64, "signatureBase64", 88)?;
    assert_canonical_signature(&signature_bytes)?;
    let signature = Signature::from_slice(&signature_bytes)
        .map_err(|error| WireError(format!("signature is malformed: {error}")))?;
    let preimage = signing_preimage(
        &envelope.schema_version,
        envelope.protocol_version,
        envelope.payload_type,
        &envelope.key_id,
        payload_bytes,
    );
    verifying_key
        .verify_strict(&preimage, &signature)
        .map_err(|_| WireError("generation grant request proof-of-possession failed".to_owned()))?;
    Ok(spki_sha256)
}

fn reject_noncanonical_json_numbers(bytes: &[u8]) -> Result<(), WireError> {
    const MAX_SAFE_INTEGER: i128 = 9_007_199_254_740_991;
    let mut index = 0;
    let mut in_string = false;
    let mut escaped = false;
    while index < bytes.len() {
        let byte = bytes[index];
        if in_string {
            if escaped {
                escaped = false;
            } else if byte == b'\\' {
                escaped = true;
            } else if byte == b'"' {
                in_string = false;
            }
            index += 1;
            continue;
        }
        if byte == b'"' {
            in_string = true;
            index += 1;
            continue;
        }
        if byte != b'-' && !byte.is_ascii_digit() {
            index += 1;
            continue;
        }
        let start = index;
        index += 1;
        while index < bytes.len() && !b",]}: \n\r\t".contains(&bytes[index]) {
            index += 1;
        }
        let token = std::str::from_utf8(&bytes[start..index])
            .map_err(|_| WireError("authority JSON number token is not ASCII".to_owned()))?;
        let digits = token.strip_prefix('-').unwrap_or(token);
        let canonical_lexeme = !digits.is_empty()
            && digits.bytes().all(|digit| digit.is_ascii_digit())
            && (digits == "0" || !digits.starts_with('0'))
            && token != "-0";
        if !canonical_lexeme {
            return Err(WireError(
                "authority JSON numbers must use canonical integer lexical form".to_owned(),
            ));
        }
        let integer = token.parse::<i128>().map_err(|_| {
            WireError("authority JSON integer exceeds the shared safe-integer range".to_owned())
        })?;
        if !(-MAX_SAFE_INTEGER..=MAX_SAFE_INTEGER).contains(&integer) {
            return Err(WireError(
                "authority JSON integers must be within the shared safe-integer range".to_owned(),
            ));
        }
    }
    Ok(())
}

fn parse_json_hex_quad(bytes: &[u8], start: usize) -> Option<u16> {
    let digits = bytes.get(start..start + 4)?;
    let mut value = 0_u16;
    for digit in digits {
        value = value.checked_mul(16)?;
        value = value.checked_add(match digit {
            b'0'..=b'9' => u16::from(digit - b'0'),
            b'a'..=b'f' => u16::from(digit - b'a' + 10),
            b'A'..=b'F' => u16::from(digit - b'A' + 10),
            _ => return None,
        })?;
    }
    Some(value)
}

fn reject_unpaired_json_surrogate_escapes(bytes: &[u8]) -> Result<(), WireError> {
    let mut index = 0;
    let mut in_string = false;
    while index < bytes.len() {
        match (in_string, bytes[index]) {
            (false, b'"') => {
                in_string = true;
                index += 1;
            }
            (false, _) => index += 1,
            (true, b'"') => {
                in_string = false;
                index += 1;
            }
            (true, b'\\') => {
                let Some(escape) = bytes.get(index + 1) else {
                    break;
                };
                if *escape != b'u' {
                    // Consuming both bytes ensures an escaped backslash before "uD800" stays literal.
                    index += 2;
                    continue;
                }
                let Some(code_unit) = parse_json_hex_quad(bytes, index + 2) else {
                    index += 2;
                    continue;
                };
                if (0xD800..=0xDBFF).contains(&code_unit) {
                    let pair_start = index + 6;
                    let low = if bytes.get(pair_start) == Some(&b'\\')
                        && bytes.get(pair_start + 1) == Some(&b'u')
                    {
                        parse_json_hex_quad(bytes, pair_start + 2)
                    } else {
                        None
                    };
                    if !matches!(low, Some(0xDC00..=0xDFFF)) {
                        return Err(WireError(
                            "authority JSON contains an unpaired high UTF-16 surrogate escape"
                                .to_owned(),
                        ));
                    }
                    index += 12;
                } else if (0xDC00..=0xDFFF).contains(&code_unit) {
                    return Err(WireError(
                        "authority JSON contains an unpaired low UTF-16 surrogate escape"
                            .to_owned(),
                    ));
                } else {
                    index += 6;
                }
            }
            (true, _) => index += 1,
        }
    }
    Ok(())
}

fn assert_authority_raw_json_lexemes(bytes: &[u8]) -> Result<(), WireError> {
    reject_noncanonical_json_numbers(bytes)?;
    reject_unpaired_json_surrogate_escapes(bytes)
}

/// Parity-only raw authority lexer used by shared TypeScript/Rust embedded JSON vectors.
pub fn validate_authority_raw_json_lexemes_for_parity(bytes: &[u8]) -> Result<(), WireError> {
    assert_authority_raw_json_lexemes(bytes)?;
    serde_json::from_slice::<Value>(bytes)
        .map_err(|error| WireError(format!("authority JSON is not strict JSON: {error}")))?;
    Ok(())
}

fn assert_spawn_lease_payload_semantics(spawn: &SpawnLeasePayload) -> Result<(), WireError> {
    if spawn.freshness_lease.policy != "MustBeFreshAtConsume"
        || spawn.executable_root_lease.policy != "FinalExecutableRoot"
        || spawn.freshness_lease.clock_id != spawn.monotonic_clock_id
        || spawn.executable_root_lease.clock_id != spawn.monotonic_clock_id
        || spawn.freshness_lease.boot_id != spawn.boot_id
        || spawn.executable_root_lease.boot_id != spawn.boot_id
        || spawn.freshness_lease.consume_epoch != spawn.consume_epoch
        || spawn.executable_root_lease.consume_epoch != spawn.consume_epoch
        || spawn.issued_position.executor_term != spawn.executor_term
    {
        return Err(WireError(
            "spawn lease fields do not bind one policy, clock, boot, consume epoch, and executor term"
                .to_owned(),
        ));
    }
    Ok(())
}

#[derive(Clone, Copy)]
enum PayloadSchemaMode {
    Legacy,
    ProductionAimock,
}

fn parse_u64_decimal(value: &str, field: &str) -> Result<u64, WireError> {
    let canonical = !value.is_empty()
        && value.bytes().all(|byte| byte.is_ascii_digit())
        && (value == "0" || !value.starts_with('0'));
    if !canonical {
        return Err(WireError(format!(
            "{field} must be an exact canonical unsigned decimal"
        )));
    }
    value
        .parse::<u64>()
        .map_err(|_| WireError(format!("{field} exceeds uint64")))
}

trait AimockPosition {
    fn file_identity(&self) -> &ChaosAimockJournalFileIdentity;
    fn sequence(&self) -> u64;
    fn start_offset(&self) -> &str;
    fn end_offset(&self) -> &str;
    fn framed_length(&self) -> u64;
    fn frame_digest(&self) -> &str;
    fn head_digest(&self) -> &str;
    fn episode_state(&self) -> Option<ChaosAimockEpisodeState> {
        None
    }
}

impl AimockPosition for ChaosAimockDurablePosition {
    fn file_identity(&self) -> &ChaosAimockJournalFileIdentity {
        &self.file_identity
    }
    fn sequence(&self) -> u64 {
        self.sequence
    }
    fn start_offset(&self) -> &str {
        &self.start_offset
    }
    fn end_offset(&self) -> &str {
        &self.end_offset
    }
    fn framed_length(&self) -> u64 {
        self.framed_length
    }
    fn frame_digest(&self) -> &str {
        &self.frame_digest
    }
    fn head_digest(&self) -> &str {
        &self.head_digest
    }
}

impl AimockPosition for ChaosAimockJournalPosition {
    fn file_identity(&self) -> &ChaosAimockJournalFileIdentity {
        &self.file_identity
    }
    fn sequence(&self) -> u64 {
        self.sequence
    }
    fn start_offset(&self) -> &str {
        &self.start_offset
    }
    fn end_offset(&self) -> &str {
        &self.end_offset
    }
    fn framed_length(&self) -> u64 {
        self.framed_length
    }
    fn frame_digest(&self) -> &str {
        &self.frame_digest
    }
    fn head_digest(&self) -> &str {
        &self.head_digest
    }
    fn episode_state(&self) -> Option<ChaosAimockEpisodeState> {
        Some(self.episode_state)
    }
}

fn assert_aimock_position(
    position: &impl AimockPosition,
    label: &str,
    allow_genesis: bool,
) -> Result<(), WireError> {
    parse_u64_decimal(
        &position.file_identity().device,
        &format!("{label}.fileIdentity.device"),
    )?;
    parse_u64_decimal(
        &position.file_identity().inode,
        &format!("{label}.fileIdentity.inode"),
    )?;
    let start = parse_u64_decimal(position.start_offset(), &format!("{label}.startOffset"))?;
    let end = parse_u64_decimal(position.end_offset(), &format!("{label}.endOffset"))?;
    if position.sequence() == 0 {
        if !allow_genesis
            || start != 0
            || end != 0
            || position.framed_length() != 0
            || position.frame_digest() != "0".repeat(64)
            || position.head_digest() != "0".repeat(64)
            || matches!(position.episode_state(), Some(state) if state != ChaosAimockEpisodeState::NoEpisode)
        {
            return Err(WireError(format!(
                "{label} has an invalid genesis position"
            )));
        }
        return Ok(());
    }
    if position.framed_length() == 0 || end <= start || end - start != position.framed_length() {
        return Err(WireError(format!(
            "{label} offsets must satisfy endOffset - startOffset = framedLength"
        )));
    }
    Ok(())
}

fn assert_aimock_episode_position(
    position: &ChaosAimockJournalPosition,
    label: &str,
    allow_genesis: bool,
) -> Result<(), WireError> {
    assert_aimock_position(position, label, allow_genesis)?;
    if position.journal_id != CHAOS_AIMOCK_EPISODE_JOURNAL_ID {
        return Err(WireError(format!(
            "{label}.journalId must be {CHAOS_AIMOCK_EPISODE_JOURNAL_ID}"
        )));
    }
    Ok(())
}

fn same_aimock_stream(
    left: &ChaosAimockJournalPosition,
    right: &ChaosAimockJournalPosition,
) -> bool {
    left.journal_id == right.journal_id && left.file_identity == right.file_identity
}

fn assert_contiguous_aimock_append(
    prior: &ChaosAimockJournalPosition,
    committed: &ChaosAimockJournalPosition,
) -> Result<(), WireError> {
    assert_aimock_episode_position(prior, "priorJournal", true)?;
    assert_aimock_episode_position(committed, "committedJournal", false)?;
    if !same_aimock_stream(prior, committed)
        || committed.sequence
            != prior.sequence.checked_add(1).ok_or_else(|| {
                WireError("prior journal sequence cannot advance without overflow".to_owned())
            })?
        || committed.start_offset != prior.end_offset
    {
        return Err(WireError(
            "committed journal position must be the next contiguous append on the exact configured device/inode stream"
                .to_owned(),
        ));
    }
    Ok(())
}

fn assert_distinct_contiguous_append(
    prior: &ChaosAimockJournalPosition,
    committed: &ChaosAimockJournalPosition,
    label: &str,
) -> Result<(), WireError> {
    assert_contiguous_aimock_append(prior, committed)?;
    let zero = "0".repeat(64);
    if committed.frame_digest == zero
        || committed.head_digest == zero
        || committed.frame_digest == committed.head_digest
        || committed.frame_digest == prior.frame_digest
        || committed.head_digest == prior.head_digest
    {
        return Err(WireError(format!(
            "{label} must be a distinct nonzero contiguous episode frame"
        )));
    }
    Ok(())
}

fn assert_same_state_closure_append(
    prior: &ChaosAimockJournalPosition,
    committed: &ChaosAimockJournalPosition,
    label: &str,
) -> Result<(), WireError> {
    assert_distinct_contiguous_append(prior, committed, label)?;
    if committed.episode_state != prior.episode_state {
        return Err(WireError(format!(
            "{label} must preserve the episode state"
        )));
    }
    Ok(())
}

fn assert_bound_client_identity(
    identity: &ChaosAimockBoundClientIdentity,
    label: &str,
) -> Result<(), WireError> {
    let process = &identity.process_identity;
    parse_u64_decimal(
        &process.start_ticks,
        &format!("{label}.processIdentity.startTicks"),
    )?;
    parse_u64_decimal(
        &process.executable_device,
        &format!("{label}.processIdentity.executableDevice"),
    )?;
    parse_u64_decimal(
        &process.executable_inode,
        &format!("{label}.processIdentity.executableInode"),
    )?;
    parse_u64_decimal(
        &process.executable_size,
        &format!("{label}.processIdentity.executableSize"),
    )?;
    if process.verified_container_id != identity.canonical_container_id {
        return Err(WireError(format!(
            "{label} process and Pod binding must use the same exact canonical container identity"
        )));
    }
    Ok(())
}

fn decode_bound_canonical_json(
    encoded: &str,
    digest: &str,
    label: &str,
    maximum_decoded_bytes: usize,
) -> Result<(Vec<u8>, Value), WireError> {
    let maximum_encoded_length = 4 * maximum_decoded_bytes.div_ceil(3);
    let bytes =
        decode_canonical_base64(encoded, &format!("{label}Base64"), maximum_encoded_length)?;
    if bytes.len() > maximum_decoded_bytes {
        return Err(WireError(format!("{label} exceeds its decoded size limit")));
    }
    if sha256_hex(&bytes) != digest {
        return Err(WireError(format!(
            "{label} digest does not match its exact decoded bytes"
        )));
    }
    assert_authority_raw_json_lexemes(&bytes)?;
    let value: Value = serde_json::from_slice(&bytes)
        .map_err(|error| WireError(format!("{label} is not strict JSON: {error}")))?;
    if canonical_value(&value).as_bytes() != bytes {
        return Err(WireError(format!(
            "{label} must be exact canonical JSON bytes"
        )));
    }
    Ok((bytes, value))
}

fn assert_arm_spec_semantics(request: &ChaosAimockControlRequestV2) -> Result<(), WireError> {
    match (request.operation, request.arm_spec.as_ref()) {
        (ChaosAimockOperation::ArmLatch, Some(arm_spec)) => {
            decode_bound_canonical_json(
                &arm_spec.matcher_bytes_base64,
                &arm_spec.matcher_sha256,
                "armSpec.matcherBytes",
                MAX_CHAOS_AIMOCK_MATCHER_BYTES,
            )?;
            decode_bound_canonical_json(
                &arm_spec.response_script_bytes_base64,
                &arm_spec.response_script_sha256,
                "armSpec.responseScriptBytes",
                MAX_CHAOS_AIMOCK_RESPONSE_SCRIPT_BYTES,
            )?;
            assert_bound_client_identity(&arm_spec.bound_client, "armSpec.boundClient")
        }
        (ChaosAimockOperation::ArmLatch, None) => {
            Err(WireError("ArmLatch requires an exact armSpec".to_owned()))
        }
        (_, None) => Ok(()),
        (_, Some(_)) => Err(WireError(
            "ReleaseLatch and AbortLatch armSpec must be null".to_owned(),
        )),
    }
}

fn arm_spec_sha256(arm_spec: &ChaosAimockArmSpec) -> Result<String, WireError> {
    let value = serde_json::to_value(arm_spec)
        .map_err(|error| WireError(format!("failed to serialize armSpec: {error}")))?;
    Ok(sha256_hex(canonical_value(&value).as_bytes()))
}

fn assert_freshness_binding(
    freshness: &ChaosAimockFreshnessBinding,
    generations: &ChaosAimockGenerations,
    receiver: &ChaosAimockReceiverIdentity,
) -> Result<(), WireError> {
    assert_aimock_position(
        &freshness.persisted_head_position,
        "freshness.persistedHeadPosition",
        false,
    )?;
    parse_u64_decimal(&freshness.max_age_ns, "freshness.maxAgeNs")?;
    if freshness.root_generation != generations.root_generation
        || freshness.revocation_epoch != generations.revocation_epoch
        || freshness.receiver_incarnation != receiver.incarnation
    {
        return Err(WireError(
            "freshness binding must match the exact root, revocation, and receiver incarnation"
                .to_owned(),
        ));
    }
    Ok(())
}

fn assert_freshness_lease_semantics(
    lease: &ChaosAimockFreshnessLeasePayload,
) -> Result<(), WireError> {
    let issued = parse_u64_decimal(
        &lease.issued_at_monotonic_ns,
        "freshness lease issuedAtMonotonicNs",
    )?;
    let deadline = parse_u64_decimal(
        &lease.deadline_monotonic_ns,
        "freshness lease deadlineMonotonicNs",
    )?;
    let max_age = parse_u64_decimal(&lease.max_age_ns, "freshness lease maxAgeNs")?;
    assert_aimock_position(
        &lease.persisted_head_position,
        "freshness lease persistedHeadPosition",
        false,
    )?;
    if max_age == 0 || deadline <= issued || deadline - issued > max_age {
        return Err(WireError(
            "freshness lease deadline must be positive and bounded by maxAgeNs".to_owned(),
        ));
    }
    Ok(())
}

fn assert_aimock_prior_state(
    operation: ChaosAimockOperation,
    prior_state: ChaosAimockEpisodeState,
    provider_request_identity_sha256: Option<&str>,
) -> Result<(), WireError> {
    let legal = match operation {
        ChaosAimockOperation::ArmLatch => prior_state == ChaosAimockEpisodeState::NoEpisode,
        ChaosAimockOperation::ReleaseLatch => prior_state == ChaosAimockEpisodeState::Held,
        ChaosAimockOperation::AbortLatch => matches!(
            prior_state,
            ChaosAimockEpisodeState::Armed
                | ChaosAimockEpisodeState::Held
                | ChaosAimockEpisodeState::ReleaseAuthorized
        ),
    };
    if !legal {
        return Err(WireError(format!(
            "{operation:?} is not legal from prior episode state {prior_state:?}"
        )));
    }
    let provider_known = matches!(
        prior_state,
        ChaosAimockEpisodeState::Held | ChaosAimockEpisodeState::ReleaseAuthorized
    );
    if provider_known != provider_request_identity_sha256.is_some() {
        return Err(WireError(
            "provider request identity must be non-null if and only if the exact prior state has locked it"
                .to_owned(),
        ));
    }
    Ok(())
}

fn expected_aimock_proof(operation: ChaosAimockOperation) -> &'static str {
    match operation {
        ChaosAimockOperation::ArmLatch => "ArmLatchWitness",
        ChaosAimockOperation::ReleaseLatch => "ReleaseLatchWitness",
        ChaosAimockOperation::AbortLatch => "AbortLatchWitness",
    }
}

fn assert_action_identity_v2_semantics(action: &ActionIdentityPayloadV2) -> Result<(), WireError> {
    assert_aimock_episode_position(&action.expected_prior_journal, "expectedPriorJournal", true)?;
    assert_freshness_binding(
        &action.freshness,
        &action.generations,
        &action.expected_receiver,
    )?;
    if action.witness.proof_type != expected_aimock_proof(action.operation) {
        return Err(WireError(
            "witness proofType must match the exact latch operation".to_owned(),
        ));
    }
    if (action.operation == ChaosAimockOperation::ArmLatch)
        != action.witness.arm_spec_sha256.is_some()
    {
        return Err(WireError(
            "action witness armSpec digest must be non-null exactly for ArmLatch".to_owned(),
        ));
    }
    if action.witness.validity_epoch != action.freshness.witness_validity_epoch {
        return Err(WireError(
            "witness validity epoch must match the direct-runner freshness lease".to_owned(),
        ));
    }
    assert_aimock_prior_state(
        action.operation,
        action.expected_prior_journal.episode_state,
        action.provider_request_identity_sha256.as_deref(),
    )
}

fn assert_aimock_witness_semantics(witness: &ChaosAimockWitnessPayload) -> Result<(), WireError> {
    assert_aimock_episode_position(
        &witness.expected_prior_journal,
        "witness.expectedPriorJournal",
        true,
    )?;
    assert_freshness_binding(
        &witness.freshness,
        &witness.generations,
        &witness.expected_receiver,
    )?;
    if witness.proof_type != expected_aimock_proof(witness.operation)
        || witness.validity_epoch != witness.freshness.witness_validity_epoch
    {
        return Err(WireError(
            "witness proof and validity epoch must match its exact operation and freshness lease"
                .to_owned(),
        ));
    }
    let arm_witness = witness.operation == ChaosAimockOperation::ArmLatch;
    if arm_witness != witness.arm_spec_sha256.is_some()
        || arm_witness != witness.bound_client.is_some()
    {
        return Err(WireError(
            "ArmLatch witness alone must bind non-null armSpec digest and bound client identity"
                .to_owned(),
        ));
    }
    if let Some(bound_client) = witness.bound_client.as_ref() {
        assert_bound_client_identity(bound_client, "witness.boundClient")?;
    }
    assert_aimock_prior_state(
        witness.operation,
        witness.expected_prior_journal.episode_state,
        witness.provider_request_identity_sha256.as_deref(),
    )
}

fn assert_client_death_payload_semantics(
    death: &ChaosAimockClientDeathPayload,
) -> Result<(), WireError> {
    assert_aimock_episode_position(
        &death.expected_prior_journal,
        "client death expectedPriorJournal",
        false,
    )?;
    if !matches!(
        death.expected_prior_journal.episode_state,
        ChaosAimockEpisodeState::Armed
            | ChaosAimockEpisodeState::Held
            | ChaosAimockEpisodeState::ReleaseAuthorized
            | ChaosAimockEpisodeState::DeliveryStarted
    ) {
        return Err(WireError(
            "client death requires an Armed or live attempt position".to_owned(),
        ));
    }
    let before_attempt =
        death.expected_prior_journal.episode_state == ChaosAimockEpisodeState::Armed;
    if before_attempt {
        if death.attempt_ordinal != 0
            || death.attempt_identity.is_some()
            || death.handler_identity.is_some()
            || death.provider_request_identity_sha256.is_some()
        {
            return Err(WireError(
                "Armed client death requires attempt ordinal zero and null attempt, handler, and provider identities".to_owned(),
            ));
        }
    } else if death.attempt_ordinal == 0
        || death.attempt_identity.is_none()
        || death.handler_identity.is_none()
        || death.provider_request_identity_sha256.is_none()
    {
        return Err(WireError(
            "attempt-state client death requires positive ordinal and non-null attempt, handler, and provider identities".to_owned(),
        ));
    }
    assert_freshness_binding(
        &death.freshness,
        &death.generations,
        &death.expected_receiver,
    )?;
    if death.witness_signer.validity_epoch != death.freshness.witness_validity_epoch {
        return Err(WireError(
            "client death witness validity epoch must match direct-runner freshness".to_owned(),
        ));
    }
    assert_bound_client_identity(&death.bound_client, "clientDeath.boundClient")?;
    let (proof_bytes, _) = decode_bound_canonical_json(
        &death.death_proof_base64,
        &death.death_proof_sha256,
        "clientDeath.deathProof",
        MAX_CHAOS_AIMOCK_DEATH_PROOF_BYTES,
    )?;
    let proof = parse_canonical_record(
        &proof_bytes,
        "canonical chaos-aimock client-death proof",
        &AIMOCK_CLIENT_DEATH_PROOF_FIELDS,
    )?;
    if require_value(&proof, "schemaVersion", "client-death proof")?
        != "chaos.aimock-client-death-proof/v1"
    {
        return Err(WireError(
            "client-death proof has the wrong schemaVersion".to_owned(),
        ));
    }
    assert_record_binding(
        &proof,
        "campaignId",
        &death.campaign_id,
        "client-death proof campaign",
    )?;
    assert_record_binding(
        &proof,
        "scenarioId",
        &death.scenario_id,
        "client-death proof scenario",
    )?;
    assert_record_binding(
        &proof,
        "universe",
        &death.universe,
        "client-death proof universe",
    )?;
    assert_record_binding(
        &proof,
        "actionId",
        &death.action_id,
        "client-death proof action",
    )?;
    assert_record_binding(
        &proof,
        "episode",
        &death.episode,
        "client-death proof episode",
    )?;
    assert_record_binding(
        &proof,
        "deathOutcome",
        &death.death_outcome,
        "client-death proof outcome",
    )?;
    assert_record_binding(
        &proof,
        "attemptOrdinal",
        &death.attempt_ordinal,
        "client-death proof attempt ordinal",
    )?;
    assert_record_binding(
        &proof,
        "attemptIdentity",
        &death.attempt_identity,
        "client-death proof attempt identity",
    )?;
    assert_record_binding(
        &proof,
        "handlerIdentity",
        &death.handler_identity,
        "client-death proof handler identity",
    )?;
    assert_record_binding(
        &proof,
        "providerRequestIdentitySha256",
        &death.provider_request_identity_sha256,
        "client-death proof provider request identity",
    )?;
    assert_record_binding(
        &proof,
        "phaseAdmission",
        &death.phase_admission,
        "client-death proof phase admission",
    )?;
    assert_record_binding(
        &proof,
        "generations",
        &death.generations,
        "client-death proof generations",
    )?;
    assert_record_binding(
        &proof,
        "executorFence",
        &death.executor_fence,
        "client-death proof executor fence",
    )?;
    assert_record_binding(
        &proof,
        "expectedPriorJournal",
        &death.expected_prior_journal,
        "client-death proof prior journal",
    )?;
    assert_record_binding(
        &proof,
        "boundClient",
        &death.bound_client,
        "client-death proof bound client",
    )?;
    assert_record_binding(
        &proof,
        "freshness",
        &death.freshness,
        "client-death proof freshness",
    )?;
    assert_record_binding(
        &proof,
        "expectedReceiver",
        &death.expected_receiver,
        "client-death proof receiver",
    )
}

fn assert_client_replacement_payload_semantics(
    replacement: &ChaosAimockClientReplacementPayload,
) -> Result<(), WireError> {
    assert_aimock_episode_position(
        &replacement.expected_prior_journal,
        "client replacement expectedPriorJournal",
        false,
    )?;
    assert_aimock_episode_position(
        &replacement.old_death_committed_journal,
        "client replacement oldDeathCommittedJournal",
        false,
    )?;
    if replacement.expected_prior_journal.episode_state
        != ChaosAimockEpisodeState::ReleaseAuthorized
    {
        return Err(WireError(
            "client replacement requires the exact ReleaseAuthorized prior position".to_owned(),
        ));
    }
    if replacement.old_attempt_ordinal != 1 || replacement.replacement_attempt_ordinal != 2 {
        return Err(WireError(
            "client replacement must close attempt 1 and authorize exactly attempt 2".to_owned(),
        ));
    }
    assert_freshness_binding(
        &replacement.freshness,
        &replacement.generations,
        &replacement.expected_receiver,
    )?;
    if replacement.witness_signer.validity_epoch != replacement.freshness.witness_validity_epoch {
        return Err(WireError(
            "client replacement witness validity epoch must match direct-runner freshness"
                .to_owned(),
        ));
    }
    assert_bound_client_identity(
        &replacement.old_bound_client,
        "clientReplacement.oldBoundClient",
    )?;
    assert_bound_client_identity(
        &replacement.new_bound_client,
        "clientReplacement.newBoundClient",
    )?;
    if replacement.client_binding_id != replacement.old_bound_client.client_binding_id
        || replacement.client_binding_id != replacement.new_bound_client.client_binding_id
    {
        return Err(WireError(
            "client replacement must preserve the exact Arm clientBindingId".to_owned(),
        ));
    }
    if replacement.new_bound_client.client_incarnation
        == replacement.old_bound_client.client_incarnation
        || replacement.new_bound_client.process_identity
            == replacement.old_bound_client.process_identity
    {
        return Err(WireError(
            "client replacement requires a new client incarnation and a different complete process identity"
                .to_owned(),
        ));
    }
    if replacement.new_attempt_identity == replacement.old_attempt_identity
        || replacement.new_handler_identity == replacement.old_handler_identity
    {
        return Err(WireError(
            "replacement attempt and handler identities must differ from closed attempt 1"
                .to_owned(),
        ));
    }
    Ok(())
}

fn assert_terminal_cause(
    state: ChaosAimockEpisodeState,
    cause: Option<ChaosAimockTerminalCause>,
) -> Result<(), WireError> {
    let legal = match state {
        ChaosAimockEpisodeState::Delivered => {
            cause == Some(ChaosAimockTerminalCause::ResponseFlushed)
        }
        ChaosAimockEpisodeState::Aborted => {
            cause == Some(ChaosAimockTerminalCause::SignedAbortBeforeDelivery)
        }
        ChaosAimockEpisodeState::Abandoned => matches!(
            cause,
            Some(
                ChaosAimockTerminalCause::UpstreamFailedBeforeDelivery
                    | ChaosAimockTerminalCause::ClientLostBeforeDelivery
                    | ChaosAimockTerminalCause::ServiceShutdownBeforeDelivery
                    | ChaosAimockTerminalCause::CrashRecoveredBeforeDelivery
                    | ChaosAimockTerminalCause::AuthorityRevokedBeforeDelivery
            )
        ),
        ChaosAimockEpisodeState::DeliveryAmbiguous => matches!(
            cause,
            Some(
                ChaosAimockTerminalCause::UpstreamFailedAfterDeliveryStarted
                    | ChaosAimockTerminalCause::ClientLostAfterDeliveryStarted
                    | ChaosAimockTerminalCause::ServiceShutdownAfterDeliveryStarted
                    | ChaosAimockTerminalCause::CrashRecoveredAfterDeliveryStarted
                    | ChaosAimockTerminalCause::AuthorityRevokedAfterDeliveryStarted
            )
        ),
        _ => cause.is_none(),
    };
    if !legal {
        return Err(WireError(
            "terminal cause does not match the resulting episode state".to_owned(),
        ));
    }
    Ok(())
}

fn assert_receiver_attestation_v2_semantics(
    attestation: &ReceiverAttestationPayloadV2,
) -> Result<(), WireError> {
    assert_freshness_binding(
        &attestation.freshness,
        &attestation.generations,
        &attestation.receiver,
    )?;
    assert_aimock_prior_state(
        attestation.operation,
        attestation.prior_journal.episode_state,
        attestation.provider_request_identity_sha256.as_deref(),
    )?;
    assert_contiguous_aimock_append(&attestation.prior_journal, &attestation.committed_journal)?;
    if attestation.disposition != "CommittedNew" {
        return Err(WireError(
            "receiver attestation disposition must identify the original committed command"
                .to_owned(),
        ));
    }
    let expected_state = match attestation.operation {
        ChaosAimockOperation::ArmLatch => ChaosAimockEpisodeState::Armed,
        ChaosAimockOperation::ReleaseLatch => ChaosAimockEpisodeState::ReleaseAuthorized,
        ChaosAimockOperation::AbortLatch => ChaosAimockEpisodeState::AbortAuthorized,
    };
    if attestation.resulting_state != expected_state
        || attestation.committed_journal.episode_state != attestation.resulting_state
    {
        return Err(WireError(
            "receiver result and committed journal state must match the latch operation".to_owned(),
        ));
    }
    assert_terminal_cause(attestation.resulting_state, attestation.terminal_cause)
}

fn parse_payload_value(
    payload_type: PayloadType,
    bytes: &[u8],
    mode: PayloadSchemaMode,
) -> Result<(Value, ValidatedPayload), WireError> {
    assert_authority_raw_json_lexemes(bytes)?;
    let value: Value = serde_json::from_slice(bytes).map_err(|error| {
        WireError(format!(
            "{} payload is not strict JSON: {error}",
            payload_type.wire_name()
        ))
    })?;
    if (matches!(mode, PayloadSchemaMode::ProductionAimock)
        || matches!(
            payload_type,
            PayloadType::AimockClientDeath
                | PayloadType::AimockClientReplacement
                | PayloadType::AimockFreshnessLease
                | PayloadType::AimockWitness
        ))
        && matches!(
            payload_type,
            PayloadType::ActionIdentity
                | PayloadType::AimockClientDeath
                | PayloadType::AimockClientReplacement
                | PayloadType::AimockFreshnessLease
                | PayloadType::AimockWitness
                | PayloadType::ReceiverAttestation
        )
        && canonical_value(&value).as_bytes() != bytes
    {
        return Err(WireError(format!(
            "{} payload must be exact canonical JSON bytes",
            payload_type.wire_name()
        )));
    }
    let schema = match (mode, payload_type) {
        (PayloadSchemaMode::ProductionAimock, PayloadType::ActionIdentity) => AIMOCK_ACTION_SCHEMA,
        (_, PayloadType::AimockFreshnessLease) => AIMOCK_FRESHNESS_SCHEMA,
        (_, PayloadType::AimockWitness) => AIMOCK_WITNESS_SCHEMA,
        (PayloadSchemaMode::ProductionAimock, PayloadType::ReceiverAttestation) => {
            AIMOCK_RECEIVER_SCHEMA
        }
        _ => payload_type.schema(),
    };
    validate_schema(schema, &value, payload_type.wire_name())?;
    let typed = match (mode, payload_type) {
        (PayloadSchemaMode::ProductionAimock, PayloadType::ActionIdentity) => {
            let action: ActionIdentityPayloadV2 =
                serde_json::from_value(value.clone()).map_err(|error| {
                    WireError(format!("action-identity/v2 typed parsing failed: {error}"))
                })?;
            assert_action_identity_v2_semantics(&action)?;
            ValidatedPayload::ChaosAimockActionIdentity(Box::new(action))
        }
        (_, PayloadType::AimockClientDeath) => {
            let death: ChaosAimockClientDeathPayload = serde_json::from_value(value.clone())
                .map_err(|error| {
                    WireError(format!(
                        "aimock-client-death/v1 typed parsing failed: {error}"
                    ))
                })?;
            assert_client_death_payload_semantics(&death)?;
            ValidatedPayload::ChaosAimockClientDeath(Box::new(death))
        }
        (_, PayloadType::AimockClientReplacement) => {
            let replacement: ChaosAimockClientReplacementPayload =
                serde_json::from_value(value.clone()).map_err(|error| {
                    WireError(format!(
                        "aimock-client-replacement/v1 typed parsing failed: {error}"
                    ))
                })?;
            assert_client_replacement_payload_semantics(&replacement)?;
            ValidatedPayload::ChaosAimockClientReplacement(Box::new(replacement))
        }
        (_, PayloadType::AimockFreshnessLease) => {
            let lease: ChaosAimockFreshnessLeasePayload = serde_json::from_value(value.clone())
                .map_err(|error| {
                    WireError(format!(
                        "aimock-freshness-lease/v1 typed parsing failed: {error}"
                    ))
                })?;
            assert_freshness_lease_semantics(&lease)?;
            ValidatedPayload::ChaosAimockFreshnessLease(Box::new(lease))
        }
        (_, PayloadType::AimockWitness) => {
            let witness: ChaosAimockWitnessPayload = serde_json::from_value(value.clone())
                .map_err(|error| {
                    WireError(format!("aimock-witness/v2 typed parsing failed: {error}"))
                })?;
            assert_aimock_witness_semantics(&witness)?;
            ValidatedPayload::ChaosAimockWitness(Box::new(witness))
        }
        (PayloadSchemaMode::ProductionAimock, PayloadType::ReceiverAttestation) => {
            let attestation: ReceiverAttestationPayloadV2 = serde_json::from_value(value.clone())
                .map_err(|error| {
                WireError(format!(
                    "receiver-attestation/v2 typed parsing failed: {error}"
                ))
            })?;
            assert_receiver_attestation_v2_semantics(&attestation)?;
            ValidatedPayload::ChaosAimockReceiverAttestation(Box::new(attestation))
        }
        (_, PayloadType::ActionIdentity) => {
            ValidatedPayload::ActionIdentity(serde_json::from_value(value.clone()).map_err(
                |error| WireError(format!("action-identity typed parsing failed: {error}")),
            )?)
        }
        (_, PayloadType::GenerationGrantRequest) => ValidatedPayload::GenerationGrantRequest(
            serde_json::from_value(value.clone()).map_err(|error| {
                WireError(format!(
                    "generation-grant-request typed parsing failed: {error}"
                ))
            })?,
        ),
        (_, PayloadType::GenerationGrantResponse) => ValidatedPayload::GenerationGrantResponse(
            serde_json::from_value(value.clone()).map_err(|error| {
                WireError(format!(
                    "generation-grant-response typed parsing failed: {error}"
                ))
            })?,
        ),
        (_, PayloadType::SpawnLease) => {
            let spawn: SpawnLeasePayload = serde_json::from_value(value.clone())
                .map_err(|error| WireError(format!("spawn-lease typed parsing failed: {error}")))?;
            assert_spawn_lease_payload_semantics(&spawn)?;
            ValidatedPayload::SpawnLease(Box::new(spawn))
        }
        (_, PayloadType::ReceiverAttestation) => ValidatedPayload::ReceiverAttestation(
            serde_json::from_value(value.clone()).map_err(|error| {
                WireError(format!(
                    "receiver-attestation typed parsing failed: {error}"
                ))
            })?,
        ),
    };
    if let ValidatedPayload::ActionIdentity(action) = &typed
        && (action.episode == 0
            || action.phase_tuple.scenario_id != action.scenario_id
            || action.phase_tuple.universe != action.universe
            || action.phase_tuple.episode != action.episode
            || action.phase_tuple.phase != action.phase)
    {
        return Err(WireError(
            "action phaseTuple must exactly equal top-level scenario, universe, episode, and phase"
                .to_owned(),
        ));
    }
    Ok((value, typed))
}

fn required_signer_role(
    payload_type: PayloadType,
    payload: &ValidatedPayload,
) -> Result<SignerRole, WireError> {
    match payload_type {
        PayloadType::ActionIdentity => Ok(SignerRole::Controller),
        PayloadType::AimockClientDeath | PayloadType::AimockClientReplacement => {
            Ok(SignerRole::HostWitness)
        }
        PayloadType::AimockFreshnessLease => Ok(SignerRole::AdmissionSigner),
        PayloadType::AimockWitness => Ok(SignerRole::HostWitness),
        PayloadType::GenerationGrantRequest => Ok(SignerRole::Stackd),
        PayloadType::GenerationGrantResponse => Ok(SignerRole::EffectExecutor),
        PayloadType::SpawnLease => Ok(SignerRole::HostWitness),
        PayloadType::ReceiverAttestation => match payload {
            ValidatedPayload::ChaosAimockReceiverAttestation(_) => Ok(SignerRole::ChaosAimock),
            ValidatedPayload::ReceiverAttestation(attestation) => {
                if attestation.expected_receiver.id != attestation.receiver_id
                    || attestation.expected_receiver.role != attestation.receiver_role
                {
                    return Err(WireError(
                        "receiver attestation does not match its signed expected receiver identity"
                            .to_owned(),
                    ));
                }
                Ok(attestation.receiver_role)
            }
            _ => Err(WireError(
                "receiver payload type dispatch failed".to_owned(),
            )),
        },
    }
}

fn verify_host_witness(
    response: &GenerationGrantResponsePayload,
    keyring: &PreparedKeyring,
) -> Result<(HostWitnessPayload, String), WireError> {
    let nested = &response.host_witness;
    let bytes = decode_canonical_base64(
        &nested.payload_base64,
        "hostWitness.payloadBase64",
        MAX_PAYLOAD_BASE64_LENGTH,
    )?;
    if bytes.len() > MAX_SIGNED_PAYLOAD_BYTES {
        return Err(WireError("host witness payload exceeds 1 MiB".to_owned()));
    }
    let digest = hex::encode(Sha256::digest(&bytes));
    if digest != nested.payload_sha256 {
        return Err(WireError("host witness payload digest mismatch".to_owned()));
    }
    let mut preimage = Vec::with_capacity(HOST_WITNESS_DOMAIN.len() + bytes.len());
    preimage.extend_from_slice(HOST_WITNESS_DOMAIN);
    preimage.extend_from_slice(&bytes);
    let signer_spki_sha256 = verify_signature(
        keyring,
        &nested.key_id,
        SignerRole::HostWitness,
        &preimage,
        &nested.signature_base64,
    )?;
    assert_authority_raw_json_lexemes(&bytes)?;
    let value: Value = serde_json::from_slice(&bytes)
        .map_err(|error| WireError(format!("host-witness payload is not strict JSON: {error}")))?;
    validate_schema(HOST_WITNESS_SCHEMA, &value, "host-witness")?;
    let witness: HostWitnessPayload = serde_json::from_value(value)
        .map_err(|error| WireError(format!("host-witness typed parsing failed: {error}")))?;
    let matches = response.campaign_id == witness.campaign_id
        && response.universe == witness.universe
        && response.pod_uid == witness.pod_uid
        && response.container_name == witness.container_name
        && response.ephemeral_public_key_base64 == witness.ephemeral_public_key_base64
        && response.boot_nonce_base64 == witness.boot_nonce_base64
        && response.generation_epoch == witness.generation_epoch
        && response.executor_term == witness.executor_term
        && response.lease_holder_incarnation == witness.lease_holder_incarnation
        && response.lease_acquisition_id == witness.lease_acquisition_id
        && response.lease_acquisition_token_sha256 == witness.lease_acquisition_token_sha256
        && response.request_sha256 == witness.request_sha256;
    if !matches {
        return Err(WireError(
            "host witness identity does not match generation grant response".to_owned(),
        ));
    }
    Ok((witness, signer_spki_sha256))
}

pub fn parse_signed_envelope(
    bytes: &[u8],
    trusted_keyring: &TrustedKeyring,
) -> Result<ValidatedEnvelope, WireError> {
    parse_signed_envelope_with_mode(bytes, trusted_keyring, PayloadSchemaMode::Legacy)
}

fn parse_signed_envelope_with_mode(
    bytes: &[u8],
    trusted_keyring: &TrustedKeyring,
    mode: PayloadSchemaMode,
) -> Result<ValidatedEnvelope, WireError> {
    if bytes.len() > MAX_ENVELOPE_BYTES {
        return Err(WireError(
            "signed envelope exceeds its size limit".to_owned(),
        ));
    }
    if bytes.first() != Some(&b'{') || bytes.last() != Some(&b'}') {
        return Err(WireError(
            "signed envelope must be exact JSON bytes without leading or trailing whitespace"
                .to_owned(),
        ));
    }
    assert_authority_raw_json_lexemes(bytes)?;
    let envelope_value: Value = serde_json::from_slice(bytes)
        .map_err(|error| WireError(format!("signed envelope is malformed: {error}")))?;
    if canonical_value(&envelope_value).as_bytes() != bytes {
        return Err(WireError(
            "signed envelope wrapper must be exact canonical JSON bytes".to_owned(),
        ));
    }
    validate_schema(ENVELOPE_SCHEMA, &envelope_value, "signed envelope")?;
    let envelope: SignedControlEnvelope = serde_json::from_value(envelope_value)
        .map_err(|error| WireError(format!("signed envelope typed parsing failed: {error}")))?;
    let payload_bytes = decode_canonical_base64(
        &envelope.payload_base64,
        "payloadBase64",
        MAX_PAYLOAD_BASE64_LENGTH,
    )?;
    if payload_bytes.len() > MAX_SIGNED_PAYLOAD_BYTES {
        return Err(WireError("signed payload exceeds 1 MiB".to_owned()));
    }
    let actual_digest = hex::encode(Sha256::digest(&payload_bytes));
    if actual_digest != envelope.payload_sha256 {
        return Err(WireError(format!(
            "payload digest mismatch: expected {}, got {actual_digest}",
            envelope.payload_sha256
        )));
    }
    let (_, payload) = parse_payload_value(envelope.payload_type, &payload_bytes, mode)?;
    let keyring = prepare_keyring(trusted_keyring)?;
    let signer_spki_sha256 = if let ValidatedPayload::GenerationGrantRequest(request) = &payload {
        verify_grant_request_proof_of_possession(&envelope, request, &payload_bytes)?
    } else {
        let signer_role = required_signer_role(envelope.payload_type, &payload)?;
        let preimage = signing_preimage(
            &envelope.schema_version,
            envelope.protocol_version,
            envelope.payload_type,
            &envelope.key_id,
            &payload_bytes,
        );
        let signer = verify_signature(
            &keyring,
            &envelope.key_id,
            signer_role,
            &preimage,
            &envelope.signature_base64,
        )?;
        let enrolled = keyring.get(&envelope.key_id).expect("verified key exists");
        match &payload {
            ValidatedPayload::ReceiverAttestation(attestation) => {
                if enrolled.receiver_id.as_deref() != Some(&attestation.receiver_id)
                    || enrolled.receiver_incarnation.as_deref()
                        != Some(&attestation.receiver_incarnation)
                {
                    return Err(WireError(
                        "receiver signing key is not enrolled for the exact receiverId and incarnationId"
                            .to_owned(),
                    ));
                }
            }
            ValidatedPayload::ChaosAimockReceiverAttestation(attestation)
                if envelope.key_id != attestation.receiver.key_id
                    || signer != attestation.receiver.spki_sha256
                    || enrolled.receiver_id.as_deref() != Some(&attestation.receiver.id)
                    || enrolled.receiver_incarnation.as_deref()
                        != Some(&attestation.receiver.incarnation) =>
            {
                return Err(WireError(
                    "receiver signing key is not enrolled for the exact chaos-aimock receiver identity, incarnation, key ID, and SPKI"
                        .to_owned(),
                ));
            }
            _ => {}
        }
        signer
    };
    let verified_host_witness =
        if let ValidatedPayload::GenerationGrantResponse(response) = &payload {
            Some(verify_host_witness(response, &keyring)?)
        } else {
            None
        };
    let (host_witness, nested_host_witness_signer_spki_sha256) = match verified_host_witness {
        Some((witness, signer_spki_sha256)) => (Some(witness), Some(signer_spki_sha256)),
        None => (None, None),
    };
    Ok(ValidatedEnvelope {
        envelope,
        payload_bytes,
        payload,
        host_witness,
        nested_host_witness_signer_spki_sha256,
        raw_bytes: bytes.to_vec(),
        signer_spki_sha256,
    })
}

const AIMOCK_CONTROL_REQUEST_FIELDS: [&str; 9] = [
    "schemaVersion",
    "actionId",
    "episode",
    "operation",
    "nonce",
    "commandOrdinal",
    "providerRequestIdentitySha256",
    "expectedPriorJournal",
    "armSpec",
];
const AIMOCK_CLIENT_DEATH_PROOF_FIELDS: [&str; 18] = [
    "schemaVersion",
    "campaignId",
    "scenarioId",
    "universe",
    "phaseAdmission",
    "generations",
    "executorFence",
    "actionId",
    "episode",
    "expectedPriorJournal",
    "deathOutcome",
    "attemptOrdinal",
    "attemptIdentity",
    "handlerIdentity",
    "providerRequestIdentitySha256",
    "boundClient",
    "freshness",
    "expectedReceiver",
];
const AIMOCK_COMMAND_RECORD_FIELDS: [&str; 18] = [
    "schemaVersion",
    "commandBundleSha256",
    "actionIdentitySha256",
    "actionEnvelopeSha256",
    "controlRequestSha256",
    "providerRequestIdentitySha256",
    "witnessEnvelopeSha256",
    "freshnessLeaseEnvelopeSha256",
    "nonce",
    "commandOrdinal",
    "operation",
    "episode",
    "disposition",
    "priorJournal",
    "committedJournal",
    "resultingState",
    "terminalCause",
    "persistedResultSha256",
];
const AIMOCK_RESULT_FIELDS: [&str; 6] = [
    "schemaVersion",
    "actionId",
    "operation",
    "episode",
    "resultingState",
    "terminalCause",
];

fn sha256_hex(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

fn parse_canonical_record(
    bytes: &[u8],
    label: &str,
    expected_fields: &[&str],
) -> Result<Value, WireError> {
    if bytes.len() > MAX_SIGNED_PAYLOAD_BYTES {
        return Err(WireError(format!("{label} exceeds 1 MiB")));
    }
    assert_authority_raw_json_lexemes(bytes)?;
    let value: Value = serde_json::from_slice(bytes)
        .map_err(|error| WireError(format!("{label} is not strict JSON: {error}")))?;
    if canonical_value(&value).as_bytes() != bytes {
        return Err(WireError(format!(
            "{label} must be exact canonical JSON bytes"
        )));
    }
    let object = value
        .as_object()
        .ok_or_else(|| WireError(format!("{label} must be a JSON object")))?;
    if object.len() != expected_fields.len()
        || expected_fields
            .iter()
            .any(|field| !object.contains_key(*field))
    {
        return Err(WireError(format!(
            "{label} has unexpected or missing fields"
        )));
    }
    Ok(value)
}

fn require_value<'a>(value: &'a Value, field: &str, label: &str) -> Result<&'a Value, WireError> {
    value
        .get(field)
        .ok_or_else(|| WireError(format!("{label} is missing {field}")))
}

fn assert_value_equals<T: Serialize>(
    observed: &Value,
    expected: &T,
    label: &str,
) -> Result<(), WireError> {
    let expected_value = serde_json::to_value(expected)
        .map_err(|error| WireError(format!("failed to serialize {label}: {error}")))?;
    if observed != &expected_value {
        return Err(WireError(format!("{label} does not bind the exact value")));
    }
    Ok(())
}

fn assert_record_binding<T: Serialize>(
    record: &Value,
    field: &str,
    expected: &T,
    label: &str,
) -> Result<(), WireError> {
    assert_value_equals(require_value(record, field, label)?, expected, label)
}

fn assert_control_request_matches_action(
    control_request_bytes: &[u8],
    action: &ActionIdentityPayloadV2,
    witness: &ChaosAimockWitnessPayload,
) -> Result<(), WireError> {
    if control_request_bytes.len() > MAX_SIGNED_PAYLOAD_BYTES {
        return Err(WireError(
            "canonical chaos-aimock control request exceeds the 1 MiB authority cap".to_owned(),
        ));
    }
    let request = parse_canonical_record(
        control_request_bytes,
        "canonical chaos-aimock control request",
        &AIMOCK_CONTROL_REQUEST_FIELDS,
    )?;
    validate_schema(
        AIMOCK_CONTROL_REQUEST_SCHEMA,
        &request,
        "chaos-aimock control request",
    )?;
    let typed_request: ChaosAimockControlRequestV2 = serde_json::from_value(request.clone())
        .map_err(|error| WireError(format!("control-request/v2 typed parsing failed: {error}")))?;
    assert_arm_spec_semantics(&typed_request)?;
    assert_record_binding(
        &request,
        "actionId",
        &action.action_id,
        "control request actionId",
    )?;
    assert_record_binding(
        &request,
        "episode",
        &action.episode,
        "control request episode",
    )?;
    assert_record_binding(
        &request,
        "operation",
        &action.operation,
        "control request operation",
    )?;
    assert_record_binding(&request, "nonce", &action.nonce, "control request nonce")?;
    assert_record_binding(
        &request,
        "commandOrdinal",
        &action.command_ordinal,
        "control request commandOrdinal",
    )?;
    assert_record_binding(
        &request,
        "providerRequestIdentitySha256",
        &action.provider_request_identity_sha256,
        "control request provider identity",
    )?;
    assert_record_binding(
        &request,
        "expectedPriorJournal",
        &action.expected_prior_journal,
        "control request prior journal",
    )?;
    match typed_request.arm_spec.as_ref() {
        None => {
            if action.witness.arm_spec_sha256.is_some()
                || witness.arm_spec_sha256.is_some()
                || witness.bound_client.is_some()
            {
                return Err(WireError(
                    "non-arm authority cannot carry an armSpec binding".to_owned(),
                ));
            }
        }
        Some(arm_spec) => {
            let digest = arm_spec_sha256(arm_spec)?;
            if action.witness.arm_spec_sha256.as_deref() != Some(&digest)
                || witness.arm_spec_sha256.as_deref() != Some(&digest)
                || witness.bound_client.as_ref() != Some(&arm_spec.bound_client)
            {
                return Err(WireError(
                    "Arm witness does not independently bind the exact canonical armSpec digest and bound client identity"
                        .to_owned(),
                ));
            }
        }
    }
    Ok(())
}

fn require_payload<'a, T>(
    envelope: &'a ValidatedEnvelope,
    extract: impl FnOnce(&'a ValidatedPayload) -> Option<&'a T>,
    label: &str,
) -> Result<&'a T, WireError> {
    extract(&envelope.payload).ok_or_else(|| {
        WireError(format!(
            "expected exact {label} signed-control envelope bytes"
        ))
    })
}

fn assert_expected_receiver_enrollment_for_parity(
    receiver: &ChaosAimockReceiverIdentity,
    trusted_keyring: &TrustedKeyring,
) -> Result<(), WireError> {
    let keyring = prepare_keyring(trusted_keyring)?;
    let enrolled = keyring
        .get(&receiver.key_id)
        .ok_or_else(|| WireError("parity keyring lacks expected receiver enrollment".to_owned()))?;
    if enrolled.role != SignerRole::ChaosAimock
        || enrolled.receiver_id.as_deref() != Some(&receiver.id)
        || enrolled.receiver_incarnation.as_deref() != Some(&receiver.incarnation)
        || enrolled.spki_sha256 != receiver.spki_sha256
    {
        return Err(WireError(
            "parity keyring does not contain the exact expected receiver enrollment".to_owned(),
        ));
    }
    Ok(())
}

struct ExpectedHostWitnessEnrollment<'a> {
    signer_id: &'a str,
    key_id: &'a str,
    signer_spki_sha256: &'a str,
    enrollment_id: &'a str,
    incarnation: &'a str,
    validity_epoch: u64,
}

impl<'a> From<&'a ChaosAimockWitnessIdentity> for ExpectedHostWitnessEnrollment<'a> {
    fn from(identity: &'a ChaosAimockWitnessIdentity) -> Self {
        Self {
            signer_id: &identity.signer_id,
            key_id: &identity.key_id,
            signer_spki_sha256: &identity.signer_spki_sha256,
            enrollment_id: &identity.enrollment_id,
            incarnation: &identity.incarnation,
            validity_epoch: identity.validity_epoch,
        }
    }
}

impl<'a> From<&'a ChaosAimockClientDeathWitnessSigner> for ExpectedHostWitnessEnrollment<'a> {
    fn from(identity: &'a ChaosAimockClientDeathWitnessSigner) -> Self {
        Self {
            signer_id: &identity.signer_id,
            key_id: &identity.key_id,
            signer_spki_sha256: &identity.signer_spki_sha256,
            enrollment_id: &identity.enrollment_id,
            incarnation: &identity.incarnation,
            validity_epoch: identity.validity_epoch,
        }
    }
}

fn assert_expected_host_witness_enrollment_for_parity(
    expected: ExpectedHostWitnessEnrollment<'_>,
    envelope: &ValidatedEnvelope,
    trusted_keyring: &TrustedKeyring,
) -> Result<(), WireError> {
    let keyring = prepare_keyring(trusted_keyring)?;
    let enrolled = keyring.get(expected.key_id).ok_or_else(|| {
        WireError("parity keyring lacks the exact host-witness enrollment".to_owned())
    })?;
    if enrolled.role != SignerRole::HostWitness
        || envelope.envelope.key_id != expected.key_id
        || envelope.signer_spki_sha256 != expected.signer_spki_sha256
        || enrolled.spki_sha256 != expected.signer_spki_sha256
        || enrolled.witness_id.as_deref() != Some(expected.signer_id)
        || enrolled.witness_enrollment_id.as_deref() != Some(expected.enrollment_id)
        || enrolled.witness_incarnation.as_deref() != Some(expected.incarnation)
        || enrolled.witness_validity_epoch != Some(expected.validity_epoch)
    {
        return Err(WireError(
            "parity keyring does not contain the exact enrolled host-witness role, SPKI, identity, incarnation, and validity epoch"
                .to_owned(),
        ));
    }
    Ok(())
}

fn assert_freshness_lease_binds_action(
    envelope: &ValidatedEnvelope,
    lease: &ChaosAimockFreshnessLeasePayload,
    action: &ActionIdentityPayloadV2,
) -> Result<(), WireError> {
    let freshness = &action.freshness;
    if lease.campaign_id != action.campaign_id
        || lease.head_id != freshness.head_id
        || lease.head_sha256 != freshness.head_sha256
        || lease.admission_head_sha256 != action.phase_admission.admission_head_sha256
        || lease.root_generation != action.generations.root_generation
        || lease.revocation_epoch != action.generations.revocation_epoch
        || lease.witness_validity_epoch != freshness.witness_validity_epoch
        || lease.receiver_boot_id != freshness.receiver_boot_id
        || lease.lease_id != freshness.lease_id
        || lease.max_age_ns != freshness.max_age_ns
        || sha256_hex(envelope.raw_bytes()) != freshness.lease_envelope_sha256
        || envelope.envelope.payload_sha256 != freshness.lease_payload_sha256
        || lease.receiver != action.expected_receiver
        || lease.persisted_head_position != freshness.persisted_head_position
    {
        return Err(WireError(
            "freshness lease does not bind the exact action cut and receiver-local persisted head"
                .to_owned(),
        ));
    }
    Ok(())
}

fn assert_witness_binds_action(
    envelope: &ValidatedEnvelope,
    witness: &ChaosAimockWitnessPayload,
    action: &ActionIdentityPayloadV2,
) -> Result<(), WireError> {
    let identity = &action.witness;
    if sha256_hex(envelope.raw_bytes()) != identity.envelope_sha256
        || envelope.envelope.payload_sha256 != identity.payload_sha256
        || envelope.envelope.key_id != identity.key_id
        || envelope.signer_spki_sha256 != identity.signer_spki_sha256
        || witness.campaign_id != action.campaign_id
        || witness.scenario_id != action.scenario_id
        || witness.universe != action.universe
        || witness.action_id != action.action_id
        || witness.episode != action.episode
        || witness.operation != action.operation
        || witness.provider_request_identity_sha256 != action.provider_request_identity_sha256
        || witness.proof_type != identity.proof_type
        || witness.signer_id != identity.signer_id
        || witness.enrollment_id != identity.enrollment_id
        || witness.signer_incarnation != identity.incarnation
        || witness.validity_epoch != identity.validity_epoch
        || witness.arm_spec_sha256 != identity.arm_spec_sha256
        || witness.phase_admission != action.phase_admission
        || witness.generations != action.generations
        || witness.executor_fence != action.executor_fence
        || witness.expected_prior_journal != action.expected_prior_journal
        || witness.expected_receiver != action.expected_receiver
        || witness.freshness != action.freshness
    {
        return Err(WireError(
            "host-witness envelope does not bind the exact action identity, authority cut, prior journal, receiver, and freshness lease"
                .to_owned(),
        ));
    }
    Ok(())
}

fn assert_freshness_lease_binds_client_death(
    envelope: &ValidatedEnvelope,
    lease: &ChaosAimockFreshnessLeasePayload,
    death: &ChaosAimockClientDeathPayload,
) -> Result<(), WireError> {
    let freshness = &death.freshness;
    if lease.campaign_id != death.campaign_id
        || lease.head_id != freshness.head_id
        || lease.head_sha256 != freshness.head_sha256
        || lease.admission_head_sha256 != death.phase_admission.admission_head_sha256
        || lease.root_generation != death.generations.root_generation
        || lease.revocation_epoch != death.generations.revocation_epoch
        || lease.witness_validity_epoch != death.witness_signer.validity_epoch
        || lease.receiver_boot_id != freshness.receiver_boot_id
        || lease.lease_id != freshness.lease_id
        || lease.max_age_ns != freshness.max_age_ns
        || sha256_hex(envelope.raw_bytes()) != freshness.lease_envelope_sha256
        || envelope.envelope.payload_sha256 != freshness.lease_payload_sha256
        || lease.receiver != death.expected_receiver
        || lease.persisted_head_position != freshness.persisted_head_position
    {
        return Err(WireError(
            "freshness lease does not bind the exact client-death authority, receiver enrollment, and persisted head"
                .to_owned(),
        ));
    }
    Ok(())
}

fn assert_freshness_lease_binds_client_replacement(
    envelope: &ValidatedEnvelope,
    lease: &ChaosAimockFreshnessLeasePayload,
    replacement: &ChaosAimockClientReplacementPayload,
) -> Result<(), WireError> {
    let freshness = &replacement.freshness;
    if lease.campaign_id != replacement.campaign_id
        || lease.head_id != freshness.head_id
        || lease.head_sha256 != freshness.head_sha256
        || lease.admission_head_sha256 != replacement.phase_admission.admission_head_sha256
        || lease.root_generation != replacement.generations.root_generation
        || lease.revocation_epoch != replacement.generations.revocation_epoch
        || lease.witness_validity_epoch != replacement.witness_signer.validity_epoch
        || lease.receiver_boot_id != freshness.receiver_boot_id
        || lease.lease_id != freshness.lease_id
        || lease.max_age_ns != freshness.max_age_ns
        || sha256_hex(envelope.raw_bytes()) != freshness.lease_envelope_sha256
        || envelope.envelope.payload_sha256 != freshness.lease_payload_sha256
        || lease.receiver != replacement.expected_receiver
        || lease.persisted_head_position != freshness.persisted_head_position
    {
        return Err(WireError(
            "freshness lease does not bind the exact client-replacement authority, receiver enrollment, and persisted head"
                .to_owned(),
        ));
    }
    Ok(())
}

/// Plain-keyring validation for cross-language parity only; this is not production authority.
#[derive(Debug)]
pub struct ValidatedChaosAimockClientDeathForParity {
    envelope: ValidatedEnvelope,
    payload: ChaosAimockClientDeathPayload,
    death_proof_bytes: Vec<u8>,
    freshness_lease_envelope: ValidatedEnvelope,
}

impl ValidatedChaosAimockClientDeathForParity {
    pub fn payload(&self) -> &ChaosAimockClientDeathPayload {
        &self.payload
    }
    pub fn envelope_bytes(&self) -> &[u8] {
        self.envelope.raw_bytes()
    }
    pub fn payload_bytes(&self) -> &[u8] {
        self.envelope.payload_bytes()
    }
    pub fn death_proof_bytes(&self) -> &[u8] {
        &self.death_proof_bytes
    }
    pub fn freshness_lease_envelope_bytes(&self) -> &[u8] {
        self.freshness_lease_envelope.raw_bytes()
    }
    pub fn envelope_sha256(&self) -> String {
        sha256_hex(self.envelope.raw_bytes())
    }
    pub fn payload_sha256(&self) -> String {
        sha256_hex(self.envelope.payload_bytes())
    }
    pub fn signing_preimage_sha256(&self) -> String {
        sha256_hex(&signing_preimage(
            &self.envelope.envelope.schema_version,
            self.envelope.envelope.protocol_version,
            self.envelope.envelope.payload_type,
            &self.envelope.envelope.key_id,
            self.envelope.payload_bytes(),
        ))
    }
    pub fn is_exact_duplicate_of(&self, other: &Self) -> bool {
        self.envelope_bytes() == other.envelope_bytes()
            && self.death_proof_bytes == other.death_proof_bytes
            && self.freshness_lease_envelope_bytes() == other.freshness_lease_envelope_bytes()
    }
}

pub fn validate_chaos_aimock_client_death_for_parity(
    death_envelope_bytes: &[u8],
    freshness_lease_envelope_bytes: &[u8],
    trusted_keyring: &TrustedKeyring,
) -> Result<ValidatedChaosAimockClientDeathForParity, WireError> {
    let envelope = parse_signed_envelope_with_mode(
        death_envelope_bytes,
        trusted_keyring,
        PayloadSchemaMode::ProductionAimock,
    )?;
    let payload = require_payload(
        &envelope,
        |payload| match payload {
            ValidatedPayload::ChaosAimockClientDeath(death) => Some(death.as_ref()),
            _ => None,
        },
        "aimock-client-death/v1",
    )?
    .clone();
    let freshness_lease_envelope = parse_signed_envelope_with_mode(
        freshness_lease_envelope_bytes,
        trusted_keyring,
        PayloadSchemaMode::ProductionAimock,
    )?;
    let freshness_lease = require_payload(
        &freshness_lease_envelope,
        |payload| match payload {
            ValidatedPayload::ChaosAimockFreshnessLease(lease) => Some(lease.as_ref()),
            _ => None,
        },
        "aimock-freshness-lease/v1",
    )?;
    assert_freshness_lease_binds_client_death(
        &freshness_lease_envelope,
        freshness_lease,
        &payload,
    )?;
    let signer = &payload.witness_signer;
    assert_expected_host_witness_enrollment_for_parity(
        ExpectedHostWitnessEnrollment::from(signer),
        &envelope,
        trusted_keyring,
    )?;
    assert_expected_receiver_enrollment_for_parity(&payload.expected_receiver, trusted_keyring)?;
    let death_proof_bytes = decode_canonical_base64(
        &payload.death_proof_base64,
        "clientDeath.deathProofBase64",
        4 * MAX_CHAOS_AIMOCK_DEATH_PROOF_BYTES.div_ceil(3),
    )?;
    Ok(ValidatedChaosAimockClientDeathForParity {
        envelope,
        payload,
        death_proof_bytes,
        freshness_lease_envelope,
    })
}

/// Plain-keyring validation for cross-language parity only; this is not production replacement authority.
#[derive(Debug)]
pub struct ValidatedChaosAimockClientReplacementForParity {
    envelope: ValidatedEnvelope,
    payload: ChaosAimockClientReplacementPayload,
    old_client_death: ValidatedChaosAimockClientDeathForParity,
    freshness_lease_envelope: ValidatedEnvelope,
}

impl ValidatedChaosAimockClientReplacementForParity {
    pub fn payload(&self) -> &ChaosAimockClientReplacementPayload {
        &self.payload
    }
    pub fn envelope_bytes(&self) -> &[u8] {
        self.envelope.raw_bytes()
    }
    pub fn payload_bytes(&self) -> &[u8] {
        self.envelope.payload_bytes()
    }
    pub fn old_client_death_envelope_bytes(&self) -> &[u8] {
        self.old_client_death.envelope_bytes()
    }
    pub fn old_client_death_freshness_lease_envelope_bytes(&self) -> &[u8] {
        self.old_client_death.freshness_lease_envelope_bytes()
    }
    pub fn freshness_lease_envelope_bytes(&self) -> &[u8] {
        self.freshness_lease_envelope.raw_bytes()
    }
    pub fn envelope_sha256(&self) -> String {
        sha256_hex(self.envelope.raw_bytes())
    }
    pub fn payload_sha256(&self) -> String {
        sha256_hex(self.envelope.payload_bytes())
    }
    pub fn signing_preimage_sha256(&self) -> String {
        sha256_hex(&signing_preimage(
            &self.envelope.envelope.schema_version,
            self.envelope.envelope.protocol_version,
            self.envelope.envelope.payload_type,
            &self.envelope.envelope.key_id,
            self.envelope.payload_bytes(),
        ))
    }
    pub fn is_exact_duplicate_of(&self, other: &Self) -> bool {
        self.envelope_bytes() == other.envelope_bytes()
            && self.old_client_death_envelope_bytes() == other.old_client_death_envelope_bytes()
            && self.old_client_death_freshness_lease_envelope_bytes()
                == other.old_client_death_freshness_lease_envelope_bytes()
            && self.freshness_lease_envelope_bytes() == other.freshness_lease_envelope_bytes()
    }
}

pub fn validate_chaos_aimock_client_replacement_for_parity(
    replacement_envelope_bytes: &[u8],
    old_client_death_envelope_bytes: &[u8],
    old_client_death_freshness_lease_envelope_bytes: &[u8],
    freshness_lease_envelope_bytes: &[u8],
    trusted_keyring: &TrustedKeyring,
) -> Result<ValidatedChaosAimockClientReplacementForParity, WireError> {
    let old_client_death = validate_chaos_aimock_client_death_for_parity(
        old_client_death_envelope_bytes,
        old_client_death_freshness_lease_envelope_bytes,
        trusted_keyring,
    )?;
    let envelope = parse_signed_envelope_with_mode(
        replacement_envelope_bytes,
        trusted_keyring,
        PayloadSchemaMode::ProductionAimock,
    )?;
    let payload = require_payload(
        &envelope,
        |payload| match payload {
            ValidatedPayload::ChaosAimockClientReplacement(replacement) => {
                Some(replacement.as_ref())
            }
            _ => None,
        },
        "aimock-client-replacement/v1",
    )?
    .clone();
    let freshness_lease_envelope = parse_signed_envelope_with_mode(
        freshness_lease_envelope_bytes,
        trusted_keyring,
        PayloadSchemaMode::ProductionAimock,
    )?;
    let freshness_lease = require_payload(
        &freshness_lease_envelope,
        |payload| match payload {
            ValidatedPayload::ChaosAimockFreshnessLease(lease) => Some(lease.as_ref()),
            _ => None,
        },
        "aimock-freshness-lease/v1",
    )?;
    assert_freshness_lease_binds_client_replacement(
        &freshness_lease_envelope,
        freshness_lease,
        &payload,
    )?;
    assert_expected_host_witness_enrollment_for_parity(
        ExpectedHostWitnessEnrollment::from(&payload.witness_signer),
        &envelope,
        trusted_keyring,
    )?;
    assert_expected_receiver_enrollment_for_parity(&payload.expected_receiver, trusted_keyring)?;
    let old_death = old_client_death.payload();
    if old_death.attempt_ordinal != 1
        || !matches!(
            old_death.expected_prior_journal.episode_state,
            ChaosAimockEpisodeState::Held | ChaosAimockEpisodeState::ReleaseAuthorized
        )
    {
        return Err(WireError(
            "client replacement requires an exact enrolled attempt-1 Held or ReleaseAuthorized client-death fact".to_owned(),
        ));
    }
    assert_same_state_closure_append(
        &old_death.expected_prior_journal,
        &payload.old_death_committed_journal,
        "old client death closure",
    )?;
    match old_death.expected_prior_journal.episode_state {
        ChaosAimockEpisodeState::Held => {
            assert_distinct_contiguous_append(
                &payload.old_death_committed_journal,
                &payload.expected_prior_journal,
                "post-death ReleaseAuthorized append",
            )?;
            if payload.old_death_committed_journal.episode_state != ChaosAimockEpisodeState::Held
                || payload.expected_prior_journal.episode_state
                    != ChaosAimockEpisodeState::ReleaseAuthorized
            {
                return Err(WireError(
                    "death-before-release chronology must close Held and immediately append ReleaseAuthorized".to_owned(),
                ));
            }
        }
        ChaosAimockEpisodeState::ReleaseAuthorized => {
            if payload.expected_prior_journal != payload.old_death_committed_journal {
                return Err(WireError(
                    "death-after-release chronology must use the exact committed ReleaseAuthorized death closure as the current cut".to_owned(),
                ));
            }
        }
        _ => unreachable!("attempt-1 state checked above"),
    }
    if old_death.campaign_id != payload.campaign_id
        || old_death.scenario_id != payload.scenario_id
        || old_death.universe != payload.universe
        || old_death.phase_admission != payload.phase_admission
        || old_death.generations != payload.generations
        || old_death.executor_fence != payload.executor_fence
        || old_death.action_id != payload.action_id
        || old_death.episode != payload.episode
        || old_death.provider_request_identity_sha256.as_deref()
            != Some(payload.provider_request_identity_sha256.as_str())
        || old_death.attempt_identity.as_deref() != Some(payload.old_attempt_identity.as_str())
        || old_death.handler_identity.as_deref() != Some(payload.old_handler_identity.as_str())
        || old_death.bound_client != payload.old_bound_client
        || old_death.bound_client.client_binding_id != payload.client_binding_id
        || old_client_death.envelope_sha256() != payload.old_client_death_envelope_sha256
        || old_death.death_proof_sha256 != payload.old_client_death_proof_sha256
        || old_death.expected_receiver != payload.expected_receiver
    {
        return Err(WireError(
            "client replacement does not bind the exact enrolled attempt-1 death, stable binding, static authority, and locked provider"
                .to_owned(),
        ));
    }
    Ok(ValidatedChaosAimockClientReplacementForParity {
        envelope,
        payload,
        old_client_death,
        freshness_lease_envelope,
    })
}

#[derive(Debug)]
pub struct ValidatedChaosAimockActionForParity {
    envelope: ValidatedEnvelope,
    payload: ActionIdentityPayloadV2,
    control_request_bytes: Vec<u8>,
    witness_envelope: ValidatedEnvelope,
    freshness_lease_envelope: ValidatedEnvelope,
}

impl ValidatedChaosAimockActionForParity {
    pub fn payload(&self) -> &ActionIdentityPayloadV2 {
        &self.payload
    }
    pub fn envelope_bytes(&self) -> &[u8] {
        self.envelope.raw_bytes()
    }
    pub fn payload_bytes(&self) -> &[u8] {
        self.envelope.payload_bytes()
    }
    pub fn control_request_bytes(&self) -> &[u8] {
        &self.control_request_bytes
    }
    pub fn witness_envelope_bytes(&self) -> &[u8] {
        self.witness_envelope.raw_bytes()
    }
    pub fn freshness_lease_envelope_bytes(&self) -> &[u8] {
        self.freshness_lease_envelope.raw_bytes()
    }
    pub fn envelope_sha256(&self) -> String {
        sha256_hex(self.envelope.raw_bytes())
    }
    pub fn payload_sha256(&self) -> String {
        sha256_hex(self.envelope.payload_bytes())
    }
    pub fn signing_preimage_sha256(&self) -> String {
        sha256_hex(&signing_preimage(
            &self.envelope.envelope.schema_version,
            self.envelope.envelope.protocol_version,
            self.envelope.envelope.payload_type,
            &self.envelope.envelope.key_id,
            self.envelope.payload_bytes(),
        ))
    }
    pub fn is_exact_duplicate_of(&self, other: &Self) -> bool {
        self.envelope_bytes() == other.envelope_bytes()
            && self.control_request_bytes == other.control_request_bytes
            && self.witness_envelope_bytes() == other.witness_envelope_bytes()
            && self.freshness_lease_envelope_bytes() == other.freshness_lease_envelope_bytes()
    }
}

pub fn validate_chaos_aimock_action_for_parity(
    envelope_bytes: &[u8],
    control_request_bytes: &[u8],
    witness_envelope_bytes: &[u8],
    freshness_lease_envelope_bytes: &[u8],
    trusted_keyring: &TrustedKeyring,
) -> Result<ValidatedChaosAimockActionForParity, WireError> {
    let envelope = parse_signed_envelope_with_mode(
        envelope_bytes,
        trusted_keyring,
        PayloadSchemaMode::ProductionAimock,
    )?;
    let payload = require_payload(
        &envelope,
        |payload| match payload {
            ValidatedPayload::ChaosAimockActionIdentity(action) => Some(action.as_ref()),
            _ => None,
        },
        "action-identity/v2",
    )?
    .clone();
    let freshness_lease_envelope = parse_signed_envelope_with_mode(
        freshness_lease_envelope_bytes,
        trusted_keyring,
        PayloadSchemaMode::ProductionAimock,
    )?;
    let freshness_lease = require_payload(
        &freshness_lease_envelope,
        |payload| match payload {
            ValidatedPayload::ChaosAimockFreshnessLease(lease) => Some(lease.as_ref()),
            _ => None,
        },
        "aimock-freshness-lease/v1",
    )?;
    assert_freshness_lease_binds_action(&freshness_lease_envelope, freshness_lease, &payload)?;
    let witness_envelope = parse_signed_envelope_with_mode(
        witness_envelope_bytes,
        trusted_keyring,
        PayloadSchemaMode::ProductionAimock,
    )?;
    let witness = require_payload(
        &witness_envelope,
        |payload| match payload {
            ValidatedPayload::ChaosAimockWitness(witness) => Some(witness.as_ref()),
            _ => None,
        },
        "aimock-witness/v2",
    )?;
    assert_witness_binds_action(&witness_envelope, witness, &payload)?;
    assert_expected_host_witness_enrollment_for_parity(
        ExpectedHostWitnessEnrollment::from(&payload.witness),
        &witness_envelope,
        trusted_keyring,
    )?;
    assert_control_request_matches_action(control_request_bytes, &payload, witness)?;
    if sha256_hex(control_request_bytes) != payload.control_request_sha256 {
        return Err(WireError(
            "canonical control request digest does not match the signed action identity".to_owned(),
        ));
    }
    assert_expected_receiver_enrollment_for_parity(&payload.expected_receiver, trusted_keyring)?;
    Ok(ValidatedChaosAimockActionForParity {
        envelope,
        payload,
        control_request_bytes: control_request_bytes.to_vec(),
        witness_envelope,
        freshness_lease_envelope,
    })
}

fn assert_attestation_binds_action(
    attestation: &ReceiverAttestationPayloadV2,
    action: &ValidatedChaosAimockActionForParity,
) -> Result<(), WireError> {
    let payload = action.payload();
    if attestation.campaign_id != payload.campaign_id
        || attestation.scenario_id != payload.scenario_id
        || attestation.universe != payload.universe
        || attestation.phase_admission != payload.phase_admission
        || attestation.generations != payload.generations
        || attestation.executor_fence != payload.executor_fence
        || attestation.receiver != payload.expected_receiver
        || attestation.action_id != payload.action_id
        || attestation.action_identity_sha256 != action.payload_sha256()
        || attestation.action_envelope_sha256 != action.envelope_sha256()
        || attestation.control_request_sha256 != payload.control_request_sha256
        || attestation.provider_request_identity_sha256 != payload.provider_request_identity_sha256
        || attestation.witness_envelope_sha256 != payload.witness.envelope_sha256
        || attestation.nonce != payload.nonce
        || attestation.command_ordinal != payload.command_ordinal
        || attestation.operation != payload.operation
        || attestation.episode != payload.episode
        || attestation.prior_journal != payload.expected_prior_journal
        || attestation.freshness != payload.freshness
    {
        return Err(WireError(
            "receiver attestation does not bind the exact validated action bytes and authority cut"
                .to_owned(),
        ));
    }
    Ok(())
}

fn assert_persisted_result(
    attestation: &ReceiverAttestationPayloadV2,
    persisted_result_bytes: &[u8],
) -> Result<(), WireError> {
    let result = parse_canonical_record(
        persisted_result_bytes,
        "persisted chaos-aimock result",
        &AIMOCK_RESULT_FIELDS,
    )?;
    if require_value(&result, "schemaVersion", "persisted result")?
        != "chaos.aimock-command-result/v1"
    {
        return Err(WireError(
            "persisted result has the wrong schemaVersion".to_owned(),
        ));
    }
    if sha256_hex(persisted_result_bytes) != attestation.persisted_result_sha256 {
        return Err(WireError(
            "persisted result digest does not match receiver attestation".to_owned(),
        ));
    }
    assert_record_binding(
        &result,
        "actionId",
        &attestation.action_id,
        "result actionId",
    )?;
    assert_record_binding(
        &result,
        "operation",
        &attestation.operation,
        "result operation",
    )?;
    assert_record_binding(&result, "episode", &attestation.episode, "result episode")?;
    assert_record_binding(
        &result,
        "resultingState",
        &attestation.resulting_state,
        "result state",
    )?;
    assert_record_binding(
        &result,
        "terminalCause",
        &attestation.terminal_cause,
        "result cause",
    )
}

fn assert_command_bundle(
    action: &ValidatedChaosAimockActionForParity,
    attestation: &ReceiverAttestationPayloadV2,
    command_bundle_bytes: &[u8],
    persisted_result_bytes: &[u8],
) -> Result<String, WireError> {
    if command_bundle_bytes.len() > MAX_CHAOS_AIMOCK_COMMAND_BUNDLE_BYTES {
        return Err(WireError(
            "chaos-aimock command bundle exceeds its reviewed 10 MiB limit".to_owned(),
        ));
    }
    assert_authority_raw_json_lexemes(command_bundle_bytes)?;
    let value: Value = serde_json::from_slice(command_bundle_bytes)
        .map_err(|error| WireError(format!("command bundle is not strict JSON: {error}")))?;
    if canonical_value(&value).as_bytes() != command_bundle_bytes {
        return Err(WireError(
            "command bundle must be exact canonical JSON bytes".to_owned(),
        ));
    }
    validate_schema(
        AIMOCK_COMMAND_BUNDLE_SCHEMA,
        &value,
        "chaos-aimock command bundle",
    )?;
    let bundle: ChaosAimockCommandBundleV2 = serde_json::from_value(value)
        .map_err(|error| WireError(format!("command-bundle/v2 typed parsing failed: {error}")))?;
    let components = [
        (
            bundle.action_envelope_base64.as_str(),
            bundle.action_envelope_sha256.as_str(),
            action.envelope_bytes(),
            "action envelope",
            MAX_ENVELOPE_BYTES,
        ),
        (
            bundle.control_request_base64.as_str(),
            bundle.control_request_sha256.as_str(),
            action.control_request_bytes(),
            "control request",
            MAX_SIGNED_PAYLOAD_BYTES,
        ),
        (
            bundle.witness_envelope_base64.as_str(),
            bundle.witness_envelope_sha256.as_str(),
            action.witness_envelope_bytes(),
            "witness envelope",
            MAX_ENVELOPE_BYTES,
        ),
        (
            bundle.freshness_lease_envelope_base64.as_str(),
            bundle.freshness_lease_envelope_sha256.as_str(),
            action.freshness_lease_envelope_bytes(),
            "freshness lease envelope",
            MAX_ENVELOPE_BYTES,
        ),
        (
            bundle.receiver_result_base64.as_str(),
            bundle.receiver_result_sha256.as_str(),
            persisted_result_bytes,
            "receiver result",
            MAX_SIGNED_PAYLOAD_BYTES,
        ),
    ];
    for (encoded, digest, expected, label, maximum_bytes) in components {
        let decoded = decode_canonical_base64(
            encoded,
            &format!("command bundle {label}"),
            4 * maximum_bytes.div_ceil(3),
        )?;
        if decoded.len() > maximum_bytes || decoded != expected || sha256_hex(&decoded) != digest {
            return Err(WireError(format!(
                "command bundle does not bind exact {label} bytes and digest"
            )));
        }
    }
    let payload = action.payload();
    if bundle.action_envelope_sha256 != action.envelope_sha256()
        || bundle.control_request_sha256 != payload.control_request_sha256
        || bundle.witness_envelope_sha256 != payload.witness.envelope_sha256
        || bundle.freshness_lease_envelope_sha256 != payload.freshness.lease_envelope_sha256
        || bundle.receiver_result_sha256 != attestation.persisted_result_sha256
        || bundle.receiver_disposition != attestation.disposition
        || bundle.resulting_state != attestation.resulting_state
        || bundle.terminal_cause != attestation.terminal_cause
        || bundle.nonce != payload.nonce
        || bundle.command_ordinal != payload.command_ordinal
        || bundle.operation != payload.operation
        || bundle.episode != payload.episode
    {
        return Err(WireError(
            "command bundle does not bind the exact validated command inputs, result status, nonce, ordinal, operation, and episode"
                .to_owned(),
        ));
    }
    Ok(sha256_hex(command_bundle_bytes))
}

fn assert_committed_command_record(
    attestation: &ReceiverAttestationPayloadV2,
    command_record_bytes: &[u8],
    command_bundle_sha256: &str,
) -> Result<(), WireError> {
    let record = parse_canonical_record(
        command_record_bytes,
        "committed chaos-aimock command record",
        &AIMOCK_COMMAND_RECORD_FIELDS,
    )?;
    validate_schema(
        AIMOCK_COMMAND_RECORD_SCHEMA,
        &record,
        "chaos-aimock command record",
    )?;
    let typed_record: ChaosAimockCommandRecordV2 = serde_json::from_value(record.clone())
        .map_err(|error| WireError(format!("command record has invalid typed fields: {error}")))?;
    if typed_record.schema_version != "chaos.aimock-command-record/v2" {
        return Err(WireError(
            "committed command record has the wrong schemaVersion".to_owned(),
        ));
    }
    if sha256_hex(command_record_bytes) != attestation.command_record_sha256 {
        return Err(WireError(
            "committed command record digest does not match receiver attestation".to_owned(),
        ));
    }
    assert_record_binding(
        &record,
        "commandBundleSha256",
        &command_bundle_sha256,
        "record command bundle",
    )?;
    assert_record_binding(
        &record,
        "actionIdentitySha256",
        &attestation.action_identity_sha256,
        "record action identity",
    )?;
    assert_record_binding(
        &record,
        "actionEnvelopeSha256",
        &attestation.action_envelope_sha256,
        "record action envelope",
    )?;
    assert_record_binding(
        &record,
        "controlRequestSha256",
        &attestation.control_request_sha256,
        "record control request",
    )?;
    assert_record_binding(
        &record,
        "providerRequestIdentitySha256",
        &attestation.provider_request_identity_sha256,
        "record provider identity",
    )?;
    assert_record_binding(
        &record,
        "witnessEnvelopeSha256",
        &attestation.witness_envelope_sha256,
        "record witness envelope",
    )?;
    assert_record_binding(
        &record,
        "freshnessLeaseEnvelopeSha256",
        &attestation.freshness.lease_envelope_sha256,
        "record freshness lease",
    )?;
    assert_record_binding(&record, "nonce", &attestation.nonce, "record nonce")?;
    assert_record_binding(
        &record,
        "commandOrdinal",
        &attestation.command_ordinal,
        "record ordinal",
    )?;
    assert_record_binding(
        &record,
        "operation",
        &attestation.operation,
        "record operation",
    )?;
    assert_record_binding(&record, "episode", &attestation.episode, "record episode")?;
    assert_record_binding(
        &record,
        "disposition",
        &attestation.disposition,
        "record disposition",
    )?;
    assert_record_binding(
        &record,
        "priorJournal",
        &attestation.prior_journal,
        "record prior journal",
    )?;
    // CommandCommitted wraps this record only after the initial CommandApplied episode frame exists.
    // committedJournal identifies that episode frame, not this wrapping record, so neither the
    // record nor its bundle self-hashes.
    assert_record_binding(
        &record,
        "committedJournal",
        &attestation.committed_journal,
        "record committed journal",
    )?;
    assert_record_binding(
        &record,
        "resultingState",
        &attestation.resulting_state,
        "record state",
    )?;
    assert_record_binding(
        &record,
        "terminalCause",
        &attestation.terminal_cause,
        "record cause",
    )?;
    assert_record_binding(
        &record,
        "persistedResultSha256",
        &attestation.persisted_result_sha256,
        "record result digest",
    )
}

#[derive(Debug)]
pub struct ValidatedChaosAimockReceiverAttestationForParity {
    envelope: ValidatedEnvelope,
    payload: ReceiverAttestationPayloadV2,
    command_bundle_bytes: Vec<u8>,
    command_record_bytes: Vec<u8>,
    persisted_result_bytes: Vec<u8>,
}

impl ValidatedChaosAimockReceiverAttestationForParity {
    pub fn payload(&self) -> &ReceiverAttestationPayloadV2 {
        &self.payload
    }
    pub fn envelope_bytes(&self) -> &[u8] {
        self.envelope.raw_bytes()
    }
    pub fn payload_bytes(&self) -> &[u8] {
        self.envelope.payload_bytes()
    }
    pub fn command_bundle_bytes(&self) -> &[u8] {
        &self.command_bundle_bytes
    }
    pub fn command_record_bytes(&self) -> &[u8] {
        &self.command_record_bytes
    }
    pub fn persisted_result_bytes(&self) -> &[u8] {
        &self.persisted_result_bytes
    }
    pub fn envelope_sha256(&self) -> String {
        sha256_hex(self.envelope.raw_bytes())
    }
    pub fn payload_sha256(&self) -> String {
        sha256_hex(self.envelope.payload_bytes())
    }
    pub fn signing_preimage_sha256(&self) -> String {
        sha256_hex(&signing_preimage(
            &self.envelope.envelope.schema_version,
            self.envelope.envelope.protocol_version,
            self.envelope.envelope.payload_type,
            &self.envelope.envelope.key_id,
            self.envelope.payload_bytes(),
        ))
    }
    pub fn is_exact_duplicate_of(&self, other: &Self) -> bool {
        self.envelope_bytes() == other.envelope_bytes()
            && self.command_bundle_bytes == other.command_bundle_bytes
            && self.command_record_bytes == other.command_record_bytes
            && self.persisted_result_bytes == other.persisted_result_bytes
    }
}

pub fn validate_chaos_aimock_receiver_attestation_for_parity(
    action: &ValidatedChaosAimockActionForParity,
    attestation_envelope_bytes: &[u8],
    command_bundle_bytes: &[u8],
    command_record_bytes: &[u8],
    persisted_result_bytes: &[u8],
    trusted_keyring: &TrustedKeyring,
) -> Result<ValidatedChaosAimockReceiverAttestationForParity, WireError> {
    let envelope = parse_signed_envelope_with_mode(
        attestation_envelope_bytes,
        trusted_keyring,
        PayloadSchemaMode::ProductionAimock,
    )?;
    let payload = require_payload(
        &envelope,
        |payload| match payload {
            ValidatedPayload::ChaosAimockReceiverAttestation(attestation) => {
                Some(attestation.as_ref())
            }
            _ => None,
        },
        "receiver-attestation/v2",
    )?
    .clone();
    assert_attestation_binds_action(&payload, action)?;
    assert_persisted_result(&payload, persisted_result_bytes)?;
    let command_bundle_sha256 = assert_command_bundle(
        action,
        &payload,
        command_bundle_bytes,
        persisted_result_bytes,
    )?;
    assert_committed_command_record(&payload, command_record_bytes, &command_bundle_sha256)?;
    Ok(ValidatedChaosAimockReceiverAttestationForParity {
        envelope,
        payload,
        command_bundle_bytes: command_bundle_bytes.to_vec(),
        command_record_bytes: command_record_bytes.to_vec(),
        persisted_result_bytes: persisted_result_bytes.to_vec(),
    })
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum ChaosAimockReleaseStatus {
    NotAuthorized,
    ReleaseAuthorized,
}

/// Opaque dynamic reducer/journal cut created by the native adapter while holding the episode lock.
#[derive(Debug)]
pub struct VerifiedChaosAimockEpisodeCut {
    action_id: String,
    episode: u64,
    prior_journal: ChaosAimockJournalPosition,
    client_binding_id: String,
    bound_client: ChaosAimockBoundClientIdentity,
    attempt_ordinal: u64,
    attempt_identity: Option<String>,
    handler_identity: Option<String>,
    provider_request_identity_sha256: Option<String>,
    release_status: ChaosAimockReleaseStatus,
    closed_client_death_envelope_sha256: Option<String>,
    closed_client_death_proof_sha256: Option<String>,
    closed_client_death_committed_journal: Option<ChaosAimockJournalPosition>,
}

/// Opaque static campaign authority. Dynamic episode state never lives in this context.
#[derive(Debug)]
pub struct VerifiedChaosAimockCampaignContext {
    trusted_keyring: TrustedKeyring,
    campaign_id: String,
    scenario_id: String,
    universe: u64,
    phase_admission: ChaosAimockPhaseAdmission,
    generations: ChaosAimockGenerations,
    executor_fence: ChaosAimockExecutorFence,
    receiver: ChaosAimockReceiverIdentity,
    witness_signer_id: String,
    witness_key_id: String,
    witness_spki_sha256: String,
    witness_enrollment_id: String,
    witness_incarnation: String,
    witness_validity_epoch: u64,
}

const _: fn() = || {
    fn assert_send_sync<T: Send + Sync>() {}
    assert_send_sync::<VerifiedChaosAimockCampaignContext>();
};

#[derive(Debug)]
pub struct VerifiedChaosAimockCurrentFreshness {
    lease: ChaosAimockFreshnessLeasePayload,
    lease_envelope_sha256: String,
    lease_payload_sha256: String,
    locally_persisted_head_position: ChaosAimockDurablePosition,
    live_deadline: Instant,
}

#[derive(Debug)]
pub struct VerifiedChaosAimockAction {
    parity: ValidatedChaosAimockActionForParity,
}

impl VerifiedChaosAimockAction {
    pub fn payload(&self) -> &ActionIdentityPayloadV2 {
        self.parity.payload()
    }
    pub fn envelope_bytes(&self) -> &[u8] {
        self.parity.envelope_bytes()
    }
    pub fn payload_bytes(&self) -> &[u8] {
        self.parity.payload_bytes()
    }
    pub fn envelope_sha256(&self) -> String {
        self.parity.envelope_sha256()
    }
    pub fn payload_sha256(&self) -> String {
        self.parity.payload_sha256()
    }
    pub fn signing_preimage_sha256(&self) -> String {
        self.parity.signing_preimage_sha256()
    }
    pub fn control_request_bytes(&self) -> &[u8] {
        self.parity.control_request_bytes()
    }
    pub fn witness_envelope_bytes(&self) -> &[u8] {
        self.parity.witness_envelope_bytes()
    }
    pub fn freshness_lease_envelope_bytes(&self) -> &[u8] {
        self.parity.freshness_lease_envelope_bytes()
    }
    pub fn is_exact_duplicate_of(&self, other: &Self) -> bool {
        self.parity.is_exact_duplicate_of(&other.parity)
    }
}

fn assert_live_freshness(current: &VerifiedChaosAimockCurrentFreshness) -> Result<(), WireError> {
    if Instant::now() >= current.live_deadline {
        return Err(WireError(
            "opaque receiver-local freshness capability has reached its live monotonic deadline"
                .to_owned(),
        ));
    }
    Ok(())
}

fn assert_current_freshness_binding(
    current: &VerifiedChaosAimockCurrentFreshness,
    binding: &ChaosAimockFreshnessBinding,
) -> Result<(), WireError> {
    assert_live_freshness(current)?;
    let lease_value = serde_json::to_value(&current.lease).map_err(|error| {
        WireError(format!(
            "failed to serialize local freshness lease: {error}"
        ))
    })?;
    let canonical_lease_payload_sha256 = sha256_hex(canonical_value(&lease_value).as_bytes());
    if canonical_lease_payload_sha256 != current.lease_payload_sha256
        || current.lease_envelope_sha256 != binding.lease_envelope_sha256
        || current.lease_payload_sha256 != binding.lease_payload_sha256
        || current.locally_persisted_head_position != binding.persisted_head_position
    {
        return Err(WireError(
            "opaque receiver-local freshness capability is expired or does not match the exact signed lease and persisted head"
                .to_owned(),
        ));
    }
    Ok(())
}

fn assert_current_freshness_authorizes(
    current: &VerifiedChaosAimockCurrentFreshness,
    action: &ValidatedChaosAimockActionForParity,
) -> Result<(), WireError> {
    assert_current_freshness_binding(current, &action.payload().freshness)
}

#[derive(Debug)]
pub struct VerifiedChaosAimockClientDeath {
    parity: ValidatedChaosAimockClientDeathForParity,
}

impl VerifiedChaosAimockClientDeath {
    pub fn payload(&self) -> &ChaosAimockClientDeathPayload {
        self.parity.payload()
    }
    pub fn envelope_bytes(&self) -> &[u8] {
        self.parity.envelope_bytes()
    }
    pub fn payload_bytes(&self) -> &[u8] {
        self.parity.payload_bytes()
    }
    pub fn death_proof_bytes(&self) -> &[u8] {
        self.parity.death_proof_bytes()
    }
    pub fn freshness_lease_envelope_bytes(&self) -> &[u8] {
        self.parity.freshness_lease_envelope_bytes()
    }
    pub fn envelope_sha256(&self) -> String {
        self.parity.envelope_sha256()
    }
    pub fn payload_sha256(&self) -> String {
        self.parity.payload_sha256()
    }
    pub fn signing_preimage_sha256(&self) -> String {
        self.parity.signing_preimage_sha256()
    }
}

pub fn verify_chaos_aimock_client_death_authority(
    context: &VerifiedChaosAimockCampaignContext,
    current_freshness: &VerifiedChaosAimockCurrentFreshness,
    episode_cut: &VerifiedChaosAimockEpisodeCut,
    death_envelope_bytes: &[u8],
    freshness_lease_envelope_bytes: &[u8],
) -> Result<VerifiedChaosAimockClientDeath, WireError> {
    assert_live_freshness(current_freshness)?;
    let parity = validate_chaos_aimock_client_death_for_parity(
        death_envelope_bytes,
        freshness_lease_envelope_bytes,
        &context.trusted_keyring,
    )?;
    let death = parity.payload();
    if death.campaign_id != context.campaign_id
        || death.scenario_id != context.scenario_id
        || death.universe != context.universe
        || death.phase_admission != context.phase_admission
        || death.generations != context.generations
        || death.executor_fence != context.executor_fence
        || death.expected_receiver != context.receiver
        || death.witness_signer.signer_id != context.witness_signer_id
        || death.witness_signer.key_id != context.witness_key_id
        || death.witness_signer.signer_spki_sha256 != context.witness_spki_sha256
        || death.witness_signer.enrollment_id != context.witness_enrollment_id
        || death.witness_signer.incarnation != context.witness_incarnation
        || death.witness_signer.validity_epoch != context.witness_validity_epoch
    {
        return Err(WireError(
            "opaque static campaign context does not authorize the exact client-death receiver and witness enrollment"
                .to_owned(),
        ));
    }
    let expected_release_status = if matches!(
        death.expected_prior_journal.episode_state,
        ChaosAimockEpisodeState::ReleaseAuthorized | ChaosAimockEpisodeState::DeliveryStarted
    ) {
        ChaosAimockReleaseStatus::ReleaseAuthorized
    } else {
        ChaosAimockReleaseStatus::NotAuthorized
    };
    if death.action_id != episode_cut.action_id
        || death.episode != episode_cut.episode
        || death.expected_prior_journal != episode_cut.prior_journal
        || death.bound_client != episode_cut.bound_client
        || death.bound_client.client_binding_id != episode_cut.client_binding_id
        || death.attempt_ordinal != episode_cut.attempt_ordinal
        || death.attempt_identity != episode_cut.attempt_identity
        || death.handler_identity != episode_cut.handler_identity
        || death.provider_request_identity_sha256 != episode_cut.provider_request_identity_sha256
        || episode_cut.release_status != expected_release_status
        || episode_cut.closed_client_death_envelope_sha256.is_some()
        || episode_cut.closed_client_death_proof_sha256.is_some()
    {
        return Err(WireError(
            "opaque episode cut does not authorize the exact client-death prior position, stable binding, attempt, provider lock, process identity, and release status"
                .to_owned(),
        ));
    }
    assert_current_freshness_binding(current_freshness, &death.freshness)?;
    // Durable episode position/CAS owns replay; exact signed death bytes remain byte-idempotent here.
    assert_live_freshness(current_freshness)?;
    Ok(VerifiedChaosAimockClientDeath { parity })
}

#[derive(Debug)]
pub struct VerifiedChaosAimockClientReplacement {
    parity: ValidatedChaosAimockClientReplacementForParity,
}

impl VerifiedChaosAimockClientReplacement {
    pub fn payload(&self) -> &ChaosAimockClientReplacementPayload {
        self.parity.payload()
    }
    pub fn envelope_bytes(&self) -> &[u8] {
        self.parity.envelope_bytes()
    }
    pub fn payload_bytes(&self) -> &[u8] {
        self.parity.payload_bytes()
    }
    pub fn envelope_sha256(&self) -> String {
        self.parity.envelope_sha256()
    }
    pub fn payload_sha256(&self) -> String {
        self.parity.payload_sha256()
    }
    pub fn signing_preimage_sha256(&self) -> String {
        self.parity.signing_preimage_sha256()
    }
}

pub fn verify_chaos_aimock_client_replacement_authority(
    context: &VerifiedChaosAimockCampaignContext,
    current_freshness: &VerifiedChaosAimockCurrentFreshness,
    episode_cut: &VerifiedChaosAimockEpisodeCut,
    replacement_envelope_bytes: &[u8],
    old_client_death_envelope_bytes: &[u8],
    old_client_death_freshness_lease_envelope_bytes: &[u8],
    freshness_lease_envelope_bytes: &[u8],
) -> Result<VerifiedChaosAimockClientReplacement, WireError> {
    assert_live_freshness(current_freshness)?;
    let parity = validate_chaos_aimock_client_replacement_for_parity(
        replacement_envelope_bytes,
        old_client_death_envelope_bytes,
        old_client_death_freshness_lease_envelope_bytes,
        freshness_lease_envelope_bytes,
        &context.trusted_keyring,
    )?;
    let replacement = parity.payload();
    if replacement.campaign_id != context.campaign_id
        || replacement.scenario_id != context.scenario_id
        || replacement.universe != context.universe
        || replacement.phase_admission != context.phase_admission
        || replacement.generations != context.generations
        || replacement.executor_fence != context.executor_fence
        || replacement.expected_receiver != context.receiver
        || replacement.witness_signer.signer_id != context.witness_signer_id
        || replacement.witness_signer.key_id != context.witness_key_id
        || replacement.witness_signer.signer_spki_sha256 != context.witness_spki_sha256
        || replacement.witness_signer.enrollment_id != context.witness_enrollment_id
        || replacement.witness_signer.incarnation != context.witness_incarnation
        || replacement.witness_signer.validity_epoch != context.witness_validity_epoch
    {
        return Err(WireError(
            "opaque static campaign context does not authorize the exact client-replacement receiver and witness enrollment"
                .to_owned(),
        ));
    }
    if replacement.action_id != episode_cut.action_id
        || replacement.episode != episode_cut.episode
        || replacement.expected_prior_journal != episode_cut.prior_journal
        || replacement.client_binding_id != episode_cut.client_binding_id
        || replacement.old_bound_client != episode_cut.bound_client
        || replacement.old_attempt_ordinal != episode_cut.attempt_ordinal
        || episode_cut.attempt_identity.as_deref()
            != Some(replacement.old_attempt_identity.as_str())
        || episode_cut.handler_identity.as_deref()
            != Some(replacement.old_handler_identity.as_str())
        || episode_cut.provider_request_identity_sha256.as_deref()
            != Some(replacement.provider_request_identity_sha256.as_str())
        || episode_cut.release_status != ChaosAimockReleaseStatus::ReleaseAuthorized
        || episode_cut.closed_client_death_envelope_sha256.as_deref()
            != Some(replacement.old_client_death_envelope_sha256.as_str())
        || episode_cut.closed_client_death_proof_sha256.as_deref()
            != Some(replacement.old_client_death_proof_sha256.as_str())
        || episode_cut.closed_client_death_committed_journal.as_ref()
            != Some(&replacement.old_death_committed_journal)
    {
        return Err(WireError(
            "opaque ReleaseAuthorized episode cut does not prove the exact closed attempt-1 death, post-death position, provider lock, and stable client binding"
                .to_owned(),
        ));
    }
    assert_current_freshness_binding(current_freshness, &replacement.freshness)?;
    // Durable DeliveryStarted CAS chooses the winner; exact replacement authority remains byte-idempotent.
    assert_live_freshness(current_freshness)?;
    Ok(VerifiedChaosAimockClientReplacement { parity })
}

pub fn verify_chaos_aimock_action_authority(
    context: &VerifiedChaosAimockCampaignContext,
    current_freshness: &VerifiedChaosAimockCurrentFreshness,
    envelope_bytes: &[u8],
    control_request_bytes: &[u8],
    witness_envelope_bytes: &[u8],
    freshness_lease_envelope_bytes: &[u8],
) -> Result<VerifiedChaosAimockAction, WireError> {
    assert_live_freshness(current_freshness)?;
    let parity = validate_chaos_aimock_action_for_parity(
        envelope_bytes,
        control_request_bytes,
        witness_envelope_bytes,
        freshness_lease_envelope_bytes,
        &context.trusted_keyring,
    )?;
    let action = parity.payload();
    if action.campaign_id != context.campaign_id
        || action.scenario_id != context.scenario_id
        || action.universe != context.universe
        || action.phase_admission != context.phase_admission
        || action.generations != context.generations
        || action.executor_fence != context.executor_fence
        || action.expected_receiver != context.receiver
        || action.witness.signer_id != context.witness_signer_id
        || action.witness.key_id != context.witness_key_id
        || action.witness.signer_spki_sha256 != context.witness_spki_sha256
        || action.witness.enrollment_id != context.witness_enrollment_id
        || action.witness.incarnation != context.witness_incarnation
        || action.witness.validity_epoch != context.witness_validity_epoch
    {
        return Err(WireError(
            "opaque campaign context does not authorize the exact action cut, receiver, and host-witness enrollment"
                .to_owned(),
        ));
    }
    assert_current_freshness_authorizes(current_freshness, &parity)?;
    Ok(VerifiedChaosAimockAction { parity })
}

#[derive(Clone, Debug)]
pub struct VerifiedChaosAimockCommittedAppend {
    position: ChaosAimockJournalPosition,
    command_record_sha256: String,
}

#[derive(Debug)]
pub struct VerifiedChaosAimockReceiverAttestation {
    parity: ValidatedChaosAimockReceiverAttestationForParity,
}

impl VerifiedChaosAimockReceiverAttestation {
    pub fn payload(&self) -> &ReceiverAttestationPayloadV2 {
        self.parity.payload()
    }
    pub fn envelope_bytes(&self) -> &[u8] {
        self.parity.envelope_bytes()
    }
    pub fn payload_bytes(&self) -> &[u8] {
        self.parity.payload_bytes()
    }
    pub fn envelope_sha256(&self) -> String {
        self.parity.envelope_sha256()
    }
    pub fn payload_sha256(&self) -> String {
        self.parity.payload_sha256()
    }
    pub fn signing_preimage_sha256(&self) -> String {
        self.parity.signing_preimage_sha256()
    }
    pub fn command_bundle_bytes(&self) -> &[u8] {
        self.parity.command_bundle_bytes()
    }
    pub fn command_record_bytes(&self) -> &[u8] {
        self.parity.command_record_bytes()
    }
    pub fn persisted_result_bytes(&self) -> &[u8] {
        self.parity.persisted_result_bytes()
    }
    pub fn is_exact_duplicate_of(&self, other: &Self) -> bool {
        self.parity.is_exact_duplicate_of(&other.parity)
    }
}

pub struct ChaosAimockReceiverAuthorityBytes<'a> {
    pub attestation_envelope: &'a [u8],
    pub command_bundle: &'a [u8],
    pub command_record: &'a [u8],
    pub persisted_result: &'a [u8],
}

pub fn verify_chaos_aimock_receiver_attestation_authority(
    context: &VerifiedChaosAimockCampaignContext,
    current_freshness: &VerifiedChaosAimockCurrentFreshness,
    action: &VerifiedChaosAimockAction,
    committed_append: &VerifiedChaosAimockCommittedAppend,
    artifacts: ChaosAimockReceiverAuthorityBytes<'_>,
) -> Result<VerifiedChaosAimockReceiverAttestation, WireError> {
    assert_current_freshness_authorizes(current_freshness, &action.parity)?;
    let parity = validate_chaos_aimock_receiver_attestation_for_parity(
        &action.parity,
        artifacts.attestation_envelope,
        artifacts.command_bundle,
        artifacts.command_record,
        artifacts.persisted_result,
        &context.trusted_keyring,
    )?;
    if parity.payload().committed_journal != committed_append.position
        || parity.payload().command_record_sha256 != committed_append.command_record_sha256
        || sha256_hex(artifacts.command_record) != committed_append.command_record_sha256
    {
        return Err(WireError(
            "opaque durable append capability does not match the exact committed frame position and command record bytes"
                .to_owned(),
        ));
    }
    assert_live_freshness(current_freshness)?;
    Ok(VerifiedChaosAimockReceiverAttestation { parity })
}

const GRANT_LIFECYCLE_SCHEMA: &str = include_str!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../src/chaos/schema/generation-grant-lifecycle.v1.schema.json"
));
const SPAWN_LEASE_SCHEMA: &str = include_str!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../src/chaos/schema/spawn-lease.v1.schema.json"
));
const SPAWN_LIFECYCLE_SCHEMA: &str = include_str!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../src/chaos/schema/spawn-lease-lifecycle.v1.schema.json"
));
const CREDENTIAL_UNSEAL_SCHEMA: &str = include_str!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../src/chaos/schema/credential-unseal-lease.v1.schema.json"
));
const GRANT_STATES: [&str; 6] = [
    "AwaitingIncarnationAttestation",
    "AwaitingSpawnRelease",
    "ReleaseAuthorized",
    "Prepared",
    "Delivered",
    "Consumed",
];
const SPAWN_STATES: [&str; 4] = [
    "SpawnLeaseIssued",
    "ChildExecHeld",
    "SpawnLeaseConsumed",
    "ChildReleased",
];

/// Lexicographic UTF-16 code-unit order, matching ECMAScript property sorting for non-BMP keys.
fn compare_utf16_code_units(left: &str, right: &str) -> std::cmp::Ordering {
    left.encode_utf16().cmp(right.encode_utf16())
}

fn canonical_value(value: &Value) -> String {
    match value {
        Value::Null => "null".to_owned(),
        Value::Bool(value) => value.to_string(),
        Value::Number(value) => value.to_string(),
        Value::String(value) => {
            serde_json::to_string(value).expect("string serialization is infallible")
        }
        Value::Array(values) => format!(
            "[{}]",
            values
                .iter()
                .map(canonical_value)
                .collect::<Vec<_>>()
                .join(",")
        ),
        Value::Object(values) => {
            let mut keys = values.keys().collect::<Vec<_>>();
            keys.sort_by(|left, right| compare_utf16_code_units(left, right));
            format!(
                "{{{}}}",
                keys.into_iter()
                    .map(|key| format!(
                        "{}:{}",
                        serde_json::to_string(key).expect("key serialization is infallible"),
                        canonical_value(&values[key])
                    ))
                    .collect::<Vec<_>>()
                    .join(",")
            )
        }
    }
}

fn validate_lifecycle(
    value: &Value,
    schema: &str,
    states: &[&str],
    label: &str,
) -> Result<(), WireError> {
    validate_schema(schema, value, label)?;
    let entries = value
        .get("entries")
        .and_then(Value::as_array)
        .ok_or_else(|| WireError(format!("{label} entries missing")))?;
    let first = entries
        .first()
        .and_then(|entry| entry.get("position"))
        .ok_or_else(|| WireError(format!("{label} has no durable position")))?;
    for (index, entry) in entries.iter().enumerate() {
        if entry.get("state").and_then(Value::as_str) != states.get(index).copied() {
            return Err(WireError(format!(
                "{label} skips or reverses required transition"
            )));
        }
        let position = &entry["position"];
        if value
            .get("executorTerm")
            .is_some_and(|term| position["executorTerm"] != *term)
        {
            return Err(WireError(format!(
                "{label} top-level executorTerm does not bind durable position"
            )));
        }
        for field in ["sourceId", "fileId", "executorTerm"] {
            if position[field] != first[field] {
                return Err(WireError(format!(
                    "{label} positions must share source and term"
                )));
            }
        }
        if index > 0 {
            let prior = &entries[index - 1]["position"];
            let current_pair = (
                position["sequence"].as_u64().unwrap_or(0),
                position["offset"].as_u64().unwrap_or(0),
            );
            let prior_pair = (
                prior["sequence"].as_u64().unwrap_or(0),
                prior["offset"].as_u64().unwrap_or(0),
            );
            if current_pair <= prior_pair {
                return Err(WireError(format!(
                    "{label} positions are not strictly monotonic"
                )));
            }
        }
    }
    Ok(())
}

pub fn validate_generation_grant_response_lifecycle(
    response: &GenerationGrantResponsePayload,
    lifecycle: &Value,
) -> Result<(), WireError> {
    validate_lifecycle(
        lifecycle,
        GRANT_LIFECYCLE_SCHEMA,
        &GRANT_STATES,
        "generation grant lifecycle",
    )?;
    let lifecycle_digest = hex::encode(Sha256::digest(canonical_value(lifecycle).as_bytes()));
    if lifecycle_digest != response.grant_lifecycle_sha256
        || lifecycle["grantId"] != response.grant_id
        || lifecycle["campaignId"] != response.campaign_id
        || lifecycle["executorTerm"] != response.executor_term
    {
        return Err(WireError(
            "signed grant does not bind exact lifecycle".to_owned(),
        ));
    }
    let response_index = match response.state {
        GrantState::ReleaseAuthorized => 2,
        GrantState::Prepared => 3,
        GrantState::Delivered => 4,
        GrantState::Consumed => 5,
    };
    let entries = lifecycle["entries"]
        .as_array()
        .expect("schema validated entries");
    if entries.len() <= response_index || entries.len() <= 2 {
        return Err(WireError(
            "signed grant exists before legal lifecycle state".to_owned(),
        ));
    }
    if serde_json::to_value(&response.release_authorized_position)
        .map_err(|error| WireError(error.to_string()))?
        != entries[2]["position"]
    {
        return Err(WireError(
            "signed grant does not bind ReleaseAuthorized position".to_owned(),
        ));
    }
    Ok(())
}

pub struct VerifiedGrantLifecycle {
    value: Value,
}
pub struct VerifiedSpawnLifecycle {
    value: Value,
}
#[derive(Clone, Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct ServiceAccountTokenReviewAuthority {
    token_sha256: String,
    audience: String,
    pod_uid: String,
    namespace: String,
    service_account_name: String,
    container_name: String,
    expires_at: String,
    review_uid: String,
    review_resource_version: String,
    reviewed_at: String,
    valid_at_review: bool,
    freshness_verified: bool,
    observed_before_expiry: bool,
}

pub struct VerifiedServiceAccountTokenReview {
    authority: ServiceAccountTokenReviewAuthority,
}

#[cfg_attr(
    not(test),
    expect(
        dead_code,
        reason = "reserved for a native Kubernetes TokenReview adapter"
    )
)]
fn validate_service_account_token_review_authority_shape(
    value: &Value,
) -> Result<ServiceAccountTokenReviewAuthority, WireError> {
    let authority: ServiceAccountTokenReviewAuthority = serde_json::from_value(value.clone())
        .map_err(|error| {
            WireError(format!(
                "TokenReview authority typed parsing failed: {error}"
            ))
        })?;
    let reviewed_at = parse_canonical_rfc3339_instant(&authority.reviewed_at)?;
    let expires_at = parse_canonical_rfc3339_instant(&authority.expires_at)?;
    if authority.token_sha256.len() != 64
        || !authority
            .token_sha256
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
        || authority.audience != GENERATION_GRANT_TOKEN_AUDIENCE
        || authority.pod_uid.is_empty()
        || authority.namespace.is_empty()
        || authority.service_account_name.is_empty()
        || authority.container_name.is_empty()
        || authority.review_uid.is_empty()
        || authority.review_resource_version.is_empty()
        || !authority.valid_at_review
        || !authority.freshness_verified
        || !authority.observed_before_expiry
        || reviewed_at >= expires_at
    {
        return Err(WireError(
            "TokenReview lacks exact shape, approved audience, identity, freshness, or strict review/expiry ordering".to_owned(),
        ));
    }
    Ok(authority)
}

pub struct VerifiedGrantRequest<'a> {
    envelope: &'a ValidatedEnvelope,
}

pub fn verify_grant_request<'a>(
    signed_request: &'a ValidatedEnvelope,
    token_review: &VerifiedServiceAccountTokenReview,
) -> Result<VerifiedGrantRequest<'a>, WireError> {
    let request = match signed_request.payload() {
        ValidatedPayload::GenerationGrantRequest(request) => request,
        _ => {
            return Err(WireError(
                "grant request requires verified ephemeral proof-of-possession envelope".to_owned(),
            ));
        }
    };
    let review = &token_review.authority;
    let reviewed_at = parse_canonical_rfc3339_instant(&review.reviewed_at)?;
    let expires_at = parse_canonical_rfc3339_instant(&review.expires_at)?;
    if request.service_account_token_sha256 != review.token_sha256
        || request.service_account_token_audience != review.audience
        || request.pod_uid != review.pod_uid
        || request.namespace != review.namespace
        || request.service_account_name != review.service_account_name
        || request.container_name != review.container_name
        || review.audience != GENERATION_GRANT_TOKEN_AUDIENCE
        || !review.valid_at_review
        || !review.freshness_verified
        || !review.observed_before_expiry
        || review.review_uid.is_empty()
        || review.review_resource_version.is_empty()
        || reviewed_at >= expires_at
    {
        return Err(WireError(
            "grant request does not bind exact verified TokenReview authority".to_owned(),
        ));
    }
    Ok(VerifiedGrantRequest {
        envelope: signed_request,
    })
}

pub struct VerifiedGrantConsumed {
    envelope_sha256: String,
    response: GenerationGrantResponsePayload,
    lifecycle: VerifiedGrantLifecycle,
    nested_host_witness_signer_spki_sha256: String,
    canonical_container_id: String,
}

pub fn validate_grant_consumed(
    verified_request: &VerifiedGrantRequest<'_>,
    signed_response: &ValidatedEnvelope,
    lifecycle: &VerifiedGrantLifecycle,
) -> Result<VerifiedGrantConsumed, WireError> {
    let signed_request = verified_request.envelope;
    let request = match signed_request.payload() {
        ValidatedPayload::GenerationGrantRequest(request) => request,
        _ => {
            return Err(WireError(
                "grant consumption requires a raw verified generation-grant request".to_owned(),
            ));
        }
    };
    let response = match signed_response.payload() {
        ValidatedPayload::GenerationGrantResponse(response) => response,
        _ => {
            return Err(WireError(
                "grant consumption requires a raw verified generation-grant response".to_owned(),
            ));
        }
    };
    validate_generation_grant_response_lifecycle(response, &lifecycle.value)?;
    let request_sha256 = hex::encode(Sha256::digest(signed_request.raw_bytes()));
    let request_matches = response.request_sha256 == request_sha256
        && response.request_id == request.request_id
        && response.campaign_id == request.campaign_id
        && response.universe == request.universe
        && response.pod_uid == request.pod_uid
        && response.container_name == request.container_name
        && response.ephemeral_public_key_base64 == request.ephemeral_public_key_base64
        && response.boot_nonce_base64 == request.boot_nonce_base64;
    if !request_matches {
        return Err(WireError(
            "grant response does not bind exact raw verified request identity".to_owned(),
        ));
    }
    if response.state != GrantState::Consumed
        || lifecycle.value["entries"].as_array().map_or(0, Vec::len) != GRANT_STATES.len()
    {
        return Err(WireError(
            "grant is not in its exact six-state Consumed lifecycle".to_owned(),
        ));
    }
    let witness = signed_response
        .host_witness()
        .ok_or_else(|| WireError("grant response lacks verified nested host witness".to_owned()))?;
    let nested_host_witness_signer_spki_sha256 = signed_response
        .nested_host_witness_signer_spki_sha256()
        .ok_or_else(|| {
            WireError("grant response lacks nested host-witness signer identity".to_owned())
        })?
        .to_owned();
    Ok(VerifiedGrantConsumed {
        envelope_sha256: hex::encode(Sha256::digest(signed_response.raw_bytes())),
        response: serde_json::from_slice(signed_response.payload_bytes())
            .map_err(|error| WireError(format!("grant response typed copy failed: {error}")))?,
        lifecycle: VerifiedGrantLifecycle {
            value: lifecycle.value.clone(),
        },
        nested_host_witness_signer_spki_sha256,
        canonical_container_id: witness.canonical_container_id.clone(),
    })
}
pub struct VerifiedHostWitnessEnrollment {
    key_id: String,
    signer_spki_sha256: String,
    campaign_id: String,
    release_manifest_sha256: String,
    machine_id: String,
    boot_id: String,
    node_id: String,
    host_incarnation: String,
    enrollment_epoch: u64,
    validity_epoch: u64,
    admission_head_sha256: String,
    root_generation: u64,
    valid_from_epoch: u64,
    valid_through_epoch: u64,
    revocation_epoch: Option<u64>,
}

pub struct VerifiedSpawnConsumeContext {
    clock_id: String,
    boot_id: String,
    consume_ticks: u64,
    consume_epoch: u64,
    consume_position: Value,
}

pub fn validate_spawn_lease_eligibility(
    grant: &VerifiedGrantConsumed,
    signed_spawn: &ValidatedEnvelope,
    lifecycle: &VerifiedSpawnLifecycle,
    enrollment: &VerifiedHostWitnessEnrollment,
    consume_context: &VerifiedSpawnConsumeContext,
) -> Result<(), WireError> {
    let spawn = match signed_spawn.payload() {
        ValidatedPayload::SpawnLease(payload) => payload,
        _ => {
            return Err(WireError(
                "spawn lease requires raw verified spawn-lease payload".to_owned(),
            ));
        }
    };
    if signed_spawn.envelope().key_id != enrollment.key_id
        || signed_spawn.signer_spki_sha256 != enrollment.signer_spki_sha256
        || grant.nested_host_witness_signer_spki_sha256 != enrollment.signer_spki_sha256
    {
        return Err(WireError(
            "spawn lease requires valid enrolled host-witness signer".to_owned(),
        ));
    }
    validate_generation_grant_response_lifecycle(&grant.response, &grant.lifecycle.value)?;
    if grant.response.state != GrantState::Consumed
        || grant.lifecycle.value["entries"]
            .as_array()
            .map_or(0, Vec::len)
            != GRANT_STATES.len()
    {
        return Err(WireError(
            "spawn lease is ineligible before complete grant Consumed lifecycle".to_owned(),
        ));
    }
    validate_lifecycle(
        &lifecycle.value,
        SPAWN_LIFECYCLE_SCHEMA,
        &SPAWN_STATES,
        "spawn lease lifecycle",
    )?;
    if spawn.grant_consumed_sha256 != grant.envelope_sha256
        || spawn.campaign_id != grant.response.campaign_id
        || spawn.grant_id != grant.response.grant_id
        || spawn.executor_term != grant.response.executor_term
        || spawn.container_id != grant.canonical_container_id
    {
        return Err(WireError(
            "spawn lease does not bind exact consumed grant authority".to_owned(),
        ));
    }
    let raw_sha = hex::encode(Sha256::digest(signed_spawn.raw_bytes()));
    let issued_position = serde_json::to_value(&spawn.issued_position).map_err(|error| {
        WireError(format!(
            "spawn issued position serialization failed: {error}"
        ))
    })?;
    if lifecycle.value["signedSpawnLeaseSha256"] != raw_sha
        || lifecycle.value["campaignId"] != spawn.campaign_id
        || lifecycle.value["grantId"] != spawn.grant_id
        || lifecycle.value["spawnLeaseId"] != spawn.spawn_lease_id
        || lifecycle.value["executorTerm"] != spawn.executor_term
        || lifecycle.value["rowKey"] != spawn.single_use_row.row_key
        || lifecycle.value["entries"].as_array().map_or(0, Vec::len) != SPAWN_STATES.len()
        || lifecycle.value["entries"][0]["position"] != issued_position
        || lifecycle.value["singleUseCas"]["rowKey"] != spawn.single_use_row.row_key
        || lifecycle.value["singleUseCas"]["from"] != "Issued"
        || lifecycle.value["singleUseCas"]["to"] != "Consumed"
        || lifecycle.value["singleUseCas"]["affectedRows"] != 1
        || lifecycle.value["singleUseCas"]["position"] != lifecycle.value["entries"][2]["position"]
    {
        return Err(WireError(
            "spawn lifecycle does not bind issued payload and exact CAS position".to_owned(),
        ));
    }
    if spawn.campaign_id != enrollment.campaign_id
        || spawn.release_manifest_sha256 != enrollment.release_manifest_sha256
        || spawn.machine_id != enrollment.machine_id
        || spawn.boot_id != enrollment.boot_id
        || spawn.node_id != enrollment.node_id
        || spawn.host_incarnation != enrollment.host_incarnation
        || spawn.enrollment_epoch != enrollment.enrollment_epoch
        || spawn.host_witness_signer_spki_sha256 != enrollment.signer_spki_sha256
        || spawn.admission_head_sha256 != enrollment.admission_head_sha256
        || spawn.root_generation != enrollment.root_generation
        || spawn.witness_validity_epoch != enrollment.validity_epoch
    {
        return Err(WireError(
            "spawn lease does not bind every enrolled witness identity/epoch".to_owned(),
        ));
    }
    if spawn.witness_validity_epoch < enrollment.valid_from_epoch
        || spawn.witness_validity_epoch >= enrollment.valid_through_epoch
        || enrollment
            .revocation_epoch
            .is_some_and(|epoch| spawn.witness_validity_epoch >= epoch)
    {
        return Err(WireError(
            "spawn lease witness epoch is outside nonrevoked enrollment validity bounds".to_owned(),
        ));
    }
    if spawn.freshness_lease.policy != "MustBeFreshAtConsume"
        || spawn.executable_root_lease.policy != "FinalExecutableRoot"
        || spawn.monotonic_clock_id != consume_context.clock_id
        || spawn.boot_id != consume_context.boot_id
        || spawn.consume_epoch != consume_context.consume_epoch
        || spawn.freshness_lease.clock_id != consume_context.clock_id
        || spawn.executable_root_lease.clock_id != consume_context.clock_id
        || spawn.freshness_lease.boot_id != consume_context.boot_id
        || spawn.executable_root_lease.boot_id != consume_context.boot_id
        || spawn.freshness_lease.consume_epoch != consume_context.consume_epoch
        || spawn.executable_root_lease.consume_epoch != consume_context.consume_epoch
    {
        return Err(WireError(
            "spawn lease does not bind exact policies and one native monotonic clock/boot/epoch"
                .to_owned(),
        ));
    }
    for expiration in [
        spawn.expires_at_ticks,
        spawn.freshness_lease.expires_at_ticks,
        spawn.executable_root_lease.expires_at_ticks,
    ] {
        if expiration <= consume_context.consume_ticks {
            return Err(WireError(
                "spawn lease is expired at native monotonic consume position".to_owned(),
            ));
        }
    }
    if lifecycle.value["singleUseCas"]["position"] != consume_context.consume_position {
        return Err(WireError(
            "spawn consume authority does not bind exact durable CAS position".to_owned(),
        ));
    }
    Ok(())
}

pub fn verify_action_receiver_attestation(
    signed_action: &ValidatedEnvelope,
    signed_attestation: &ValidatedEnvelope,
) -> Result<(), WireError> {
    let action = match signed_action.payload() {
        ValidatedPayload::ActionIdentity(action) => action,
        _ => {
            return Err(WireError(
                "action/receiver join requires verified signed action envelope".to_owned(),
            ));
        }
    };
    let attestation = match signed_attestation.payload() {
        ValidatedPayload::ReceiverAttestation(attestation) => attestation,
        _ => {
            return Err(WireError(
                "action/receiver join requires verified signed receiver envelope".to_owned(),
            ));
        }
    };
    let action_sha256 = hex::encode(Sha256::digest(signed_action.raw_bytes()));
    let matches = attestation.campaign_id == action.campaign_id
        && attestation.scenario_id == action.scenario_id
        && attestation.universe == action.universe
        && attestation.episode == action.episode
        && attestation.phase == action.phase
        && attestation.action_id == action.action_id
        && attestation.action_envelope_sha256 == action_sha256
        && attestation.action_type == action.action_type
        && attestation.executor_term == action.executor_term
        && attestation.admission_head_sha256 == action.admission_head_sha256
        && attestation.root_generation == action.root_generation
        && attestation.storage_generation == action.storage_generation
        && attestation.freshness_lease_id == action.freshness_lease_id
        && attestation.freshness_lease_sha256 == action.freshness_lease_sha256
        && attestation.witness_validity_epoch == action.witness_validity_epoch
        && attestation.receiver_role == action.expected_receiver.role
        && attestation.receiver_id == action.expected_receiver.id
        && attestation.receiver_incarnation == action.expected_receiver.incarnation
        && attestation.lease_holder_incarnation == action.lease_holder_incarnation
        && attestation.lease_acquisition_id == action.lease_acquisition_id
        && attestation.lease_acquisition_token_sha256 == action.lease_acquisition_token_sha256
        && attestation.request_sha256 == action.request_sha256;
    if !matches {
        return Err(WireError(
            "receiver attestation does not bind every exact action identity field".to_owned(),
        ));
    }
    Ok(())
}

#[derive(Clone, Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct TokenRequestResponseAuthority {
    token_response_sha256: String,
    audience: String,
    pod_uid: String,
    expires_at: String,
    request_uid: String,
    request_resource_version: String,
}

pub struct VerifiedTokenRequestResponse {
    authority: TokenRequestResponseAuthority,
}

#[cfg_attr(
    not(test),
    expect(
        dead_code,
        reason = "reserved for a native Kubernetes TokenRequest adapter"
    )
)]
fn validate_token_request_response_authority_shape(
    value: &Value,
) -> Result<TokenRequestResponseAuthority, WireError> {
    let authority: TokenRequestResponseAuthority =
        serde_json::from_value(value.clone()).map_err(|error| {
            WireError(format!(
                "TokenRequest response typed parsing failed: {error}"
            ))
        })?;
    parse_canonical_rfc3339_instant(&authority.expires_at)?;
    if authority.token_response_sha256.len() != 64
        || !authority
            .token_response_sha256
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
        || authority.audience != EAD_TOKEN_AUDIENCE
        || authority.pod_uid.is_empty()
        || authority.request_uid.is_empty()
        || authority.request_resource_version.is_empty()
    {
        return Err(WireError(
            "TokenRequest response lacks exact digest, audience, Pod UID, expiry, UID, or resourceVersion".to_owned(),
        ));
    }
    Ok(authority)
}

pub struct VerifiedCredentialUnsealLease {
    lease: Value,
    digest: String,
}

fn durable_position_precedes(left: &Value, right: &Value) -> bool {
    left["sequence"]
        .as_u64()
        .zip(right["sequence"].as_u64())
        .is_some_and(|(left_sequence, right_sequence)| {
            left_sequence < right_sequence
                || (left_sequence == right_sequence
                    && left["offset"]
                        .as_u64()
                        .zip(right["offset"].as_u64())
                        .is_some_and(|(left_offset, right_offset)| left_offset < right_offset))
        })
}

fn same_durable_stream(left: &Value, right: &Value) -> bool {
    left["sourceId"] == right["sourceId"]
        && left["fileId"] == right["fileId"]
        && left["executorTerm"] == right["executorTerm"]
}

pub fn validate_credential_unseal_lifecycle(lease: &Value) -> Result<(), WireError> {
    validate_schema(CREDENTIAL_UNSEAL_SCHEMA, lease, "credential unseal lease")?;
    let typed = serde_json::from_value::<CredentialUnsealLeasePayload>(lease.clone())
        .map_err(|error| WireError(format!("credential unseal typed parsing failed: {error}")))?;
    if typed.token_pod_uid != typed.executor_pod_uid || typed.token_audience != EAD_TOKEN_AUDIENCE {
        return Err(WireError(
            "credential unseal requires executor Pod UID equality and the approved EAD audience"
                .to_owned(),
        ));
    }
    parse_canonical_rfc3339_instant(&typed.token_expires_at)?;
    let admission = &lease["executorEpochAdmissionPosition"];
    let issued = &lease["issuedPosition"];
    let consume = &lease["consumePosition"];
    let release = &lease["releasePosition"];
    for position in [issued, consume, release]
        .into_iter()
        .filter(|position| !position.is_null())
    {
        if !same_durable_stream(admission, position) {
            return Err(WireError("credential unseal lifecycle positions must share exact sourceId, fileId, and executorTerm".to_owned()));
        }
    }
    if !durable_position_precedes(admission, issued) {
        return Err(WireError("credentialless executor epoch admission must durably precede credential lease issuance".to_owned()));
    }
    if lease["credentialState"] == "Issued" {
        if lease["receiveGateState"] != "Held" || !consume.is_null() || !release.is_null() {
            return Err(WireError(
                "Issued+Held credential lease cannot contain consume or release positions"
                    .to_owned(),
            ));
        }
    } else {
        if lease["casTransition"] != "Issued->Consumed"
            || consume.is_null()
            || !durable_position_precedes(issued, consume)
        {
            return Err(WireError(
                "Issued->Consumed CAS must bind an exact consume position strictly after issuance"
                    .to_owned(),
            ));
        }
        if lease["receiveGateState"] == "Held" {
            if !release.is_null() {
                return Err(WireError(
                    "Consumed+Held credential lease cannot contain a release position".to_owned(),
                ));
            }
        } else if release.is_null() || !durable_position_precedes(consume, release) {
            return Err(WireError(
                "Consumed+Released receive position must strictly follow the CAS consume position"
                    .to_owned(),
            ));
        }
    }
    Ok(())
}

pub fn verify_credential_unseal_lease(
    lease: &Value,
    token_response: &VerifiedTokenRequestResponse,
) -> Result<VerifiedCredentialUnsealLease, WireError> {
    validate_credential_unseal_lifecycle(lease)?;
    let typed = serde_json::from_value::<CredentialUnsealLeasePayload>(lease.clone())
        .map_err(|error| WireError(format!("credential unseal typed parsing failed: {error}")))?;
    let response = &token_response.authority;
    if typed.token_pod_uid != typed.executor_pod_uid
        || typed.token_audience != EAD_TOKEN_AUDIENCE
        || typed.token_response_sha256 != response.token_response_sha256
        || typed.token_audience != response.audience
        || typed.token_pod_uid != response.pod_uid
        || typed.token_expires_at != response.expires_at
        || response.request_uid.is_empty()
        || response.request_resource_version.is_empty()
    {
        return Err(WireError(
            "credential unseal requires exact opaque verified TokenRequest response authority"
                .to_owned(),
        ));
    }
    if lease["credentialState"] != "Consumed"
        || lease["receiveGateState"] != "Released"
        || lease["releasePosition"].is_null()
    {
        return Err(WireError(
            "credential unseal authority requires Consumed+Released durable state".to_owned(),
        ));
    }
    let bytes = serde_json::to_vec(lease)
        .map_err(|error| WireError(format!("credential lease serialization failed: {error}")))?;
    Ok(VerifiedCredentialUnsealLease {
        lease: lease.clone(),
        digest: hex::encode(Sha256::digest(bytes)),
    })
}

#[derive(Clone)]
pub struct NativeExecutorEadDecision {
    campaign_id: String,
    admission_head_sha256: String,
    credentialless_attestation_sha256: String,
    executor_epoch_admission_sha256: String,
    executor_epoch_admission_position: Value,
    ead_evidence_sha256: String,
    credential_lease_sha256: String,
    executor_pod_uid: String,
    token_response_sha256: String,
    token_audience: String,
    token_expires_at: String,
    durable_decision_position: Value,
    durable_head_sha256: String,
}

pub struct VerifiedCampaignEad {
    campaign_id: String,
    admission_head_sha256: String,
    ead_evidence_sha256: String,
    durable_head_sha256: String,
}

impl VerifiedCampaignEad {
    pub fn campaign_id(&self) -> &str {
        &self.campaign_id
    }
    pub fn admission_head_sha256(&self) -> &str {
        &self.admission_head_sha256
    }
    pub fn ead_evidence_sha256(&self) -> &str {
        &self.ead_evidence_sha256
    }
    pub fn durable_head_sha256(&self) -> &str {
        &self.durable_head_sha256
    }
}

pub fn verify_campaign_ead(
    credential: &VerifiedCredentialUnsealLease,
    decision: &NativeExecutorEadDecision,
) -> Result<VerifiedCampaignEad, WireError> {
    let lease = &credential.lease;
    let release = &lease["releasePosition"];
    let position = &decision.durable_decision_position;
    let same_stream = position["sourceId"] == release["sourceId"]
        && position["fileId"] == release["fileId"]
        && position["executorTerm"] == release["executorTerm"];
    let follows = position["sequence"]
        .as_u64()
        .zip(release["sequence"].as_u64())
        .is_some_and(|(current, prior)| {
            current > prior
                || (current == prior
                    && position["offset"]
                        .as_u64()
                        .zip(release["offset"].as_u64())
                        .is_some_and(|(current_offset, prior_offset)| {
                            current_offset > prior_offset
                        }))
        });
    if decision.credential_lease_sha256 != credential.digest
        || lease["campaignId"] != decision.campaign_id
        || lease["admissionHeadSha256"] != decision.admission_head_sha256
        || lease["credentiallessAttestationSha256"] != decision.credentialless_attestation_sha256
        || lease["executorEpochAdmissionSha256"] != decision.executor_epoch_admission_sha256
        || lease["executorEpochAdmissionPosition"] != decision.executor_epoch_admission_position
        || lease["eadEvidenceSha256"] != decision.ead_evidence_sha256
        || lease["executorPodUid"] != decision.executor_pod_uid
        || lease["tokenResponseSha256"] != decision.token_response_sha256
        || lease["tokenAudience"] != decision.token_audience
        || lease["tokenExpiresAt"] != decision.token_expires_at
        || decision.token_audience != EAD_TOKEN_AUDIENCE
        || position["recordSha256"] != decision.durable_head_sha256
        || !same_stream
        || !follows
    {
        return Err(WireError("campaign EAD decision does not bind exact credential, TokenRequest, identity, evidence, and durable head".to_owned()));
    }
    Ok(VerifiedCampaignEad {
        campaign_id: decision.campaign_id.clone(),
        admission_head_sha256: decision.admission_head_sha256.clone(),
        ead_evidence_sha256: decision.ead_evidence_sha256.clone(),
        durable_head_sha256: decision.durable_head_sha256.clone(),
    })
}

#[cfg(test)]
mod authority_tests {
    use super::*;
    use ed25519_dalek::{Signer, SigningKey};
    use serde_json::json;

    struct AuthorityFixture {
        keyring: TrustedKeyring,
        stack_key: SigningKey,
        effect_key: SigningKey,
        host_key: SigningKey,
        request_bytes: Vec<u8>,
        response_bytes: Vec<u8>,
        spawn_bytes: Vec<u8>,
        grant_lifecycle: VerifiedGrantLifecycle,
        spawn_lifecycle: VerifiedSpawnLifecycle,
        enrollment: VerifiedHostWitnessEnrollment,
        token_review: VerifiedServiceAccountTokenReview,
        consume_context: VerifiedSpawnConsumeContext,
    }

    fn position(sequence: u64) -> Value {
        json!({"sourceId":"wal","fileId":"fen.wal","executorTerm":1,"sequence":sequence,"offset":0,"recordSha256":format!("{:064x}", sequence)})
    }

    fn spki_sha256(key: &SigningKey) -> String {
        let mut spki = hex::decode("302a300506032b6570032100").expect("DER prefix");
        spki.extend_from_slice(key.verifying_key().as_bytes());
        hex::encode(Sha256::digest(spki))
    }

    fn sign_envelope(
        payload_type: PayloadType,
        key_id: &str,
        key: &SigningKey,
        payload: &Value,
    ) -> Vec<u8> {
        let payload_bytes = canonical_value(payload).into_bytes();
        let signature = key.sign(&signing_preimage(
            "chaos.signed-control-envelope/v2",
            2,
            payload_type,
            key_id,
            &payload_bytes,
        ));
        canonical_value(&json!({
            "schemaVersion":"chaos.signed-control-envelope/v2",
            "protocolVersion":2,
            "payloadType":payload_type.wire_name(),
            "payloadBase64":BASE64.encode(&payload_bytes),
            "payloadSha256":hex::encode(Sha256::digest(&payload_bytes)),
            "keyId":key_id,
            "signatureBase64":BASE64.encode(signature.to_bytes()),
        }))
        .into_bytes()
    }

    fn nested_witness(key: &SigningKey, payload: &Value) -> Value {
        let bytes = canonical_value(payload).into_bytes();
        let mut preimage = HOST_WITNESS_DOMAIN.to_vec();
        preimage.extend_from_slice(&bytes);
        let signature = key.sign(&preimage);
        json!({
            "payloadBase64":BASE64.encode(&bytes),
            "payloadSha256":hex::encode(Sha256::digest(&bytes)),
            "keyId":"host-key",
            "signatureBase64":BASE64.encode(signature.to_bytes()),
        })
    }

    fn fixture() -> AuthorityFixture {
        let stack_key = SigningKey::from_bytes(&[1_u8; 32]);
        let effect_key = SigningKey::from_bytes(&[2_u8; 32]);
        let host_key = SigningKey::from_bytes(&[3_u8; 32]);
        let ephemeral_key = SigningKey::from_bytes(&[4_u8; 32]);
        let keyring = BTreeMap::from([
            (
                "stack-key".to_owned(),
                TrustedKeyEntry {
                    role: SignerRole::Stackd,
                    public_key_base64: BASE64.encode(stack_key.verifying_key().as_bytes()),
                    receiver_id: None,
                    receiver_incarnation: None,
                    witness_id: None,
                    witness_enrollment_id: None,
                    witness_incarnation: None,
                    witness_validity_epoch: None,
                },
            ),
            (
                "effect-key".to_owned(),
                TrustedKeyEntry {
                    role: SignerRole::EffectExecutor,
                    public_key_base64: BASE64.encode(effect_key.verifying_key().as_bytes()),
                    receiver_id: None,
                    receiver_incarnation: None,
                    witness_id: None,
                    witness_enrollment_id: None,
                    witness_incarnation: None,
                    witness_validity_epoch: None,
                },
            ),
            (
                "host-key".to_owned(),
                TrustedKeyEntry {
                    role: SignerRole::HostWitness,
                    public_key_base64: BASE64.encode(host_key.verifying_key().as_bytes()),
                    receiver_id: None,
                    receiver_incarnation: None,
                    witness_id: None,
                    witness_enrollment_id: None,
                    witness_incarnation: None,
                    witness_validity_epoch: None,
                },
            ),
        ]);
        let ephemeral_public_key = BASE64.encode(ephemeral_key.verifying_key().as_bytes());
        let ephemeral_key_id = format!("ed25519-spki-sha256:{}", spki_sha256(&ephemeral_key));
        let boot_nonce = BASE64.encode([5_u8; 24]);
        let request = json!({"schemaVersion":"chaos.generation-grant-request/v1","campaignId":"campaign-1","universe":0,"podUid":"pod-1","namespace":"chaos-system","serviceAccountName":"stackd","containerName":"stackd","ephemeralPublicKeyBase64":ephemeral_public_key,"bootNonceBase64":boot_nonce,"serviceAccountTokenAudience":GENERATION_GRANT_TOKEN_AUDIENCE,"serviceAccountTokenSha256":"a".repeat(64),"requestId":"request-1"});
        let request_bytes = sign_envelope(
            PayloadType::GenerationGrantRequest,
            &ephemeral_key_id,
            &ephemeral_key,
            &request,
        );
        parse_signed_envelope(&request_bytes, &keyring).expect("real signed grant request");
        let request_sha256 = hex::encode(Sha256::digest(&request_bytes));
        let grant_lifecycle_value = json!({"schemaVersion":"chaos.generation-grant-lifecycle/v1","campaignId":"campaign-1","grantId":"grant-1","executorTerm":1,"entries": GRANT_STATES.iter().enumerate().map(|(index,state)| json!({"state":state,"position":position(index as u64 + 1)})).collect::<Vec<_>>()});
        let witness_payload = json!({"schemaVersion":"chaos.host-witness/v1","campaignId":"campaign-1","universe":0,"podUid":"pod-1","containerName":"stackd","agentIncarnationId":"agent-1-boot-1","canonicalContainerId":format!("containerd://{}", "a".repeat(64)),"initPid":10,"initStartTimeTicks":20,"bootNonceBase64":boot_nonce,"ephemeralPublicKeyBase64":ephemeral_public_key,"podResourceVersion":"12","containerStartedAt":"2026-07-12T00:00:00Z","generationEpoch":1,"executorTerm":1,"leaseHolderIncarnation":"lease-holder","leaseAcquisitionId":"lease","leaseAcquisitionTokenSha256":"b".repeat(64),"requestSha256":request_sha256,"witnessedAt":"2026-07-12T00:00:01Z"});
        let response = json!({"schemaVersion":"chaos.generation-grant-response/v1","campaignId":"campaign-1","universe":0,"grantId":"grant-1","requestId":"request-1","podUid":"pod-1","containerName":"stackd","ephemeralPublicKeyBase64":ephemeral_public_key,"bootNonceBase64":boot_nonce,"generationEpoch":1,"executorTerm":1,"leaseHolderIncarnation":"lease-holder","leaseAcquisitionId":"lease","leaseAcquisitionTokenSha256":"b".repeat(64),"requestSha256":request_sha256,"grantLifecycleSha256":hex::encode(Sha256::digest(canonical_value(&grant_lifecycle_value).as_bytes())),"releaseAuthorizedPosition":position(3),"state":"Consumed","hostWitness":nested_witness(&host_key, &witness_payload)});
        let response_bytes = sign_envelope(
            PayloadType::GenerationGrantResponse,
            "effect-key",
            &effect_key,
            &response,
        );
        parse_signed_envelope(&response_bytes, &keyring)
            .expect("real signed response and nested witness");
        let response_sha256 = hex::encode(Sha256::digest(&response_bytes));
        let host_spki = spki_sha256(&host_key);
        let spawn = json!({"schemaVersion":"chaos.spawn-lease/v1","spawnLeaseId":"spawn-1","campaignId":"campaign-1","grantId":"grant-1","grantConsumedSha256":response_sha256,"releaseManifestSha256":"5".repeat(64),"machineId":"machine","bootId":"boot","nodeId":"node","hostIncarnation":"host","enrollmentEpoch":1,"hostWitnessSignerSpkiSha256":host_spki,"freshnessLease":{"leaseId":"fresh","digestSha256":"e".repeat(64),"clockId":"linux-boottime","bootId":"boot","consumeEpoch":7,"expiresAtTicks":5000,"policy":"MustBeFreshAtConsume"},"admissionHeadSha256":"f".repeat(64),"witnessValidityEpoch":1,"rootGeneration":1,"storageGeneration":null,"executorTerm":1,"monotonicClockId":"linux-boottime","consumeEpoch":7,"executableRootLease":{"leaseId":"root","digestSha256":"1".repeat(64),"clockId":"linux-boottime","bootId":"boot","consumeEpoch":7,"expiresAtTicks":5000,"policy":"FinalExecutableRoot"},"containerId":format!("containerd://{}", "a".repeat(64)),"launcherFd":{"fd":3,"identity":"launcher","sha256":"2".repeat(64)},"executableFd":{"fd":4,"identity":"executable","sha256":"3".repeat(64)},"intendedChildIdentity":"child","issuedPosition":position(1),"expiresAtTicks":5000,"singleUseRow":{"rowKey":"row","expectedState":"Issued"}});
        let spawn_bytes = sign_envelope(PayloadType::SpawnLease, "host-key", &host_key, &spawn);
        parse_signed_envelope(&spawn_bytes, &keyring)
            .expect("real signed issuance-only spawn lease");
        let spawn_sha256 = hex::encode(Sha256::digest(&spawn_bytes));
        let spawn_lifecycle = VerifiedSpawnLifecycle {
            value: json!({"schemaVersion":"chaos.spawn-lease-lifecycle/v1","spawnLeaseId":"spawn-1","campaignId":"campaign-1","grantId":"grant-1","signedSpawnLeaseSha256":spawn_sha256,"executorTerm":1,"rowKey":"row","entries":SPAWN_STATES.iter().enumerate().map(|(index,state)| json!({"state":state,"position":position(index as u64 + 1)})).collect::<Vec<_>>(),"singleUseCas":{"rowKey":"row","from":"Issued","to":"Consumed","affectedRows":1,"position":position(3)}}),
        };
        let enrollment = VerifiedHostWitnessEnrollment {
            key_id: "host-key".to_owned(),
            signer_spki_sha256: host_spki,
            campaign_id: "campaign-1".to_owned(),
            release_manifest_sha256: "5".repeat(64),
            machine_id: "machine".to_owned(),
            boot_id: "boot".to_owned(),
            node_id: "node".to_owned(),
            host_incarnation: "host".to_owned(),
            enrollment_epoch: 1,
            validity_epoch: 1,
            admission_head_sha256: "f".repeat(64),
            root_generation: 1,
            valid_from_epoch: 1,
            valid_through_epoch: 2,
            revocation_epoch: None,
        };
        AuthorityFixture {
            keyring,
            stack_key,
            effect_key,
            host_key,
            request_bytes,
            response_bytes,
            spawn_bytes,
            grant_lifecycle: VerifiedGrantLifecycle {
                value: grant_lifecycle_value,
            },
            spawn_lifecycle,
            enrollment,
            token_review: VerifiedServiceAccountTokenReview {
                authority: validate_service_account_token_review_authority_shape(&json!({
                    "tokenSha256":"a".repeat(64),"audience":GENERATION_GRANT_TOKEN_AUDIENCE,
                    "podUid":"pod-1","namespace":"chaos-system","serviceAccountName":"stackd","containerName":"stackd",
                    "expiresAt":"2026-07-12T01:00:00Z","reviewUid":"review-1","reviewResourceVersion":"42",
                    "reviewedAt":"2026-07-12T00:00:00Z","validAtReview":true,"freshnessVerified":true,"observedBeforeExpiry":true
                })).expect("valid TokenReview authority"),
            },
            consume_context: VerifiedSpawnConsumeContext {
                clock_id: "linux-boottime".to_owned(),
                boot_id: "boot".to_owned(),
                consume_ticks: 4000,
                consume_epoch: 7,
                consume_position: position(3),
            },
        }
    }

    fn grant(fixture: &AuthorityFixture) -> VerifiedGrantConsumed {
        let request =
            parse_signed_envelope(&fixture.request_bytes, &fixture.keyring).expect("request");
        let verified_request = verify_grant_request(&request, &fixture.token_review)
            .expect("request TokenReview authority");
        let response =
            parse_signed_envelope(&fixture.response_bytes, &fixture.keyring).expect("response");
        validate_grant_consumed(&verified_request, &response, &fixture.grant_lifecycle)
            .expect("Consumed grant")
    }

    #[test]
    fn canonical_integer_lexemes_match_typescript_policy() {
        for bytes in [
            br#"{"value":1.0}"#.as_slice(),
            br#"{"value":1e0}"#.as_slice(),
            br#"{"value":-0}"#.as_slice(),
        ] {
            assert!(reject_noncanonical_json_numbers(bytes).is_err());
        }
        assert!(reject_noncanonical_json_numbers(br#"{"value":1}"#).is_ok());
    }

    #[test]
    fn journal_u64_decimals_reject_normalizing_or_overflowing_forms() {
        for value in ["-1", "+1", "01", " 1", "", "18446744073709551616"] {
            assert!(
                parse_u64_decimal(value, "journal position").is_err(),
                "{value:?}"
            );
        }
        assert_eq!(
            parse_u64_decimal("0", "journal position").expect("canonical zero"),
            0
        );
        assert_eq!(
            parse_u64_decimal("18446744073709551615", "journal position").expect("u64 maximum"),
            u64::MAX
        );
    }

    #[test]
    fn shared_goldens_complete_the_full_request_consumed_spawn_chain() {
        let fixture_path = |name: &str| {
            std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
                .join("../../fixtures/chaos-wire")
                .join(name)
        };
        let keyring: TrustedKeyring = serde_json::from_slice(
            &std::fs::read(fixture_path("trusted-keyring.valid.json")).expect("shared keyring"),
        )
        .expect("parse shared keyring");
        let request = parse_signed_envelope(
            &std::fs::read(fixture_path(
                "signed-envelope.generation-grant-request.valid.json",
            ))
            .expect("shared request"),
            &keyring,
        )
        .expect("verify shared request");
        let review = VerifiedServiceAccountTokenReview {
            authority: validate_service_account_token_review_authority_shape(&json!({
                "tokenSha256":"a".repeat(64),"audience":GENERATION_GRANT_TOKEN_AUDIENCE,
                "podUid":"pod-1","namespace":"chaos-system","serviceAccountName":"stackd","containerName":"stackd",
                "expiresAt":"2026-07-12T01:00:00Z","reviewUid":"review-1","reviewResourceVersion":"42",
                "reviewedAt":"2026-07-12T00:00:00Z","validAtReview":true,"freshnessVerified":true,"observedBeforeExpiry":true
            })).expect("valid TokenReview authority"),
        };
        let request = verify_grant_request(&request, &review).expect("shared request authority");
        let response = parse_signed_envelope(
            &std::fs::read(fixture_path(
                "signed-envelope.generation-grant-response.valid.json",
            ))
            .expect("shared response"),
            &keyring,
        )
        .expect("verify shared response");
        let grant_lifecycle = VerifiedGrantLifecycle {
            value: serde_json::from_slice(
                &std::fs::read(fixture_path("generation-grant-lifecycle.valid.json"))
                    .expect("grant lifecycle"),
            )
            .expect("parse grant lifecycle"),
        };
        let grant = validate_grant_consumed(&request, &response, &grant_lifecycle)
            .expect("shared grant Consumed");
        let spawn = parse_signed_envelope(
            &std::fs::read(fixture_path("signed-envelope.spawn-lease.valid.json"))
                .expect("shared spawn"),
            &keyring,
        )
        .expect("verify shared spawn");
        let spawn_lifecycle = VerifiedSpawnLifecycle {
            value: serde_json::from_slice(
                &std::fs::read(fixture_path("spawn-lease-lifecycle.valid.json"))
                    .expect("spawn lifecycle"),
            )
            .expect("parse spawn lifecycle"),
        };
        let enrollment = VerifiedHostWitnessEnrollment {
            key_id: "host-rfc8032".to_owned(),
            signer_spki_sha256: "8d39ba50abe50f77b6bb8ae7b6927aff7ffbeba35ad2837c0e51e82bcbcc60d5"
                .to_owned(),
            campaign_id: "campaign-001".to_owned(),
            release_manifest_sha256: "5".repeat(64),
            machine_id: "machine".to_owned(),
            boot_id: "boot".to_owned(),
            node_id: "node".to_owned(),
            host_incarnation: "host".to_owned(),
            enrollment_epoch: 1,
            validity_epoch: 1,
            admission_head_sha256: "f".repeat(64),
            root_generation: 1,
            valid_from_epoch: 1,
            valid_through_epoch: 2,
            revocation_epoch: None,
        };
        let consume = VerifiedSpawnConsumeContext {
            clock_id: "linux-boottime".to_owned(),
            boot_id: "boot".to_owned(),
            consume_ticks: 4000,
            consume_epoch: 11,
            consume_position: json!({"sourceId":"wal","fileId":"fen.wal","executorTerm":4,"sequence":3,"offset":0,"recordSha256":"3".repeat(64)}),
        };
        validate_spawn_lease_eligibility(&grant, &spawn, &spawn_lifecycle, &enrollment, &consume)
            .expect("shared full authority chain");
    }

    #[test]
    fn credential_unseal_requires_exact_verified_token_request_authority() {
        let digest = "a".repeat(64);
        let lease = json!({
            "schemaVersion":"chaos.credential-unseal-lease/v1","leaseId":"lease-1","campaignId":"campaign-1","eadEvidenceSha256":digest,"executorPodUid":"pod-1",
            "canonicalContainerId":format!("containerd://{}", "b".repeat(64)),"rootGeneration":1,
            "admissionHeadSha256":digest,"freshnessLeaseSha256":digest,"credentiallessAttestationSha256":"c".repeat(64),"executorEpochAdmissionSha256":"d".repeat(64),"executorEpochAdmissionPosition":position(0),
            "tokenAudience":EAD_TOKEN_AUDIENCE,"tokenPodUid":"pod-1","tokenExpiresAt":"2026-07-12T01:00:00Z",
            "tokenResponseSha256":digest,"generationKeyFingerprintSha256":digest,"credentialState":"Consumed",
            "receiveGateState":"Released","casTransition":"Issued->Consumed","issuedPosition":position(1),
            "consumePosition":position(2),"releasePosition":position(3),"acknowledgementState":"Unknown",
            "ackPolicy":"NoRetransmit","crashAfterConsumeOutcome":"InfrastructureFailed","executorReplacementAllowed":false
        });
        let mut issued = lease.clone();
        issued["credentialState"] = json!("Issued");
        issued["receiveGateState"] = json!("Held");
        issued["consumePosition"] = Value::Null;
        issued["releasePosition"] = Value::Null;
        validate_credential_unseal_lifecycle(&issued).expect("Issued+Held ordering");
        let mut consumed_held = lease.clone();
        consumed_held["receiveGateState"] = json!("Held");
        consumed_held["releasePosition"] = Value::Null;
        validate_credential_unseal_lifecycle(&consumed_held).expect("Consumed+Held ordering");
        let mut authority = VerifiedTokenRequestResponse {
            authority: validate_token_request_response_authority_shape(&json!({
                "tokenResponseSha256":digest,"audience":EAD_TOKEN_AUDIENCE,"podUid":"pod-1",
                "expiresAt":"2026-07-12T01:00:00Z","requestUid":"request-1","requestResourceVersion":"7"
            }))
            .expect("valid TokenRequest response authority"),
        };
        for invalid in [
            {
                let mut value = lease.clone();
                value["executorEpochAdmissionPosition"] = position(1);
                value
            },
            {
                let mut value = lease.clone();
                value["executorEpochAdmissionPosition"]["sourceId"] = json!("other");
                value
            },
            {
                let mut value = lease.clone();
                value["executorEpochAdmissionPosition"]["executorTerm"] = json!(8);
                value
            },
            {
                let mut value = lease.clone();
                value["consumePosition"] = position(1);
                value
            },
            {
                let mut value = lease.clone();
                value["consumePosition"] = position(0);
                value
            },
            {
                let mut value = lease.clone();
                value["releasePosition"] = position(2);
                value
            },
            {
                let mut value = lease.clone();
                value["releasePosition"] = position(1);
                value
            },
        ] {
            assert!(validate_credential_unseal_lifecycle(&invalid).is_err());
        }
        let credential = verify_credential_unseal_lease(&lease, &authority)
            .expect("exact TokenRequest authority");
        let durable_decision_position = position(4);
        let decision = NativeExecutorEadDecision {
            campaign_id: "campaign-1".to_owned(),
            admission_head_sha256: digest.clone(),
            credentialless_attestation_sha256: "c".repeat(64),
            executor_epoch_admission_sha256: "d".repeat(64),
            executor_epoch_admission_position: position(0),
            ead_evidence_sha256: digest.clone(),
            credential_lease_sha256: credential.digest.clone(),
            executor_pod_uid: "pod-1".to_owned(),
            token_response_sha256: digest.clone(),
            token_audience: EAD_TOKEN_AUDIENCE.to_owned(),
            token_expires_at: "2026-07-12T01:00:00Z".to_owned(),
            durable_head_sha256: durable_decision_position["recordSha256"]
                .as_str()
                .unwrap()
                .to_owned(),
            durable_decision_position,
        };
        verify_campaign_ead(&credential, &decision).expect("exact EAD decision authority");
        let mut cas_position_mismatch = lease.clone();
        cas_position_mismatch["consumePosition"]["offset"] = json!(1);
        let changed_credential = verify_credential_unseal_lease(&cas_position_mismatch, &authority)
            .expect("ordered changed CAS position");
        assert!(verify_campaign_ead(&changed_credential, &decision).is_err());
        let mut wrong_decision = decision.clone();
        wrong_decision.campaign_id = "other".to_owned();
        assert!(verify_campaign_ead(&credential, &wrong_decision).is_err());
        wrong_decision = decision.clone();
        wrong_decision.credentialless_attestation_sha256 = "b".repeat(64);
        assert!(verify_campaign_ead(&credential, &wrong_decision).is_err());
        wrong_decision = decision.clone();
        wrong_decision.executor_epoch_admission_sha256 = "b".repeat(64);
        assert!(verify_campaign_ead(&credential, &wrong_decision).is_err());
        wrong_decision = decision.clone();
        wrong_decision.executor_epoch_admission_position = position(1);
        assert!(verify_campaign_ead(&credential, &wrong_decision).is_err());
        wrong_decision = decision.clone();
        wrong_decision.token_response_sha256 = "b".repeat(64);
        assert!(verify_campaign_ead(&credential, &wrong_decision).is_err());
        wrong_decision = decision.clone();
        wrong_decision.durable_head_sha256 = "b".repeat(64);
        assert!(verify_campaign_ead(&credential, &wrong_decision).is_err());
        for final_position in [position(2), position(3)] {
            wrong_decision = decision.clone();
            wrong_decision.durable_head_sha256 =
                final_position["recordSha256"].as_str().unwrap().to_owned();
            wrong_decision.durable_decision_position = final_position;
            assert!(verify_campaign_ead(&credential, &wrong_decision).is_err());
        }
        authority.authority.pod_uid = "other".to_owned();
        assert!(verify_credential_unseal_lease(&lease, &authority).is_err());
        let mut wrong_pod = lease.clone();
        wrong_pod["tokenPodUid"] = json!("other");
        assert!(verify_credential_unseal_lease(&wrong_pod, &authority).is_err());
    }

    #[test]
    fn real_signed_spawn_authority_enforces_public_wire_and_private_durable_joins() {
        let mut fixture = fixture();
        let request =
            parse_signed_envelope(&fixture.request_bytes, &fixture.keyring).expect("request");
        verify_grant_request(&request, &fixture.token_review)
            .expect("verified TokenReview request");
        fixture.token_review.authority.pod_uid = "other-pod".to_owned();
        assert!(verify_grant_request(&request, &fixture.token_review).is_err());
        fixture.token_review.authority.pod_uid = "pod-1".to_owned();
        fixture.token_review.authority.valid_at_review = false;
        assert!(verify_grant_request(&request, &fixture.token_review).is_err());
        fixture.token_review.authority.valid_at_review = true;
        fixture.token_review.authority.freshness_verified = false;
        assert!(verify_grant_request(&request, &fixture.token_review).is_err());
        fixture.token_review.authority.freshness_verified = true;
        fixture.token_review.authority.observed_before_expiry = false;
        assert!(verify_grant_request(&request, &fixture.token_review).is_err());
        fixture.token_review.authority.observed_before_expiry = true;
        let verified_spawn =
            parse_signed_envelope(&fixture.spawn_bytes, &fixture.keyring).expect("spawn");
        validate_spawn_lease_eligibility(
            &grant(&fixture),
            &verified_spawn,
            &fixture.spawn_lifecycle,
            &fixture.enrollment,
            &fixture.consume_context,
        )
        .expect("eligible");

        let spawn_payload = match verified_spawn.payload() {
            ValidatedPayload::SpawnLease(payload) => serde_json::to_value(payload).unwrap(),
            _ => unreachable!(),
        };
        for invalid in [
            {
                let mut value = spawn_payload.clone();
                value["freshnessLease"]
                    .as_object_mut()
                    .unwrap()
                    .remove("digestSha256");
                value["freshnessLease"]["digest"] = json!("e".repeat(64));
                value
            },
            {
                let mut value = spawn_payload.clone();
                value["maxLeaseSeconds"] = json!(60);
                value
            },
            {
                let mut value = spawn_payload.clone();
                value["freshnessLease"]["policy"] = json!("FinalExecutableRoot");
                value
            },
            {
                let mut value = spawn_payload.clone();
                value["executableRootLease"]["policy"] = json!("MustBeFreshAtConsume");
                value
            },
        ] {
            let bytes = sign_envelope(
                PayloadType::SpawnLease,
                "host-key",
                &fixture.host_key,
                &invalid,
            );
            assert!(parse_signed_envelope(&bytes, &fixture.keyring).is_err());
        }
        fixture.enrollment.campaign_id = "other-campaign".to_owned();
        assert!(
            validate_spawn_lease_eligibility(
                &grant(&fixture),
                &verified_spawn,
                &fixture.spawn_lifecycle,
                &fixture.enrollment,
                &fixture.consume_context,
            )
            .is_err()
        );
        fixture.enrollment.campaign_id = "campaign-1".to_owned();
        let freshness_mutations: [fn(&mut Value); 8] = [
            |value| value["expiresAtTicks"] = json!(4000),
            |value| value["freshnessLease"]["expiresAtTicks"] = json!(4000),
            |value| value["executableRootLease"]["expiresAtTicks"] = json!(4000),
            |value| value["monotonicClockId"] = json!("other-clock"),
            |value| value["freshnessLease"]["clockId"] = json!("other-clock"),
            |value| value["executableRootLease"]["bootId"] = json!("other-boot"),
            |value| value["consumeEpoch"] = json!(8),
            |value| value["freshnessLease"]["consumeEpoch"] = json!(8),
        ];
        for mutate in freshness_mutations {
            let mut payload = spawn_payload.clone();
            mutate(&mut payload);
            let bytes = sign_envelope(
                PayloadType::SpawnLease,
                "host-key",
                &fixture.host_key,
                &payload,
            );
            if let Ok(spawn) = parse_signed_envelope(&bytes, &fixture.keyring) {
                let mut lifecycle = VerifiedSpawnLifecycle {
                    value: fixture.spawn_lifecycle.value.clone(),
                };
                lifecycle.value["signedSpawnLeaseSha256"] =
                    json!(hex::encode(Sha256::digest(&bytes)));
                assert!(
                    validate_spawn_lease_eligibility(
                        &grant(&fixture),
                        &spawn,
                        &lifecycle,
                        &fixture.enrollment,
                        &fixture.consume_context,
                    )
                    .is_err()
                );
            }
        }
        fixture.consume_context.consume_position = position(4);
        assert!(
            validate_spawn_lease_eligibility(
                &grant(&fixture),
                &verified_spawn,
                &fixture.spawn_lifecycle,
                &fixture.enrollment,
                &fixture.consume_context,
            )
            .is_err()
        );
        fixture.consume_context.consume_position = position(3);
        let envelope: Value = serde_json::from_slice(&fixture.spawn_bytes).unwrap();
        let reordered = format!(
            "{{\"signatureBase64\":{},\"keyId\":{},\"payloadBase64\":{},\"payloadSha256\":{},\"payloadType\":{},\"protocolVersion\":1,\"schemaVersion\":{}}}",
            envelope["signatureBase64"],
            envelope["keyId"],
            envelope["payloadBase64"],
            envelope["payloadSha256"],
            envelope["payloadType"],
            envelope["schemaVersion"]
        );
        assert!(parse_signed_envelope(reordered.as_bytes(), &fixture.keyring).is_err());
        let mut whitespace = fixture.spawn_bytes.clone();
        whitespace.push(b' ');
        assert!(parse_signed_envelope(&whitespace, &fixture.keyring).is_err());
        let mut wrong_key = spawn_payload.clone();
        wrong_key["spawnLeaseId"] = json!("wrong-key");
        let bytes = sign_envelope(
            PayloadType::SpawnLease,
            "stack-key",
            &fixture.stack_key,
            &wrong_key,
        );
        assert!(parse_signed_envelope(&bytes, &fixture.keyring).is_err());
        let payload_bytes = canonical_value(&spawn_payload).into_bytes();
        let mut wrong_domain_preimage = b"wrong-control-domain\0".to_vec();
        wrong_domain_preimage.extend_from_slice(&payload_bytes);
        let wrong_domain_signature = fixture.host_key.sign(&wrong_domain_preimage);
        let wrong_domain = canonical_value(&json!({"schemaVersion":"chaos.signed-control-envelope/v2","protocolVersion":2,"payloadType":"spawn-lease","payloadBase64":BASE64.encode(&payload_bytes),"payloadSha256":hex::encode(Sha256::digest(&payload_bytes)),"keyId":"host-key","signatureBase64":BASE64.encode(wrong_domain_signature.to_bytes())})).into_bytes();
        assert!(parse_signed_envelope(&wrong_domain, &fixture.keyring).is_err());

        let mut wrong_request_response: Value = serde_json::from_slice(
            parse_signed_envelope(&fixture.response_bytes, &fixture.keyring)
                .unwrap()
                .payload_bytes(),
        )
        .unwrap();
        wrong_request_response["requestSha256"] = json!("9".repeat(64));
        let mut witness: Value = serde_json::from_slice(
            &BASE64
                .decode(
                    wrong_request_response["hostWitness"]["payloadBase64"]
                        .as_str()
                        .unwrap(),
                )
                .unwrap(),
        )
        .unwrap();
        witness["requestSha256"] = json!("9".repeat(64));
        wrong_request_response["hostWitness"] = nested_witness(&fixture.host_key, &witness);
        let bytes = sign_envelope(
            PayloadType::GenerationGrantResponse,
            "effect-key",
            &fixture.effect_key,
            &wrong_request_response,
        );
        let response =
            parse_signed_envelope(&bytes, &fixture.keyring).expect("schema-valid wrong request");
        let request = parse_signed_envelope(&fixture.request_bytes, &fixture.keyring).unwrap();
        let request = verify_grant_request(&request, &fixture.token_review).unwrap();
        assert!(validate_grant_consumed(&request, &response, &fixture.grant_lifecycle).is_err());
        let mut wrong_nested = wrong_request_response.clone();
        wrong_nested["hostWitness"]["keyId"] = json!("effect-key");
        let bytes = sign_envelope(
            PayloadType::GenerationGrantResponse,
            "effect-key",
            &fixture.effect_key,
            &wrong_nested,
        );
        assert!(parse_signed_envelope(&bytes, &fixture.keyring).is_err());

        for field in [
            "containerId",
            "releaseManifestSha256",
            "hostWitnessSignerSpkiSha256",
        ] {
            let mut payload = spawn_payload.clone();
            payload[field] = json!(if field == "containerId" {
                format!("containerd://{}", "b".repeat(64))
            } else {
                "7".repeat(64)
            });
            let bytes = sign_envelope(
                PayloadType::SpawnLease,
                "host-key",
                &fixture.host_key,
                &payload,
            );
            let spawn = parse_signed_envelope(&bytes, &fixture.keyring)
                .expect("schema-valid adverse spawn");
            assert!(
                validate_spawn_lease_eligibility(
                    &grant(&fixture),
                    &spawn,
                    &fixture.spawn_lifecycle,
                    &fixture.enrollment,
                    &fixture.consume_context,
                )
                .is_err(),
                "{field}"
            );
        }
        let lifecycle_mutations: [fn(&mut Value); 6] = [
            |value: &mut Value| value["entries"][0]["position"]["sequence"] = json!(9),
            |value: &mut Value| value["singleUseCas"]["rowKey"] = json!("other"),
            |value: &mut Value| value["singleUseCas"]["from"] = json!("wrong"),
            |value: &mut Value| value["singleUseCas"]["to"] = json!("wrong"),
            |value: &mut Value| value["singleUseCas"]["affectedRows"] = json!(0),
            |value: &mut Value| value["singleUseCas"]["position"]["sequence"] = json!(4),
        ];
        for mutate in lifecycle_mutations {
            let mut lifecycle = VerifiedSpawnLifecycle {
                value: fixture.spawn_lifecycle.value.clone(),
            };
            mutate(&mut lifecycle.value);
            assert!(
                validate_spawn_lease_eligibility(
                    &grant(&fixture),
                    &verified_spawn,
                    &lifecycle,
                    &fixture.enrollment,
                    &fixture.consume_context,
                )
                .is_err()
            );
        }
    }

    #[derive(Deserialize)]
    #[serde(rename_all = "camelCase")]
    struct AuthorityParityCorpus {
        rfc3339_policy: String,
        token_review: TokenReviewCorpus,
        credential_unseal: CredentialCorpus,
        spawn_lease: SpawnCorpus,
    }

    #[derive(Deserialize)]
    #[serde(rename_all = "camelCase")]
    struct TokenReviewCorpus {
        request_envelope: String,
        base: Value,
        vectors: Vec<AuthorityVector>,
    }

    #[derive(Deserialize)]
    #[serde(rename_all = "camelCase")]
    struct CredentialCorpus {
        base_lease: Value,
        base_response: Value,
        vectors: Vec<AuthorityVector>,
    }

    #[derive(Deserialize)]
    #[serde(rename_all = "camelCase")]
    struct SpawnCorpus {
        base_envelope: String,
        vectors: Vec<AuthorityVector>,
    }

    #[derive(Deserialize)]
    struct AuthorityVector {
        name: String,
        accepted: bool,
        mutations: Vec<AuthorityMutation>,
    }

    #[derive(Deserialize)]
    struct AuthorityMutation {
        op: String,
        path: Vec<String>,
        value: Option<Value>,
        target: Option<String>,
    }

    fn apply_authority_mutation(value: &mut Value, mutation: &AuthorityMutation) {
        let (field, parents) = mutation.path.split_last().expect("nonempty mutation path");
        let mut parent = value;
        for segment in parents {
            parent = parent
                .as_object_mut()
                .and_then(|object| object.get_mut(segment))
                .expect("mutation parent exists");
        }
        let object = parent.as_object_mut().expect("mutation parent is object");
        if mutation.op == "remove" {
            object.remove(field);
        } else {
            object.insert(
                field.clone(),
                mutation.value.clone().expect("set mutation value"),
            );
        }
    }

    #[test]
    fn opaque_aimock_context_and_receiver_local_freshness_gate_production_authority() {
        #[derive(Deserialize)]
        #[serde(rename_all = "camelCase")]
        struct AimockCorpus {
            keyring: TrustedKeyring,
            goldens: Vec<AimockGolden>,
        }
        #[derive(Deserialize)]
        #[serde(rename_all = "camelCase")]
        struct AimockGolden {
            action_envelope_base64: String,
            control_request_base64: String,
            witness_envelope_base64: String,
            freshness_lease_envelope_base64: String,
            command_bundle_base64: String,
            command_record_base64: String,
            persisted_result_base64: String,
            attestation_envelope_base64: String,
        }
        let corpus: AimockCorpus = serde_json::from_str(include_str!(
            "../../../fixtures/chaos-wire/aimock-authority.v2.json"
        ))
        .expect("aimock corpus");
        let golden = &corpus.goldens[1];
        let decode = |value: &str| BASE64.decode(value).expect("fixture base64");
        let action_bytes = decode(&golden.action_envelope_base64);
        let control_bytes = decode(&golden.control_request_base64);
        let witness_bytes = decode(&golden.witness_envelope_base64);
        let freshness_bytes = decode(&golden.freshness_lease_envelope_base64);
        let parity = validate_chaos_aimock_action_for_parity(
            &action_bytes,
            &control_bytes,
            &witness_bytes,
            &freshness_bytes,
            &corpus.keyring,
        )
        .expect("parity action");
        let action_payload = parity.payload().clone();
        let freshness_envelope = parse_signed_envelope_with_mode(
            &freshness_bytes,
            &corpus.keyring,
            PayloadSchemaMode::ProductionAimock,
        )
        .expect("freshness envelope");
        let lease = match freshness_envelope.payload {
            ValidatedPayload::ChaosAimockFreshnessLease(lease) => *lease,
            _ => panic!("freshness payload"),
        };
        let mut context = VerifiedChaosAimockCampaignContext {
            trusted_keyring: corpus.keyring.clone(),
            campaign_id: action_payload.campaign_id.clone(),
            scenario_id: action_payload.scenario_id.clone(),
            universe: action_payload.universe,
            phase_admission: action_payload.phase_admission.clone(),
            generations: action_payload.generations.clone(),
            executor_fence: action_payload.executor_fence.clone(),
            receiver: action_payload.expected_receiver.clone(),
            witness_signer_id: action_payload.witness.signer_id.clone(),
            witness_key_id: action_payload.witness.key_id.clone(),
            witness_spki_sha256: action_payload.witness.signer_spki_sha256.clone(),
            witness_enrollment_id: action_payload.witness.enrollment_id.clone(),
            witness_incarnation: action_payload.witness.incarnation.clone(),
            witness_validity_epoch: action_payload.witness.validity_epoch,
        };
        let current_with_deadline = |live_deadline: Instant| VerifiedChaosAimockCurrentFreshness {
            lease: lease.clone(),
            lease_envelope_sha256: sha256_hex(&freshness_bytes),
            lease_payload_sha256: action_payload.freshness.lease_payload_sha256.clone(),
            locally_persisted_head_position: lease.persisted_head_position.clone(),
            live_deadline,
        };
        let current = current_with_deadline(
            Instant::now()
                .checked_add(std::time::Duration::from_secs(60))
                .expect("future live deadline"),
        );
        let action = verify_chaos_aimock_action_authority(
            &context,
            &current,
            &action_bytes,
            &control_bytes,
            &witness_bytes,
            &freshness_bytes,
        )
        .expect("opaque production action authority");
        let attestation_bytes = decode(&golden.attestation_envelope_base64);
        let command_bundle_bytes = decode(&golden.command_bundle_base64);
        let command_record_bytes = decode(&golden.command_record_base64);
        let persisted_result_bytes = decode(&golden.persisted_result_base64);
        let attestation_envelope = parse_signed_envelope_with_mode(
            &attestation_bytes,
            &corpus.keyring,
            PayloadSchemaMode::ProductionAimock,
        )
        .expect("attestation envelope");
        let attestation_payload = match attestation_envelope.payload {
            ValidatedPayload::ChaosAimockReceiverAttestation(attestation) => *attestation,
            _ => panic!("attestation payload"),
        };
        let committed_append = VerifiedChaosAimockCommittedAppend {
            position: attestation_payload.committed_journal,
            command_record_sha256: sha256_hex(&command_record_bytes),
        };
        verify_chaos_aimock_receiver_attestation_authority(
            &context,
            &current,
            &action,
            &committed_append,
            ChaosAimockReceiverAuthorityBytes {
                attestation_envelope: &attestation_bytes,
                command_bundle: &command_bundle_bytes,
                command_record: &command_record_bytes,
                persisted_result: &persisted_result_bytes,
            },
        )
        .expect("opaque production receiver attestation authority");

        let wrong_append = VerifiedChaosAimockCommittedAppend {
            command_record_sha256: "f".repeat(64),
            ..committed_append.clone()
        };
        assert!(
            verify_chaos_aimock_receiver_attestation_authority(
                &context,
                &current,
                &action,
                &wrong_append,
                ChaosAimockReceiverAuthorityBytes {
                    attestation_envelope: &attestation_bytes,
                    command_bundle: &command_bundle_bytes,
                    command_record: &command_record_bytes,
                    persisted_result: &persisted_result_bytes,
                },
            )
            .is_err()
        );

        let mut stale_local_freshness = current_with_deadline(
            Instant::now()
                .checked_add(std::time::Duration::from_secs(60))
                .expect("future stale-token deadline"),
        );
        stale_local_freshness
            .locally_persisted_head_position
            .head_digest = "f".repeat(64);
        assert!(
            verify_chaos_aimock_action_authority(
                &context,
                &stale_local_freshness,
                &action_bytes,
                &control_bytes,
                &witness_bytes,
                &freshness_bytes,
            )
            .is_err()
        );

        let receiver_id = context.receiver.id.clone();
        context.receiver.id = "other-receiver".to_owned();
        assert!(
            verify_chaos_aimock_action_authority(
                &context,
                &current,
                &action_bytes,
                &control_bytes,
                &witness_bytes,
                &freshness_bytes,
            )
            .is_err()
        );
        context.receiver.id = receiver_id;

        let at_deadline = current_with_deadline(Instant::now());
        assert!(
            verify_chaos_aimock_action_authority(
                &context,
                &at_deadline,
                &action_bytes,
                &control_bytes,
                &witness_bytes,
                &freshness_bytes,
            )
            .is_err()
        );

        let after_deadline = current_with_deadline(
            Instant::now()
                .checked_sub(std::time::Duration::from_nanos(1))
                .expect("past live deadline"),
        );
        assert!(
            verify_chaos_aimock_action_authority(
                &context,
                &after_deadline,
                &action_bytes,
                &control_bytes,
                &witness_bytes,
                &freshness_bytes,
            )
            .is_err()
        );

        let reusable = current_with_deadline(
            Instant::now()
                .checked_add(std::time::Duration::from_secs(1))
                .expect("short live deadline"),
        );
        let reusable_action = verify_chaos_aimock_action_authority(
            &context,
            &reusable,
            &action_bytes,
            &control_bytes,
            &witness_bytes,
            &freshness_bytes,
        )
        .expect("fresh reusable token before live expiry");
        std::thread::sleep(std::time::Duration::from_millis(1_100));
        assert!(
            verify_chaos_aimock_receiver_attestation_authority(
                &context,
                &reusable,
                &reusable_action,
                &committed_append,
                ChaosAimockReceiverAuthorityBytes {
                    attestation_envelope: &attestation_bytes,
                    command_bundle: &command_bundle_bytes,
                    command_record: &command_record_bytes,
                    persisted_result: &persisted_result_bytes,
                },
            )
            .is_err()
        );

        let self_enrolled_context = VerifiedChaosAimockCampaignContext {
            witness_enrollment_id: "caller-self-enrollment".to_owned(),
            ..context
        };
        let locally_current = current_with_deadline(
            Instant::now()
                .checked_add(std::time::Duration::from_secs(60))
                .expect("future self-enrollment deadline"),
        );
        assert!(
            verify_chaos_aimock_action_authority(
                &self_enrolled_context,
                &locally_current,
                &action_bytes,
                &control_bytes,
                &witness_bytes,
                &freshness_bytes,
            )
            .is_err()
        );
    }

    #[test]
    fn static_aimock_campaign_context_is_send_and_sync() {
        fn assert_send_sync<T: Send + Sync>() {}
        assert_send_sync::<VerifiedChaosAimockCampaignContext>();
    }

    #[test]
    fn opaque_client_death_context_is_static_idempotent_and_rejects_stale_cut_or_expiry() {
        #[derive(Deserialize)]
        #[serde(rename_all = "camelCase")]
        struct ClientDeathCorpus {
            keyring: TrustedKeyring,
            client_deaths: Vec<ClientDeathGolden>,
        }
        #[derive(Deserialize)]
        #[serde(rename_all = "camelCase")]
        struct ClientDeathGolden {
            death_envelope_base64: String,
            freshness_lease_envelope_base64: String,
        }
        let corpus: ClientDeathCorpus = serde_json::from_str(include_str!(
            "../../../fixtures/chaos-wire/aimock-authority.v2.json"
        ))
        .expect("client-death corpus");
        let decode = |value: &str| BASE64.decode(value).expect("fixture base64");
        let death_bytes = decode(&corpus.client_deaths[0].death_envelope_base64);
        let freshness_bytes = decode(&corpus.client_deaths[0].freshness_lease_envelope_base64);
        let parity = validate_chaos_aimock_client_death_for_parity(
            &death_bytes,
            &freshness_bytes,
            &corpus.keyring,
        )
        .expect("parity client-death fact");
        let death = parity.payload().clone();
        let freshness_envelope = parse_signed_envelope_with_mode(
            &freshness_bytes,
            &corpus.keyring,
            PayloadSchemaMode::ProductionAimock,
        )
        .expect("freshness envelope");
        let lease = match freshness_envelope.payload {
            ValidatedPayload::ChaosAimockFreshnessLease(lease) => *lease,
            _ => panic!("freshness payload"),
        };
        let context_for = || VerifiedChaosAimockCampaignContext {
            trusted_keyring: corpus.keyring.clone(),
            campaign_id: death.campaign_id.clone(),
            scenario_id: death.scenario_id.clone(),
            universe: death.universe,
            phase_admission: death.phase_admission.clone(),
            generations: death.generations.clone(),
            executor_fence: death.executor_fence.clone(),
            receiver: death.expected_receiver.clone(),
            witness_signer_id: death.witness_signer.signer_id.clone(),
            witness_key_id: death.witness_signer.key_id.clone(),
            witness_spki_sha256: death.witness_signer.signer_spki_sha256.clone(),
            witness_enrollment_id: death.witness_signer.enrollment_id.clone(),
            witness_incarnation: death.witness_signer.incarnation.clone(),
            witness_validity_epoch: death.witness_signer.validity_epoch,
        };
        let cut_for = || VerifiedChaosAimockEpisodeCut {
            action_id: death.action_id.clone(),
            episode: death.episode,
            prior_journal: death.expected_prior_journal.clone(),
            client_binding_id: death.bound_client.client_binding_id.clone(),
            bound_client: death.bound_client.clone(),
            attempt_ordinal: death.attempt_ordinal,
            attempt_identity: death.attempt_identity.clone(),
            handler_identity: death.handler_identity.clone(),
            provider_request_identity_sha256: death.provider_request_identity_sha256.clone(),
            release_status: ChaosAimockReleaseStatus::NotAuthorized,
            closed_client_death_envelope_sha256: None,
            closed_client_death_proof_sha256: None,
            closed_client_death_committed_journal: None,
        };
        let current_for = |live_deadline: Instant| VerifiedChaosAimockCurrentFreshness {
            lease: lease.clone(),
            lease_envelope_sha256: sha256_hex(&freshness_bytes),
            lease_payload_sha256: death.freshness.lease_payload_sha256.clone(),
            locally_persisted_head_position: lease.persisted_head_position.clone(),
            live_deadline,
        };
        let context = context_for();
        let cut = cut_for();
        let current = current_for(
            Instant::now()
                .checked_add(std::time::Duration::from_secs(60))
                .expect("future client-death deadline"),
        );
        let verified = verify_chaos_aimock_client_death_authority(
            &context,
            &current,
            &cut,
            &death_bytes,
            &freshness_bytes,
        )
        .expect("private opaque production client-death authority");
        assert_eq!(verified.payload().attempt_ordinal, 0);
        assert_eq!(verified.death_proof_bytes(), parity.death_proof_bytes());
        verify_chaos_aimock_client_death_authority(
            &context,
            &current,
            &cut,
            &death_bytes,
            &freshness_bytes,
        )
        .expect("exact death bytes are byte-idempotent before durable position advances");

        let mut stale_cut = cut_for();
        stale_cut.prior_journal.sequence += 1;
        assert!(
            verify_chaos_aimock_client_death_authority(
                &context,
                &current,
                &stale_cut,
                &death_bytes,
                &freshness_bytes,
            )
            .is_err(),
            "a stale prior cut cannot authorize after durable position advance"
        );

        let expiring = current_for(
            Instant::now()
                .checked_add(std::time::Duration::from_millis(20))
                .expect("short live client-death deadline"),
        );
        std::thread::sleep(std::time::Duration::from_millis(30));
        assert!(
            verify_chaos_aimock_client_death_authority(
                &context,
                &expiring,
                &cut,
                &death_bytes,
                &freshness_bytes,
            )
            .is_err(),
            "real monotonic elapsed time must expire client-death authority"
        );
    }

    #[test]
    fn opaque_client_replacement_requires_post_death_cut_and_rechecks_elapsed_freshness() {
        #[derive(Deserialize)]
        #[serde(rename_all = "camelCase")]
        struct ReplacementCorpus {
            keyring: TrustedKeyring,
            client_replacements: Vec<ReplacementGolden>,
        }
        #[derive(Deserialize)]
        #[serde(rename_all = "camelCase")]
        struct ReplacementGolden {
            replacement_envelope_base64: String,
            old_client_death_envelope_base64: String,
            old_client_death_freshness_lease_envelope_base64: String,
            freshness_lease_envelope_base64: String,
        }
        let corpus: ReplacementCorpus = serde_json::from_str(include_str!(
            "../../../fixtures/chaos-wire/aimock-authority.v2.json"
        ))
        .expect("client-replacement corpus");
        let decode = |value: &str| BASE64.decode(value).expect("fixture base64");
        let golden = &corpus.client_replacements[0];
        let replacement_bytes = decode(&golden.replacement_envelope_base64);
        let old_death_bytes = decode(&golden.old_client_death_envelope_base64);
        let old_death_freshness_bytes =
            decode(&golden.old_client_death_freshness_lease_envelope_base64);
        let freshness_bytes = decode(&golden.freshness_lease_envelope_base64);
        let parity = validate_chaos_aimock_client_replacement_for_parity(
            &replacement_bytes,
            &old_death_bytes,
            &old_death_freshness_bytes,
            &freshness_bytes,
            &corpus.keyring,
        )
        .expect("parity client-replacement fact");
        let replacement = parity.payload().clone();
        let freshness_envelope = parse_signed_envelope_with_mode(
            &freshness_bytes,
            &corpus.keyring,
            PayloadSchemaMode::ProductionAimock,
        )
        .expect("replacement freshness envelope");
        let lease = match freshness_envelope.payload {
            ValidatedPayload::ChaosAimockFreshnessLease(lease) => *lease,
            _ => panic!("freshness payload"),
        };
        let context = VerifiedChaosAimockCampaignContext {
            trusted_keyring: corpus.keyring.clone(),
            campaign_id: replacement.campaign_id.clone(),
            scenario_id: replacement.scenario_id.clone(),
            universe: replacement.universe,
            phase_admission: replacement.phase_admission.clone(),
            generations: replacement.generations.clone(),
            executor_fence: replacement.executor_fence.clone(),
            receiver: replacement.expected_receiver.clone(),
            witness_signer_id: replacement.witness_signer.signer_id.clone(),
            witness_key_id: replacement.witness_signer.key_id.clone(),
            witness_spki_sha256: replacement.witness_signer.signer_spki_sha256.clone(),
            witness_enrollment_id: replacement.witness_signer.enrollment_id.clone(),
            witness_incarnation: replacement.witness_signer.incarnation.clone(),
            witness_validity_epoch: replacement.witness_signer.validity_epoch,
        };
        let cut_for = || VerifiedChaosAimockEpisodeCut {
            action_id: replacement.action_id.clone(),
            episode: replacement.episode,
            prior_journal: replacement.expected_prior_journal.clone(),
            client_binding_id: replacement.client_binding_id.clone(),
            bound_client: replacement.old_bound_client.clone(),
            attempt_ordinal: replacement.old_attempt_ordinal,
            attempt_identity: Some(replacement.old_attempt_identity.clone()),
            handler_identity: Some(replacement.old_handler_identity.clone()),
            provider_request_identity_sha256: Some(
                replacement.provider_request_identity_sha256.clone(),
            ),
            release_status: ChaosAimockReleaseStatus::ReleaseAuthorized,
            closed_client_death_envelope_sha256: Some(
                replacement.old_client_death_envelope_sha256.clone(),
            ),
            closed_client_death_proof_sha256: Some(
                replacement.old_client_death_proof_sha256.clone(),
            ),
            closed_client_death_committed_journal: Some(
                replacement.old_death_committed_journal.clone(),
            ),
        };
        let current_for = |live_deadline: Instant| VerifiedChaosAimockCurrentFreshness {
            lease: lease.clone(),
            lease_envelope_sha256: sha256_hex(&freshness_bytes),
            lease_payload_sha256: replacement.freshness.lease_payload_sha256.clone(),
            locally_persisted_head_position: lease.persisted_head_position.clone(),
            live_deadline,
        };
        let current = current_for(
            Instant::now()
                .checked_add(std::time::Duration::from_secs(60))
                .expect("future replacement deadline"),
        );
        let cut = cut_for();
        let verify = |cut: &VerifiedChaosAimockEpisodeCut,
                      current: &VerifiedChaosAimockCurrentFreshness| {
            verify_chaos_aimock_client_replacement_authority(
                &context,
                current,
                cut,
                &replacement_bytes,
                &old_death_bytes,
                &old_death_freshness_bytes,
                &freshness_bytes,
            )
        };
        let verified = verify(&cut, &current).expect("private replacement authority");
        assert_eq!(verified.payload().replacement_attempt_ordinal, 2);
        verify(&cut, &current).expect("exact replacement bytes are byte-idempotent before CAS");

        let mut stale_cut = cut_for();
        stale_cut.prior_journal.head_digest = "f".repeat(64);
        assert!(
            verify(&stale_cut, &current).is_err(),
            "stale pre-replacement cut must reject after position advance"
        );

        let mut wrong_death_commit = cut_for();
        wrong_death_commit
            .closed_client_death_committed_journal
            .as_mut()
            .expect("closed death position")
            .head_digest = "e".repeat(64);
        assert!(
            verify(&wrong_death_commit, &current).is_err(),
            "episode cut must bind the exact fsynced death closure position"
        );

        let expiring = current_for(
            Instant::now()
                .checked_add(std::time::Duration::from_millis(20))
                .expect("short replacement deadline"),
        );
        std::thread::sleep(std::time::Duration::from_millis(30));
        assert!(
            verify(&cut, &expiring).is_err(),
            "real elapsed monotonic time must expire replacement authority"
        );

        let after_release = &corpus.client_replacements[1];
        let after_replacement_bytes = decode(&after_release.replacement_envelope_base64);
        let after_death_bytes = decode(&after_release.old_client_death_envelope_base64);
        let after_death_freshness_bytes =
            decode(&after_release.old_client_death_freshness_lease_envelope_base64);
        let after_freshness_bytes = decode(&after_release.freshness_lease_envelope_base64);
        let after_parity = validate_chaos_aimock_client_replacement_for_parity(
            &after_replacement_bytes,
            &after_death_bytes,
            &after_death_freshness_bytes,
            &after_freshness_bytes,
            &corpus.keyring,
        )
        .expect("death-after-release parity authority");
        let after_payload = after_parity.payload().clone();
        let after_freshness_envelope = parse_signed_envelope_with_mode(
            &after_freshness_bytes,
            &corpus.keyring,
            PayloadSchemaMode::ProductionAimock,
        )
        .expect("death-after-release freshness");
        let after_lease = match after_freshness_envelope.payload {
            ValidatedPayload::ChaosAimockFreshnessLease(lease) => *lease,
            _ => panic!("death-after-release freshness payload"),
        };
        let after_context = VerifiedChaosAimockCampaignContext {
            trusted_keyring: corpus.keyring.clone(),
            campaign_id: after_payload.campaign_id.clone(),
            scenario_id: after_payload.scenario_id.clone(),
            universe: after_payload.universe,
            phase_admission: after_payload.phase_admission.clone(),
            generations: after_payload.generations.clone(),
            executor_fence: after_payload.executor_fence.clone(),
            receiver: after_payload.expected_receiver.clone(),
            witness_signer_id: after_payload.witness_signer.signer_id.clone(),
            witness_key_id: after_payload.witness_signer.key_id.clone(),
            witness_spki_sha256: after_payload.witness_signer.signer_spki_sha256.clone(),
            witness_enrollment_id: after_payload.witness_signer.enrollment_id.clone(),
            witness_incarnation: after_payload.witness_signer.incarnation.clone(),
            witness_validity_epoch: after_payload.witness_signer.validity_epoch,
        };
        let after_current = VerifiedChaosAimockCurrentFreshness {
            lease: after_lease.clone(),
            lease_envelope_sha256: sha256_hex(&after_freshness_bytes),
            lease_payload_sha256: after_payload.freshness.lease_payload_sha256.clone(),
            locally_persisted_head_position: after_lease.persisted_head_position.clone(),
            live_deadline: Instant::now()
                .checked_add(std::time::Duration::from_secs(60))
                .expect("death-after-release deadline"),
        };
        let after_cut = VerifiedChaosAimockEpisodeCut {
            action_id: after_payload.action_id.clone(),
            episode: after_payload.episode,
            prior_journal: after_payload.expected_prior_journal.clone(),
            client_binding_id: after_payload.client_binding_id.clone(),
            bound_client: after_payload.old_bound_client.clone(),
            attempt_ordinal: after_payload.old_attempt_ordinal,
            attempt_identity: Some(after_payload.old_attempt_identity.clone()),
            handler_identity: Some(after_payload.old_handler_identity.clone()),
            provider_request_identity_sha256: Some(
                after_payload.provider_request_identity_sha256.clone(),
            ),
            release_status: ChaosAimockReleaseStatus::ReleaseAuthorized,
            closed_client_death_envelope_sha256: Some(
                after_payload.old_client_death_envelope_sha256.clone(),
            ),
            closed_client_death_proof_sha256: Some(
                after_payload.old_client_death_proof_sha256.clone(),
            ),
            closed_client_death_committed_journal: Some(
                after_payload.old_death_committed_journal.clone(),
            ),
        };
        verify_chaos_aimock_client_replacement_authority(
            &after_context,
            &after_current,
            &after_cut,
            &after_replacement_bytes,
            &after_death_bytes,
            &after_death_freshness_bytes,
            &after_freshness_bytes,
        )
        .expect("private death-after-release replacement authority");
    }

    #[test]
    fn shared_authority_parity_corpus_runs_real_rust_validators() {
        let fixture_path = |name: &str| {
            std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
                .join("../../fixtures/chaos-wire")
                .join(name)
        };
        let corpus: AuthorityParityCorpus = serde_json::from_slice(
            &std::fs::read(fixture_path("authority-parity.v1.json")).expect("authority corpus"),
        )
        .expect("parse authority corpus");
        assert_eq!(corpus.rfc3339_policy, CANONICAL_RFC3339_GRAMMAR);
        let keyring: TrustedKeyring = serde_json::from_slice(
            &std::fs::read(fixture_path("trusted-keyring.valid.json")).expect("shared keyring"),
        )
        .expect("parse shared keyring");
        let request = parse_signed_envelope(
            &std::fs::read(fixture_path(&corpus.token_review.request_envelope))
                .expect("shared request"),
            &keyring,
        )
        .expect("real signed grant request");
        for vector in &corpus.token_review.vectors {
            let mut review = corpus.token_review.base.clone();
            for mutation in &vector.mutations {
                apply_authority_mutation(&mut review, mutation);
            }
            let accepted = validate_service_account_token_review_authority_shape(&review)
                .and_then(|authority| {
                    let verified = VerifiedServiceAccountTokenReview { authority };
                    verify_grant_request(&request, &verified).map(|_| ())
                })
                .is_ok();
            assert_eq!(accepted, vector.accepted, "{}", vector.name);
        }

        for vector in &corpus.credential_unseal.vectors {
            let mut lease = corpus.credential_unseal.base_lease.clone();
            let mut response = corpus.credential_unseal.base_response.clone();
            for mutation in &vector.mutations {
                apply_authority_mutation(
                    if mutation.target.as_deref() == Some("response") {
                        &mut response
                    } else {
                        &mut lease
                    },
                    mutation,
                );
            }
            let accepted = validate_token_request_response_authority_shape(&response)
                .and_then(|authority| {
                    let verified = VerifiedTokenRequestResponse { authority };
                    verify_credential_unseal_lease(&lease, &verified).map(|_| ())
                })
                .is_ok();
            assert_eq!(accepted, vector.accepted, "{}", vector.name);
        }

        let source: SignedControlEnvelope = serde_json::from_slice(
            &std::fs::read(fixture_path(&corpus.spawn_lease.base_envelope))
                .expect("shared spawn envelope"),
        )
        .expect("parse shared spawn envelope");
        let base_payload: Value = serde_json::from_slice(
            &BASE64
                .decode(source.payload_base64)
                .expect("decode shared spawn payload"),
        )
        .expect("parse shared spawn payload");
        let host_key = SigningKey::from_bytes(
            &hex::decode("c5aa8df43f9f837bedb7442f31dcb7b166d38535076f094b85ce3a2e0b4458f7")
                .expect("fixture seed")
                .try_into()
                .expect("32-byte fixture seed"),
        );
        for vector in &corpus.spawn_lease.vectors {
            let mut payload = base_payload.clone();
            for mutation in &vector.mutations {
                apply_authority_mutation(&mut payload, mutation);
            }
            let bytes = sign_envelope(PayloadType::SpawnLease, "host-rfc8032", &host_key, &payload);
            let accepted = parse_signed_envelope(&bytes, &keyring).is_ok();
            assert_eq!(accepted, vector.accepted, "{}", vector.name);
        }
    }
}
