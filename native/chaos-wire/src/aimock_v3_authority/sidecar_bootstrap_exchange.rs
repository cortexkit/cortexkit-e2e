use super::*;

use crate::aimock_v3::{
    MAX_BOOTSTRAP_ACCEPTANCE_RESPONSE_BYTES, MAX_BOOTSTRAP_CHALLENGE_V1_BYTES,
    MAX_BOOTSTRAP_CHALLENGE_V2_BYTES, MAX_BOOTSTRAP_REFUSAL_RESPONSE_BYTES,
};

const SIDECAR_OBSERVATION_DIGEST_DOMAIN: &str =
    "cortexkit-chaos-aimock-sidecar-local-observation-digest/v2";
const CHALLENGE_LIFETIME_NS: u64 = 5_000_000_000;
pub(super) const MAX_SIDECAR_OBSERVATION_BYTES: usize = 16 * 1024;
const MAX_GENERATED_CHALLENGE_BYTES: usize = 24_576;
const SIDECAR_OBSERVATION_SCHEMA: &str = include_str!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../src/chaos/schema/aimock-bootstrap-v2/sidecar-local-observation.v2.schema.json"
));
const SIDECAR_CHALLENGE_SCHEMA: &str = include_str!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../src/chaos/schema/aimock-bootstrap-v2/aimock-sidecar-bootstrap-challenge.v2.schema.json"
));

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub(super) enum SidecarBootstrapExchangeRejectionCode {
    EntropyShort,
    EntropyInterrupted,
    EntropyFailed,
    EntropyAllZero,
    ClockUnavailable,
    ObservationUnavailable,
    ObservationLimitExceeded,
    ObservationSchemaViolation,
    GeneratedChallengeLimitExceeded,
    OutboundChallengeLimitExceeded,
    V1ProtocolRejected,
    InvalidChallengeFrame,
    ChallengeExpired,
    AcceptanceResponseLimitExceeded,
    RefusalResponseLimitExceeded,
    ResponseChallengeMismatch,
    ResponseObservationMismatch,
    ResponseTimeMismatch,
    RunnerLedgerRejected,
    AdmissionStreamRejected,
    CarrierShapeRejected,
    CarrierResolutionRejected,
    CarrierNotLatest,
    PostAppendCarrierRejected,
    AcceptanceArtifactsRejected,
}

#[derive(Debug)]
pub(super) struct SidecarBootstrapExchangeRejection {
    pub(super) code: SidecarBootstrapExchangeRejectionCode,
    pub(super) detail: String,
}

fn rejection(
    code: SidecarBootstrapExchangeRejectionCode,
    detail: impl Into<String>,
) -> SidecarBootstrapExchangeRejection {
    SidecarBootstrapExchangeRejection {
        code,
        detail: detail.into(),
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum EntropyCallFailure {
    Interrupted,
    Failed,
}

pub(super) trait BootstrapEntropySource {
    fn fill_once(&mut self, destination: &mut [u8; 32]) -> Result<usize, EntropyCallFailure>;
}

pub(super) struct SystemBootstrapEntropy;

impl BootstrapEntropySource for SystemBootstrapEntropy {
    fn fill_once(&mut self, destination: &mut [u8; 32]) -> Result<usize, EntropyCallFailure> {
        #[cfg(target_os = "linux")]
        {
            let result = unsafe {
                libc::getrandom(
                    destination.as_mut_ptr().cast::<libc::c_void>(),
                    destination.len(),
                    0,
                )
            };
            if result < 0 {
                return if std::io::Error::last_os_error().kind() == std::io::ErrorKind::Interrupted
                {
                    Err(EntropyCallFailure::Interrupted)
                } else {
                    Err(EntropyCallFailure::Failed)
                };
            }
            usize::try_from(result).map_err(|_| EntropyCallFailure::Failed)
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = destination;
            Err(EntropyCallFailure::Failed)
        }
    }
}

pub(super) trait BootstrapBoottimeClock {
    fn now_boottime_ns(&mut self) -> Result<u64, ()>;
}

pub(super) struct SystemBootstrapBoottimeClock;

impl BootstrapBoottimeClock for SystemBootstrapBoottimeClock {
    fn now_boottime_ns(&mut self) -> Result<u64, ()> {
        #[cfg(target_os = "linux")]
        {
            let mut value = libc::timespec {
                tv_sec: 0,
                tv_nsec: 0,
            };
            if unsafe { libc::clock_gettime(libc::CLOCK_BOOTTIME, &mut value) } != 0
                || value.tv_sec < 0
                || value.tv_nsec < 0
            {
                return Err(());
            }
            let seconds = u64::try_from(value.tv_sec).map_err(|_| ())?;
            let nanoseconds = u64::try_from(value.tv_nsec).map_err(|_| ())?;
            seconds
                .checked_mul(1_000_000_000)
                .and_then(|total| total.checked_add(nanoseconds))
                .ok_or(())
        }
        #[cfg(not(target_os = "linux"))]
        {
            Err(())
        }
    }
}

pub(super) struct VerifiedRunnerBootstrapExchange {
    pub(super) accepted_epoch: Option<AcceptedCarrierEpochProjectionV2>,
    pub(super) session_replay: VerifiedRunnerLedgerReplay,
    pub(super) admission_replay: Option<VerifiedAdmissionAuthorityReplay>,
}

pub(super) struct SidecarRunnerLedgerSource<'a> {
    pub(super) path: &'a Path,
}

pub(super) struct RunnerBootstrapPublicEvidence<'a> {
    pub(super) session_records: &'a [Value],
    pub(super) session_observed_head: &'a Value,
    pub(super) admission_records: &'a [Value],
    pub(super) admission_observed_head: &'a Value,
    pub(super) response_carrier: &'a Value,
    pub(super) response_post_append_carrier: &'a Value,
}

pub(super) struct SidecarLocalObservationInputs {
    pub(super) socket_parent_descriptor: Value,
    pub(super) socket_node_descriptor: Value,
    pub(super) peer_uid: u32,
    pub(super) peer_gid: u32,
    pub(super) process: Value,
}

pub(super) trait SidecarLocalObservationSource {
    fn observe(&mut self) -> Result<SidecarLocalObservationInputs, ()>;
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum SidecarBootstrapProtocol {
    V1,
    V2,
}

/// One generated challenge and the exact local evidence that its response must return.
///
/// This type is intentionally non-`Clone`: response verification consumes it, preventing a
/// challenge from being treated as a reusable verifier input after its five-second lifetime.
#[derive(Debug)]
pub(super) struct VerifiedSidecarBootstrapChallenge {
    payload_bytes: Vec<u8>,
    connection_attempt_id: String,
    active_marker_digest: String,
    observation_bytes: Vec<u8>,
    observation_digest: String,
    challenge_base64: String,
    challenge_sha256: String,
    issued_at_boottime: u64,
    expires_at_boottime: u64,
}

#[cfg(test)]
pub(super) struct SidecarBootstrapChallengeTestParts {
    pub(super) connection_attempt_id: String,
    pub(super) active_marker_digest: String,
    pub(super) observation_bytes: Vec<u8>,
    pub(super) observation_digest: String,
    pub(super) challenge_base64: String,
    pub(super) challenge_sha256: String,
    pub(super) issued_at_boottime: u64,
    pub(super) expires_at_boottime: u64,
}

impl VerifiedSidecarBootstrapChallenge {
    #[cfg(test)]
    pub(super) fn from_test_parts(parts: SidecarBootstrapChallengeTestParts) -> Self {
        Self {
            payload_bytes: Vec::new(),
            connection_attempt_id: parts.connection_attempt_id,
            active_marker_digest: parts.active_marker_digest,
            observation_bytes: parts.observation_bytes,
            observation_digest: parts.observation_digest,
            challenge_base64: parts.challenge_base64,
            challenge_sha256: parts.challenge_sha256,
            issued_at_boottime: parts.issued_at_boottime,
            expires_at_boottime: parts.expires_at_boottime,
        }
    }

    pub(super) fn payload_bytes(&self) -> &[u8] {
        &self.payload_bytes
    }

    pub(super) fn framed_bytes(&self) -> Vec<u8> {
        let mut frame = Vec::with_capacity(8 + self.payload_bytes.len());
        frame.extend_from_slice(&(self.payload_bytes.len() as u64).to_be_bytes());
        frame.extend_from_slice(&self.payload_bytes);
        frame
    }

    pub(super) fn verify_response_and_project(
        self,
        recipe_bytes: &[u8],
        replay: &VerifiedRunnerLedgerReplay,
        local_marker: &VerifiedLocalActiveCampaignMarker,
        clock: &mut dyn BootstrapBoottimeClock,
    ) -> Result<Option<AcceptedCarrierEpochProjectionV2>, SidecarBootstrapExchangeRejection> {
        let response: Value = serde_json::from_slice(recipe_bytes).map_err(|_| {
            rejection(
                SidecarBootstrapExchangeRejectionCode::AcceptanceArtifactsRejected,
                "bootstrap response is not JSON",
            )
        })?;

        let verified = super::verified_acceptance_artifacts::verify_acceptance_artifacts(
            recipe_bytes,
            replay,
            local_marker,
        )
        .map_err(|error| {
            rejection(
                SidecarBootstrapExchangeRejectionCode::AcceptanceArtifactsRejected,
                format!(
                    "acceptance artifacts rejected with {:?}: {}",
                    error.code, error.detail
                ),
            )
        })?;

        let now = clock.now_boottime_ns().map_err(|()| {
            rejection(
                SidecarBootstrapExchangeRejectionCode::ClockUnavailable,
                "CLOCK_BOOTTIME could not be read while verifying the response",
            )
        })?;
        if now < self.issued_at_boottime || now >= self.expires_at_boottime {
            return Err(rejection(
                SidecarBootstrapExchangeRejectionCode::ChallengeExpired,
                "the runner response arrived outside the challenge lifetime",
            ));
        }

        if response.get("connectionAttemptId").and_then(Value::as_str)
            != Some(self.connection_attempt_id.as_str())
            || response.get("challengeBase64").and_then(Value::as_str)
                != Some(self.challenge_base64.as_str())
            || response.get("challengeSha256").and_then(Value::as_str)
                != Some(self.challenge_sha256.as_str())
            || response
                .pointer("/campaign/activeMarkerDigest")
                .and_then(Value::as_str)
                != Some(self.active_marker_digest.as_str())
        {
            return Err(rejection(
                SidecarBootstrapExchangeRejectionCode::ResponseChallengeMismatch,
                "the response does not return the exact emitted attempt, challenge, and marker",
            ));
        }

        let returned_observation = response
            .pointer("/sidecarLocalObservation/bytesBase64")
            .and_then(Value::as_str)
            .and_then(|encoded| BASE64.decode(encoded).ok());
        if returned_observation.as_deref() != Some(self.observation_bytes.as_slice())
            || response
                .get("sidecarLocalObservationSha256")
                .and_then(Value::as_str)
                != Some(self.observation_digest.as_str())
        {
            return Err(rejection(
                SidecarBootstrapExchangeRejectionCode::ResponseObservationMismatch,
                "the response does not return the sidecar's exact full local observation",
            ));
        }

        let response_time = match response.get("schemaVersion").and_then(Value::as_str) {
            Some("chaos.bootstrap-challenge-acceptance-recipe/v2") => {
                if response
                    .get("expiresAtBoottime")
                    .and_then(Value::as_str)
                    .and_then(|value| canonical_decimal(value, "accepted response expiry").ok())
                    != Some(self.expires_at_boottime)
                {
                    return Err(rejection(
                        SidecarBootstrapExchangeRejectionCode::ResponseTimeMismatch,
                        "accepted response expiry differs from the emitted challenge expiry",
                    ));
                }
                response.get("acceptedAtBoottime").and_then(Value::as_str)
            }
            Some("chaos.bootstrap-challenge-refusal-recipe/v2") => {
                response.get("refusedAtBoottime").and_then(Value::as_str)
            }
            _ => None,
        }
        .and_then(|value| canonical_decimal(value, "bootstrap response boottime").ok());
        if !response_time.is_some_and(|value| {
            value >= self.issued_at_boottime && value < self.expires_at_boottime
        }) {
            return Err(rejection(
                SidecarBootstrapExchangeRejectionCode::ResponseTimeMismatch,
                "response boottime is outside the emitted challenge lifetime",
            ));
        }

        Ok(super::verified_acceptance_artifacts::project_accepted_carrier_epoch(verified))
    }
}

fn fill_entropy(
    source: &mut dyn BootstrapEntropySource,
    label: &str,
) -> Result<[u8; 32], SidecarBootstrapExchangeRejection> {
    let mut bytes = [0_u8; 32];
    let count = source
        .fill_once(&mut bytes)
        .map_err(|failure| match failure {
            EntropyCallFailure::Interrupted => rejection(
                SidecarBootstrapExchangeRejectionCode::EntropyInterrupted,
                format!("{label} getrandom call was interrupted"),
            ),
            EntropyCallFailure::Failed => rejection(
                SidecarBootstrapExchangeRejectionCode::EntropyFailed,
                format!("{label} getrandom call failed"),
            ),
        })?;
    if count != bytes.len() {
        return Err(rejection(
            SidecarBootstrapExchangeRejectionCode::EntropyShort,
            format!("{label} getrandom call returned {count} bytes instead of 32"),
        ));
    }
    if bytes.iter().all(|byte| *byte == 0) {
        return Err(rejection(
            SidecarBootstrapExchangeRejectionCode::EntropyAllZero,
            format!("{label} getrandom call returned all-zero output"),
        ));
    }
    Ok(bytes)
}

pub(super) fn enforce_observation_cap(
    observation_length: usize,
) -> Result<(), SidecarBootstrapExchangeRejection> {
    if observation_length > MAX_SIDECAR_OBSERVATION_BYTES {
        return Err(rejection(
            SidecarBootstrapExchangeRejectionCode::ObservationLimitExceeded,
            "sidecar local observation exceeds 16 KiB",
        ));
    }
    Ok(())
}

fn assert_schema(
    value: &Value,
    schema_source: &str,
    code: SidecarBootstrapExchangeRejectionCode,
    label: &str,
) -> Result<(), SidecarBootstrapExchangeRejection> {
    let schema: Value = serde_json::from_str(schema_source)
        .map_err(|_| rejection(code, format!("{label} schema could not be loaded")))?;
    let validator = jsonschema::draft7::new(&schema)
        .map_err(|_| rejection(code, format!("{label} schema could not be compiled")))?;
    let errors = validator
        .iter_errors(value)
        .map(|error| format!("{} {error}", error.instance_path()))
        .collect::<Vec<_>>();
    if !errors.is_empty() {
        return Err(rejection(
            code,
            format!("{label} violates its closed schema: {}", errors.join("; ")),
        ));
    }
    Ok(())
}

fn exact_canonical_json(bytes: &[u8]) -> Option<Value> {
    match canonicalize_bootstrap_v2_for_parity(
        bytes,
        BootstrapV2SourceFormatForParity::CanonicalJson,
    ) {
        BootstrapV2CanonicalizationResultForParity::Canonicalized {
            canonical_bytes, ..
        } if canonical_bytes == bytes => serde_json::from_slice(bytes).ok(),
        BootstrapV2CanonicalizationResultForParity::Canonicalized { .. }
        | BootstrapV2CanonicalizationResultForParity::Rejected { .. } => None,
    }
}

pub(super) fn enforce_response_cap(
    recipe_bytes: &[u8],
    response: &Value,
) -> Result<(), SidecarBootstrapExchangeRejection> {
    match response.get("schemaVersion").and_then(Value::as_str) {
        Some("chaos.bootstrap-challenge-acceptance-recipe/v2")
            if recipe_bytes.len() > MAX_BOOTSTRAP_ACCEPTANCE_RESPONSE_BYTES =>
        {
            Err(rejection(
                SidecarBootstrapExchangeRejectionCode::AcceptanceResponseLimitExceeded,
                "accepted bootstrap response exceeds 128 KiB",
            ))
        }
        Some("chaos.bootstrap-challenge-refusal-recipe/v2")
            if recipe_bytes.len() > MAX_BOOTSTRAP_REFUSAL_RESPONSE_BYTES =>
        {
            Err(rejection(
                SidecarBootstrapExchangeRejectionCode::RefusalResponseLimitExceeded,
                "terminal refusal response exceeds 512 KiB",
            ))
        }
        _ if recipe_bytes.len() > MAX_BOOTSTRAP_REFUSAL_RESPONSE_BYTES => Err(rejection(
            SidecarBootstrapExchangeRejectionCode::RefusalResponseLimitExceeded,
            "unclassified bootstrap response exceeds the largest terminal response cap",
        )),
        _ => Ok(()),
    }
}

pub(super) fn enforce_challenge_payload_cap(
    payload_length: usize,
    protocol: SidecarBootstrapProtocol,
) -> Result<(), SidecarBootstrapExchangeRejection> {
    let limit = match protocol {
        SidecarBootstrapProtocol::V1 => MAX_BOOTSTRAP_CHALLENGE_V1_BYTES,
        SidecarBootstrapProtocol::V2 => MAX_BOOTSTRAP_CHALLENGE_V2_BYTES,
    };
    if payload_length > limit {
        return Err(rejection(
            SidecarBootstrapExchangeRejectionCode::OutboundChallengeLimitExceeded,
            format!("bootstrap challenge payload {payload_length} exceeds {limit} bytes"),
        ));
    }
    Ok(())
}

pub(super) fn enforce_generated_challenge_cap(
    payload_length: usize,
) -> Result<(), SidecarBootstrapExchangeRejection> {
    if payload_length > MAX_GENERATED_CHALLENGE_BYTES {
        return Err(rejection(
            SidecarBootstrapExchangeRejectionCode::GeneratedChallengeLimitExceeded,
            "generated bootstrap challenge exceeds its exact 24,576-byte maximum",
        ));
    }
    Ok(())
}

pub(super) fn verify_challenge_frame_for_protocol(
    payload_bytes: &[u8],
    protocol: SidecarBootstrapProtocol,
) -> Result<Value, SidecarBootstrapExchangeRejection> {
    enforce_challenge_payload_cap(payload_bytes.len(), protocol)?;
    let challenge = exact_canonical_json(payload_bytes).ok_or_else(|| {
        rejection(
            SidecarBootstrapExchangeRejectionCode::InvalidChallengeFrame,
            "bootstrap challenge is not exact CanonicalJsonV2",
        )
    })?;
    if protocol == SidecarBootstrapProtocol::V1 {
        return Err(rejection(
            SidecarBootstrapExchangeRejectionCode::V1ProtocolRejected,
            "bootstrap v1 rejects a v2 sidecar challenge",
        ));
    }
    enforce_generated_challenge_cap(payload_bytes.len())?;
    assert_schema(
        &challenge,
        SIDECAR_CHALLENGE_SCHEMA,
        SidecarBootstrapExchangeRejectionCode::InvalidChallengeFrame,
        "sidecar bootstrap challenge",
    )?;

    let observation = challenge
        .get("sidecarLocalObservation")
        .cloned()
        .ok_or_else(|| {
            rejection(
                SidecarBootstrapExchangeRejectionCode::ObservationSchemaViolation,
                "sidecar challenge omits its full local observation",
            )
        })?;
    let observation_bytes = canonical(&observation);
    enforce_observation_cap(observation_bytes.len())?;
    assert_schema(
        &observation,
        SIDECAR_OBSERVATION_SCHEMA,
        SidecarBootstrapExchangeRejectionCode::ObservationSchemaViolation,
        "sidecar local observation",
    )?;
    let mut observation_preimage = observation
        .as_object()
        .expect("closed observation schema requires an object")
        .clone();
    let claimed_observation_digest = observation_preimage
        .remove("sidecarLocalObservationSha256")
        .and_then(|value| value.as_str().map(ToOwned::to_owned));
    let expected_observation_digest = domain_digest(
        SIDECAR_OBSERVATION_DIGEST_DOMAIN,
        &Value::Object(observation_preimage),
    )
    .map_err(|error| {
        rejection(
            SidecarBootstrapExchangeRejectionCode::ObservationSchemaViolation,
            error.0,
        )
    })?;
    if claimed_observation_digest.as_deref() != Some(expected_observation_digest.as_str())
        || challenge
            .get("sidecarLocalObservationSha256")
            .and_then(Value::as_str)
            != Some(expected_observation_digest.as_str())
    {
        return Err(rejection(
            SidecarBootstrapExchangeRejectionCode::ResponseObservationMismatch,
            "nested and outer sidecar observation digests do not recompute from the full object",
        ));
    }

    let encoded_challenge = challenge
        .get("challengeBase64")
        .and_then(Value::as_str)
        .unwrap_or_default();
    let challenge_bytes = BASE64.decode(encoded_challenge).map_err(|_| {
        rejection(
            SidecarBootstrapExchangeRejectionCode::InvalidChallengeFrame,
            "challengeBase64 is invalid",
        )
    })?;
    if challenge_bytes.len() != 32
        || BASE64.encode(&challenge_bytes) != encoded_challenge
        || challenge.get("challengeSha256").and_then(Value::as_str)
            != Some(digest(&challenge_bytes).as_str())
    {
        return Err(rejection(
            SidecarBootstrapExchangeRejectionCode::InvalidChallengeFrame,
            "challenge digest does not bind the exact canonical 32-byte challenge",
        ));
    }

    let issued = challenge
        .get("issuedAtBoottime")
        .and_then(Value::as_str)
        .and_then(|value| canonical_decimal(value, "challenge issue boottime").ok());
    let expires = challenge
        .get("expiresAtBoottime")
        .and_then(Value::as_str)
        .and_then(|value| canonical_decimal(value, "challenge expiry boottime").ok());
    if issued.and_then(|value| value.checked_add(CHALLENGE_LIFETIME_NS)) != expires {
        return Err(rejection(
            SidecarBootstrapExchangeRejectionCode::InvalidChallengeFrame,
            "challenge lifetime is not exactly five seconds",
        ));
    }
    Ok(challenge)
}

pub(super) fn verify_post_append_carrier(
    carrier: &Value,
    expected_schema_id: &str,
    expected_framed_bytes: &[u8],
) -> Result<(), SidecarBootstrapExchangeRejection> {
    const FIELDS: [&str; 6] = [
        "schemaVersion",
        "schemaId",
        "encoding",
        "bytesBase64",
        "byteLength",
        "sha256",
    ];
    let object = carrier.as_object().ok_or_else(|| {
        rejection(
            SidecarBootstrapExchangeRejectionCode::PostAppendCarrierRejected,
            "post-append carrier is not an object",
        )
    })?;
    if object.keys().map(String::as_str).collect::<BTreeSet<_>>()
        != FIELDS.into_iter().collect::<BTreeSet<_>>()
        || object.get("schemaVersion").and_then(Value::as_str) != Some("chaos.canonical-bytes/v2")
        || object.get("schemaId").and_then(Value::as_str) != Some(expected_schema_id)
        || object.get("encoding").and_then(Value::as_str) != Some("CanonicalJson")
    {
        return Err(rejection(
            SidecarBootstrapExchangeRejectionCode::PostAppendCarrierRejected,
            "post-append carrier metadata or closed field set drifted",
        ));
    }
    let encoded = object
        .get("bytesBase64")
        .and_then(Value::as_str)
        .unwrap_or_default();
    let bytes = BASE64.decode(encoded).map_err(|_| {
        rejection(
            SidecarBootstrapExchangeRejectionCode::PostAppendCarrierRejected,
            "post-append carrier bytes are not base64",
        )
    })?;
    if BASE64.encode(&bytes) != encoded
        || object.get("byteLength").and_then(Value::as_u64) != u64::try_from(bytes.len()).ok()
        || object.get("sha256").and_then(Value::as_str) != Some(digest(&bytes).as_str())
        || bytes != expected_framed_bytes
    {
        return Err(rejection(
            SidecarBootstrapExchangeRejectionCode::PostAppendCarrierRejected,
            "post-append carrier differs from the independently replayed framed bytes",
        ));
    }
    Ok(())
}

fn decode_carrier_pointer(
    carrier_ref: &Value,
) -> Result<(RunnerCarrierPointerV2, Vec<u8>), SidecarBootstrapExchangeRejection> {
    const REF_FIELDS: [&str; 4] = ["carrier", "carrierSha256", "receipt", "head"];
    const WRAPPER_FIELDS: [&str; 6] = [
        "schemaVersion",
        "schemaId",
        "encoding",
        "bytesBase64",
        "byteLength",
        "sha256",
    ];
    let object = carrier_ref.as_object().ok_or_else(|| {
        rejection(
            SidecarBootstrapExchangeRejectionCode::CarrierShapeRejected,
            "runner carrier ref is not an object",
        )
    })?;
    let actual_fields = object.keys().map(String::as_str).collect::<BTreeSet<_>>();
    if actual_fields != REF_FIELDS.into_iter().collect::<BTreeSet<_>>() {
        return Err(rejection(
            SidecarBootstrapExchangeRejectionCode::CarrierShapeRejected,
            "runner carrier ref has the wrong closed field set",
        ));
    }
    let wrapper = object
        .get("carrier")
        .and_then(Value::as_object)
        .ok_or_else(|| {
            rejection(
                SidecarBootstrapExchangeRejectionCode::CarrierShapeRejected,
                "runner carrier ref omits its full carrier bytes",
            )
        })?;
    let wrapper_fields = wrapper.keys().map(String::as_str).collect::<BTreeSet<_>>();
    if wrapper_fields != WRAPPER_FIELDS.into_iter().collect::<BTreeSet<_>>()
        || wrapper.get("schemaVersion").and_then(Value::as_str) != Some("chaos.canonical-bytes/v2")
        || wrapper.get("schemaId").and_then(Value::as_str) != Some("chaos.runner-durable-record/v2")
        || wrapper.get("encoding").and_then(Value::as_str) != Some("CanonicalJson")
    {
        return Err(rejection(
            SidecarBootstrapExchangeRejectionCode::CarrierShapeRejected,
            "runner carrier CanonicalBytesV2 metadata is not exact",
        ));
    }
    let encoded = wrapper
        .get("bytesBase64")
        .and_then(Value::as_str)
        .unwrap_or_default();
    let carrier_bytes = BASE64.decode(encoded).map_err(|_| {
        rejection(
            SidecarBootstrapExchangeRejectionCode::CarrierShapeRejected,
            "runner carrier bytes are not base64",
        )
    })?;
    let carrier_sha256 = digest(&carrier_bytes);
    if BASE64.encode(&carrier_bytes) != encoded
        || wrapper.get("byteLength").and_then(Value::as_u64)
            != u64::try_from(carrier_bytes.len()).ok()
        || wrapper.get("sha256").and_then(Value::as_str) != Some(carrier_sha256.as_str())
        || object.get("carrierSha256").and_then(Value::as_str) != Some(carrier_sha256.as_str())
        || exact_canonical_json(&carrier_bytes).is_none()
    {
        return Err(rejection(
            SidecarBootstrapExchangeRejectionCode::CarrierShapeRejected,
            "runner carrier bytes, length, digest, or canonical encoding drifted",
        ));
    }
    let decoded_digest: [u8; 32] = hex::decode(&carrier_sha256)
        .ok()
        .and_then(|bytes| bytes.try_into().ok())
        .ok_or_else(|| {
            rejection(
                SidecarBootstrapExchangeRejectionCode::CarrierShapeRejected,
                "runner carrier digest is not SHA-256",
            )
        })?;
    Ok((
        RunnerCarrierPointerV2 {
            carrier_sha256: Sha256(decoded_digest),
            receipt: RunnerLedgerReceiptV2(object["receipt"].clone()),
            head: RunnerLedgerHeadV2(object["head"].clone()),
        },
        carrier_bytes,
    ))
}

fn response_recipe_and_prior_replay(
    carrier_bytes: &[u8],
    response_sequence: u64,
    post_replay: &VerifiedRunnerLedgerReplay,
) -> Result<(Vec<u8>, VerifiedRunnerLedgerReplay), SidecarBootstrapExchangeRejection> {
    let response_record: Value = serde_json::from_slice(carrier_bytes).map_err(|_| {
        rejection(
            SidecarBootstrapExchangeRejectionCode::CarrierShapeRejected,
            "runner carrier record is not JSON",
        )
    })?;
    let kind_name = response_record
        .get("recordKind")
        .and_then(Value::as_str)
        .unwrap_or_default();
    let kind = RunnerRecordKind::from_name(kind_name).ok_or_else(|| {
        rejection(
            SidecarBootstrapExchangeRejectionCode::CarrierShapeRejected,
            "runner carrier recordKind is not closed",
        )
    })?;
    if !matches!(
        kind,
        RunnerRecordKind::ChallengeAccepted | RunnerRecordKind::ChallengeRefused
    ) {
        return Err(rejection(
            SidecarBootstrapExchangeRejectionCode::CarrierShapeRejected,
            "bootstrap response carrier is not ChallengeAccepted or ChallengeRefused",
        ));
    }
    let (recipe_bytes, _) = runner_ledger_recipe_bytes(
        response_record.get("signedRecipe").unwrap_or(&Value::Null),
        kind,
    )
    .map_err(|error| {
        rejection(
            SidecarBootstrapExchangeRejectionCode::CarrierShapeRejected,
            error.detail,
        )
    })?;
    let mut prior_carriers = BTreeMap::new();
    let mut prior_acceptances = BTreeMap::new();
    let mut prior_head = None;
    for (carrier_sha256, candidates) in &post_replay.retained_carriers_by_sha256 {
        let mut prior_candidates = Vec::new();
        for candidate in candidates {
            let sequence =
                runner_ledger_u64(&candidate.receipt.0, "sequence").map_err(|error| {
                    rejection(
                        SidecarBootstrapExchangeRejectionCode::CarrierShapeRejected,
                        error.detail,
                    )
                })?;
            if sequence >= response_sequence {
                continue;
            }
            if sequence.checked_add(1) == Some(response_sequence)
                && prior_head.replace(candidate.head.0.clone()).is_some()
            {
                return Err(rejection(
                    SidecarBootstrapExchangeRejectionCode::CarrierShapeRejected,
                    "response carrier has more than one verified immediate predecessor",
                ));
            }
            let record: Value = serde_json::from_slice(&candidate.carrier_bytes).map_err(|_| {
                rejection(
                    SidecarBootstrapExchangeRejectionCode::CarrierShapeRejected,
                    "verified prior carrier could not be decoded",
                )
            })?;
            let record_kind = record
                .get("recordKind")
                .and_then(Value::as_str)
                .and_then(RunnerRecordKind::from_name)
                .ok_or_else(|| {
                    rejection(
                        SidecarBootstrapExchangeRejectionCode::CarrierShapeRejected,
                        "verified prior carrier recordKind drifted",
                    )
                })?;
            if record_kind == RunnerRecordKind::ChallengeAccepted {
                let (_, accepted_recipe) = runner_ledger_recipe_bytes(
                    record.get("signedRecipe").unwrap_or(&Value::Null),
                    record_kind,
                )
                .map_err(|error| {
                    rejection(
                        SidecarBootstrapExchangeRejectionCode::CarrierShapeRejected,
                        error.detail,
                    )
                })?;
                let key = runner_ledger_text(&accepted_recipe, "challengeUniquenessKey")
                    .map_err(|error| {
                        rejection(
                            SidecarBootstrapExchangeRejectionCode::CarrierShapeRejected,
                            error.detail,
                        )
                    })?
                    .to_owned();
                let bootstrap_epoch_id = runner_ledger_text(&accepted_recipe, "bootstrapEpochId")
                    .map_err(|error| {
                        rejection(
                            SidecarBootstrapExchangeRejectionCode::CarrierShapeRejected,
                            error.detail,
                        )
                    })?
                    .to_owned();
                prior_acceptances.insert(
                    key,
                    FirstAcceptedRunnerChallenge {
                        bootstrap_epoch_id,
                        carrier_bytes: candidate.carrier_bytes.clone(),
                        receipt: candidate.receipt.clone(),
                        head: candidate.head.clone(),
                    },
                );
            }
            prior_candidates.push(candidate.clone());
        }
        if !prior_candidates.is_empty() {
            prior_carriers.insert(carrier_sha256.clone(), prior_candidates);
        }
    }

    let prior_head = if response_sequence == 1 {
        let file_identity_sha256 =
            runner_ledger_text(&post_replay.current_head, "fileIdentitySha256").map_err(
                |error| {
                    rejection(
                        SidecarBootstrapExchangeRejectionCode::CarrierShapeRejected,
                        error.detail,
                    )
                },
            )?;
        runner_ledger_genesis_head(RunnerLedgerId::Session, file_identity_sha256)
    } else {
        prior_head.ok_or_else(|| {
            rejection(
                SidecarBootstrapExchangeRejectionCode::CarrierShapeRejected,
                "response carrier has no verified immediate predecessor",
            )
        })?
    };
    Ok((
        recipe_bytes,
        VerifiedRunnerLedgerReplay {
            current_head: prior_head,
            first_accepted_challenges: prior_acceptances,
            retained_carriers_by_sha256: prior_carriers,
        },
    ))
}

pub(super) fn verify_response_carrier(
    challenge: VerifiedSidecarBootstrapChallenge,
    response_carrier: &Value,
    response_post_append_carrier: &Value,
    session_replay: &VerifiedRunnerLedgerReplay,
    local_marker: &VerifiedLocalActiveCampaignMarker,
    clock: &mut dyn BootstrapBoottimeClock,
) -> Result<Option<AcceptedCarrierEpochProjectionV2>, SidecarBootstrapExchangeRejection> {
    let response_bytes = canonical(response_carrier);
    if response_bytes.len() > MAX_BOOTSTRAP_REFUSAL_RESPONSE_BYTES {
        return Err(rejection(
            SidecarBootstrapExchangeRejectionCode::RefusalResponseLimitExceeded,
            "bootstrap response exceeds the largest terminal response cap",
        ));
    }
    let (pointer, carried_bytes) = decode_carrier_pointer(response_carrier)?;
    if pointer.head.0 != session_replay.current_head {
        return Err(rejection(
            SidecarBootstrapExchangeRejectionCode::CarrierNotLatest,
            "returned bootstrap carrier is not the complete replay's current head",
        ));
    }
    let response_sequence = runner_ledger_u64(&pointer.receipt.0, "sequence").map_err(|error| {
        rejection(
            SidecarBootstrapExchangeRejectionCode::CarrierShapeRejected,
            error.detail,
        )
    })?;
    let resolved = resolve_runner_carrier(&pointer, session_replay).map_err(|error| {
        rejection(
            SidecarBootstrapExchangeRejectionCode::CarrierResolutionRejected,
            error.detail,
        )
    })?;
    if resolved.carrier_bytes() != carried_bytes {
        return Err(rejection(
            SidecarBootstrapExchangeRejectionCode::CarrierResolutionRejected,
            "returned full carrier bytes differ from the independently replayed carrier",
        ));
    }
    let (recipe_bytes, prior_replay) =
        response_recipe_and_prior_replay(&carried_bytes, response_sequence, session_replay)?;
    let mut framed_recipe_bytes = recipe_bytes.clone();
    framed_recipe_bytes.push(b'\n');
    verify_post_append_carrier(
        response_post_append_carrier,
        "chaos.runner-durable-record/v2",
        &framed_recipe_bytes,
    )?;
    let recipe: Value = serde_json::from_slice(&recipe_bytes).map_err(|_| {
        rejection(
            SidecarBootstrapExchangeRejectionCode::CarrierShapeRejected,
            "response carrier recipe is not JSON",
        )
    })?;
    enforce_response_cap(&response_bytes, &recipe)?;
    let mut accepted_epoch =
        challenge.verify_response_and_project(&recipe_bytes, &prior_replay, local_marker, clock)?;
    if let Some(projection) = &mut accepted_epoch {
        projection.carrier_bytes = carried_bytes;
    }
    Ok(accepted_epoch)
}

/// Verifies the runner's public bytes against local descriptor sources, then consumes the response.
///
/// `session_ledger_path` is a sidecar-selected local source. It is intentionally separate from
/// `session_records`: the runner channel supplies exact public record bytes and cannot select a path.
pub(super) fn verify_runner_bootstrap_exchange(
    challenge: VerifiedSidecarBootstrapChallenge,
    local_session_ledger: SidecarRunnerLedgerSource<'_>,
    runner_evidence: RunnerBootstrapPublicEvidence<'_>,
    local_marker: &VerifiedLocalActiveCampaignMarker,
    clock: &mut dyn BootstrapBoottimeClock,
) -> Result<VerifiedRunnerBootstrapExchange, SidecarBootstrapExchangeRejection> {
    let session_replay = verify_runner_ledger(
        local_session_ledger.path,
        RunnerLedgerId::Session,
        runner_evidence.session_records,
        runner_evidence.session_observed_head,
    )
    .map_err(|error| {
        rejection(
            SidecarBootstrapExchangeRejectionCode::RunnerLedgerRejected,
            error.detail,
        )
    })?;
    // Verify the response and its append evidence before asking for acceptance-only admission
    // state. A refusal is terminal and must not be masked by a missing success-path stream.
    let accepted_epoch = verify_response_carrier(
        challenge,
        runner_evidence.response_carrier,
        runner_evidence.response_post_append_carrier,
        &session_replay,
        local_marker,
        clock,
    )?;
    let admission_replay = if accepted_epoch.is_some() {
        Some(
            verify_admission_authority_stream(
                runner_evidence.admission_records,
                runner_evidence.admission_observed_head,
            )
            .map_err(|error| {
                rejection(
                    SidecarBootstrapExchangeRejectionCode::AdmissionStreamRejected,
                    error.detail,
                )
            })?,
        )
    } else {
        None
    };
    Ok(VerifiedRunnerBootstrapExchange {
        accepted_epoch,
        session_replay,
        admission_replay,
    })
}

pub(super) fn emit_sidecar_bootstrap_challenge(
    marker: &VerifiedLocalActiveCampaignMarker,
    replay_start: &SessionAnchorReplayStart,
    observation_source: &mut dyn SidecarLocalObservationSource,
    entropy: &mut dyn BootstrapEntropySource,
    clock: &mut dyn BootstrapBoottimeClock,
) -> Result<VerifiedSidecarBootstrapChallenge, SidecarBootstrapExchangeRejection> {
    // These are deliberately two calls. Combining them into one 64-byte draw would erase the
    // protocol's independently observable failure for either entropy source operation.
    let connection_attempt = fill_entropy(entropy, "connectionAttemptId")?;
    let challenge_bytes = fill_entropy(entropy, "challenge")?;
    let observation_inputs = observation_source.observe().map_err(|()| {
        rejection(
            SidecarBootstrapExchangeRejectionCode::ObservationUnavailable,
            "sidecar local descriptor/process observation could not be completed",
        )
    })?;
    let issued_at_boottime = clock.now_boottime_ns().map_err(|()| {
        rejection(
            SidecarBootstrapExchangeRejectionCode::ClockUnavailable,
            "CLOCK_BOOTTIME could not be read while issuing the challenge",
        )
    })?;
    let expires_at_boottime = issued_at_boottime
        .checked_add(CHALLENGE_LIFETIME_NS)
        .ok_or_else(|| {
            rejection(
                SidecarBootstrapExchangeRejectionCode::ClockUnavailable,
                "challenge expiry exceeds u64 boottime",
            )
        })?;
    let connection_attempt_id = hex::encode(connection_attempt);
    let mut observation = json!({
        "schemaVersion": "chaos.sidecar-local-observation/v2",
        "tag": "SidecarLocalObservation",
        "activeMarkerDigest": marker.active_marker_digest.clone(),
        "connectionAttemptId": connection_attempt_id.clone(),
        "markerDescriptor": marker.descriptor_observation.clone(),
        "socketParentDescriptor": observation_inputs.socket_parent_descriptor,
        "socketNodeDescriptor": observation_inputs.socket_node_descriptor,
        "peerUid": observation_inputs.peer_uid,
        "peerGid": observation_inputs.peer_gid,
        "process": observation_inputs.process,
        "observedAtBoottime": issued_at_boottime.to_string(),
    });
    let observation_digest = domain_digest(SIDECAR_OBSERVATION_DIGEST_DOMAIN, &observation)
        .map_err(|error| {
            rejection(
                SidecarBootstrapExchangeRejectionCode::ObservationSchemaViolation,
                error.0,
            )
        })?;
    observation["sidecarLocalObservationSha256"] = Value::String(observation_digest.clone());
    let observation_bytes = canonical(&observation);
    enforce_observation_cap(observation_bytes.len())?;
    assert_schema(
        &observation,
        SIDECAR_OBSERVATION_SCHEMA,
        SidecarBootstrapExchangeRejectionCode::ObservationSchemaViolation,
        "sidecar local observation",
    )?;

    let session_checkpoint = match replay_start {
        SessionAnchorReplayStart::Genesis(_) => Value::Null,
        SessionAnchorReplayStart::Retained(anchor) => exact_canonical_json(&anchor.exact_bytes)
            .ok_or_else(|| {
                rejection(
                    SidecarBootstrapExchangeRejectionCode::InvalidChallengeFrame,
                    "verified retained session checkpoint is no longer exact CanonicalJsonV2",
                )
            })?,
    };
    let challenge_base64 = BASE64.encode(challenge_bytes);
    let challenge_sha256 = digest(&challenge_bytes);
    let payload = json!({
        "schemaVersion": "chaos.aimock-sidecar-bootstrap-challenge/v2",
        "tag": "SidecarBootstrapChallenge",
        "protocolVersion": 2,
        "connectionAttemptId": connection_attempt_id.clone(),
        "activeMarkerDigest": marker.active_marker_digest.clone(),
        "sidecarLocalObservation": observation,
        "sidecarLocalObservationSha256": observation_digest,
        "sessionCheckpoint": session_checkpoint,
        "challengeBase64": challenge_base64.clone(),
        "challengeSha256": challenge_sha256.clone(),
        "issuedAtBoottime": issued_at_boottime.to_string(),
        "expiresAtBoottime": expires_at_boottime.to_string(),
    });
    let payload_bytes = canonical(&payload);
    verify_challenge_frame_for_protocol(&payload_bytes, SidecarBootstrapProtocol::V2)?;

    Ok(VerifiedSidecarBootstrapChallenge {
        payload_bytes,
        connection_attempt_id,
        active_marker_digest: marker.active_marker_digest.clone(),
        observation_bytes,
        observation_digest,
        challenge_base64,
        challenge_sha256,
        issued_at_boottime,
        expires_at_boottime,
    })
}
