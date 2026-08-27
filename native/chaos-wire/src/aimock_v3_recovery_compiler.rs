use std::cmp::Ordering;
use std::collections::{BTreeMap, BTreeSet};

use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64;
use serde_json::{Map, Value, json};
use sha2::{Digest, Sha256};

use crate::WireError;
use crate::aimock_v3::{
    AUDIT_JOURNAL_ID, AUTHORITY_JOURNAL_ID, COMMAND_JOURNAL_ID, EPISODE_JOURNAL_ID,
    RECOVERY_PLAN_IDENTITY_FIELDS, StoreAppendReceipt, V3Schema, ZERO_SHA256,
    parse_v3_artifact_for_parity,
};
#[cfg(test)]
use crate::aimock_v3::{DescriptorReplaySnapshot, NativeStoreJournal};

use super::{
    CompletedStoreReplay, FixedDirectoryCapabilities, RecoveryPlan, StoreJournals,
    StoreReplayInventoryRoots, VerifiedStoreReplayHeadReceipt, completed_replay_head,
    store_replay_inventory_roots,
};

const NESTED_SCHEMA: &str = "chaos.aimock-recovery-nested/v1";
const HEAD_SCHEMA: &str = "chaos.aimock-journal-head-binding/v1";
const HISTORICAL_DISPOSITION_DOMAIN: &str = "cortexkit-chaos-historical-intended-disposition/v1";

fn error(message: impl Into<String>) -> WireError {
    WireError(message.into())
}

fn text<'a>(value: &'a Value, field: &str) -> Result<&'a str, WireError> {
    value
        .get(field)
        .and_then(Value::as_str)
        .ok_or_else(|| error(format!("{field} is not a string")))
}

fn object<'a>(value: &'a Value, label: &str) -> Result<&'a Map<String, Value>, WireError> {
    value
        .as_object()
        .ok_or_else(|| error(format!("{label} is not an object")))
}

fn canonical(value: &Value) -> Vec<u8> {
    crate::canonical_value(value).into_bytes()
}

fn sha256(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

fn os_random_hex32() -> Result<String, WireError> {
    let mut bytes = [0_u8; 32];
    if unsafe { libc::getentropy(bytes.as_mut_ptr().cast(), bytes.len()) } != 0 {
        return Err(error(format!(
            "OS CSPRNG getentropy failed: {}",
            std::io::Error::last_os_error()
        )));
    }
    Ok(hex::encode(bytes))
}

fn domain_digest_u32(domain: &str, value: &Value) -> String {
    let bytes = canonical(value);
    let mut preimage = Vec::with_capacity(domain.len() + 5 + bytes.len());
    preimage.extend_from_slice(domain.as_bytes());
    preimage.push(0);
    preimage.extend_from_slice(&(bytes.len() as u32).to_be_bytes());
    preimage.extend_from_slice(&bytes);
    sha256(&preimage)
}

fn domain_digest_u64(domain: &str, value: &Value) -> String {
    let bytes = canonical(value);
    let mut preimage = Vec::with_capacity(domain.len() + 9 + bytes.len());
    preimage.extend_from_slice(domain.as_bytes());
    preimage.push(0);
    preimage.extend_from_slice(&(bytes.len() as u64).to_be_bytes());
    preimage.extend_from_slice(&bytes);
    sha256(&preimage)
}

fn receipt_value(receipt: &StoreAppendReceipt) -> Value {
    receipt.to_embedded_value()
}

fn receipt_key(receipt: &StoreAppendReceipt) -> String {
    format!(
        "{}:{}:{}:{}:{}",
        receipt.journal_id(),
        receipt.device(),
        receipt.inode(),
        receipt.sequence(),
        receipt.frame_digest()
    )
}

fn value_receipt_key(value: &Value) -> Result<String, WireError> {
    let identity = object(
        value
            .get("fileIdentity")
            .ok_or_else(|| error("receipt lacks fileIdentity"))?,
        "receipt fileIdentity",
    )?;
    Ok(format!(
        "{}:{}:{}:{}:{}",
        text(value, "journalId")?,
        identity
            .get("device")
            .and_then(Value::as_str)
            .ok_or_else(|| error("receipt fileIdentity.device is not a string"))?,
        identity
            .get("inode")
            .and_then(Value::as_str)
            .ok_or_else(|| error("receipt fileIdentity.inode is not a string"))?,
        text(value, "sequence")?,
        text(value, "frameDigest")?
    ))
}

fn parse_u64(value: &str, label: &str) -> Result<u64, WireError> {
    if value.is_empty()
        || (value.len() > 1 && value.starts_with('0'))
        || !value.bytes().all(|byte| byte.is_ascii_digit())
    {
        return Err(error(format!("{label} is not a canonical u64")));
    }
    value
        .parse::<u64>()
        .map_err(|_| error(format!("{label} exceeds u64")))
}

fn head_for_receipt(receipt: &StoreAppendReceipt) -> Value {
    json!({
        "schemaVersion": HEAD_SCHEMA,
        "tag": "JournalHeadBinding",
        "journalId": receipt.journal_id(),
        "fileIdentity": {"device": receipt.device(), "inode": receipt.inode()},
        "sequence": receipt.sequence(),
        "endOffset": receipt.end_offset(),
        "headDigest": receipt.head_digest(),
    })
}

struct ReplayCompilerFrame {
    payload: Vec<u8>,
    receipt: StoreAppendReceipt,
}

impl ReplayCompilerFrame {
    fn payload(&self) -> &[u8] {
        &self.payload
    }

    fn receipt(&self) -> &StoreAppendReceipt {
        &self.receipt
    }
}

struct ReplayCompilerSnapshot {
    journal_id: String,
    frames: Vec<ReplayCompilerFrame>,
    terminal_head: Value,
}

impl ReplayCompilerSnapshot {
    fn journal_id(&self) -> &str {
        &self.journal_id
    }

    fn frames(&self) -> &[ReplayCompilerFrame] {
        &self.frames
    }

    fn terminal_head(&self) -> &Value {
        &self.terminal_head
    }

    #[cfg(test)]
    fn from_descriptor(snapshot: DescriptorReplaySnapshot) -> Self {
        Self {
            journal_id: snapshot.journal_id().to_owned(),
            frames: snapshot
                .frames()
                .iter()
                .map(|frame| ReplayCompilerFrame {
                    payload: frame.payload().to_vec(),
                    receipt: frame.receipt().clone(),
                })
                .collect(),
            terminal_head: snapshot.terminal_head().clone(),
        }
    }
}

struct ReplayCompilerInput {
    journals: BTreeMap<String, ReplayCompilerSnapshot>,
}

#[cfg(test)]
struct SchemaValidTestInputIssuer;

#[cfg(test)]
impl SchemaValidTestInputIssuer {
    fn issue(
        authority: &mut NativeStoreJournal,
        episodes: &mut NativeStoreJournal,
        commands: &mut NativeStoreJournal,
        audit: &mut NativeStoreJournal,
    ) -> Result<ReplayCompilerInput, WireError> {
        let snapshots = [
            authority.descriptor_replay_snapshot()?,
            episodes.descriptor_replay_snapshot()?,
            commands.descriptor_replay_snapshot()?,
            audit.descriptor_replay_snapshot()?,
        ];
        let mut journals = BTreeMap::new();
        for descriptor in snapshots {
            let snapshot = ReplayCompilerSnapshot::from_descriptor(descriptor);
            let id = snapshot.journal_id().to_owned();
            if journals.insert(id, snapshot).is_some() {
                return Err(error("test issuer received duplicate journal descriptors"));
            }
        }
        Ok(ReplayCompilerInput { journals })
    }
}

#[derive(Debug, Eq, PartialEq)]
enum CompilerBlocker {
    /// Constructed only by the `#[cfg(test)]` unanchored compiler, so a production build reports
    /// it as never constructed. That is correct and load-bearing rather than an oversight: the
    /// unanchored entry point exists to be unreachable from production, and gating the variant to
    /// match would split the enum between build configurations and force `code()` to carry the
    /// same split for no gain.
    UnanchoredTestOnly,
    SealSemanticValidationNotImplemented {
        plan_id: String,
    },
    CurrentStatePlanningNotImplemented {
        journal_id: String,
    },
    ExternalAbsenceProofUnavailable {
        historical_plan_id: String,
        historical_repair_id: String,
        historical_kind: String,
    },
}

/// The blocker code vocabulary, TEST-ONLY BY CONSTRUCTION rather than by neglect.
///
/// This looks like a transcription of the match arms in `code()` below, and I deleted it once for
/// exactly that reason before the build corrected me. It is the opposite: it is the fixed point
/// that `compiler_blocker_code_emitter_audit_is_complete` compares `code()` against in both
/// directions, and the same test requires every entry to have a production emitter in this file.
/// A vocabulary checked against its producer cannot drift from it; a vocabulary with no such check
/// is the thing worth deleting, and telling them apart requires reading the consumer rather than
/// the declaration.
///
/// `#[cfg(test)]` because its only consumer is that audit. Without the gate a production build
/// reports it as dead, which is true of that build and misleading about the symbol.
#[cfg(test)]
const COMPILER_BLOCKER_CODES: [&str; 4] = [
    "UnanchoredTestOnly",
    "SealSemanticValidationNotImplemented",
    "CurrentStatePlanningNotImplemented",
    "ExternalAbsenceProofUnavailable",
];

impl CompilerBlocker {
    fn code(&self) -> &'static str {
        match self {
            Self::UnanchoredTestOnly => "UnanchoredTestOnly",
            Self::SealSemanticValidationNotImplemented { .. } => {
                "SealSemanticValidationNotImplemented"
            }
            Self::CurrentStatePlanningNotImplemented { .. } => "CurrentStatePlanningNotImplemented",
            Self::ExternalAbsenceProofUnavailable { .. } => "ExternalAbsenceProofUnavailable",
        }
    }
}

struct CompilerBlockedOnExternalAbsenceProof {
    historical_plan_id: String,
    historical_repair_id: String,
    historical_kind: String,
    reason: &'static str,
}

struct CompilerBlockedResult {
    blockers: Vec<CompilerBlocker>,
    compiled_frontiers: Vec<OrderedHistoricalFrontier>,
    blocked_frontiers: Vec<CompilerBlockedOnExternalAbsenceProof>,
    current_repairs: Vec<CurrentRepairCandidate>,
    observation: AtomicObservationSummary,
}

/// Renders every payload a blocked compile produced, for the error its single consumer returns.
///
/// EXTRACTED SO IT CAN BE TESTED. Inline in the match arm this was unreachable from any test, and
/// nothing asserted the error's contents -- so a change that silently dropped the diagnostics again
/// would have passed every gate. The rendering is the whole value of the blocked path, since the
/// state it describes is rare and hard to reproduce, so it needs a consumer a test can call.
///
/// Stable `code()` identifiers come first, before the Debug rendering: a code survives any change
/// to a variant's fields and is what an operator or log filter matches on, while Debug carries the
/// particulars. Emitting Debug alone is what left the code vocabulary with no production reader.
fn describe_blocked_compile(blocked: &CompilerBlockedResult) -> String {
    let codes = blocked
        .blockers
        .iter()
        .map(CompilerBlocker::code)
        .collect::<Vec<_>>()
        .join(",");
    let blocked_detail = blocked
        .blocked_frontiers
        .iter()
        .map(|frontier| {
            format!(
                "{}/{}/{}: {}",
                frontier.historical_plan_id,
                frontier.historical_repair_id,
                frontier.historical_kind,
                frontier.reason
            )
        })
        .collect::<Vec<_>>()
        .join("; ");
    let compiled_detail = blocked
        .compiled_frontiers
        .iter()
        .map(|frontier| format!("{}:{}", frontier.repair_index, frontier.target_identity))
        .collect::<Vec<_>>()
        .join("; ");
    let current_detail = blocked
        .current_repairs
        .iter()
        .map(|repair| repair.target_identity.to_string())
        .collect::<Vec<_>>()
        .join("; ");
    format!(
        "RecoveryCompilerBlocked [{}]: {:?}; blocked frontiers [{}]; compiled frontiers [{}]; \
         current repairs [{}]; observed heads {}",
        codes,
        blocked.blockers,
        blocked_detail,
        compiled_detail,
        current_detail,
        blocked.observation.heads.len()
    )
}

enum RecoveryCompilerResult {
    Success(RecoveryPlan),
    Blocked(CompilerBlockedResult),
}

struct AtomicObservationSummary {
    heads: BTreeMap<String, Value>,
}

#[derive(Clone)]
struct CurrentAuthorityFacts {
    campaign_id: String,
    pvc_uid: String,
    volume_handle: String,
    volume_generation: String,
    volume_enrollment_head_digest: String,
    receiver_enrollment_digest: String,
    process_activation_digest: String,
    ead_admission: Value,
    current_start_kind: String,
    current_start_payload: Value,
    current_start_envelope: Vec<u8>,
    current_start_receipt: StoreAppendReceipt,
    prior_revocation_envelope: Option<Vec<u8>>,
    prior_revocation_receipt: Option<StoreAppendReceipt>,
    enrollment_envelope: Vec<u8>,
    enrollment_receipt: StoreAppendReceipt,
    volume_envelope: Vec<u8>,
    volume_receipt: StoreAppendReceipt,
    activation_envelope: Vec<u8>,
    activation_receipt: StoreAppendReceipt,
    freshness_envelope: Vec<u8>,
    freshness_receipt: StoreAppendReceipt,
}

struct CurrentRepairCandidate {
    kind: &'static str,
    target_identity: Value,
    intended_disposition: Value,
    plan_bindings: Value,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum HistoricalPhase {
    PlanOnly,
    IntentWithoutEffect,
    EffectWithoutCompletion,
    CompletionWithoutInventories,
    InventoriesWithoutSeal,
}

impl HistoricalPhase {
    fn as_str(self) -> &'static str {
        match self {
            Self::PlanOnly => "PlanOnly",
            Self::IntentWithoutEffect => "IntentWithoutEffect",
            Self::EffectWithoutCompletion => "EffectWithoutCompletion",
            Self::CompletionWithoutInventories => "CompletionWithoutInventories",
            Self::InventoriesWithoutSeal => "InventoriesWithoutSeal",
        }
    }
}

struct OrderedHistoricalFrontier {
    historical_plan_id: String,
    historical_repair_id: String,
    historical_kind: String,
    phase: HistoricalPhase,
    locator: StoreAppendReceipt,
    historical_plan_receipt: StoreAppendReceipt,
    repair_index: usize,
    target_identity: Value,
    intended_disposition: Value,
    historical_intent_receipt: Option<StoreAppendReceipt>,
    historical_effect: Option<Value>,
    historical_completion_receipt: Option<StoreAppendReceipt>,
    historical_completion_result_tag: Option<String>,
    historical_inventory_receipts: Vec<StoreAppendReceipt>,
    replay_evidence: Option<Value>,
    proof_reason: Option<String>,
}

type RepairKey = (String, String);
type ArtifactMap = BTreeMap<RepairKey, ParsedFrame>;
type InventoryArtifactMap = BTreeMap<String, BTreeMap<String, ParsedFrame>>;
type PlanOrderRows = BTreeMap<String, Vec<(RepairKey, usize)>>;

#[derive(Clone)]
struct ParsedFrame {
    schema: V3Schema,
    value: Value,
    payload: Vec<u8>,
    receipt: StoreAppendReceipt,
}

#[derive(Clone)]
struct PlanRow {
    plan_id: String,
    plan_receipt: StoreAppendReceipt,
    plan_value: Value,
    repair_index: usize,
    value: Value,
}

#[derive(Clone)]
struct ClassifiedRow {
    row: PlanRow,
    sealed: bool,
    phase: HistoricalPhase,
    locator: StoreAppendReceipt,
    intent: Option<ParsedFrame>,
    effect: Option<ParsedFrame>,
    historical_effect: Option<Value>,
    completion: Option<ParsedFrame>,
    completion_result_tag: Option<String>,
    inventories: Vec<ParsedFrame>,
    replay_evidence: Option<Value>,
    proof_reason: Option<String>,
}

struct ReplayIndex {
    frames: BTreeMap<String, Vec<ParsedFrame>>,
    rows: BTreeMap<RepairKey, PlanRow>,
    plans: BTreeMap<String, ParsedFrame>,
    current_authority: CurrentAuthorityFacts,
    sealed_plan_receipts: BTreeSet<String>,
    blocked_seal_plan_ids: BTreeSet<String>,
    unsupported_current_journals: BTreeSet<String>,
    heads: BTreeMap<String, Value>,
}

fn schema_for_payload(payload: &[u8]) -> Result<V3Schema, WireError> {
    let value: Value = serde_json::from_slice(payload)
        .map_err(|source| error(format!("retained payload JSON failed: {source}")))?;
    let version = text(&value, "schemaVersion")?;
    if version.starts_with("chaos.test-only.") {
        return Err(error(
            "test-only schema entered production replay classification",
        ));
    }
    V3Schema::from_version(version)
        .ok_or_else(|| error(format!("unknown retained schema: {version}")))
}

fn allowed_in_journal(schema: V3Schema, journal_id: &str) -> bool {
    match journal_id {
        AUTHORITY_JOURNAL_ID => schema == V3Schema::AuthorityRecord,
        COMMAND_JOURNAL_ID => matches!(
            schema,
            V3Schema::CommandPrepared | V3Schema::CommandCommitted | V3Schema::AttestationStored
        ),
        EPISODE_JOURNAL_ID => matches!(
            schema,
            V3Schema::CommandApplied
                | V3Schema::Matched
                | V3Schema::HandlerEntered
                | V3Schema::Held
                | V3Schema::HandlerClosed
                | V3Schema::EpisodeBoundary
                | V3Schema::DeliveryStarted
                | V3Schema::ResponseFlushed
                | V3Schema::Delivered
                | V3Schema::Aborted
                | V3Schema::Abandoned
                | V3Schema::DeliveryAmbiguous
                | V3Schema::IngressEpisodeReference
        ),
        AUDIT_JOURNAL_ID => matches!(
            schema,
            V3Schema::RecoveryPlan
                | V3Schema::RepairIntent
                | V3Schema::RepairCompletion
                | V3Schema::RecoveryInventory
                | V3Schema::HistoricalRecoveryReconciled
                | V3Schema::CommandRejected
                | V3Schema::CommandPreparationAbandoned
                | V3Schema::IngressAuditReference
                | V3Schema::ClientDeathAttested
                | V3Schema::HandlerClosed
        ),
        _ => false,
    }
}

fn parse_snapshots(
    input: &ReplayCompilerInput,
) -> Result<BTreeMap<String, Vec<ParsedFrame>>, WireError> {
    let required = [
        AUTHORITY_JOURNAL_ID,
        EPISODE_JOURNAL_ID,
        COMMAND_JOURNAL_ID,
        AUDIT_JOURNAL_ID,
    ];
    if input.journals.len() != required.len()
        || required.iter().any(|id| !input.journals.contains_key(*id))
    {
        return Err(error(
            "compiler input does not contain the exact four journal snapshots",
        ));
    }
    let mut result = BTreeMap::new();
    let mut receipt_keys = BTreeSet::new();
    for journal_id in required {
        let snapshot = &input.journals[journal_id];
        if snapshot.journal_id() != journal_id {
            return Err(error("snapshot map key and descriptor journal role differ"));
        }
        let mut parsed = Vec::new();
        for frame in snapshot.frames() {
            if !receipt_keys.insert(receipt_key(frame.receipt())) {
                return Err(error(
                    "duplicate physical Store receipt across replay snapshots",
                ));
            }
            let schema = schema_for_payload(frame.payload())?;
            if !allowed_in_journal(schema, journal_id) {
                return Err(error(format!(
                    "{} is retained in the wrong journal role {journal_id}",
                    schema.version()
                )));
            }
            let value = parse_v3_artifact_for_parity(frame.payload(), schema)?;
            parsed.push(ParsedFrame {
                schema,
                value,
                payload: frame.payload().to_vec(),
                receipt: frame.receipt().clone(),
            });
        }
        result.insert(journal_id.to_owned(), parsed);
    }
    Ok(result)
}

struct AuthorityRecordObservation {
    kind: String,
    encoded: Vec<u8>,
    encoded_digest: String,
    inner_digest: String,
    inner: Value,
    receipt: StoreAppendReceipt,
}

fn decode_authority_records(
    frames: &[ParsedFrame],
) -> Result<Vec<AuthorityRecordObservation>, WireError> {
    let expected = BTreeMap::from([
        (
            "ReceiverEnrollment",
            (V3Schema::ReceiverEnrollment, "SingleSignerEnvelope"),
        ),
        (
            "VolumeEnrollmentHeadAcknowledged",
            (V3Schema::VolumeEnrollmentHead, "SingleSignerEnvelope"),
        ),
        (
            "ProcessActivation",
            (V3Schema::ProcessActivation, "SingleSignerEnvelope"),
        ),
        (
            "FreshnessHead",
            (V3Schema::FreshnessHead, "SingleSignerEnvelope"),
        ),
        (
            "SafePrefixRecoveryCompleted",
            (V3Schema::SafePrefixRecoveryCompleted, "CanonicalPayload"),
        ),
        (
            "AuthorityReadiness",
            (V3Schema::AuthorityReadiness, "SingleSignerEnvelope"),
        ),
        ("Revocation", (V3Schema::Revocation, "DualSignerEnvelope")),
        (
            "ReceiverSuperseded",
            (V3Schema::ReceiverSupersession, "DualSignerEnvelope"),
        ),
        (
            "NoPriorEnrollment",
            (V3Schema::NoPriorEnrollment, "DualSignerEnvelope"),
        ),
        (
            "StoreReplayHeadReceipt",
            (V3Schema::StoreReplayHeadReceipt, "SingleSignerEnvelope"),
        ),
    ]);
    let mut records = Vec::new();
    let mut previous: Option<&StoreAppendReceipt> = None;
    for frame in frames {
        let prior = frame
            .value
            .get("priorAuthorityReceipt")
            .ok_or_else(|| error("authority record lacks priorAuthorityReceipt"))?;
        match previous {
            Some(receipt) if prior != &receipt_value(receipt) => {
                return Err(error(
                    "authority record prior receipt does not equal physical predecessor",
                ));
            }
            None if !prior.is_null() => {
                return Err(error("first authority record has a non-null prior receipt"));
            }
            _ => {}
        }
        let kind = text(&frame.value, "recordKind")?;
        let (inner_schema, encoding) = expected
            .get(kind)
            .ok_or_else(|| error("authority record kind is not classified"))?;
        if text(&frame.value, "payloadEncoding")? != *encoding
            || text(&frame.value, "payloadSchemaVersion")? != inner_schema.version()
        {
            return Err(error("authority record kind/encoding/schema drift"));
        }
        let encoded = BASE64
            .decode(text(&frame.value, "payloadBytesBase64")?)
            .map_err(|_| error("authority record payload base64 is invalid"))?;
        if encoded.len().to_string() != text(&frame.value, "payloadByteLength")?
            || sha256(&encoded) != text(&frame.value, "payloadSha256")?
        {
            return Err(error(
                "authority record encoded bytes length or digest drift",
            ));
        }
        let inner_bytes = if *encoding == "CanonicalPayload" {
            encoded.clone()
        } else {
            let envelope_schema = if *encoding == "SingleSignerEnvelope" {
                V3Schema::SingleSignerEnvelope
            } else {
                V3Schema::DualSignerEnvelope
            };
            let envelope = parse_v3_artifact_for_parity(&encoded, envelope_schema)?;
            if text(&envelope, "innerPayloadSchemaVersion")? != inner_schema.version() {
                return Err(error("authority envelope inner schema drift"));
            }
            BASE64
                .decode(text(&envelope, "payloadBase64")?)
                .map_err(|_| error("authority envelope payload base64 is invalid"))?
        };
        let inner_digest = sha256(&inner_bytes);
        let inner = parse_v3_artifact_for_parity(&inner_bytes, *inner_schema)?;
        if text(&inner, "schemaVersion")?.starts_with("chaos.test-only.") {
            return Err(error(
                "test-only lifecycle value entered current authority facts",
            ));
        }
        records.push(AuthorityRecordObservation {
            kind: kind.to_owned(),
            encoded: encoded.clone(),
            encoded_digest: sha256(&encoded),
            inner_digest,
            inner,
            receipt: frame.receipt.clone(),
        });
        previous = Some(&frame.receipt);
    }
    Ok(records)
}

fn current_authority_facts(frames: &[ParsedFrame]) -> Result<CurrentAuthorityFacts, WireError> {
    let records = decode_authority_records(frames)?;
    let freshness_index = records
        .iter()
        .rposition(|record| record.kind == "FreshnessHead")
        .ok_or_else(|| error("current authority replay has no FreshnessHead"))?;
    let freshness = &records[freshness_index];
    for later in &records[freshness_index + 1..] {
        match later.kind.as_str() {
            "SafePrefixRecoveryCompleted" => {
                for (field, expected) in [
                    ("campaignId", text(&freshness.inner, "campaignId")?),
                    ("pvcUid", text(&freshness.inner, "pvcUid")?),
                    ("volumeHandle", text(&freshness.inner, "volumeHandle")?),
                    (
                        "volumeGeneration",
                        text(&freshness.inner, "volumeGeneration")?,
                    ),
                    (
                        "volumeEnrollmentHeadDigest",
                        text(&freshness.inner, "volumeEnrollmentHeadDigest")?,
                    ),
                    (
                        "newReceiverEnrollmentDigest",
                        text(&freshness.inner, "receiverEnrollmentDigest")?,
                    ),
                    (
                        "newProcessActivationDigest",
                        text(&freshness.inner, "processActivationDigest")?,
                    ),
                ] {
                    if text(&later.inner, field)? != expected {
                        return Err(error(format!(
                            "post-freshness recovery seal {field} lineage drift"
                        )));
                    }
                }
            }
            "AuthorityReadiness" => {
                for (field, expected) in [
                    ("campaignId", text(&freshness.inner, "campaignId")?),
                    ("pvcUid", text(&freshness.inner, "pvcUid")?),
                    ("volumeHandle", text(&freshness.inner, "volumeHandle")?),
                    (
                        "volumeGeneration",
                        text(&freshness.inner, "volumeGeneration")?,
                    ),
                    (
                        "volumeEnrollmentHeadDigest",
                        text(&freshness.inner, "volumeEnrollmentHeadDigest")?,
                    ),
                    (
                        "receiverEnrollmentDigest",
                        text(&freshness.inner, "receiverEnrollmentDigest")?,
                    ),
                    (
                        "processActivationDigest",
                        text(&freshness.inner, "processActivationDigest")?,
                    ),
                ] {
                    if text(&later.inner, field)? != expected {
                        return Err(error(format!(
                            "post-freshness readiness {field} lineage drift"
                        )));
                    }
                }
                if later.inner.get("currentFreshnessHeadReceipt")
                    != Some(&receipt_value(&freshness.receipt))
                    || text(&later.inner, "currentFreshnessHeadDigest")? != freshness.encoded_digest
                {
                    return Err(error(
                        "post-freshness readiness does not bind selected freshness",
                    ));
                }
            }
            _ => {
                return Err(error(format!(
                    "{} appears after the selected current FreshnessHead",
                    later.kind
                )));
            }
        }
    }
    let find_prior = |kind: &str| {
        records[..freshness_index]
            .iter()
            .rfind(|record| record.kind == kind)
            .ok_or_else(|| error(format!("current freshness lacks prior {kind}")))
    };
    let enrollment = find_prior("ReceiverEnrollment")?;
    let activation = find_prior("ProcessActivation")?;
    let volume = find_prior("VolumeEnrollmentHeadAcknowledged")?;
    let current_start = records[..freshness_index]
        .iter()
        .rfind(|record| {
            matches!(
                record.kind.as_str(),
                "NoPriorEnrollment" | "ReceiverSuperseded"
            )
        })
        .unwrap_or(enrollment);
    let inner = &freshness.inner;
    let volume_binding = text(inner, "volumeEnrollmentHeadDigest")?;
    if text(inner, "receiverEnrollmentDigest")? != enrollment.encoded_digest
        || text(inner, "processActivationDigest")? != activation.encoded_digest
        || (volume_binding != volume.inner_digest && volume_binding != volume.encoded_digest)
        || inner.get("processActivationReceipt") != Some(&receipt_value(&activation.receipt))
    {
        return Err(error(
            "freshness does not exactly bind enrollment, activation, or volume facts",
        ));
    }
    for field in [
        "campaignId",
        "pvcUid",
        "volumeHandle",
        "volumeGeneration",
        "volumeEnrollmentHeadDigest",
    ] {
        if activation.inner.get(field) != inner.get(field) {
            return Err(error(format!("activation/freshness {field} drift")));
        }
    }
    if activation.inner.get("receiverEnrollmentReceipt")
        != Some(&receipt_value(&enrollment.receipt))
        || text(&activation.inner, "receiverEnrollmentDigest")? != enrollment.encoded_digest
        || text(&activation.inner, "volumeEnrollmentHeadDigest")? != volume_binding
    {
        return Err(error(
            "activation does not exactly bind enrollment or volume facts",
        ));
    }
    Ok(CurrentAuthorityFacts {
        campaign_id: text(inner, "campaignId")?.to_owned(),
        pvc_uid: text(inner, "pvcUid")?.to_owned(),
        volume_handle: text(inner, "volumeHandle")?.to_owned(),
        volume_generation: text(inner, "volumeGeneration")?.to_owned(),
        volume_enrollment_head_digest: text(inner, "volumeEnrollmentHeadDigest")?.to_owned(),
        receiver_enrollment_digest: enrollment.encoded_digest.clone(),
        process_activation_digest: activation.encoded_digest.clone(),
        ead_admission: inner
            .get("eadAdmission")
            .cloned()
            .ok_or_else(|| error("freshness lacks eadAdmission"))?,
        current_start_kind: current_start.kind.clone(),
        current_start_payload: current_start.inner.clone(),
        current_start_envelope: current_start.encoded.clone(),
        current_start_receipt: current_start.receipt.clone(),
        prior_revocation_envelope: (current_start.kind == "ReceiverSuperseded")
            .then(|| find_prior("Revocation").map(|record| record.encoded.clone()))
            .transpose()?,
        prior_revocation_receipt: (current_start.kind == "ReceiverSuperseded")
            .then(|| find_prior("Revocation").map(|record| record.receipt.clone()))
            .transpose()?,
        enrollment_envelope: enrollment.encoded.clone(),
        enrollment_receipt: enrollment.receipt.clone(),
        volume_envelope: volume.encoded.clone(),
        volume_receipt: volume.receipt.clone(),
        activation_envelope: activation.encoded.clone(),
        activation_receipt: activation.receipt.clone(),
        freshness_envelope: freshness.encoded.clone(),
        freshness_receipt: freshness.receipt.clone(),
    })
}

fn validate_plan_head(
    input: &ReplayCompilerInput,
    plan: &Value,
    field: &str,
    journal_id: &str,
) -> Result<(), WireError> {
    let head = plan
        .get(field)
        .ok_or_else(|| error(format!("historical plan lacks {field}")))?;
    if text(head, "journalId")? != journal_id {
        return Err(error(format!("historical plan {field} journal role drift")));
    }
    let snapshot = &input.journals[journal_id];
    let sequence = parse_u64(text(head, "sequence")?, field)?;
    let matches = if sequence == 0 {
        let terminal = snapshot.terminal_head();
        head.get("fileIdentity") == terminal.get("fileIdentity")
            && text(head, "endOffset")? == "0"
            && text(head, "headDigest")? == ZERO_SHA256
    } else {
        snapshot
            .frames()
            .iter()
            .any(|frame| head == &head_for_receipt(frame.receipt()))
    };
    if !matches {
        return Err(error(format!(
            "historical plan {field} does not resolve to the descriptor replay prefix"
        )));
    }
    Ok(())
}

fn build_replay_index(input: &ReplayCompilerInput) -> Result<ReplayIndex, WireError> {
    let frames = parse_snapshots(input)?;
    let current_authority = current_authority_facts(&frames[AUTHORITY_JOURNAL_ID])?;
    let mut plans = BTreeMap::new();
    let mut rows = BTreeMap::new();
    let audit = &frames[AUDIT_JOURNAL_ID];
    for (audit_index, frame) in audit.iter().enumerate() {
        if frame.schema != V3Schema::RecoveryPlan {
            continue;
        }
        let plan_id = text(&frame.value, "planId")?.to_owned();
        if plans.insert(plan_id.clone(), frame.clone()).is_some() {
            return Err(error("duplicate historical recovery planId"));
        }
        for (field, journal_id) in [
            ("preRecoveryAuthorityHead", AUTHORITY_JOURNAL_ID),
            ("preRecoveryEpisodesHead", EPISODE_JOURNAL_ID),
            ("preRecoveryCommandsHead", COMMAND_JOURNAL_ID),
            ("preRecoveryAuditHead", AUDIT_JOURNAL_ID),
        ] {
            validate_plan_head(input, &frame.value, field, journal_id)?;
        }
        let expected_prior_head = if audit_index == 0 {
            let terminal = input.journals[AUDIT_JOURNAL_ID].terminal_head();
            json!({
                "schemaVersion": HEAD_SCHEMA,
                "tag": "JournalHeadBinding",
                "journalId": AUDIT_JOURNAL_ID,
                "fileIdentity": terminal["fileIdentity"],
                "sequence": "0",
                "endOffset": "0",
                "headDigest": ZERO_SHA256,
            })
        } else {
            head_for_receipt(&audit[audit_index - 1].receipt)
        };
        if frame.value.get("preRecoveryAuditHead") != Some(&expected_prior_head) {
            return Err(error(
                "historical plan preRecoveryAuditHead is not its physical predecessor",
            ));
        }
        let intents = frame
            .value
            .get("orderedIntents")
            .and_then(Value::as_array)
            .ok_or_else(|| error("historical plan orderedIntents is not an array"))?;
        if !intents.iter().any(|row| {
            row.get("kind").and_then(Value::as_str) == Some("ReconcileAuthorityPrerequisite")
        }) {
            return Err(error(
                "historical recovery plan lacks the mandatory authority prerequisite row",
            ));
        }
        let mut repair_ids = BTreeSet::new();
        for (repair_index, row) in intents.iter().enumerate() {
            let repair_id = text(row, "repairId")?.to_owned();
            if !repair_ids.insert(repair_id.clone()) {
                return Err(error("duplicate repairId within historical plan"));
            }
            rows.insert(
                (plan_id.clone(), repair_id),
                PlanRow {
                    plan_id: plan_id.clone(),
                    plan_receipt: frame.receipt.clone(),
                    plan_value: frame.value.clone(),
                    repair_index,
                    value: row.clone(),
                },
            );
        }
    }
    for row in rows.values().filter(|row| {
        row.value.get("kind").and_then(Value::as_str) == Some("ReconcileIncompleteRecoveryArtifact")
            && row.value["targetIdentity"]
                .get("historicalKind")
                .and_then(Value::as_str)
                == Some("ReconcileIncompleteRecoveryArtifact")
    }) {
        let target = &row.value["targetIdentity"];
        let referenced_key = (
            text(target, "historicalPlanId")?.to_owned(),
            text(target, "historicalRepairId")?.to_owned(),
        );
        let referenced = rows
            .get(&referenced_key)
            .ok_or_else(|| error("recursive recovery target references an unknown row"))?;
        let nested_value = target_locator_value(&referenced.value["targetIdentity"])?;
        let outer_value = target_locator_value(target)?;
        let nested_key = value_receipt_key(nested_value)?;
        let outer_key = value_receipt_key(outer_value)?;
        let resolve = |key: &str| {
            frames[AUDIT_JOURNAL_ID]
                .iter()
                .find(|frame| receipt_key(&frame.receipt) == key)
                .map(|frame| &frame.receipt)
                .ok_or_else(|| error("recursive recovery locator does not resolve to audit replay"))
        };
        if !strict_receipt_position(resolve(&nested_key)?, resolve(&outer_key)?)? {
            return Err(error(
                "recursive historical locator does not strictly decrease",
            ));
        }
    }
    let (sealed_plan_receipts, blocked_seal_plan_ids) =
        sealed_plan_receipts(&frames, &plans, &current_authority)?;
    let unsupported_current_journals = [EPISODE_JOURNAL_ID, COMMAND_JOURNAL_ID]
        .into_iter()
        .filter(|journal| !frames[*journal].is_empty())
        .map(str::to_owned)
        .chain(
            frames[AUDIT_JOURNAL_ID]
                .iter()
                .filter(|frame| {
                    !matches!(
                        frame.schema,
                        V3Schema::RecoveryPlan
                            | V3Schema::RepairIntent
                            | V3Schema::RepairCompletion
                            | V3Schema::RecoveryInventory
                            | V3Schema::HistoricalRecoveryReconciled
                    )
                })
                .map(|_| AUDIT_JOURNAL_ID.to_owned()),
        )
        .collect();
    Ok(ReplayIndex {
        frames,
        rows,
        plans,
        current_authority,
        sealed_plan_receipts,
        blocked_seal_plan_ids,
        unsupported_current_journals,
        heads: input
            .journals
            .iter()
            .map(|(journal_id, snapshot)| (journal_id.clone(), snapshot.terminal_head().clone()))
            .collect(),
    })
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum SealSemanticValidation {
    Proven,
    NotImplemented,
}

fn assert_plan_identity_bindings(
    plan: &Value,
    expected: &Value,
    context: &str,
) -> Result<(), WireError> {
    let expected = object(expected, "plan identity bindings")?;
    for &field in RECOVERY_PLAN_IDENTITY_FIELDS {
        let expected_value = expected.get(field).ok_or_else(|| {
            error(format!(
                "{context} lacks generated plan identity field {field}"
            ))
        })?;
        if plan.get(field) != Some(expected_value) {
            return Err(error(format!("{context} {field} drift")));
        }
    }
    if let Some(field) = expected
        .keys()
        .find(|field| !RECOVERY_PLAN_IDENTITY_FIELDS.contains(&field.as_str()))
    {
        return Err(error(format!(
            "{context} has unexpected plan identity field {field}"
        )));
    }
    Ok(())
}

fn complete_authority_prerequisite_seal_is_proven(
    plan: &ParsedFrame,
    seal: &AuthorityRecordObservation,
    authority_predecessor: &ParsedFrame,
    plan_rows: &[Value],
    prerequisite_vector: &[Value],
    completion_frames: &[&ParsedFrame],
    inventory_frames: &[&ParsedFrame],
) -> Result<bool, WireError> {
    let expected_tags: &[&str] = match (
        seal.inner["oldReceiverEnrollmentDigest"].is_null(),
        seal.inner["oldProcessActivationDigest"].is_null(),
    ) {
        (true, true) => &[
            "SignedVolumeHeadAcknowledgement",
            "NoPriorEnrollmentProof",
            "NewReceiverEnrollment",
            "NewProcessActivation",
            "CurrentFreshnessHead",
            "CurrentAdmissionHead",
            "CurrentVolumeEnrollment",
        ],
        (false, false) => &[
            "SignedVolumeHeadAcknowledgement",
            "ReceiverSuperseded",
            "OldActivationRevocation",
            "OldSidecarDeath",
            "OldBunDeath",
            "ReceiverLockRelease",
            "NewReceiverEnrollment",
            "NewProcessActivation",
            "CurrentFreshnessHead",
            "CurrentAdmissionHead",
            "CurrentVolumeEnrollment",
        ],
        _ => {
            return Err(error(
                "recovery seal old authority digest nullability drift",
            ));
        }
    };
    if plan_rows.len() != expected_tags.len()
        || prerequisite_vector.len() != expected_tags.len()
        || completion_frames.len() != expected_tags.len()
        || plan.value.get("preRecoveryAuthorityHead")
            != Some(&head_for_receipt(&authority_predecessor.receipt))
        || seal.inner.get("finalEpisodesHead") != plan.value.get("preRecoveryEpisodesHead")
        || seal.inner.get("finalCommandsHead") != plan.value.get("preRecoveryCommandsHead")
        || [
            "preRecoveryImmutableBundlesInventory",
            "preRecoveryIngressBodiesInventory",
            "preRecoveryHandlerClosuresInventory",
            "preRecoveryEpisodeBoundariesInventory",
        ]
        .into_iter()
        .any(|field| {
            plan.value
                .get(field)
                .and_then(|value| value.get("itemCount"))
                .and_then(Value::as_str)
                != Some("0")
        })
    {
        return Ok(false);
    }

    let exact_disposition = json!({
        "schemaVersion": NESTED_SCHEMA,
        "tag": "AuthorityPrerequisiteVerifiedExistingExact",
        "kind": "ReconcileAuthorityPrerequisite",
    });
    for (((row, entry), completion), expected_tag) in plan_rows
        .iter()
        .zip(prerequisite_vector)
        .zip(completion_frames)
        .zip(expected_tags)
    {
        let target = row
            .get("targetIdentity")
            .ok_or_else(|| error("sealed authority prerequisite row lacks targetIdentity"))?;
        let prerequisite = target
            .get("prerequisite")
            .ok_or_else(|| error("sealed authority prerequisite target lacks prerequisite"))?;
        let result = completion
            .value
            .get("result")
            .ok_or_else(|| error("sealed authority prerequisite completion lacks result"))?;
        if row.get("kind").and_then(Value::as_str) != Some("ReconcileAuthorityPrerequisite")
            || text(prerequisite, "tag")? != *expected_tag
            || entry.get("prerequisite") != Some(prerequisite)
            || entry.get("authorityReceipt") != target.get("authorityPriorReceipt")
            || !entry.get("evidenceReceipt").is_some_and(Value::is_null)
            || entry.get("disposition").and_then(Value::as_str) != Some("VerifiedExistingExact")
            || target
                .get("appendExpectation")
                .is_none_or(|value| !value.is_null())
            || row.get("intendedLegalDisposition") != Some(&exact_disposition)
            || [
                "expectedPriorReceipt",
                "plannedDependency",
                "expectedHead",
                "observedTargetBytesSha256",
            ]
            .into_iter()
            .any(|field| row.get(field).is_none_or(|value| !value.is_null()))
            || text(result, "tag")? != "NoOp"
            || result.get("intendedDisposition") != Some(&exact_disposition)
            || ["priorTargetReceipt", "priorTargetDigest", "priorTargetHead"]
                .into_iter()
                .any(|field| result.get(field).is_none_or(|value| !value.is_null()))
            || text(result, "proofReason")? != "AlreadyAtExactDisposition"
        {
            return Ok(false);
        }
    }

    let final_completion = completion_frames
        .last()
        .ok_or_else(|| error("sealed authority prerequisite completion vector is empty"))?;
    let empty_items = Value::Array(Vec::new());
    let empty_items_digest = domain_digest_u32(
        "cortexkit-chaos-aimock-recovery-inventory-items/v1",
        &empty_items,
    );
    for (index, inventory) in inventory_frames.iter().enumerate() {
        let audit_receipt = if index == 0 {
            &final_completion.receipt
        } else {
            &inventory_frames[index - 1].receipt
        };
        let source_heads = json!({
            "schemaVersion": NESTED_SCHEMA,
            "tag": "SourceJournalPrefixHeads",
            "authority": receipt_value(&authority_predecessor.receipt),
            "episodes": null,
            "commands": null,
            "audit": receipt_value(audit_receipt),
        });
        if inventory.value.get("items") != Some(&empty_items)
            || inventory.value.get("itemCount").and_then(Value::as_str) != Some("0")
            || inventory
                .value
                .get("totalByteLength")
                .and_then(Value::as_str)
                != Some("0")
            || inventory
                .value
                .get("itemVectorDigest")
                .and_then(Value::as_str)
                != Some(empty_items_digest.as_str())
            || inventory.value.get("sourceJournalPrefixHeads") != Some(&source_heads)
        {
            return Ok(false);
        }
    }
    Ok(true)
}

fn sealed_plan_receipts(
    frames: &BTreeMap<String, Vec<ParsedFrame>>,
    plans: &BTreeMap<String, ParsedFrame>,
    current_authority: &CurrentAuthorityFacts,
) -> Result<(BTreeSet<String>, BTreeSet<String>), WireError> {
    let records = decode_authority_records(&frames[AUTHORITY_JOURNAL_ID])?;
    let mut seen = BTreeSet::new();
    let mut sealed_plan_receipts = BTreeSet::new();
    let mut blocked_plan_ids = BTreeSet::new();
    for record in records {
        if record.kind != "SafePrefixRecoveryCompleted" {
            continue;
        }
        let plan_receipt_value = record
            .inner
            .get("recoveryPlanReceipt")
            .ok_or_else(|| error("recovery seal lacks recoveryPlanReceipt"))?;
        let key = value_receipt_key(plan_receipt_value)?;
        let (plan_id, plan) = plans
            .iter()
            .find(|(_, plan)| receipt_key(&plan.receipt) == key)
            .ok_or_else(|| error("recovery seal references an unknown plan receipt"))?;
        if !seen.insert(key.clone()) {
            return Err(error("duplicate recovery seal for one plan receipt"));
        }
        let authority_sequence = parse_u64(record.receipt.sequence(), "seal authority sequence")?;
        if authority_sequence <= 1 {
            return Err(error("recovery seal has no authority predecessor"));
        }
        let authority_predecessor = frames[AUTHORITY_JOURNAL_ID]
            .iter()
            .find(|frame| frame.receipt.sequence() == (authority_sequence - 1).to_string())
            .ok_or_else(|| error("recovery seal authority predecessor is absent"))?;
        if record.inner.get("priorAuthorityReceipt")
            != Some(&receipt_value(&authority_predecessor.receipt))
        {
            return Err(error("recovery seal priorAuthorityReceipt drift"));
        }
        for &field in RECOVERY_PLAN_IDENTITY_FIELDS {
            if record.inner.get(field) != plan.value.get(field) {
                return Err(error(format!("recovery seal {field} plan lineage drift")));
            }
        }
        let inventory_fields = [
            ("immutableBundlesInventoryReceipt", "ImmutableBundles"),
            ("ingressBodiesInventoryReceipt", "IngressBodies"),
            ("handlerClosuresInventoryReceipt", "HandlerClosures"),
            ("episodeBoundariesInventoryReceipt", "EpisodeBoundaries"),
        ];
        let mut inventory_frames = Vec::new();
        for (field, category) in inventory_fields {
            let embedded = record
                .inner
                .get(field)
                .ok_or_else(|| error(format!("recovery seal lacks {field}")))?;
            let embedded_key = value_receipt_key(embedded)?;
            let inventory = frames[AUDIT_JOURNAL_ID]
                .iter()
                .find(|frame| {
                    receipt_key(&frame.receipt) == embedded_key
                        && frame.schema == V3Schema::RecoveryInventory
                })
                .ok_or_else(|| error(format!("recovery seal {field} does not resolve")))?;
            if text(&inventory.value, "planId")? != plan_id
                || inventory.value.get("recoveryPlanReceipt") != Some(plan_receipt_value)
                || text(&inventory.value, "category")? != category
            {
                return Err(error(format!("recovery seal {field} payload join drift")));
            }
            inventory_frames.push(inventory);
        }
        for pair in inventory_frames.windows(2) {
            assert_immediate_audit_predecessor(
                &pair[0].receipt,
                &pair[1].receipt,
                "sealed inventory vector",
            )?;
        }
        let final_inventory = inventory_frames
            .last()
            .ok_or_else(|| error("recovery seal inventory vector is empty"))?;
        if record.inner.get("finalAuditReceipt") != Some(&receipt_value(&final_inventory.receipt))
            || frames[AUDIT_JOURNAL_ID]
                .last()
                .map(|frame| receipt_key(&frame.receipt))
                != Some(receipt_key(&final_inventory.receipt))
        {
            return Err(error(
                "recovery seal finalAuditReceipt is not the terminal fourth inventory",
            ));
        }
        for (field, journal_id) in [
            ("finalEpisodesHead", EPISODE_JOURNAL_ID),
            ("finalCommandsHead", COMMAND_JOURNAL_ID),
        ] {
            let head = record
                .inner
                .get(field)
                .ok_or_else(|| error(format!("recovery seal lacks {field}")))?;
            let sequence = parse_u64(text(head, "sequence")?, field)?;
            let resolves = if sequence == 0 {
                frames[journal_id].is_empty()
                    && text(head, "journalId")? == journal_id
                    && text(head, "endOffset")? == "0"
                    && text(head, "headDigest")? == ZERO_SHA256
            } else {
                frames[journal_id]
                    .last()
                    .is_some_and(|frame| head == &head_for_receipt(&frame.receipt))
            };
            if !resolves {
                return Err(error(format!(
                    "recovery seal {field} is not the exact terminal head"
                )));
            }
        }
        let plan_rows = plan.value["orderedIntents"]
            .as_array()
            .ok_or_else(|| error("sealed plan orderedIntents is not an array"))?;
        let mut completion_vector = Vec::new();
        let mut completion_frames = Vec::new();
        for row in plan_rows {
            let repair_id = text(row, "repairId")?;
            let intent = frames[AUDIT_JOURNAL_ID]
                .iter()
                .find(|frame| {
                    frame.schema == V3Schema::RepairIntent
                        && frame.value.get("planId") == Some(&Value::String(plan_id.clone()))
                        && frame.value.get("repairId") == Some(&Value::String(repair_id.to_owned()))
                })
                .ok_or_else(|| error("recovery seal plan row lacks intent"))?;
            let completion = frames[AUDIT_JOURNAL_ID]
                .iter()
                .find(|frame| {
                    frame.schema == V3Schema::RepairCompletion
                        && frame.value.get("planId") == Some(&Value::String(plan_id.clone()))
                        && frame.value.get("repairId") == Some(&Value::String(repair_id.to_owned()))
                })
                .ok_or_else(|| error("recovery seal plan row lacks completion"))?;
            if intent.value.get("recoveryPlanReceipt") != Some(plan_receipt_value)
                || completion.value.get("recoveryPlanReceipt") != Some(plan_receipt_value)
                || completion.value.get("repairIntentReceipt")
                    != Some(&receipt_value(&intent.receipt))
            {
                return Err(error("sealed intent/completion receipt lineage drift"));
            }
            let result = completion
                .value
                .get("result")
                .ok_or_else(|| error("sealed completion lacks result"))?;
            let resulting_disposition = result
                .get("resultingDisposition")
                .or_else(|| result.get("intendedDisposition"))
                .cloned()
                .ok_or_else(|| error("sealed completion lacks resulting disposition"))?;
            if Some(&resulting_disposition) != row.get("intendedLegalDisposition") {
                return Err(error(
                    "sealed completion disposition differs from its plan row",
                ));
            }
            completion_vector.push(json!({
                "schemaVersion": NESTED_SCHEMA,
                "tag": "OrderedRepairCompletionEntry",
                "repairId": repair_id,
                "repairIntentReceipt": receipt_value(&intent.receipt),
                "repairCompletionReceipt": receipt_value(&completion.receipt),
                "resultingDisposition": resulting_disposition,
            }));
            completion_frames.push(completion);
        }
        if text(&record.inner, "orderedRepairCompletionCount")?
            != completion_vector.len().to_string()
            || text(&record.inner, "orderedRepairCompletionVectorDigest")?
                != domain_digest_u32(
                    "cortexkit-chaos-aimock-repair-completion-vector/v1",
                    &Value::Array(completion_vector),
                )
        {
            return Err(error(
                "recovery seal completion count or vector digest drift",
            ));
        }

        let summaries_are_empty = [
            "terminalSummary",
            "handlerSummary",
            "episodeBoundarySummary",
        ]
        .into_iter()
        .all(|field| record.inner[field].as_array().is_some_and(Vec::is_empty));
        let prerequisite_vector = record.inner["authorityPrerequisiteVector"]
            .as_array()
            .ok_or_else(|| error("recovery seal authorityPrerequisiteVector is not an array"))?;
        let prerequisites_are_current_admission_only = prerequisite_vector.iter().all(|entry| {
            entry
                .pointer("/prerequisite/prerequisiteKind")
                .and_then(Value::as_str)
                == Some("CurrentAdmissionHead")
        });
        let complete_authority_prerequisites = complete_authority_prerequisite_seal_is_proven(
            plan,
            &record,
            authority_predecessor,
            plan_rows,
            prerequisite_vector,
            &completion_frames,
            &inventory_frames,
        )?;
        let current_admission_only = frames[EPISODE_JOURNAL_ID].is_empty()
            && frames[COMMAND_JOURNAL_ID].is_empty()
            && summaries_are_empty
            && plan_rows.len() == 1
            && plan_rows[0].get("kind").and_then(Value::as_str)
                == Some("ReconcileAuthorityPrerequisite")
            && prerequisites_are_current_admission_only;
        let semantics = if complete_authority_prerequisites || current_admission_only {
            SealSemanticValidation::Proven
        } else {
            SealSemanticValidation::NotImplemented
        };
        if semantics == SealSemanticValidation::NotImplemented {
            blocked_plan_ids.insert(plan_id.clone());
            continue;
        }
        if complete_authority_prerequisites {
            sealed_plan_receipts.insert(key);
            continue;
        }

        let candidate = current_admission_candidate(
            current_authority,
            &current_authority.volume_enrollment_head_digest,
        );
        let row = &plan_rows[0];
        if row.get("targetIdentity") != Some(&candidate.target_identity)
            || row.get("intendedLegalDisposition") != Some(&candidate.intended_disposition)
            || ![
                "expectedPriorReceipt",
                "plannedDependency",
                "expectedHead",
                "observedTargetBytesSha256",
            ]
            .into_iter()
            .all(|field| row.get(field).is_some_and(Value::is_null))
        {
            return Err(error(
                "current-authority-only sealed plan row is not the exact current candidate",
            ));
        }
        assert_plan_identity_bindings(
            &plan.value,
            &candidate.plan_bindings,
            "current-authority-only sealed plan",
        )?;
        if plan.value.get("preRecoveryAuthorityHead")
            != Some(&head_for_receipt(&current_authority.freshness_receipt))
            || record.inner.get("finalEpisodesHead") != plan.value.get("preRecoveryEpisodesHead")
            || record.inner.get("finalCommandsHead") != plan.value.get("preRecoveryCommandsHead")
            || !record.inner["oldReceiverEnrollmentDigest"].is_null()
            || !record.inner["oldProcessActivationDigest"].is_null()
        {
            return Err(error(
                "current-authority-only seal lifecycle or final-head lineage drift",
            ));
        }
        let completion = completion_frames[0];
        let completion_result = &completion.value["result"];
        if text(completion_result, "tag")? != "NoOp"
            || completion_result.get("intendedDisposition") != row.get("intendedLegalDisposition")
            || !["priorTargetReceipt", "priorTargetDigest", "priorTargetHead"]
                .into_iter()
                .all(|field| completion_result.get(field).is_some_and(Value::is_null))
            || text(completion_result, "proofReason")? != "AlreadyAtExactDisposition"
        {
            return Err(error(
                "current-authority-only seal completion is not the exact no-op proof",
            ));
        }
        assert_immediate_audit_predecessor(
            &completion.receipt,
            &inventory_frames[0].receipt,
            "sealed inventory start",
        )?;
        let source_heads = json!({
            "schemaVersion": NESTED_SCHEMA,
            "tag": "SourceJournalPrefixHeads",
            "authority": receipt_value(&current_authority.freshness_receipt),
            "episodes": null,
            "commands": null,
            "audit": receipt_value(&completion.receipt),
        });
        let empty_items = Value::Array(Vec::new());
        let empty_items_digest = domain_digest_u32(
            "cortexkit-chaos-aimock-recovery-inventory-items/v1",
            &empty_items,
        );
        for inventory in &inventory_frames {
            if inventory.value.get("items") != Some(&empty_items)
                || text(&inventory.value, "itemCount")? != "0"
                || text(&inventory.value, "totalByteLength")? != "0"
                || text(&inventory.value, "itemVectorDigest")? != empty_items_digest
                || inventory.value.get("sourceJournalPrefixHeads") != Some(&source_heads)
            {
                return Err(error(
                    "current-authority-only seal inventory is not the exact empty source cut",
                ));
            }
        }
        let prerequisite = candidate
            .target_identity
            .get("prerequisite")
            .ok_or_else(|| error("current authority candidate lacks prerequisite"))?;
        let expected_prerequisite_vector = Value::Array(vec![json!({
            "schemaVersion": NESTED_SCHEMA,
            "tag": "AuthorityPrerequisiteVectorEntry",
            "prerequisite": prerequisite,
            "authorityReceipt": receipt_value(&current_authority.freshness_receipt),
            "evidenceReceipt": null,
            "disposition": "VerifiedExistingExact",
        })]);
        if record.inner.get("authorityPrerequisiteVector") != Some(&expected_prerequisite_vector)
            || !summaries_are_empty
            || text(&record.inner, "pendingRepairCount")? != "0"
            || record.inner.get("noPendingRepairs") != Some(&Value::Bool(true))
        {
            return Err(error(
                "current-authority-only seal vectors or pending fields are not exact",
            ));
        }
        sealed_plan_receipts.insert(key);
    }
    Ok((sealed_plan_receipts, blocked_plan_ids))
}

fn artifact_maps(
    index: &ReplayIndex,
) -> Result<(ArtifactMap, ArtifactMap, InventoryArtifactMap), WireError> {
    let mut intents = BTreeMap::new();
    let mut completions = BTreeMap::new();
    let mut inventories: InventoryArtifactMap = BTreeMap::new();
    for frame in &index.frames[AUDIT_JOURNAL_ID] {
        match frame.schema {
            V3Schema::RepairIntent => {
                let key = (
                    text(&frame.value, "planId")?.to_owned(),
                    text(&frame.value, "repairId")?.to_owned(),
                );
                if intents.insert(key, frame.clone()).is_some() {
                    return Err(error("duplicate historical repair intent"));
                }
            }
            V3Schema::RepairCompletion => {
                let key = (
                    text(&frame.value, "planId")?.to_owned(),
                    text(&frame.value, "repairId")?.to_owned(),
                );
                if completions.insert(key, frame.clone()).is_some() {
                    return Err(error("duplicate historical repair completion"));
                }
            }
            V3Schema::RecoveryInventory => {
                let plan_id = text(&frame.value, "planId")?.to_owned();
                let category = text(&frame.value, "category")?.to_owned();
                if inventories
                    .entry(plan_id)
                    .or_default()
                    .insert(category, frame.clone())
                    .is_some()
                {
                    return Err(error("duplicate recovery inventory category"));
                }
            }
            _ => {}
        }
    }
    for key in intents.keys().chain(completions.keys()) {
        if !index.rows.contains_key(key) {
            return Err(error(
                "repair artifact references an unknown plan/repair row",
            ));
        }
    }
    for plan_id in inventories.keys() {
        if !index.plans.contains_key(plan_id) {
            return Err(error("recovery inventory references an unknown plan"));
        }
    }
    Ok((intents, completions, inventories))
}

fn assert_immediate_audit_predecessor(
    predecessor: &StoreAppendReceipt,
    successor: &StoreAppendReceipt,
    label: &str,
) -> Result<(), WireError> {
    let expected_sequence = parse_u64(predecessor.sequence(), label)?
        .checked_add(1)
        .ok_or_else(|| error(format!("{label} sequence overflow")))?;
    if successor.journal_id() != AUDIT_JOURNAL_ID
        || successor.sequence() != expected_sequence.to_string()
        || successor.previous_head_digest() != predecessor.head_digest()
    {
        return Err(error(format!(
            "{label} is not the immediate physical audit successor"
        )));
    }
    Ok(())
}

fn validate_physical_recovery_chains(
    index: &ReplayIndex,
    intents: &ArtifactMap,
    completions: &ArtifactMap,
    inventories: &InventoryArtifactMap,
) -> Result<ArtifactMap, WireError> {
    const CATEGORIES: [&str; 4] = [
        "ImmutableBundles",
        "IngressBodies",
        "HandlerClosures",
        "EpisodeBoundaries",
    ];
    let mut effects = BTreeMap::new();
    for (plan_id, plan) in &index.plans {
        let mut rows = index
            .rows
            .iter()
            .filter(|((candidate, _), _)| candidate == plan_id)
            .map(|(key, row)| (key.clone(), row))
            .collect::<Vec<_>>();
        rows.sort_by_key(|(_, row)| row.repair_index);
        let mut predecessor = plan.receipt.clone();
        let mut every_row_completed = true;
        let mut prior_incomplete = false;
        for (key, row) in rows {
            let intent = intents.get(&key);
            if prior_incomplete && (intent.is_some() || completions.contains_key(&key)) {
                return Err(error(
                    "later recovery row starts while its predecessor is incomplete",
                ));
            }
            let Some(intent) = intent else {
                if completions.contains_key(&key) {
                    return Err(error("repair completion exists without intent"));
                }
                every_row_completed = false;
                prior_incomplete = true;
                continue;
            };
            assert_immediate_audit_predecessor(&predecessor, &intent.receipt, "repair intent")?;
            let effect = expected_effect(row, intent, index)?;
            if let Some(effect) = effect.as_ref() {
                effects.insert(key.clone(), effect.clone());
            }
            let completion = completions.get(&key);
            let Some(completion) = completion else {
                every_row_completed = false;
                prior_incomplete = true;
                continue;
            };
            let audit_predecessor = effect
                .as_ref()
                .filter(|frame| frame.receipt.journal_id() == AUDIT_JOURNAL_ID)
                .map_or(&intent.receipt, |frame| &frame.receipt);
            assert_immediate_audit_predecessor(
                audit_predecessor,
                &completion.receipt,
                "repair completion",
            )?;
            predecessor = completion.receipt.clone();
        }
        if let Some(by_category) = inventories.get(plan_id) {
            if !every_row_completed {
                return Err(error(
                    "recovery inventory exists before every repair completion",
                ));
            }
            let mut ordered = by_category
                .values()
                .map(|frame| {
                    Ok((
                        parse_u64(frame.receipt.sequence(), "inventory sequence")?,
                        frame,
                    ))
                })
                .collect::<Result<Vec<_>, WireError>>()?;
            ordered.sort_by_key(|(sequence, _)| *sequence);
            let ordered = ordered
                .into_iter()
                .map(|(_, frame)| frame)
                .collect::<Vec<_>>();
            if ordered.len() > CATEGORIES.len() {
                return Err(error("too many recovery inventories"));
            }
            for (index, inventory) in ordered.iter().enumerate() {
                if text(&inventory.value, "category")? != CATEGORIES[index] {
                    return Err(error("recovery inventory category order drift"));
                }
                assert_immediate_audit_predecessor(
                    &predecessor,
                    &inventory.receipt,
                    "recovery inventory",
                )?;
                predecessor = inventory.receipt.clone();
            }
        }
    }
    Ok(effects)
}

fn validate_intent(row: &PlanRow, intent: &ParsedFrame) -> Result<(), WireError> {
    if intent.value.get("recoveryPlanReceipt") != Some(&receipt_value(&row.plan_receipt)) {
        return Err(error("repair intent recoveryPlanReceipt drift"));
    }
    for field in [
        "repairId",
        "kind",
        "targetIdentity",
        "expectedPriorReceipt",
        "plannedDependency",
        "expectedHead",
        "observedTargetBytesSha256",
        "intendedLegalDisposition",
    ] {
        if intent.value.get(field) != row.value.get(field) {
            return Err(error(format!(
                "repair intent {field} differs from indexed plan row"
            )));
        }
    }
    if parse_u64(intent.receipt.sequence(), "intent sequence")?
        <= parse_u64(row.plan_receipt.sequence(), "plan sequence")?
    {
        return Err(error("repair intent does not physically follow its plan"));
    }
    Ok(())
}

fn find_tagged<'a>(value: &'a Value, tag: &str, found: &mut Vec<&'a Value>) {
    match value {
        Value::Array(items) => {
            for item in items {
                find_tagged(item, tag, found);
            }
        }
        Value::Object(object) => {
            if object.get("tag").and_then(Value::as_str) == Some(tag) {
                found.push(value);
            }
            for child in object.values() {
                find_tagged(child, tag, found);
            }
        }
        _ => {}
    }
}

fn canonical_bytes(value: &Value) -> Result<Vec<u8>, WireError> {
    let bytes = BASE64
        .decode(text(value, "bytesBase64")?)
        .map_err(|_| error("CanonicalBytes base64 is invalid"))?;
    if bytes.len().to_string() != text(value, "byteLength")?
        || sha256(&bytes) != text(value, "sha256")?
    {
        return Err(error("CanonicalBytes length or digest drift"));
    }
    Ok(bytes)
}

fn expected_effect(
    row: &PlanRow,
    intent: &ParsedFrame,
    index: &ReplayIndex,
) -> Result<Option<ParsedFrame>, WireError> {
    let operation = intent
        .value
        .get("operationParameters")
        .ok_or_else(|| error("repair intent lacks operationParameters"))?;
    let mut recipes = Vec::new();
    find_tagged(operation, "EffectAuditAppendRecipe", &mut recipes);
    recipes.sort_by_key(|value| canonical(value));
    recipes.dedup_by(|left, right| *left == *right);
    if recipes.len() > 1 {
        return Err(error(
            "repair intent has ambiguous same-audit effect recipes",
        ));
    }
    if let Some(recipe) = recipes.first() {
        let predecessor = recipe
            .get("predecessorSource")
            .ok_or_else(|| error("effect recipe lacks predecessorSource"))?;
        for field in ["planId", "repairId", "kind"] {
            let expected = if field == "planId" {
                Value::String(row.plan_id.clone())
            } else {
                row.value[field].clone()
            };
            if predecessor.get(field) != Some(&expected) {
                return Err(error(
                    "effect recipe predecessor is not the current historical row",
                ));
            }
        }
        let payload = canonical_bytes(
            recipe
                .get("payloadBytes")
                .ok_or_else(|| error("effect recipe lacks payloadBytes"))?,
        )?;
        let payload_schema = text(recipe, "payloadSchemaVersion")?;
        let intent_sequence = parse_u64(intent.receipt.sequence(), "intent sequence")?;
        let expected_sequence = intent_sequence
            .checked_add(1)
            .ok_or_else(|| error("effect sequence overflow"))?;
        let suffix = index.frames[AUDIT_JOURNAL_ID]
            .iter()
            .filter(|frame| {
                parse_u64(frame.receipt.sequence(), "audit suffix sequence")
                    .is_ok_and(|sequence| sequence > intent_sequence)
            })
            .collect::<Vec<_>>();
        let immediate = suffix
            .iter()
            .find(|frame| frame.receipt.sequence() == expected_sequence.to_string());
        if let Some(frame) = immediate {
            if frame.payload == payload
                && frame.receipt.previous_head_digest() == intent.receipt.head_digest()
                && frame.schema.version() == payload_schema
            {
                return Ok(Some((*frame).clone()));
            }
            if frame.schema.version() == payload_schema {
                return Err(error(
                    "same-audit effect schema occupies its coordinate with different bytes",
                ));
            }
        }
        if suffix.iter().any(|frame| frame.payload == payload) {
            return Err(error(
                "exact same-audit effect appears after its required coordinate",
            ));
        }
        if suffix.iter().any(|frame| {
            frame.schema == V3Schema::HistoricalRecoveryReconciled
                && frame.value.get("planId") == Some(&Value::String(row.plan_id.clone()))
                && frame.value.get("repairId") == row.value.get("repairId")
        }) {
            return Err(error(
                "same-audit effect owner matches but recipe bytes differ",
            ));
        }
        return Ok(None);
    }
    let mut expectations = Vec::new();
    find_tagged(operation, "JournalAppendExpectation", &mut expectations);
    find_tagged(
        operation,
        "ResolvedJournalAppendExpectation",
        &mut expectations,
    );
    expectations.sort_by_key(|value| canonical(value));
    expectations.dedup_by(|left, right| *left == *right);
    if expectations.len() > 1 {
        return Err(error(
            "repair intent has ambiguous journal append expectations",
        ));
    }
    let Some(expectation) = expectations.first() else {
        return Ok(None);
    };
    let payload = canonical_bytes(
        expectation
            .get("payloadBytes")
            .ok_or_else(|| error("append expectation lacks payloadBytes"))?,
    )?;
    let journal_id = text(expectation, "journalId")?;
    let payload_schema = text(expectation, "payloadSchemaVersion")?;
    let prior = expectation
        .get("priorReceipt")
        .ok_or_else(|| error("append expectation lacks priorReceipt"))?;
    let expected_previous = if prior.is_null() {
        ZERO_SHA256
    } else {
        text(prior, "headDigest")?
    };
    let expected_sequence = if prior.is_null() {
        1
    } else {
        parse_u64(text(prior, "sequence")?, "append prior sequence")?
            .checked_add(1)
            .ok_or_else(|| error("append sequence overflow"))?
    };
    let coordinate = index.frames[journal_id]
        .iter()
        .find(|frame| frame.receipt.sequence() == expected_sequence.to_string());
    match coordinate {
        Some(frame)
            if frame.payload == payload
                && frame.schema.version() == payload_schema
                && frame.receipt.previous_head_digest() == expected_previous =>
        {
            Ok(Some(frame.clone()))
        }
        Some(_) => Err(error(
            "historical journal effect coordinate is occupied by conflicting bytes",
        )),
        None => {
            let selected_prior_head = expectation
                .get("priorHead")
                .ok_or_else(|| error("append expectation lacks selected priorHead"))?;
            if index.heads[journal_id] != *selected_prior_head {
                return Err(error(
                    "destination head advanced beyond absent historical effect coordinate",
                ));
            }
            let terminal_sequence = index.frames[journal_id].last().map_or(Ok(0), |frame| {
                parse_u64(frame.receipt.sequence(), "destination terminal sequence")
            })?;
            if terminal_sequence >= expected_sequence {
                return Err(error(
                    "historical journal effect coordinate is missing from an advanced head",
                ));
            }
            Ok(None)
        }
    }
}

fn historical_effect_value(effect: &ParsedFrame, intended_disposition: &Value) -> Value {
    json!({
        "schemaVersion": NESTED_SCHEMA,
        "tag": "HistoricalJournalEffectReceipt",
        "resultingReceipt": receipt_value(&effect.receipt),
        "resultingDispositionSha256": domain_digest_u64(
            HISTORICAL_DISPOSITION_DOMAIN,
            intended_disposition,
        ),
    })
}

fn suffix_receipts(frames: &[ParsedFrame], after_sequence: u64) -> Result<Vec<Value>, WireError> {
    frames
        .iter()
        .filter_map(|frame| {
            let sequence = parse_u64(frame.receipt.sequence(), "suffix receipt sequence");
            match sequence {
                Ok(sequence) if sequence > after_sequence => {
                    Some(Ok(receipt_value(&frame.receipt)))
                }
                Ok(_) => None,
                Err(failure) => Some(Err(failure)),
            }
        })
        .collect()
}

fn pre_recovery_head_vector(index: &ReplayIndex) -> Value {
    json!({
        "schemaVersion": NESTED_SCHEMA,
        "tag": "HistoricalPreRecoveryHeadVector",
        "authorityHead": index.heads[AUTHORITY_JOURNAL_ID],
        "episodesHead": index.heads[EPISODE_JOURNAL_ID],
        "commandsHead": index.heads[COMMAND_JOURNAL_ID],
        "auditHead": index.heads[AUDIT_JOURNAL_ID],
    })
}

fn single_tagged_value(value: &Value, tag: &str) -> Result<Option<Value>, WireError> {
    let mut found = Vec::new();
    find_tagged(value, tag, &mut found);
    found.sort_by_key(|item| canonical(item));
    found.dedup_by(|left, right| *left == *right);
    match found.as_slice() {
        [] => Ok(None),
        [single] => Ok(Some((*single).clone())),
        _ => Err(error(format!(
            "ambiguous {tag} values in historical operation"
        ))),
    }
}

fn intent_effect_absence_evidence(
    row: &PlanRow,
    intent: &ParsedFrame,
    index: &ReplayIndex,
) -> Result<Option<Value>, WireError> {
    let operation = &intent.value["operationParameters"];
    let effect_class = text(operation, "effectClass")?;
    if effect_class == "FilesystemMutation" {
        return Ok(None);
    }
    let effect_absence =
        if let Some(recipe) = single_tagged_value(operation, "EffectAuditAppendRecipe")? {
            let materialized = json!({
                "schemaVersion": NESTED_SCHEMA,
                "tag": "JournalAppendExpectation",
                "journalId": AUDIT_JOURNAL_ID,
                "payloadSchemaVersion": recipe["payloadSchemaVersion"],
                "payloadBytes": recipe["payloadBytes"],
                "priorReceipt": receipt_value(&intent.receipt),
                "genesisJournal": false,
                "priorHead": head_for_receipt(&intent.receipt),
            });
            json!({
                "schemaVersion": NESTED_SCHEMA,
                "tag": "SameAuditJournalAppendEffectAbsenceEvidence",
                "effectClass": "JournalAppend",
                "historicalIntentReceipt": receipt_value(&intent.receipt),
                "effectAuditAppendRecipe": recipe,
                "materializedAppendExpectation": materialized,
                "preRecoveryAuditHead": index.heads[AUDIT_JOURNAL_ID],
                "auditSuffixReceipts": suffix_receipts(
                    &index.frames[AUDIT_JOURNAL_ID],
                    parse_u64(intent.receipt.sequence(), "intent sequence")?,
                )?,
                "matchingEffectReceipt": null,
            })
        } else if effect_class == "VerifyOnly" {
            json!({
                "schemaVersion": NESTED_SCHEMA,
                "tag": "VerifyOnlyEffectAbsenceEvidence",
                "effectClass": "VerifyOnly",
                "operationParametersSha256": sha256(&canonical(operation)),
            })
        } else {
            let expectation = single_tagged_value(operation, "ResolvedJournalAppendExpectation")?
                .or(single_tagged_value(operation, "JournalAppendExpectation")?)
                .ok_or_else(|| error("journal intent lacks one exact append expectation"))?;
            let journal_id = text(&expectation, "journalId")?;
            if effect_class == "JournalAppendCopyOnly" {
                let source = if let Some(resolved) = operation
                    .get("resolvedDependency")
                    .filter(|value| !value.is_null())
                {
                    json!({
                        "schemaVersion": NESTED_SCHEMA,
                        "tag": "DependentCopyOnlyAbsenceSource",
                        "resolvedDependency": resolved,
                        "resolvedAppendExpectation": expectation,
                    })
                } else {
                    json!({
                        "schemaVersion": NESTED_SCHEMA,
                        "tag": "ObservedCopyOnlyAbsenceSource",
                        "historicalAppendExpectation": expectation,
                    })
                };
                let payload_bytes = expectation.get("payloadBytes").cloned().ok_or_else(|| {
                    error("copy-only expectation lacks materialized payload bytes")
                })?;
                json!({
                    "schemaVersion": NESTED_SCHEMA,
                    "tag": "JournalAppendCopyOnlyEffectAbsenceEvidence",
                    "effectClass": "JournalAppendCopyOnly",
                    "historicalIntentReceipt": receipt_value(&intent.receipt),
                    "source": source,
                    "materializedPayloadBytes": payload_bytes,
                    "materializedPayloadSha256": expectation["payloadBytes"]["sha256"],
                    "destinationHead": index.heads[journal_id],
                    "matchingEffectReceipt": null,
                })
            } else {
                let prior_sequence = expectation
                    .get("priorReceipt")
                    .filter(|value| !value.is_null())
                    .map_or(Ok(0), |receipt| {
                        parse_u64(text(receipt, "sequence")?, "expectation prior sequence")
                    })?;
                json!({
                    "schemaVersion": NESTED_SCHEMA,
                    "tag": "JournalAppendEffectAbsenceEvidence",
                    "effectClass": "JournalAppend",
                    "appendExpectation": expectation,
                    "destinationHead": index.heads[journal_id],
                    "destinationSuffixReceipts": suffix_receipts(
                        &index.frames[journal_id],
                        prior_sequence,
                    )?,
                    "matchingEffectReceipt": null,
                })
            }
        };
    Ok(Some(json!({
        "schemaVersion": NESTED_SCHEMA,
        "tag": "IntentWithoutEffectReplayAbsenceEvidence",
        "historicalPlanId": row.plan_id,
        "historicalRepairId": row.value["repairId"],
        "historicalArtifactReceipt": receipt_value(&intent.receipt),
        "historicalIntentReceipt": receipt_value(&intent.receipt),
        "preRecoveryHeads": pre_recovery_head_vector(index),
        "auditSuffixReceipts": suffix_receipts(
            &index.frames[AUDIT_JOURNAL_ID],
            parse_u64(intent.receipt.sequence(), "intent sequence")?,
        )?,
        "effectAbsence": effect_absence,
    })))
}

fn classify_rows(index: &ReplayIndex) -> Result<Vec<ClassifiedRow>, WireError> {
    let (intents, completions, inventories) = artifact_maps(index)?;
    let effects = validate_physical_recovery_chains(index, &intents, &completions, &inventories)?;
    let mut classified = Vec::new();
    for (key, row) in &index.rows {
        let plan_key = receipt_key(&row.plan_receipt);
        let sealed = index.sealed_plan_receipts.contains(&plan_key);
        let intent = intents.get(key).cloned();
        if let Some(value) = intent.as_ref() {
            validate_intent(row, value)?;
        }
        let completion = completions.get(key).cloned();
        if completion.is_some() && intent.is_none() {
            return Err(error("repair completion exists without its exact intent"));
        }
        let effect = effects.get(key).cloned();
        let mut completion_result_tag = None;
        if let Some(value) = completion.as_ref() {
            let intent_value = intent.as_ref().expect("checked above");
            if value.value.get("recoveryPlanReceipt") != Some(&receipt_value(&row.plan_receipt))
                || value.value.get("repairIntentReceipt")
                    != Some(&receipt_value(&intent_value.receipt))
            {
                return Err(error("repair completion plan or intent receipt drift"));
            }
            let result = value
                .value
                .get("result")
                .ok_or_else(|| error("repair completion lacks result"))?;
            let tag = text(result, "tag")?;
            completion_result_tag = Some(tag.to_owned());
            match tag {
                "Applied" => {
                    let actual = effect.as_ref().ok_or_else(|| {
                        error("Applied completion has no exactly replayed effect")
                    })?;
                    let embedded = result
                        .pointer("/resultingReceipt/storeAppendReceipt")
                        .ok_or_else(|| error("Applied completion lacks Store effect receipt"))?;
                    if embedded != &receipt_value(&actual.receipt) {
                        return Err(error("Applied completion effect receipt drift"));
                    }
                }
                "NoOp" if effect.is_some() => {
                    return Err(error("NoOp completion contradicts a replayed effect"));
                }
                "NoOp" => {}
                _ => return Err(error("repair completion result tag is unknown")),
            }
        }
        let plan_inventories = inventories.get(&row.plan_id);
        let inventory_frames = if let Some(values) = plan_inventories {
            let plan = &index.plans[&row.plan_id];
            for inventory in values.values() {
                if inventory.value.get("recoveryPlanReceipt") != Some(&receipt_value(&plan.receipt))
                {
                    return Err(error("recovery inventory plan receipt drift"));
                }
            }
            let all_completed = index
                .rows
                .iter()
                .filter(|((plan_id, _), _)| plan_id == &row.plan_id)
                .all(|(row_key, _)| completions.contains_key(row_key));
            if !all_completed {
                return Err(error(
                    "recovery inventories exist before every plan row completed",
                ));
            }
            let mut ordered = values
                .values()
                .cloned()
                .map(|frame| {
                    Ok((
                        parse_u64(frame.receipt.sequence(), "inventory sequence")?,
                        frame,
                    ))
                })
                .collect::<Result<Vec<_>, WireError>>()?;
            ordered.sort_by_key(|(sequence, _)| *sequence);
            ordered.into_iter().map(|(_, frame)| frame).collect()
        } else {
            Vec::new()
        };
        let (phase, locator) = match (
            intent.as_ref(),
            effect.as_ref(),
            completion.as_ref(),
            inventory_frames.last(),
        ) {
            (None, None, None, None) => (HistoricalPhase::PlanOnly, row.plan_receipt.clone()),
            (Some(intent), None, None, None) => {
                (HistoricalPhase::IntentWithoutEffect, intent.receipt.clone())
            }
            (Some(intent), Some(effect), None, None) => {
                let locator = if effect.receipt.journal_id() == AUDIT_JOURNAL_ID {
                    effect.receipt.clone()
                } else {
                    intent.receipt.clone()
                };
                (HistoricalPhase::EffectWithoutCompletion, locator)
            }
            (Some(_), _, Some(completion), None) => (
                HistoricalPhase::CompletionWithoutInventories,
                completion.receipt.clone(),
            ),
            (Some(_), _, Some(_), Some(last)) => (
                HistoricalPhase::InventoriesWithoutSeal,
                last.receipt.clone(),
            ),
            _ => {
                return Err(error(
                    "historical recovery artifacts have an impossible phase",
                ));
            }
        };
        if sealed
            && (phase != HistoricalPhase::InventoriesWithoutSeal || inventory_frames.len() != 4)
        {
            return Err(error(
                "sealed recovery plan has an incomplete historical row or inventory vector",
            ));
        }
        let replay_evidence = match phase {
            HistoricalPhase::PlanOnly => Some(json!({
                "schemaVersion": NESTED_SCHEMA,
                "tag": "PlanOnlyReplayAbsenceEvidence",
                "historicalPlanId": row.plan_id,
                "historicalRepairId": row.value["repairId"],
                "historicalArtifactReceipt": receipt_value(&row.plan_receipt),
                "preRecoveryHeads": pre_recovery_head_vector(index),
                "auditSuffixReceipts": suffix_receipts(
                    &index.frames[AUDIT_JOURNAL_ID],
                    parse_u64(row.plan_receipt.sequence(), "plan sequence")?,
                )?,
                "matchingIntentReceipt": null,
            })),
            HistoricalPhase::IntentWithoutEffect => intent_effect_absence_evidence(
                row,
                intent.as_ref().expect("phase requires intent"),
                index,
            )?,
            _ => None,
        };
        let proof_reason = completion
            .as_ref()
            .and_then(|frame| frame.value.pointer("/result/proofReason"))
            .and_then(Value::as_str)
            .map(str::to_owned);
        let historical_effect = effect
            .as_ref()
            .map(|value| historical_effect_value(value, &row.value["intendedLegalDisposition"]));
        classified.push(ClassifiedRow {
            row: row.clone(),
            sealed,
            phase,
            locator,
            intent,
            effect,
            historical_effect,
            completion,
            completion_result_tag,
            inventories: inventory_frames,
            replay_evidence,
            proof_reason,
        });
    }
    Ok(classified)
}

fn strict_receipt_position(
    left: &StoreAppendReceipt,
    right: &StoreAppendReceipt,
) -> Result<bool, WireError> {
    if left.journal_id() != AUDIT_JOURNAL_ID
        || right.journal_id() != AUDIT_JOURNAL_ID
        || left.device() != right.device()
        || left.inode() != right.inode()
    {
        return Err(error(
            "recursive historical locators are not in one audit file identity",
        ));
    }
    Ok((
        parse_u64(left.sequence(), "left locator sequence")?,
        parse_u64(left.start_offset(), "left locator offset")?,
        left.frame_digest(),
    ) < (
        parse_u64(right.sequence(), "right locator sequence")?,
        parse_u64(right.start_offset(), "right locator offset")?,
        right.frame_digest(),
    ))
}

fn target_locator_value(target: &Value) -> Result<&Value, WireError> {
    match text(target, "historicalPhase")? {
        "PlanOnly" => target
            .get("historicalRecoveryPlanReceipt")
            .ok_or_else(|| error("PlanOnly target lacks plan receipt locator")),
        "IntentWithoutEffect" => target
            .get("historicalIntentReceipt")
            .filter(|value| !value.is_null())
            .ok_or_else(|| error("intent-only target lacks intent locator")),
        "EffectWithoutCompletion" => {
            let intent = target
                .get("historicalIntentReceipt")
                .filter(|value| !value.is_null())
                .ok_or_else(|| error("effect-only target lacks intent locator"))?;
            Ok(target
                .pointer("/historicalEffect/resultingReceipt")
                .filter(|receipt| {
                    receipt.get("journalId").and_then(Value::as_str) == Some(AUDIT_JOURNAL_ID)
                })
                .unwrap_or(intent))
        }
        "CompletionWithoutInventories" => target
            .get("historicalCompletionReceipt")
            .filter(|value| !value.is_null())
            .ok_or_else(|| error("completed target lacks completion locator")),
        "InventoriesWithoutSeal" => target
            .get("historicalInventoryReceipts")
            .and_then(Value::as_array)
            .and_then(|items| items.last())
            .ok_or_else(|| error("inventoried target lacks inventory locator")),
        _ => Err(error("target historical phase is unknown")),
    }
}

fn reconciled_targets(
    index: &ReplayIndex,
    classified: &[ClassifiedRow],
) -> Result<BTreeSet<(String, String)>, WireError> {
    let classified_map = classified
        .iter()
        .map(|row| {
            (
                (
                    row.row.plan_id.clone(),
                    text(&row.row.value, "repairId").unwrap().to_owned(),
                ),
                row,
            )
        })
        .collect::<BTreeMap<_, _>>();
    let mut suppressed = BTreeSet::new();
    for effect in index.frames[AUDIT_JOURNAL_ID]
        .iter()
        .filter(|frame| frame.schema == V3Schema::HistoricalRecoveryReconciled)
    {
        let owner_key = (
            text(&effect.value, "planId")?.to_owned(),
            text(&effect.value, "repairId")?.to_owned(),
        );
        let owner = classified_map
            .get(&owner_key)
            .ok_or_else(|| error("historical reconciliation effect has no incomplete owner row"))?;
        if owner
            .effect
            .as_ref()
            .map(|frame| receipt_key(&frame.receipt))
            != Some(receipt_key(&effect.receipt))
        {
            return Err(error(
                "historical reconciliation is not its owner row's exact effect",
            ));
        }
        let owner_intent = owner
            .intent
            .as_ref()
            .ok_or_else(|| error("historical reconciliation effect lacks owner intent"))?;
        if owner_intent
            .value
            .pointer("/operationParameters/newRecoveryPlanReceipt")
            != Some(&receipt_value(&owner.row.plan_receipt))
        {
            return Err(error(
                "historical reconciliation owner operation plan receipt drift",
            ));
        }
        if effect.value.get("currentAuthorityHeadDigest")
            != owner
                .row
                .plan_value
                .pointer("/preRecoveryAuthorityHead/headDigest")
        {
            return Err(error(
                "historical reconciliation current authority head does not equal owner plan",
            ));
        }
        let target = &owner.row.value["targetIdentity"];
        for field in [
            "historicalPlanId",
            "historicalRecoveryPlanReceipt",
            "historicalRepairId",
            "historicalKind",
            "historicalPhase",
            "historicalIntentReceipt",
            "historicalEffect",
            "historicalCompletionReceipt",
            "historicalCompletionResultTag",
            "historicalInventoryReceipts",
            "historicalAuditHead",
            "proofReason",
        ] {
            if target.get(field) != effect.value.get(field) {
                return Err(error(format!(
                    "historical reconciliation {field} target drift"
                )));
            }
        }
        let target_key = (
            text(target, "historicalPlanId")?.to_owned(),
            text(target, "historicalRepairId")?.to_owned(),
        );
        let historical = classified_map
            .get(&target_key)
            .ok_or_else(|| error("historical reconciliation targets an unknown frontier row"))?;
        if target.get("historicalRecoveryPlanReceipt")
            != Some(&receipt_value(&historical.row.plan_receipt))
            || target.get("historicalKind") != historical.row.value.get("kind")
            || target.get("historicalPhase")
                != Some(&Value::String(historical.phase.as_str().to_owned()))
            || target_locator_value(target)? != &receipt_value(&historical.locator)
            || effect.value.get("historicalArtifactReceipt")
                != Some(&receipt_value(&historical.locator))
        {
            return Err(error(
                "historical reconciliation target identity is ambiguous or stale",
            ));
        }
        if text(target, "historicalKind")? == "ReconcileIncompleteRecoveryArtifact" {
            let nested = target_locator_value(&historical.row.value["targetIdentity"])?;
            let nested_key = value_receipt_key(nested)?;
            let nested_receipt = index.frames[AUDIT_JOURNAL_ID]
                .iter()
                .find(|frame| receipt_key(&frame.receipt) == nested_key)
                .map(|frame| &frame.receipt)
                .ok_or_else(|| error("nested historical locator does not resolve to replay"))?;
            if !strict_receipt_position(nested_receipt, &historical.locator)? {
                return Err(error(
                    "recursive historical locator does not strictly decrease",
                ));
            }
        }
        if !suppressed.insert(target_key) {
            return Err(error(
                "multiple reconciliations suppress the same historical target",
            ));
        }
    }
    Ok(suppressed)
}

#[derive(Clone, Eq, PartialEq)]
struct ComparatorKey {
    locator_sequence: u64,
    locator_offset: u64,
    locator_digest: [u8; 32],
    plan_sequence: u64,
    repair_index: usize,
    kind_ordinal: usize,
    target_digest: [u8; 32],
}

impl Ord for ComparatorKey {
    fn cmp(&self, other: &Self) -> Ordering {
        (
            self.locator_sequence,
            self.locator_offset,
            self.locator_digest,
            self.plan_sequence,
            self.repair_index,
            self.kind_ordinal,
            self.target_digest,
        )
            .cmp(&(
                other.locator_sequence,
                other.locator_offset,
                other.locator_digest,
                other.plan_sequence,
                other.repair_index,
                other.kind_ordinal,
                other.target_digest,
            ))
    }
}

impl PartialOrd for ComparatorKey {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

fn catalog() -> Result<&'static Value, WireError> {
    use std::sync::OnceLock;
    static CATALOG: OnceLock<Result<Value, String>> = OnceLock::new();
    CATALOG
        .get_or_init(|| {
            serde_json::from_str(include_str!("../aimock-v3-schema-catalog.json"))
                .map_err(|source| source.to_string())
        })
        .as_ref()
        .map_err(|message| error(format!("embedded schema catalog failed: {message}")))
}

fn kind_ordinal(kind: &str) -> Result<usize, WireError> {
    catalog()?["recoveryKinds"]
        .as_array()
        .ok_or_else(|| error("generated recovery kind registry is absent"))?
        .iter()
        .position(|value| value.as_str() == Some(kind))
        .ok_or_else(|| error("historical kind is absent from generated registry"))
}

fn digest_bytes(value: &str, label: &str) -> Result<[u8; 32], WireError> {
    let bytes = hex::decode(value).map_err(|_| error(format!("{label} is not lowercase hex")))?;
    bytes
        .try_into()
        .map_err(|_| error(format!("{label} is not 32 bytes")))
}

fn comparator_key(row: &ClassifiedRow) -> Result<ComparatorKey, WireError> {
    Ok(ComparatorKey {
        locator_sequence: parse_u64(row.locator.sequence(), "locator sequence")?,
        locator_offset: parse_u64(row.locator.start_offset(), "locator offset")?,
        locator_digest: digest_bytes(row.locator.frame_digest(), "locator frameDigest")?,
        plan_sequence: parse_u64(row.row.plan_receipt.sequence(), "historical plan sequence")?,
        repair_index: row.row.repair_index,
        kind_ordinal: kind_ordinal(text(&row.row.value, "kind")?)?,
        target_digest: Sha256::digest(canonical(&row.row.value["targetIdentity"])).into(),
    })
}

fn ordered_frontiers(
    index: &ReplayIndex,
    classified: Vec<ClassifiedRow>,
) -> Result<Vec<ClassifiedRow>, WireError> {
    let suppressed = reconciled_targets(index, &classified)?;
    let mut nodes = classified
        .into_iter()
        .filter(|row| {
            !row.sealed
                && !suppressed.contains(&(
                    row.row.plan_id.clone(),
                    text(&row.row.value, "repairId").unwrap().to_owned(),
                ))
        })
        .map(|row| {
            let key = (
                row.row.plan_id.clone(),
                text(&row.row.value, "repairId").unwrap().to_owned(),
            );
            (key, row)
        })
        .collect::<BTreeMap<_, _>>();
    let mut edges: BTreeMap<RepairKey, BTreeSet<RepairKey>> = nodes
        .keys()
        .cloned()
        .map(|key| (key, BTreeSet::new()))
        .collect();
    let mut indegree = nodes
        .keys()
        .cloned()
        .map(|key| (key, 0_usize))
        .collect::<BTreeMap<_, _>>();
    let add_edge = |from: &RepairKey,
                    to: &RepairKey,
                    edges: &mut BTreeMap<RepairKey, BTreeSet<RepairKey>>,
                    indegree: &mut BTreeMap<RepairKey, usize>| {
        if from != to
            && edges.contains_key(from)
            && edges.contains_key(to)
            && edges.get_mut(from).expect("present").insert(to.clone())
        {
            *indegree.get_mut(to).expect("present") += 1;
        }
    };
    let mut by_plan: PlanOrderRows = BTreeMap::new();
    for (key, row) in &nodes {
        by_plan
            .entry(row.row.plan_id.clone())
            .or_default()
            .push((key.clone(), row.row.repair_index));
    }
    for rows in by_plan.values_mut() {
        rows.sort_by_key(|(_, index)| *index);
        for pair in rows.windows(2) {
            add_edge(&pair[0].0, &pair[1].0, &mut edges, &mut indegree);
        }
    }
    for (key, row) in &nodes {
        if let Some(dependency) = row
            .row
            .value
            .get("plannedDependency")
            .filter(|value| !value.is_null())
        {
            let producer = (
                row.row.plan_id.clone(),
                text(dependency, "producerRepairId")?.to_owned(),
            );
            let producer_row = index
                .rows
                .get(&producer)
                .ok_or_else(|| error("planned dependency producer is absent"))?;
            if producer_row.value.get("kind") != dependency.get("producerKind")
                || producer_row.value["intendedLegalDisposition"].get("tag")
                    != dependency.get("producerDispositionTag")
            {
                return Err(error("planned dependency producer identity drift"));
            }
            add_edge(&producer, key, &mut edges, &mut indegree);
        }
        if text(&row.row.value, "kind")? == "ReconcileIncompleteRecoveryArtifact" {
            let target = &row.row.value["targetIdentity"];
            let nested = (
                text(target, "historicalPlanId")?.to_owned(),
                text(target, "historicalRepairId")?.to_owned(),
            );
            if let Some(nested_row) = nodes.get(&nested) {
                if !strict_receipt_position(&nested_row.locator, &row.locator)? {
                    return Err(error("nested locator edge does not strictly decrease"));
                }
                add_edge(&nested, key, &mut edges, &mut indegree);
            }
        }
    }
    let mut comparator_keys = BTreeSet::new();
    for row in nodes.values() {
        if !comparator_keys.insert(comparator_key(row)?) {
            return Err(error("duplicate normative Kahn comparator identity"));
        }
    }
    let mut ordered = Vec::with_capacity(nodes.len());
    while !nodes.is_empty() {
        let mut eligible = nodes
            .iter()
            .filter(|(key, _)| indegree[*key] == 0)
            .map(|(key, row)| Ok((comparator_key(row)?, key.clone())))
            .collect::<Result<Vec<_>, WireError>>()?;
        eligible.sort_by(|left, right| left.0.cmp(&right.0));
        let Some((_, key)) = eligible.into_iter().next() else {
            return Err(error(
                "historical recovery dependency graph contains a cycle",
            ));
        };
        let row = nodes.remove(&key).expect("eligible node exists");
        if let Some(consumers) = edges.get(&key) {
            for consumer in consumers {
                *indegree.get_mut(consumer).expect("consumer exists") -= 1;
            }
        }
        ordered.push(row);
    }
    Ok(ordered)
}

fn prerequisite_value(
    facts: &CurrentAuthorityFacts,
    tag: &str,
    volume_enrollment_head_digest: &str,
    fields: Map<String, Value>,
) -> Value {
    let mut value = Map::from_iter([
        (
            "schemaVersion".to_owned(),
            Value::String(NESTED_SCHEMA.to_owned()),
        ),
        ("tag".to_owned(), Value::String(tag.to_owned())),
        ("prerequisiteKind".to_owned(), Value::String(tag.to_owned())),
        (
            "volumeGeneration".to_owned(),
            Value::String(facts.volume_generation.clone()),
        ),
        (
            "volumeEnrollmentHeadDigest".to_owned(),
            Value::String(volume_enrollment_head_digest.to_owned()),
        ),
    ]);
    value.extend(fields);
    Value::Object(value)
}

fn bound_artifact(
    kind: &str,
    schema: V3Schema,
    bytes: &[u8],
    receipt: &StoreAppendReceipt,
) -> Value {
    json!({
        "schemaVersion": NESTED_SCHEMA,
        "tag": "BoundSignedArtifact",
        "artifactKind": kind,
        "artifactSchemaVersion": schema.version(),
        "exactBytes": canonical_bytes_value(bytes),
        "artifactSha256": sha256(bytes),
        "storeReceipt": receipt_value(receipt),
    })
}

fn current_authority_candidate(
    facts: &CurrentAuthorityFacts,
    prerequisite: Value,
    authority_prior_receipt: &StoreAppendReceipt,
) -> CurrentRepairCandidate {
    CurrentRepairCandidate {
        kind: "ReconcileAuthorityPrerequisite",
        target_identity: json!({
            "schemaVersion": NESTED_SCHEMA,
            "tag": "AuthorityPrerequisiteTarget",
            "kind": "ReconcileAuthorityPrerequisite",
            "prerequisite": prerequisite,
            "authorityPriorReceipt": receipt_value(authority_prior_receipt),
            "authorityPriorHead": head_for_receipt(authority_prior_receipt),
            "appendExpectation": null,
        }),
        intended_disposition: json!({
            "schemaVersion": NESTED_SCHEMA,
            "tag": "AuthorityPrerequisiteVerifiedExistingExact",
            "kind": "ReconcileAuthorityPrerequisite",
        }),
        plan_bindings: json!({
            "campaignId": facts.campaign_id,
            "pvcUid": facts.pvc_uid,
            "volumeHandle": facts.volume_handle,
            "volumeGeneration": facts.volume_generation,
            "volumeEnrollmentHeadDigest": facts.volume_enrollment_head_digest,
            "newReceiverEnrollmentDigest": facts.receiver_enrollment_digest,
            "newProcessActivationDigest": facts.process_activation_digest,
        }),
    }
}

fn current_admission_candidate(
    facts: &CurrentAuthorityFacts,
    volume_enrollment_head_digest: &str,
) -> CurrentRepairCandidate {
    let prerequisite = prerequisite_value(
        facts,
        "CurrentAdmissionHead",
        volume_enrollment_head_digest,
        Map::from_iter([
            ("admission".to_owned(), facts.ead_admission.clone()),
            (
                "acknowledgementRecordKind".to_owned(),
                Value::String("FreshnessHead".to_owned()),
            ),
            (
                "authorityAcknowledgementReceipt".to_owned(),
                receipt_value(&facts.freshness_receipt),
            ),
        ]),
    );
    current_authority_candidate(facts, prerequisite, &facts.freshness_receipt)
}

fn bound_receiver_supersession_component(
    facts: &CurrentAuthorityFacts,
    selector: &str,
) -> Result<Value, WireError> {
    let field_name = match selector {
        "OldSidecarDeath" => "oldSidecarDeath",
        "OldBunDeath" => "oldBunDeath",
        "ReceiverLockRelease" => "receiverLockRelease",
        _ => return Err(error("unknown receiver supersession component selector")),
    };
    let component = facts
        .current_start_payload
        .get(field_name)
        .ok_or_else(|| error(format!("receiver supersession lacks {field_name}")))?;
    Ok(json!({
        "schemaVersion": NESTED_SCHEMA,
        "tag": "BoundReceiverSupersessionComponent",
        "supersessionBytes": canonical_bytes_value(&facts.current_start_envelope),
        "supersessionSha256": sha256(&facts.current_start_envelope),
        "supersessionReceipt": receipt_value(&facts.current_start_receipt),
        "componentSelector": selector,
        "componentSha256": sha256(&canonical(component)),
    }))
}

fn current_authority_candidates(
    facts: &CurrentAuthorityFacts,
    volume_enrollment_head_digest: &str,
) -> Result<Vec<CurrentRepairCandidate>, WireError> {
    let mut prerequisites = vec![(
        prerequisite_value(
            facts,
            "SignedVolumeHeadAcknowledgement",
            volume_enrollment_head_digest,
            Map::from_iter([
                (
                    "signedVolumeHeadBytes".to_owned(),
                    canonical_bytes_value(&facts.volume_envelope),
                ),
                (
                    "signedVolumeHeadSha256".to_owned(),
                    Value::String(sha256(&facts.volume_envelope)),
                ),
                (
                    "authorityReceipt".to_owned(),
                    receipt_value(&facts.volume_receipt),
                ),
            ]),
        ),
        &facts.volume_receipt,
    )];

    match facts.current_start_kind.as_str() {
        "NoPriorEnrollment" => prerequisites.push((
            prerequisite_value(
                facts,
                "NoPriorEnrollmentProof",
                volume_enrollment_head_digest,
                Map::from_iter([
                    (
                        "exactProofBytes".to_owned(),
                        canonical_bytes_value(&facts.current_start_envelope),
                    ),
                    (
                        "proofSha256".to_owned(),
                        Value::String(sha256(&facts.current_start_envelope)),
                    ),
                    (
                        "authorityReceipt".to_owned(),
                        receipt_value(&facts.current_start_receipt),
                    ),
                ]),
            ),
            &facts.current_start_receipt,
        )),
        "ReceiverSuperseded" => {
            let revocation_envelope = facts
                .prior_revocation_envelope
                .as_ref()
                .ok_or_else(|| error("receiver supersession lacks its prior Revocation bytes"))?;
            let revocation_receipt = facts
                .prior_revocation_receipt
                .as_ref()
                .ok_or_else(|| error("receiver supersession lacks its prior Revocation receipt"))?;
            prerequisites.extend([
                (
                    prerequisite_value(
                        facts,
                        "ReceiverSuperseded",
                        volume_enrollment_head_digest,
                        Map::from_iter([
                            (
                                "supersessionBytes".to_owned(),
                                canonical_bytes_value(&facts.current_start_envelope),
                            ),
                            (
                                "supersessionSha256".to_owned(),
                                Value::String(sha256(&facts.current_start_envelope)),
                            ),
                            (
                                "authorityReceipt".to_owned(),
                                receipt_value(&facts.current_start_receipt),
                            ),
                        ]),
                    ),
                    &facts.current_start_receipt,
                ),
                (
                    prerequisite_value(
                        facts,
                        "OldActivationRevocation",
                        volume_enrollment_head_digest,
                        Map::from_iter([(
                            "revocation".to_owned(),
                            bound_artifact(
                                "ActivationRevocation",
                                V3Schema::Revocation,
                                revocation_envelope,
                                revocation_receipt,
                            ),
                        )]),
                    ),
                    revocation_receipt,
                ),
                (
                    prerequisite_value(
                        facts,
                        "OldSidecarDeath",
                        volume_enrollment_head_digest,
                        Map::from_iter([(
                            "component".to_owned(),
                            bound_receiver_supersession_component(facts, "OldSidecarDeath")?,
                        )]),
                    ),
                    &facts.current_start_receipt,
                ),
                (
                    prerequisite_value(
                        facts,
                        "OldBunDeath",
                        volume_enrollment_head_digest,
                        Map::from_iter([(
                            "component".to_owned(),
                            bound_receiver_supersession_component(facts, "OldBunDeath")?,
                        )]),
                    ),
                    &facts.current_start_receipt,
                ),
                (
                    prerequisite_value(
                        facts,
                        "ReceiverLockRelease",
                        volume_enrollment_head_digest,
                        Map::from_iter([(
                            "component".to_owned(),
                            bound_receiver_supersession_component(facts, "ReceiverLockRelease")?,
                        )]),
                    ),
                    &facts.current_start_receipt,
                ),
            ]);
        }
        _ => {
            return Err(error(
                "CurrentStatePlanningNotImplemented: current lifecycle start prerequisite transcription is unavailable",
            ));
        }
    }

    prerequisites.extend([
        (
            prerequisite_value(
                facts,
                "NewReceiverEnrollment",
                volume_enrollment_head_digest,
                Map::from_iter([(
                    "enrollment".to_owned(),
                    bound_artifact(
                        "ReceiverEnrollment",
                        V3Schema::ReceiverEnrollment,
                        &facts.enrollment_envelope,
                        &facts.enrollment_receipt,
                    ),
                )]),
            ),
            &facts.enrollment_receipt,
        ),
        (
            prerequisite_value(
                facts,
                "NewProcessActivation",
                volume_enrollment_head_digest,
                Map::from_iter([(
                    "activation".to_owned(),
                    bound_artifact(
                        "ProcessActivation",
                        V3Schema::ProcessActivation,
                        &facts.activation_envelope,
                        &facts.activation_receipt,
                    ),
                )]),
            ),
            &facts.activation_receipt,
        ),
        (
            prerequisite_value(
                facts,
                "CurrentFreshnessHead",
                volume_enrollment_head_digest,
                Map::from_iter([(
                    "freshness".to_owned(),
                    bound_artifact(
                        "FreshnessHead",
                        V3Schema::FreshnessHead,
                        &facts.freshness_envelope,
                        &facts.freshness_receipt,
                    ),
                )]),
            ),
            &facts.freshness_receipt,
        ),
        (
            prerequisite_value(
                facts,
                "CurrentAdmissionHead",
                volume_enrollment_head_digest,
                Map::from_iter([
                    ("admission".to_owned(), facts.ead_admission.clone()),
                    (
                        "acknowledgementRecordKind".to_owned(),
                        Value::String("FreshnessHead".to_owned()),
                    ),
                    (
                        "authorityAcknowledgementReceipt".to_owned(),
                        receipt_value(&facts.freshness_receipt),
                    ),
                ]),
            ),
            &facts.freshness_receipt,
        ),
        (
            prerequisite_value(
                facts,
                "CurrentVolumeEnrollment",
                volume_enrollment_head_digest,
                Map::from_iter([
                    (
                        "signedVolumeHeadBytes".to_owned(),
                        canonical_bytes_value(&facts.volume_envelope),
                    ),
                    (
                        "signedVolumeHeadSha256".to_owned(),
                        Value::String(sha256(&facts.volume_envelope)),
                    ),
                    (
                        "authorityAcknowledgementReceipt".to_owned(),
                        receipt_value(&facts.volume_receipt),
                    ),
                ]),
            ),
            &facts.volume_receipt,
        ),
    ]);

    Ok(prerequisites
        .into_iter()
        .map(|(prerequisite, receipt)| current_authority_candidate(facts, prerequisite, receipt))
        .collect())
}

fn external_absence_blocker(row: &ClassifiedRow) -> Option<CompilerBlockedOnExternalAbsenceProof> {
    if row.phase != HistoricalPhase::IntentWithoutEffect {
        return None;
    }
    if row.replay_evidence.is_some() {
        return None;
    }
    let effect_class = row
        .intent
        .as_ref()
        .and_then(|intent| intent.value.pointer("/operationParameters/effectClass"))
        .and_then(Value::as_str);
    Some(CompilerBlockedOnExternalAbsenceProof {
        historical_plan_id: row.row.plan_id.clone(),
        historical_repair_id: text(&row.row.value, "repairId").unwrap().to_owned(),
        historical_kind: text(&row.row.value, "kind").unwrap().to_owned(),
        reason: if effect_class == Some("FilesystemMutation") {
            "filesystem mutation absence requires the future live semantic proof"
        } else {
            "historical intent has no approved retained replay absence evidence"
        },
    })
}

fn frontier_from_classified(row: ClassifiedRow) -> OrderedHistoricalFrontier {
    OrderedHistoricalFrontier {
        historical_plan_id: row.row.plan_id,
        historical_repair_id: text(&row.row.value, "repairId").unwrap().to_owned(),
        historical_kind: text(&row.row.value, "kind").unwrap().to_owned(),
        phase: row.phase,
        locator: row.locator,
        historical_plan_receipt: row.row.plan_receipt,
        repair_index: row.row.repair_index,
        target_identity: row.row.value["targetIdentity"].clone(),
        intended_disposition: row.row.value["intendedLegalDisposition"].clone(),
        historical_intent_receipt: row.intent.map(|frame| frame.receipt),
        historical_effect: row.historical_effect,
        historical_completion_receipt: row.completion.map(|frame| frame.receipt),
        historical_completion_result_tag: row.completion_result_tag,
        historical_inventory_receipts: row
            .inventories
            .into_iter()
            .map(|frame| frame.receipt)
            .collect(),
        replay_evidence: row.replay_evidence,
        proof_reason: row.proof_reason,
    }
}

fn compile_replay(
    input: &ReplayCompilerInput,
) -> Result<
    (
        ReplayIndex,
        Vec<OrderedHistoricalFrontier>,
        Vec<CompilerBlockedOnExternalAbsenceProof>,
    ),
    WireError,
> {
    let index = build_replay_index(input)?;
    let classified = ordered_frontiers(&index, classify_rows(&index)?)?;
    let blocked_frontiers = classified
        .iter()
        .filter_map(external_absence_blocker)
        .collect::<Vec<_>>();
    let compiled_frontiers = classified
        .into_iter()
        .filter(|row| external_absence_blocker(row).is_none())
        .map(frontier_from_classified)
        .collect();
    Ok((index, compiled_frontiers, blocked_frontiers))
}

fn compiler_blockers(
    index: &ReplayIndex,
    blocked_frontiers: &[CompilerBlockedOnExternalAbsenceProof],
) -> Vec<CompilerBlocker> {
    let mut blockers = index
        .blocked_seal_plan_ids
        .iter()
        .cloned()
        .map(|plan_id| CompilerBlocker::SealSemanticValidationNotImplemented { plan_id })
        .collect::<Vec<_>>();
    blockers.extend(
        index
            .unsupported_current_journals
            .iter()
            .cloned()
            .map(|journal_id| CompilerBlocker::CurrentStatePlanningNotImplemented { journal_id }),
    );
    blockers.extend(blocked_frontiers.iter().map(|blocked| {
        CompilerBlocker::ExternalAbsenceProofUnavailable {
            historical_plan_id: blocked.historical_plan_id.clone(),
            historical_repair_id: blocked.historical_repair_id.clone(),
            historical_kind: blocked.historical_kind.clone(),
        }
    }));
    blockers
}

fn atomic_observation(input: &ReplayCompilerInput) -> AtomicObservationSummary {
    AtomicObservationSummary {
        heads: input
            .journals
            .iter()
            .map(|(id, snapshot)| (id.clone(), snapshot.terminal_head().clone()))
            .collect(),
    }
}

fn replay_input_from_completed(
    completed: &CompletedStoreReplay,
    journals: &StoreJournals,
) -> Result<ReplayCompilerInput, WireError> {
    let mut snapshots = BTreeMap::new();
    for journal_id in [
        AUTHORITY_JOURNAL_ID,
        EPISODE_JOURNAL_ID,
        COMMAND_JOURNAL_ID,
        AUDIT_JOURNAL_ID,
    ] {
        let replay = completed.replay(journal_id)?;
        let snapshot = ReplayCompilerSnapshot {
            journal_id: journal_id.to_owned(),
            frames: replay
                .frames
                .iter()
                .map(|frame| ReplayCompilerFrame {
                    payload: frame.payload.clone(),
                    receipt: frame.receipt.clone(),
                })
                .collect(),
            terminal_head: completed_replay_head(completed, journals, journal_id)?,
        };
        snapshots.insert(journal_id.to_owned(), snapshot);
    }
    Ok(ReplayCompilerInput {
        journals: snapshots,
    })
}

fn verify_anchor_inventory_roots(
    anchor: &VerifiedStoreReplayHeadReceipt,
    inventory_roots: &StoreReplayInventoryRoots,
) -> Result<(), WireError> {
    for (field_name, root_digest) in [
        (
            "immutableBundleRoot",
            inventory_roots.immutable_bundles.root_digest.as_str(),
        ),
        (
            "ingressBodyRoot",
            inventory_roots.ingress_bodies.root_digest.as_str(),
        ),
        (
            "handlerClosureRoot",
            inventory_roots.handler_closures.root_digest.as_str(),
        ),
        (
            "episodeBoundaryRoot",
            inventory_roots.episode_boundaries.root_digest.as_str(),
        ),
    ] {
        if text(&anchor.payload, field_name)? != root_digest {
            return Err(error(format!(
                "VerifiedStoreReplayInventoryRootMismatch: {field_name} differs from the signed Store replay receipt"
            )));
        }
    }
    Ok(())
}

fn canonical_bytes_value(bytes: &[u8]) -> Value {
    json!({
        "schemaVersion": NESTED_SCHEMA,
        "tag": "CanonicalBytes",
        "bytesBase64": BASE64.encode(bytes),
        "byteLength": bytes.len().to_string(),
        "sha256": sha256(bytes),
    })
}

fn option_receipt(receipt: &Option<StoreAppendReceipt>) -> Value {
    receipt.as_ref().map(receipt_value).unwrap_or(Value::Null)
}

fn historical_plan_element(
    plan: &Value,
    frontier: &OrderedHistoricalFrontier,
) -> Result<Value, WireError> {
    let repair_id = os_random_hex32()?;
    let disposition = json!({
        "schemaVersion": NESTED_SCHEMA,
        "tag": if frontier.historical_effect.is_some() {
            "HistoricalEffectReconciled"
        } else {
            "HistoricalNoOpProven"
        },
        "kind": "ReconcileIncompleteRecoveryArtifact",
    });
    let historical_disposition_digest = domain_digest_u64(
        HISTORICAL_DISPOSITION_DOMAIN,
        &frontier.intended_disposition,
    );
    let historical_inventory_receipts = frontier
        .historical_inventory_receipts
        .iter()
        .map(receipt_value)
        .collect::<Vec<_>>();
    let reconciliation_payload = json!({
        "schemaVersion": V3Schema::HistoricalRecoveryReconciled.version(),
        "tag": "HistoricalRecoveryReconciled",
        "planId": plan["planId"],
        "campaignId": plan["campaignId"],
        "pvcUid": plan["pvcUid"],
        "volumeHandle": plan["volumeHandle"],
        "volumeGeneration": plan["volumeGeneration"],
        "volumeEnrollmentHeadDigest": plan["volumeEnrollmentHeadDigest"],
        "newReceiverEnrollmentDigest": plan["newReceiverEnrollmentDigest"],
        "newProcessActivationDigest": plan["newProcessActivationDigest"],
        "currentAuthorityHeadDigest": plan["preRecoveryAuthorityHead"]["headDigest"],
        "repairId": repair_id,
        "kind": "ReconcileIncompleteRecoveryArtifact",
        "historicalArtifactReceipt": receipt_value(&frontier.locator),
        "historicalPlanId": frontier.historical_plan_id,
        "historicalRecoveryPlanReceipt": receipt_value(&frontier.historical_plan_receipt),
        "historicalRepairId": frontier.historical_repair_id,
        "historicalKind": frontier.historical_kind,
        "historicalPhase": frontier.phase.as_str(),
        "historicalIntentReceipt": option_receipt(&frontier.historical_intent_receipt),
        "historicalEffect": frontier.historical_effect,
        "historicalCompletionReceipt": option_receipt(&frontier.historical_completion_receipt),
        "historicalCompletionResultTag": frontier.historical_completion_result_tag,
        "historicalInventoryReceipts": historical_inventory_receipts,
        "historicalAuditHead": plan["preRecoveryAuditHead"],
        "historicalIntendedDisposition": frontier.intended_disposition,
        "historicalIntendedDispositionSha256": historical_disposition_digest,
        "reconciliationDisposition": disposition,
        "proofReason": frontier.proof_reason,
        "replayEvidence": frontier.replay_evidence,
    });
    let reconciliation_bytes = canonical(&reconciliation_payload);
    parse_v3_artifact_for_parity(
        &reconciliation_bytes,
        V3Schema::HistoricalRecoveryReconciled,
    )?;
    let target = json!({
        "schemaVersion": NESTED_SCHEMA,
        "tag": "IncompleteRecoveryArtifactTarget",
        "kind": "ReconcileIncompleteRecoveryArtifact",
        "historicalPlanId": frontier.historical_plan_id,
        "historicalRecoveryPlanReceipt": receipt_value(&frontier.historical_plan_receipt),
        "historicalRepairId": frontier.historical_repair_id,
        "historicalKind": frontier.historical_kind,
        "historicalPhase": frontier.phase.as_str(),
        "historicalIntentReceipt": option_receipt(&frontier.historical_intent_receipt),
        "historicalEffect": frontier.historical_effect,
        "historicalCompletionReceipt": option_receipt(&frontier.historical_completion_receipt),
        "historicalCompletionResultTag": frontier.historical_completion_result_tag,
        "historicalInventoryReceipts": historical_inventory_receipts,
        "historicalAuditHead": plan["preRecoveryAuditHead"],
        "proofReason": frontier.proof_reason,
        "reconciliationAppendRecipe": {
            "schemaVersion": NESTED_SCHEMA,
            "tag": "EffectAuditAppendRecipe",
            "journalId": AUDIT_JOURNAL_ID,
            "payloadSchemaVersion": V3Schema::HistoricalRecoveryReconciled.version(),
            "payloadBytes": canonical_bytes_value(&reconciliation_bytes),
            "predecessorSource": {
                "schemaVersion": NESTED_SCHEMA,
                "tag": "CurrentRepairIntent",
                "planId": plan["planId"],
                "repairId": repair_id,
                "kind": "ReconcileIncompleteRecoveryArtifact",
            },
        },
    });
    Ok(json!({
        "schemaVersion": NESTED_SCHEMA,
        "tag": "RecoveryPlanElement",
        "repairId": repair_id,
        "kind": "ReconcileIncompleteRecoveryArtifact",
        "targetIdentity": target,
        "expectedPriorReceipt": null,
        "plannedDependency": null,
        "expectedHead": null,
        "observedTargetBytesSha256": null,
        "intendedLegalDisposition": disposition,
    }))
}

fn current_plan_element(candidate: &CurrentRepairCandidate) -> Result<Value, WireError> {
    Ok(json!({
        "schemaVersion": NESTED_SCHEMA,
        "tag": "RecoveryPlanElement",
        "repairId": os_random_hex32()?,
        "kind": candidate.kind,
        "targetIdentity": candidate.target_identity,
        "expectedPriorReceipt": null,
        "plannedDependency": null,
        "expectedHead": null,
        "observedTargetBytesSha256": null,
        "intendedLegalDisposition": candidate.intended_disposition,
    }))
}

fn build_recovery_plan(
    index: &ReplayIndex,
    frontiers: &[OrderedHistoricalFrontier],
    current_repairs: &[CurrentRepairCandidate],
    inventory_roots: &StoreReplayInventoryRoots,
) -> Result<RecoveryPlan, WireError> {
    let facts = &index.current_authority;
    let mut plan = json!({
        "schemaVersion": V3Schema::RecoveryPlan.version(),
        "planId": os_random_hex32()?,
        "campaignId": facts.campaign_id,
        "pvcUid": facts.pvc_uid,
        "volumeHandle": facts.volume_handle,
        "volumeGeneration": facts.volume_generation,
        "volumeEnrollmentHeadDigest": inventory_roots.immutable_bundles.preimage["volumeEnrollmentHeadDigest"],
        "newReceiverEnrollmentDigest": facts.receiver_enrollment_digest,
        "newProcessActivationDigest": facts.process_activation_digest,
        "preRecoveryAuthorityHead": index.heads[AUTHORITY_JOURNAL_ID],
        "preRecoveryEpisodesHead": index.heads[EPISODE_JOURNAL_ID],
        "preRecoveryCommandsHead": index.heads[COMMAND_JOURNAL_ID],
        "preRecoveryAuditHead": index.heads[AUDIT_JOURNAL_ID],
        "preRecoveryImmutableBundleInventoryRoot": inventory_roots.immutable_bundles.root_digest,
        "preRecoveryImmutableBundlesInventory": inventory_roots.immutable_bundles.preimage,
        "preRecoveryIngressBodyInventoryRoot": inventory_roots.ingress_bodies.root_digest,
        "preRecoveryIngressBodiesInventory": inventory_roots.ingress_bodies.preimage,
        "preRecoveryHandlerClosureInventoryRoot": inventory_roots.handler_closures.root_digest,
        "preRecoveryHandlerClosuresInventory": inventory_roots.handler_closures.preimage,
        "preRecoveryEpisodeBoundaryInventoryRoot": inventory_roots.episode_boundaries.root_digest,
        "preRecoveryEpisodeBoundariesInventory": inventory_roots.episode_boundaries.preimage,
        "orderedIntents": [],
    });
    let mut elements = Vec::with_capacity(frontiers.len() + current_repairs.len());
    for frontier in frontiers {
        elements.push(historical_plan_element(&plan, frontier)?);
    }
    for repair in current_repairs {
        elements.push(current_plan_element(repair)?);
    }
    plan["orderedIntents"] = Value::Array(elements);
    let bytes = canonical(&plan);
    RecoveryPlan::parse(&bytes)
}

/// Classifies replay without accepting it as an anchored production input.
///
/// This path deliberately cannot produce a plan. Its explicit test-only blocker keeps fixtures able
/// to exercise replay classification without weakening the production receipt boundary.
#[cfg(test)]
fn compile_recovery_unanchored_test_only(
    input: ReplayCompilerInput,
) -> Result<RecoveryCompilerResult, WireError> {
    let (index, compiled_frontiers, blocked_frontiers) = compile_replay(&input)?;
    let mut blockers = vec![CompilerBlocker::UnanchoredTestOnly];
    blockers.extend(compiler_blockers(&index, &blocked_frontiers));
    let observation = atomic_observation(&input);
    Ok(RecoveryCompilerResult::Blocked(CompilerBlockedResult {
        blockers,
        compiled_frontiers,
        blocked_frontiers,
        current_repairs: vec![current_admission_candidate(
            &index.current_authority,
            &index.current_authority.volume_enrollment_head_digest,
        )],
        observation,
    }))
}

/// Compiles the exact descriptor replay and physical inventory cut bound by a verified receipt.
fn compile_anchored_recovery(
    anchor: &VerifiedStoreReplayHeadReceipt,
    journals: &mut StoreJournals,
    directories: &FixedDirectoryCapabilities,
    roots: &super::VerifiedAuthorityAnchors,
) -> Result<RecoveryCompilerResult, WireError> {
    directories.assert_live()?;
    let completed = journals
        .complete_descriptor_replay()
        .map_err(|rejection| error(format!("CompletedStoreReplayRejected: {rejection:?}")))?;
    if !completed
        .replay(AUTHORITY_JOURNAL_ID)?
        .frames
        .iter()
        .any(|frame| frame.receipt == anchor.append_receipt)
    {
        return Err(error(
            "VerifiedStoreReplayReceiptMissing: the verified anchor is absent from descriptor replay",
        ));
    }
    let inventory_roots = store_replay_inventory_roots(&completed, journals, directories, roots)?;
    verify_anchor_inventory_roots(anchor, &inventory_roots)?;
    let input = replay_input_from_completed(&completed, journals)?;
    let (index, compiled_frontiers, blocked_frontiers) = compile_replay(&input)?;
    let blockers = compiler_blockers(&index, &blocked_frontiers);
    let mut current_facts = index.current_authority.clone();
    current_facts.volume_enrollment_head_digest = text(
        &inventory_roots.immutable_bundles.preimage,
        "volumeEnrollmentHeadDigest",
    )?
    .to_owned();
    let current_repairs =
        current_authority_candidates(&current_facts, &current_facts.volume_enrollment_head_digest)?;
    if !blockers.is_empty() {
        return Ok(RecoveryCompilerResult::Blocked(CompilerBlockedResult {
            blockers,
            compiled_frontiers,
            blocked_frontiers,
            current_repairs,
            observation: atomic_observation(&input),
        }));
    }
    Ok(RecoveryCompilerResult::Success(build_recovery_plan(
        &index,
        &compiled_frontiers,
        &current_repairs,
        &inventory_roots,
    )?))
}

/// Compiles a plan only after the signed Store replay receipt and its live inventory roots agree.
pub fn compile_recovery_from_verified_store_replay(
    anchor: &VerifiedStoreReplayHeadReceipt,
    journals: &mut StoreJournals,
    directories: &FixedDirectoryCapabilities,
    roots: &super::VerifiedAuthorityAnchors,
) -> Result<RecoveryPlan, WireError> {
    match compile_anchored_recovery(anchor, journals, directories, roots)? {
        RecoveryCompilerResult::Success(plan) => Ok(plan),
        RecoveryCompilerResult::Blocked(blocked) => Err(error(describe_blocked_compile(&blocked))),
    }
}

#[cfg(test)]
#[path = "aimock_v3_recovery_compiler_tests.rs"]
mod tests;
