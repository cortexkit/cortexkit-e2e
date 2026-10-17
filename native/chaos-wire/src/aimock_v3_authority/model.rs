
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
enum ProvisioningAnchorRejectionCode {
    AlternatePath,
    OpenFailed,
    DescriptorNotReadOnly,
    DescriptorNotCloseOnExec,
    OwnerMismatch,
    RegularFileRequired,
    ModeMismatch,
    SpecialBitsPresent,
    LinkCountMismatch,
    SizeLimitExceeded,
    MetadataChanged,
    BytesChanged,
    InvalidJson,
    DuplicateJsonKey,
    LoneSurrogate,
    CanonicalJsonMismatch,
    SchemaViolation,
    ProvisionerRoleMismatch,
    ProvisionerAlgorithmMismatch,
    ProvisionerKeyIdMissing,
    MalformedProvisionerSpki,
    ProvisionerSpkiDigestMismatch,
    ProvisionerKeyDigestMismatch,
    AnchorDigestMismatch,
    CallerKeyringForbidden,
    DigestOnlyAnchorForbidden,
    SecondFullAnchorForbidden,
    AuthoritySchemaViolation,
    AuthorityAnchorWrapperMismatch,
    AuthorityAnchorBytesMismatch,
}

#[derive(Debug)]
struct ProvisioningAnchorRejection {
    code: ProvisioningAnchorRejectionCode,
    detail: String,
}

#[derive(Clone, Debug, Eq, PartialEq)]
struct ProvisioningAnchorMetadata {
    device: u64,
    inode: u64,
    node_type: u32,
    uid: u32,
    gid: u32,
    permissions: u32,
    special_bits: u32,
    nlink: u64,
    size: u64,
    modified_seconds: i64,
    modified_nanoseconds: i64,
    changed_seconds: i64,
    changed_nanoseconds: i64,
}

struct VerifiedLocalProvisioningAnchor {
    canonical_bytes: CanonicalBytesV2<
        HostPromotionProvisioningAnchorV2,
        CanonicalJsonV2,
        VerifiedLocalProvisioningAnchorProjection,
    >,
    descriptor: DescriptorObservationV2<ProvisioningAnchorDescriptorRole>,
    provisioner_key: TrustedBootstrapKey,
    anchor_digest: String,
}

struct VerifiedProvisioningAnchorRoot {
    local_anchor: VerifiedLocalProvisioningAnchor,
    authority_bytes: Vec<u8>,
}

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
enum LongLivedRecipeRejectionCode {
    AuthorityAnchorDigestMismatch,
    CanonicalBytesWrapperMismatch,
    CarrierInvalidJson,
    RecipeMissing,
    UnsignedSignedRecipe,
    RecipeInvalidJson,
    SchemaVersionMismatch,
    TagMismatch,
    KindMismatch,
    FieldClosureMismatch,
    RecipeSchemaViolation,
    MachinePopForbidden,
    ProvisionerSignatureMissing,
    ProvisionerRoleMismatch,
    ProvisionerKeyMismatch,
    ProvisionerSpkiMismatch,
    ProvisionerAlgorithmMismatch,
    ProvisionerSignatureInvalid,
    AnchorIdMismatch,
    AnchorGenerationMismatch,
    AnchorKeyDigestMismatch,
    AnchorMachineMismatch,
    SubjectIdentityMismatch,
    SubjectKeyRoleMismatch,
    SubjectKeyMalformedSpki,
    SubjectKeySpkiDigestMismatch,
    SubjectSignatureMissing,
    SubjectSignatureRoleMismatch,
    SubjectSignatureKeyMismatch,
    SubjectSignatureSpkiMismatch,
    SubjectSignatureAlgorithmMismatch,
    SubjectPopChallengeLength,
    SubjectPopChallengeAllZero,
    SubjectPopChallengeDigestMismatch,
    SubjectPopChallengeReused,
    SubjectPopDigestMismatch,
    SubjectPopSignatureInvalid,
    ValidSubjectSignatureSubstitution,
    SubjectSignatureAfterProvisionerSigning,
    LegacyRecipeDigestOrdering,
    RecipeDigestExcludesSubjectSignatureBytes,
    RecipeDigestMismatch,
    WitnessRoleMismatch,
}

#[derive(Debug)]
struct LongLivedRecipeRejection {
    code: LongLivedRecipeRejectionCode,
    detail: String,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum LongLivedRecipeKind {
    Machine,
    Runner,
    HostWitness,
}

struct VerifiedLongLivedEnrollmentRecipes {
    root: VerifiedProvisioningAnchorRoot,
    machine_recipe: Value,
    runner_recipe: Value,
    host_witness_recipe: Value,
    runner_key: TrustedBootstrapKey,
    host_witness_key: TrustedBootstrapKey,
}

#[derive(Clone)]
struct SidecarSigningKeyEnrollmentPublicKeys {
    provisioner_key: TrustedBootstrapKey,
    runner_key: Option<TrustedBootstrapKey>,
    host_witness_key: Option<TrustedBootstrapKey>,
}

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
enum SidecarSigningKeyRejectionCode {
    AlternatePath,
    DirectoryOpenFailed,
    DirectoryDescriptorInvalid,
    DirectoryOwnerMismatch,
    DirectoryModeMismatch,
    BundleOpenFailed,
    BundleDescriptorInvalid,
    BundleOwnerMismatch,
    BundleModeMismatch,
    BundleStorageChanged,
    SecretOpenFailed,
    SecretDescriptorInvalid,
    SecretOwnerMismatch,
    SecretModeMismatch,
    SecretStorageChanged,
    CorruptPublicBundle,
    WrongSignerClass,
    IssuerKeyNotEnrolled,
    ProvisionerSignatureInvalid,
    CampaignMismatch,
    CurrentKeyInvalid,
    HistoryInvalid,
    CorruptSecretBytes,
    SecretPublicKeyMismatch,
}

#[derive(Debug)]
struct SidecarSigningKeyRejection {
    code: SidecarSigningKeyRejectionCode,
    detail: String,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum SidecarSigningKeyDisposition {
    Current,
    SupersededWithProvenance,
    Revoked,
}

struct VerifiedSidecarSigningKey {
    seed: Zeroizing<[u8; SIDECAR_SIGNING_KEY_SECRET_BYTES]>,
    campaign_id: String,
    current_key: TrustedBootstrapKey,
    superseded_keys: BTreeMap<String, TrustedBootstrapKey>,
    revoked_keys: BTreeMap<String, TrustedBootstrapKey>,
}

struct VerifiedSidecarSigningKeyHistory {
    superseded_keys: BTreeMap<String, TrustedBootstrapKey>,
    revoked_keys: BTreeMap<String, TrustedBootstrapKey>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
struct SidecarSigningKeyFileMetadata {
    device: u64,
    inode: u64,
    node_type: u32,
    uid: u32,
    gid: u32,
    permissions: u32,
    special_bits: u32,
    nlink: u64,
    size: u64,
    modified_seconds: i64,
    modified_nanoseconds: i64,
    changed_seconds: i64,
    changed_nanoseconds: i64,
}

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
enum HostPromotionLedgerRejectionCode {
    KindSelectedLedgerMismatch,
    LedgerFileIdentityMismatch,
    CrossLedgerReplay,
    CrossAnchorReplay,
    RunnerBootstrapLedgerSubstitution,
    EnrollmentRecipeMissing,
    EnrollmentRecipeForged,
    EnrollmentRecipeReordered,
    EnrollmentRecordMissing,
    EnrollmentRecordForged,
    EnrollmentRecordReordered,
    EnrollmentRootMissing,
    EnrollmentRootForged,
    EnrollmentRootReordered,
    EnrollmentReceiptMissing,
    EnrollmentReceiptForged,
    EnrollmentReceiptReordered,
    EnrollmentHeadMissing,
    EnrollmentHeadForged,
    EnrollmentHeadReordered,
    SuccessorGap,
    DuplicateSuccessor,
    OmittedSuccessor,
    StaleNonCurrentRoot,
    NullPriorReceiptAfterGenesis,
    NonNullGenesisReceipt,
    EnrollmentEpochSkipped,
    EnrollmentEpochRegressed,
    ReceiptSequenceSkipped,
    ReceiptSequenceRegressed,
    RecipeCarriesOwnReceiptOrHead,
    RecipeCarriesFutureReceiptOrHead,
    RunnerLedgerDomainSubstitution,
}

#[derive(Debug)]
struct HostPromotionLedgerRejection {
    code: HostPromotionLedgerRejectionCode,
    detail: String,
}

#[derive(Clone)]
struct HostPromotionLedgerReplay {
    kind: LongLivedRecipeKind,
    record_bytes: Vec<Vec<u8>>,
    observed_current_head: Value,
}

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
enum HostPromotionLedgerAcquisitionRejectionCode {
    OpenFailed,
    DescriptorInvalid,
    RegularFileRequired,
    MetadataChanged,
    ByteCountEofMismatch,
    DescriptorEofSizeMismatch,
    EmptyLedger,
    MalformedJsonlLine,
    KindPathMismatch,
}

#[derive(Debug)]
struct HostPromotionLedgerAcquisitionRejection {
    code: HostPromotionLedgerAcquisitionRejectionCode,
    detail: String,
}

#[derive(Clone, Debug, Eq, PartialEq)]
struct HostPromotionLedgerMetadata {
    device: u64,
    inode: u64,
    node_type: u32,
    uid: u32,
    gid: u32,
    mode: u32,
    nlink: u64,
    size: u64,
    modified_seconds: i64,
    modified_nanoseconds: i64,
    changed_seconds: i64,
    changed_nanoseconds: i64,
}

struct VerifiedHostPromotionLedgerChains {
    enrollment: VerifiedLongLivedEnrollmentRecipes,
}

struct CurrentHostPromotionLedgerArtifacts {
    record_bytes: [Vec<u8>; 3],
    roots: [Value; 3],
}

struct ParsedHostPromotionLedgerRecord {
    bytes: Vec<u8>,
    value: Value,
    recipe_bytes: Vec<u8>,
    recipe: Value,
    receipt: Value,
    resulting_head: Value,
}

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
enum HostPromotionAuthorityRejectionCode {
    RunnerSignatureMissing,
    HostWitnessSignatureMissing,
    RunnerKeyNotEnrolled,
    HostWitnessKeyNotEnrolled,
    SignatureRoleSubstitution,
    AdmissionAuthorityRoleMismatch,
    AdmissionAuthorityKeyRoleMismatch,
    AdmissionAuthorityKeyProofRoleMismatch,
    ProvisioningAnchorDomainDigestMismatch,
    ValidityWindowInverted,
    ValidityNotYetValid,
    ValidityExpired,
    AuthorityDigestMismatch,
    RunnerSignatureInvalid,
    HostWitnessSignatureInvalid,
    CampaignPromotionIntentMalformed,
    ExclusiveHostLeaseMalformed,
    CampaignPromotionIntentDigestMismatch,
    AuthorityIntentDigestMismatch,
    ExclusiveHostLeaseDigestMismatch,
    IntentExclusiveHostLeaseDigestMismatch,
    IntentRootGenerationAnchorMismatch,
    LeaseRootGenerationAnchorMismatch,
    LeaseHolderSubjectMismatch,
    AdmissionAuthorityKeyMalformed,
    AdmissionAuthorityKeyProofKeyMismatch,
    AdmissionAuthorityKeyProofInvalid,
    WitnessSchemaViolation,
    WitnessKeyNotEnrolled,
    WitnessSubjectNotEnrolled,
    WitnessHostIdentityMismatch,
    WitnessProvisioningAnchorDigestMismatch,
    WitnessIntentDigestMismatch,
    WitnessLeaseDigestMismatch,
    WitnessDigestMismatch,
    WitnessSignatureKeyNotEnrolled,
    WitnessSignatureInvalid,
    ValidityIntersectionEmpty,
    ValidityIntersectionMismatch,
}

#[derive(Debug)]
struct HostPromotionAuthorityRejection {
    code: HostPromotionAuthorityRejectionCode,
    detail: String,
}

struct VerifiedHostPromotionAuthoritySignatures {
    ledger_chains: VerifiedHostPromotionLedgerChains,
    authority_digest: String,
    /// The authority's decoded CampaignPromotionIntentV2 and ExclusiveHostPromotionLeaseV2. They
    /// passed their closed schemas and digest checks here, so later joins read these values instead
    /// of decoding the authority's byte fields again.
    intent_and_lease: VerifiedHostPromotionIntentAndLease,
}

struct VerifiedHostPromotionIntentAndLease {
    intent: Value,
    lease: Value,
}

#[derive(Debug)]
enum HostPromotionAuthorityVerificationRejection {
    ProvisioningAnchor(ProvisioningAnchorRejection),
    EnrollmentLedger(HostPromotionLedgerRejection),
    Authority(HostPromotionAuthorityRejection),
    TrustedClock(WireError),
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum RunnerLedgerId {
    Roster,
    Status,
    Session,
    ExportAudit,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum RunnerRecordKind {
    ChallengeAccepted,
    ChallengeRefused,
    RosterGenesis,
    RosterRotation,
    RunnerEnrollment,
    HostWitnessEnrollment,
    VerifierEnrollment,
    TrustStatus,
    ExportAudit,
}

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
enum RunnerLedgerRejectionCode {
    OpenFailed,
    DescriptorInvalid,
    RegularFileRequired,
    MetadataChanged,
    PhysicalEndOffsetMismatch,
    MalformedRecord,
    FileIdentityMismatch,
    FileIdentityDigestMismatch,
    HeadDigestMismatch,
    SequenceGap,
    SequenceDuplicate,
    SequenceRegression,
    LedgerIdMismatch,
    UnknownRecordKind,
    DuplicateAcceptance,
}

#[derive(Debug)]
struct RunnerLedgerRejection {
    code: RunnerLedgerRejectionCode,
    detail: String,
}

#[derive(Clone, Debug, Eq, PartialEq)]
struct RunnerLedgerMetadata {
    device: u64,
    inode: u64,
    node_type: u32,
    uid: u32,
    gid: u32,
    mode: u32,
    nlink: u64,
    size: u64,
    modified_seconds: i64,
    modified_nanoseconds: i64,
    changed_seconds: i64,
    changed_nanoseconds: i64,
}

#[derive(Clone, Debug)]
struct FirstAcceptedRunnerChallenge {
    bootstrap_epoch_id: String,
    carrier_bytes: Vec<u8>,
    receipt: RunnerLedgerReceiptV2,
    head: RunnerLedgerHeadV2,
}

#[derive(Clone, Debug, Eq, PartialEq)]
struct RunnerLedgerReceiptV2(Value);

#[derive(Clone, Debug, Eq, PartialEq)]
struct RunnerLedgerHeadV2(Value);

#[derive(Clone, Debug)]
struct RetainedRunnerCarrier {
    carrier_bytes: Vec<u8>,
    receipt: RunnerLedgerReceiptV2,
    head: RunnerLedgerHeadV2,
}

struct RunnerCarrierPointerV2 {
    carrier_sha256: Sha256,
    receipt: RunnerLedgerReceiptV2,
    head: RunnerLedgerHeadV2,
}

#[derive(Clone, Debug)]
struct VerifiedRunnerLedgerReplay {
    current_head: Value,
    first_accepted_challenges: BTreeMap<String, FirstAcceptedRunnerChallenge>,
    retained_carriers_by_sha256: BTreeMap<String, Vec<RetainedRunnerCarrier>>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum RunnerCarrierResolutionRejectionCode {
    MissingWitness,
    DuplicateDigestAlias,
    CarrierDigestMismatch,
    ReceiptMismatch,
    HeadMismatch,
}

#[derive(Debug)]
struct RunnerCarrierResolutionRejection {
    code: RunnerCarrierResolutionRejectionCode,
    detail: String,
}

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
enum AdmissionAuthorityReplayRejectionCode {
    OpenFailed,
    DescriptorInvalid,
    RegularFileRequired,
    OwnerMismatch,
    SpecialBitsPresent,
    LinkCountMismatch,
    UnstableFileIdentity,
    UnstableSnapshot,
    EmptySource,
    PhysicalEndOffsetMismatch,
    MalformedRecord,
    FileIdentityMismatch,
    SequenceGap,
    SequenceDuplicate,
    SequenceSuccessorOmitted,
    SequenceRegression,
    PreviousHeadMismatch,
    HeadDigestMismatch,
    GenesisReceiptNonNull,
    PriorReceiptNull,
    FenceTermSkipped,
    FenceTermRegressed,
}

#[derive(Debug)]
struct AdmissionAuthorityReplayRejection {
    code: AdmissionAuthorityReplayRejectionCode,
    detail: String,
}

#[derive(Clone, Debug, Eq, PartialEq)]
struct AdmissionAuthorityStableIdentity {
    device: u64,
    inode: u64,
    uid: u32,
    gid: u32,
    mode: u32,
    nlink: u64,
}

#[derive(Clone, Debug, Eq, PartialEq)]
struct AdmissionAuthorityMetadata {
    stable_identity: AdmissionAuthorityStableIdentity,
    node_type: u32,
    size: u64,
    modified_seconds: i64,
    modified_nanoseconds: i64,
}

struct RetainedAdmissionAuthorityRecord {
    record_bytes: Vec<u8>,
    receipt: Value,
    head: Value,
    position: Value,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum AdmissionRecordResolutionRejectionCode {
    MissingRecord,
    AmbiguousRecord,
    RecordDigestMismatch,
    ReceiptMismatch,
    HeadMismatch,
    PositionMismatch,
}

#[derive(Debug)]
struct AdmissionRecordResolutionRejection {
    code: AdmissionRecordResolutionRejectionCode,
    detail: String,
}

struct AdmissionRecordPointerV2 {
    record_sha256: Sha256,
    receipt: Value,
    head: Value,
    position: Value,
}

/// Capability proving a complete replay of the pinned admission-authority descriptor cut.
///
/// This type is intentionally private and non-`Clone`: callers cannot duplicate or synthesize the
/// authority represented by the exact replayed record, receipt, and resulting head chain. Every
/// verified historical record remains available for the separate pointer-resolution layer.
struct VerifiedAdmissionAuthorityReplay {
    current_receipt: Value,
    current_head: Value,
    latest_fence_term: u64,
    retained_records_by_sha256: BTreeMap<String, Vec<RetainedAdmissionAuthorityRecord>>,
}

/// The acceptance-layer fields projected into a verified bootstrap epoch.
///
/// Authority flows from verified acceptance evidence through the epoch into downstream authority
/// anchors. This deliberately narrow projection is not a full runner-carrier ledger witness.
struct AcceptedCarrierEpochProjectionV2 {
    carrier_bytes: Vec<u8>,
    campaign_id: String,
    connection_attempt_id: String,
    connection_challenge: [u8; 32],
}

struct AdmissionRecordRefV2 {
    record_bytes: Vec<u8>,
    record_sha256: Sha256,
    receipt: Value,
    head: Value,
    position: Value,
    record_kind: String,
}

struct ManifestAuthorityScope {
    scenario_id: String,
    universe: u64,
}

/// Semantic authority retained beside a byte-pinned manifest member.
///
/// Deferral postpones only semantic verification: every deferred member remains in the fixed
/// fifteen-member vector, and its digest remains in the fixed sixteen-digest vector that also
/// includes the local marker. Each deferred arm names the exact unlock condition from
/// `MANIFEST_MEMBER_DEFERRALS` so one dependency cannot silently discharge another.
enum ManifestMemberAuthorityProjection {
    VerifiedWithScope(ManifestAuthorityScope),
    VerifiedWithoutScope,
    SemanticallyDeferred(ManifestMemberDeferral),
}

struct VerifiedManifestAuthorityScope(ManifestAuthorityScope);

/// Roster records carry roster-policy authority only. Subject enrollments belong to the separate
/// enrollment/status family, so this projection deliberately has no enrollment arm.
struct RosterCarrierAuthorityProjection;

/// Enrollment/status records expose independent authority facets: an active trusted key and the
/// identity of the carrier whose full bytes enroll the host-witness subject.
struct StatusCarrierAuthorityProjection {
    active_trusted_key: Option<TrustedBootstrapKey>,
    host_witness_enrollment: bool,
}

/// The status history supplies the current enrolled operational signers. The EAD verifier keeps
/// these keys separate from roster control roots so evidence and authority-record signatures cannot
/// substitute for one another.
struct BootstrapEadSignerKeys<'a> {
    verifier: &'a TrustedBootstrapKey,
    host_witness: &'a TrustedBootstrapKey,
    admission_signer: &'a TrustedBootstrapKey,
}

struct CampaignLifecycleAuthorityProjection {
    admission_head_digest: Sha256,
}

struct VolumeHeadAuthorityProjection {
    scenario_id: String,
    universe: u64,
    pvc_uid: String,
    volume_handle: String,
    volume_generation: u64,
}

const MANIFEST_MEMBER_VECTOR_DOMAIN: &str = "cortexkit-chaos-aimock-manifest-member-vector/v2";

const ROSTER_VECTOR_DOMAIN: &str = "cortexkit-chaos-bootstrap-roster-vector/v2";

const MAX_BOOTSTRAP_ROSTER_CARRIER_BYTES: usize = 98_304;

const STATUS_VECTOR_DOMAIN: &str = "cortexkit-chaos-bootstrap-status-vector/v2";

const EAD_VECTOR_DOMAIN: &str = "cortexkit-chaos-aimock-ead-vector/v2";

const EAD_FRAME_CAPS: [usize; 12] = [
    64 * 1024,
    128 * 1024,
    64 * 1024,
    128 * 1024,
    96 * 1024,
    96 * 1024,
    96 * 1024,
    64 * 1024,
    128 * 1024,
    96 * 1024,
    192 * 1024,
    128 * 1024,
];

const TOKEN_REQUEST_OBSERVATION_DIGEST_DOMAIN: &str =
    "cortexkit-chaos-aimock-tokenrequest-observation-digest/v2";

const CREDENTIALLESS_ATTESTATION_DIGEST_DOMAIN: &str =
    "cortexkit-chaos-aimock-credentialless-executor-attestation-digest/v2";

const PRE_LEASE_EVIDENCE_DIGEST_DOMAIN: &str =
    "cortexkit-chaos-aimock-executor-pre-lease-admission-evidence-digest/v2";

const CREDENTIAL_LEASE_ISSUED_DIGEST_DOMAIN: &str =
    "cortexkit-chaos-admission-credential-unseal-lease-issued-record-digest/v2";

const CREDENTIAL_LEASE_CONSUMED_DIGEST_DOMAIN: &str =
    "cortexkit-chaos-admission-credential-unseal-lease-consumed-record-digest/v2";

const CREDENTIAL_RECEIVE_RELEASED_DIGEST_DOMAIN: &str =
    "cortexkit-chaos-admission-credential-receive-released-record-digest/v2";

const SECRET_FREE_DELIVERY_RECEIPT_DIGEST_DOMAIN: &str =
    "cortexkit-chaos-aimock-secret-free-delivery-receipt-digest/v2";

const POST_RELEASE_EVIDENCE_DIGEST_DOMAIN: &str =
    "cortexkit-chaos-aimock-executor-post-release-evidence-digest/v2";

const EXECUTOR_ADMISSION_PROOF_DIGEST_DOMAIN: &str =
    "cortexkit-chaos-aimock-executor-admission-proof-digest/v2";

const TOKEN_REQUEST_OBSERVATION_SIGNATURE_DOMAIN: &str =
    "cortexkit-chaos-aimock-tokenrequest-observation/v2";

const CREDENTIALLESS_ATTESTATION_SIGNATURE_DOMAIN: &str =
    "cortexkit-chaos-aimock-credentialless-executor-attestation/v2";

const PRE_LEASE_EVIDENCE_SIGNATURE_DOMAIN: &str =
    "cortexkit-chaos-aimock-executor-pre-lease-admission-evidence/v2";

const SECRET_FREE_DELIVERY_RECEIPT_SIGNATURE_DOMAIN: &str =
    "cortexkit-chaos-aimock-secret-free-delivery-receipt/v2";

const POST_RELEASE_EVIDENCE_SIGNATURE_DOMAIN: &str =
    "cortexkit-chaos-aimock-executor-post-release-evidence/v2";

const EXECUTOR_ADMISSION_PROOF_SIGNATURE_DOMAIN: &str =
    "cortexkit-chaos-aimock-executor-admission-proof/v2";

const EXECUTOR_EPOCH_ADMISSION_SIGNATURE_DOMAIN: &str =
    "cortexkit-chaos-admission-executor-epoch-admission/v2";

const CREDENTIAL_LEASE_ISSUED_SIGNATURE_DOMAIN: &str =
    "cortexkit-chaos-admission-credential-unseal-lease-issued/v2";

const CREDENTIAL_LEASE_CONSUMED_SIGNATURE_DOMAIN: &str =
    "cortexkit-chaos-admission-credential-unseal-lease-consumed/v2";

const CREDENTIAL_RECEIVE_RELEASED_SIGNATURE_DOMAIN: &str =
    "cortexkit-chaos-admission-credential-receive-released/v2";

const EAD_DURABLE_DECISION_SIGNATURE_DOMAIN: &str =
    "cortexkit-chaos-admission-ead-durable-decision/v2";

const CAMPAIGN_ADMITTED_SIGNATURE_DOMAIN: &str = "cortexkit-chaos-admission-campaign-admitted/v2";

const VOLUME_HEAD_VECTOR_DOMAIN: &str = "cortexkit-chaos-aimock-volume-head-vector/v2";

const RUNTIME_PROCESS_OBSERVATION_DIGEST_DOMAIN: &str =
    "cortexkit-chaos-runtime-process-observation-digest/v2";

const RUNNER_RUNTIME_OBSERVATION_SIGNATURE_DOMAIN: &str =
    "cortexkit-chaos-runner-runtime-observation/v2";

const SIDECAR_RUNTIME_OBSERVATION_SIGNATURE_DOMAIN: &str =
    "cortexkit-chaos-authority-sidecar-runtime-observation/v2";

const MAX_RUNTIME_PROCESS_OBSERVATION_BYTES: usize = 64 * 1024;

const HOST_BOOTSTRAP_BRANCH_WITNESS_DIGEST_DOMAIN: &str =
    "cortexkit-chaos-bootstrap-branch-witness-digest/v2";

const HOST_BOOTSTRAP_BRANCH_WITNESS_RUNNER_SIGNATURE_DOMAIN: &str =
    "cortexkit-chaos-bootstrap-branch-witness-runner/v2";

const HOST_BOOTSTRAP_BRANCH_WITNESS_HOST_SIGNATURE_DOMAIN: &str =
    "cortexkit-chaos-bootstrap-branch-witness-host-witness/v2";

const MAX_HOST_BOOTSTRAP_BRANCH_WITNESS_BYTES: usize = 192 * 1024;

const PRE_LOCK_SESSION_HELLO_DIGEST_DOMAIN: &str =
    "cortexkit-chaos-aimock-pre-lock-session-hello-digest/v2";

const PRE_LOCK_SESSION_HELLO_RUNNER_SIGNATURE_DOMAIN: &str =
    "cortexkit-chaos-aimock-pre-lock-runner-hello/v2";

const PRE_LOCK_SESSION_HELLO_HOST_WITNESS_SIGNATURE_DOMAIN: &str =
    "cortexkit-chaos-aimock-pre-lock-host-witness-hello/v2";

const MAX_PRE_LOCK_SESSION_HELLO_LIFECYCLE_BYTES: usize = 32 * 1024;

const BOOTSTRAP_FRAME_VECTOR_DOMAIN: &str = "cortexkit-chaos-aimock-bootstrap-frame-vector/v2";

const ROSTER_DIGEST_DOMAIN: &str = "cortexkit-chaos-bootstrap-roster-digest/v2";

const ROSTER_GENESIS_RECIPE_DIGEST_DOMAIN: &str =
    "cortexkit-chaos-bootstrap-roster-genesis-recipe-digest/v2";

const ROSTER_ROTATION_RECIPE_DIGEST_DOMAIN: &str =
    "cortexkit-chaos-bootstrap-roster-rotation-recipe-digest/v2";

const ROSTER_GENESIS_CAMPAIGN_CA_SIGNATURE_DOMAIN: &str =
    "cortexkit-chaos-bootstrap-roster-genesis-campaign-ca/v2";

const ROSTER_GENESIS_ADMISSION_SIGNER_SIGNATURE_DOMAIN: &str =
    "cortexkit-chaos-bootstrap-roster-genesis-admission-signer/v2";

const ROSTER_ROTATION_OLD_CAMPAIGN_CA_SIGNATURE_DOMAIN: &str =
    "cortexkit-chaos-bootstrap-roster-rotation-old-campaign-ca/v2";

const ROSTER_ROTATION_OLD_ADMISSION_SIGNER_SIGNATURE_DOMAIN: &str =
    "cortexkit-chaos-bootstrap-roster-rotation-old-admission-signer/v2";

const ROSTER_ROTATION_NEW_MARKER_CEREMONY_SIGNATURE_DOMAIN: &str =
    "cortexkit-chaos-bootstrap-roster-rotation-new-marker-ceremony/v2";
// Controller proofs of possession. They prove the recipe's controller key is held by whoever wrote
// the recipe; they are not authority signatures and count toward no roster threshold.
const ROSTER_GENESIS_CONTROLLER_POP_SIGNATURE_DOMAIN: &str =
    "cortexkit-chaos-bootstrap-roster-genesis-controller-pop/v2";

const ROSTER_ROTATION_NEW_CONTROLLER_POP_SIGNATURE_DOMAIN: &str =
    "cortexkit-chaos-bootstrap-roster-rotation-new-controller-pop/v2";

const CONTROL_ROOT_POLICY: &str = "CampaignControlRootsTwoOfTwoPlusNewMarkerCeremony/v2";

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum BootstrapEpochRejectionCode {
    ParserRejected,
    TerminalManifestMissing,
    SuccessorFrame,
    ManifestOwnDigest,
    ManifestFutureDigest,
    ManifestMemberCountBelowMinimum,
    ManifestMemberCountAboveMaximum,
    RosterCountBelowMinimum,
    RosterCountAboveMaximum,
    StatusCountBelowMinimum,
    StatusCountAboveMaximum,
    EadCountBelowMinimum,
    EadCountAboveMaximum,
    VolumeHeadCountBelowMinimum,
    VolumeHeadCountAboveMaximum,
    RuntimeObservationCountBelowMinimum,
    RuntimeObservationCountAboveMaximum,
    FixedFrameCountMismatch,
    FrameOrderMismatch,
    EadOrderMismatch,
    ManifestCountFieldMismatch,
    TransmittedMemberCountMismatch,
    ProjectionCountMismatch,
    EpochFrameCountMismatch,
    ConnectionInboundFrameCountMismatch,
    ManifestMemberVectorMismatch,
    RosterVectorMismatch,
    StatusVectorMismatch,
    EadVectorMismatch,
    VolumeHeadVectorMismatch,
    BootstrapFrameVectorMismatch,
}

#[derive(Debug)]
struct BootstrapEpochRejection {
    code: BootstrapEpochRejectionCode,
    detail: String,
}

#[derive(Clone)]
struct AccumulatedBootstrapFrame {
    frame_kind: String,
    registration_id: String,
    schema_id: String,
    encoding: String,
    frame_bytes: Vec<u8>,
    payload_bytes: Vec<u8>,
    payload_sha256: String,
    payload: Value,
}

/// Retains byte-level parser output without treating it as semantically verified.
/// Signature, roster, and local-descriptor checks must validate these frames before constructing
/// `VerifiedBootstrapEpoch`.
struct AccumulatedBootstrapEpochFrames {
    prior_frames: Vec<AccumulatedBootstrapFrame>,
    final_manifest_frame: Vec<u8>,
    final_manifest_payload: Vec<u8>,
    final_manifest_sha256: Sha256,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum BootstrapEpochFrameClass {
    ManifestMember,
    PreMarkerBundle,
    Roster,
    Status,
    Ead,
    PostAppendCarrier,
    VolumeHead,
    RuntimeObservation,
    Hello,
    Branch,
    Manifest,
}

const EAD_FRAME_ORDER: [&str; 12] = [
    "TokenRequestObservation",
    "CredentiallessAttestation",
    "ExecutorEpochAdmission",
    "PreLeaseEvidence",
    "CredentialLeaseIssued",
    "CredentialLeaseConsumed",
    "CredentialReceiveReleased",
    "SecretFreeDeliveryReceipt",
    "PostReleaseEvidence",
    "EadDurableDecision",
    "ExecutorAdmissionProof",
    "CampaignAdmitted",
];

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
enum ManifestMemberKind {
    ActiveCampaignMarker,
    CampaignProvenanceAdmission,
    ReleaseManifest,
    RuntimeImagePolicy,
    SourceLock,
    CheckoutRecordSet,
    ReviewedBrocaProvenance,
    ArtifactManifest,
    CapabilityManifest,
    ScenarioCatalog,
    WorkloadCatalog,
    HostWitnessManifest,
    SelectedValues,
    NetworkCompilerInput,
    NetworkAllowlist,
    NetworkForbidden,
}

#[cfg(test)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum BootstrapEpochAccumulatorVerdict {
    Accepted,
    Rejected(BootstrapEpochRejectionCode),
}

struct VerifiedBootstrapEpochAuthorityParts {
    current_controller: TrustedBootstrapKey,
    current_admission_signer: TrustedBootstrapKey,
    admission_signer_history: Vec<TrustedBootstrapKey>,
    accepted: AcceptedCarrierEpochProjectionV2,
    pre_marker_bundle: PreMarkerAuthorityBundleV2,
    manifest_members: [CanonicalBytesV2<
        CampaignManifestMemberV2,
        NormativeManifestMemberEncoding,
        ManifestMemberAuthorityProjection,
    >; 15],
    status_carriers: VerifiedBoundedVector<
        CanonicalBytesV2<
            BootstrapStatusCarrierV2,
            CanonicalJsonV2,
            StatusCarrierAuthorityProjection,
        >,
        6,
        12,
    >,
    volume_heads: VerifiedBoundedVector<
        CanonicalBytesV2<VolumeEnrollmentHeadV1, CanonicalJsonV2, VolumeHeadAuthorityProjection>,
        1,
        16,
    >,
    volume_head_digests: VerifiedBoundedVector<Sha256, 1, 16>,
    campaign_lifecycle: CanonicalBytesV2<
        AdmittedCampaignLifecycleV1TwoEntries,
        CanonicalJsonV2,
        CampaignLifecycleAuthorityProjection,
    >,
    hello: CanonicalBytesV2<
        PreLockSessionHelloV2,
        CanonicalJsonV2,
        VerifiedPreLockSessionHelloProjection,
    >,
}

struct StrictExactJsonV2Attestation;

struct ActiveCampaignMarkerV1SchemaAttestation;

/// Exact local marker bytes and their SHA-256 after one fixed-path descriptor read.
///
/// Only the descriptor verifier below mints this type. Its attestations record strict JSON and
/// `chaos.active-campaign-marker/v1` schema validation, while `active_marker_digest` retains the
/// digest computed from the same bytes retained in `exact_fixed_bytes`.
struct VerifiedLocalActiveCampaignMarker {
    exact_fixed_bytes: Vec<u8>,
    active_marker_digest: String,
    descriptor_observation: Value,
    strict_exact_json: StrictExactJsonV2Attestation,
    active_campaign_marker_v1_schema: ActiveCampaignMarkerV1SchemaAttestation,
    /// The current CampaignCa trust root, read from the same marker bytes.
    campaign_ca: MarkerCampaignCaKey,
    /// The current AdmissionSigner trust root, read from the same marker bytes.
    admission_signer: MarkerAdmissionSignerKey,
}

/// The CampaignCa public key exactly as the local marker states it.
///
/// The marker v1 schema carries no key ID or algorithm for the CampaignCa, so its canonical SPKI
/// encoding and that SPKI's SHA-256 are the whole binding. Any signature or roster root that claims
/// to be the current CampaignCa must carry these exact two values.
struct MarkerCampaignCaKey {
    spki_der_base64: String,
    spki_sha256: String,
}

/// The AdmissionSigner public key exactly as the local marker states it.
struct MarkerAdmissionSignerKey {
    key_id: String,
    spki_der_base64: String,
    spki_sha256: String,
}

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
enum ActiveCampaignMarkerRejectionCode {
    AlternatePath,
    OpenFailed,
    DescriptorNotReadOnly,
    DescriptorNotCloseOnExec,
    OwnerMismatch,
    RegularFileRequired,
    ModeMismatch,
    SpecialBitsPresent,
    LinkCountMismatch,
    SizeLimitExceeded,
    MetadataChanged,
    InvalidJson,
    DuplicateJsonKey,
    LoneSurrogate,
    SchemaViolation,
    ControlKeySpkiDigestMismatch,
}

#[derive(Debug)]
struct ActiveCampaignMarkerRejection {
    code: ActiveCampaignMarkerRejectionCode,
    detail: String,
}

#[derive(Clone, Debug, Eq, PartialEq)]
struct ActiveCampaignMarkerMetadata {
    device: u64,
    inode: u64,
    node_type: u32,
    uid: u32,
    gid: u32,
    permissions: u32,
    special_bits: u32,
    nlink: u64,
    size: u64,
    modified_seconds: i64,
    modified_nanoseconds: i64,
    changed_seconds: i64,
    changed_nanoseconds: i64,
}

const VERIFIED_JSON_MANIFEST_MEMBER_COUNT: usize = 10;

#[derive(Clone, Copy)]
struct ManifestMemberSpec {
    kind: ManifestMemberKind,
    registration_id: &'static str,
    schema_id: &'static str,
    encoding: &'static str,
    schema: &'static str,
    inclusive_cap: usize,
    canonical_json: bool,
}

const VERIFIED_JSON_MANIFEST_MEMBER_SPECS: [ManifestMemberSpec;
    VERIFIED_JSON_MANIFEST_MEMBER_COUNT] = [
    ManifestMemberSpec {
        kind: ManifestMemberKind::CampaignProvenanceAdmission,
        registration_id: "manifest-member.campaign-provenance-admission",
        schema_id: "chaos.campaign-provenance-admission/v1",
        encoding: "ExactSourceJson",
        schema: CAMPAIGN_PROVENANCE_ADMISSION_SCHEMA,
        inclusive_cap: 1_402_200,
        canonical_json: false,
    },
    ManifestMemberSpec {
        kind: ManifestMemberKind::ReleaseManifest,
        registration_id: "manifest-member.release-manifest",
        schema_id: "chaos.release-manifest/v1",
        encoding: "ExactSourceJson",
        schema: RELEASE_MANIFEST_SCHEMA,
        inclusive_cap: 256 * 1024,
        canonical_json: false,
    },
    ManifestMemberSpec {
        kind: ManifestMemberKind::RuntimeImagePolicy,
        registration_id: "manifest-member.runtime-image-policy",
        schema_id: "chaos.runtime-image-policy/v1",
        encoding: "ExactSourceJson",
        schema: RUNTIME_IMAGE_POLICY_SCHEMA,
        inclusive_cap: 256 * 1024,
        canonical_json: false,
    },
    ManifestMemberSpec {
        kind: ManifestMemberKind::SourceLock,
        registration_id: "manifest-member.source-lock",
        schema_id: "chaos.source-lock/v1",
        encoding: "ExactSourceJson",
        schema: SOURCE_LOCK_SCHEMA,
        inclusive_cap: 256 * 1024,
        canonical_json: false,
    },
    ManifestMemberSpec {
        kind: ManifestMemberKind::CheckoutRecordSet,
        registration_id: "manifest-member.checkout-record-set",
        schema_id: "chaos.checkout-record/v1",
        encoding: "ExactSourceJson",
        schema: CHECKOUT_RECORD_SCHEMA,
        inclusive_cap: 256 * 1024,
        canonical_json: false,
    },
    ManifestMemberSpec {
        kind: ManifestMemberKind::ArtifactManifest,
        registration_id: "manifest-member.artifact-manifest",
        schema_id: "chaos.artifact-manifest/v1",
        encoding: "ExactSourceJson",
        schema: ARTIFACT_MANIFEST_SCHEMA,
        inclusive_cap: 512 * 1024,
        canonical_json: false,
    },
    ManifestMemberSpec {
        kind: ManifestMemberKind::ScenarioCatalog,
        registration_id: "manifest-member.scenario-catalog",
        schema_id: "chaos.scenario-catalog/v1",
        encoding: "ExactSourceJson",
        schema: SCENARIO_CATALOG_SCHEMA,
        inclusive_cap: 256 * 1024,
        canonical_json: false,
    },
    ManifestMemberSpec {
        kind: ManifestMemberKind::WorkloadCatalog,
        registration_id: "manifest-member.workload-catalog",
        schema_id: "chaos.workload-catalog/v1",
        encoding: "ExactSourceJson",
        schema: WORKLOAD_CATALOG_SCHEMA,
        inclusive_cap: 256 * 1024,
        canonical_json: false,
    },
    ManifestMemberSpec {
        kind: ManifestMemberKind::HostWitnessManifest,
        registration_id: "manifest-member.host-witness-manifest",
        schema_id: "chaos.host-witness-manifest/v2",
        encoding: "CanonicalJson",
        schema: HOST_WITNESS_MANIFEST_SCHEMA,
        inclusive_cap: 256 * 1024,
        canonical_json: true,
    },
    ManifestMemberSpec {
        kind: ManifestMemberKind::NetworkCompilerInput,
        registration_id: "manifest-member.network-compiler-input",
        schema_id: "chaos.network-compiler-input/v1",
        encoding: "ExactSourceJson",
        schema: NETWORK_COMPILER_INPUT_SCHEMA,
        inclusive_cap: 512 * 1024,
        canonical_json: false,
    },
];

#[derive(Clone, Copy)]
struct ManifestMemberDeferral {
    kind: ManifestMemberKind,
    blocking_surface: &'static str,
}

// These manifest-member variants cannot produce a verified member here: the YAML variants require
// StrictYamlJsonDataV2, and the network-output variants require native-compiler result bytes that
// this path does not have. Caller-supplied JSON cannot replace those bytes.
const MANIFEST_MEMBER_DEFERRALS: [ManifestMemberDeferral; 5] = [
    ManifestMemberDeferral {
        kind: ManifestMemberKind::ReviewedBrocaProvenance,
        blocking_surface: "StrictYamlJsonDataV2 parser and CanonicalYaml serializer",
    },
    ManifestMemberDeferral {
        kind: ManifestMemberKind::CapabilityManifest,
        blocking_surface: "StrictYamlJsonDataV2 parser for ExactSourceYaml",
    },
    ManifestMemberDeferral {
        kind: ManifestMemberKind::SelectedValues,
        blocking_surface: "StrictYamlJsonDataV2 parser plus chart-selected values authority",
    },
    ManifestMemberDeferral {
        kind: ManifestMemberKind::NetworkAllowlist,
        blocking_surface: "native network compiler output bytes for semantic equality",
    },
    ManifestMemberDeferral {
        kind: ManifestMemberKind::NetworkForbidden,
        blocking_surface: "native network compiler complement bytes for semantic equality",
    },
];

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
enum ManifestMemberRejectionCode {
    MemberKindNotClosed,
    FrameBindingMismatch,
    InvalidJson,
    DuplicateJsonKey,
    LoneSurrogate,
    SchemaValidationFailure,
    PayloadDigestMismatch,
    CapExceeded,
    CanonicalJsonMismatch,
    SemanticValidationFailure,
    DuplicateMemberKind,
    RequiredMemberKindAbsent,
    LocalOnlyFramePresent,
}

#[derive(Debug)]
struct ManifestMemberRejection {
    code: ManifestMemberRejectionCode,
    member_kind: Option<ManifestMemberKind>,
    detail: String,
}

struct VerifiedManifestMember {
    kind: ManifestMemberKind,
    exact_bytes: CanonicalBytesV2<
        CampaignManifestMemberV2,
        NormativeManifestMemberEncoding,
        ManifestMemberAuthorityProjection,
    >,
    sha256: Sha256,
}

/// The fifteen byte-pinned transmitted members and their sixteen-element digest vector.
///
/// Ten members carry completed semantic verification. Five carry the exact deferral row that
/// explains why semantic verification is unavailable; their bytes and digests remain fixed just as
/// strictly as the completed members. The local marker is digest element zero and is returned
/// separately because downstream authority projection performs its own descriptor-backed read.
struct VerifiedJsonManifestMembers {
    local_marker: VerifiedLocalActiveCampaignMarker,
    transmitted: [VerifiedManifestMember; 15],
    manifest_member_digests: [Sha256; 16],
}

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
enum BootstrapTrustRosterRejectionCode {
    GenesisMarkerMismatch,
    GenesisRosterVersionMismatch,
    RosterPolicyMismatch,
    MissingCampaignCaSignature,
    MissingAdmissionSignerSignature,
    MissingOldCampaignCaSignature,
    MissingOldAdmissionSignerSignature,
    MissingNewMarkerCeremonySignature,
    MissingControllerPopSignature,
    MissingNewControllerPopSignature,
    DuplicateControlRootKey,
    ControlRootRoleSubstitution,
    MalformedControlRootSpki,
    ControlRootSpkiRoleMismatch,
    OldRosterOrMarkerMismatch,
    NewMarkerCeremonyMismatch,
    ControlRootAlgorithmMismatch,
    P256SignatureNotStrictDer,
    P256SignatureHighS,
    RsaPssSaltLengthMismatch,
    RsaModulusBelow3072Bits,
    RosterDigestMismatch,
    RecipeDigestMismatch,
    SignatureVerificationFailed,
    ForbiddenRosterPolicyEscape,
    GenesisCampaignCaMarkerMismatch,
    GenesisAdmissionSignerMarkerMismatch,
}

#[derive(Debug)]
struct BootstrapTrustRosterRejection {
    code: BootstrapTrustRosterRejectionCode,
    detail: String,
}

#[derive(Clone)]
struct VerifiedBootstrapControlRoot {
    key: TrustedBootstrapKey,
    spki_der_base64: String,
}

struct VerifiedBootstrapTrustRoster {
    roster_version: u64,
    active_marker_digest: String,
    roster_sha256: String,
    campaign_ca: VerifiedBootstrapControlRoot,
    admission_signer: VerifiedBootstrapControlRoot,
    admission_roots: Vec<VerifiedBootstrapControlRoot>,
    // The controller of the latest verified roster record only. Genesis sets it and each verified
    // rotation replaces it. Unlike `admission_roots`, no earlier controller is kept, because a
    // control envelope signed by a rotated-out controller must not verify. Read it through
    // `current_controller`.
    controller: VerifiedBootstrapControlRoot,
    carrier_sha256: String,
}

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
enum BootstrapEpochSemanticVectorFamily {
    Roster,
    Status,
    Ead,
    VolumeHead,
    RuntimeObservation,
}

struct BootstrapEpochSemanticVectorVerification {
    family: BootstrapEpochSemanticVectorFamily,
    epoch_field: &'static str,
}

// Every semantic vector family now has a verifier that validates every retained element. Volume-head
// authenticity comes only from the separately verified, dual-signed hello; its semantic verifier
// validates what those authenticated direct payload bytes say.
const VERIFIED_BOOTSTRAP_EPOCH_SEMANTIC_VECTOR_FAMILIES:
    [BootstrapEpochSemanticVectorVerification; 5] = [
    BootstrapEpochSemanticVectorVerification {
        family: BootstrapEpochSemanticVectorFamily::Roster,
        epoch_field: "roster_carriers",
    },
    BootstrapEpochSemanticVectorVerification {
        family: BootstrapEpochSemanticVectorFamily::Status,
        epoch_field: "status_carriers",
    },
    BootstrapEpochSemanticVectorVerification {
        family: BootstrapEpochSemanticVectorFamily::Ead,
        epoch_field: "ead_frames",
    },
    BootstrapEpochSemanticVectorVerification {
        family: BootstrapEpochSemanticVectorFamily::VolumeHead,
        epoch_field: "volume_heads",
    },
    BootstrapEpochSemanticVectorVerification {
        family: BootstrapEpochSemanticVectorFamily::RuntimeObservation,
        epoch_field: "runtime_observations",
    },
];

const DEFERRED_BOOTSTRAP_EPOCH_SEMANTIC_VECTOR_FAMILIES:
    [BootstrapEpochSemanticVectorVerification; 0] = [];

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
enum BootstrapVolumeHeadVectorRejectionCode {
    CardinalityBelowMinimum,
    CardinalityAboveMaximum,
    VectorLengthMismatch,
    FrameKindMismatch,
    SchemaRouteMismatch,
    EncodingMismatch,
    NonCanonicalPayload,
    ElementDigestMismatch,
    MissingRequiredField,
    UnknownProperty,
    SchemaViolation,
    SequenceInvalid,
    VolumeGenerationInvalid,
    SequenceGap,
    PriorDigestMismatch,
    MissingPredecessor,
    Reordered,
    CampaignIdMismatch,
    ScenarioIdMismatch,
    UniverseMismatch,
    PvcUidMismatch,
    VolumeHandleMismatch,
    ProvisioningRecordDigestMismatch,
    ActiveMarkerDigestMismatch,
    VolumeGenerationRegression,
    EverEnrolledRegression,
    ReceiptNullabilityInvalid,
    ReceiptHeadMismatch,
    AuthorityHeadRegression,
    EpisodesHeadRegression,
    CommandsHeadRegression,
    AuditHeadRegression,
}

#[derive(Debug)]
struct BootstrapVolumeHeadVectorRejection {
    code: BootstrapVolumeHeadVectorRejectionCode,
    detail: String,
}

struct UnverifiedBootstrapVolumeHeadVectors<'a> {
    heads: Vec<&'a AccumulatedBootstrapFrame>,
    digests: Vec<String>,
}

struct VerifiedBootstrapVolumeHeadVectors {
    volume_heads: VerifiedBoundedVector<
        CanonicalBytesV2<VolumeEnrollmentHeadV1, CanonicalJsonV2, VolumeHeadAuthorityProjection>,
        1,
        16,
    >,
    volume_head_digests: VerifiedBoundedVector<Sha256, 1, 16>,
}

struct VolumeHeadJournalSnapshot {
    journal_id: String,
    file_identity: Value,
    sequence: u64,
    end_offset: u64,
    head_digest: String,
}

const VOLUME_HEAD_REQUIRED_FIELDS: [&str; 26] = [
    "schemaVersion",
    "tag",
    "campaignId",
    "scenarioId",
    "universe",
    "pvcUid",
    "volumeHandle",
    "volumeGeneration",
    "everEnrolled",
    "authorityReceipt",
    "authorityHead",
    "episodesReceipt",
    "episodesHead",
    "commandsReceipt",
    "commandsHead",
    "auditReceipt",
    "auditHead",
    "immutableBundleRoot",
    "ingressBodyRoot",
    "handlerClosureRoot",
    "episodeBoundaryRoot",
    "provisioningRecordDigest",
    "activeMarkerDigest",
    "admissionHeadDigest",
    "sequence",
    "priorDigest",
];

#[cfg(test)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum BootstrapVolumeHeadVectorVerdict {
    Accepted,
    Rejected(BootstrapVolumeHeadVectorRejectionCode),
}

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
enum BootstrapEadVectorRejectionCode {
    FrameCountBelowTwelve,
    FrameCountAboveTwelve,
    VectorLengthMismatch,
    ElementDigestMismatch,
    FrameKindMismatch,
    T10FramePresent,
    SchemaRouteMismatch,
    CapExceeded,
    RecipeSchemaInvalid,
    RecipeDigestMismatch,
    VerifierSignatureInvalid,
    HostWitnessSignatureInvalid,
    EnrolledVerifierSignatureInvalid,
    AdmissionSignerSignatureInvalid,
    AdmissionRecordResolutionInvalid,
    PreMarkerPointerMismatch,
    T9AdmissionHeadMismatch,
    NestedBundleWitness,
    FutureCutReference,
    PostAppendCarrierInvalid,
}

#[derive(Debug)]
struct BootstrapEadVectorRejection {
    code: BootstrapEadVectorRejectionCode,
    detail: String,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum BootstrapEadCut {
    T0,
    T1,
    T2,
    T3,
    T4,
    T5,
    T6,
    T7,
    T8,
    T9,
    T11,
    T12,
}

struct UnverifiedBootstrapEadVectors<'a> {
    frames: Vec<&'a AccumulatedBootstrapFrame>,
    digests: Vec<String>,
    post_append_carriers: Vec<&'a AccumulatedBootstrapFrame>,
    hello: Option<&'a AccumulatedBootstrapFrame>,
}

struct VerifiedEadAdmissionRecord {
    reference: VerifiedAdmissionRecordRefV2,
    campaign_lifecycle: Option<
        CanonicalBytesV2<
            AdmittedCampaignLifecycleV1TwoEntries,
            CanonicalJsonV2,
            CampaignLifecycleAuthorityProjection,
        >,
    >,
}

struct VerifiedBootstrapEadVectors {
    ead_frames:
        [CanonicalBytesV2<BootstrapEadFrameV2, CanonicalJsonV2, VerifiedBootstrapEadFrame>; 12],
    ead_frame_digests: [Sha256; 12],
    durable_decision: VerifiedAdmissionRecordRefV2,
    campaign_admitted: VerifiedAdmissionRecordRefV2,
    campaign_lifecycle: CanonicalBytesV2<
        AdmittedCampaignLifecycleV1TwoEntries,
        CanonicalJsonV2,
        CampaignLifecycleAuthorityProjection,
    >,
}

#[cfg(test)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum BootstrapEadVectorVerdict {
    Accepted,
    Rejected(BootstrapEadVectorRejectionCode),
}

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
enum BootstrapRosterCarrierVectorRejectionCode {
    CardinalityBelowMinimum,
    CardinalityAboveMaximum,
    VectorLengthMismatch,
    ElementDigestMismatch,
    FrameClassMismatch,
    SchemaRouteMismatch,
    CapExceeded,
}

#[derive(Debug)]
struct BootstrapRosterCarrierVectorRejection {
    code: BootstrapRosterCarrierVectorRejectionCode,
    detail: String,
}

#[derive(Debug)]
enum BootstrapRosterCarrierVerificationRejection {
    Vector(BootstrapRosterCarrierVectorRejection),
    TrustRoster(BootstrapTrustRosterRejection),
}

struct UnverifiedBootstrapRosterCarrierVectors<'a> {
    carriers: Vec<&'a AccumulatedBootstrapFrame>,
    digests: Vec<String>,
}

struct VerifiedBootstrapRosterCarrierVectors {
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
    final_roster: VerifiedBootstrapTrustRoster,
}

struct BootstrapTrustRosterLocalAnchors<'a> {
    active_marker: &'a VerifiedLocalActiveCampaignMarker,
    marker_ceremony_key: &'a TrustedBootstrapKey,
}

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
enum BootstrapStatusCarrierVectorRejectionCode {
    CardinalityBelowMinimum,
    CardinalityAboveMaximum,
    VectorLengthMismatch,
    ElementDigestMismatch,
    FrameClassMismatch,
    SchemaRouteMismatch,
    AdmissionRootSignatureMissing,
    AdmissionRootSignatureInvalid,
    RecipeSchemaInvalid,
    RecipeDigestMismatch,
    SubjectRoleMismatch,
    SubjectKeyInvalid,
    ActivationAuthorityInvalid,
    PopWitnessInvalid,
    PopDigestMismatch,
    PopSignatureInvalid,
    HostWitnessEnrollmentMissing,
    HostWitnessEnrollmentDuplicate,
    CapExceeded,
}

#[derive(Debug)]
struct BootstrapStatusCarrierVectorRejection {
    code: BootstrapStatusCarrierVectorRejectionCode,
    detail: String,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum BootstrapStatusRecipeArm {
    TrustStatus,
    RunnerEnrollment,
    HostWitnessEnrollment,
    VerifierEnrollment,
}

struct UnverifiedBootstrapStatusCarrierVectors<'a> {
    carriers: Vec<&'a AccumulatedBootstrapFrame>,
    digests: Vec<String>,
}

struct VerifiedBootstrapStatusCarrierVectors {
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
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum RuntimeObservationArm {
    Runner,
    Sidecar,
}

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
enum BootstrapRuntimeObservationRejectionCode {
    CardinalityBelowMinimum,
    CardinalityAboveMaximum,
    VectorLengthMismatch,
    FrameKindMismatch,
    SchemaRouteMismatch,
    EncodingMismatch,
    CapExceeded,
    NonCanonicalPayload,
    ElementDigestMismatch,
    MissingRequiredField,
    UnknownProperty,
    SchemaViolation,
    ArmCoverageInvalid,
    ObserverRoleMismatch,
    SubjectRoleMismatch,
    ArchitectureMismatch,
    RunnerNullabilityInvalid,
    SidecarNullabilityInvalid,
    RuntimeObservationDigestMismatch,
    HostWitnessKeyNotEnrolledOrWrongRole,
    HostWitnessSignatureInvalid,
}

#[derive(Debug)]
struct BootstrapRuntimeObservationRejection {
    code: BootstrapRuntimeObservationRejectionCode,
    detail: String,
}

struct UnverifiedBootstrapRuntimeObservations<'a> {
    observations: Vec<&'a AccumulatedBootstrapFrame>,
    payload_digests: Vec<String>,
}

struct VerifiedBootstrapRuntimeObservations {
    runtime_observations: [CanonicalBytesV2<
        RuntimeProcessObservationV2,
        CanonicalJsonV2,
        VerifiedBootstrapRuntimeObservation,
    >; 2],
    runner_runtime_observation_sha256: Sha256,
    sidecar_runtime_observation_sha256: Sha256,
}

const RUNTIME_OBSERVATION_REQUIRED_FIELDS: [&str; 15] = [
    "schemaVersion",
    "tag",
    "arm",
    "campaign",
    "observerAuthority",
    "challenge",
    "subject",
    "architecture",
    "process",
    "podUid",
    "canonicalContainerId",
    "imageManifestSha256",
    "validity",
    "runtimeObservationSha256",
    "hostWitnessSignature",
];

#[cfg(test)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum BootstrapRuntimeObservationVerdict {
    Accepted,
    Rejected(BootstrapRuntimeObservationRejectionCode),
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum BootstrapBranchKind {
    Genesis,
    Supersession,
}

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
enum BootstrapBranchWitnessRejectionCode {
    CardinalityBelowMinimum,
    CardinalityAboveMaximum,
    VectorLengthMismatch,
    FrameKindMismatch,
    SchemaRouteMismatch,
    EncodingMismatch,
    CapExceeded,
    NonCanonicalPayload,
    ElementDigestMismatch,
    BranchKindInvalid,
    MissingRequiredField,
    UnknownProperty,
    SchemaViolation,
    BranchDigestMismatch,
    RunnerKeyNotEnrolledOrWrongRole,
    HostWitnessKeyNotEnrolledOrWrongRole,
    RunnerSignatureInvalid,
    HostWitnessSignatureInvalid,
    EnrollmentStatusResolutionInvalid,
    AdmissionRecordResolutionInvalid,
    AdmissionRecordSignatureInvalid,
    BranchAuthorityMismatch,
}

#[derive(Debug)]
struct BootstrapBranchWitnessRejection {
    code: BootstrapBranchWitnessRejectionCode,
    detail: String,
}

struct UnverifiedBootstrapBranchWitnesses<'a> {
    frames: Vec<&'a AccumulatedBootstrapFrame>,
    payload_digests: Vec<String>,
}

struct VerifiedBootstrapBranchWitness {
    branch: CanonicalBytesV2<
        HostBootstrapBranchWitnessV2,
        CanonicalJsonV2,
        VerifiedBootstrapBranchWitnessProjection,
    >,
    branch_sha256: Sha256,
}

struct ResolvedBranchStatusAuthority {
    subject_role: String,
    subject: Value,
    subject_key: Value,
    enrollment_id: Value,
    campaign: Value,
    enrollment_pointer: Value,
    enrollment: Value,
    status: Value,
}

struct ResolvedBranchAdmission {
    record: Value,
    action: Value,
}

#[cfg(test)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum BootstrapBranchWitnessVerdict {
    Accepted,
    Rejected(BootstrapBranchWitnessRejectionCode),
}

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
enum PreLockSessionHelloRejectionCode {
    FrameBindingInvalid,
    AcceptedCarrierDuplicated,
    EadCarrierDuplicated,
    RuntimeCarrierDuplicated,
    CampaignLifecycleInvalid,
    CampaignLifecycleCapExceeded,
    SelfDigestMismatch,
    RunnerSignatureInvalid,
    HostWitnessSignatureInvalid,
    RunnerKeyNotEnrolledOrWrongRole,
    HostWitnessKeyNotEnrolledOrWrongRole,
    SignersNotDistinct,
    RosterCountMismatch,
    StatusCountMismatch,
    EadCountMismatch,
    VolumeHeadCountMismatch,
    RosterVectorMismatch,
    StatusVectorMismatch,
    EadVectorMismatch,
    EadFrameDigestCountMismatch,
    EadFrameDigestMismatch,
    VolumeHeadVectorMismatch,
    CurrentVolumeHeadMismatch,
}

#[derive(Debug)]
struct PreLockSessionHelloRejection {
    code: PreLockSessionHelloRejectionCode,
    detail: String,
}

struct VerifiedPreLockSessionHello {
    hello: CanonicalBytesV2<
        PreLockSessionHelloV2,
        CanonicalJsonV2,
        VerifiedPreLockSessionHelloProjection,
    >,
    volume_head_count: usize,
    volume_head_vector_sha256: Sha256,
    current_volume_head_sha256: Sha256,
    runner_runtime_observation_sha256: Sha256,
    sidecar_runtime_observation_sha256: Sha256,
}

#[derive(Clone, Copy)]
enum DuplicatedHelloCarrier {
    Accepted,
    Ead,
    Runtime,
}

#[cfg(test)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum PreLockSessionHelloVerdict {
    Accepted,
    Rejected(PreLockSessionHelloRejectionCode),
}

#[cfg(test)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum BootstrapStatusCarrierVectorVerdict {
    Accepted,
    Rejected(BootstrapStatusCarrierVectorRejectionCode),
}

#[cfg(test)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum BootstrapTrustRosterVerdict {
    Accepted,
    Rejected(BootstrapTrustRosterRejectionCode),
}

#[cfg(test)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum BootstrapRosterCarrierVectorVerdict {
    Accepted,
    Rejected(BootstrapRosterCarrierVectorRejectionCode),
    TrustRosterRejected(BootstrapTrustRosterRejectionCode),
}

#[derive(Clone, Copy)]
struct RequiredStoreOwner {
    uid: u32,
    gid: u32,
}

struct DirectoryCapability {
    descriptor: File,
    parent: File,
    entry_name: CString,
    role: &'static str,
    device: u64,
    inode: u64,
}

struct FixedDirectoryCapabilities {
    command_bundle_parent: DirectoryCapability,
    command_bundles: DirectoryCapability,
    ingress_bodies: DirectoryCapability,
    quarantine: DirectoryCapability,
    owner: RequiredStoreOwner,
}

struct ReceiverLockGuard {
    descriptor: File,
    root_directory: File,
    device: u64,
    inode: u64,
    owner: RequiredStoreOwner,
    created: bool,
}

const SIDECAR_SESSION_ANCHOR_ENTRY: &str = "runner-session-anchor.v1.json";

const SIDECAR_SESSION_ANCHOR_SCHEMA: &str = "chaos.aimock-sidecar-session-checkpoint/v2";

const SIDECAR_SESSION_ANCHOR_SIGNATURE_DOMAIN: &str =
    "cortexkit-chaos-aimock-sidecar-anchor-signing-key-session-checkpoint/v2";

const MAX_SIDECAR_SESSION_ANCHOR_BYTES: usize = 16 * 1024;

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
enum SidecarSessionAnchorRejectionCode {
    MissingRetainedAnchor,
    GenesisAlreadyEstablished,
    CampaignMismatch,
    WrongSignerClass,
    SigningKeyNotEnrolled,
    RevokedSigningKey,
    CountersignatureInvalid,
    CorruptAnchorBytes,
    StorageInvalid,
    PersistenceFailed,
    AnchorDoesNotAdvance,
    SigningAuthorityMismatch,
    FileIdentityChanged,
}

#[derive(Debug)]
struct SidecarSessionAnchorRejection {
    code: SidecarSessionAnchorRejectionCode,
    detail: String,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct SidecarSessionAnchorStoreIdentity {
    device: u64,
    inode: u64,
}

struct SidecarSessionAnchorStore {
    directory: File,
    identity: SidecarSessionAnchorStoreIdentity,
    owner: RequiredStoreOwner,
}

#[derive(Clone)]
struct SidecarSessionAnchorAuthority {
    current_key: TrustedBootstrapKey,
    superseded_keys: BTreeMap<String, TrustedBootstrapKey>,
    revoked_keys: BTreeMap<String, TrustedBootstrapKey>,
}

struct ExplicitSessionGenesisCeremony {
    campaign_id: String,
}

#[derive(Debug)]
struct ExplicitSessionGenesisWitness {
    campaign_id: String,
    store_identity: SidecarSessionAnchorStoreIdentity,
}

#[derive(Clone, Debug)]
struct VerifiedRetainedSessionAnchor {
    campaign_id: String,
    runner_session_head: Value,
    signer_key_id: String,
    signer_spki_sha256: String,
    signer_disposition: SidecarSigningKeyDisposition,
    exact_bytes: Vec<u8>,
    store_identity: SidecarSessionAnchorStoreIdentity,
}

#[derive(Debug)]
enum SessionAnchorReplayStart {
    Genesis(ExplicitSessionGenesisWitness),
    Retained(VerifiedRetainedSessionAnchor),
}

#[derive(Debug)]
struct DurableSessionAnchorAcknowledgement {
    retained: VerifiedRetainedSessionAnchor,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum ReceiverConnectionHistory {
    FirstConnection,
    Established,
}

struct PreBootstrapReceiverStore {
    store_root: VerifiedStoreDirectory,
    receiver_lock: ReceiverLockGuard,
    session_anchor_store: SidecarSessionAnchorStore,
    owner: RequiredStoreOwner,
    connection_history: ReceiverConnectionHistory,
}

struct InheritedFdProcessHardeningProof {
    sidecar_process: Value,
    held_receiver_lock_evidence: Value,
    store_mount_identity: Value,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct LockObservation {
    lock_type: libc::c_short,
    owner_pid: libc::pid_t,
}

#[cfg(target_os = "linux")]
const RECEIVER_FDINFO_CAPACITY: usize = 64 * 1024;

trait TrustedMonotonicClock {
    fn boot_id(&self) -> Result<String, WireError>;
    fn now_boottime(&self) -> Result<u64, WireError>;
}

struct LinuxBoottimeClock;

#[derive(Clone, Debug, Eq, PartialEq)]
struct ValidityWindow {
    boot_id: String,
    not_before: u64,
    expires_at: u64,
}

#[derive(Clone, Debug, Eq, PartialEq)]
struct ObservedFrame {
    payload: Vec<u8>,
    value: Value,
    schema: V3Schema,
    receipt: StoreAppendReceipt,
}

#[derive(Clone, Debug, Eq, PartialEq)]
struct JournalReplay {
    frames: Vec<ObservedFrame>,
}

#[derive(Debug)]
enum CompletedStoreReplayRejection {
    ReplayIncomplete(WireError),
    HeadVectorMismatch(&'static str),
}

struct CompletedStoreReplay {
    journals: BTreeMap<&'static str, JournalReplay>,
}

struct StoreJournals {
    authority: NativeStoreJournal,
    episodes: NativeStoreJournal,
    commands: NativeStoreJournal,
    audit: NativeStoreJournal,
    replay: BTreeMap<&'static str, JournalReplay>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum AuthorityRecordKind {
    NoPriorEnrollment,
    ReceiverSuperseded,
    ReceiverEnrollment,
    StoreReplayHeadReceipt,
    VolumeEnrollmentHeadAcknowledged,
    ProcessActivation,
    FreshnessHead,
    FreshnessLeaseAdmitted,
    Revocation,
    SafePrefixRecoveryCompleted,
    AuthorityReadiness,
}

struct ParsedAuthorityRecord {
    kind: AuthorityRecordKind,
    encoded_payload: Vec<u8>,
    inner: Value,
}

const V3_LIFECYCLE_ED25519_ONLY_REJECTION: &str = "V3LifecycleEnvelopeEd25519Only";

#[derive(Clone)]
struct VerifiedStoreReplayHeadReceipt {
    envelope: Vec<u8>,
    payload: Value,
    append_receipt: StoreAppendReceipt,
}

struct ReplayedLifecycle {
    phase: LiveAuthorityLifecyclePhase,
    current_start: Option<AuthorityRecordKind>,
    current_start_payload: Option<Value>,
    receiver_key: Option<TrustedBootstrapKey>,
    enrollment: Option<(Vec<u8>, StoreAppendReceipt)>,
    store_replay: Option<VerifiedStoreReplayHeadReceipt>,
    volume_acknowledgement: Option<(Vec<u8>, StoreAppendReceipt)>,
    activation: Option<(Vec<u8>, StoreAppendReceipt)>,
    freshness: Option<(Vec<u8>, StoreAppendReceipt, ValidityWindow)>,
    recovery_seal: Option<StoreAppendReceipt>,
    readiness: Option<(Vec<u8>, StoreAppendReceipt, ValidityWindow)>,
    revocation: Option<(Vec<u8>, StoreAppendReceipt, Value)>,
    revoked: bool,
    leases: freshness_lease::FreshnessLeaseState,
}

struct PlannedRepair {
    repair_id: String,
    kind: String,
    element: Value,
    dependency: Option<String>,
}

struct RecoveryPlan {
    bytes: Vec<u8>,
    value: Value,
    repairs: Vec<PlannedRepair>,
}

struct PerformedJournalEffect {
    receipt: StoreAppendReceipt,
    append_expectation: Value,
}

enum PerformedEffect {
    Journal(PerformedJournalEffect),
    Filesystem(PerformedFilesystemEffect),
}

struct PerformedFilesystemEffect {
    operation_id: String,
    process_activation_digest: String,
    mutation: String,
    pre_entries: Vec<Value>,
    post_entries: Vec<Value>,
    required_fsync_plan: Vec<Value>,
    required_fsync_receipts: Vec<Value>,
}

struct PerformedRepair {
    repair_id: String,
    intent_receipt: StoreAppendReceipt,
    effect: Option<PerformedEffect>,
}

struct RecoveryExecution {
    plan: RecoveryPlan,
    plan_receipt: StoreAppendReceipt,
    next_repair: usize,
    completed_effect_receipts: BTreeMap<String, StoreAppendReceipt>,
    completion_receipts: Vec<StoreAppendReceipt>,
    completion_entries: Vec<Value>,
    inventories: BTreeMap<String, (StoreAppendReceipt, Value)>,
    poisoned: bool,
}

struct DirectorySnapshot {
    identity: Value,
    entries: Vec<Value>,
}

struct NonceEvidenceProjection {
    schema: V3Schema,
    request_target_field: &'static str,
    request_payload_field: &'static str,
    result_target_field: &'static str,
    result_payload_field: &'static str,
}

#[derive(Zeroize, ZeroizeOnDrop)]
struct ReceiverSecret {
    seed: Zeroizing<[u8; 32]>,
    receiver_id: String,
    receiver_incarnation: String,
    enrollment_id: String,
    key_id: String,
    spki_sha256: String,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum ControllerSignatureRejectionCode {
    ContextNotCurrent,
    EnvelopeSchema,
    PayloadType,
    SignerRole,
    PayloadEncoding,
    PayloadDigest,
    ControllerKeyId,
    ControllerSpki,
    SignatureEncoding,
    Signature,
    ActionSchema,
}

#[derive(Debug)]
struct ControllerSignatureRejection {
    code: ControllerSignatureRejectionCode,
    detail: String,
}

/// Signature evidence only; a valid controller signature does not authorize an action.
/// Authorization must compare the action's declared scope, enrollment, activation and lease
/// with independently verified live sidecar state before any command is dispatched.
/// No live source exists yet for phaseAdmissionSha256, the action's phase-admission evidence.
/// Lease bytes are retained, but the action's signingFreshnessLeaseDigest is not yet joined to them.
/// signingAdmissionHeadDigest must equal the retained campaign admission checksum (admissionHeadDigest).
/// This type cannot perform those action-to-authority checks or execute a command.
struct ControllerSignedActionIdentity {
    action_identity: Value,
    envelope_sha256: String,
    payload_sha256: String,
    controller_key_id: String,
    controller_spki_sha256: String,
    controller_spki_der: Vec<u8>,
}

struct AuthorityContext {
    receiver_secret: ReceiverSecret,
    roots: VerifiedAuthorityAnchors,
    hardening: InheritedFdProcessHardeningProof,
    store_root: VerifiedStoreDirectory,
    receiver_lock: ReceiverLockGuard,
    directories: FixedDirectoryCapabilities,
    journals: StoreJournals,
    lifecycle: ReplayedLifecycle,
    clock: Box<dyn TrustedMonotonicClock + Send + Sync>,
    receiver_enrollment_digest: String,
    process_activation_digest: String,
    freshness_head_digest: String,
    admission_head_digest: String,
    volume_enrollment_head_digest: String,
    readiness_receipt: StoreAppendReceipt,
    validity: ValidityWindow,
    revoked: bool,
}

struct AuthorityUse<'a> {
    context: &'a AuthorityContext,
}

struct AuthorityReady {
    context: AuthorityContext,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum ReceiverKeyPublicationRejectionCode {
    SecondPublication,
    PublicationAfterEnrollment,
    IdentityUnavailable,
    ConnectionBindingMismatch,
    FrameInvalid,
    PossessionSignatureInvalid,
    TransportFailure,
}

#[derive(Debug)]
struct ReceiverKeyPublicationRejection {
    code: ReceiverKeyPublicationRejectionCode,
    detail: String,
}

const RUNNER_LIFECYCLE_EVENT_MAX_BYTES: usize = 1024 * 1024;

const VOLUME_ENVELOPE_PAYLOAD_DIGEST_MISMATCH: &str =
    "signed volume envelope payloadSha256 differs from its decoded payload";

const VOLUME_PAYLOAD_ANCHOR_MISMATCH: &str =
    "signed volume envelope payload digest differs from bootstrap volume payload digest";

const SUPERSESSION_EAD_ANCHOR_MISMATCH: &str =
    "receiver supersession EAD binding differs from bootstrap authority";

const SUPERSESSION_EAD_DECISION_MISMATCH: &str =
    "receiver supersession EAD decision differs from campaign EAD decision";

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum RunnerLifecycleAdmissionRejectionCode {
    TransportFailure,
    EventEnvelopeInvalid,
    SequenceMismatch,
    PayloadEncodingInvalid,
    PayloadLengthMismatch,
    PayloadDigestMismatch,
    PayloadLimitExceeded,
    EmbeddedVolumeEnvelopeMalformed,
    VolumePayloadAnchorMismatchQuarantined,
    SupersessionEadAnchorMismatch,
    SupersessionEadDecisionMismatch,
    LifecycleRecordRejected,
    VolumeHeadWrongSigner,
    VolumeHeadDigestOrReceiptMismatch,
    VolumeHeadSequenceOrPriorDigestViolation,
    VolumeHeadPhaseIllegalArrival,
    ProcessActivationWrongSigner,
    ProcessActivationDigestOrReceiptMismatch,
    ProcessActivationPhaseIllegalArrival,
    FreshnessHeadWrongSigner,
    FreshnessHeadDigestOrReceiptMismatch,
    FreshnessHeadSequenceOrPriorDigestViolation,
    FreshnessHeadPhaseIllegalArrival,
    ReceiverKeyPublicationRejected,
    ReadinessTransitionRejected,
    OperationalEventUnavailable,
    FreshnessLeaseWrapperMalformed,
    FreshnessLeaseWrongSigner,
    FreshnessLeaseJoinMismatch,
    FreshnessLeaseOutsideValidity,
    FreshnessLeaseNotBeforeRegression,
    FreshnessLeasePhaseDeferred,
    FreshnessLeasePendingDiscarded,
    FreshnessLeasePhaseIllegalArrival,
    FreshnessLeaseNotAdmitted,
    FreshnessLeaseExpired,
}

#[derive(Debug)]
struct RunnerLifecycleAdmissionRejection {
    code: RunnerLifecycleAdmissionRejectionCode,
    detail: String,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum RunnerLifecycleEventKind {
    FreshnessHead,
    FreshnessLeaseDelivery,
    Revocation,
    VolumeEnrollmentHead,
    ReceiverSupersession,
    ClientDeathAttested,
    ClientReplacementEligibility,
    GenesisNoPriorEnrollment,
    ReceiverEnrollment,
    ProcessActivation,
}

#[derive(Debug)]
struct RunnerLifecycleEvent {
    kind: RunnerLifecycleEventKind,
    payload_bytes: Vec<u8>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum StoreReplayHeadMintRejectionCode {
    ReplayNotCompleted,
    ReceiverLockNotHeld,
    ReplayHeadVectorMismatch,
    SignerDoesNotMatchEnrollment,
    EnrollmentBindingMismatch,
    ReplayRootsMismatch,
    ArtifactInvalid,
    AppendFailed,
}

const LIFECYCLE_HEAD_VECTOR_FIELDS: [&str; 12] = [
    "authorityReceipt",
    "authorityHead",
    "episodesReceipt",
    "episodesHead",
    "commandsReceipt",
    "commandsHead",
    "auditReceipt",
    "auditHead",
    "immutableBundleRoot",
    "ingressBodyRoot",
    "handlerClosureRoot",
    "episodeBoundaryRoot",
];

const LIFECYCLE_RECEIVER_IDENTITY_FIELDS: [&str; 6] = [
    "receiverRole",
    "receiverId",
    "receiverIncarnation",
    "enrollmentId",
    "receiverKeyId",
    "receiverSpkiSha256",
];

const LIFECYCLE_VOLUME_IDENTITY_FIELDS: [&str; 6] = [
    "pvcUid",
    "volumeHandle",
    "volumeGeneration",
    "volumeEnrollmentHeadDigest",
    "rootGeneration",
    "storageGeneration",
];

struct AuthorityLifecycleAdapter {
    roots: VerifiedAuthorityAnchors,
    hardening: InheritedFdProcessHardeningProof,
    store_root: VerifiedStoreDirectory,
    receiver_lock: ReceiverLockGuard,
    directories: FixedDirectoryCapabilities,
    journals: StoreJournals,
    lifecycle: ReplayedLifecycle,
    receiver_secret: Option<ReceiverSecret>,
    receiver_key_publication_emitted: bool,
    recovery: Option<RecoveryExecution>,
    clock: Box<dyn TrustedMonotonicClock + Send + Sync>,
}

/// A verified session snapshot binds receiver enrollment, process activation and freshness
/// to retained signed envelopes; admission and volume enrollment come from verified roots
/// (docs/chaos-suite-design.md L374).
pub(crate) struct BunSessionSnapshot {
    receiver_enrollment_digest: String,
    process_activation_digest: String,
    freshness_head_digest: String,
    admission_head_digest: String,
    volume_enrollment_head_digest: String,
    readiness_receipt: Value,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum BunAuthorityError {
    AuthorityUnavailable,
    FreshnessExpired,
    AdmissionMismatch,
}

// The adapter remains the sole receiver.lock holder. The cell serializes its runner and Bun
// users; neither side holds it while reading a socket or waiting for a peer.
pub(crate) struct SharedBunAuthority {
    adapter: std::sync::Mutex<Option<AuthorityLifecycleAdapter>>,
    poisoned: std::sync::atomic::AtomicBool,
    lifecycle_phase: crate::authority_probe::LiveAuthorityLifecyclePhase,
    #[cfg(target_os = "linux")]
    runner_shutdown: std::sync::Mutex<Option<std::os::unix::net::UnixStream>>,
    #[cfg(target_os = "linux")]
    bun_connections: std::sync::Mutex<Vec<(u64, std::os::unix::net::UnixStream)>>,
    #[cfg(target_os = "linux")]
    next_connection_id: std::sync::atomic::AtomicU64,
}

#[cfg(target_os = "linux")]
pub(crate) struct BunConnectionLease {
    authority: std::sync::Weak<SharedBunAuthority>,
    id: u64,
}

/// A scoped operation capability: callers can request a checked no-episode effect but
/// cannot obtain the adapter, its receiver.lock guard, or a writable journal handle.
pub(crate) struct BunOperationCapability<'a> {
    adapter: &'a mut AuthorityLifecycleAdapter,
}

/// The source of Bun authority connections. Production implements it with the guarded
/// `SecureBunListener`, whose accept derives the expected peer from its own lease policy; tests
/// implement it over a temporary directory with test peer credentials. No peer policy crosses
/// this seam.
pub(crate) trait BunSessionAcceptor: Send + 'static {
    #[cfg(target_os = "linux")]
    fn accept_session(
        &self,
    ) -> Result<
        crate::aimock_v3_transport::PreSessionBunConnection,
        crate::aimock_v3_transport::TransportError,
    >;
}

struct StoreReplayInventoryRoots {
    immutable_bundles: BuiltPreRecoveryInventoryRootForParity,
    ingress_bodies: BuiltPreRecoveryInventoryRootForParity,
    handler_closures: BuiltPreRecoveryInventoryRootForParity,
    episode_boundaries: BuiltPreRecoveryInventoryRootForParity,
}

struct OwnedPhysicalInventoryObservation {
    rel_path: Vec<u8>,
    directory_entry_identity: Value,
    content_identity: Value,
}

struct OwnedRetainedReplayEntry {
    receipt: Value,
    payload: Vec<u8>,
    framed: Vec<u8>,
    schema: V3Schema,
}

#[derive(Clone)]
struct EnrollmentPublicMaterial {
    receiver_id: String,
    receiver_incarnation: String,
    enrollment_id: String,
    key_id: String,
    spki_sha256: String,
    spki_base64: String,
}
