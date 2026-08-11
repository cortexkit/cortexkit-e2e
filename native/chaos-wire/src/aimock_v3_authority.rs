//! Kernel-backed trust roots for the production v3 authority sidecar.
//!
//! Construction starts from a verified Store directory and kernel descriptors. Caller-supplied
//! keyrings, paths, clocks, and replay summaries cannot be converted into these capabilities.

use std::collections::{BTreeMap, BTreeSet};
use std::ffi::CString;
use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::marker::PhantomData;
use std::os::fd::{AsRawFd, FromRawFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::MetadataExt;
use std::path::Path;

use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64;
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use p256::ecdsa::signature::Verifier as _;
use p256::ecdsa::{Signature as P256Signature, VerifyingKey as P256VerifyingKey};
use p256::pkcs8::DecodePublicKey as _;
use rsa::pkcs8::DecodePublicKey as _;
use rsa::pss::{Signature as RsaPssSignature, VerifyingKey as RsaPssVerifyingKey};
use rsa::traits::PublicKeyParts;
use rsa::{BigUint, RsaPublicKey};
use serde_json::{Map, Value, json};
use sha2::{Digest, Sha256 as Sha256Hasher};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::aimock_bootstrap_v2::{
    BootstrapV2ArtifactResultForParity, BootstrapV2CanonicalizationResultForParity,
    BootstrapV2ParityErrorCode, BootstrapV2SourceFormatForParity,
    canonicalize_bootstrap_v2_for_parity, parse_bootstrap_v2_artifact_for_parity,
};
use crate::aimock_v3::{
    AUDIT_JOURNAL_ID, AUTHORITY_JOURNAL_ID, COMMAND_JOURNAL_ID, DescriptorReplaySnapshot,
    EPISODE_JOURNAL_ID, FILE_TYPE_MASK, NativeStoreJournal, REGULAR_FILE_TYPE, StoreAppendReceipt,
    SuppliedPublicKey, SuppliedPublicKeyVector, V3Schema, VerifiedStoreDirectory, ZERO_SHA256,
    parse_v3_artifact_for_parity, verify_dual_signer_envelope_against_supplied_keys,
    verify_single_signer_envelope_against_supplied_keys,
};
use crate::{WireError, canonical_value};

const STORE_ROOT: &str = "/var/lib/cortexkit/chaos-aimock";
const RECEIVER_LOCK_ENTRY: &str = "receiver.lock";
const COMMAND_BUNDLES_ENTRY: &str = "command-bundles";
const COMMAND_BUNDLE_SHA256_ENTRY: &str = "sha256";
const INGRESS_BODIES_ENTRY: &str = "ingress-bodies";
const QUARANTINE_ENTRY: &str = "quarantine";
const AUTHORITY_RECORD_SCHEMA: &str = "chaos.aimock-authority-record/v1";
const SINGLE_SIGNER_SCHEMA: &str = "chaos.aimock-single-signer-envelope/v1";
const MAX_LIFECYCLE_BYTES: usize = 1024 * 1024;
const SPKI_PREFIX: &[u8] = &[
    0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00,
];
const LOCAL_PROVISIONING_ANCHOR_PATH: &str =
    "/var/lib/cortexkit-chaos/host-promotion-provisioning-anchor.json";
const MAX_LOCAL_PROVISIONING_ANCHOR_BYTES: usize = 8 * 1024;
const LOCAL_ACTIVE_CAMPAIGN_MARKER_PATH: &str = "/var/lib/cortexkit-chaos/active-campaign.json";
const MAX_LOCAL_ACTIVE_CAMPAIGN_MARKER_BYTES: usize = 1024 * 1024;
const MAX_HOST_PROMOTION_AUTHORITY_BYTES: usize = 256 * 1024;
const MAX_LONG_LIVED_ENROLLMENT_RECIPE_BYTES: usize = 64 * 1024;
const MAX_HOST_PROMOTION_LEDGER_RECEIPT_BYTES: usize = 4 * 1024;
const MAX_HOST_PROMOTION_LEDGER_HEAD_BYTES: usize = 1024;
const HOST_PROMOTION_LEDGER_FILE_IDENTITY_DIGEST_DOMAIN: &str =
    "cortexkit-chaos-host-promotion-ledger-file-identity-digest/v2";
const HOST_PROMOTION_LEDGER_HEAD_DIGEST_DOMAIN: &str =
    "cortexkit-chaos-host-promotion-ledger-head-digest/v2";
const HOST_PROMOTION_ENROLLMENT_RECORD_DIGEST_DOMAIN: &str =
    "cortexkit-chaos-host-promotion-enrollment-record-digest/v2";
const RUNNER_LEDGER_HEAD_DIGEST_DOMAIN: &str = "cortexkit-chaos-runner-ledger-head-digest/v2";
const LONG_LIVED_MACHINE_RECIPE_DIGEST_DOMAIN: &str =
    "cortexkit-chaos-host-promotion-long-lived-machine-enrollment-recipe-digest/v2";
const LONG_LIVED_RUNNER_SUBJECT_POP_DIGEST_DOMAIN: &str =
    "cortexkit-chaos-host-promotion-long-lived-runner-enrollment-subject-pop-digest/v2";
const LONG_LIVED_RUNNER_SUBJECT_POP_DOMAIN: &str =
    "cortexkit-chaos-host-promotion-long-lived-runner-enrollment-subject-pop/v2";
const LONG_LIVED_RUNNER_RECIPE_DIGEST_DOMAIN: &str =
    "cortexkit-chaos-host-promotion-long-lived-runner-enrollment-recipe-digest/v2";
const LONG_LIVED_RUNNER_PROVISIONER_DOMAIN: &str =
    "cortexkit-chaos-host-promotion-long-lived-runner-enrollment-provisioner/v2";
const LONG_LIVED_HOST_WITNESS_SUBJECT_POP_DIGEST_DOMAIN: &str =
    "cortexkit-chaos-host-promotion-long-lived-host-witness-enrollment-subject-pop-digest/v2";
const LONG_LIVED_HOST_WITNESS_SUBJECT_POP_DOMAIN: &str =
    "cortexkit-chaos-host-promotion-long-lived-host-witness-enrollment-subject-pop/v2";
const LONG_LIVED_HOST_WITNESS_RECIPE_DIGEST_DOMAIN: &str =
    "cortexkit-chaos-host-promotion-long-lived-host-witness-enrollment-recipe-digest/v2";
const LONG_LIVED_HOST_WITNESS_PROVISIONER_DOMAIN: &str =
    "cortexkit-chaos-host-promotion-long-lived-host-witness-enrollment-provisioner/v2";
const LONG_LIVED_MACHINE_PROVISIONER_DOMAIN: &str =
    "cortexkit-chaos-host-promotion-long-lived-machine-enrollment-provisioner/v2";
const HOST_PROMOTION_AUTHORITY_DIGEST_DOMAIN: &str =
    "cortexkit-chaos-host-promotion-authority-digest/v2";
const HOST_PROMOTION_AUTHORITY_RUNNER_SIGNATURE_DOMAIN: &str =
    "cortexkit-chaos-host-promotion-authority-runner/v2";
const HOST_PROMOTION_AUTHORITY_HOST_WITNESS_SIGNATURE_DOMAIN: &str =
    "cortexkit-chaos-host-promotion-authority-host-witness/v2";
const PROVISIONER_KEY_DIGEST_DOMAIN: &str =
    "cortexkit-chaos-host-promotion-provisioner-key-digest/v2";
const PROVISIONING_ANCHOR_DIGEST_DOMAIN: &str =
    "cortexkit-chaos-host-promotion-provisioning-anchor-digest/v2";
const HOST_PROMOTION_PROVISIONING_ANCHOR_SCHEMA: &str = include_str!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../src/chaos/schema/aimock-bootstrap-v2/host-promotion-provisioning-anchor.v2.schema.json"
));
const HOST_PROMOTION_AUTHORITY_SCHEMA: &str = include_str!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../src/chaos/schema/aimock-bootstrap-v2/host-promotion-authority.v2.schema.json"
));
const LONG_LIVED_MACHINE_ENROLLMENT_RECIPE_SCHEMA: &str = include_str!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../src/chaos/schema/aimock-bootstrap-v2/long-lived-machine-enrollment-recipe.v2.schema.json"
));
const LONG_LIVED_RUNNER_ENROLLMENT_RECIPE_SCHEMA: &str = include_str!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../src/chaos/schema/aimock-bootstrap-v2/long-lived-runner-enrollment-recipe.v2.schema.json"
));
const LONG_LIVED_HOST_WITNESS_ENROLLMENT_RECIPE_SCHEMA: &str = include_str!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../src/chaos/schema/aimock-bootstrap-v2/long-lived-host-witness-enrollment-recipe.v2.schema.json"
));
const LONG_LIVED_MACHINE_ENROLLMENT_RECORD_SCHEMA: &str = include_str!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../src/chaos/schema/aimock-bootstrap-v2/long-lived-machine-enrollment.v2.schema.json"
));
const LONG_LIVED_RUNNER_ENROLLMENT_RECORD_SCHEMA: &str = include_str!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../src/chaos/schema/aimock-bootstrap-v2/long-lived-runner-enrollment.v2.schema.json"
));
const LONG_LIVED_HOST_WITNESS_ENROLLMENT_RECORD_SCHEMA: &str = include_str!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../src/chaos/schema/aimock-bootstrap-v2/long-lived-host-witness-enrollment.v2.schema.json"
));
const ACTIVE_CAMPAIGN_MARKER_SCHEMA: &str = include_str!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../src/chaos/schema/active-campaign-marker.v1.schema.json"
));

fn failure(message: impl Into<String>) -> WireError {
    WireError(message.into())
}

fn object<'a>(value: &'a Value, label: &str) -> Result<&'a Map<String, Value>, WireError> {
    value
        .as_object()
        .ok_or_else(|| failure(format!("{label} must be an object")))
}

fn field<'a>(value: &'a Value, name: &str) -> Result<&'a Value, WireError> {
    value
        .get(name)
        .ok_or_else(|| failure(format!("{name} is missing")))
}

fn text<'a>(value: &'a Value, name: &str) -> Result<&'a str, WireError> {
    field(value, name)?
        .as_str()
        .ok_or_else(|| failure(format!("{name} must be a string")))
}

fn decode(value: &Value, name: &str, maximum: usize) -> Result<Vec<u8>, WireError> {
    let encoded = text(value, name)?;
    let bytes = BASE64
        .decode(encoded)
        .map_err(|_| failure(format!("{name} is not canonical base64")))?;
    if bytes.len() > maximum || BASE64.encode(&bytes) != encoded {
        return Err(failure(format!("{name} is not canonical base64")));
    }
    Ok(bytes)
}

fn digest(bytes: &[u8]) -> String {
    hex::encode(Sha256Hasher::digest(bytes))
}

fn canonical(value: &Value) -> Vec<u8> {
    canonical_value(value).into_bytes()
}

fn domain_digest(domain: &str, value: &Value) -> Result<String, WireError> {
    let bytes = canonical(value);
    let length = u32::try_from(bytes.len()).map_err(|_| failure("digest input exceeds u32"))?;
    let mut preimage = domain.as_bytes().to_vec();
    preimage.push(0);
    preimage.extend_from_slice(&length.to_be_bytes());
    preimage.extend_from_slice(&bytes);
    Ok(digest(&preimage))
}

fn domain_digest_u64(domain: &str, value: &Value) -> Result<String, WireError> {
    let bytes = canonical(value);
    let length = u64::try_from(bytes.len()).map_err(|_| failure("digest input exceeds u64"))?;
    let mut preimage = domain.as_bytes().to_vec();
    preimage.push(0);
    preimage.extend_from_slice(&length.to_be_bytes());
    preimage.extend_from_slice(&bytes);
    Ok(digest(&preimage))
}

fn canonical_decimal(value: &str, label: &str) -> Result<u64, WireError> {
    if value.is_empty()
        || (value.len() > 1 && value.starts_with('0'))
        || value.bytes().any(|byte| !byte.is_ascii_digit())
    {
        return Err(failure(format!("{label} is not canonical decimal u64")));
    }
    value
        .parse::<u64>()
        .map_err(|_| failure(format!("{label} exceeds u64")))
}

#[derive(Clone)]
struct TrustedBootstrapKey {
    role: String,
    key_id: String,
    spki_sha256: String,
    raw_public_key: [u8; 32],
}

trait CanonicalSchemaBinding {
    const SCHEMA_ID: &'static str;
}

trait CanonicalEncodingBinding {
    const ENCODING: &'static str;
}

struct CanonicalJsonV2;
struct NormativeManifestMemberEncoding;

impl CanonicalEncodingBinding for CanonicalJsonV2 {
    const ENCODING: &'static str = "CanonicalJson";
}

impl CanonicalEncodingBinding for NormativeManifestMemberEncoding {
    const ENCODING: &'static str = "The encoding fixed by the member's closed manifest arm";
}

macro_rules! schema_binding {
    ($name:ident, $schema_id:literal) => {
        struct $name;

        impl CanonicalSchemaBinding for $name {
            const SCHEMA_ID: &'static str = $schema_id;
        }
    };
}

schema_binding!(
    HostPromotionProvisioningAnchorV2,
    "chaos.host-promotion-provisioning-anchor/v2"
);
schema_binding!(
    PreMarkerAuthorityBundleFrameV2,
    "chaos.pre-marker-authority-bundle/v2"
);
schema_binding!(
    DeclaredCampaignLifecycleV1OneEntry,
    "chaos.campaign-lifecycle/v1"
);
schema_binding!(
    AdmittedCampaignLifecycleV1TwoEntries,
    "chaos.campaign-lifecycle/v1"
);
schema_binding!(
    CampaignManifestMemberV2,
    "schema and encoding fixed by one of the 15 transmitted manifest arms"
);
schema_binding!(
    BootstrapRosterCarrierV2,
    "verified bootstrap roster carrier"
);
schema_binding!(
    BootstrapStatusCarrierV2,
    "verified bootstrap enrollment/status carrier"
);
schema_binding!(BootstrapEadFrameV2, "verified bootstrap EAD frame");
schema_binding!(
    VolumeEnrollmentHeadV1,
    "chaos.aimock-volume-enrollment-head/v1"
);
schema_binding!(
    RuntimeProcessObservationV2,
    "chaos.runtime-process-observation/v2"
);
schema_binding!(PreLockSessionHelloV2, "chaos.pre-lock-session-hello/v2");
schema_binding!(
    HostBootstrapBranchWitnessV2,
    "chaos.host-bootstrap-branch-witness/v2"
);

struct CanonicalBytesV2<Schema, Encoding, VerifiedProjection = ()> {
    bytes: Vec<u8>,
    verified_projection: VerifiedProjection,
    binding: PhantomData<(Schema, Encoding)>,
}

struct ProvisioningAnchorDescriptorRole;

/// Descriptor metadata cannot prove content identity: an in-place rewrite can preserve file
/// identity and size while changing bytes. A local trust-root reader must retain the bytes it
/// actually read instead of re-reading the path later.
struct DescriptorObservationV2<Role> {
    bytes: Vec<u8>,
    role: PhantomData<Role>,
}

struct Sha256([u8; 32]);

impl Sha256 {
    fn into_hex(self) -> String {
        hex::encode(self.0)
    }
}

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

impl ProvisioningAnchorRejection {
    fn new(code: ProvisioningAnchorRejectionCode, detail: impl Into<String>) -> Self {
        Self {
            code,
            detail: detail.into(),
        }
    }
}

fn provisioning_anchor_rejection(
    code: ProvisioningAnchorRejectionCode,
    detail: impl Into<String>,
) -> ProvisioningAnchorRejection {
    ProvisioningAnchorRejection::new(code, detail)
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

impl ProvisioningAnchorMetadata {
    fn from_file(file: &File) -> Result<Self, ProvisioningAnchorRejection> {
        let metadata = file.metadata().map_err(|error| {
            provisioning_anchor_rejection(
                ProvisioningAnchorRejectionCode::OpenFailed,
                format!("cannot inspect local provisioning-anchor descriptor: {error}"),
            )
        })?;
        let mode = metadata.mode();
        Ok(Self {
            device: metadata.dev(),
            inode: metadata.ino(),
            node_type: mode & FILE_TYPE_MASK,
            uid: metadata.uid(),
            gid: metadata.gid(),
            permissions: mode & 0o777,
            special_bits: mode & 0o7000,
            nlink: metadata.nlink(),
            size: metadata.size(),
            modified_seconds: metadata.mtime(),
            modified_nanoseconds: metadata.mtime_nsec(),
            changed_seconds: metadata.ctime(),
            changed_nanoseconds: metadata.ctime_nsec(),
        })
    }
}

fn assert_provisioning_anchor_descriptor_flags(
    file: &File,
) -> Result<(), ProvisioningAnchorRejection> {
    let status_flags = unsafe { libc::fcntl(file.as_raw_fd(), libc::F_GETFL) };
    if status_flags < 0 {
        return Err(provisioning_anchor_rejection(
            ProvisioningAnchorRejectionCode::OpenFailed,
            format!(
                "cannot inspect local provisioning-anchor status flags: {}",
                std::io::Error::last_os_error()
            ),
        ));
    }
    if status_flags & libc::O_ACCMODE != libc::O_RDONLY {
        return Err(provisioning_anchor_rejection(
            ProvisioningAnchorRejectionCode::DescriptorNotReadOnly,
            "local provisioning-anchor descriptor is not O_RDONLY",
        ));
    }
    let descriptor_flags = unsafe { libc::fcntl(file.as_raw_fd(), libc::F_GETFD) };
    if descriptor_flags < 0 {
        return Err(provisioning_anchor_rejection(
            ProvisioningAnchorRejectionCode::OpenFailed,
            format!(
                "cannot inspect local provisioning-anchor descriptor flags: {}",
                std::io::Error::last_os_error()
            ),
        ));
    }
    if descriptor_flags & libc::FD_CLOEXEC == 0 {
        return Err(provisioning_anchor_rejection(
            ProvisioningAnchorRejectionCode::DescriptorNotCloseOnExec,
            "local provisioning-anchor descriptor is not O_CLOEXEC",
        ));
    }
    Ok(())
}

fn assert_provisioning_anchor_metadata(
    metadata: &ProvisioningAnchorMetadata,
    required_owner: (u32, u32),
) -> Result<(), ProvisioningAnchorRejection> {
    if (metadata.uid, metadata.gid) != required_owner {
        return Err(provisioning_anchor_rejection(
            ProvisioningAnchorRejectionCode::OwnerMismatch,
            "local provisioning anchor must be owned by root:root",
        ));
    }
    if metadata.node_type != REGULAR_FILE_TYPE {
        return Err(provisioning_anchor_rejection(
            ProvisioningAnchorRejectionCode::RegularFileRequired,
            "local provisioning anchor must be a regular file",
        ));
    }
    if metadata.permissions != 0o444 {
        return Err(provisioning_anchor_rejection(
            ProvisioningAnchorRejectionCode::ModeMismatch,
            "local provisioning anchor permissions must be exactly 0444",
        ));
    }
    if metadata.special_bits != 0 {
        return Err(provisioning_anchor_rejection(
            ProvisioningAnchorRejectionCode::SpecialBitsPresent,
            "local provisioning anchor must not carry setuid, setgid, or sticky bits",
        ));
    }
    if metadata.nlink != 1 {
        return Err(provisioning_anchor_rejection(
            ProvisioningAnchorRejectionCode::LinkCountMismatch,
            "local provisioning anchor link count must be exactly one",
        ));
    }
    if metadata.size > MAX_LOCAL_PROVISIONING_ANCHOR_BYTES as u64 {
        return Err(provisioning_anchor_rejection(
            ProvisioningAnchorRejectionCode::SizeLimitExceeded,
            "local provisioning anchor exceeds 8 KiB",
        ));
    }
    Ok(())
}

fn assert_provisioning_anchor_metadata_stable(
    before: &ProvisioningAnchorMetadata,
    after: &ProvisioningAnchorMetadata,
) -> Result<(), ProvisioningAnchorRejection> {
    if before != after {
        return Err(provisioning_anchor_rejection(
            ProvisioningAnchorRejectionCode::MetadataChanged,
            "local provisioning-anchor metadata changed across descriptor reads",
        ));
    }
    Ok(())
}

fn assert_provisioning_anchor_bytes_stable(
    first_read: &[u8],
    second_read: &[u8],
) -> Result<(), ProvisioningAnchorRejection> {
    if first_read != second_read {
        return Err(provisioning_anchor_rejection(
            ProvisioningAnchorRejectionCode::BytesChanged,
            "local provisioning-anchor bytes changed across descriptor reads",
        ));
    }
    Ok(())
}

fn read_provisioning_anchor_descriptor_bytes(
    file: &mut File,
) -> Result<Vec<u8>, ProvisioningAnchorRejection> {
    file.seek(SeekFrom::Start(0)).map_err(|error| {
        provisioning_anchor_rejection(
            ProvisioningAnchorRejectionCode::OpenFailed,
            format!("cannot seek local provisioning-anchor descriptor: {error}"),
        )
    })?;
    let mut bytes = Vec::new();
    file.take((MAX_LOCAL_PROVISIONING_ANCHOR_BYTES + 1) as u64)
        .read_to_end(&mut bytes)
        .map_err(|error| {
            provisioning_anchor_rejection(
                ProvisioningAnchorRejectionCode::OpenFailed,
                format!("cannot read local provisioning-anchor descriptor: {error}"),
            )
        })?;
    if bytes.len() > MAX_LOCAL_PROVISIONING_ANCHOR_BYTES {
        return Err(provisioning_anchor_rejection(
            ProvisioningAnchorRejectionCode::SizeLimitExceeded,
            "local provisioning anchor exceeds 8 KiB",
        ));
    }
    Ok(bytes)
}

fn strict_canonical_provisioning_json(
    bytes: &[u8],
    maximum: usize,
    size_code: ProvisioningAnchorRejectionCode,
) -> Result<Value, ProvisioningAnchorRejection> {
    if bytes.is_empty() || bytes.len() > maximum {
        return Err(provisioning_anchor_rejection(
            size_code,
            "provisioning JSON exceeds its exact byte cap",
        ));
    }
    match canonicalize_bootstrap_v2_for_parity(
        bytes,
        BootstrapV2SourceFormatForParity::CanonicalJson,
    ) {
        BootstrapV2CanonicalizationResultForParity::Canonicalized {
            canonical_bytes, ..
        } => {
            if canonical_bytes != bytes {
                return Err(provisioning_anchor_rejection(
                    ProvisioningAnchorRejectionCode::CanonicalJsonMismatch,
                    "provisioning JSON is not byte-equal to CanonicalJsonV2",
                ));
            }
            serde_json::from_slice(bytes).map_err(|error| {
                provisioning_anchor_rejection(
                    ProvisioningAnchorRejectionCode::InvalidJson,
                    format!("provisioning JSON cannot be parsed: {error}"),
                )
            })
        }
        BootstrapV2CanonicalizationResultForParity::Rejected { error, .. } => {
            let code = match error.code {
                BootstrapV2ParityErrorCode::DuplicateJsonKey => {
                    ProvisioningAnchorRejectionCode::DuplicateJsonKey
                }
                BootstrapV2ParityErrorCode::JsonForbiddenLoneSurrogate => {
                    ProvisioningAnchorRejectionCode::LoneSurrogate
                }
                _ => ProvisioningAnchorRejectionCode::InvalidJson,
            };
            Err(provisioning_anchor_rejection(
                code,
                format!("provisioning JSON parser rejected with {:?}", error.code),
            ))
        }
    }
}

fn assert_closed_provisioning_schema(
    value: &Value,
    schema_source: &str,
    code: ProvisioningAnchorRejectionCode,
    label: &str,
) -> Result<(), ProvisioningAnchorRejection> {
    let schema: Value = serde_json::from_str(schema_source).map_err(|error| {
        provisioning_anchor_rejection(code, format!("{label} schema cannot be parsed: {error}"))
    })?;
    let validator = jsonschema::draft7::new(&schema).map_err(|error| {
        provisioning_anchor_rejection(code, format!("{label} schema cannot compile: {error}"))
    })?;
    let errors = validator
        .iter_errors(value)
        .map(|error| format!("{} {error}", error.instance_path()))
        .collect::<Vec<_>>();
    if !errors.is_empty() {
        return Err(provisioning_anchor_rejection(
            code,
            format!("{label} violates its closed schema: {}", errors.join("; ")),
        ));
    }
    Ok(())
}

fn provisioning_anchor_without_field(
    value: &Value,
    field_name: &str,
) -> Result<Value, ProvisioningAnchorRejection> {
    let mut fields = value.as_object().cloned().ok_or_else(|| {
        provisioning_anchor_rejection(
            ProvisioningAnchorRejectionCode::SchemaViolation,
            "local provisioning anchor is not an object",
        )
    })?;
    fields.remove(field_name);
    Ok(Value::Object(fields))
}

fn verify_local_provisioning_anchor_value(
    value: &Value,
) -> Result<(TrustedBootstrapKey, String), ProvisioningAnchorRejection> {
    let key = value
        .get("provisionerKey")
        .and_then(Value::as_object)
        .ok_or_else(|| {
            provisioning_anchor_rejection(
                ProvisioningAnchorRejectionCode::SchemaViolation,
                "local provisioning anchor has no provisioner key object",
            )
        })?;
    let role = key.get("role").and_then(Value::as_str).unwrap_or_default();
    if role != "HostPromotionProvisioner" {
        return Err(provisioning_anchor_rejection(
            ProvisioningAnchorRejectionCode::ProvisionerRoleMismatch,
            "local provisioning anchor key role is not HostPromotionProvisioner",
        ));
    }
    let algorithm = key
        .get("algorithm")
        .and_then(Value::as_str)
        .unwrap_or_default();
    if algorithm != "Ed25519" {
        return Err(provisioning_anchor_rejection(
            ProvisioningAnchorRejectionCode::ProvisionerAlgorithmMismatch,
            "local provisioning anchor key algorithm is not Ed25519",
        ));
    }
    let key_id = key.get("keyId").and_then(Value::as_str).unwrap_or_default();
    if key_id.is_empty() {
        return Err(provisioning_anchor_rejection(
            ProvisioningAnchorRejectionCode::ProvisionerKeyIdMissing,
            "local provisioning anchor provisioner key ID is empty",
        ));
    }
    let spki_der_base64 = key
        .get("spkiDerBase64")
        .and_then(Value::as_str)
        .unwrap_or_default();
    let spki_der = BASE64.decode(spki_der_base64).map_err(|_| {
        provisioning_anchor_rejection(
            ProvisioningAnchorRejectionCode::MalformedProvisionerSpki,
            "local provisioning anchor SPKI is not base64",
        )
    })?;
    if BASE64.encode(&spki_der) != spki_der_base64 {
        return Err(provisioning_anchor_rejection(
            ProvisioningAnchorRejectionCode::MalformedProvisionerSpki,
            "local provisioning anchor SPKI is not canonical base64",
        ));
    }
    let raw_public_key: [u8; 32] = spki_der
        .strip_prefix(SPKI_PREFIX)
        .and_then(|bytes| bytes.try_into().ok())
        .ok_or_else(|| {
            provisioning_anchor_rejection(
                ProvisioningAnchorRejectionCode::MalformedProvisionerSpki,
                "local provisioning anchor SPKI is not canonical Ed25519 DER",
            )
        })?;
    let verifying_key = VerifyingKey::from_bytes(&raw_public_key).map_err(|_| {
        provisioning_anchor_rejection(
            ProvisioningAnchorRejectionCode::MalformedProvisionerSpki,
            "local provisioning anchor SPKI does not contain an Ed25519 key",
        )
    })?;
    if verifying_key.is_weak() {
        return Err(provisioning_anchor_rejection(
            ProvisioningAnchorRejectionCode::MalformedProvisionerSpki,
            "local provisioning anchor SPKI contains a weak Ed25519 key",
        ));
    }
    let spki_sha256 = key
        .get("spkiSha256")
        .and_then(Value::as_str)
        .unwrap_or_default();
    if digest(&spki_der) != spki_sha256 {
        return Err(provisioning_anchor_rejection(
            ProvisioningAnchorRejectionCode::ProvisionerSpkiDigestMismatch,
            "local provisioning anchor SPKI digest does not match its canonical DER",
        ));
    }
    let key_value = Value::Object(key.clone());
    let expected_key_digest =
        domain_digest(PROVISIONER_KEY_DIGEST_DOMAIN, &key_value).map_err(|error| {
            provisioning_anchor_rejection(
                ProvisioningAnchorRejectionCode::ProvisionerKeyDigestMismatch,
                error.0,
            )
        })?;
    if value.get("provisionerKeyDigest").and_then(Value::as_str)
        != Some(expected_key_digest.as_str())
    {
        return Err(provisioning_anchor_rejection(
            ProvisioningAnchorRejectionCode::ProvisionerKeyDigestMismatch,
            "local provisioning anchor provisioner-key domain digest is incorrect",
        ));
    }
    let anchor_preimage =
        provisioning_anchor_without_field(value, "hostPromotionProvisioningAnchorSha256")?;
    let expected_anchor_digest = domain_digest(PROVISIONING_ANCHOR_DIGEST_DOMAIN, &anchor_preimage)
        .map_err(|error| {
            provisioning_anchor_rejection(
                ProvisioningAnchorRejectionCode::AnchorDigestMismatch,
                error.0,
            )
        })?;
    if value
        .get("hostPromotionProvisioningAnchorSha256")
        .and_then(Value::as_str)
        != Some(expected_anchor_digest.as_str())
    {
        return Err(provisioning_anchor_rejection(
            ProvisioningAnchorRejectionCode::AnchorDigestMismatch,
            "local provisioning-anchor domain digest is incorrect",
        ));
    }
    assert_closed_provisioning_schema(
        value,
        HOST_PROMOTION_PROVISIONING_ANCHOR_SCHEMA,
        ProvisioningAnchorRejectionCode::SchemaViolation,
        "local provisioning anchor",
    )?;
    Ok((
        TrustedBootstrapKey {
            role: role.to_owned(),
            key_id: key_id.to_owned(),
            spki_sha256: spki_sha256.to_owned(),
            raw_public_key,
        },
        expected_anchor_digest,
    ))
}

struct VerifiedLocalProvisioningAnchor {
    canonical_bytes: CanonicalBytesV2<HostPromotionProvisioningAnchorV2, CanonicalJsonV2>,
    descriptor: DescriptorObservationV2<ProvisioningAnchorDescriptorRole>,
    provisioner_key: TrustedBootstrapKey,
    anchor_digest: String,
}

fn verify_opened_local_provisioning_anchor(
    mut file: File,
    required_owner: (u32, u32),
) -> Result<VerifiedLocalProvisioningAnchor, ProvisioningAnchorRejection> {
    assert_provisioning_anchor_descriptor_flags(&file)?;
    let before = ProvisioningAnchorMetadata::from_file(&file)?;
    assert_provisioning_anchor_metadata(&before, required_owner)?;
    let first_read = read_provisioning_anchor_descriptor_bytes(&mut file)?;
    let second_read = read_provisioning_anchor_descriptor_bytes(&mut file)?;
    let after = ProvisioningAnchorMetadata::from_file(&file)?;
    assert_provisioning_anchor_metadata_stable(&before, &after)?;
    assert_provisioning_anchor_bytes_stable(&first_read, &second_read)?;
    let value = strict_canonical_provisioning_json(
        &first_read,
        MAX_LOCAL_PROVISIONING_ANCHOR_BYTES,
        ProvisioningAnchorRejectionCode::SizeLimitExceeded,
    )?;
    let (provisioner_key, anchor_digest) = verify_local_provisioning_anchor_value(&value)?;
    Ok(VerifiedLocalProvisioningAnchor {
        canonical_bytes: CanonicalBytesV2 {
            bytes: first_read.clone(),
            verified_projection: (),
            binding: PhantomData,
        },
        descriptor: DescriptorObservationV2 {
            bytes: first_read,
            role: PhantomData,
        },
        provisioner_key,
        anchor_digest,
    })
}

fn open_provisioning_anchor_descriptor(path: &Path) -> Result<File, ProvisioningAnchorRejection> {
    let path_bytes = CString::new(path.as_os_str().as_bytes()).map_err(|_| {
        provisioning_anchor_rejection(
            ProvisioningAnchorRejectionCode::OpenFailed,
            "local provisioning-anchor path contains NUL",
        )
    })?;
    let descriptor = unsafe {
        libc::open(
            path_bytes.as_ptr(),
            libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        )
    };
    if descriptor < 0 {
        return Err(provisioning_anchor_rejection(
            ProvisioningAnchorRejectionCode::OpenFailed,
            format!(
                "cannot open local provisioning anchor: {}",
                std::io::Error::last_os_error()
            ),
        ));
    }
    Ok(unsafe { File::from_raw_fd(descriptor) })
}

fn read_local_provisioning_anchor_at_fixed_path(
    path: &Path,
) -> Result<VerifiedLocalProvisioningAnchor, ProvisioningAnchorRejection> {
    if path != Path::new(LOCAL_PROVISIONING_ANCHOR_PATH) {
        return Err(provisioning_anchor_rejection(
            ProvisioningAnchorRejectionCode::AlternatePath,
            "local provisioning anchor may only be read from its fixed path",
        ));
    }
    let file = open_provisioning_anchor_descriptor(path)?;
    verify_opened_local_provisioning_anchor(file, (0, 0))
}

/// Opens the fixed local trust root without accepting a path or promotion payload from its caller.
fn read_local_provisioning_anchor_before_promotion()
-> Result<VerifiedLocalProvisioningAnchor, ProvisioningAnchorRejection> {
    read_local_provisioning_anchor_at_fixed_path(Path::new(LOCAL_PROVISIONING_ANCHOR_PATH))
}

struct VerifiedProvisioningAnchorRoot {
    local_anchor: VerifiedLocalProvisioningAnchor,
    authority_bytes: Vec<u8>,
}

fn verify_provisioning_anchor_convergence(
    local_anchor: VerifiedLocalProvisioningAnchor,
    authority_bytes: &[u8],
) -> Result<VerifiedProvisioningAnchorRoot, ProvisioningAnchorRejection> {
    let authority = strict_canonical_provisioning_json(
        authority_bytes,
        MAX_HOST_PROMOTION_AUTHORITY_BYTES,
        ProvisioningAnchorRejectionCode::AuthoritySchemaViolation,
    )?;
    let authority_object = authority.as_object().ok_or_else(|| {
        provisioning_anchor_rejection(
            ProvisioningAnchorRejectionCode::AuthoritySchemaViolation,
            "HostPromotionAuthority is not an object",
        )
    })?;
    if authority_object.contains_key("callerKeyring") {
        return Err(provisioning_anchor_rejection(
            ProvisioningAnchorRejectionCode::CallerKeyringForbidden,
            "HostPromotionAuthority cannot supply a provisioning keyring",
        ));
    }
    if !authority_object
        .get("provisioningAnchor")
        .is_some_and(Value::is_object)
    {
        return Err(provisioning_anchor_rejection(
            ProvisioningAnchorRejectionCode::DigestOnlyAnchorForbidden,
            "HostPromotionAuthority must carry the one complete provisioning anchor",
        ));
    }
    if authority_object.contains_key("secondProvisioningAnchor")
        || authority_object.contains_key("provisioningAnchors")
    {
        return Err(provisioning_anchor_rejection(
            ProvisioningAnchorRejectionCode::SecondFullAnchorForbidden,
            "HostPromotionAuthority cannot carry a second provisioning anchor",
        ));
    }
    assert_closed_provisioning_schema(
        &authority,
        HOST_PROMOTION_AUTHORITY_SCHEMA,
        ProvisioningAnchorRejectionCode::AuthoritySchemaViolation,
        "HostPromotionAuthority",
    )?;
    let wrapper = authority_object["provisioningAnchor"]
        .as_object()
        .expect("closed authority schema requires a provisioning-anchor object");
    let encoded = wrapper["bytesBase64"]
        .as_str()
        .expect("closed CanonicalBytesV2 schema requires bytesBase64");
    let transmitted_anchor = BASE64.decode(encoded).map_err(|_| {
        provisioning_anchor_rejection(
            ProvisioningAnchorRejectionCode::AuthorityAnchorWrapperMismatch,
            "authority provisioning-anchor bytes are not base64",
        )
    })?;
    let wrapper_length = wrapper["byteLength"]
        .as_u64()
        .expect("closed CanonicalBytesV2 schema requires byteLength");
    let wrapper_sha256 = wrapper["sha256"]
        .as_str()
        .expect("closed CanonicalBytesV2 schema requires sha256");
    if BASE64.encode(&transmitted_anchor) != encoded
        || transmitted_anchor.len() > MAX_LOCAL_PROVISIONING_ANCHOR_BYTES
        || u64::try_from(transmitted_anchor.len()).ok() != Some(wrapper_length)
        || digest(&transmitted_anchor) != wrapper_sha256
    {
        return Err(provisioning_anchor_rejection(
            ProvisioningAnchorRejectionCode::AuthorityAnchorWrapperMismatch,
            "authority provisioning-anchor CanonicalBytesV2 wrapper is inconsistent",
        ));
    }
    if transmitted_anchor != local_anchor.descriptor.bytes {
        return Err(provisioning_anchor_rejection(
            ProvisioningAnchorRejectionCode::AuthorityAnchorBytesMismatch,
            "authority provisioning anchor is not byte-identical to the local descriptor read",
        ));
    }
    Ok(VerifiedProvisioningAnchorRoot {
        local_anchor,
        authority_bytes: authority_bytes.to_vec(),
    })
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

fn long_lived_recipe_rejection(
    code: LongLivedRecipeRejectionCode,
    detail: impl Into<String>,
) -> LongLivedRecipeRejection {
    LongLivedRecipeRejection {
        code,
        detail: detail.into(),
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum LongLivedRecipeKind {
    Machine,
    Runner,
    HostWitness,
}

impl LongLivedRecipeKind {
    fn kind(self) -> &'static str {
        match self {
            Self::Machine => "Machine",
            Self::Runner => "Runner",
            Self::HostWitness => "HostWitness",
        }
    }

    fn schema_version(self) -> &'static str {
        match self {
            Self::Machine => "chaos.long-lived-machine-enrollment-recipe/v2",
            Self::Runner => "chaos.long-lived-runner-enrollment-recipe/v2",
            Self::HostWitness => "chaos.long-lived-host-witness-enrollment-recipe/v2",
        }
    }

    fn carrier_schema_version(self) -> &'static str {
        match self {
            Self::Machine => "chaos.long-lived-machine-enrollment/v2",
            Self::Runner => "chaos.long-lived-runner-enrollment/v2",
            Self::HostWitness => "chaos.long-lived-host-witness-enrollment/v2",
        }
    }

    fn ledger_id(self) -> &'static str {
        match self {
            Self::Machine => "host-promotion-machine-enrollment.v2.jsonl",
            Self::Runner => "host-promotion-runner-enrollment.v2.jsonl",
            Self::HostWitness => "host-promotion-host-witness-enrollment.v2.jsonl",
        }
    }

    fn ledger_path(self) -> &'static str {
        match self {
            Self::Machine => "/var/lib/cortexkit-chaos/host-promotion-machine-enrollment.v2.jsonl",
            Self::Runner => "/var/lib/cortexkit-chaos/host-promotion-runner-enrollment.v2.jsonl",
            Self::HostWitness => {
                "/var/lib/cortexkit-chaos/host-promotion-host-witness-enrollment.v2.jsonl"
            }
        }
    }

    fn binding_index(self) -> usize {
        match self {
            Self::Machine => 0,
            Self::Runner => 1,
            Self::HostWitness => 2,
        }
    }

    fn carrier_schema_source(self) -> &'static str {
        match self {
            Self::Machine => LONG_LIVED_MACHINE_ENROLLMENT_RECORD_SCHEMA,
            Self::Runner => LONG_LIVED_RUNNER_ENROLLMENT_RECORD_SCHEMA,
            Self::HostWitness => LONG_LIVED_HOST_WITNESS_ENROLLMENT_RECORD_SCHEMA,
        }
    }

    fn tag(self) -> &'static str {
        match self {
            Self::Machine => "LongLivedMachineEnrollmentRecipe",
            Self::Runner => "LongLivedRunnerEnrollmentRecipe",
            Self::HostWitness => "LongLivedHostWitnessEnrollmentRecipe",
        }
    }

    fn schema_source(self) -> &'static str {
        match self {
            Self::Machine => LONG_LIVED_MACHINE_ENROLLMENT_RECIPE_SCHEMA,
            Self::Runner => LONG_LIVED_RUNNER_ENROLLMENT_RECIPE_SCHEMA,
            Self::HostWitness => LONG_LIVED_HOST_WITNESS_ENROLLMENT_RECIPE_SCHEMA,
        }
    }

    fn recipe_digest_field(self) -> &'static str {
        match self {
            Self::Machine => "longLivedMachineEnrollmentRecipeSha256",
            Self::Runner => "longLivedRunnerEnrollmentRecipeSha256",
            Self::HostWitness => "longLivedHostWitnessEnrollmentRecipeSha256",
        }
    }

    fn recipe_digest_domain(self) -> &'static str {
        match self {
            Self::Machine => LONG_LIVED_MACHINE_RECIPE_DIGEST_DOMAIN,
            Self::Runner => LONG_LIVED_RUNNER_RECIPE_DIGEST_DOMAIN,
            Self::HostWitness => LONG_LIVED_HOST_WITNESS_RECIPE_DIGEST_DOMAIN,
        }
    }

    fn provisioner_domain(self) -> &'static str {
        match self {
            Self::Machine => LONG_LIVED_MACHINE_PROVISIONER_DOMAIN,
            Self::Runner => LONG_LIVED_RUNNER_PROVISIONER_DOMAIN,
            Self::HostWitness => LONG_LIVED_HOST_WITNESS_PROVISIONER_DOMAIN,
        }
    }

    fn subject_pop_digest_domain(self) -> Option<&'static str> {
        match self {
            Self::Machine => None,
            Self::Runner => Some(LONG_LIVED_RUNNER_SUBJECT_POP_DIGEST_DOMAIN),
            Self::HostWitness => Some(LONG_LIVED_HOST_WITNESS_SUBJECT_POP_DIGEST_DOMAIN),
        }
    }

    fn subject_pop_domain(self) -> Option<&'static str> {
        match self {
            Self::Machine => None,
            Self::Runner => Some(LONG_LIVED_RUNNER_SUBJECT_POP_DOMAIN),
            Self::HostWitness => Some(LONG_LIVED_HOST_WITNESS_SUBJECT_POP_DOMAIN),
        }
    }

    fn fields(self) -> &'static [&'static str] {
        const MACHINE: &[&str] = &[
            "schemaVersion",
            "tag",
            "kind",
            "provisioningAnchorId",
            "provisioningAnchorGeneration",
            "provisioningAnchorSha256",
            "provisionerKeyDigest",
            "machineIdSha256",
            "bootId",
            "nodeUid",
            "hostIncarnation",
            "enrollmentId",
            "enrollmentEpoch",
            "validity",
            "observedPriorLedgerReceipt",
            "observedPriorLedgerHead",
            "longLivedMachineEnrollmentRecipeSha256",
            "provisionerSignature",
        ];
        const SUBJECT: &[&str] = &[
            "schemaVersion",
            "tag",
            "kind",
            "provisioningAnchorId",
            "provisioningAnchorGeneration",
            "provisioningAnchorSha256",
            "provisionerKeyDigest",
            "machineIdSha256",
            "bootId",
            "nodeUid",
            "hostIncarnation",
            "enrollmentId",
            "enrollmentEpoch",
            "subject",
            "subjectKey",
            "subjectPopChallengeBase64",
            "subjectPopChallengeSha256",
            "validity",
            "observedPriorLedgerReceipt",
            "observedPriorLedgerHead",
            "subjectPopSha256",
            "subjectPopSignature",
            "longLivedRunnerEnrollmentRecipeSha256",
            "provisionerSignature",
        ];
        const HOST_WITNESS: &[&str] = &[
            "schemaVersion",
            "tag",
            "kind",
            "provisioningAnchorId",
            "provisioningAnchorGeneration",
            "provisioningAnchorSha256",
            "provisionerKeyDigest",
            "machineIdSha256",
            "bootId",
            "nodeUid",
            "hostIncarnation",
            "enrollmentId",
            "enrollmentEpoch",
            "subject",
            "subjectKey",
            "subjectPopChallengeBase64",
            "subjectPopChallengeSha256",
            "validity",
            "observedPriorLedgerReceipt",
            "observedPriorLedgerHead",
            "subjectPopSha256",
            "subjectPopSignature",
            "longLivedHostWitnessEnrollmentRecipeSha256",
            "provisionerSignature",
        ];
        match self {
            Self::Machine => MACHINE,
            Self::Runner => SUBJECT,
            Self::HostWitness => HOST_WITNESS,
        }
    }
}

#[derive(Clone)]
struct VerifiedEnrollmentSubjectKey {
    role: String,
    key_id: String,
    spki_der_base64: String,
    spki_der: Vec<u8>,
    spki_sha256: String,
    algorithm: String,
}

struct VerifiedLongLivedEnrollmentRecipes {
    root: VerifiedProvisioningAnchorRoot,
    machine_recipe: Value,
    runner_recipe: Value,
    host_witness_recipe: Value,
    runner_key: VerifiedEnrollmentSubjectKey,
    host_witness_key: VerifiedEnrollmentSubjectKey,
}

fn recipe_value_text<'a>(
    value: &'a Value,
    field_name: &str,
    code: LongLivedRecipeRejectionCode,
) -> Result<&'a str, LongLivedRecipeRejection> {
    value
        .get(field_name)
        .and_then(Value::as_str)
        .ok_or_else(|| long_lived_recipe_rejection(code, format!("{field_name} must be text")))
}

fn strict_canonical_recipe_json(
    bytes: &[u8],
    maximum: usize,
    code: LongLivedRecipeRejectionCode,
) -> Result<Value, LongLivedRecipeRejection> {
    if bytes.is_empty() || bytes.len() > maximum {
        return Err(long_lived_recipe_rejection(
            code,
            "long-lived enrollment JSON exceeds its exact byte cap",
        ));
    }
    match canonicalize_bootstrap_v2_for_parity(
        bytes,
        BootstrapV2SourceFormatForParity::CanonicalJson,
    ) {
        BootstrapV2CanonicalizationResultForParity::Canonicalized {
            canonical_bytes, ..
        } if canonical_bytes == bytes => serde_json::from_slice(bytes).map_err(|error| {
            long_lived_recipe_rejection(code, format!("enrollment JSON cannot be parsed: {error}"))
        }),
        BootstrapV2CanonicalizationResultForParity::Canonicalized { .. }
        | BootstrapV2CanonicalizationResultForParity::Rejected { .. } => Err(
            long_lived_recipe_rejection(code, "enrollment JSON is not exact CanonicalJsonV2"),
        ),
    }
}

fn canonical_recipe_wrapper_bytes(
    wrapper: &Value,
    expected_schema: &str,
    maximum: usize,
) -> Result<Vec<u8>, LongLivedRecipeRejection> {
    const FIELDS: &[&str] = &[
        "schemaVersion",
        "schemaId",
        "encoding",
        "bytesBase64",
        "byteLength",
        "sha256",
    ];
    let object = wrapper.as_object().ok_or_else(|| {
        long_lived_recipe_rejection(
            LongLivedRecipeRejectionCode::CanonicalBytesWrapperMismatch,
            "long-lived enrollment CanonicalBytesV2 wrapper is not an object",
        )
    })?;
    let actual = object.keys().map(String::as_str).collect::<BTreeSet<_>>();
    let expected = FIELDS.iter().copied().collect::<BTreeSet<_>>();
    if actual != expected
        || object.get("schemaVersion").and_then(Value::as_str) != Some("chaos.canonical-bytes/v2")
        || object.get("schemaId").and_then(Value::as_str) != Some(expected_schema)
        || object.get("encoding").and_then(Value::as_str) != Some("CanonicalJson")
    {
        return Err(long_lived_recipe_rejection(
            LongLivedRecipeRejectionCode::CanonicalBytesWrapperMismatch,
            "long-lived enrollment CanonicalBytesV2 metadata is not exact",
        ));
    }
    let encoded = object
        .get("bytesBase64")
        .and_then(Value::as_str)
        .unwrap_or_default();
    let bytes = BASE64.decode(encoded).map_err(|_| {
        long_lived_recipe_rejection(
            LongLivedRecipeRejectionCode::CanonicalBytesWrapperMismatch,
            "long-lived enrollment wrapper bytes are not base64",
        )
    })?;
    if BASE64.encode(&bytes) != encoded
        || bytes.len() > maximum
        || object.get("byteLength").and_then(Value::as_u64) != u64::try_from(bytes.len()).ok()
        || object.get("sha256").and_then(Value::as_str) != Some(digest(&bytes).as_str())
    {
        return Err(long_lived_recipe_rejection(
            LongLivedRecipeRejectionCode::CanonicalBytesWrapperMismatch,
            "long-lived enrollment CanonicalBytesV2 bytes, length, or digest drifted",
        ));
    }
    Ok(bytes)
}

fn recipe_from_enrollment_carrier(
    carrier_wrapper: &Value,
    kind: LongLivedRecipeKind,
) -> Result<Value, LongLivedRecipeRejection> {
    let carrier_bytes = canonical_recipe_wrapper_bytes(
        carrier_wrapper,
        kind.carrier_schema_version(),
        MAX_LONG_LIVED_ENROLLMENT_RECIPE_BYTES,
    )?;
    let carrier = strict_canonical_recipe_json(
        &carrier_bytes,
        MAX_LONG_LIVED_ENROLLMENT_RECIPE_BYTES,
        LongLivedRecipeRejectionCode::CarrierInvalidJson,
    )?;
    let carrier = carrier.as_object().ok_or_else(|| {
        long_lived_recipe_rejection(
            LongLivedRecipeRejectionCode::CarrierInvalidJson,
            "long-lived enrollment carrier is not an object",
        )
    })?;
    if carrier.contains_key("signedRecipe") {
        return Err(long_lived_recipe_rejection(
            LongLivedRecipeRejectionCode::UnsignedSignedRecipe,
            "signedRecipe is not a signed enrollment carrier field",
        ));
    }
    let recipe_wrapper = carrier.get("recipe").ok_or_else(|| {
        long_lived_recipe_rejection(
            LongLivedRecipeRejectionCode::RecipeMissing,
            "long-lived enrollment carrier has no complete recipe",
        )
    })?;
    let recipe_bytes = canonical_recipe_wrapper_bytes(
        recipe_wrapper,
        kind.schema_version(),
        MAX_LONG_LIVED_ENROLLMENT_RECIPE_BYTES,
    )?;
    strict_canonical_recipe_json(
        &recipe_bytes,
        MAX_LONG_LIVED_ENROLLMENT_RECIPE_BYTES,
        LongLivedRecipeRejectionCode::RecipeInvalidJson,
    )
}

fn witness_recipe_from_authority(
    authority: &Value,
    authority_field: &str,
    kind: LongLivedRecipeKind,
) -> Result<Value, LongLivedRecipeRejection> {
    let witness_bytes = canonical_recipe_wrapper_bytes(
        authority.get(authority_field).unwrap_or(&Value::Null),
        "chaos.host-promotion-witness/v2",
        MAX_HOST_PROMOTION_AUTHORITY_BYTES,
    )?;
    let witness = strict_canonical_recipe_json(
        &witness_bytes,
        MAX_HOST_PROMOTION_AUTHORITY_BYTES,
        LongLivedRecipeRejectionCode::CarrierInvalidJson,
    )?;
    if witness.get("witnessRole").and_then(Value::as_str) != Some(kind.kind()) {
        return Err(long_lived_recipe_rejection(
            LongLivedRecipeRejectionCode::WitnessRoleMismatch,
            format!(
                "{authority_field} does not carry the {} witness arm",
                kind.kind()
            ),
        ));
    }
    recipe_from_enrollment_carrier(
        witness.get("longLivedEnrollment").unwrap_or(&Value::Null),
        kind,
    )
}

fn assert_recipe_top_level_shape(
    recipe: &Value,
    kind: LongLivedRecipeKind,
) -> Result<(), LongLivedRecipeRejection> {
    let object = recipe.as_object().ok_or_else(|| {
        long_lived_recipe_rejection(
            LongLivedRecipeRejectionCode::RecipeSchemaViolation,
            "long-lived enrollment recipe is not an object",
        )
    })?;
    if object.get("schemaVersion").and_then(Value::as_str) != Some(kind.schema_version()) {
        return Err(long_lived_recipe_rejection(
            LongLivedRecipeRejectionCode::SchemaVersionMismatch,
            format!("{} recipe schemaVersion is not exact", kind.kind()),
        ));
    }
    if object.get("tag").and_then(Value::as_str) != Some(kind.tag()) {
        return Err(long_lived_recipe_rejection(
            LongLivedRecipeRejectionCode::TagMismatch,
            format!("{} recipe tag is not exact", kind.kind()),
        ));
    }
    if object.get("kind").and_then(Value::as_str) != Some(kind.kind()) {
        return Err(long_lived_recipe_rejection(
            LongLivedRecipeRejectionCode::KindMismatch,
            format!("{} recipe kind is not exact", kind.kind()),
        ));
    }
    if !object.contains_key("provisionerSignature") {
        return Err(long_lived_recipe_rejection(
            LongLivedRecipeRejectionCode::ProvisionerSignatureMissing,
            format!("{} recipe has no provisioner signature", kind.kind()),
        ));
    }
    if !matches!(kind, LongLivedRecipeKind::Machine) && !object.contains_key("subjectPopSignature")
    {
        return Err(long_lived_recipe_rejection(
            LongLivedRecipeRejectionCode::SubjectSignatureMissing,
            format!("{} recipe has no subject POP signature", kind.kind()),
        ));
    }
    if matches!(kind, LongLivedRecipeKind::Machine)
        && [
            "subject",
            "subjectKey",
            "subjectPopChallengeBase64",
            "subjectPopChallengeSha256",
            "subjectPopSha256",
            "subjectPopSignature",
        ]
        .iter()
        .any(|field_name| object.contains_key(*field_name))
    {
        return Err(long_lived_recipe_rejection(
            LongLivedRecipeRejectionCode::MachinePopForbidden,
            "Machine enrollment cannot invent a subject POP arm",
        ));
    }
    let actual = object.keys().map(String::as_str).collect::<BTreeSet<_>>();
    let expected = kind.fields().iter().copied().collect::<BTreeSet<_>>();
    if actual != expected {
        return Err(long_lived_recipe_rejection(
            LongLivedRecipeRejectionCode::FieldClosureMismatch,
            format!("{} recipe field closure is not exact", kind.kind()),
        ));
    }
    Ok(())
}

fn assert_recipe_schema(
    recipe: &Value,
    kind: LongLivedRecipeKind,
) -> Result<(), LongLivedRecipeRejection> {
    let schema: Value = serde_json::from_str(kind.schema_source()).map_err(|error| {
        long_lived_recipe_rejection(
            LongLivedRecipeRejectionCode::RecipeSchemaViolation,
            format!("{} recipe schema cannot be parsed: {error}", kind.kind()),
        )
    })?;
    let validator = jsonschema::draft7::new(&schema).map_err(|error| {
        long_lived_recipe_rejection(
            LongLivedRecipeRejectionCode::RecipeSchemaViolation,
            format!("{} recipe schema cannot compile: {error}", kind.kind()),
        )
    })?;
    let errors = validator
        .iter_errors(recipe)
        .map(|error| format!("{} {error}", error.instance_path()))
        .collect::<Vec<_>>();
    if !errors.is_empty() {
        return Err(long_lived_recipe_rejection(
            LongLivedRecipeRejectionCode::RecipeSchemaViolation,
            format!(
                "{} recipe schema rejected: {}",
                kind.kind(),
                errors.join("; ")
            ),
        ));
    }
    Ok(())
}

fn assert_recipe_anchor_joins(
    recipe: &Value,
    anchor: &Value,
    anchor_digest: &str,
) -> Result<(), LongLivedRecipeRejection> {
    if recipe.get("provisioningAnchorId") != anchor.get("anchorId") {
        return Err(long_lived_recipe_rejection(
            LongLivedRecipeRejectionCode::AnchorIdMismatch,
            "recipe provisioning-anchor identity differs from the fixed local anchor",
        ));
    }
    if recipe.get("provisioningAnchorGeneration") != anchor.get("anchorGeneration") {
        return Err(long_lived_recipe_rejection(
            LongLivedRecipeRejectionCode::AnchorGenerationMismatch,
            "recipe provisioning-anchor generation differs from the fixed local anchor",
        ));
    }
    if recipe
        .get("provisioningAnchorSha256")
        .and_then(Value::as_str)
        != Some(anchor_digest)
    {
        return Err(long_lived_recipe_rejection(
            LongLivedRecipeRejectionCode::AuthorityAnchorDigestMismatch,
            "recipe provisioning-anchor digest differs from the fixed local anchor",
        ));
    }
    if recipe.get("provisionerKeyDigest") != anchor.get("provisionerKeyDigest") {
        return Err(long_lived_recipe_rejection(
            LongLivedRecipeRejectionCode::AnchorKeyDigestMismatch,
            "recipe provisioner-key digest differs from the fixed local anchor",
        ));
    }
    if recipe.get("machineIdSha256") != anchor.get("machineIdSha256") {
        return Err(long_lived_recipe_rejection(
            LongLivedRecipeRejectionCode::AnchorMachineMismatch,
            "recipe machine digest differs from the fixed local anchor",
        ));
    }
    Ok(())
}

fn assert_provisioner_signature_metadata(
    signature: &Value,
    provisioner_key: &TrustedBootstrapKey,
) -> Result<(), LongLivedRecipeRejection> {
    if signature.get("role").and_then(Value::as_str) != Some("HostPromotionProvisioner") {
        return Err(long_lived_recipe_rejection(
            LongLivedRecipeRejectionCode::ProvisionerRoleMismatch,
            "recipe signature role is not HostPromotionProvisioner",
        ));
    }
    if signature.get("keyId").and_then(Value::as_str) != Some(&provisioner_key.key_id) {
        return Err(long_lived_recipe_rejection(
            LongLivedRecipeRejectionCode::ProvisionerKeyMismatch,
            "recipe provisioner signature key ID differs from the local anchor key",
        ));
    }
    let mut expected_spki = SPKI_PREFIX.to_vec();
    expected_spki.extend_from_slice(&provisioner_key.raw_public_key);
    if signature.get("spkiDerBase64").and_then(Value::as_str)
        != Some(BASE64.encode(&expected_spki).as_str())
        || signature.get("spkiSha256").and_then(Value::as_str) != Some(&provisioner_key.spki_sha256)
    {
        return Err(long_lived_recipe_rejection(
            LongLivedRecipeRejectionCode::ProvisionerSpkiMismatch,
            "recipe provisioner signature SPKI differs from the local anchor key",
        ));
    }
    if signature.get("algorithm").and_then(Value::as_str) != Some("Ed25519") {
        return Err(long_lived_recipe_rejection(
            LongLivedRecipeRejectionCode::ProvisionerAlgorithmMismatch,
            "recipe provisioner signature algorithm is not Ed25519",
        ));
    }
    Ok(())
}

fn recipe_signature_preimage(
    domain: &str,
    value: &Value,
) -> Result<Vec<u8>, LongLivedRecipeRejection> {
    let bytes = canonical(value);
    let length = u32::try_from(bytes.len()).map_err(|_| {
        long_lived_recipe_rejection(
            LongLivedRecipeRejectionCode::RecipeSchemaViolation,
            "long-lived recipe signature preimage exceeds u32",
        )
    })?;
    let mut preimage = domain.as_bytes().to_vec();
    preimage.push(0);
    preimage.extend_from_slice(&length.to_be_bytes());
    preimage.extend_from_slice(&bytes);
    Ok(preimage)
}

fn verify_provisioner_signature(
    recipe: &Value,
    kind: LongLivedRecipeKind,
    provisioner_key: &TrustedBootstrapKey,
) -> Result<(), LongLivedRecipeRejection> {
    let signature = recipe.get("provisionerSignature").unwrap_or(&Value::Null);
    assert_provisioner_signature_metadata(signature, provisioner_key)?;
    let signature_bytes = BASE64
        .decode(recipe_value_text(
            signature,
            "signatureBase64",
            LongLivedRecipeRejectionCode::ProvisionerSignatureInvalid,
        )?)
        .map_err(|_| {
            long_lived_recipe_rejection(
                LongLivedRecipeRejectionCode::ProvisionerSignatureInvalid,
                "provisioner signature is not base64",
            )
        })?;
    let signature = Signature::from_slice(&signature_bytes).map_err(|_| {
        long_lived_recipe_rejection(
            LongLivedRecipeRejectionCode::ProvisionerSignatureInvalid,
            "provisioner signature is not 64-byte Ed25519",
        )
    })?;
    let key = VerifyingKey::from_bytes(&provisioner_key.raw_public_key).map_err(|_| {
        long_lived_recipe_rejection(
            LongLivedRecipeRejectionCode::ProvisionerSignatureInvalid,
            "retained provisioner key no longer decodes",
        )
    })?;
    let mut preimage = recipe.clone();
    preimage
        .as_object_mut()
        .expect("closed recipe is an object")
        .remove("provisionerSignature");
    key.verify(
        &recipe_signature_preimage(kind.provisioner_domain(), &preimage)?,
        &signature,
    )
    .map_err(|_| {
        long_lived_recipe_rejection(
            if matches!(kind, LongLivedRecipeKind::Machine) {
                LongLivedRecipeRejectionCode::ProvisionerSignatureInvalid
            } else {
                LongLivedRecipeRejectionCode::SubjectSignatureAfterProvisionerSigning
            },
            "provisioner signature does not cover the exact complete recipe preimage",
        )
    })
}

fn parse_subject_key(
    recipe: &Value,
    kind: LongLivedRecipeKind,
) -> Result<VerifiedEnrollmentSubjectKey, LongLivedRecipeRejection> {
    let key = recipe.get("subjectKey").unwrap_or(&Value::Null);
    if key.get("role").and_then(Value::as_str) != Some(kind.kind()) {
        return Err(long_lived_recipe_rejection(
            LongLivedRecipeRejectionCode::SubjectKeyRoleMismatch,
            "subject-key role does not equal the recipe role",
        ));
    }
    let key_id = recipe_value_text(
        key,
        "keyId",
        LongLivedRecipeRejectionCode::SubjectKeyMalformedSpki,
    )?;
    let spki_der_base64 = recipe_value_text(
        key,
        "spkiDerBase64",
        LongLivedRecipeRejectionCode::SubjectKeyMalformedSpki,
    )?;
    let spki_der = BASE64.decode(spki_der_base64).map_err(|_| {
        long_lived_recipe_rejection(
            LongLivedRecipeRejectionCode::SubjectKeyMalformedSpki,
            "subject-key SPKI is not base64",
        )
    })?;
    if BASE64.encode(&spki_der) != spki_der_base64 {
        return Err(long_lived_recipe_rejection(
            LongLivedRecipeRejectionCode::SubjectKeyMalformedSpki,
            "subject-key SPKI is not canonical base64",
        ));
    }
    let spki_sha256 = recipe_value_text(
        key,
        "spkiSha256",
        LongLivedRecipeRejectionCode::SubjectKeySpkiDigestMismatch,
    )?;
    if digest(&spki_der) != spki_sha256 {
        return Err(long_lived_recipe_rejection(
            LongLivedRecipeRejectionCode::SubjectKeySpkiDigestMismatch,
            "subject-key SPKI digest is incorrect",
        ));
    }
    let algorithm = recipe_value_text(
        key,
        "algorithm",
        LongLivedRecipeRejectionCode::SubjectKeyMalformedSpki,
    )?;
    match algorithm {
        "Ed25519" => {
            let raw: [u8; 32] = spki_der
                .strip_prefix(SPKI_PREFIX)
                .and_then(|bytes| bytes.try_into().ok())
                .ok_or_else(|| {
                    long_lived_recipe_rejection(
                        LongLivedRecipeRejectionCode::SubjectKeyMalformedSpki,
                        "subject key is not canonical Ed25519 SPKI DER",
                    )
                })?;
            let key = VerifyingKey::from_bytes(&raw).map_err(|_| {
                long_lived_recipe_rejection(
                    LongLivedRecipeRejectionCode::SubjectKeyMalformedSpki,
                    "subject Ed25519 key does not decode",
                )
            })?;
            if key.is_weak() {
                return Err(long_lived_recipe_rejection(
                    LongLivedRecipeRejectionCode::SubjectKeyMalformedSpki,
                    "subject Ed25519 key is weak",
                ));
            }
        }
        "EcdsaP256Sha256LowS" => {
            P256VerifyingKey::from_public_key_der(&spki_der).map_err(|_| {
                long_lived_recipe_rejection(
                    LongLivedRecipeRejectionCode::SubjectKeyMalformedSpki,
                    "subject key is not P-256 SPKI DER",
                )
            })?;
        }
        "RsaPssSha256Salt32" => {
            let key = RsaPublicKey::from_public_key_der(&spki_der).map_err(|_| {
                long_lived_recipe_rejection(
                    LongLivedRecipeRejectionCode::SubjectKeyMalformedSpki,
                    "subject key is not RSA SPKI DER",
                )
            })?;
            if key.n().bits() < 3072 {
                return Err(long_lived_recipe_rejection(
                    LongLivedRecipeRejectionCode::SubjectKeyMalformedSpki,
                    "subject RSA modulus is below 3072 bits",
                ));
            }
        }
        _ => {
            return Err(long_lived_recipe_rejection(
                LongLivedRecipeRejectionCode::SubjectKeyMalformedSpki,
                "subject-key algorithm is outside the closed signature policy",
            ));
        }
    }
    Ok(VerifiedEnrollmentSubjectKey {
        role: kind.kind().to_owned(),
        key_id: key_id.to_owned(),
        spki_der_base64: spki_der_base64.to_owned(),
        spki_der,
        spki_sha256: spki_sha256.to_owned(),
        algorithm: algorithm.to_owned(),
    })
}

fn assert_subject_signature_metadata(
    signature: &Value,
    key: &VerifiedEnrollmentSubjectKey,
) -> Result<(), LongLivedRecipeRejection> {
    if signature.get("role").and_then(Value::as_str) != Some(&key.role) {
        return Err(long_lived_recipe_rejection(
            LongLivedRecipeRejectionCode::SubjectSignatureRoleMismatch,
            "subject POP signature role does not equal the recipe role",
        ));
    }
    if signature.get("keyId").and_then(Value::as_str) != Some(&key.key_id) {
        return Err(long_lived_recipe_rejection(
            LongLivedRecipeRejectionCode::SubjectSignatureKeyMismatch,
            "subject POP signature key ID does not equal subjectKey",
        ));
    }
    if signature.get("spkiDerBase64").and_then(Value::as_str) != Some(&key.spki_der_base64)
        || signature.get("spkiSha256").and_then(Value::as_str) != Some(&key.spki_sha256)
    {
        return Err(long_lived_recipe_rejection(
            LongLivedRecipeRejectionCode::SubjectSignatureSpkiMismatch,
            "subject POP signature SPKI does not equal subjectKey",
        ));
    }
    if signature.get("algorithm").and_then(Value::as_str) != Some(&key.algorithm) {
        return Err(long_lived_recipe_rejection(
            LongLivedRecipeRejectionCode::SubjectSignatureAlgorithmMismatch,
            "subject POP signature algorithm does not equal subjectKey",
        ));
    }
    Ok(())
}

fn verify_subject_signature_crypto(
    signature: &Value,
    key: &VerifiedEnrollmentSubjectKey,
    preimage: &[u8],
) -> Result<(), LongLivedRecipeRejection> {
    let encoded = recipe_value_text(
        signature,
        "signatureBase64",
        LongLivedRecipeRejectionCode::SubjectPopSignatureInvalid,
    )?;
    let signature_bytes = BASE64.decode(encoded).map_err(|_| {
        long_lived_recipe_rejection(
            LongLivedRecipeRejectionCode::SubjectPopSignatureInvalid,
            "subject POP signature is not base64",
        )
    })?;
    if BASE64.encode(&signature_bytes) != encoded {
        return Err(long_lived_recipe_rejection(
            LongLivedRecipeRejectionCode::SubjectPopSignatureInvalid,
            "subject POP signature is not canonical base64",
        ));
    }
    match key.algorithm.as_str() {
        "Ed25519" => {
            let raw: [u8; 32] = key.spki_der[SPKI_PREFIX.len()..]
                .try_into()
                .expect("verified Ed25519 SPKI width");
            let verifying_key = VerifyingKey::from_bytes(&raw).map_err(|_| {
                long_lived_recipe_rejection(
                    LongLivedRecipeRejectionCode::SubjectPopSignatureInvalid,
                    "verified subject Ed25519 key no longer decodes",
                )
            })?;
            let signature = Signature::from_slice(&signature_bytes).map_err(|_| {
                long_lived_recipe_rejection(
                    LongLivedRecipeRejectionCode::SubjectPopSignatureInvalid,
                    "subject POP signature is not 64-byte Ed25519",
                )
            })?;
            verifying_key.verify(preimage, &signature).map_err(|_| {
                long_lived_recipe_rejection(
                    LongLivedRecipeRejectionCode::SubjectPopSignatureInvalid,
                    "subject Ed25519 POP signature does not verify",
                )
            })
        }
        "EcdsaP256Sha256LowS" => {
            let signature = parse_permissive_p256_der(&signature_bytes).ok_or_else(|| {
                long_lived_recipe_rejection(
                    LongLivedRecipeRejectionCode::SubjectPopSignatureInvalid,
                    "subject P-256 POP signature is not DER",
                )
            })?;
            if signature.to_der().as_bytes() != signature_bytes
                || signature.normalize_s() != signature
            {
                return Err(long_lived_recipe_rejection(
                    LongLivedRecipeRejectionCode::SubjectPopSignatureInvalid,
                    "subject P-256 POP signature is not strict-DER low-S",
                ));
            }
            P256VerifyingKey::from_public_key_der(&key.spki_der)
                .expect("verified P-256 SPKI")
                .verify(preimage, &signature)
                .map_err(|_| {
                    long_lived_recipe_rejection(
                        LongLivedRecipeRejectionCode::SubjectPopSignatureInvalid,
                        "subject P-256 POP signature does not verify",
                    )
                })
        }
        "RsaPssSha256Salt32" => {
            let public_key = RsaPublicKey::from_public_key_der(&key.spki_der)
                .expect("verified RSA subject SPKI");
            let salt_length = rsa_pss_sha256_salt_length(&public_key, &signature_bytes)
                .ok_or_else(|| {
                    long_lived_recipe_rejection(
                        LongLivedRecipeRejectionCode::SubjectPopSignatureInvalid,
                        "subject RSA-PSS POP signature is malformed",
                    )
                })?;
            if salt_length != 32 {
                return Err(long_lived_recipe_rejection(
                    LongLivedRecipeRejectionCode::SubjectPopSignatureInvalid,
                    "subject RSA-PSS POP signature does not use salt32",
                ));
            }
            let signature =
                RsaPssSignature::try_from(signature_bytes.as_slice()).map_err(|_| {
                    long_lived_recipe_rejection(
                        LongLivedRecipeRejectionCode::SubjectPopSignatureInvalid,
                        "subject RSA-PSS POP signature has the wrong width",
                    )
                })?;
            RsaPssVerifyingKey::<Sha256Hasher>::new_with_salt_len(public_key, 32)
                .verify(preimage, &signature)
                .map_err(|_| {
                    long_lived_recipe_rejection(
                        LongLivedRecipeRejectionCode::SubjectPopSignatureInvalid,
                        "subject RSA-PSS/SHA-256 POP signature does not verify",
                    )
                })
        }
        _ => unreachable!("verified subject algorithm is closed"),
    }
}

fn subject_pop_digest_preimage(recipe: &Value) -> Value {
    let mut fields = Map::new();
    for field_name in [
        "kind",
        "provisioningAnchorId",
        "provisioningAnchorGeneration",
        "provisioningAnchorSha256",
        "provisionerKeyDigest",
        "machineIdSha256",
        "bootId",
        "nodeUid",
        "hostIncarnation",
        "enrollmentId",
        "enrollmentEpoch",
        "subject",
        "subjectKey",
        "subjectPopChallengeBase64",
        "subjectPopChallengeSha256",
        "validity",
        "observedPriorLedgerReceipt",
        "observedPriorLedgerHead",
    ] {
        fields.insert(field_name.to_owned(), recipe[field_name].clone());
    }
    Value::Object(fields)
}

fn subject_pop_signature_preimage(recipe: &Value) -> Value {
    json!({
        "subjectPopSha256": recipe["subjectPopSha256"],
        "subjectPopChallengeBase64": recipe["subjectPopChallengeBase64"],
        "subjectPopChallengeSha256": recipe["subjectPopChallengeSha256"],
        "subject": recipe["subject"],
        "subjectKey": recipe["subjectKey"],
    })
}

fn recipe_digest_preimage(recipe: &Value, kind: LongLivedRecipeKind) -> Value {
    let mut preimage = recipe.clone();
    let object = preimage
        .as_object_mut()
        .expect("closed long-lived recipe is an object");
    object.remove(kind.recipe_digest_field());
    object.remove("provisionerSignature");
    preimage
}

fn assert_subject_recipe_digest(
    recipe: &Value,
    kind: LongLivedRecipeKind,
) -> Result<(), LongLivedRecipeRejection> {
    let supplied = recipe_value_text(
        recipe,
        kind.recipe_digest_field(),
        LongLivedRecipeRejectionCode::RecipeDigestMismatch,
    )?;
    let full_preimage = recipe_digest_preimage(recipe, kind);
    let expected = domain_digest(kind.recipe_digest_domain(), &full_preimage).map_err(|error| {
        long_lived_recipe_rejection(LongLivedRecipeRejectionCode::RecipeDigestMismatch, error.0)
    })?;
    if supplied == expected {
        return Ok(());
    }

    let mut legacy_preimage = full_preimage.clone();
    legacy_preimage
        .as_object_mut()
        .expect("recipe digest preimage is an object")
        .remove("subjectPopSignature");
    let legacy = domain_digest(kind.recipe_digest_domain(), &legacy_preimage).map_err(|error| {
        long_lived_recipe_rejection(LongLivedRecipeRejectionCode::RecipeDigestMismatch, error.0)
    })?;
    let old_domain = domain_digest(kind.provisioner_domain(), &full_preimage).map_err(|error| {
        long_lived_recipe_rejection(LongLivedRecipeRejectionCode::RecipeDigestMismatch, error.0)
    })?;
    if supplied == legacy || supplied == old_domain {
        return Err(long_lived_recipe_rejection(
            LongLivedRecipeRejectionCode::LegacyRecipeDigestOrdering,
            "role recipe digest uses the old pre-signature ordering or domain",
        ));
    }

    let mut signature_bytes_excluded = full_preimage;
    signature_bytes_excluded["subjectPopSignature"]
        .as_object_mut()
        .expect("closed subject signature is an object")
        .remove("signatureBase64");
    let excluded =
        domain_digest(kind.recipe_digest_domain(), &signature_bytes_excluded).map_err(|error| {
            long_lived_recipe_rejection(LongLivedRecipeRejectionCode::RecipeDigestMismatch, error.0)
        })?;
    if supplied == excluded {
        return Err(long_lived_recipe_rejection(
            LongLivedRecipeRejectionCode::RecipeDigestExcludesSubjectSignatureBytes,
            "role recipe digest excludes the exact subject-signature bytes",
        ));
    }
    Err(long_lived_recipe_rejection(
        LongLivedRecipeRejectionCode::ValidSubjectSignatureSubstitution,
        "a valid subject signature was substituted without its exact recipe digest",
    ))
}

fn verify_machine_recipe(
    recipe: &Value,
    anchor: &Value,
    local_anchor: &VerifiedLocalProvisioningAnchor,
) -> Result<(), LongLivedRecipeRejection> {
    let kind = LongLivedRecipeKind::Machine;
    assert_recipe_top_level_shape(recipe, kind)?;
    assert_provisioner_signature_metadata(
        &recipe["provisionerSignature"],
        &local_anchor.provisioner_key,
    )?;
    assert_recipe_schema(recipe, kind)?;
    assert_recipe_anchor_joins(recipe, anchor, &local_anchor.anchor_digest)?;
    let supplied = recipe_value_text(
        recipe,
        kind.recipe_digest_field(),
        LongLivedRecipeRejectionCode::RecipeDigestMismatch,
    )?;
    let expected = domain_digest(
        kind.recipe_digest_domain(),
        &recipe_digest_preimage(recipe, kind),
    )
    .map_err(|error| {
        long_lived_recipe_rejection(LongLivedRecipeRejectionCode::RecipeDigestMismatch, error.0)
    })?;
    if supplied != expected {
        return Err(long_lived_recipe_rejection(
            LongLivedRecipeRejectionCode::RecipeDigestMismatch,
            "Machine recipe digest does not cover its exact preimage",
        ));
    }
    verify_provisioner_signature(recipe, kind, &local_anchor.provisioner_key)
}

fn verify_subject_recipe(
    recipe: &Value,
    kind: LongLivedRecipeKind,
    anchor: &Value,
    local_anchor: &VerifiedLocalProvisioningAnchor,
) -> Result<(VerifiedEnrollmentSubjectKey, [u8; 32]), LongLivedRecipeRejection> {
    assert_recipe_top_level_shape(recipe, kind)?;
    assert_provisioner_signature_metadata(
        &recipe["provisionerSignature"],
        &local_anchor.provisioner_key,
    )?;
    let subject_key = parse_subject_key(recipe, kind)?;
    let subject_signature = &recipe["subjectPopSignature"];
    assert_subject_signature_metadata(subject_signature, &subject_key)?;
    assert_recipe_anchor_joins(recipe, anchor, &local_anchor.anchor_digest)?;
    let subject = &recipe["subject"];
    if subject.get("role").and_then(Value::as_str) != Some(kind.kind())
        || ["machineIdSha256", "bootId", "nodeUid", "hostIncarnation"]
            .iter()
            .any(|field_name| subject.get(*field_name) != recipe.get(*field_name))
    {
        return Err(long_lived_recipe_rejection(
            LongLivedRecipeRejectionCode::SubjectIdentityMismatch,
            "subject identity does not join the role recipe host identity",
        ));
    }
    let challenge = BASE64
        .decode(recipe_value_text(
            recipe,
            "subjectPopChallengeBase64",
            LongLivedRecipeRejectionCode::SubjectPopChallengeLength,
        )?)
        .map_err(|_| {
            long_lived_recipe_rejection(
                LongLivedRecipeRejectionCode::SubjectPopChallengeLength,
                "subject POP challenge is not base64",
            )
        })?;
    let challenge: [u8; 32] = challenge.try_into().map_err(|_| {
        long_lived_recipe_rejection(
            LongLivedRecipeRejectionCode::SubjectPopChallengeLength,
            "subject POP challenge is not exactly 32 bytes",
        )
    })?;
    if challenge.iter().all(|byte| *byte == 0) {
        return Err(long_lived_recipe_rejection(
            LongLivedRecipeRejectionCode::SubjectPopChallengeAllZero,
            "subject POP challenge is all zero",
        ));
    }
    if recipe
        .get("subjectPopChallengeSha256")
        .and_then(Value::as_str)
        != Some(digest(&challenge).as_str())
    {
        return Err(long_lived_recipe_rejection(
            LongLivedRecipeRejectionCode::SubjectPopChallengeDigestMismatch,
            "subject POP challenge digest does not hash the exact challenge bytes",
        ));
    }
    assert_recipe_schema(recipe, kind)?;
    let pop_digest_domain = kind
        .subject_pop_digest_domain()
        .expect("subject-bearing recipe has POP digest domain");
    let expected_pop_digest =
        domain_digest(pop_digest_domain, &subject_pop_digest_preimage(recipe)).map_err(
            |error| {
                long_lived_recipe_rejection(
                    LongLivedRecipeRejectionCode::SubjectPopDigestMismatch,
                    error.0,
                )
            },
        )?;
    if recipe.get("subjectPopSha256").and_then(Value::as_str) != Some(expected_pop_digest.as_str())
    {
        return Err(long_lived_recipe_rejection(
            LongLivedRecipeRejectionCode::SubjectPopDigestMismatch,
            "subject POP digest does not cover the exact role-selected fields",
        ));
    }
    let pop_signature_preimage = subject_pop_signature_preimage(recipe);
    verify_subject_signature_crypto(
        subject_signature,
        &subject_key,
        &recipe_signature_preimage(
            kind.subject_pop_domain()
                .expect("subject-bearing recipe has POP signature domain"),
            &pop_signature_preimage,
        )?,
    )?;
    assert_subject_recipe_digest(recipe, kind)?;
    verify_provisioner_signature(recipe, kind, &local_anchor.provisioner_key)?;
    Ok((subject_key, challenge))
}

fn verify_long_lived_enrollment_recipes(
    root: VerifiedProvisioningAnchorRoot,
) -> Result<VerifiedLongLivedEnrollmentRecipes, LongLivedRecipeRejection> {
    let authority: Value = serde_json::from_slice(&root.authority_bytes).map_err(|error| {
        long_lived_recipe_rejection(
            LongLivedRecipeRejectionCode::CarrierInvalidJson,
            format!("verified HostPromotionAuthority no longer parses: {error}"),
        )
    })?;
    if authority
        .get("provisioningAnchorSha256")
        .and_then(Value::as_str)
        != Some(&root.local_anchor.anchor_digest)
    {
        return Err(long_lived_recipe_rejection(
            LongLivedRecipeRejectionCode::AuthorityAnchorDigestMismatch,
            "HostPromotionAuthority anchor digest alias differs from the local anchor",
        ));
    }
    let anchor: Value =
        serde_json::from_slice(&root.local_anchor.canonical_bytes.bytes).map_err(|error| {
            long_lived_recipe_rejection(
                LongLivedRecipeRejectionCode::CarrierInvalidJson,
                format!("verified local anchor no longer parses: {error}"),
            )
        })?;
    let machine_recipe = recipe_from_enrollment_carrier(
        authority.get("machineEnrollment").unwrap_or(&Value::Null),
        LongLivedRecipeKind::Machine,
    )?;
    let runner_recipe =
        witness_recipe_from_authority(&authority, "runnerWitness", LongLivedRecipeKind::Runner)?;
    let host_witness_recipe =
        witness_recipe_from_authority(&authority, "hostWitness", LongLivedRecipeKind::HostWitness)?;
    verify_machine_recipe(&machine_recipe, &anchor, &root.local_anchor)?;
    let (runner_key, runner_challenge) = verify_subject_recipe(
        &runner_recipe,
        LongLivedRecipeKind::Runner,
        &anchor,
        &root.local_anchor,
    )?;
    let (host_witness_key, host_witness_challenge) = verify_subject_recipe(
        &host_witness_recipe,
        LongLivedRecipeKind::HostWitness,
        &anchor,
        &root.local_anchor,
    )?;
    if runner_challenge == host_witness_challenge {
        return Err(long_lived_recipe_rejection(
            LongLivedRecipeRejectionCode::SubjectPopChallengeReused,
            "Runner and HostWitness POP challenges are reused",
        ));
    }
    Ok(VerifiedLongLivedEnrollmentRecipes {
        root,
        machine_recipe,
        runner_recipe,
        host_witness_recipe,
        runner_key,
        host_witness_key,
    })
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

fn host_promotion_ledger_rejection(
    code: HostPromotionLedgerRejectionCode,
    detail: impl Into<String>,
) -> HostPromotionLedgerRejection {
    HostPromotionLedgerRejection {
        code,
        detail: detail.into(),
    }
}

#[derive(Clone)]
struct HostPromotionLedgerReplay {
    kind: LongLivedRecipeKind,
    record_bytes: Vec<Vec<u8>>,
    observed_current_head: Value,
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

fn ledger_value_u64(value: &Value, field_name: &str) -> Option<u64> {
    value.get(field_name).and_then(Value::as_u64)
}

fn ledger_value_text<'a>(value: &'a Value, field_name: &str) -> Option<&'a str> {
    value.get(field_name).and_then(Value::as_str)
}

fn host_promotion_ledger_json(
    bytes: &[u8],
    maximum: usize,
    code: HostPromotionLedgerRejectionCode,
    label: &str,
) -> Result<Value, HostPromotionLedgerRejection> {
    if bytes.is_empty() || bytes.len() > maximum {
        return Err(host_promotion_ledger_rejection(
            code,
            format!("{label} exceeds its exact byte cap"),
        ));
    }
    match canonicalize_bootstrap_v2_for_parity(
        bytes,
        BootstrapV2SourceFormatForParity::CanonicalJson,
    ) {
        BootstrapV2CanonicalizationResultForParity::Canonicalized {
            canonical_bytes, ..
        } if canonical_bytes == bytes => serde_json::from_slice(bytes).map_err(|error| {
            host_promotion_ledger_rejection(code, format!("{label} cannot be parsed: {error}"))
        }),
        BootstrapV2CanonicalizationResultForParity::Canonicalized { .. }
        | BootstrapV2CanonicalizationResultForParity::Rejected { .. } => Err(
            host_promotion_ledger_rejection(code, format!("{label} is not CanonicalJsonV2")),
        ),
    }
}

fn host_promotion_ledger_wrapper_bytes(
    wrapper: &Value,
    expected_schema: &str,
    maximum: usize,
    missing_code: HostPromotionLedgerRejectionCode,
    forged_code: HostPromotionLedgerRejectionCode,
    label: &str,
) -> Result<Vec<u8>, HostPromotionLedgerRejection> {
    if wrapper.is_null() {
        return Err(host_promotion_ledger_rejection(
            missing_code,
            format!("{label} is missing"),
        ));
    }
    canonical_recipe_wrapper_bytes(wrapper, expected_schema, maximum).map_err(|error| {
        host_promotion_ledger_rejection(forged_code, format!("{label}: {}", error.detail))
    })
}

fn current_host_promotion_ledger_artifacts(
    enrollment: &VerifiedLongLivedEnrollmentRecipes,
) -> Result<CurrentHostPromotionLedgerArtifacts, HostPromotionLedgerRejection> {
    let authority: Value =
        serde_json::from_slice(&enrollment.root.authority_bytes).map_err(|error| {
            host_promotion_ledger_rejection(
                HostPromotionLedgerRejectionCode::EnrollmentRecordForged,
                format!("verified HostPromotionAuthority no longer parses: {error}"),
            )
        })?;
    let machine_record_bytes = host_promotion_ledger_wrapper_bytes(
        authority.get("machineEnrollment").unwrap_or(&Value::Null),
        LongLivedRecipeKind::Machine.carrier_schema_version(),
        MAX_LONG_LIVED_ENROLLMENT_RECIPE_BYTES,
        HostPromotionLedgerRejectionCode::EnrollmentRecordMissing,
        HostPromotionLedgerRejectionCode::EnrollmentRecordForged,
        "Machine current enrollment record",
    )?;
    let machine_root = authority
        .get("machineEnrollmentRoot")
        .filter(|root| !root.is_null())
        .cloned()
        .ok_or_else(|| {
            host_promotion_ledger_rejection(
                HostPromotionLedgerRejectionCode::EnrollmentRootMissing,
                "Machine current enrollment root is missing",
            )
        })?;

    let mut witness_records = Vec::with_capacity(2);
    let mut witness_roots = Vec::with_capacity(2);
    for (field_name, kind) in [
        ("runnerWitness", LongLivedRecipeKind::Runner),
        ("hostWitness", LongLivedRecipeKind::HostWitness),
    ] {
        let witness_bytes = host_promotion_ledger_wrapper_bytes(
            authority.get(field_name).unwrap_or(&Value::Null),
            "chaos.host-promotion-witness/v2",
            MAX_HOST_PROMOTION_AUTHORITY_BYTES,
            HostPromotionLedgerRejectionCode::EnrollmentRecordMissing,
            HostPromotionLedgerRejectionCode::EnrollmentRecordForged,
            field_name,
        )?;
        let witness = host_promotion_ledger_json(
            &witness_bytes,
            MAX_HOST_PROMOTION_AUTHORITY_BYTES,
            HostPromotionLedgerRejectionCode::EnrollmentRecordForged,
            field_name,
        )?;
        let record_bytes = host_promotion_ledger_wrapper_bytes(
            witness.get("longLivedEnrollment").unwrap_or(&Value::Null),
            kind.carrier_schema_version(),
            MAX_LONG_LIVED_ENROLLMENT_RECIPE_BYTES,
            HostPromotionLedgerRejectionCode::EnrollmentRecordMissing,
            HostPromotionLedgerRejectionCode::EnrollmentRecordForged,
            &format!("{} current enrollment record", kind.kind()),
        )?;
        let root = witness
            .get("longLivedEnrollmentRoot")
            .filter(|root| !root.is_null())
            .cloned()
            .ok_or_else(|| {
                host_promotion_ledger_rejection(
                    HostPromotionLedgerRejectionCode::EnrollmentRootMissing,
                    format!("{} current enrollment root is missing", kind.kind()),
                )
            })?;
        let witness_machine_bytes = host_promotion_ledger_wrapper_bytes(
            witness.get("machineEnrollment").unwrap_or(&Value::Null),
            LongLivedRecipeKind::Machine.carrier_schema_version(),
            MAX_LONG_LIVED_ENROLLMENT_RECIPE_BYTES,
            HostPromotionLedgerRejectionCode::EnrollmentRecordMissing,
            HostPromotionLedgerRejectionCode::EnrollmentRecordForged,
            &format!("{field_name} Machine enrollment record"),
        )?;
        if witness_machine_bytes != machine_record_bytes {
            return Err(host_promotion_ledger_rejection(
                HostPromotionLedgerRejectionCode::EnrollmentRecordForged,
                format!("{field_name} carries a different Machine enrollment record"),
            ));
        }
        if witness.get("machineEnrollmentRoot") != Some(&machine_root) {
            return Err(host_promotion_ledger_rejection(
                HostPromotionLedgerRejectionCode::EnrollmentRootForged,
                format!("{field_name} carries a different Machine enrollment root"),
            ));
        }
        witness_records.push(record_bytes);
        witness_roots.push(root);
    }

    Ok(CurrentHostPromotionLedgerArtifacts {
        record_bytes: [
            machine_record_bytes,
            witness_records.remove(0),
            witness_records.remove(0),
        ],
        roots: [
            machine_root,
            witness_roots.remove(0),
            witness_roots.remove(0),
        ],
    })
}

fn parse_host_promotion_ledger_record(
    bytes: &[u8],
    kind: LongLivedRecipeKind,
) -> Result<ParsedHostPromotionLedgerRecord, HostPromotionLedgerRejection> {
    let value = host_promotion_ledger_json(
        bytes,
        MAX_LONG_LIVED_ENROLLMENT_RECIPE_BYTES,
        HostPromotionLedgerRejectionCode::EnrollmentRecordForged,
        "long-lived enrollment record",
    )?;
    let object = value.as_object().ok_or_else(|| {
        host_promotion_ledger_rejection(
            HostPromotionLedgerRejectionCode::EnrollmentRecordForged,
            "long-lived enrollment record is not an object",
        )
    })?;
    let recipe_wrapper = object.get("recipe").ok_or_else(|| {
        host_promotion_ledger_rejection(
            HostPromotionLedgerRejectionCode::EnrollmentRecipeMissing,
            "long-lived enrollment record has no recipe",
        )
    })?;
    let receipt = object
        .get("receipt")
        .filter(|value| !value.is_null())
        .cloned()
        .ok_or_else(|| {
            host_promotion_ledger_rejection(
                HostPromotionLedgerRejectionCode::EnrollmentReceiptMissing,
                "long-lived enrollment record has no receipt",
            )
        })?;
    let resulting_head = object
        .get("resultingHead")
        .filter(|value| !value.is_null())
        .cloned()
        .ok_or_else(|| {
            host_promotion_ledger_rejection(
                HostPromotionLedgerRejectionCode::EnrollmentHeadMissing,
                "long-lived enrollment record has no resulting head",
            )
        })?;
    let recipe_bytes = host_promotion_ledger_wrapper_bytes(
        recipe_wrapper,
        kind.schema_version(),
        MAX_LONG_LIVED_ENROLLMENT_RECIPE_BYTES,
        HostPromotionLedgerRejectionCode::EnrollmentRecipeMissing,
        HostPromotionLedgerRejectionCode::EnrollmentRecipeForged,
        "long-lived enrollment recipe",
    )?;
    let recipe = host_promotion_ledger_json(
        &recipe_bytes,
        MAX_LONG_LIVED_ENROLLMENT_RECIPE_BYTES,
        HostPromotionLedgerRejectionCode::EnrollmentRecipeForged,
        "long-lived enrollment recipe",
    )?;
    Ok(ParsedHostPromotionLedgerRecord {
        bytes: bytes.to_vec(),
        value,
        recipe_bytes,
        recipe,
        receipt,
        resulting_head,
    })
}

fn reordered_permutation(values: &[u64]) -> bool {
    if values.len() < 2 {
        return false;
    }
    let expected = (1..=values.len())
        .filter_map(|value| u64::try_from(value).ok())
        .collect::<Vec<_>>();
    let mut sorted = values.to_vec();
    sorted.sort_unstable();
    sorted == expected && values != expected
}

fn host_promotion_record_is_forged(
    record: &ParsedHostPromotionLedgerRecord,
    kind: LongLivedRecipeKind,
) -> bool {
    const FIELDS: &[&str] = &[
        "schemaVersion",
        "recordKind",
        "tag",
        "recipe",
        "receipt",
        "resultingHead",
        "recordSha256",
    ];
    let Some(object) = record.value.as_object() else {
        return true;
    };
    let actual = object.keys().map(String::as_str).collect::<BTreeSet<_>>();
    let expected = FIELDS.iter().copied().collect::<BTreeSet<_>>();
    if actual != expected
        || ledger_value_text(&record.value, "schemaVersion") != Some(kind.carrier_schema_version())
        || ledger_value_text(&record.value, "recordKind") != Some(kind.kind())
        || ledger_value_text(&record.value, "tag") != Some("LongLivedEnrollmentRecord")
    {
        return true;
    }
    let mut preimage = object.clone();
    let claimed_digest = preimage
        .remove("recordSha256")
        .and_then(|value| value.as_str().map(ToOwned::to_owned));
    let expected_digest = domain_digest(
        HOST_PROMOTION_ENROLLMENT_RECORD_DIGEST_DOMAIN,
        &Value::Object(preimage),
    )
    .ok();
    if claimed_digest != expected_digest {
        return true;
    }
    let Ok(schema) = serde_json::from_str::<Value>(kind.carrier_schema_source()) else {
        return true;
    };
    let Ok(validator) = jsonschema::draft7::new(&schema) else {
        return true;
    };
    !validator.is_valid(&record.value)
}

fn host_promotion_receipt_is_forged(
    record: &ParsedHostPromotionLedgerRecord,
    binding: &Value,
    previous_head: &Value,
) -> bool {
    const FIELDS: &[&str] = &[
        "schemaVersion",
        "ledgerId",
        "fileIdentity",
        "fileObservationBefore",
        "fileObservationAfter",
        "sequence",
        "startOffset",
        "endOffset",
        "framedLength",
        "previousHeadSha256",
        "payloadSha256",
        "frameSha256",
        "headSha256",
    ];
    let Some(receipt) = record.receipt.as_object() else {
        return true;
    };
    let actual = receipt.keys().map(String::as_str).collect::<BTreeSet<_>>();
    let expected = FIELDS.iter().copied().collect::<BTreeSet<_>>();
    let start = ledger_value_u64(&record.receipt, "startOffset");
    let end = ledger_value_u64(&record.receipt, "endOffset");
    let framed = ledger_value_u64(&record.receipt, "framedLength");
    let before_size = record
        .receipt
        .pointer("/fileObservationBefore/size")
        .and_then(Value::as_str);
    let after_size = record
        .receipt
        .pointer("/fileObservationAfter/size")
        .and_then(Value::as_str);
    let mut framed_bytes = record.recipe_bytes.clone();
    framed_bytes.push(b'\n');
    let mut preimage = receipt.clone();
    let claimed_head = preimage
        .remove("headSha256")
        .and_then(|value| value.as_str().map(ToOwned::to_owned));
    let expected_head = domain_digest(
        HOST_PROMOTION_LEDGER_HEAD_DIGEST_DOMAIN,
        &Value::Object(preimage),
    )
    .ok();
    actual != expected
        || canonical(&record.receipt).len() > MAX_HOST_PROMOTION_LEDGER_RECEIPT_BYTES
        || ledger_value_text(&record.receipt, "schemaVersion")
            != Some("chaos.host-promotion-ledger-receipt/v2")
        || record.receipt.get("fileIdentity") != binding.get("fileIdentity")
        || record
            .receipt
            .pointer("/fileObservationBefore/stableIdentity")
            != binding.get("fileIdentity")
        || record
            .receipt
            .pointer("/fileObservationAfter/stableIdentity")
            != binding.get("fileIdentity")
        || start
            .zip(framed)
            .and_then(|(start, framed)| start.checked_add(framed))
            != end
        || before_size.and_then(|size| canonical_decimal(size, "before size").ok()) != start
        || after_size.and_then(|size| canonical_decimal(size, "after size").ok()) != end
        || ledger_value_text(&record.receipt, "previousHeadSha256")
            != ledger_value_text(previous_head, "headSha256")
        || ledger_value_text(&record.receipt, "payloadSha256")
            != Some(digest(&record.recipe_bytes).as_str())
        || ledger_value_text(&record.receipt, "frameSha256") != Some(digest(&framed_bytes).as_str())
        || claimed_head != expected_head
}

fn host_promotion_head_is_forged(
    head: &Value,
    receipt: &Value,
    binding: &Value,
    kind: LongLivedRecipeKind,
) -> bool {
    const FIELDS: &[&str] = &[
        "ledgerId",
        "fileIdentitySha256",
        "sequence",
        "endOffset",
        "headSha256",
    ];
    let Some(object) = head.as_object() else {
        return true;
    };
    let actual = object.keys().map(String::as_str).collect::<BTreeSet<_>>();
    let expected = FIELDS.iter().copied().collect::<BTreeSet<_>>();
    actual != expected
        || canonical(head).len() > MAX_HOST_PROMOTION_LEDGER_HEAD_BYTES
        || ledger_value_text(head, "ledgerId") != Some(kind.ledger_id())
        || head.get("fileIdentitySha256") != binding.get("fileIdentitySha256")
        || ledger_value_u64(head, "sequence") != ledger_value_u64(receipt, "sequence")
        || ledger_value_u64(head, "endOffset") != ledger_value_u64(receipt, "endOffset")
        || ledger_value_text(head, "headSha256") != ledger_value_text(receipt, "headSha256")
}

fn host_promotion_root_is_forged(
    root: &Value,
    record: &ParsedHostPromotionLedgerRecord,
    kind: LongLivedRecipeKind,
    anchor_digest: &str,
) -> bool {
    const FIELDS: &[&str] = &[
        "kind",
        "currentRecordSha256",
        "receipt",
        "head",
        "provisioningAnchorSha256",
    ];
    let Some(object) = root.as_object() else {
        return true;
    };
    let actual = object.keys().map(String::as_str).collect::<BTreeSet<_>>();
    let expected = FIELDS.iter().copied().collect::<BTreeSet<_>>();
    actual != expected
        || ledger_value_text(root, "kind") != Some(kind.kind())
        || root.get("currentRecordSha256") != record.value.get("recordSha256")
        || root.get("receipt") != Some(&record.receipt)
        || root.get("head") != Some(&record.resulting_head)
        || ledger_value_text(root, "provisioningAnchorSha256") != Some(anchor_digest)
}

fn verify_host_promotion_record_recipe(
    record: &ParsedHostPromotionLedgerRecord,
    kind: LongLivedRecipeKind,
    anchor: &Value,
    local_anchor: &VerifiedLocalProvisioningAnchor,
) -> bool {
    match kind {
        LongLivedRecipeKind::Machine => {
            verify_machine_recipe(&record.recipe, anchor, local_anchor).is_ok()
        }
        LongLivedRecipeKind::Runner | LongLivedRecipeKind::HostWitness => {
            verify_subject_recipe(&record.recipe, kind, anchor, local_anchor).is_ok()
        }
    }
}

fn verify_one_host_promotion_ledger_chain(
    enrollment: &VerifiedLongLivedEnrollmentRecipes,
    replay: &HostPromotionLedgerReplay,
    current_record_bytes: &[u8],
    current_root: &Value,
    kind: LongLivedRecipeKind,
) -> Result<(), HostPromotionLedgerRejection> {
    if replay.kind != kind {
        return Err(host_promotion_ledger_rejection(
            HostPromotionLedgerRejectionCode::CrossLedgerReplay,
            format!(
                "{} replay was supplied in the {} slot",
                replay.kind.kind(),
                kind.kind()
            ),
        ));
    }
    if replay.record_bytes.is_empty() {
        return Err(host_promotion_ledger_rejection(
            HostPromotionLedgerRejectionCode::EnrollmentRecordMissing,
            format!("{} ledger has no enrollment record", kind.kind()),
        ));
    }
    let anchor: Value = serde_json::from_slice(&enrollment.root.local_anchor.canonical_bytes.bytes)
        .map_err(|error| {
            host_promotion_ledger_rejection(
                HostPromotionLedgerRejectionCode::CrossAnchorReplay,
                format!("verified provisioning anchor no longer parses: {error}"),
            )
        })?;
    let binding = anchor
        .get("ledgerBindings")
        .and_then(Value::as_array)
        .and_then(|bindings| bindings.get(kind.binding_index()))
        .ok_or_else(|| {
            host_promotion_ledger_rejection(
                HostPromotionLedgerRejectionCode::KindSelectedLedgerMismatch,
                format!("{} anchor ledger binding is missing", kind.kind()),
            )
        })?;
    let encoded_path = BASE64.encode(kind.ledger_path().as_bytes());
    if ledger_value_text(binding, "kind") != Some(kind.kind())
        || ledger_value_text(binding, "ledgerId") != Some(kind.ledger_id())
        || ledger_value_text(binding, "path") != Some(encoded_path.as_str())
    {
        return Err(host_promotion_ledger_rejection(
            HostPromotionLedgerRejectionCode::KindSelectedLedgerMismatch,
            format!(
                "{} anchor binding selects the wrong ledger or path",
                kind.kind()
            ),
        ));
    }
    let expected_file_identity_digest = binding.get("fileIdentity").and_then(|identity| {
        domain_digest(HOST_PROMOTION_LEDGER_FILE_IDENTITY_DIGEST_DOMAIN, identity).ok()
    });
    if binding.get("fileIdentitySha256").and_then(Value::as_str)
        != expected_file_identity_digest.as_deref()
    {
        return Err(host_promotion_ledger_rejection(
            HostPromotionLedgerRejectionCode::LedgerFileIdentityMismatch,
            format!(
                "{} anchor ledger file identity digest is forged",
                kind.kind()
            ),
        ));
    }

    let records = replay
        .record_bytes
        .iter()
        .map(|bytes| parse_host_promotion_ledger_record(bytes, kind))
        .collect::<Result<Vec<_>, _>>()?;
    if records
        .windows(2)
        .any(|pair| pair[0].bytes == pair[1].bytes)
    {
        return Err(host_promotion_ledger_rejection(
            HostPromotionLedgerRejectionCode::DuplicateSuccessor,
            format!("{} ledger repeats a successor record", kind.kind()),
        ));
    }
    let recipe_sequences = records
        .iter()
        .filter_map(|record| ledger_value_u64(&record.recipe, "enrollmentEpoch"))
        .collect::<Vec<_>>();
    let receipt_sequences = records
        .iter()
        .filter_map(|record| ledger_value_u64(&record.receipt, "sequence"))
        .collect::<Vec<_>>();
    let head_sequences = records
        .iter()
        .filter_map(|record| ledger_value_u64(&record.resulting_head, "sequence"))
        .collect::<Vec<_>>();
    if recipe_sequences == receipt_sequences
        && receipt_sequences == head_sequences
        && reordered_permutation(&receipt_sequences)
    {
        return Err(host_promotion_ledger_rejection(
            HostPromotionLedgerRejectionCode::EnrollmentRecordReordered,
            format!("{} enrollment records are reordered", kind.kind()),
        ));
    }
    if reordered_permutation(&recipe_sequences)
        && receipt_sequences
            == (1..=records.len())
                .filter_map(|n| u64::try_from(n).ok())
                .collect::<Vec<_>>()
        && head_sequences == receipt_sequences
    {
        return Err(host_promotion_ledger_rejection(
            HostPromotionLedgerRejectionCode::EnrollmentRecipeReordered,
            format!("{} enrollment recipes are reordered", kind.kind()),
        ));
    }
    if reordered_permutation(&receipt_sequences)
        && recipe_sequences
            == (1..=records.len())
                .filter_map(|n| u64::try_from(n).ok())
                .collect::<Vec<_>>()
        && head_sequences == recipe_sequences
    {
        return Err(host_promotion_ledger_rejection(
            HostPromotionLedgerRejectionCode::EnrollmentReceiptReordered,
            format!("{} enrollment receipts are reordered", kind.kind()),
        ));
    }
    if reordered_permutation(&head_sequences)
        && recipe_sequences
            == (1..=records.len())
                .filter_map(|n| u64::try_from(n).ok())
                .collect::<Vec<_>>()
        && receipt_sequences == recipe_sequences
    {
        return Err(host_promotion_ledger_rejection(
            HostPromotionLedgerRejectionCode::EnrollmentHeadReordered,
            format!("{} enrollment heads are reordered", kind.kind()),
        ));
    }

    let genesis_head = json!({
        "ledgerId": kind.ledger_id(),
        "fileIdentitySha256": binding["fileIdentitySha256"],
        "sequence": 0,
        "endOffset": 0,
        "headSha256": ZERO_SHA256,
    });
    let mut previous_head = genesis_head;
    let mut previous_receipt: Option<&Value> = None;
    for (index, record) in records.iter().enumerate() {
        let record_kind = ledger_value_text(&record.value, "recordKind");
        if record_kind.is_some() && record_kind != Some(kind.kind()) {
            return Err(host_promotion_ledger_rejection(
                HostPromotionLedgerRejectionCode::CrossLedgerReplay,
                format!("{} ledger contains a {record_kind:?} record", kind.kind()),
            ));
        }
        let receipt_schema = ledger_value_text(&record.receipt, "schemaVersion");
        let receipt_ledger = ledger_value_text(&record.receipt, "ledgerId");
        if receipt_schema == Some("chaos.runner-ledger-receipt/v2")
            || receipt_ledger.is_some_and(|ledger| ledger.starts_with("bootstrap-"))
        {
            return Err(host_promotion_ledger_rejection(
                HostPromotionLedgerRejectionCode::RunnerBootstrapLedgerSubstitution,
                format!("{} ledger contains a runner-bootstrap receipt", kind.kind()),
            ));
        }
        if receipt_ledger != Some(kind.ledger_id())
            || ledger_value_text(&record.resulting_head, "ledgerId") != Some(kind.ledger_id())
        {
            return Err(host_promotion_ledger_rejection(
                HostPromotionLedgerRejectionCode::KindSelectedLedgerMismatch,
                format!(
                    "{} record selects a different host-promotion ledger",
                    kind.kind()
                ),
            ));
        }
        if record.receipt.get("fileIdentity") != binding.get("fileIdentity")
            || record.resulting_head.get("fileIdentitySha256") != binding.get("fileIdentitySha256")
        {
            return Err(host_promotion_ledger_rejection(
                HostPromotionLedgerRejectionCode::LedgerFileIdentityMismatch,
                format!(
                    "{} record uses a different ledger file identity",
                    kind.kind()
                ),
            ));
        }
        if ledger_value_text(&record.recipe, "provisioningAnchorSha256")
            != Some(enrollment.root.local_anchor.anchor_digest.as_str())
            || record.recipe.get("provisioningAnchorId") != anchor.get("anchorId")
            || record.recipe.get("provisioningAnchorGeneration") != anchor.get("anchorGeneration")
        {
            return Err(host_promotion_ledger_rejection(
                HostPromotionLedgerRejectionCode::CrossAnchorReplay,
                format!(
                    "{} record was replayed across provisioning anchors",
                    kind.kind()
                ),
            ));
        }

        let expected_sequence = u64::try_from(index + 1).expect("bounded ledger index");
        let prior_receipt = record.recipe.get("observedPriorLedgerReceipt");
        let prior_head = record.recipe.get("observedPriorLedgerHead");
        if index == 0 && prior_receipt.is_some_and(|receipt| !receipt.is_null()) {
            return Err(host_promotion_ledger_rejection(
                HostPromotionLedgerRejectionCode::NonNullGenesisReceipt,
                format!("{} genesis recipe has a prior receipt", kind.kind()),
            ));
        }
        if index > 0 && prior_receipt.is_none_or(Value::is_null) {
            return Err(host_promotion_ledger_rejection(
                HostPromotionLedgerRejectionCode::NullPriorReceiptAfterGenesis,
                format!("{} successor recipe has a null prior receipt", kind.kind()),
            ));
        }
        let current_receipt_sequence = ledger_value_u64(&record.receipt, "sequence");
        let prior_receipt_sequence =
            prior_receipt.and_then(|receipt| ledger_value_u64(receipt, "sequence"));
        let prior_head_sequence = prior_head.and_then(|head| ledger_value_u64(head, "sequence"));
        let enrollment_epoch = ledger_value_u64(&record.recipe, "enrollmentEpoch").unwrap_or(0);
        if enrollment_epoch > expected_sequence {
            return Err(host_promotion_ledger_rejection(
                HostPromotionLedgerRejectionCode::EnrollmentEpochSkipped,
                format!("{} enrollment epoch skips a successor", kind.kind()),
            ));
        }
        if enrollment_epoch < expected_sequence {
            return Err(host_promotion_ledger_rejection(
                HostPromotionLedgerRejectionCode::EnrollmentEpochRegressed,
                format!("{} enrollment epoch regresses or repeats", kind.kind()),
            ));
        }
        let receipt_sequence = current_receipt_sequence.unwrap_or(0);
        if receipt_sequence > expected_sequence {
            return Err(host_promotion_ledger_rejection(
                HostPromotionLedgerRejectionCode::ReceiptSequenceSkipped,
                format!("{} receipt sequence skips a successor", kind.kind()),
            ));
        }
        if receipt_sequence < expected_sequence {
            return Err(host_promotion_ledger_rejection(
                HostPromotionLedgerRejectionCode::ReceiptSequenceRegressed,
                format!("{} receipt sequence regresses or repeats", kind.kind()),
            ));
        }
        if prior_receipt_sequence == current_receipt_sequence
            || prior_head_sequence == current_receipt_sequence
        {
            return Err(host_promotion_ledger_rejection(
                HostPromotionLedgerRejectionCode::RecipeCarriesOwnReceiptOrHead,
                format!("{} recipe carries its own receipt or head", kind.kind()),
            ));
        }
        if prior_receipt_sequence
            .zip(current_receipt_sequence)
            .is_some_and(|(prior, current)| prior > current)
            || prior_head_sequence
                .zip(current_receipt_sequence)
                .is_some_and(|(prior, current)| prior > current)
        {
            return Err(host_promotion_ledger_rejection(
                HostPromotionLedgerRejectionCode::RecipeCarriesFutureReceiptOrHead,
                format!("{} recipe carries a future receipt or head", kind.kind()),
            ));
        }
        let prior_end = ledger_value_u64(&previous_head, "endOffset").unwrap_or(0);
        let start = ledger_value_u64(&record.receipt, "startOffset").unwrap_or(0);
        if start > prior_end {
            return Err(host_promotion_ledger_rejection(
                HostPromotionLedgerRejectionCode::SuccessorGap,
                format!("{} receipt leaves an offset gap", kind.kind()),
            ));
        }
        if !verify_host_promotion_record_recipe(
            record,
            kind,
            &anchor,
            &enrollment.root.local_anchor,
        ) {
            return Err(host_promotion_ledger_rejection(
                HostPromotionLedgerRejectionCode::EnrollmentRecipeForged,
                format!("{} enrollment recipe is forged", kind.kind()),
            ));
        }
        let mut receipt_preimage = record.receipt.as_object().cloned().unwrap_or_default();
        let claimed_receipt_head = receipt_preimage
            .remove("headSha256")
            .and_then(|value| value.as_str().map(ToOwned::to_owned));
        let runner_domain_head = domain_digest(
            RUNNER_LEDGER_HEAD_DIGEST_DOMAIN,
            &Value::Object(receipt_preimage),
        )
        .ok();
        if runner_domain_head.is_some() && claimed_receipt_head == runner_domain_head {
            return Err(host_promotion_ledger_rejection(
                HostPromotionLedgerRejectionCode::RunnerLedgerDomainSubstitution,
                format!("{} receipt uses the runner-ledger head domain", kind.kind()),
            ));
        }
        if host_promotion_receipt_is_forged(record, binding, &previous_head) {
            return Err(host_promotion_ledger_rejection(
                HostPromotionLedgerRejectionCode::EnrollmentReceiptForged,
                format!("{} enrollment receipt is forged", kind.kind()),
            ));
        }
        if host_promotion_head_is_forged(&record.resulting_head, &record.receipt, binding, kind) {
            return Err(host_promotion_ledger_rejection(
                HostPromotionLedgerRejectionCode::EnrollmentHeadForged,
                format!("{} enrollment head is forged", kind.kind()),
            ));
        }
        if prior_head != Some(&previous_head) || (index > 0 && prior_receipt != previous_receipt) {
            return Err(host_promotion_ledger_rejection(
                HostPromotionLedgerRejectionCode::EnrollmentRecipeForged,
                format!(
                    "{} recipe does not name its immediate predecessor",
                    kind.kind()
                ),
            ));
        }
        if host_promotion_record_is_forged(record, kind) {
            return Err(host_promotion_ledger_rejection(
                HostPromotionLedgerRejectionCode::EnrollmentRecordForged,
                format!("{} enrollment record is forged", kind.kind()),
            ));
        }
        previous_head = record.resulting_head.clone();
        previous_receipt = Some(&record.receipt);
    }

    let current_record = records.last().expect("non-empty records");
    let observed_sequence =
        ledger_value_u64(&replay.observed_current_head, "sequence").unwrap_or(0);
    let final_sequence = ledger_value_u64(&current_record.resulting_head, "sequence").unwrap_or(0);
    if observed_sequence > final_sequence {
        return Err(host_promotion_ledger_rejection(
            HostPromotionLedgerRejectionCode::OmittedSuccessor,
            format!(
                "{} replay omits a successor present at the observed file head",
                kind.kind()
            ),
        ));
    }
    let root_sequence = current_root
        .pointer("/head/sequence")
        .and_then(Value::as_u64)
        .unwrap_or(0);
    if root_sequence < final_sequence || root_sequence < observed_sequence {
        return Err(host_promotion_ledger_rejection(
            HostPromotionLedgerRejectionCode::StaleNonCurrentRoot,
            format!(
                "{} root does not select the current ledger record",
                kind.kind()
            ),
        ));
    }
    if replay.observed_current_head != current_record.resulting_head {
        return Err(host_promotion_ledger_rejection(
            HostPromotionLedgerRejectionCode::EnrollmentHeadForged,
            format!("{} observed current head differs from replay", kind.kind()),
        ));
    }
    if host_promotion_root_is_forged(
        current_root,
        current_record,
        kind,
        &enrollment.root.local_anchor.anchor_digest,
    ) {
        return Err(host_promotion_ledger_rejection(
            HostPromotionLedgerRejectionCode::EnrollmentRootForged,
            format!("{} current enrollment root is forged", kind.kind()),
        ));
    }
    if current_record.bytes != current_record_bytes {
        return Err(host_promotion_ledger_rejection(
            HostPromotionLedgerRejectionCode::EnrollmentRecordForged,
            format!(
                "{} authority record is not the replay current record",
                kind.kind()
            ),
        ));
    }
    let expected_recipe = match kind {
        LongLivedRecipeKind::Machine => &enrollment.machine_recipe,
        LongLivedRecipeKind::Runner => &enrollment.runner_recipe,
        LongLivedRecipeKind::HostWitness => &enrollment.host_witness_recipe,
    };
    if &current_record.recipe != expected_recipe {
        return Err(host_promotion_ledger_rejection(
            HostPromotionLedgerRejectionCode::EnrollmentRecipeForged,
            format!(
                "{} current recipe differs from the verified authority recipe",
                kind.kind()
            ),
        ));
    }
    Ok(())
}

fn verify_host_promotion_enrollment_ledgers(
    root: VerifiedProvisioningAnchorRoot,
    replays: &[HostPromotionLedgerReplay; 3],
) -> Result<VerifiedHostPromotionLedgerChains, HostPromotionLedgerRejection> {
    let enrollment = verify_long_lived_enrollment_recipes(root).map_err(|error| {
        let code = if error.code == LongLivedRecipeRejectionCode::RecipeMissing {
            HostPromotionLedgerRejectionCode::EnrollmentRecipeMissing
        } else {
            HostPromotionLedgerRejectionCode::EnrollmentRecipeForged
        };
        host_promotion_ledger_rejection(code, error.detail)
    })?;
    let current = current_host_promotion_ledger_artifacts(&enrollment)?;
    let root_kinds = current
        .roots
        .iter()
        .filter_map(|root| ledger_value_text(root, "kind"))
        .collect::<Vec<_>>();
    if root_kinds.len() == 3
        && root_kinds.iter().copied().collect::<BTreeSet<_>>()
            == ["Machine", "Runner", "HostWitness"].into_iter().collect()
        && root_kinds != ["Machine", "Runner", "HostWitness"]
    {
        return Err(host_promotion_ledger_rejection(
            HostPromotionLedgerRejectionCode::EnrollmentRootReordered,
            "kind-selected current enrollment roots are reordered",
        ));
    }
    for (index, kind) in [
        LongLivedRecipeKind::Machine,
        LongLivedRecipeKind::Runner,
        LongLivedRecipeKind::HostWitness,
    ]
    .into_iter()
    .enumerate()
    {
        verify_one_host_promotion_ledger_chain(
            &enrollment,
            &replays[index],
            &current.record_bytes[index],
            &current.roots[index],
            kind,
        )?;
    }
    Ok(VerifiedHostPromotionLedgerChains { enrollment })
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
}

#[derive(Debug)]
struct HostPromotionAuthorityRejection {
    code: HostPromotionAuthorityRejectionCode,
    detail: String,
}

fn host_promotion_authority_rejection(
    code: HostPromotionAuthorityRejectionCode,
    detail: impl Into<String>,
) -> HostPromotionAuthorityRejection {
    HostPromotionAuthorityRejection {
        code,
        detail: detail.into(),
    }
}

struct VerifiedHostPromotionAuthoritySignatures {
    ledger_chains: VerifiedHostPromotionLedgerChains,
    authority_digest: String,
}

#[derive(Debug)]
enum HostPromotionAuthorityVerificationRejection {
    ProvisioningAnchor(ProvisioningAnchorRejection),
    EnrollmentLedger(HostPromotionLedgerRejection),
    Authority(HostPromotionAuthorityRejection),
    TrustedClock(WireError),
}

fn assert_host_promotion_authority_roles_and_signatures(
    authority: &Value,
) -> Result<(), HostPromotionAuthorityRejection> {
    let Some(authority) = authority.as_object() else {
        return Ok(());
    };
    if !authority.contains_key("runnerSignature") {
        return Err(host_promotion_authority_rejection(
            HostPromotionAuthorityRejectionCode::RunnerSignatureMissing,
            "HostPromotionAuthority has no Runner signature",
        ));
    }
    if !authority.contains_key("hostWitnessSignature") {
        return Err(host_promotion_authority_rejection(
            HostPromotionAuthorityRejectionCode::HostWitnessSignatureMissing,
            "HostPromotionAuthority has no HostWitness signature",
        ));
    }
    if authority
        .get("runnerSignature")
        .and_then(|signature| signature.get("role"))
        .and_then(Value::as_str)
        != Some("Runner")
        || authority
            .get("hostWitnessSignature")
            .and_then(|signature| signature.get("role"))
            .and_then(Value::as_str)
            != Some("HostWitness")
    {
        return Err(host_promotion_authority_rejection(
            HostPromotionAuthorityRejectionCode::SignatureRoleSubstitution,
            "Runner and HostWitness authority signature roles are not interchangeable",
        ));
    }
    if authority
        .get("admissionAuthority")
        .and_then(|subject| subject.get("role"))
        .and_then(Value::as_str)
        != Some("AdmissionAuthority")
    {
        return Err(host_promotion_authority_rejection(
            HostPromotionAuthorityRejectionCode::AdmissionAuthorityRoleMismatch,
            "admissionAuthority role is not AdmissionAuthority",
        ));
    }
    if authority
        .get("admissionAuthorityKey")
        .and_then(|key| key.get("role"))
        .and_then(Value::as_str)
        != Some("AdmissionAuthority")
    {
        return Err(host_promotion_authority_rejection(
            HostPromotionAuthorityRejectionCode::AdmissionAuthorityKeyRoleMismatch,
            "admissionAuthorityKey role is not AdmissionAuthority",
        ));
    }
    if authority
        .get("admissionAuthorityKeyProof")
        .and_then(|signature| signature.get("role"))
        .and_then(Value::as_str)
        != Some("AdmissionAuthority")
    {
        return Err(host_promotion_authority_rejection(
            HostPromotionAuthorityRejectionCode::AdmissionAuthorityKeyProofRoleMismatch,
            "admissionAuthorityKeyProof role is not AdmissionAuthority",
        ));
    }
    Ok(())
}

fn assert_host_promotion_authority_anchor_digest(
    authority: &Value,
    local_anchor: &VerifiedLocalProvisioningAnchor,
) -> Result<(), HostPromotionAuthorityRejection> {
    if authority
        .get("provisioningAnchorSha256")
        .and_then(Value::as_str)
        != Some(local_anchor.anchor_digest.as_str())
    {
        return Err(host_promotion_authority_rejection(
            HostPromotionAuthorityRejectionCode::ProvisioningAnchorDomainDigestMismatch,
            "provisioningAnchorSha256 is not the decoded local anchor's domain digest",
        ));
    }
    Ok(())
}

fn host_promotion_authority_digest_preimage(
    authority: &Value,
) -> Result<Value, HostPromotionAuthorityRejection> {
    let mut fields = authority.as_object().cloned().ok_or_else(|| {
        host_promotion_authority_rejection(
            HostPromotionAuthorityRejectionCode::AuthorityDigestMismatch,
            "HostPromotionAuthority digest preimage is not an object",
        )
    })?;
    fields.remove("hostPromotionAuthoritySha256");
    fields.remove("runnerSignature");
    fields.remove("hostWitnessSignature");
    Ok(Value::Object(fields))
}

fn host_promotion_authority_signature_preimage(
    authority: &Value,
    domain: &str,
    code: HostPromotionAuthorityRejectionCode,
) -> Result<Vec<u8>, HostPromotionAuthorityRejection> {
    let mut fields = authority.as_object().cloned().ok_or_else(|| {
        host_promotion_authority_rejection(code, "authority signature preimage is not an object")
    })?;
    fields.remove("runnerSignature");
    fields.remove("hostWitnessSignature");
    let bytes = canonical(&Value::Object(fields));
    let length = u32::try_from(bytes.len()).map_err(|_| {
        host_promotion_authority_rejection(code, "authority signature preimage exceeds u32")
    })?;
    let mut preimage = domain.as_bytes().to_vec();
    preimage.push(0);
    preimage.extend_from_slice(&length.to_be_bytes());
    preimage.extend_from_slice(&bytes);
    Ok(preimage)
}

fn authority_signature_joins_enrolled_key(
    signature: &Value,
    key: &VerifiedEnrollmentSubjectKey,
) -> bool {
    signature.get("keyId").and_then(Value::as_str) == Some(key.key_id.as_str())
        && signature.get("spkiDerBase64").and_then(Value::as_str)
            == Some(key.spki_der_base64.as_str())
        && signature.get("spkiSha256").and_then(Value::as_str) == Some(key.spki_sha256.as_str())
        && signature.get("algorithm").and_then(Value::as_str) == Some(key.algorithm.as_str())
}

fn verify_runner_host_promotion_authority_signature(
    authority: &Value,
    key: &VerifiedEnrollmentSubjectKey,
) -> Result<(), HostPromotionAuthorityRejection> {
    let signature = &authority["runnerSignature"];
    if !authority_signature_joins_enrolled_key(signature, key) {
        return Err(host_promotion_authority_rejection(
            HostPromotionAuthorityRejectionCode::RunnerKeyNotEnrolled,
            "Runner authority signature key was not derived from the verified Runner recipe",
        ));
    }
    let preimage = host_promotion_authority_signature_preimage(
        authority,
        HOST_PROMOTION_AUTHORITY_RUNNER_SIGNATURE_DOMAIN,
        HostPromotionAuthorityRejectionCode::RunnerSignatureInvalid,
    )?;
    verify_subject_signature_crypto(signature, key, &preimage).map_err(|error| {
        host_promotion_authority_rejection(
            HostPromotionAuthorityRejectionCode::RunnerSignatureInvalid,
            format!(
                "Runner authority signature does not verify: {}",
                error.detail
            ),
        )
    })
}

fn verify_host_witness_host_promotion_authority_signature(
    authority: &Value,
    key: &VerifiedEnrollmentSubjectKey,
) -> Result<(), HostPromotionAuthorityRejection> {
    let signature = &authority["hostWitnessSignature"];
    if !authority_signature_joins_enrolled_key(signature, key) {
        return Err(host_promotion_authority_rejection(
            HostPromotionAuthorityRejectionCode::HostWitnessKeyNotEnrolled,
            "HostWitness authority signature key was not derived from the verified HostWitness recipe",
        ));
    }
    let preimage = host_promotion_authority_signature_preimage(
        authority,
        HOST_PROMOTION_AUTHORITY_HOST_WITNESS_SIGNATURE_DOMAIN,
        HostPromotionAuthorityRejectionCode::HostWitnessSignatureInvalid,
    )?;
    verify_subject_signature_crypto(signature, key, &preimage).map_err(|error| {
        host_promotion_authority_rejection(
            HostPromotionAuthorityRejectionCode::HostWitnessSignatureInvalid,
            format!(
                "HostWitness authority signature does not verify: {}",
                error.detail
            ),
        )
    })
}

fn verify_host_promotion_authority_signatures(
    ledger_chains: VerifiedHostPromotionLedgerChains,
    authority: &Value,
    now_boottime: u64,
) -> Result<VerifiedHostPromotionAuthoritySignatures, HostPromotionAuthorityRejection> {
    let validity = &authority["validity"];
    let not_before = validity
        .get("notBeforeBoottime")
        .and_then(Value::as_str)
        .and_then(|value| canonical_decimal(value, "notBeforeBoottime").ok())
        .ok_or_else(|| {
            host_promotion_authority_rejection(
                HostPromotionAuthorityRejectionCode::ValidityWindowInverted,
                "authority validity not-before is not canonical boottime",
            )
        })?;
    let expires_at = validity
        .get("expiresAtBoottime")
        .and_then(Value::as_str)
        .and_then(|value| canonical_decimal(value, "expiresAtBoottime").ok())
        .ok_or_else(|| {
            host_promotion_authority_rejection(
                HostPromotionAuthorityRejectionCode::ValidityWindowInverted,
                "authority validity expiry is not canonical boottime",
            )
        })?;
    if not_before >= expires_at {
        return Err(host_promotion_authority_rejection(
            HostPromotionAuthorityRejectionCode::ValidityWindowInverted,
            "authority validity window is not strictly increasing",
        ));
    }
    if now_boottime < not_before {
        return Err(host_promotion_authority_rejection(
            HostPromotionAuthorityRejectionCode::ValidityNotYetValid,
            "authority validity window has not started",
        ));
    }
    if now_boottime >= expires_at {
        return Err(host_promotion_authority_rejection(
            HostPromotionAuthorityRejectionCode::ValidityExpired,
            "authority validity window has expired",
        ));
    }

    let digest_preimage = host_promotion_authority_digest_preimage(authority)?;
    let expected_digest = domain_digest(HOST_PROMOTION_AUTHORITY_DIGEST_DOMAIN, &digest_preimage)
        .map_err(|error| {
        host_promotion_authority_rejection(
            HostPromotionAuthorityRejectionCode::AuthorityDigestMismatch,
            error.0,
        )
    })?;
    if authority
        .get("hostPromotionAuthoritySha256")
        .and_then(Value::as_str)
        != Some(expected_digest.as_str())
    {
        return Err(host_promotion_authority_rejection(
            HostPromotionAuthorityRejectionCode::AuthorityDigestMismatch,
            "hostPromotionAuthoritySha256 does not cover the exact authority fields before the digest",
        ));
    }

    verify_runner_host_promotion_authority_signature(
        authority,
        &ledger_chains.enrollment.runner_key,
    )?;
    verify_host_witness_host_promotion_authority_signature(
        authority,
        &ledger_chains.enrollment.host_witness_key,
    )?;
    Ok(VerifiedHostPromotionAuthoritySignatures {
        ledger_chains,
        authority_digest: expected_digest,
    })
}

fn verify_host_promotion_authority(
    local_anchor: VerifiedLocalProvisioningAnchor,
    authority_bytes: &[u8],
    replays: &[HostPromotionLedgerReplay; 3],
    clock: &dyn TrustedMonotonicClock,
) -> Result<VerifiedHostPromotionAuthoritySignatures, HostPromotionAuthorityVerificationRejection> {
    let authority = strict_canonical_provisioning_json(
        authority_bytes,
        MAX_HOST_PROMOTION_AUTHORITY_BYTES,
        ProvisioningAnchorRejectionCode::AuthoritySchemaViolation,
    )
    .map_err(HostPromotionAuthorityVerificationRejection::ProvisioningAnchor)?;
    assert_host_promotion_authority_roles_and_signatures(&authority)
        .map_err(HostPromotionAuthorityVerificationRejection::Authority)?;
    assert_host_promotion_authority_anchor_digest(&authority, &local_anchor)
        .map_err(HostPromotionAuthorityVerificationRejection::Authority)?;
    let root = verify_provisioning_anchor_convergence(local_anchor, authority_bytes)
        .map_err(HostPromotionAuthorityVerificationRejection::ProvisioningAnchor)?;
    let ledger_chains = verify_host_promotion_enrollment_ledgers(root, replays)
        .map_err(HostPromotionAuthorityVerificationRejection::EnrollmentLedger)?;
    let now_boottime = clock
        .now_boottime()
        .map_err(HostPromotionAuthorityVerificationRejection::TrustedClock)?;
    verify_host_promotion_authority_signatures(ledger_chains, &authority, now_boottime)
        .map_err(HostPromotionAuthorityVerificationRejection::Authority)
}

struct RunnerCarrierRefV2 {
    carrier_bytes: Vec<u8>,
    campaign_id: String,
    connection_challenge: [u8; 32],
}

struct PreMarkerAuthorityBundleV2 {
    active_marker_digest: Sha256,
}

struct VerifiedFence {
    authority_bytes: Vec<u8>,
}

struct AdmissionRecordRefV2 {
    record_bytes: Vec<u8>,
}

struct VerifiedBoundedVector<T, const MIN: usize, const MAX: usize> {
    values: Vec<T>,
}

struct ManifestAuthorityScope {
    scenario_id: String,
    universe: u64,
}

struct ManifestMemberAuthorityProjection(Option<ManifestAuthorityScope>);

enum RosterCarrierAuthorityProjection {
    HostWitnessEnrollment,
    Other,
}

struct StatusCarrierAuthorityProjection {
    active_trusted_key: Option<TrustedBootstrapKey>,
}

struct CampaignLifecycleAuthorityProjection {
    admission_head_digest: Sha256,
}

struct VolumeHeadAuthorityProjection {
    pvc_uid: String,
    volume_handle: String,
    volume_generation: u64,
}

const MANIFEST_MEMBER_VECTOR_DOMAIN: &str = "cortexkit-chaos-aimock-manifest-member-vector/v2";
const ROSTER_VECTOR_DOMAIN: &str = "cortexkit-chaos-bootstrap-roster-vector/v2";
const STATUS_VECTOR_DOMAIN: &str = "cortexkit-chaos-bootstrap-status-vector/v2";
const EAD_VECTOR_DOMAIN: &str = "cortexkit-chaos-aimock-ead-vector/v2";
const VOLUME_HEAD_VECTOR_DOMAIN: &str = "cortexkit-chaos-aimock-volume-head-vector/v2";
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

impl BootstrapEpochRejection {
    fn new(code: BootstrapEpochRejectionCode, detail: impl Into<String>) -> Self {
        Self {
            code,
            detail: detail.into(),
        }
    }
}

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
    VolumeHead,
    RuntimeObservation,
    Hello,
    Branch,
    Manifest,
}

impl BootstrapEpochFrameClass {
    const fn rank(self) -> u8 {
        match self {
            Self::ManifestMember => 0,
            Self::PreMarkerBundle => 1,
            Self::Roster => 2,
            Self::Status => 3,
            Self::Ead => 4,
            Self::VolumeHead => 5,
            Self::RuntimeObservation => 6,
            Self::Hello => 7,
            Self::Branch => 8,
            Self::Manifest => 9,
        }
    }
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

fn bootstrap_epoch_rejection(
    code: BootstrapEpochRejectionCode,
    detail: impl Into<String>,
) -> BootstrapEpochRejection {
    BootstrapEpochRejection::new(code, detail)
}

fn bootstrap_epoch_frame_class(frame_kind: &str) -> Option<BootstrapEpochFrameClass> {
    match frame_kind {
        "CampaignManifestMember" => Some(BootstrapEpochFrameClass::ManifestMember),
        "PreMarkerAuthorityBundle" => Some(BootstrapEpochFrameClass::PreMarkerBundle),
        "RosterRecord" => Some(BootstrapEpochFrameClass::Roster),
        "EnrollmentStatusRecord" => Some(BootstrapEpochFrameClass::Status),
        "VolumeEnrollmentHead" => Some(BootstrapEpochFrameClass::VolumeHead),
        "RuntimeObservation" => Some(BootstrapEpochFrameClass::RuntimeObservation),
        "PreLockSessionHello" => Some(BootstrapEpochFrameClass::Hello),
        "HostBootstrapBranchWitness" => Some(BootstrapEpochFrameClass::Branch),
        "BootstrapEpochManifest" => Some(BootstrapEpochFrameClass::Manifest),
        value if EAD_FRAME_ORDER.contains(&value) => Some(BootstrapEpochFrameClass::Ead),
        _ => None,
    }
}

fn raw_bootstrap_frame_kind(frame_bytes: &[u8]) -> Option<String> {
    serde_json::from_slice::<Value>(frame_bytes)
        .ok()?
        .get("frameKind")?
        .as_str()
        .map(str::to_owned)
}

fn raw_terminal_manifest_payload(frame_bytes: &[u8]) -> Option<Value> {
    if raw_bootstrap_frame_kind(frame_bytes).as_deref() != Some("BootstrapEpochManifest") {
        return None;
    }
    let wrapper: Value = serde_json::from_slice(frame_bytes).ok()?;
    let encoded = wrapper.get("payloadBase64")?.as_str()?;
    let payload = BASE64.decode(encoded).ok()?;
    serde_json::from_slice(&payload).ok()
}

fn manifest_forbidden_digest_field(value: &Value) -> Option<(bool, String)> {
    match value {
        Value::Object(object) => {
            for (name, nested) in object {
                let lowercase = name.to_ascii_lowercase();
                if lowercase.contains("epochmanifestsha256") {
                    return Some((true, name.clone()));
                }
                if lowercase.contains("successor")
                    || lowercase.contains("future")
                    || lowercase.contains("nextframe")
                {
                    return Some((false, name.clone()));
                }
                if let Some(found) = manifest_forbidden_digest_field(nested) {
                    return Some(found);
                }
            }
            None
        }
        Value::Array(values) => values.iter().find_map(manifest_forbidden_digest_field),
        _ => None,
    }
}

fn parse_accumulated_bootstrap_frame(
    frame_bytes: &[u8],
) -> Result<AccumulatedBootstrapFrame, BootstrapEpochRejection> {
    let artifact = match parse_bootstrap_v2_artifact_for_parity(frame_bytes) {
        BootstrapV2ArtifactResultForParity::Parsed {
            artifact,
            semantic_authority: false,
        } if !artifact.semantic_authority() => artifact,
        BootstrapV2ArtifactResultForParity::Rejected { error, .. } => {
            return Err(bootstrap_epoch_rejection(
                BootstrapEpochRejectionCode::ParserRejected,
                format!("bootstrap-v2 parser rejected with {}", error.code.as_str()),
            ));
        }
        BootstrapV2ArtifactResultForParity::Parsed { .. } => {
            return Err(bootstrap_epoch_rejection(
                BootstrapEpochRejectionCode::ParserRejected,
                "bootstrap-v2 parity parser claimed semantic authority",
            ));
        }
    };
    let wrapper: Value = serde_json::from_slice(artifact.frame_bytes()).map_err(|_| {
        bootstrap_epoch_rejection(
            BootstrapEpochRejectionCode::ParserRejected,
            BootstrapV2ParityErrorCode::JsonSyntaxInvalid.as_str(),
        )
    })?;
    let frame_kind = wrapper
        .get("frameKind")
        .and_then(Value::as_str)
        .ok_or_else(|| {
            bootstrap_epoch_rejection(
                BootstrapEpochRejectionCode::ParserRejected,
                BootstrapV2ParityErrorCode::FrameDispatchMismatch.as_str(),
            )
        })?;
    let schema_id = wrapper
        .get("schemaId")
        .and_then(Value::as_str)
        .ok_or_else(|| {
            bootstrap_epoch_rejection(
                BootstrapEpochRejectionCode::ParserRejected,
                BootstrapV2ParityErrorCode::FrameDispatchMismatch.as_str(),
            )
        })?;
    let encoding = wrapper
        .get("encoding")
        .and_then(Value::as_str)
        .ok_or_else(|| {
            bootstrap_epoch_rejection(
                BootstrapEpochRejectionCode::ParserRejected,
                BootstrapV2ParityErrorCode::FrameDispatchMismatch.as_str(),
            )
        })?;
    Ok(AccumulatedBootstrapFrame {
        frame_kind: frame_kind.to_owned(),
        registration_id: artifact.resolved_registration_id().to_owned(),
        schema_id: schema_id.to_owned(),
        encoding: encoding.to_owned(),
        frame_bytes: artifact.frame_bytes().to_vec(),
        payload_bytes: artifact.exact_payload_bytes().to_vec(),
        payload_sha256: artifact.exact_payload_sha256().to_owned(),
        payload: artifact.json_value().clone(),
    })
}

fn manifest_member_kind(registration_id: &str) -> Option<&'static str> {
    match registration_id {
        "manifest-member.campaign-provenance-admission" => Some("CampaignProvenanceAdmission"),
        "manifest-member.release-manifest" => Some("ReleaseManifest"),
        "manifest-member.runtime-image-policy" => Some("RuntimeImagePolicy"),
        "manifest-member.source-lock" => Some("SourceLock"),
        "manifest-member.checkout-record-set" => Some("CheckoutRecordSet"),
        "manifest-member.reviewed-broca-provenance" => Some("ReviewedBrocaProvenance"),
        "manifest-member.artifact-manifest" => Some("ArtifactManifest"),
        "manifest-member.capability-manifest" => Some("CapabilityManifest"),
        "manifest-member.scenario-catalog" => Some("ScenarioCatalog"),
        "manifest-member.workload-catalog" => Some("WorkloadCatalog"),
        "manifest-member.host-witness-manifest" => Some("HostWitnessManifest"),
        "manifest-member.selected-values" => Some("SelectedValues"),
        "manifest-member.network-compiler-input" => Some("NetworkCompilerInput"),
        "manifest-member.network-allowlist" => Some("NetworkAllowlist"),
        "manifest-member.network-forbidden" => Some("NetworkForbidden"),
        _ => None,
    }
}

fn vector_entry(index: usize, frame: &AccumulatedBootstrapFrame, frame_digest: bool) -> Value {
    json!({
        "index": index,
        "kind": frame.frame_kind,
        "sha256": if frame_digest {
            digest(&frame.frame_bytes)
        } else {
            frame.payload_sha256.clone()
        },
    })
}

fn accumulated_vector_digest(
    domain: &str,
    frames: &[&AccumulatedBootstrapFrame],
    frame_digest: bool,
) -> Result<String, BootstrapEpochRejection> {
    let entries: Vec<Value> = frames
        .iter()
        .enumerate()
        .map(|(index, frame)| vector_entry(index, frame, frame_digest))
        .collect();
    domain_digest(
        domain,
        &json!({
            "count": entries.len(),
            "entries": entries,
        }),
    )
    .map_err(|error| {
        bootstrap_epoch_rejection(BootstrapEpochRejectionCode::ParserRejected, error.0)
    })
}

fn accumulated_manifest_vector_digest(
    local_marker_projection: &Value,
    members: &[&AccumulatedBootstrapFrame],
) -> Result<String, BootstrapEpochRejection> {
    let mut projections = Vec::with_capacity(members.len() + 1);
    projections.push(local_marker_projection.clone());
    for member in members {
        let member_kind = manifest_member_kind(&member.registration_id).ok_or_else(|| {
            bootstrap_epoch_rejection(
                BootstrapEpochRejectionCode::ParserRejected,
                "manifest member route has no projection discriminator",
            )
        })?;
        projections.push(json!({
            "memberKind": member_kind,
            "encoding": member.encoding,
            "schemaId": member.schema_id,
            "byteLength": member.payload_bytes.len(),
            "sha256": member.payload_sha256,
            "source": "RunnerExactBytes",
        }));
    }
    domain_digest(
        MANIFEST_MEMBER_VECTOR_DOMAIN,
        &json!({
            "projectionCount": projections.len(),
            "projections": projections,
        }),
    )
    .map_err(|error| {
        bootstrap_epoch_rejection(BootstrapEpochRejectionCode::ParserRejected, error.0)
    })
}

fn manifest_u64(manifest: &Value, name: &str) -> Result<u64, BootstrapEpochRejection> {
    manifest.get(name).and_then(Value::as_u64).ok_or_else(|| {
        bootstrap_epoch_rejection(
            BootstrapEpochRejectionCode::ParserRejected,
            format!("terminal manifest {name} is not a u53"),
        )
    })
}

fn manifest_digest<'a>(
    manifest: &'a Value,
    name: &str,
) -> Result<&'a str, BootstrapEpochRejection> {
    manifest.get(name).and_then(Value::as_str).ok_or_else(|| {
        bootstrap_epoch_rejection(
            BootstrapEpochRejectionCode::ParserRejected,
            format!("terminal manifest {name} is not a SHA-256"),
        )
    })
}

fn check_count_range(
    count: usize,
    minimum: usize,
    maximum: usize,
    below: BootstrapEpochRejectionCode,
    above: BootstrapEpochRejectionCode,
    label: &str,
) -> Result<(), BootstrapEpochRejection> {
    if count < minimum {
        return Err(bootstrap_epoch_rejection(
            below,
            format!("{label} count {count} is below {minimum}"),
        ));
    }
    if count > maximum {
        return Err(bootstrap_epoch_rejection(
            above,
            format!("{label} count {count} exceeds {maximum}"),
        ));
    }
    Ok(())
}

fn accumulate_bootstrap_epoch_frames(
    frame_bytes: &[Vec<u8>],
) -> Result<AccumulatedBootstrapEpochFrames, BootstrapEpochRejection> {
    let raw_terminal_index = frame_bytes.iter().position(|bytes| {
        raw_bootstrap_frame_kind(bytes).as_deref() == Some("BootstrapEpochManifest")
    });
    if raw_terminal_index.is_some_and(|index| index + 1 != frame_bytes.len()) {
        return Err(bootstrap_epoch_rejection(
            BootstrapEpochRejectionCode::SuccessorFrame,
            "a frame follows the terminal bootstrap epoch manifest",
        ));
    }
    if let Some(manifest) =
        raw_terminal_index.and_then(|index| raw_terminal_manifest_payload(&frame_bytes[index]))
    {
        if let Some((own_digest, field)) = manifest_forbidden_digest_field(&manifest) {
            let code = if own_digest {
                BootstrapEpochRejectionCode::ManifestOwnDigest
            } else {
                BootstrapEpochRejectionCode::ManifestFutureDigest
            };
            return Err(bootstrap_epoch_rejection(
                code,
                format!("terminal manifest contains forbidden field {field}"),
            ));
        }
        if manifest.get("projectionCount").and_then(Value::as_u64) != Some(16) {
            return Err(bootstrap_epoch_rejection(
                BootstrapEpochRejectionCode::ProjectionCountMismatch,
                "projectionCount must equal 16 because the local marker is not transmitted",
            ));
        }
    }

    let frames: Vec<AccumulatedBootstrapFrame> = frame_bytes
        .iter()
        .map(|bytes| parse_accumulated_bootstrap_frame(bytes))
        .collect::<Result<_, _>>()?;
    let terminal_index = frames
        .iter()
        .position(|frame| frame.frame_kind == "BootstrapEpochManifest")
        .ok_or_else(|| {
            bootstrap_epoch_rejection(
                BootstrapEpochRejectionCode::TerminalManifestMissing,
                "bootstrap epoch ended without a terminal manifest",
            )
        })?;
    let manifest_frame = &frames[terminal_index];
    let prior_frames = &frames[..terminal_index];
    let by_class = |class| {
        prior_frames
            .iter()
            .filter(|frame| bootstrap_epoch_frame_class(&frame.frame_kind) == Some(class))
            .collect::<Vec<_>>()
    };
    let manifest_members = by_class(BootstrapEpochFrameClass::ManifestMember);
    let pre_marker_bundles = by_class(BootstrapEpochFrameClass::PreMarkerBundle);
    let roster = by_class(BootstrapEpochFrameClass::Roster);
    let status = by_class(BootstrapEpochFrameClass::Status);
    let ead = by_class(BootstrapEpochFrameClass::Ead);
    let volume_heads = by_class(BootstrapEpochFrameClass::VolumeHead);
    let runtime_observations = by_class(BootstrapEpochFrameClass::RuntimeObservation);
    let hello = by_class(BootstrapEpochFrameClass::Hello);
    let branch = by_class(BootstrapEpochFrameClass::Branch);

    check_count_range(
        manifest_members.len(),
        15,
        15,
        BootstrapEpochRejectionCode::ManifestMemberCountBelowMinimum,
        BootstrapEpochRejectionCode::ManifestMemberCountAboveMaximum,
        "manifest member",
    )?;
    check_count_range(
        roster.len(),
        1,
        4,
        BootstrapEpochRejectionCode::RosterCountBelowMinimum,
        BootstrapEpochRejectionCode::RosterCountAboveMaximum,
        "roster record",
    )?;
    check_count_range(
        status.len(),
        6,
        12,
        BootstrapEpochRejectionCode::StatusCountBelowMinimum,
        BootstrapEpochRejectionCode::StatusCountAboveMaximum,
        "status record",
    )?;
    check_count_range(
        ead.len(),
        12,
        12,
        BootstrapEpochRejectionCode::EadCountBelowMinimum,
        BootstrapEpochRejectionCode::EadCountAboveMaximum,
        "EAD frame",
    )?;
    check_count_range(
        volume_heads.len(),
        1,
        16,
        BootstrapEpochRejectionCode::VolumeHeadCountBelowMinimum,
        BootstrapEpochRejectionCode::VolumeHeadCountAboveMaximum,
        "volume head",
    )?;
    check_count_range(
        runtime_observations.len(),
        2,
        2,
        BootstrapEpochRejectionCode::RuntimeObservationCountBelowMinimum,
        BootstrapEpochRejectionCode::RuntimeObservationCountAboveMaximum,
        "runtime observation",
    )?;
    if pre_marker_bundles.len() != 1 || hello.len() != 1 || branch.len() != 1 {
        return Err(bootstrap_epoch_rejection(
            BootstrapEpochRejectionCode::FixedFrameCountMismatch,
            "pre-marker bundle, hello, and branch counts must each equal one",
        ));
    }

    let mut prior_rank = None;
    for frame in prior_frames {
        let class = bootstrap_epoch_frame_class(&frame.frame_kind).ok_or_else(|| {
            bootstrap_epoch_rejection(
                BootstrapEpochRejectionCode::FrameOrderMismatch,
                format!("{} is not an epoch frame", frame.frame_kind),
            )
        })?;
        if prior_rank.is_some_and(|rank| class.rank() < rank) {
            return Err(bootstrap_epoch_rejection(
                BootstrapEpochRejectionCode::FrameOrderMismatch,
                format!("{} arrived after a later epoch phase", frame.frame_kind),
            ));
        }
        prior_rank = Some(class.rank());
    }
    if ead
        .iter()
        .map(|frame| frame.frame_kind.as_str())
        .ne(EAD_FRAME_ORDER)
    {
        return Err(bootstrap_epoch_rejection(
            BootstrapEpochRejectionCode::EadOrderMismatch,
            "EAD frames do not follow T0,T1,T2,T3,T4,T5,T6,T7,T8,T9,T11,T12",
        ));
    }

    let manifest = &manifest_frame.payload;
    let expected_counts = [
        ("rosterRecordCount", roster.len()),
        ("statusRecordCount", status.len()),
        ("eadFrameCount", ead.len()),
        ("volumeHeadCount", volume_heads.len()),
    ];
    if expected_counts.iter().any(|(name, expected)| {
        manifest.get(*name).and_then(Value::as_u64) != u64::try_from(*expected).ok()
    }) {
        return Err(bootstrap_epoch_rejection(
            BootstrapEpochRejectionCode::ManifestCountFieldMismatch,
            "terminal manifest count does not equal the accumulated vector length",
        ));
    }
    // The parity schema currently fixes `transmittedMemberCount` to 15. Recheck it here so a
    // future schema change cannot break the relationship between 15 transmitted members and the
    // 16 projections, which include the local marker.
    if manifest_u64(manifest, "transmittedMemberCount")? != 15 {
        return Err(bootstrap_epoch_rejection(
            BootstrapEpochRejectionCode::TransmittedMemberCountMismatch,
            "transmittedMemberCount must equal 15 because the local marker is not transmitted",
        ));
    }
    let epoch_frame_count = u64::try_from(frames.len()).map_err(|_| {
        bootstrap_epoch_rejection(
            BootstrapEpochRejectionCode::EpochFrameCountMismatch,
            "epoch frame count exceeds u64",
        )
    })?;
    if manifest_u64(manifest, "epochFrameCount")? != epoch_frame_count {
        return Err(bootstrap_epoch_rejection(
            BootstrapEpochRejectionCode::EpochFrameCountMismatch,
            "epochFrameCount does not include every epoch frame through the manifest",
        ));
    }
    if manifest_u64(manifest, "connectionInboundFrameCount")?
        != epoch_frame_count.checked_add(1).ok_or_else(|| {
            bootstrap_epoch_rejection(
                BootstrapEpochRejectionCode::ConnectionInboundFrameCountMismatch,
                "epochFrameCount cannot be incremented",
            )
        })?
    {
        return Err(bootstrap_epoch_rejection(
            BootstrapEpochRejectionCode::ConnectionInboundFrameCountMismatch,
            "connectionInboundFrameCount must equal epochFrameCount plus one",
        ));
    }

    let local_marker_projection = manifest.get("localMarkerProjection").ok_or_else(|| {
        bootstrap_epoch_rejection(
            BootstrapEpochRejectionCode::ParserRejected,
            "terminal manifest omits localMarkerProjection",
        )
    })?;
    let manifest_member_vector =
        accumulated_manifest_vector_digest(local_marker_projection, &manifest_members)?;
    if manifest_digest(manifest, "manifestMemberVectorSha256")? != manifest_member_vector {
        return Err(bootstrap_epoch_rejection(
            BootstrapEpochRejectionCode::ManifestMemberVectorMismatch,
            "manifestMemberVectorSha256 does not match accumulated projections",
        ));
    }
    let vector_checks = [
        (
            "rosterVectorSha256",
            ROSTER_VECTOR_DOMAIN,
            &roster,
            BootstrapEpochRejectionCode::RosterVectorMismatch,
        ),
        (
            "statusVectorSha256",
            STATUS_VECTOR_DOMAIN,
            &status,
            BootstrapEpochRejectionCode::StatusVectorMismatch,
        ),
        (
            "eadVectorSha256",
            EAD_VECTOR_DOMAIN,
            &ead,
            BootstrapEpochRejectionCode::EadVectorMismatch,
        ),
        (
            "volumeHeadVectorSha256",
            VOLUME_HEAD_VECTOR_DOMAIN,
            &volume_heads,
            BootstrapEpochRejectionCode::VolumeHeadVectorMismatch,
        ),
    ];
    for (field_name, domain, vector, rejection_code) in vector_checks {
        let accumulated = accumulated_vector_digest(domain, vector, false)?;
        if manifest_digest(manifest, field_name)? != accumulated {
            return Err(bootstrap_epoch_rejection(
                rejection_code,
                format!("{field_name} does not match accumulated frames"),
            ));
        }
    }
    let all_prior: Vec<_> = prior_frames.iter().collect();
    let bootstrap_vector =
        accumulated_vector_digest(BOOTSTRAP_FRAME_VECTOR_DOMAIN, &all_prior, true)?;
    if manifest_digest(manifest, "bootstrapFrameVectorSha256")? != bootstrap_vector {
        return Err(bootstrap_epoch_rejection(
            BootstrapEpochRejectionCode::BootstrapFrameVectorMismatch,
            "bootstrapFrameVectorSha256 does not match all prior epoch frames",
        ));
    }

    let final_manifest_frame = manifest_frame.frame_bytes.clone();
    let final_manifest_payload = manifest_frame.payload_bytes.clone();
    let final_manifest_sha256 = Sha256(Sha256Hasher::digest(&final_manifest_frame).into());
    Ok(AccumulatedBootstrapEpochFrames {
        prior_frames: frames.into_iter().take(terminal_index).collect(),
        final_manifest_frame,
        final_manifest_payload,
        final_manifest_sha256,
    })
}

#[cfg(test)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum BootstrapEpochAccumulatorVerdict {
    Accepted,
    Rejected(BootstrapEpochRejectionCode),
}

#[cfg(test)]
fn bootstrap_epoch_accumulator_verdict(frames: &[Vec<u8>]) -> BootstrapEpochAccumulatorVerdict {
    match accumulate_bootstrap_epoch_frames(frames) {
        Ok(_) => BootstrapEpochAccumulatorVerdict::Accepted,
        Err(error) => BootstrapEpochAccumulatorVerdict::Rejected(error.code),
    }
}

/// The complete private output shape minted only after bootstrap-v2 verification succeeds.
///
/// It deliberately has no constructor or `Clone` implementation. The verifier slice that eventually
/// mints this type must establish every schema, cardinality, signature, and cross-join before using a
/// struct literal. This slice defines only the post-verification shape and its one-way projection.
struct VerifiedBootstrapEpoch {
    local_provisioning_anchor: CanonicalBytesV2<HostPromotionProvisioningAnchorV2, CanonicalJsonV2>,
    local_provisioning_anchor_descriptor: DescriptorObservationV2<ProvisioningAnchorDescriptorRole>,
    accepted: RunnerCarrierRefV2,
    pre_marker_bundle_frame: CanonicalBytesV2<PreMarkerAuthorityBundleFrameV2, CanonicalJsonV2>,
    pre_marker_bundle_frame_sha256: Sha256,
    pre_marker_bundle: PreMarkerAuthorityBundleV2,
    verified_fence: VerifiedFence,
    campaign_declared: AdmissionRecordRefV2,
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
    ead_frames: [CanonicalBytesV2<BootstrapEadFrameV2, CanonicalJsonV2>; 12],
    ead_frame_digests: [Sha256; 12],
    volume_heads: VerifiedBoundedVector<
        CanonicalBytesV2<VolumeEnrollmentHeadV1, CanonicalJsonV2, VolumeHeadAuthorityProjection>,
        1,
        16,
    >,
    volume_head_digests: VerifiedBoundedVector<Sha256, 1, 16>,
    durable_decision: AdmissionRecordRefV2,
    campaign_admitted: AdmissionRecordRefV2,
    campaign_lifecycle: CanonicalBytesV2<
        AdmittedCampaignLifecycleV1TwoEntries,
        CanonicalJsonV2,
        CampaignLifecycleAuthorityProjection,
    >,
    runtime_observations: [CanonicalBytesV2<RuntimeProcessObservationV2, CanonicalJsonV2>; 2],
    hello: CanonicalBytesV2<PreLockSessionHelloV2, CanonicalJsonV2>,
    branch: CanonicalBytesV2<HostBootstrapBranchWitnessV2, CanonicalJsonV2>,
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
    strict_exact_json: StrictExactJsonV2Attestation,
    active_campaign_marker_v1_schema: ActiveCampaignMarkerV1SchemaAttestation,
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
}

#[derive(Debug)]
struct ActiveCampaignMarkerRejection {
    code: ActiveCampaignMarkerRejectionCode,
    detail: String,
}

fn active_campaign_marker_rejection(
    code: ActiveCampaignMarkerRejectionCode,
    detail: impl Into<String>,
) -> ActiveCampaignMarkerRejection {
    ActiveCampaignMarkerRejection {
        code,
        detail: detail.into(),
    }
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

impl ActiveCampaignMarkerMetadata {
    fn from_file(file: &File) -> Result<Self, ActiveCampaignMarkerRejection> {
        let metadata = file.metadata().map_err(|error| {
            active_campaign_marker_rejection(
                ActiveCampaignMarkerRejectionCode::OpenFailed,
                format!("cannot inspect local active-campaign marker descriptor: {error}"),
            )
        })?;
        let mode = metadata.mode();
        Ok(Self {
            device: metadata.dev(),
            inode: metadata.ino(),
            node_type: mode & FILE_TYPE_MASK,
            uid: metadata.uid(),
            gid: metadata.gid(),
            permissions: mode & 0o777,
            special_bits: mode & 0o7000,
            nlink: metadata.nlink(),
            size: metadata.size(),
            modified_seconds: metadata.mtime(),
            modified_nanoseconds: metadata.mtime_nsec(),
            changed_seconds: metadata.ctime(),
            changed_nanoseconds: metadata.ctime_nsec(),
        })
    }
}

fn assert_active_campaign_marker_descriptor_flags(
    file: &File,
) -> Result<(), ActiveCampaignMarkerRejection> {
    let status_flags = unsafe { libc::fcntl(file.as_raw_fd(), libc::F_GETFL) };
    if status_flags < 0 {
        return Err(active_campaign_marker_rejection(
            ActiveCampaignMarkerRejectionCode::OpenFailed,
            format!(
                "cannot inspect local active-campaign marker status flags: {}",
                std::io::Error::last_os_error()
            ),
        ));
    }
    if status_flags & libc::O_ACCMODE != libc::O_RDONLY {
        return Err(active_campaign_marker_rejection(
            ActiveCampaignMarkerRejectionCode::DescriptorNotReadOnly,
            "local active-campaign marker descriptor is not O_RDONLY",
        ));
    }
    let descriptor_flags = unsafe { libc::fcntl(file.as_raw_fd(), libc::F_GETFD) };
    if descriptor_flags < 0 {
        return Err(active_campaign_marker_rejection(
            ActiveCampaignMarkerRejectionCode::OpenFailed,
            format!(
                "cannot inspect local active-campaign marker descriptor flags: {}",
                std::io::Error::last_os_error()
            ),
        ));
    }
    if descriptor_flags & libc::FD_CLOEXEC == 0 {
        return Err(active_campaign_marker_rejection(
            ActiveCampaignMarkerRejectionCode::DescriptorNotCloseOnExec,
            "local active-campaign marker descriptor is not O_CLOEXEC",
        ));
    }
    Ok(())
}

fn assert_active_campaign_marker_metadata(
    metadata: &ActiveCampaignMarkerMetadata,
    required_owner: (u32, u32),
) -> Result<(), ActiveCampaignMarkerRejection> {
    if (metadata.uid, metadata.gid) != required_owner {
        return Err(active_campaign_marker_rejection(
            ActiveCampaignMarkerRejectionCode::OwnerMismatch,
            "local active-campaign marker must be owned by root:root",
        ));
    }
    if metadata.node_type != REGULAR_FILE_TYPE {
        return Err(active_campaign_marker_rejection(
            ActiveCampaignMarkerRejectionCode::RegularFileRequired,
            "local active-campaign marker must be a regular file",
        ));
    }
    if metadata.permissions != 0o444 {
        return Err(active_campaign_marker_rejection(
            ActiveCampaignMarkerRejectionCode::ModeMismatch,
            "local active-campaign marker permissions must be exactly 0444",
        ));
    }
    if metadata.special_bits != 0 {
        return Err(active_campaign_marker_rejection(
            ActiveCampaignMarkerRejectionCode::SpecialBitsPresent,
            "local active-campaign marker must not carry setuid, setgid, or sticky bits",
        ));
    }
    if metadata.nlink != 1 {
        return Err(active_campaign_marker_rejection(
            ActiveCampaignMarkerRejectionCode::LinkCountMismatch,
            "local active-campaign marker link count must be exactly one",
        ));
    }
    if metadata.size > MAX_LOCAL_ACTIVE_CAMPAIGN_MARKER_BYTES as u64 {
        return Err(active_campaign_marker_rejection(
            ActiveCampaignMarkerRejectionCode::SizeLimitExceeded,
            "local active-campaign marker exceeds 1 MiB",
        ));
    }
    Ok(())
}

fn assert_active_campaign_marker_metadata_stable(
    before: &ActiveCampaignMarkerMetadata,
    after: &ActiveCampaignMarkerMetadata,
) -> Result<(), ActiveCampaignMarkerRejection> {
    if before != after {
        return Err(active_campaign_marker_rejection(
            ActiveCampaignMarkerRejectionCode::MetadataChanged,
            "local active-campaign marker metadata changed across its descriptor read",
        ));
    }
    Ok(())
}

fn read_active_campaign_marker_descriptor_bytes(
    file: &mut File,
) -> Result<Vec<u8>, ActiveCampaignMarkerRejection> {
    let mut exact_fixed_bytes = Vec::new();
    file.take((MAX_LOCAL_ACTIVE_CAMPAIGN_MARKER_BYTES + 1) as u64)
        .read_to_end(&mut exact_fixed_bytes)
        .map_err(|error| {
            active_campaign_marker_rejection(
                ActiveCampaignMarkerRejectionCode::OpenFailed,
                format!("cannot read local active-campaign marker descriptor: {error}"),
            )
        })?;
    if exact_fixed_bytes.len() > MAX_LOCAL_ACTIVE_CAMPAIGN_MARKER_BYTES {
        return Err(active_campaign_marker_rejection(
            ActiveCampaignMarkerRejectionCode::SizeLimitExceeded,
            "local active-campaign marker exceeds 1 MiB",
        ));
    }
    Ok(exact_fixed_bytes)
}

fn strict_active_campaign_marker_json(
    exact_fixed_bytes: &[u8],
) -> Result<Value, ActiveCampaignMarkerRejection> {
    match canonicalize_bootstrap_v2_for_parity(
        exact_fixed_bytes,
        BootstrapV2SourceFormatForParity::ExactSourceJson,
    ) {
        BootstrapV2CanonicalizationResultForParity::Canonicalized { .. } => {
            serde_json::from_slice(exact_fixed_bytes).map_err(|error| {
                active_campaign_marker_rejection(
                    ActiveCampaignMarkerRejectionCode::InvalidJson,
                    format!("active-campaign marker JSON cannot be parsed: {error}"),
                )
            })
        }
        BootstrapV2CanonicalizationResultForParity::Rejected { error, .. } => {
            let code = match error.code {
                BootstrapV2ParityErrorCode::DuplicateJsonKey => {
                    ActiveCampaignMarkerRejectionCode::DuplicateJsonKey
                }
                BootstrapV2ParityErrorCode::JsonForbiddenLoneSurrogate => {
                    ActiveCampaignMarkerRejectionCode::LoneSurrogate
                }
                _ => ActiveCampaignMarkerRejectionCode::InvalidJson,
            };
            Err(active_campaign_marker_rejection(
                code,
                format!(
                    "active-campaign marker JSON parser rejected with {:?}",
                    error.code
                ),
            ))
        }
    }
}

fn assert_active_campaign_marker_schema(
    value: &Value,
) -> Result<(), ActiveCampaignMarkerRejection> {
    let schema: Value = serde_json::from_str(ACTIVE_CAMPAIGN_MARKER_SCHEMA).map_err(|error| {
        active_campaign_marker_rejection(
            ActiveCampaignMarkerRejectionCode::SchemaViolation,
            format!("active-campaign marker schema cannot be parsed: {error}"),
        )
    })?;
    let validator = jsonschema::draft7::new(&schema).map_err(|error| {
        active_campaign_marker_rejection(
            ActiveCampaignMarkerRejectionCode::SchemaViolation,
            format!("active-campaign marker schema cannot compile: {error}"),
        )
    })?;
    let errors = validator
        .iter_errors(value)
        .map(|error| format!("{} {error}", error.instance_path()))
        .collect::<Vec<_>>();
    if !errors.is_empty() {
        return Err(active_campaign_marker_rejection(
            ActiveCampaignMarkerRejectionCode::SchemaViolation,
            format!(
                "active-campaign marker violates its closed schema: {}",
                errors.join("; ")
            ),
        ));
    }
    Ok(())
}

// This reader intentionally stays separate from the provisioning-anchor reader. The marker has a
// 1 MiB ExactSourceJson cap and one content read whose bytes define its digest; the anchor has an
// 8 KiB CanonicalJson cap and two content reads. A shared policy/configuration helper would hide
// those security-relevant differences at both call sites.
fn verify_opened_local_active_campaign_marker(
    mut file: File,
    required_owner: (u32, u32),
) -> Result<VerifiedLocalActiveCampaignMarker, ActiveCampaignMarkerRejection> {
    assert_active_campaign_marker_descriptor_flags(&file)?;
    let before = ActiveCampaignMarkerMetadata::from_file(&file)?;
    assert_active_campaign_marker_metadata(&before, required_owner)?;
    let exact_fixed_bytes = read_active_campaign_marker_descriptor_bytes(&mut file)?;
    let after = ActiveCampaignMarkerMetadata::from_file(&file)?;
    assert_active_campaign_marker_metadata_stable(&before, &after)?;
    let value = strict_active_campaign_marker_json(&exact_fixed_bytes)?;
    assert_active_campaign_marker_schema(&value)?;
    let active_marker_digest = digest(&exact_fixed_bytes);
    Ok(VerifiedLocalActiveCampaignMarker {
        exact_fixed_bytes,
        active_marker_digest,
        strict_exact_json: StrictExactJsonV2Attestation,
        active_campaign_marker_v1_schema: ActiveCampaignMarkerV1SchemaAttestation,
    })
}

fn open_active_campaign_marker_descriptor(
    path: &Path,
) -> Result<File, ActiveCampaignMarkerRejection> {
    let path_bytes = CString::new(path.as_os_str().as_bytes()).map_err(|_| {
        active_campaign_marker_rejection(
            ActiveCampaignMarkerRejectionCode::OpenFailed,
            "local active-campaign marker path contains NUL",
        )
    })?;
    let descriptor = unsafe {
        libc::open(
            path_bytes.as_ptr(),
            libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        )
    };
    if descriptor < 0 {
        return Err(active_campaign_marker_rejection(
            ActiveCampaignMarkerRejectionCode::OpenFailed,
            format!(
                "cannot open local active-campaign marker: {}",
                std::io::Error::last_os_error()
            ),
        ));
    }
    Ok(unsafe { File::from_raw_fd(descriptor) })
}

fn read_local_active_campaign_marker_at_fixed_path(
    path: &Path,
) -> Result<VerifiedLocalActiveCampaignMarker, ActiveCampaignMarkerRejection> {
    if path != Path::new(LOCAL_ACTIVE_CAMPAIGN_MARKER_PATH) {
        return Err(active_campaign_marker_rejection(
            ActiveCampaignMarkerRejectionCode::AlternatePath,
            "local active-campaign marker may only be read from its fixed path",
        ));
    }
    let file = open_active_campaign_marker_descriptor(path)?;
    verify_opened_local_active_campaign_marker(file, (0, 0))
}

/// Opens the campaign-marker root at its built-in path without accepting caller-supplied marker content.
fn read_local_active_campaign_marker_before_bootstrap()
-> Result<VerifiedLocalActiveCampaignMarker, ActiveCampaignMarkerRejection> {
    read_local_active_campaign_marker_at_fixed_path(Path::new(LOCAL_ACTIVE_CAMPAIGN_MARKER_PATH))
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
}

#[derive(Debug)]
struct BootstrapTrustRosterRejection {
    code: BootstrapTrustRosterRejectionCode,
    detail: String,
}

impl BootstrapTrustRosterRejection {
    fn new(code: BootstrapTrustRosterRejectionCode, detail: impl Into<String>) -> Self {
        Self {
            code,
            detail: detail.into(),
        }
    }
}

#[derive(Clone)]
struct VerifiedBootstrapControlRoot {
    role: String,
    key_id: String,
    spki_der_base64: String,
    spki_sha256: String,
    algorithm: String,
    spki_der: Vec<u8>,
}

struct VerifiedBootstrapTrustRoster {
    roster_version: u64,
    active_marker_digest: String,
    roster_sha256: String,
    campaign_ca: VerifiedBootstrapControlRoot,
    admission_signer: VerifiedBootstrapControlRoot,
    carrier_sha256: String,
}

struct BootstrapTrustRosterLocalAnchors<'a> {
    active_marker: &'a VerifiedLocalActiveCampaignMarker,
    marker_ceremony_key: &'a TrustedBootstrapKey,
}

fn trust_roster_rejection(
    code: BootstrapTrustRosterRejectionCode,
    detail: impl Into<String>,
) -> BootstrapTrustRosterRejection {
    BootstrapTrustRosterRejection::new(code, detail)
}

fn trust_roster_object<'a>(
    value: &'a Value,
    code: BootstrapTrustRosterRejectionCode,
    label: &str,
) -> Result<&'a Map<String, Value>, BootstrapTrustRosterRejection> {
    value
        .as_object()
        .ok_or_else(|| trust_roster_rejection(code, format!("{label} is not an object")))
}

fn trust_roster_text<'a>(
    value: &'a Value,
    name: &str,
    code: BootstrapTrustRosterRejectionCode,
) -> Result<&'a str, BootstrapTrustRosterRejection> {
    value
        .get(name)
        .and_then(Value::as_str)
        .ok_or_else(|| trust_roster_rejection(code, format!("trust roster {name} is not a string")))
}

fn trust_roster_u64(
    value: &Value,
    name: &str,
    code: BootstrapTrustRosterRejectionCode,
) -> Result<u64, BootstrapTrustRosterRejection> {
    value
        .get(name)
        .and_then(Value::as_u64)
        .ok_or_else(|| trust_roster_rejection(code, format!("trust roster {name} is not a u53")))
}

fn trust_roster_has_only_fields(
    recipe: &Value,
    allowed: &[&str],
) -> Result<(), BootstrapTrustRosterRejection> {
    let object = trust_roster_object(
        recipe,
        BootstrapTrustRosterRejectionCode::ForbiddenRosterPolicyEscape,
        "trust roster recipe",
    )?;
    if let Some(field) = object
        .keys()
        .find(|field| !allowed.contains(&field.as_str()))
    {
        return Err(trust_roster_rejection(
            BootstrapTrustRosterRejectionCode::ForbiddenRosterPolicyEscape,
            format!("trust roster recipe contains forbidden field {field}"),
        ));
    }
    Ok(())
}

fn trust_roster_without_fields(
    recipe: &Value,
    excluded: &[&str],
) -> Result<Value, BootstrapTrustRosterRejection> {
    let mut object = trust_roster_object(
        recipe,
        BootstrapTrustRosterRejectionCode::RecipeDigestMismatch,
        "trust roster recipe",
    )?
    .clone();
    for field in excluded {
        object.remove(*field);
    }
    Ok(Value::Object(object))
}

fn trust_roster_domain_digest(
    domain: &str,
    value: &Value,
    code: BootstrapTrustRosterRejectionCode,
) -> Result<String, BootstrapTrustRosterRejection> {
    domain_digest(domain, value).map_err(|error| trust_roster_rejection(code, error.0))
}

fn trust_roster_signature_preimage(
    domain: &str,
    value: &Value,
) -> Result<Vec<u8>, BootstrapTrustRosterRejection> {
    let bytes = canonical(value);
    let length = u32::try_from(bytes.len()).map_err(|_| {
        trust_roster_rejection(
            BootstrapTrustRosterRejectionCode::SignatureVerificationFailed,
            "trust roster signature preimage exceeds u32",
        )
    })?;
    let mut preimage = domain.as_bytes().to_vec();
    preimage.push(0);
    preimage.extend_from_slice(&length.to_be_bytes());
    preimage.extend_from_slice(&bytes);
    Ok(preimage)
}

fn parse_bootstrap_control_root(
    value: &Value,
    expected_role: &str,
) -> Result<VerifiedBootstrapControlRoot, BootstrapTrustRosterRejection> {
    let role = trust_roster_text(
        value,
        "role",
        BootstrapTrustRosterRejectionCode::ControlRootRoleSubstitution,
    )?;
    if role != expected_role {
        return Err(trust_roster_rejection(
            BootstrapTrustRosterRejectionCode::ControlRootRoleSubstitution,
            format!("{role} cannot substitute for {expected_role}"),
        ));
    }
    let algorithm = trust_roster_text(
        value,
        "algorithm",
        BootstrapTrustRosterRejectionCode::ControlRootAlgorithmMismatch,
    )?;
    match (expected_role, algorithm) {
        (_, "Ed25519") | ("CampaignCa", "EcdsaP256Sha256LowS" | "RsaPssSha256Salt32") => {}
        _ => {
            return Err(trust_roster_rejection(
                BootstrapTrustRosterRejectionCode::ControlRootAlgorithmMismatch,
                format!("{algorithm} is not permitted for {expected_role}"),
            ));
        }
    }

    let key_id = trust_roster_text(
        value,
        "keyId",
        BootstrapTrustRosterRejectionCode::MalformedControlRootSpki,
    )?;
    let spki_der_base64 = trust_roster_text(
        value,
        "spkiDerBase64",
        BootstrapTrustRosterRejectionCode::MalformedControlRootSpki,
    )?;
    let spki_sha256 = trust_roster_text(
        value,
        "spkiSha256",
        BootstrapTrustRosterRejectionCode::MalformedControlRootSpki,
    )?;
    let spki_der = BASE64.decode(spki_der_base64).map_err(|_| {
        trust_roster_rejection(
            BootstrapTrustRosterRejectionCode::MalformedControlRootSpki,
            format!("{expected_role} SPKI is not base64"),
        )
    })?;
    if BASE64.encode(&spki_der) != spki_der_base64 || digest(&spki_der) != spki_sha256 {
        return Err(trust_roster_rejection(
            BootstrapTrustRosterRejectionCode::MalformedControlRootSpki,
            format!("{expected_role} SPKI is not canonical base64 with its exact digest"),
        ));
    }

    match algorithm {
        "Ed25519" => {
            let raw_public_key: [u8; 32] = spki_der
                .strip_prefix(SPKI_PREFIX)
                .and_then(|bytes| bytes.try_into().ok())
                .ok_or_else(|| {
                    trust_roster_rejection(
                        BootstrapTrustRosterRejectionCode::MalformedControlRootSpki,
                        format!("{expected_role} SPKI is not canonical Ed25519 DER"),
                    )
                })?;
            VerifyingKey::from_bytes(&raw_public_key).map_err(|_| {
                trust_roster_rejection(
                    BootstrapTrustRosterRejectionCode::MalformedControlRootSpki,
                    format!("{expected_role} SPKI does not contain an Ed25519 verifying key"),
                )
            })?;
        }
        "EcdsaP256Sha256LowS" => {
            P256VerifyingKey::from_public_key_der(&spki_der).map_err(|_| {
                trust_roster_rejection(
                    BootstrapTrustRosterRejectionCode::MalformedControlRootSpki,
                    "CampaignCa SPKI does not contain a P-256 verifying key",
                )
            })?;
        }
        "RsaPssSha256Salt32" => {
            let key = RsaPublicKey::from_public_key_der(&spki_der).map_err(|_| {
                trust_roster_rejection(
                    BootstrapTrustRosterRejectionCode::MalformedControlRootSpki,
                    "CampaignCa SPKI does not contain an RSA verifying key",
                )
            })?;
            if key.n().bits() < 3072 {
                return Err(trust_roster_rejection(
                    BootstrapTrustRosterRejectionCode::RsaModulusBelow3072Bits,
                    format!(
                        "CampaignCa RSA modulus has {} bits; at least 3072 are required",
                        key.n().bits()
                    ),
                ));
            }
        }
        _ => unreachable!("control-root algorithm policy was checked above"),
    }

    Ok(VerifiedBootstrapControlRoot {
        role: role.to_owned(),
        key_id: key_id.to_owned(),
        spki_der_base64: spki_der_base64.to_owned(),
        spki_sha256: spki_sha256.to_owned(),
        algorithm: algorithm.to_owned(),
        spki_der,
    })
}

fn bootstrap_control_roots_are_duplicate(
    campaign_ca: &VerifiedBootstrapControlRoot,
    admission_signer: &VerifiedBootstrapControlRoot,
) -> bool {
    campaign_ca.spki_der == admission_signer.spki_der
        || campaign_ca.spki_sha256 == admission_signer.spki_sha256
}

fn expected_roster_digest(
    campaign_ca: &Value,
    admission_signer: &Value,
    policy: &str,
) -> Result<String, BootstrapTrustRosterRejection> {
    trust_roster_domain_digest(
        ROSTER_DIGEST_DOMAIN,
        &json!({
            "campaignCa": campaign_ca,
            "admissionSigner": admission_signer,
            "policy": policy,
        }),
        BootstrapTrustRosterRejectionCode::RosterDigestMismatch,
    )
}

fn required_trust_roster_signature<'a>(
    recipe: &'a Value,
    field_name: &str,
    missing_code: BootstrapTrustRosterRejectionCode,
) -> Result<&'a Value, BootstrapTrustRosterRejection> {
    let Some(signature) = recipe.get(field_name) else {
        return Err(trust_roster_rejection(
            missing_code,
            format!("trust roster omits {field_name}"),
        ));
    };
    let Some(signature_base64) = signature.get("signatureBase64").and_then(Value::as_str) else {
        return Err(trust_roster_rejection(
            missing_code,
            format!("trust roster {field_name} omits signature bytes"),
        ));
    };
    if signature_base64.is_empty() {
        return Err(trust_roster_rejection(
            missing_code,
            format!("trust roster {field_name} has no signature bytes"),
        ));
    }
    Ok(signature)
}

fn permissive_der_length(bytes: &[u8], offset: &mut usize) -> Option<usize> {
    let first = *bytes.get(*offset)?;
    *offset += 1;
    if first & 0x80 == 0 {
        return Some(usize::from(first));
    }
    let octets = usize::from(first & 0x7f);
    if octets == 0 || octets > std::mem::size_of::<usize>() {
        return None;
    }
    let mut length = 0usize;
    for _ in 0..octets {
        length = length.checked_mul(256)?;
        length = length.checked_add(usize::from(*bytes.get(*offset)?))?;
        *offset += 1;
    }
    Some(length)
}

fn permissive_der_integer(bytes: &[u8], offset: &mut usize) -> Option<[u8; 32]> {
    if *bytes.get(*offset)? != 0x02 {
        return None;
    }
    *offset += 1;
    let length = permissive_der_length(bytes, offset)?;
    let end = offset.checked_add(length)?;
    let encoded = bytes.get(*offset..end)?;
    *offset = end;
    if encoded.is_empty() || (encoded[0] & 0x80 != 0) {
        return None;
    }
    let value = encoded
        .iter()
        .position(|byte| *byte != 0)
        .map(|first_nonzero| &encoded[first_nonzero..])?;
    if value.len() > 32 {
        return None;
    }
    let mut scalar = [0u8; 32];
    scalar[32 - value.len()..].copy_from_slice(value);
    Some(scalar)
}

fn parse_permissive_p256_der(signature_bytes: &[u8]) -> Option<P256Signature> {
    let mut offset = 0usize;
    if *signature_bytes.get(offset)? != 0x30 {
        return None;
    }
    offset += 1;
    let sequence_length = permissive_der_length(signature_bytes, &mut offset)?;
    if offset.checked_add(sequence_length)? != signature_bytes.len() {
        return None;
    }
    let r = permissive_der_integer(signature_bytes, &mut offset)?;
    let s = permissive_der_integer(signature_bytes, &mut offset)?;
    if offset != signature_bytes.len() {
        return None;
    }
    P256Signature::from_scalars(r, s).ok()
}

fn mgf1_sha256(seed: &[u8], output_length: usize) -> Vec<u8> {
    let mut output = Vec::with_capacity(output_length);
    for counter in 0u32.. {
        let mut hasher = Sha256Hasher::new();
        hasher.update(seed);
        hasher.update(counter.to_be_bytes());
        output.extend_from_slice(&hasher.finalize());
        if output.len() >= output_length {
            output.truncate(output_length);
            return output;
        }
    }
    unreachable!("MGF1 output length fits usize")
}

fn rsa_pss_sha256_salt_length(key: &RsaPublicKey, signature_bytes: &[u8]) -> Option<usize> {
    if signature_bytes.len() != key.size() {
        return None;
    }
    let signature = BigUint::from_bytes_be(signature_bytes);
    if &signature >= key.n() {
        return None;
    }
    let modulus_bits = key.n().bits();
    let encoded_bits = modulus_bits.checked_sub(1)?;
    let encoded_length = encoded_bits.div_ceil(8);
    let encoded_value = signature.modpow(key.e(), key.n()).to_bytes_be();
    if encoded_value.len() > encoded_length {
        return None;
    }
    let mut encoded = vec![0u8; encoded_length];
    encoded[encoded_length - encoded_value.len()..].copy_from_slice(&encoded_value);

    const HASH_LENGTH: usize = 32;
    let database_length = encoded_length.checked_sub(HASH_LENGTH + 1)?;
    if *encoded.last()? != 0xbc {
        return None;
    }
    let (masked_database, hash_and_trailer) = encoded.split_at(database_length);
    let hash = hash_and_trailer.get(..HASH_LENGTH)?;
    let unused_bits = encoded_length.checked_mul(8)?.checked_sub(encoded_bits)?;
    let first_byte_mask = 0xffu8.checked_shr(u32::try_from(unused_bits).ok()?)?;
    if masked_database.first()? & !first_byte_mask != 0 {
        return None;
    }
    let mask = mgf1_sha256(hash, database_length);
    let mut database: Vec<u8> = masked_database
        .iter()
        .zip(mask)
        .map(|(masked, mask)| masked ^ mask)
        .collect();
    database[0] &= first_byte_mask;
    let separator = database.iter().position(|byte| *byte != 0)?;
    if database[separator] != 1 {
        return None;
    }
    Some(database_length - separator - 1)
}

fn verify_control_root_signature(
    signature: &Value,
    root: &VerifiedBootstrapControlRoot,
    preimage: &[u8],
) -> Result<(), BootstrapTrustRosterRejection> {
    let signature_role = trust_roster_text(
        signature,
        "role",
        BootstrapTrustRosterRejectionCode::ControlRootRoleSubstitution,
    )?;
    if signature_role != root.role {
        return Err(trust_roster_rejection(
            BootstrapTrustRosterRejectionCode::ControlRootRoleSubstitution,
            format!(
                "{signature_role} signature cannot substitute for {}",
                root.role
            ),
        ));
    }
    let signature_algorithm = trust_roster_text(
        signature,
        "algorithm",
        BootstrapTrustRosterRejectionCode::ControlRootAlgorithmMismatch,
    )?;
    if signature_algorithm != root.algorithm {
        return Err(trust_roster_rejection(
            BootstrapTrustRosterRejectionCode::ControlRootAlgorithmMismatch,
            "control-root signature algorithm does not equal its root algorithm",
        ));
    }
    let joined = trust_roster_text(
        signature,
        "keyId",
        BootstrapTrustRosterRejectionCode::ControlRootSpkiRoleMismatch,
    )? == root.key_id
        && trust_roster_text(
            signature,
            "spkiDerBase64",
            BootstrapTrustRosterRejectionCode::ControlRootSpkiRoleMismatch,
        )? == root.spki_der_base64
        && trust_roster_text(
            signature,
            "spkiSha256",
            BootstrapTrustRosterRejectionCode::ControlRootSpkiRoleMismatch,
        )? == root.spki_sha256;
    if !joined {
        return Err(trust_roster_rejection(
            BootstrapTrustRosterRejectionCode::ControlRootSpkiRoleMismatch,
            "control-root signature metadata does not exactly join its role-selected root",
        ));
    }
    let signature_bytes = BASE64
        .decode(trust_roster_text(
            signature,
            "signatureBase64",
            BootstrapTrustRosterRejectionCode::SignatureVerificationFailed,
        )?)
        .map_err(|_| {
            trust_roster_rejection(
                BootstrapTrustRosterRejectionCode::SignatureVerificationFailed,
                "control-root signature is not base64",
            )
        })?;

    match root.algorithm.as_str() {
        "Ed25519" => {
            let signature = Signature::from_slice(&signature_bytes).map_err(|_| {
                trust_roster_rejection(
                    BootstrapTrustRosterRejectionCode::SignatureVerificationFailed,
                    "control-root signature is not 64-byte Ed25519",
                )
            })?;
            let raw_public_key: [u8; 32] = root
                .spki_der
                .strip_prefix(SPKI_PREFIX)
                .and_then(|bytes| bytes.try_into().ok())
                .ok_or_else(|| {
                    trust_roster_rejection(
                        BootstrapTrustRosterRejectionCode::MalformedControlRootSpki,
                        "verified Ed25519 control root no longer decodes",
                    )
                })?;
            let key = VerifyingKey::from_bytes(&raw_public_key).map_err(|_| {
                trust_roster_rejection(
                    BootstrapTrustRosterRejectionCode::MalformedControlRootSpki,
                    "verified Ed25519 control root no longer decodes",
                )
            })?;
            key.verify(preimage, &signature).map_err(|_| {
                trust_roster_rejection(
                    BootstrapTrustRosterRejectionCode::SignatureVerificationFailed,
                    "control-root Ed25519 signature does not verify",
                )
            })
        }
        "EcdsaP256Sha256LowS" => {
            let signature = parse_permissive_p256_der(&signature_bytes).ok_or_else(|| {
                trust_roster_rejection(
                    BootstrapTrustRosterRejectionCode::P256SignatureNotStrictDer,
                    "control-root P-256 signature is not a DER encoding of two scalars",
                )
            })?;
            if signature.to_der().as_bytes() != signature_bytes {
                return Err(trust_roster_rejection(
                    BootstrapTrustRosterRejectionCode::P256SignatureNotStrictDer,
                    "control-root P-256 signature is not strict DER",
                ));
            }
            if signature.normalize_s() != signature {
                return Err(trust_roster_rejection(
                    BootstrapTrustRosterRejectionCode::P256SignatureHighS,
                    "control-root P-256 signature has a malleable high-S scalar",
                ));
            }
            let key = P256VerifyingKey::from_public_key_der(&root.spki_der).map_err(|_| {
                trust_roster_rejection(
                    BootstrapTrustRosterRejectionCode::MalformedControlRootSpki,
                    "verified P-256 control root no longer decodes",
                )
            })?;
            key.verify(preimage, &signature).map_err(|_| {
                trust_roster_rejection(
                    BootstrapTrustRosterRejectionCode::SignatureVerificationFailed,
                    "control-root P-256 signature does not verify",
                )
            })
        }
        "RsaPssSha256Salt32" => {
            let key = RsaPublicKey::from_public_key_der(&root.spki_der).map_err(|_| {
                trust_roster_rejection(
                    BootstrapTrustRosterRejectionCode::MalformedControlRootSpki,
                    "verified RSA control root no longer decodes",
                )
            })?;
            let salt_length =
                rsa_pss_sha256_salt_length(&key, &signature_bytes).ok_or_else(|| {
                    trust_roster_rejection(
                        BootstrapTrustRosterRejectionCode::SignatureVerificationFailed,
                        "control-root RSA-PSS signature encoding is malformed",
                    )
                })?;
            let signature =
                RsaPssSignature::try_from(signature_bytes.as_slice()).map_err(|_| {
                    trust_roster_rejection(
                        BootstrapTrustRosterRejectionCode::SignatureVerificationFailed,
                        "control-root RSA-PSS signature has the wrong width",
                    )
                })?;
            RsaPssVerifyingKey::<Sha256Hasher>::new_with_salt_len(key, salt_length)
                .verify(preimage, &signature)
                .map_err(|_| {
                    trust_roster_rejection(
                        BootstrapTrustRosterRejectionCode::SignatureVerificationFailed,
                        "control-root RSA-PSS/SHA-256 signature does not verify",
                    )
                })?;
            if salt_length != 32 {
                return Err(trust_roster_rejection(
                    BootstrapTrustRosterRejectionCode::RsaPssSaltLengthMismatch,
                    format!(
                        "control-root RSA-PSS signature has salt length {salt_length}; 32 is required"
                    ),
                ));
            }
            Ok(())
        }
        _ => unreachable!("verified control-root algorithm is closed"),
    }
}

fn verify_marker_ceremony_signature(
    signature: &Value,
    marker_ceremony_key: &TrustedBootstrapKey,
    preimage: &[u8],
) -> Result<(), BootstrapTrustRosterRejection> {
    let mut spki_der = SPKI_PREFIX.to_vec();
    spki_der.extend_from_slice(&marker_ceremony_key.raw_public_key);
    let joined = trust_roster_text(
        signature,
        "role",
        BootstrapTrustRosterRejectionCode::NewMarkerCeremonyMismatch,
    )? == marker_ceremony_key.role
        && trust_roster_text(
            signature,
            "keyId",
            BootstrapTrustRosterRejectionCode::NewMarkerCeremonyMismatch,
        )? == marker_ceremony_key.key_id
        && trust_roster_text(
            signature,
            "spkiDerBase64",
            BootstrapTrustRosterRejectionCode::NewMarkerCeremonyMismatch,
        )? == BASE64.encode(&spki_der)
        && trust_roster_text(
            signature,
            "spkiSha256",
            BootstrapTrustRosterRejectionCode::NewMarkerCeremonyMismatch,
        )? == marker_ceremony_key.spki_sha256
        && trust_roster_text(
            signature,
            "algorithm",
            BootstrapTrustRosterRejectionCode::NewMarkerCeremonyMismatch,
        )? == "Ed25519"
        && marker_ceremony_key.role == "HostPromotionProvisioner"
        && digest(&spki_der) == marker_ceremony_key.spki_sha256;
    if !joined {
        return Err(trust_roster_rejection(
            BootstrapTrustRosterRejectionCode::NewMarkerCeremonyMismatch,
            "new-marker ceremony signature does not join the local provisioner anchor",
        ));
    }
    let signature_bytes = BASE64
        .decode(trust_roster_text(
            signature,
            "signatureBase64",
            BootstrapTrustRosterRejectionCode::NewMarkerCeremonyMismatch,
        )?)
        .map_err(|_| {
            trust_roster_rejection(
                BootstrapTrustRosterRejectionCode::NewMarkerCeremonyMismatch,
                "new-marker ceremony signature is not base64",
            )
        })?;
    let signature = Signature::from_slice(&signature_bytes).map_err(|_| {
        trust_roster_rejection(
            BootstrapTrustRosterRejectionCode::NewMarkerCeremonyMismatch,
            "new-marker ceremony signature is not 64-byte Ed25519",
        )
    })?;
    VerifyingKey::from_bytes(&marker_ceremony_key.raw_public_key)
        .and_then(|key| key.verify(preimage, &signature))
        .map_err(|_| {
            trust_roster_rejection(
                BootstrapTrustRosterRejectionCode::NewMarkerCeremonyMismatch,
                "new-marker ceremony Ed25519 signature does not verify",
            )
        })
}

fn verify_bootstrap_trust_roster_genesis(
    recipe: &Value,
    carrier_sha256: &str,
    active_marker_digest: &str,
) -> Result<VerifiedBootstrapTrustRoster, BootstrapTrustRosterRejection> {
    const FIELDS: &[&str] = &[
        "schemaVersion",
        "tag",
        "activeMarkerDigest",
        "rosterVersion",
        "campaignCa",
        "admissionSigner",
        "policy",
        "observedPriorRosterReceipt",
        "observedPriorRosterHead",
        "rosterSha256",
        "rosterGenesisRecipeSha256",
        "campaignCaSignature",
        "admissionSignerSignature",
    ];
    trust_roster_has_only_fields(recipe, FIELDS)?;
    if trust_roster_text(
        recipe,
        "schemaVersion",
        BootstrapTrustRosterRejectionCode::OldRosterOrMarkerMismatch,
    )? != "chaos.bootstrap-trust-roster-genesis-recipe/v2"
        || trust_roster_text(
            recipe,
            "tag",
            BootstrapTrustRosterRejectionCode::OldRosterOrMarkerMismatch,
        )? != "BootstrapTrustRosterGenesisRecipe"
    {
        return Err(trust_roster_rejection(
            BootstrapTrustRosterRejectionCode::OldRosterOrMarkerMismatch,
            "first roster record is not the genesis recipe",
        ));
    }
    if trust_roster_text(
        recipe,
        "activeMarkerDigest",
        BootstrapTrustRosterRejectionCode::GenesisMarkerMismatch,
    )? != active_marker_digest
    {
        return Err(trust_roster_rejection(
            BootstrapTrustRosterRejectionCode::GenesisMarkerMismatch,
            "genesis activeMarkerDigest does not equal the independently read local marker",
        ));
    }
    if trust_roster_u64(
        recipe,
        "rosterVersion",
        BootstrapTrustRosterRejectionCode::GenesisRosterVersionMismatch,
    )? != 1
    {
        return Err(trust_roster_rejection(
            BootstrapTrustRosterRejectionCode::GenesisRosterVersionMismatch,
            "genesis rosterVersion must equal one",
        ));
    }
    let policy = trust_roster_text(
        recipe,
        "policy",
        BootstrapTrustRosterRejectionCode::RosterPolicyMismatch,
    )?;
    if policy != CONTROL_ROOT_POLICY {
        return Err(trust_roster_rejection(
            BootstrapTrustRosterRejectionCode::RosterPolicyMismatch,
            "genesis policy is not the fixed two-of-two plus marker-ceremony policy",
        ));
    }
    let campaign_ca_value = recipe.get("campaignCa").ok_or_else(|| {
        trust_roster_rejection(
            BootstrapTrustRosterRejectionCode::MalformedControlRootSpki,
            "genesis omits campaignCa",
        )
    })?;
    let admission_signer_value = recipe.get("admissionSigner").ok_or_else(|| {
        trust_roster_rejection(
            BootstrapTrustRosterRejectionCode::MalformedControlRootSpki,
            "genesis omits admissionSigner",
        )
    })?;
    let campaign_ca = parse_bootstrap_control_root(campaign_ca_value, "CampaignCa")?;
    let admission_signer = parse_bootstrap_control_root(admission_signer_value, "AdmissionSigner")?;
    if bootstrap_control_roots_are_duplicate(&campaign_ca, &admission_signer) {
        return Err(trust_roster_rejection(
            BootstrapTrustRosterRejectionCode::DuplicateControlRootKey,
            "campaign CA and admission signer must be distinct public keys",
        ));
    }
    let roster_sha256 = expected_roster_digest(campaign_ca_value, admission_signer_value, policy)?;
    if trust_roster_text(
        recipe,
        "rosterSha256",
        BootstrapTrustRosterRejectionCode::RosterDigestMismatch,
    )? != roster_sha256
    {
        return Err(trust_roster_rejection(
            BootstrapTrustRosterRejectionCode::RosterDigestMismatch,
            "genesis rosterSha256 does not cover the exact roots and policy",
        ));
    }
    let recipe_without_digest_and_signatures = trust_roster_without_fields(
        recipe,
        &[
            "rosterGenesisRecipeSha256",
            "campaignCaSignature",
            "admissionSignerSignature",
        ],
    )?;
    let expected_recipe_digest = trust_roster_domain_digest(
        ROSTER_GENESIS_RECIPE_DIGEST_DOMAIN,
        &recipe_without_digest_and_signatures,
        BootstrapTrustRosterRejectionCode::RecipeDigestMismatch,
    )?;
    if trust_roster_text(
        recipe,
        "rosterGenesisRecipeSha256",
        BootstrapTrustRosterRejectionCode::RecipeDigestMismatch,
    )? != expected_recipe_digest
    {
        return Err(trust_roster_rejection(
            BootstrapTrustRosterRejectionCode::RecipeDigestMismatch,
            "genesis recipe digest does not cover every field before the digest",
        ));
    }
    let campaign_ca_signature = required_trust_roster_signature(
        recipe,
        "campaignCaSignature",
        BootstrapTrustRosterRejectionCode::MissingCampaignCaSignature,
    )?;
    let admission_signer_signature = required_trust_roster_signature(
        recipe,
        "admissionSignerSignature",
        BootstrapTrustRosterRejectionCode::MissingAdmissionSignerSignature,
    )?;
    let signed_recipe =
        trust_roster_without_fields(recipe, &["campaignCaSignature", "admissionSignerSignature"])?;
    verify_control_root_signature(
        campaign_ca_signature,
        &campaign_ca,
        &trust_roster_signature_preimage(
            ROSTER_GENESIS_CAMPAIGN_CA_SIGNATURE_DOMAIN,
            &signed_recipe,
        )?,
    )?;
    verify_control_root_signature(
        admission_signer_signature,
        &admission_signer,
        &trust_roster_signature_preimage(
            ROSTER_GENESIS_ADMISSION_SIGNER_SIGNATURE_DOMAIN,
            &signed_recipe,
        )?,
    )?;

    Ok(VerifiedBootstrapTrustRoster {
        roster_version: 1,
        active_marker_digest: active_marker_digest.to_owned(),
        roster_sha256,
        campaign_ca,
        admission_signer,
        carrier_sha256: carrier_sha256.to_owned(),
    })
}

fn verify_bootstrap_trust_roster_rotation(
    prior: VerifiedBootstrapTrustRoster,
    recipe: &Value,
    carrier_sha256: &str,
    active_marker_digest: &str,
    marker_ceremony_key: &TrustedBootstrapKey,
) -> Result<VerifiedBootstrapTrustRoster, BootstrapTrustRosterRejection> {
    const FIELDS: &[&str] = &[
        "schemaVersion",
        "tag",
        "oldRosterVersion",
        "oldRosterSha256",
        "oldRoster",
        "newRosterVersion",
        "newActiveMarkerDigest",
        "newCampaignCa",
        "newAdmissionSigner",
        "newPolicy",
        "newRosterSha256",
        "observedPriorRosterReceipt",
        "observedPriorRosterHead",
        "rosterRotationRecipeSha256",
        "oldCampaignCaSignature",
        "oldAdmissionSignerSignature",
        "newMarkerCeremonySignature",
    ];
    trust_roster_has_only_fields(recipe, FIELDS)?;
    if trust_roster_text(
        recipe,
        "schemaVersion",
        BootstrapTrustRosterRejectionCode::OldRosterOrMarkerMismatch,
    )? != "chaos.bootstrap-trust-roster-rotation-recipe/v2"
        || trust_roster_text(
            recipe,
            "tag",
            BootstrapTrustRosterRejectionCode::OldRosterOrMarkerMismatch,
        )? != "BootstrapTrustRosterRotationRecipe"
    {
        return Err(trust_roster_rejection(
            BootstrapTrustRosterRejectionCode::OldRosterOrMarkerMismatch,
            "non-initial roster record is not a rotation recipe",
        ));
    }
    let old_campaign_ca_signature = required_trust_roster_signature(
        recipe,
        "oldCampaignCaSignature",
        BootstrapTrustRosterRejectionCode::MissingOldCampaignCaSignature,
    )?;
    let old_admission_signer_signature = required_trust_roster_signature(
        recipe,
        "oldAdmissionSignerSignature",
        BootstrapTrustRosterRejectionCode::MissingOldAdmissionSignerSignature,
    )?;
    let new_marker_ceremony_signature = required_trust_roster_signature(
        recipe,
        "newMarkerCeremonySignature",
        BootstrapTrustRosterRejectionCode::MissingNewMarkerCeremonySignature,
    )?;

    let old_roster = recipe.get("oldRoster").ok_or_else(|| {
        trust_roster_rejection(
            BootstrapTrustRosterRejectionCode::OldRosterOrMarkerMismatch,
            "rotation omits oldRoster",
        )
    })?;
    let old_roster_object = trust_roster_object(
        old_roster,
        BootstrapTrustRosterRejectionCode::OldRosterOrMarkerMismatch,
        "rotation oldRoster",
    )?;
    let old_roster_matches = trust_roster_u64(
        recipe,
        "oldRosterVersion",
        BootstrapTrustRosterRejectionCode::OldRosterOrMarkerMismatch,
    )? == prior.roster_version
        && trust_roster_text(
            recipe,
            "oldRosterSha256",
            BootstrapTrustRosterRejectionCode::OldRosterOrMarkerMismatch,
        )? == prior.roster_sha256
        && trust_roster_text(
            old_roster,
            "carrierSha256",
            BootstrapTrustRosterRejectionCode::OldRosterOrMarkerMismatch,
        )? == prior.carrier_sha256
        && recipe.get("observedPriorRosterReceipt") == old_roster_object.get("receipt")
        && recipe.get("observedPriorRosterHead") == old_roster_object.get("head");
    if !old_roster_matches {
        return Err(trust_roster_rejection(
            BootstrapTrustRosterRejectionCode::OldRosterOrMarkerMismatch,
            "rotation does not bind the exact old roster carrier, receipt, and head",
        ));
    }
    let expected_version = prior.roster_version.checked_add(1).ok_or_else(|| {
        trust_roster_rejection(
            BootstrapTrustRosterRejectionCode::OldRosterOrMarkerMismatch,
            "old roster version cannot be incremented",
        )
    })?;
    if trust_roster_u64(
        recipe,
        "newRosterVersion",
        BootstrapTrustRosterRejectionCode::OldRosterOrMarkerMismatch,
    )? != expected_version
    {
        return Err(trust_roster_rejection(
            BootstrapTrustRosterRejectionCode::OldRosterOrMarkerMismatch,
            "newRosterVersion does not equal oldRosterVersion plus one",
        ));
    }
    if trust_roster_text(
        recipe,
        "newActiveMarkerDigest",
        BootstrapTrustRosterRejectionCode::NewMarkerCeremonyMismatch,
    )? != active_marker_digest
        || prior.active_marker_digest != active_marker_digest
    {
        return Err(trust_roster_rejection(
            BootstrapTrustRosterRejectionCode::NewMarkerCeremonyMismatch,
            "rotation marker does not equal the independently read local marker",
        ));
    }
    let policy = trust_roster_text(
        recipe,
        "newPolicy",
        BootstrapTrustRosterRejectionCode::RosterPolicyMismatch,
    )?;
    if policy != CONTROL_ROOT_POLICY {
        return Err(trust_roster_rejection(
            BootstrapTrustRosterRejectionCode::RosterPolicyMismatch,
            "rotation policy is not the fixed two-of-two plus marker-ceremony policy",
        ));
    }
    let campaign_ca_value = recipe.get("newCampaignCa").ok_or_else(|| {
        trust_roster_rejection(
            BootstrapTrustRosterRejectionCode::MalformedControlRootSpki,
            "rotation omits newCampaignCa",
        )
    })?;
    let admission_signer_value = recipe.get("newAdmissionSigner").ok_or_else(|| {
        trust_roster_rejection(
            BootstrapTrustRosterRejectionCode::MalformedControlRootSpki,
            "rotation omits newAdmissionSigner",
        )
    })?;
    let campaign_ca = parse_bootstrap_control_root(campaign_ca_value, "CampaignCa")?;
    let admission_signer = parse_bootstrap_control_root(admission_signer_value, "AdmissionSigner")?;
    if bootstrap_control_roots_are_duplicate(&campaign_ca, &admission_signer) {
        return Err(trust_roster_rejection(
            BootstrapTrustRosterRejectionCode::DuplicateControlRootKey,
            "new campaign CA and admission signer must be distinct public keys",
        ));
    }
    let roster_sha256 = expected_roster_digest(campaign_ca_value, admission_signer_value, policy)?;
    if trust_roster_text(
        recipe,
        "newRosterSha256",
        BootstrapTrustRosterRejectionCode::RosterDigestMismatch,
    )? != roster_sha256
    {
        return Err(trust_roster_rejection(
            BootstrapTrustRosterRejectionCode::RosterDigestMismatch,
            "newRosterSha256 does not cover the exact new roots and policy",
        ));
    }
    let recipe_without_digest_and_signatures = trust_roster_without_fields(
        recipe,
        &[
            "rosterRotationRecipeSha256",
            "oldCampaignCaSignature",
            "oldAdmissionSignerSignature",
            "newMarkerCeremonySignature",
        ],
    )?;
    let expected_recipe_digest = trust_roster_domain_digest(
        ROSTER_ROTATION_RECIPE_DIGEST_DOMAIN,
        &recipe_without_digest_and_signatures,
        BootstrapTrustRosterRejectionCode::RecipeDigestMismatch,
    )?;
    if trust_roster_text(
        recipe,
        "rosterRotationRecipeSha256",
        BootstrapTrustRosterRejectionCode::RecipeDigestMismatch,
    )? != expected_recipe_digest
    {
        return Err(trust_roster_rejection(
            BootstrapTrustRosterRejectionCode::RecipeDigestMismatch,
            "rotation recipe digest does not cover every field before the digest",
        ));
    }
    let signed_recipe = trust_roster_without_fields(
        recipe,
        &[
            "oldCampaignCaSignature",
            "oldAdmissionSignerSignature",
            "newMarkerCeremonySignature",
        ],
    )?;
    verify_control_root_signature(
        old_campaign_ca_signature,
        &prior.campaign_ca,
        &trust_roster_signature_preimage(
            ROSTER_ROTATION_OLD_CAMPAIGN_CA_SIGNATURE_DOMAIN,
            &signed_recipe,
        )?,
    )?;
    verify_control_root_signature(
        old_admission_signer_signature,
        &prior.admission_signer,
        &trust_roster_signature_preimage(
            ROSTER_ROTATION_OLD_ADMISSION_SIGNER_SIGNATURE_DOMAIN,
            &signed_recipe,
        )?,
    )?;
    verify_marker_ceremony_signature(
        new_marker_ceremony_signature,
        marker_ceremony_key,
        &trust_roster_signature_preimage(
            ROSTER_ROTATION_NEW_MARKER_CEREMONY_SIGNATURE_DOMAIN,
            &signed_recipe,
        )?,
    )?;

    Ok(VerifiedBootstrapTrustRoster {
        roster_version: expected_version,
        active_marker_digest: active_marker_digest.to_owned(),
        roster_sha256,
        campaign_ca,
        admission_signer,
        carrier_sha256: carrier_sha256.to_owned(),
    })
}

fn verify_bootstrap_trust_roster(
    accumulated: &AccumulatedBootstrapEpochFrames,
    local_anchors: BootstrapTrustRosterLocalAnchors<'_>,
) -> Result<VerifiedBootstrapTrustRoster, BootstrapTrustRosterRejection> {
    let active_marker_digest = &local_anchors.active_marker.active_marker_digest;
    let roster_frames: Vec<_> = accumulated
        .prior_frames
        .iter()
        .filter(|frame| frame.frame_kind == "RosterRecord")
        .collect();
    let mut verified = None;
    for (index, frame) in roster_frames.into_iter().enumerate() {
        verified = Some(if index == 0 {
            verify_bootstrap_trust_roster_genesis(
                &frame.payload,
                &frame.payload_sha256,
                active_marker_digest,
            )?
        } else {
            verify_bootstrap_trust_roster_rotation(
                verified.take().ok_or_else(|| {
                    trust_roster_rejection(
                        BootstrapTrustRosterRejectionCode::OldRosterOrMarkerMismatch,
                        "rotation has no verified predecessor roster",
                    )
                })?,
                &frame.payload,
                &frame.payload_sha256,
                active_marker_digest,
                local_anchors.marker_ceremony_key,
            )?
        });
    }
    verified.ok_or_else(|| {
        trust_roster_rejection(
            BootstrapTrustRosterRejectionCode::OldRosterOrMarkerMismatch,
            "accumulated epoch contains no trust roster record",
        )
    })
}

#[cfg(test)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum BootstrapTrustRosterVerdict {
    Accepted,
    Rejected(BootstrapTrustRosterRejectionCode),
}

#[cfg(test)]
fn bootstrap_trust_roster_verdict(
    accumulated: &AccumulatedBootstrapEpochFrames,
    local_anchors: BootstrapTrustRosterLocalAnchors<'_>,
) -> BootstrapTrustRosterVerdict {
    match verify_bootstrap_trust_roster(accumulated, local_anchors) {
        Ok(_) => BootstrapTrustRosterVerdict::Accepted,
        Err(error) => BootstrapTrustRosterVerdict::Rejected(error.code),
    }
}

mod projected_authority_anchors {
    use super::*;

    /// The fixed values this lifecycle machine compares every authority record against.
    ///
    /// Named for its role rather than its origin: these are the anchors, the narrow read-scope of the
    /// authority layer. The constructor below accepts a previously verified epoch and a separately
    /// verified local-marker record so those trust states cannot be combined. The fields stay private
    /// to this submodule so sibling code cannot construct anchors directly with a struct literal.
    pub(super) struct VerifiedAuthorityAnchors {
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
        signed_volume_head_envelope_bytes: Vec<u8>,
        connection_challenge: [u8; 32],
        trusted_keys: Vec<TrustedBootstrapKey>,
    }

    /// Projects each attested source without letting one source stand in for another.
    pub(super) fn project_verified_authority_anchors(
        epoch: VerifiedBootstrapEpoch,
        verified_local_marker: VerifiedLocalActiveCampaignMarker,
    ) -> VerifiedAuthorityAnchors {
        let VerifiedBootstrapEpoch {
            local_provisioning_anchor: _local_provisioning_anchor,
            local_provisioning_anchor_descriptor: _local_provisioning_anchor_descriptor,
            accepted,
            pre_marker_bundle_frame: _pre_marker_bundle_frame,
            pre_marker_bundle_frame_sha256: _pre_marker_bundle_frame_sha256,
            pre_marker_bundle,
            verified_fence: _verified_fence,
            campaign_declared: _campaign_declared,
            declared_lifecycle: _declared_lifecycle,
            final_epoch_manifest_sha256: _final_epoch_manifest_sha256,
            manifest_members,
            manifest_member_digests: _manifest_member_digests,
            roster_carriers,
            roster_carrier_digests: _roster_carrier_digests,
            status_carriers,
            status_carrier_digests: _status_carrier_digests,
            ead_frames: _ead_frames,
            ead_frame_digests: _ead_frame_digests,
            volume_heads,
            volume_head_digests,
            durable_decision: _durable_decision,
            campaign_admitted: _campaign_admitted,
            campaign_lifecycle,
            runtime_observations: _runtime_observations,
            hello,
            branch: _branch,
        } = epoch;

        let ManifestAuthorityScope {
            scenario_id,
            universe,
        } = manifest_members
            .into_iter()
            .find_map(|member| member.verified_projection.0)
            .expect("a verified manifest vector has one authority scenario scope");
        let host_witness_enrollment_bytes = roster_carriers
            .values
            .into_iter()
            .find_map(|carrier| match carrier.verified_projection {
                RosterCarrierAuthorityProjection::HostWitnessEnrollment => Some(carrier.bytes),
                RosterCarrierAuthorityProjection::Other => None,
            })
            .expect("a verified roster vector has one host-witness enrollment");
        let trusted_keys = status_carriers
            .values
            .into_iter()
            .filter_map(|carrier| carrier.verified_projection.active_trusted_key)
            .collect();
        let current_volume_head = volume_heads
            .values
            .into_iter()
            .next_back()
            .expect("a verified volume-head vector is nonempty");
        let current_volume_head_digest = volume_head_digests
            .values
            .into_iter()
            .next_back()
            .expect("a verified volume-head digest vector is nonempty");
        let VolumeHeadAuthorityProjection {
            pvc_uid,
            volume_handle,
            volume_generation,
        } = current_volume_head.verified_projection;

        VerifiedAuthorityAnchors {
            pre_lock_session_hello_bytes: hello.bytes,
            active_campaign_bytes: verified_local_marker.exact_fixed_bytes,
            host_witness_enrollment_bytes,
            campaign_id: accepted.campaign_id,
            scenario_id,
            universe,
            active_marker_digest: pre_marker_bundle.active_marker_digest.into_hex(),
            admission_head_digest: campaign_lifecycle
                .verified_projection
                .admission_head_digest
                .into_hex(),
            pvc_uid,
            volume_handle,
            volume_generation,
            volume_enrollment_head_digest: current_volume_head_digest.into_hex(),
            signed_volume_head_envelope_bytes: current_volume_head.bytes,
            connection_challenge: accepted.connection_challenge,
            trusted_keys,
        }
    }

    impl VerifiedAuthorityAnchors {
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

        pub(super) fn signed_volume_head_envelope_bytes(&self) -> &[u8] {
            &self.signed_volume_head_envelope_bytes
        }

        pub(super) fn connection_challenge(&self) -> [u8; 32] {
            self.connection_challenge
        }

        pub(super) fn trusted_keys(&self) -> &[TrustedBootstrapKey] {
            &self.trusted_keys
        }
    }
}

use projected_authority_anchors::VerifiedAuthorityAnchors;
#[cfg(test)]
use projected_authority_anchors::project_verified_authority_anchors;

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

impl DirectoryCapability {
    fn open_child(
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

    fn assert_live(&self, owner: RequiredStoreOwner) -> Result<(), WireError> {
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

struct FixedDirectoryCapabilities {
    command_bundle_parent: DirectoryCapability,
    command_bundles: DirectoryCapability,
    ingress_bodies: DirectoryCapability,
    quarantine: DirectoryCapability,
    owner: RequiredStoreOwner,
}

impl FixedDirectoryCapabilities {
    fn open(root: &VerifiedStoreDirectory, owner: RequiredStoreOwner) -> Result<Self, WireError> {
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

    fn assert_live(&self) -> Result<(), WireError> {
        self.command_bundle_parent.assert_live(self.owner)?;
        self.command_bundles.assert_live(self.owner)?;
        self.ingress_bodies.assert_live(self.owner)?;
        self.quarantine.assert_live(self.owner)
    }
}

struct ReceiverLockGuard {
    descriptor: File,
    root_directory: File,
    device: u64,
    inode: u64,
    owner: RequiredStoreOwner,
}

impl ReceiverLockGuard {
    fn acquire(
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
        })
    }

    fn assert_identity(&self) -> Result<std::fs::Metadata, WireError> {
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
        if metadata.dev() != self.device
            || metadata.ino() != self.inode
            || enrolled.st_dev as u64 != self.device
            || enrolled.st_ino as u64 != self.inode
            || metadata.nlink() != 1
            || metadata.mode() & 0o170000 != 0o100000
            || metadata.mode() & 0o7777 != 0o640
            || metadata.uid() != self.owner.uid
            || metadata.gid() != self.owner.gid
            || enrolled.st_nlink as u64 != metadata.nlink()
            || enrolled.st_mode as u32 != metadata.mode()
            || enrolled.st_uid != metadata.uid()
            || enrolled.st_gid != metadata.gid()
        {
            return Err(failure("receiver.lock capability drift"));
        }
        Ok(metadata)
    }

    fn assert_identity_and_locks_held(&self) -> Result<(), WireError> {
        // Identity checks detect replacement, unlinking (including nlink == 0), and relinking;
        // lock-state observations cannot detect those identity changes. Platform-specific lock
        // observations independently verify that the required locks remain held, so neither check
        // replaces the other.
        let _metadata = self.assert_identity()?;

        #[cfg(target_os = "linux")]
        {
            // Linux acquire adds a process-and-inode POSIX lock after the per-description flock.
            // Any close for this inode can drop only the POSIX half, so both /proc entries must
            // remain present to rule out a half-armed guard.
            let fcntl_observation = observe_fcntl_lock(&_metadata)?;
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

            let flock_observation = observe_flock_lock(&_metadata)?;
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

    fn identity(&self) -> (u64, u64) {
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

fn whole_file_fcntl_lock(lock_type: libc::c_short) -> libc::flock {
    let mut lock = unsafe { std::mem::zeroed::<libc::flock>() };
    lock.l_type = lock_type;
    lock.l_whence = libc::SEEK_SET as libc::c_short;
    lock.l_start = 0;
    lock.l_len = 0;
    lock
}

#[cfg(test)]
struct TestStoreRoot {
    path: std::path::PathBuf,
    owner: RequiredStoreOwner,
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

impl InheritedFdProcessHardeningProof {
    fn observe(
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
        let observation = observe_fcntl_lock(&lock_metadata)?;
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

fn assert_descriptor_cloexec(descriptor: &File, label: &str) -> Result<(), WireError> {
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
fn observe_proc_lock(
    metadata: &std::fs::Metadata,
    expected_kind: &str,
    label: &str,
) -> Result<LockObservation, WireError> {
    observe_proc_lock_from_read(
        metadata,
        std::fs::read_to_string("/proc/locks"),
        expected_kind,
        label,
    )
}

#[cfg(target_os = "linux")]
fn observe_proc_lock_from_read(
    metadata: &std::fs::Metadata,
    locks: Result<String, std::io::Error>,
    expected_kind: &str,
    label: &str,
) -> Result<LockObservation, WireError> {
    let locks = locks.map_err(|source| {
        failure(format!(
            "receiver.lock lock observation unavailable: /proc/locks read failed: {source}"
        ))
    })?;
    observe_proc_lock_in(metadata, &locks, expected_kind, label)
}

#[cfg(target_os = "linux")]
fn observe_proc_lock_in(
    metadata: &std::fs::Metadata,
    locks: &str,
    expected_kind: &str,
    label: &str,
) -> Result<LockObservation, WireError> {
    if !locks.lines().any(|line| !line.trim().is_empty()) {
        return Err(failure(
            "receiver.lock lock observation unavailable: /proc/locks is empty",
        ));
    }

    let expected_device = metadata.dev() as libc::dev_t;
    let expected_major = u64::from(libc::major(expected_device));
    let expected_minor = u64::from(libc::minor(expected_device));
    let expected_inode = metadata.ino();
    let mut observation = None;

    for (line_index, line) in locks.lines().enumerate() {
        if line.trim().is_empty() {
            continue;
        }
        let fields = line.split_ascii_whitespace().collect::<Vec<_>>();
        let blocked = fields.get(1) == Some(&"->");
        let kind_index = usize::from(blocked) + 1;
        let malformed = || {
            failure(format!(
                "receiver.lock lock observation unavailable: /proc/locks line {} is malformed",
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
            _ => unreachable!("validated /proc/locks lock mode"),
        };
        observation.get_or_insert(LockObservation {
            lock_type,
            owner_pid,
        });
    }

    Ok(observation.unwrap_or(LockObservation {
        lock_type: libc::F_UNLCK as libc::c_short,
        owner_pid: 0,
    }))
}

#[cfg(target_os = "linux")]
fn observe_fcntl_lock(metadata: &std::fs::Metadata) -> Result<LockObservation, WireError> {
    observe_proc_lock(metadata, "POSIX", "fcntl")
}

#[cfg(target_os = "linux")]
fn observe_flock_lock(metadata: &std::fs::Metadata) -> Result<LockObservation, WireError> {
    observe_proc_lock(metadata, "FLOCK", "flock")
}

#[cfg(target_os = "macos")]
fn observe_darwin_flock_lock(descriptor: &File) -> Result<LockObservation, WireError> {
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
fn observe_fcntl_lock(_metadata: &std::fs::Metadata) -> Result<LockObservation, WireError> {
    Err(failure("fcntl lock observation requires Linux /proc/locks"))
}

fn verify_hardening_capability_evidence(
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

trait TrustedMonotonicClock {
    fn boot_id(&self) -> Result<String, WireError>;
    fn now_boottime(&self) -> Result<u64, WireError>;
}

struct LinuxBoottimeClock;

impl TrustedMonotonicClock for LinuxBoottimeClock {
    fn boot_id(&self) -> Result<String, WireError> {
        #[cfg(target_os = "linux")]
        {
            let value = std::fs::read_to_string("/proc/sys/kernel/random/boot_id")
                .map_err(|source| failure(format!("boot ID read failed: {source}")))?;
            let value = value.trim_end_matches(['\r', '\n']);
            if value.is_empty() || value.len() > 256 {
                return Err(failure("boot ID is outside its fixed bound"));
            }
            Ok(value.to_owned())
        }
        #[cfg(not(target_os = "linux"))]
        {
            Err(failure("production CLOCK_BOOTTIME is Linux-only"))
        }
    }

    fn now_boottime(&self) -> Result<u64, WireError> {
        #[cfg(target_os = "linux")]
        {
            let mut value = libc::timespec {
                tv_sec: 0,
                tv_nsec: 0,
            };
            let result = unsafe { libc::clock_gettime(libc::CLOCK_BOOTTIME, &mut value) };
            if result != 0 || value.tv_sec < 0 || value.tv_nsec < 0 {
                return Err(failure(format!(
                    "CLOCK_BOOTTIME read failed: {}",
                    std::io::Error::last_os_error()
                )));
            }
            u64::try_from(value.tv_sec).map_err(|_| failure("CLOCK_BOOTTIME seconds exceed u64"))
        }
        #[cfg(not(target_os = "linux"))]
        {
            Err(failure("production CLOCK_BOOTTIME is Linux-only"))
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
struct ValidityWindow {
    boot_id: String,
    not_before: u64,
    expires_at: u64,
}

impl ValidityWindow {
    fn from_payload(payload: &Value) -> Result<Self, WireError> {
        let boot_id = text(payload, "bootId")?.to_owned();
        let not_before = canonical_decimal(text(payload, "notBefore")?, "notBefore")?;
        let expires_at = canonical_decimal(text(payload, "expiresAt")?, "expiresAt")?;
        if not_before >= expires_at {
            return Err(failure("lifecycle validity is not strictly increasing"));
        }
        Ok(Self {
            boot_id,
            not_before,
            expires_at,
        })
    }

    fn assert_live(&self, clock: &dyn TrustedMonotonicClock) -> Result<(), WireError> {
        let boot_id = clock.boot_id()?;
        let now = clock.now_boottime()?;
        if boot_id != self.boot_id || now < self.not_before || now >= self.expires_at {
            return Err(failure("authority freshness is not currently valid"));
        }
        Ok(())
    }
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

impl JournalReplay {
    fn latest_receipt(&self) -> Option<&StoreAppendReceipt> {
        self.frames.last().map(|frame| &frame.receipt)
    }
}

struct StoreJournals {
    authority: NativeStoreJournal,
    episodes: NativeStoreJournal,
    commands: NativeStoreJournal,
    audit: NativeStoreJournal,
    replay: BTreeMap<&'static str, JournalReplay>,
}

impl StoreJournals {
    fn open(directory: &VerifiedStoreDirectory) -> Result<Self, WireError> {
        let (authority, authority_replay) = open_journal(directory, AUTHORITY_JOURNAL_ID)?;
        let (episodes, episode_replay) = open_journal(directory, EPISODE_JOURNAL_ID)?;
        let (commands, command_replay) = open_journal(directory, COMMAND_JOURNAL_ID)?;
        let (audit, audit_replay) = open_journal(directory, AUDIT_JOURNAL_ID)?;
        let replay = BTreeMap::from([
            (AUTHORITY_JOURNAL_ID, authority_replay),
            (EPISODE_JOURNAL_ID, episode_replay),
            (COMMAND_JOURNAL_ID, command_replay),
            (AUDIT_JOURNAL_ID, audit_replay),
        ]);
        Ok(Self {
            authority,
            episodes,
            commands,
            audit,
            replay,
        })
    }

    fn replay(&self, journal_id: &str) -> Result<&JournalReplay, WireError> {
        self.replay
            .get(journal_id)
            .ok_or_else(|| failure("journal is outside the fixed Store roster"))
    }

    fn journal_mut(&mut self, journal_id: &str) -> Result<&mut NativeStoreJournal, WireError> {
        match journal_id {
            AUTHORITY_JOURNAL_ID => Ok(&mut self.authority),
            EPISODE_JOURNAL_ID => Ok(&mut self.episodes),
            COMMAND_JOURNAL_ID => Ok(&mut self.commands),
            AUDIT_JOURNAL_ID => Ok(&mut self.audit),
            _ => Err(failure("journal is outside the fixed Store roster")),
        }
    }

    fn assert_live(&self) -> Result<(), WireError> {
        for (journal_id, journal) in [
            (AUTHORITY_JOURNAL_ID, &self.authority),
            (EPISODE_JOURNAL_ID, &self.episodes),
            (COMMAND_JOURNAL_ID, &self.commands),
            (AUDIT_JOURNAL_ID, &self.audit),
        ] {
            journal.assert_live_at_head(self.replay(journal_id)?.latest_receipt())?;
        }
        Ok(())
    }

    fn append(
        &mut self,
        journal_id: &'static str,
        payload: &[u8],
        schema: V3Schema,
    ) -> Result<StoreAppendReceipt, WireError> {
        let expected_prior = self.replay(journal_id)?.latest_receipt().cloned();
        self.append_expected(journal_id, payload, schema, expected_prior.as_ref())
    }

    fn append_expected(
        &mut self,
        journal_id: &'static str,
        payload: &[u8],
        schema: V3Schema,
        expected_prior: Option<&StoreAppendReceipt>,
    ) -> Result<StoreAppendReceipt, WireError> {
        let value = parse_v3_artifact_for_parity(payload, schema)?;
        let current_prior = self.replay(journal_id)?.latest_receipt().cloned();
        if current_prior.as_ref() != expected_prior {
            return Err(failure(
                "expected append predecessor is not the current replay head",
            ));
        }
        self.assert_live()?;
        let receipt = self.journal_mut(journal_id)?.append_and_sync(payload)?;
        self.replay
            .get_mut(journal_id)
            .expect("fixed replay map is complete")
            .frames
            .push(ObservedFrame {
                payload: payload.to_vec(),
                value,
                schema,
                receipt: receipt.clone(),
            });
        Ok(receipt)
    }

    fn append_from_expectation(
        &mut self,
        expectation: &Value,
    ) -> Result<StoreAppendReceipt, WireError> {
        let journal_id = fixed_journal_id(text(expectation, "journalId")?)?;
        if journal_id == AUTHORITY_JOURNAL_ID {
            return Err(failure("recovery effects cannot append authority records"));
        }
        let schema = V3Schema::from_version(text(expectation, "payloadSchemaVersion")?)
            .ok_or_else(|| failure("repair append schema is outside the v3 roster"))?;
        let payload = decode(
            field(expectation, "payloadBytes")?,
            "bytesBase64",
            16 * 1024 * 1024,
        )?;
        let replay = self.replay(journal_id)?;
        let destination_prior = replay.latest_receipt().cloned();
        let expected_prior_value = expectation
            .get("priorReceipt")
            .or_else(|| expectation.get("appendPriorReceipt"))
            .ok_or_else(|| failure("append expectation lacks its stage predecessor slot"))?;
        let genesis = expectation
            .get("genesisJournal")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        let stage_prior = if expected_prior_value.is_null() {
            if !genesis {
                return Err(failure("null stage predecessor is not declared genesis"));
            }
            None
        } else {
            Some(
                replay
                    .frames
                    .iter()
                    .find(|frame| expected_prior_value == &frame.receipt.to_embedded_value())
                    .map(|frame| frame.receipt.clone())
                    .ok_or_else(|| failure("stage predecessor is absent from exact replay"))?,
            )
        };
        if stage_prior.as_ref() != destination_prior.as_ref() {
            if journal_id != AUDIT_JOURNAL_ID {
                return Err(failure(
                    "append expectation predecessor is not the current destination head",
                ));
            }
            let stage_sequence = stage_prior
                .as_ref()
                .map(|receipt| receipt.sequence().parse::<u64>())
                .transpose()
                .map_err(|_| failure("audit append stage sequence is invalid"))?
                .unwrap_or(0);
            let suffix = replay
                .frames
                .iter()
                .filter(|frame| {
                    frame.receipt.sequence().parse::<u64>().unwrap_or(u64::MAX) > stage_sequence
                })
                .collect::<Vec<_>>();
            if suffix.len() != 2
                || suffix[0].schema != V3Schema::RecoveryPlan
                || suffix[1].schema != V3Schema::RepairIntent
                || field(&suffix[1].value, "recoveryPlanReceipt")?
                    != &suffix[0].receipt.to_embedded_value()
                || field(&suffix[0].value, "planId")? != field(&suffix[1].value, "planId")?
            {
                return Err(failure(
                    "audit effect append lacks its exact external plan/intent prefix",
                ));
            }
            if schema == V3Schema::HistoricalRecoveryReconciled {
                let historical =
                    parse_v3_artifact_for_parity(&payload, V3Schema::HistoricalRecoveryReconciled)?;
                if field(&suffix[0].value, "planId")? != field(&historical, "planId")?
                    || field(&suffix[1].value, "repairId")? != field(&historical, "repairId")?
                {
                    return Err(failure(
                        "historical reconciliation append plan/repair prefix drift",
                    ));
                }
            }
        }
        let prior_head = field(expectation, "priorHead")?;
        verify_journal_head_binding(prior_head, journal_id, stage_prior.as_ref())?;
        self.append_expected(journal_id, &payload, schema, destination_prior.as_ref())
    }
}

fn open_journal(
    directory: &VerifiedStoreDirectory,
    journal_id: &'static str,
) -> Result<(NativeStoreJournal, JournalReplay), WireError> {
    let (mut journal, _) = directory.open_journal(journal_id)?;
    let snapshot = journal.descriptor_replay_snapshot()?;
    let replay = journal_replay(journal_id, snapshot)?;
    Ok((journal, replay))
}

fn journal_replay(
    journal_id: &'static str,
    snapshot: DescriptorReplaySnapshot,
) -> Result<JournalReplay, WireError> {
    if snapshot.journal_id() != journal_id {
        return Err(failure("same-descriptor replay journal identity drift"));
    }
    let mut frames = Vec::with_capacity(snapshot.frames().len());
    for entry in snapshot.frames() {
        let raw: Value = serde_json::from_slice(entry.payload())
            .map_err(|source| failure(format!("journal payload is not JSON: {source}")))?;
        let schema = V3Schema::from_version(text(&raw, "schemaVersion")?)
            .ok_or_else(|| failure("journal payload schema is outside the approved v3 roster"))?;
        let value = parse_v3_artifact_for_parity(entry.payload(), schema)?;
        if entry.receipt().journal_id() != journal_id
            || digest(entry.payload()) != entry.receipt().payload_sha256()
        {
            return Err(failure("same-descriptor replay payload/receipt drift"));
        }
        frames.push(ObservedFrame {
            payload: entry.payload().to_vec(),
            value,
            schema,
            receipt: entry.receipt().clone(),
        });
    }
    let terminal = snapshot.terminal_head();
    let (sequence, end_offset, head_digest) =
        frames.last().map_or(("0", "0", ZERO_SHA256), |frame| {
            (
                frame.receipt.sequence(),
                frame.receipt.end_offset(),
                frame.receipt.head_digest(),
            )
        });
    if text(terminal, "schemaVersion")? != "chaos.aimock-journal-head-binding/v1"
        || text(terminal, "tag")? != "JournalHeadBinding"
        || text(terminal, "journalId")? != journal_id
        || text(terminal, "sequence")? != sequence
        || text(terminal, "endOffset")? != end_offset
        || text(terminal, "headDigest")? != head_digest
    {
        return Err(failure("same-descriptor replay terminal head drift"));
    }
    Ok(JournalReplay { frames })
}

fn fixed_journal_id(value: &str) -> Result<&'static str, WireError> {
    match value {
        AUTHORITY_JOURNAL_ID => Ok(AUTHORITY_JOURNAL_ID),
        EPISODE_JOURNAL_ID => Ok(EPISODE_JOURNAL_ID),
        COMMAND_JOURNAL_ID => Ok(COMMAND_JOURNAL_ID),
        AUDIT_JOURNAL_ID => Ok(AUDIT_JOURNAL_ID),
        _ => Err(failure("journal is outside the fixed Store roster")),
    }
}

fn operation_append_expectation(operation: &Value) -> Option<&Value> {
    [
        "resolvedAppendExpectation",
        "appendExpectation",
        "reconstructedReferenceAppend",
        "reconciliationAppend",
    ]
    .iter()
    .find_map(|name| operation.get(*name).filter(|value| !value.is_null()))
    .or_else(|| {
        operation.get("targetIdentity").and_then(|target| {
            [
                "resolvedAppendExpectation",
                "appendExpectation",
                "reconstructedReferenceAppend",
                "reconciliationAppend",
            ]
            .iter()
            .find_map(|name| target.get(*name).filter(|value| !value.is_null()))
        })
    })
}

fn verify_recovery_append_route(
    kind: &str,
    expectation: &Value,
    operation: &Value,
) -> Result<(), WireError> {
    let (journal, allowed_schemas): (&str, &[V3Schema]) = match kind {
        "CompletePreparedT1" => (EPISODE_JOURNAL_ID, &[V3Schema::CommandApplied]),
        "AbandonPreparedCommand" => (AUDIT_JOURNAL_ID, &[V3Schema::CommandPreparationAbandoned]),
        "RepairCommandCommittedT2" => (COMMAND_JOURNAL_ID, &[V3Schema::CommandCommitted]),
        "RepairAttestationStoredT3" => (COMMAND_JOURNAL_ID, &[V3Schema::AttestationStored]),
        "TerminalizePreDeliveryEpisode" | "TerminalizeAuthorizedAbortCrash" => {
            (EPISODE_JOURNAL_ID, &[V3Schema::Abandoned])
        }
        "TerminalizeDeliveryAmbiguous" => (EPISODE_JOURNAL_ID, &[V3Schema::DeliveryAmbiguous]),
        "CloseHandlerAttempt" => (
            AUDIT_JOURNAL_ID,
            &[V3Schema::HandlerClosed, V3Schema::ClientDeathAttested],
        ),
        "AppendEpisodeBoundary" => (EPISODE_JOURNAL_ID, &[V3Schema::EpisodeBoundary]),
        "ReconcileIngressAuditReference" => (AUDIT_JOURNAL_ID, &[V3Schema::IngressAuditReference]),
        "ReconcileRejectedNonceBurn" => (AUDIT_JOURNAL_ID, &[V3Schema::CommandRejected]),
        "ReconcileAbandonedNonceReservation" => {
            (AUDIT_JOURNAL_ID, &[V3Schema::CommandPreparationAbandoned])
        }
        "ReconcileIncompleteRecoveryArtifact" => {
            (AUDIT_JOURNAL_ID, &[V3Schema::HistoricalRecoveryReconciled])
        }
        _ => {
            return Err(failure(
                "journal repair kind is outside the exact append roster",
            ));
        }
    };
    let schema = V3Schema::from_version(text(expectation, "payloadSchemaVersion")?)
        .ok_or_else(|| failure("repair append schema is outside the v3 roster"))?;
    if text(expectation, "journalId")? != journal || !allowed_schemas.contains(&schema) {
        return Err(failure("repair append journal/schema route drift"));
    }
    let target = field(operation, "targetIdentity")?;
    let expected_plan_value = match kind {
        "RepairCommandCommittedT2" | "RepairAttestationStoredT3" => {
            let historical = field(operation, "appendExpectation")?;
            let resolved = field(operation, "resolvedAppendExpectation")?;
            if historical.is_null() == resolved.is_null() {
                return Err(failure("T2/T3 operation append mode xor drift"));
            }
            if historical.is_null() {
                None
            } else {
                let name = "historicalAppendExpectation";
                Some(field(target, name)?)
            }
        }
        "ReconcileIngressAuditReference" => Some(field(target, "reconstructedReferenceAppend")?),
        "ReconcileIncompleteRecoveryArtifact" => Some(field(target, "reconciliationAppend")?),
        _ => Some(field(target, "appendExpectation")?),
    };
    if let Some(expected) = expected_plan_value
        && expected != expectation
    {
        return Err(failure(
            "repair operation append expectation differs from the indexed target",
        ));
    }
    Ok(())
}

fn verify_resolved_dependency(
    planned: &Value,
    resolved: &Value,
    actual_receipt: &StoreAppendReceipt,
) -> Result<(), WireError> {
    for name in [
        "producerRepairId",
        "producerKind",
        "producerDispositionTag",
        "consumerJournalId",
    ] {
        if field(planned, name)? != field(resolved, name)? {
            return Err(failure("resolved dependency differs from its planned edge"));
        }
    }
    if field(resolved, "actualProducerReceipt")? != &actual_receipt.to_embedded_value() {
        return Err(failure(
            "resolved dependency does not bind the producer effect receipt",
        ));
    }
    Ok(())
}

fn verify_dependent_transaction_materialization(
    kind: &str,
    operation: &Value,
    expectation: &Value,
    journals: &StoreJournals,
) -> Result<(), WireError> {
    if !matches!(
        kind,
        "RepairCommandCommittedT2" | "RepairAttestationStoredT3"
    ) {
        return Ok(());
    }
    let resolved = field(operation, "resolvedDependency")?;
    let target = field(operation, "targetIdentity")?;
    if resolved.is_null() {
        let (operation_identity, target_identity) = match kind {
            "RepairCommandCommittedT2" => (
                field(operation, "appliedT1Identity")?,
                field(target, "historicalAppliedT1")?,
            ),
            "RepairAttestationStoredT3" => (
                field(operation, "committedT2Identity")?,
                field(target, "historicalCommittedT2")?,
            ),
            _ => return Err(failure("historical transaction mode used by another kind")),
        };
        if operation_identity != target_identity || target_identity.is_null() {
            return Err(failure("historical T2/T3 operation identity drift"));
        }
        return Ok(());
    }
    let producer_receipt = field(resolved, "actualProducerReceipt")?;
    let payload = decode(
        field(expectation, "payloadBytes")?,
        "bytesBase64",
        16 * 1024 * 1024,
    )?;
    match kind {
        "RepairCommandCommittedT2" => {
            let value = parse_v3_artifact_for_parity(&payload, V3Schema::CommandCommitted)?;
            let identity = field(operation, "appliedT1Identity")?;
            if field(identity, "preparedIdentity")? != field(target, "preparedIdentity")?
                || field(identity, "actualT1Receipt")? != producer_receipt
                || field(&value, "committedT1Receipt")? != producer_receipt
            {
                return Err(failure(
                    "dependent T2 materialization receipt/identity drift",
                ));
            }
            let prepared = field(target, "preparedIdentity")?;
            for (payload_field, prepared_field) in [
                ("preparationId", "preparationId"),
                ("commandBundleSha256", "commandBundleSha256"),
                ("armCommandBundleSha256", "armCommandBundleSha256"),
                ("armT0PublicationReceipt", "armT0PublicationReceipt"),
                ("nonce", "nonce"),
                ("acceptedOrdinal", "prospectiveAcceptedOrdinal"),
                ("episode", "episode"),
                ("operation", "operation"),
                ("preparationReceipt", "p0Receipt"),
            ] {
                if field(&value, payload_field)? != field(prepared, prepared_field)? {
                    return Err(failure("dependent T2 fixed historical projection drift"));
                }
            }
            let response = field(prepared, "responseScriptIdentity")?;
            for name in [
                "responseScriptSha256",
                "responseScriptByteLength",
                "responseContentType",
                "responseStatus",
            ] {
                if field(&value, name)? != field(response, name)? {
                    return Err(failure("dependent T2 response projection drift"));
                }
            }
        }
        "RepairAttestationStoredT3" => {
            let value = parse_v3_artifact_for_parity(&payload, V3Schema::AttestationStored)?;
            let identity = field(operation, "committedT2Identity")?;
            let actual_t2 = field(identity, "actualT2Receipt")?;
            if actual_t2 != producer_receipt
                || field(&value, "commandCommittedT2Receipt")? != producer_receipt
                || field(identity, "materializedT2PayloadBytes")?["sha256"]
                    != producer_receipt["payloadSha256"]
            {
                return Err(failure(
                    "dependent T3 materialization receipt/identity drift",
                ));
            }
            let producer = journals
                .replay(COMMAND_JOURNAL_ID)?
                .frames
                .iter()
                .find(|frame| producer_receipt == &frame.receipt.to_embedded_value())
                .ok_or_else(|| failure("dependent T3 producer payload is absent from replay"))?;
            if producer.schema != V3Schema::CommandCommitted
                || producer.payload
                    != decode(
                        field(identity, "materializedT2PayloadBytes")?,
                        "bytesBase64",
                        16 * 1024 * 1024,
                    )?
            {
                return Err(failure("dependent T3 transitive projection drift"));
            }
            let t2 = &producer.value;
            for name in [
                "preparationId",
                "preparationReceipt",
                "committedT1Receipt",
                "commandBundleSha256",
                "armCommandBundleSha256",
                "armT0PublicationReceipt",
                "responseScriptSha256",
                "responseScriptByteLength",
                "responseContentType",
                "responseStatus",
                "commandRecordSha256",
                "receiverAttestationBase64",
                "receiverAttestationSha256",
                "receiverEnrollmentDigest",
                "processActivationDigest",
                "signingFreshnessLeaseDigest",
                "signingAdmissionHeadDigest",
                "nonce",
                "acceptedOrdinal",
                "episode",
                "operation",
                "resultBytesBase64",
                "resultSha256",
                "resultStatus",
            ] {
                if field(&value, name)? != field(t2, name)? {
                    return Err(failure("dependent T3 fixed historical projection drift"));
                }
            }
        }
        _ => {
            return Err(failure(
                "resolved dependency used by a non-dependent repair",
            ));
        }
    }
    Ok(())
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
    Revocation,
    SafePrefixRecoveryCompleted,
    AuthorityReadiness,
}

impl AuthorityRecordKind {
    fn parse(value: &str) -> Result<Self, WireError> {
        match value {
            "NoPriorEnrollment" => Ok(Self::NoPriorEnrollment),
            "ReceiverSuperseded" => Ok(Self::ReceiverSuperseded),
            "ReceiverEnrollment" => Ok(Self::ReceiverEnrollment),
            "StoreReplayHeadReceipt" => Ok(Self::StoreReplayHeadReceipt),
            "VolumeEnrollmentHeadAcknowledged" => Ok(Self::VolumeEnrollmentHeadAcknowledged),
            "ProcessActivation" => Ok(Self::ProcessActivation),
            "FreshnessHead" => Ok(Self::FreshnessHead),
            "Revocation" => Ok(Self::Revocation),
            "SafePrefixRecoveryCompleted" => Ok(Self::SafePrefixRecoveryCompleted),
            "AuthorityReadiness" => Ok(Self::AuthorityReadiness),
            _ => Err(failure("unknown authority record kind")),
        }
    }

    fn wire_name(self) -> &'static str {
        match self {
            Self::NoPriorEnrollment => "NoPriorEnrollment",
            Self::ReceiverSuperseded => "ReceiverSuperseded",
            Self::ReceiverEnrollment => "ReceiverEnrollment",
            Self::StoreReplayHeadReceipt => "StoreReplayHeadReceipt",
            Self::VolumeEnrollmentHeadAcknowledged => "VolumeEnrollmentHeadAcknowledged",
            Self::ProcessActivation => "ProcessActivation",
            Self::FreshnessHead => "FreshnessHead",
            Self::Revocation => "Revocation",
            Self::SafePrefixRecoveryCompleted => "SafePrefixRecoveryCompleted",
            Self::AuthorityReadiness => "AuthorityReadiness",
        }
    }

    fn schema(self) -> V3Schema {
        match self {
            Self::NoPriorEnrollment => V3Schema::NoPriorEnrollment,
            Self::ReceiverSuperseded => V3Schema::ReceiverSupersession,
            Self::ReceiverEnrollment => V3Schema::ReceiverEnrollment,
            Self::StoreReplayHeadReceipt => V3Schema::StoreReplayHeadReceipt,
            Self::VolumeEnrollmentHeadAcknowledged => V3Schema::VolumeEnrollmentHead,
            Self::ProcessActivation => V3Schema::ProcessActivation,
            Self::FreshnessHead => V3Schema::FreshnessHead,
            Self::Revocation => V3Schema::Revocation,
            Self::SafePrefixRecoveryCompleted => V3Schema::SafePrefixRecoveryCompleted,
            Self::AuthorityReadiness => V3Schema::AuthorityReadiness,
        }
    }

    fn tag(self) -> &'static str {
        match self {
            Self::ReceiverSuperseded => "ReceiverSupersession",
            Self::VolumeEnrollmentHeadAcknowledged => "VolumeEnrollmentHead",
            other => other.wire_name(),
        }
    }

    fn encoding(self) -> &'static str {
        match self {
            Self::NoPriorEnrollment | Self::ReceiverSuperseded | Self::Revocation => {
                "DualSignerEnvelope"
            }
            Self::SafePrefixRecoveryCompleted => "CanonicalPayload",
            _ => "SingleSignerEnvelope",
        }
    }

    fn signer(self) -> Option<(&'static str, &'static str)> {
        match self {
            Self::ReceiverEnrollment => {
                Some(("host-witness", "cortexkit-chaos-receiver-enrollment/v1"))
            }
            Self::StoreReplayHeadReceipt => Some((
                "authority-sidecar",
                "cortexkit-chaos-aimock-store-replay-head-receipt/v1",
            )),
            Self::VolumeEnrollmentHeadAcknowledged => {
                Some(("runner", "cortexkit-chaos-volume-enrollment-head/v1"))
            }
            Self::ProcessActivation => {
                Some(("host-witness", "cortexkit-chaos-process-activation/v1"))
            }
            Self::FreshnessHead => Some(("host-witness", "cortexkit-chaos-freshness-head/v1")),
            Self::AuthorityReadiness => Some((
                "authority-sidecar",
                "cortexkit-chaos-aimock-authority-readiness/v1",
            )),
            _ => None,
        }
    }

    fn dual_domain(self) -> Option<&'static str> {
        match self {
            Self::NoPriorEnrollment => Some("cortexkit-chaos-no-prior-enrollment/v1"),
            Self::ReceiverSuperseded => Some("cortexkit-chaos-aimock-receiver-supersession/v1"),
            Self::Revocation => Some("cortexkit-chaos-aimock-revocation/v1"),
            _ => None,
        }
    }
}

struct ParsedAuthorityRecord {
    kind: AuthorityRecordKind,
    encoded_payload: Vec<u8>,
    inner: Value,
}

fn supplied_keys(
    roots: &VerifiedAuthorityAnchors,
    receiver: Option<&TrustedBootstrapKey>,
) -> SuppliedPublicKeyVector {
    let mut keys = roots.trusted_keys().to_vec();
    if let Some(receiver) = receiver {
        keys.push(receiver.clone());
    }
    keys.sort_by(|left, right| (&left.role, &left.key_id).cmp(&(&right.role, &right.key_id)));
    SuppliedPublicKeyVector {
        schema_version: "chaos.offline.aimock-supplied-public-keys/v1".to_owned(),
        tag: "SuppliedPublicKeyVector".to_owned(),
        items: keys
            .into_iter()
            .map(|key| SuppliedPublicKey {
                schema_version: "chaos.offline.aimock-supplied-public-key/v1".to_owned(),
                tag: "SuppliedPublicKey".to_owned(),
                role: key.role,
                key_id: key.key_id,
                spki_sha256: key.spki_sha256,
                public_key_base64: BASE64.encode(key.raw_public_key),
            })
            .collect(),
    }
}

fn parse_authority_record(
    bytes: &[u8],
    roots: &VerifiedAuthorityAnchors,
    receiver: Option<&TrustedBootstrapKey>,
) -> Result<ParsedAuthorityRecord, WireError> {
    let record = parse_v3_artifact_for_parity(bytes, V3Schema::AuthorityRecord)?;
    let kind = AuthorityRecordKind::parse(text(&record, "recordKind")?)?;
    let encoded = decode(&record, "payloadBytesBase64", MAX_LIFECYCLE_BYTES)?;
    let inner_bytes = if kind.encoding() == "CanonicalPayload" {
        encoded.clone()
    } else {
        let envelope = parse_v3_artifact_for_parity(
            &encoded,
            if kind.encoding() == "SingleSignerEnvelope" {
                V3Schema::SingleSignerEnvelope
            } else {
                V3Schema::DualSignerEnvelope
            },
        )?;
        decode(&envelope, "payloadBase64", MAX_LIFECYCLE_BYTES)?
    };
    let inner = parse_v3_artifact_for_parity(&inner_bytes, kind.schema())?;
    let keys = supplied_keys(roots, receiver);
    if let Some((role, domain)) = kind.signer() {
        verify_single_signer_envelope_against_supplied_keys(
            &encoded,
            kind.schema(),
            kind.tag(),
            role,
            domain,
            &keys,
        )?;
    } else if let Some(domain) = kind.dual_domain() {
        verify_dual_signer_envelope_against_supplied_keys(
            &encoded,
            kind.schema(),
            kind.tag(),
            domain,
            &keys,
        )?;
    }
    Ok(ParsedAuthorityRecord {
        kind,
        encoded_payload: encoded,
        inner,
    })
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum LifecyclePhase {
    Empty,
    GenesisProof,
    Superseded,
    Enrolled,
    ReplayAttested,
    VolumeAcknowledged,
    Activated,
    Fresh,
    RecoverySealed,
    Ready,
    Revoked,
}

impl LifecyclePhase {
    fn transition(self, kind: AuthorityRecordKind) -> Result<Self, WireError> {
        match (self, kind) {
            (Self::Empty, AuthorityRecordKind::NoPriorEnrollment) => Ok(Self::GenesisProof),
            (Self::Empty | Self::Revoked, AuthorityRecordKind::ReceiverSuperseded) => {
                Ok(Self::Superseded)
            }
            (Self::GenesisProof | Self::Superseded, AuthorityRecordKind::ReceiverEnrollment) => {
                Ok(Self::Enrolled)
            }
            (Self::Enrolled, AuthorityRecordKind::StoreReplayHeadReceipt) => {
                Ok(Self::ReplayAttested)
            }
            (Self::ReplayAttested, AuthorityRecordKind::VolumeEnrollmentHeadAcknowledged) => {
                Ok(Self::VolumeAcknowledged)
            }
            (Self::VolumeAcknowledged, AuthorityRecordKind::ProcessActivation) => {
                Ok(Self::Activated)
            }
            (Self::Activated | Self::Fresh, AuthorityRecordKind::FreshnessHead) => Ok(Self::Fresh),
            (Self::Fresh, AuthorityRecordKind::SafePrefixRecoveryCompleted) => {
                Ok(Self::RecoverySealed)
            }
            (Self::RecoverySealed, AuthorityRecordKind::AuthorityReadiness) => Ok(Self::Ready),
            (
                Self::Activated | Self::Fresh | Self::RecoverySealed | Self::Ready,
                AuthorityRecordKind::Revocation,
            ) => Ok(Self::Revoked),
            _ => Err(failure("authority lifecycle record order is illegal")),
        }
    }
}

struct ReplayedLifecycle {
    phase: LifecyclePhase,
    current_start: Option<AuthorityRecordKind>,
    current_start_payload: Option<Value>,
    receiver_key: Option<TrustedBootstrapKey>,
    enrollment: Option<(Vec<u8>, StoreAppendReceipt)>,
    store_replay: Option<(Vec<u8>, StoreAppendReceipt)>,
    volume_acknowledgement: Option<(Vec<u8>, StoreAppendReceipt)>,
    activation: Option<(Vec<u8>, StoreAppendReceipt)>,
    freshness: Option<(Vec<u8>, StoreAppendReceipt, ValidityWindow)>,
    recovery_seal: Option<StoreAppendReceipt>,
    readiness: Option<(Vec<u8>, StoreAppendReceipt, ValidityWindow)>,
    revoked: bool,
}

impl ReplayedLifecycle {
    fn empty() -> Self {
        Self {
            phase: LifecyclePhase::Empty,
            current_start: None,
            current_start_payload: None,
            receiver_key: None,
            enrollment: None,
            store_replay: None,
            volume_acknowledgement: None,
            activation: None,
            freshness: None,
            recovery_seal: None,
            readiness: None,
            revoked: false,
        }
    }
}

fn receiver_key_from_enrollment(inner: &Value) -> Result<TrustedBootstrapKey, WireError> {
    let spki = decode(inner, "receiverPublicKeySpkiBase64", 1024)?;
    if spki.len() != SPKI_PREFIX.len() + 32 || !spki.starts_with(SPKI_PREFIX) {
        return Err(failure(
            "receiver enrollment SPKI is not canonical Ed25519 SPKI",
        ));
    }
    if digest(&spki) != text(inner, "receiverSpkiSha256")? {
        return Err(failure("receiver enrollment SPKI digest mismatch"));
    }
    let raw_public_key: [u8; 32] = spki[SPKI_PREFIX.len()..]
        .try_into()
        .map_err(|_| failure("receiver enrollment public key length mismatch"))?;
    Ok(TrustedBootstrapKey {
        role: "authority-sidecar".to_owned(),
        key_id: text(inner, "receiverKeyId")?.to_owned(),
        spki_sha256: text(inner, "receiverSpkiSha256")?.to_owned(),
        raw_public_key,
    })
}

fn replay_authority_lifecycle(
    replay: &JournalReplay,
    roots: &VerifiedAuthorityAnchors,
) -> Result<ReplayedLifecycle, WireError> {
    let mut lifecycle = ReplayedLifecycle::empty();
    let mut previous: Option<&StoreAppendReceipt> = None;
    for frame in &replay.frames {
        if frame.schema != V3Schema::AuthorityRecord {
            return Err(failure(
                "lifecycle inner payload was appended without authority wrapper",
            ));
        }
        let parsed =
            parse_authority_record(&frame.payload, roots, lifecycle.receiver_key.as_ref())?;
        let wrapped_prior = field(&frame.value, "priorAuthorityReceipt")?;
        match previous {
            Some(receipt) if wrapped_prior != &receipt.to_embedded_value() => {
                return Err(failure(
                    "authority wrapper does not name its immediate prior receipt",
                ));
            }
            None if !wrapped_prior.is_null() => {
                return Err(failure(
                    "first authority wrapper has a synthetic prior receipt",
                ));
            }
            None if parsed.kind != AuthorityRecordKind::NoPriorEnrollment => {
                return Err(failure("first authority record is not canonical genesis"));
            }
            _ => {}
        }
        if let Some(inner_prior) = parsed.inner.get("priorAuthorityReceipt") {
            match previous {
                Some(receipt) if inner_prior != &receipt.to_embedded_value() => {
                    return Err(failure("lifecycle inner prior receipt is not immediate"));
                }
                None if !inner_prior.is_null() => {
                    return Err(failure("genesis inner payload carries a synthetic receipt"));
                }
                _ => {}
            }
        }
        lifecycle.phase = lifecycle.phase.transition(parsed.kind)?;
        match parsed.kind {
            AuthorityRecordKind::NoPriorEnrollment | AuthorityRecordKind::ReceiverSuperseded => {
                lifecycle.current_start = Some(parsed.kind);
                lifecycle.current_start_payload = Some(parsed.inner.clone());
            }
            AuthorityRecordKind::ReceiverEnrollment => {
                lifecycle.receiver_key = Some(receiver_key_from_enrollment(&parsed.inner)?);
                lifecycle.enrollment = Some((parsed.encoded_payload, frame.receipt.clone()));
                lifecycle.store_replay = None;
                lifecycle.volume_acknowledgement = None;
                lifecycle.activation = None;
                lifecycle.freshness = None;
                lifecycle.recovery_seal = None;
                lifecycle.readiness = None;
                lifecycle.revoked = false;
            }
            AuthorityRecordKind::StoreReplayHeadReceipt => {
                lifecycle.store_replay = Some((parsed.encoded_payload, frame.receipt.clone()));
            }
            AuthorityRecordKind::VolumeEnrollmentHeadAcknowledged => {
                lifecycle.volume_acknowledgement =
                    Some((parsed.encoded_payload, frame.receipt.clone()));
            }
            AuthorityRecordKind::ProcessActivation => {
                lifecycle.activation = Some((parsed.encoded_payload, frame.receipt.clone()));
            }
            AuthorityRecordKind::FreshnessHead => {
                let validity = ValidityWindow::from_payload(&parsed.inner)?;
                lifecycle.freshness =
                    Some((parsed.encoded_payload, frame.receipt.clone(), validity));
            }
            AuthorityRecordKind::SafePrefixRecoveryCompleted => {
                lifecycle.recovery_seal = Some(frame.receipt.clone());
            }
            AuthorityRecordKind::AuthorityReadiness => {
                let seal = lifecycle
                    .recovery_seal
                    .as_ref()
                    .ok_or_else(|| failure("readiness appears before recovery seal"))?;
                if field(&parsed.inner, "recoverySealReceipt")? != &seal.to_embedded_value() {
                    return Err(failure(
                        "readiness does not bind the exact recovery seal receipt",
                    ));
                }
                lifecycle.readiness = Some((
                    parsed.encoded_payload,
                    frame.receipt.clone(),
                    ValidityWindow::from_payload(&parsed.inner)?,
                ));
            }
            AuthorityRecordKind::Revocation => {
                lifecycle.revoked = true;
                lifecycle.readiness = None;
            }
        }
        previous = Some(&frame.receipt);
    }
    Ok(lifecycle)
}

fn verify_journal_head_binding(
    head: &Value,
    journal_id: &str,
    receipt: Option<&StoreAppendReceipt>,
) -> Result<(), WireError> {
    if text(head, "journalId")? != journal_id {
        return Err(failure("journal head binding has the wrong fixed journal"));
    }
    match receipt {
        Some(receipt) => {
            if text(head, "sequence")? != receipt.sequence()
                || text(head, "endOffset")? != receipt.end_offset()
                || text(head, "headDigest")? != receipt.head_digest()
                || head.pointer("/fileIdentity/device").and_then(Value::as_str)
                    != Some(receipt.device())
                || head.pointer("/fileIdentity/inode").and_then(Value::as_str)
                    != Some(receipt.inode())
            {
                return Err(failure(
                    "journal head binding differs from exact replay receipt",
                ));
            }
        }
        None => {
            if text(head, "sequence")? != "0"
                || text(head, "endOffset")? != "0"
                || text(head, "headDigest")? != ZERO_SHA256
            {
                return Err(failure(
                    "empty journal head is not the canonical zero binding",
                ));
            }
        }
    }
    Ok(())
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

impl RecoveryPlan {
    fn parse(bytes: &[u8]) -> Result<Self, WireError> {
        let value = parse_v3_artifact_for_parity(bytes, V3Schema::RecoveryPlan)?;
        let mut seen = BTreeMap::<String, (String, String)>::new();
        let mut consumers = BTreeSet::new();
        let mut repairs = Vec::new();
        for element in field(&value, "orderedIntents")?
            .as_array()
            .ok_or_else(|| failure("orderedIntents must be an array"))?
        {
            let repair_id = text(element, "repairId")?.to_owned();
            let kind = text(element, "kind")?.to_owned();
            if seen.contains_key(&repair_id) {
                return Err(failure("recovery plan repeats a repair ID"));
            }
            let disposition_tag = text(field(element, "intendedLegalDisposition")?, "tag")?;
            let dependency = field(element, "plannedDependency")?
                .as_object()
                .map(|dependency| {
                    let producer = dependency
                        .get("producerRepairId")
                        .and_then(Value::as_str)
                        .ok_or_else(|| failure("planned dependency lacks producerRepairId"))?;
                    let (producer_kind, producer_disposition) =
                        seen.get(producer).ok_or_else(|| {
                            failure("recovery dependency is forward, cyclic, or missing")
                        })?;
                    if dependency.get("producerKind").and_then(Value::as_str)
                        != Some(producer_kind.as_str())
                        || dependency
                            .get("producerDispositionTag")
                            .and_then(Value::as_str)
                            != Some(producer_disposition)
                    {
                        return Err(failure("recovery dependency producer identity drift"));
                    }
                    if !consumers.insert(producer.to_owned()) {
                        return Err(failure("recovery producer has duplicate dependency edges"));
                    }
                    Ok(producer.to_owned())
                })
                .transpose()?;
            seen.insert(
                repair_id.clone(),
                (kind.clone(), disposition_tag.to_owned()),
            );
            repairs.push(PlannedRepair {
                repair_id,
                kind,
                element: element.clone(),
                dependency,
            });
        }
        Ok(Self {
            bytes: bytes.to_vec(),
            value,
            repairs,
        })
    }

    fn assert_initial_cut(
        &self,
        journals: &StoreJournals,
        lifecycle: &ReplayedLifecycle,
        roots: &VerifiedAuthorityAnchors,
    ) -> Result<(), WireError> {
        let enrollment = lifecycle
            .enrollment
            .as_ref()
            .ok_or_else(|| failure("recovery plan lacks current enrollment"))?;
        let activation = lifecycle
            .activation
            .as_ref()
            .ok_or_else(|| failure("recovery plan lacks current activation"))?;
        if text(&self.value, "campaignId")? != roots.campaign_id()
            || text(&self.value, "pvcUid")? != roots.pvc_uid()
            || text(&self.value, "volumeHandle")? != roots.volume_handle()
            || canonical_decimal(text(&self.value, "volumeGeneration")?, "volumeGeneration")?
                != roots.volume_generation()
            || text(&self.value, "volumeEnrollmentHeadDigest")?
                != roots.volume_enrollment_head_digest()
            || text(&self.value, "newReceiverEnrollmentDigest")? != digest(&enrollment.0)
            || text(&self.value, "newProcessActivationDigest")? != digest(&activation.0)
        {
            return Err(failure(
                "recovery plan authority, campaign, or volume cut drift",
            ));
        }
        for (field_name, journal_id) in [
            ("preRecoveryAuthorityHead", AUTHORITY_JOURNAL_ID),
            ("preRecoveryEpisodesHead", EPISODE_JOURNAL_ID),
            ("preRecoveryCommandsHead", COMMAND_JOURNAL_ID),
            ("preRecoveryAuditHead", AUDIT_JOURNAL_ID),
        ] {
            verify_journal_head_binding(
                field(&self.value, field_name)?,
                journal_id,
                journals.replay(journal_id)?.latest_receipt(),
            )?;
        }
        let replay_envelope = &lifecycle
            .store_replay
            .as_ref()
            .ok_or_else(|| failure("recovery plan lacks Store replay receipt"))?
            .0;
        let replay_envelope =
            parse_v3_artifact_for_parity(replay_envelope, V3Schema::SingleSignerEnvelope)?;
        let replay_payload = decode(&replay_envelope, "payloadBase64", MAX_LIFECYCLE_BYTES)?;
        let replay_payload =
            parse_v3_artifact_for_parity(&replay_payload, V3Schema::StoreReplayHeadReceipt)?;
        for (plan_field, replay_field) in [
            (
                "preRecoveryImmutableBundleInventoryRoot",
                "immutableBundleRoot",
            ),
            ("preRecoveryIngressBodyInventoryRoot", "ingressBodyRoot"),
            (
                "preRecoveryHandlerClosureInventoryRoot",
                "handlerClosureRoot",
            ),
            (
                "preRecoveryEpisodeBoundaryInventoryRoot",
                "episodeBoundaryRoot",
            ),
        ] {
            if field(&self.value, plan_field)? != field(&replay_payload, replay_field)? {
                return Err(failure("recovery plan pre-recovery root drift"));
            }
        }
        Ok(())
    }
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

impl RecoveryExecution {
    fn append_plan(plan: RecoveryPlan, journals: &mut StoreJournals) -> Result<Self, WireError> {
        let receipt = journals.append(AUDIT_JOURNAL_ID, &plan.bytes, V3Schema::RecoveryPlan)?;
        Ok(Self {
            plan,
            plan_receipt: receipt,
            next_repair: 0,
            completed_effect_receipts: BTreeMap::new(),
            completion_receipts: Vec::new(),
            completion_entries: Vec::new(),
            inventories: BTreeMap::new(),
            poisoned: false,
        })
    }

    fn validate_intent(&self, bytes: &[u8]) -> Result<Value, WireError> {
        if self.poisoned {
            return Err(failure("recovery execution is poisoned"));
        }
        let intent = parse_v3_artifact_for_parity(bytes, V3Schema::RepairIntent)?;
        let planned = self
            .plan
            .repairs
            .get(self.next_repair)
            .ok_or_else(|| failure("repair intent appears after the complete plan"))?;
        if field(&intent, "recoveryPlanReceipt")? != &self.plan_receipt.to_embedded_value()
            || text(&intent, "planId")? != text(&self.plan.value, "planId")?
            || text(&intent, "repairId")? != planned.repair_id
            || text(&intent, "kind")? != planned.kind
        {
            return Err(failure(
                "repair intent does not identify the current plan element",
            ));
        }
        for name in [
            "repairId",
            "kind",
            "targetIdentity",
            "expectedPriorReceipt",
            "plannedDependency",
            "expectedHead",
            "observedTargetBytesSha256",
            "intendedLegalDisposition",
        ] {
            if field(&intent, name)? != field(&planned.element, name)? {
                return Err(failure(
                    "repair intent differs from its canonical plan element",
                ));
            }
        }
        match &planned.dependency {
            Some(producer) => {
                let receipt = self
                    .completed_effect_receipts
                    .get(producer)
                    .ok_or_else(|| {
                        failure("dependent repair intent precedes producer Applied completion")
                    })?;
                verify_resolved_dependency(
                    field(&planned.element, "plannedDependency")?,
                    field(&intent, "resolvedDependency")?,
                    receipt,
                )?;
            }
            None if !field(&intent, "resolvedDependency")?.is_null() => {
                return Err(failure("independent repair carries a resolved dependency"));
            }
            None => {}
        }
        Ok(intent)
    }

    fn execute_intent(
        &mut self,
        bytes: &[u8],
        journals: &mut StoreJournals,
        directories: &FixedDirectoryCapabilities,
        process_activation_digest: &str,
        lifecycle: &ReplayedLifecycle,
        roots: &VerifiedAuthorityAnchors,
    ) -> Result<PerformedRepair, WireError> {
        let result = self.execute_intent_once(
            bytes,
            journals,
            directories,
            process_activation_digest,
            lifecycle,
            roots,
        );
        if result.is_err() {
            self.poisoned = true;
        }
        result
    }

    fn execute_intent_once(
        &self,
        bytes: &[u8],
        journals: &mut StoreJournals,
        directories: &FixedDirectoryCapabilities,
        process_activation_digest: &str,
        lifecycle: &ReplayedLifecycle,
        roots: &VerifiedAuthorityAnchors,
    ) -> Result<PerformedRepair, WireError> {
        let intent = self.validate_intent(bytes)?;
        let planned = self
            .plan
            .repairs
            .get(self.next_repair)
            .ok_or_else(|| failure("repair intent appears after the complete plan"))?;
        let operation = field(&intent, "operationParameters")?;
        let effect_class = text(operation, "effectClass")?;
        if matches!(effect_class, "JournalAppend" | "JournalAppendCopyOnly") {
            let expectation = operation_append_expectation(operation)
                .ok_or_else(|| failure("journal repair has no exact append expectation"))?;
            verify_recovery_append_route(&planned.kind, expectation, operation)?;
            verify_dependent_transaction_materialization(
                &planned.kind,
                operation,
                expectation,
                journals,
            )?;
            if planned.kind == "ReconcileIncompleteRecoveryArtifact" {
                verify_historical_reconciliation(
                    operation,
                    expectation,
                    &self.plan,
                    &planned.repair_id,
                    journals,
                    directories,
                )?;
            }
        }
        let intent_receipt = journals.append(AUDIT_JOURNAL_ID, bytes, V3Schema::RepairIntent)?;
        let effect = match effect_class {
            "VerifyOnly" => {
                verify_only_recovery_effect(operation, journals, directories, lifecycle, roots)?;
                None
            }
            "JournalAppend" | "JournalAppendCopyOnly" => {
                let expectation = operation_append_expectation(operation)
                    .ok_or_else(|| failure("journal repair has no exact append expectation"))?;
                Some(PerformedEffect::Journal(PerformedJournalEffect {
                    receipt: journals.append_from_expectation(expectation)?,
                    append_expectation: expectation.clone(),
                }))
            }
            "FilesystemMutation" => Some(PerformedEffect::Filesystem(execute_filesystem_effect(
                operation,
                directories,
                process_activation_digest,
                &planned.repair_id,
            )?)),
            _ => return Err(failure("repair effect class is outside the closed roster")),
        };
        Ok(PerformedRepair {
            repair_id: planned.repair_id.clone(),
            intent_receipt,
            effect,
        })
    }

    fn append_completion(
        &mut self,
        bytes: &[u8],
        performed: &PerformedRepair,
        journals: &mut StoreJournals,
    ) -> Result<StoreAppendReceipt, WireError> {
        if self.poisoned {
            return Err(failure("recovery execution is poisoned"));
        }
        let completion = parse_v3_artifact_for_parity(bytes, V3Schema::RepairCompletion)?;
        let planned = self
            .plan
            .repairs
            .get(self.next_repair)
            .ok_or_else(|| failure("repair completion appears after the complete plan"))?;
        if performed.repair_id != planned.repair_id
            || field(&completion, "recoveryPlanReceipt")? != &self.plan_receipt.to_embedded_value()
            || field(&completion, "repairIntentReceipt")?
                != &performed.intent_receipt.to_embedded_value()
            || text(&completion, "repairId")? != planned.repair_id
        {
            return Err(failure(
                "repair completion does not bind its plan and intent",
            ));
        }
        let result = field(&completion, "result")?;
        match (text(result, "tag")?, performed.effect.as_ref()) {
            ("Applied", Some(PerformedEffect::Journal(effect))) => {
                let embedded = result
                    .pointer("/resultingReceipt/storeAppendReceipt")
                    .ok_or_else(|| failure("Applied completion lacks journal effect receipt"))?;
                let append_expectation = result
                    .pointer("/resultingReceipt/appendExpectation")
                    .ok_or_else(|| {
                        failure("Applied completion lacks journal append expectation")
                    })?;
                if embedded != &effect.receipt.to_embedded_value()
                    || append_expectation != &effect.append_expectation
                    || field(result, "resultingDisposition")?
                        != field(&planned.element, "intendedLegalDisposition")?
                    || !field(result, "requiredFsyncReceiptVector")?["items"]
                        .as_array()
                        .is_some_and(Vec::is_empty)
                {
                    return Err(failure(
                        "Applied journal completion differs from the exact effect",
                    ));
                }
                self.completed_effect_receipts
                    .insert(planned.repair_id.clone(), effect.receipt.clone());
            }
            ("Applied", Some(PerformedEffect::Filesystem(effect))) => {
                if field(result, "resultingDisposition")?
                    != field(&planned.element, "intendedLegalDisposition")?
                {
                    return Err(failure(
                        "filesystem completion disposition differs from the plan",
                    ));
                }
                verify_filesystem_completion(result, effect)?;
            }
            ("NoOp", None) => {
                let expected_reason = if planned.kind == "RetainUnreferencedT0" {
                    "ContentAddressedTargetAlreadyDurable"
                } else {
                    "AlreadyAtExactDisposition"
                };
                if text(result, "proofReason")? != expected_reason {
                    return Err(failure("NoOp completion proof reason drift"));
                }
                for (result_field, plan_field) in [
                    ("priorTargetReceipt", "expectedPriorReceipt"),
                    ("priorTargetDigest", "observedTargetBytesSha256"),
                    ("priorTargetHead", "expectedHead"),
                    ("intendedDisposition", "intendedLegalDisposition"),
                ] {
                    if field(result, result_field)? != field(&planned.element, plan_field)? {
                        return Err(failure("NoOp completion proof differs from plan"));
                    }
                }
            }
            ("Applied", None) => {
                return Err(failure("Applied completion has no prior durable effect"));
            }
            ("NoOp", Some(_)) => {
                return Err(failure("NoOp completion cannot hide a performed effect"));
            }
            _ => return Err(failure("unknown repair completion result")),
        }
        let receipt = journals.append(AUDIT_JOURNAL_ID, bytes, V3Schema::RepairCompletion)?;
        let disposition = if text(result, "tag")? == "Applied" {
            field(result, "resultingDisposition")?.clone()
        } else {
            field(result, "intendedDisposition")?.clone()
        };
        self.completion_entries.push(json!({
            "schemaVersion": "chaos.aimock-recovery-nested/v1",
            "tag": "OrderedRepairCompletionEntry",
            "repairId": planned.repair_id.clone(),
            "repairIntentReceipt": performed.intent_receipt.to_embedded_value(),
            "repairCompletionReceipt": receipt.to_embedded_value(),
            "resultingDisposition": disposition,
        }));
        self.completion_receipts.push(receipt.clone());
        self.next_repair += 1;
        Ok(receipt)
    }

    fn append_inventory(
        &mut self,
        bytes: &[u8],
        journals: &mut StoreJournals,
        directories: &FixedDirectoryCapabilities,
    ) -> Result<StoreAppendReceipt, WireError> {
        if self.poisoned {
            return Err(failure("recovery execution is poisoned"));
        }
        if self.next_repair != self.plan.repairs.len() {
            return Err(failure(
                "recovery inventory appears before all repairs complete",
            ));
        }
        let inventory = parse_v3_artifact_for_parity(bytes, V3Schema::RecoveryInventory)?;
        if field(&inventory, "recoveryPlanReceipt")? != &self.plan_receipt.to_embedded_value()
            || text(&inventory, "planId")? != text(&self.plan.value, "planId")?
        {
            return Err(failure("recovery inventory does not bind the current plan"));
        }
        let category = text(&inventory, "category")?.to_owned();
        let expected = [
            "ImmutableBundles",
            "IngressBodies",
            "HandlerClosures",
            "EpisodeBoundaries",
        ];
        if expected.get(self.inventories.len()) != Some(&category.as_str()) {
            return Err(failure(
                "recovery inventories are absent, duplicated, or out of order",
            ));
        }
        let items = field(&inventory, "items")?
            .as_array()
            .ok_or_else(|| failure("recovery inventory items must be an array"))?;
        if canonical_decimal(text(&inventory, "itemCount")?, "itemCount")? != items.len() as u64
            || text(&inventory, "itemVectorDigest")?
                != domain_digest(
                    "cortexkit-chaos-aimock-recovery-inventory-items/v1",
                    field(&inventory, "items")?,
                )?
        {
            return Err(failure("recovery inventory count or vector digest drift"));
        }
        let expected_tag = match category.as_str() {
            "ImmutableBundles" => "ImmutableBundleInventoryItem",
            "IngressBodies" => "IngressBodyInventoryItem",
            "HandlerClosures" => "HandlerClosureInventoryItem",
            "EpisodeBoundaries" => "EpisodeBoundaryInventoryItem",
            _ => return Err(failure("unknown recovery inventory category")),
        };
        let mut prior_key: Option<Vec<u8>> = None;
        let mut total = 0_u64;
        for item in items {
            if text(item, "tag")? != expected_tag {
                return Err(failure("inventory item tag/category drift"));
            }
            let key = inventory_item_key(item)?;
            if prior_key.as_ref().is_some_and(|prior| prior >= &key) {
                return Err(failure("inventory items are not uniquely sorted"));
            }
            prior_key = Some(key);
            verify_inventory_item(&category, item, journals, directories)?;
            let length = match category.as_str() {
                "ImmutableBundles" => item.pointer("/bundleContentIdentity/byteLength"),
                "IngressBodies" => item.pointer("/bodyContentIdentity/byteLength"),
                "HandlerClosures" | "EpisodeBoundaries" => item.get("payloadByteLength"),
                _ => None,
            }
            .and_then(Value::as_str)
            .ok_or_else(|| failure("inventory item byte length is absent"))?;
            total = total
                .checked_add(canonical_decimal(length, "inventory item byte length")?)
                .ok_or_else(|| failure("inventory total byte length overflow"))?;
        }
        if canonical_decimal(text(&inventory, "totalByteLength")?, "totalByteLength")? != total {
            return Err(failure("inventory total byte length drift"));
        }
        verify_source_prefix_heads(field(&inventory, "sourceJournalPrefixHeads")?, journals)?;
        let receipt = journals.append(AUDIT_JOURNAL_ID, bytes, V3Schema::RecoveryInventory)?;
        self.inventories
            .insert(category, (receipt.clone(), inventory));
        Ok(receipt)
    }

    fn is_complete(&self) -> bool {
        !self.poisoned && self.next_repair == self.plan.repairs.len() && self.inventories.len() == 4
    }
}

fn inventory_item_key(item: &Value) -> Result<Vec<u8>, WireError> {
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

fn verify_inventory_item(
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
            let snapshot = observe_directory_snapshot(&directories.ingress_bodies)?;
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

fn directory_for_role<'a>(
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

fn validate_entry_name(name: &str) -> Result<CString, WireError> {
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

fn allocation_unit(file: &File) -> Result<u64, WireError> {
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

fn file_metadata_value(file: &File) -> Result<Value, WireError> {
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

fn directory_identity_value(capability: &DirectoryCapability) -> Result<Value, WireError> {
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

fn open_entry(capability: &DirectoryCapability, name: &str) -> Result<Option<File>, WireError> {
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

fn observed_entry(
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

fn filesystem_entry_sort_key(entry: &Value) -> Vec<u8> {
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

fn entry_parts(entry: &Value) -> Result<(&str, &str, &str), WireError> {
    let role = text(field(entry, "directoryIdentity")?, "directoryRole")?;
    let name = text(entry, "entryName")?;
    let file_role = entry
        .pointer("/fileIdentity/fileRole")
        .and_then(Value::as_str)
        .ok_or_else(|| failure("source entry lacks an observed file role"))?;
    Ok((role, name, file_role))
}

fn destination_parts(destination: &Value) -> Result<(&Value, &str, &str, &str), WireError> {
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

fn is_lower_hex_64(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

fn validate_role_entry_name(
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

struct DirectorySnapshot {
    identity: Value,
    entries: Vec<Value>,
}

fn clear_errno() {
    #[cfg(target_os = "linux")]
    unsafe {
        *libc::__errno_location() = 0;
    }
    #[cfg(not(target_os = "linux"))]
    unsafe {
        *libc::__error() = 0;
    }
}

fn observe_directory_snapshot(
    directory: &DirectoryCapability,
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
        let mut file = file;
        file.seek(SeekFrom::Start(0))
            .map_err(|source| failure(format!("directory entry seek failed: {source}")))?;
        let mut bytes = Vec::new();
        file.read_to_end(&mut bytes)
            .map_err(|source| failure(format!("directory entry read failed: {source}")))?;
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

fn snapshot_entry(snapshot: &DirectorySnapshot, name: &str) -> Value {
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

fn native_fsync_evidence(operation_id: &str, evidence_type: &str) -> Result<Value, WireError> {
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

fn execute_required_fsyncs(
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
                let post = observe_directory_snapshot(directory)?;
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

fn validate_fsync_plan(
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

fn no_replace_link(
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

fn unlink_entry(directory: &DirectoryCapability, name: &str) -> Result<(), WireError> {
    let name = validate_entry_name(name)?;
    if unsafe { libc::unlinkat(directory.descriptor.as_raw_fd(), name.as_ptr(), 0) } != 0 {
        return Err(failure(format!(
            "recovery unlink failed: {}",
            std::io::Error::last_os_error()
        )));
    }
    Ok(())
}

fn execute_filesystem_effect(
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
        observe_directory_snapshot(source_directory)?,
    );
    if source_role != destination_role {
        pre_snapshots.insert(
            destination_role.to_owned(),
            observe_directory_snapshot(destination_directory)?,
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

fn frame_for_receipt<'a>(
    journals: &'a StoreJournals,
    receipt: &Value,
) -> Option<&'a ObservedFrame> {
    journals
        .replay
        .values()
        .flat_map(|replay| &replay.frames)
        .find(|frame| receipt == &frame.receipt.to_embedded_value())
}

fn verify_reference_receipts(vector: &Value, journals: &StoreJournals) -> Result<(), WireError> {
    let items = field(vector, "items")?
        .as_array()
        .ok_or_else(|| failure("reference receipt vector must be an array"))?;
    let mut prior: Option<(&str, u64, &str)> = None;
    for receipt in items {
        let frame = frame_for_receipt(journals, receipt)
            .ok_or_else(|| failure("reference receipt is absent from replay"))?;
        let key = (
            frame.receipt.journal_id(),
            canonical_decimal(frame.receipt.sequence(), "reference sequence")?,
            frame.receipt.frame_digest(),
        );
        if prior.is_some_and(|previous| previous >= key) {
            return Err(failure("reference receipt vector is not uniquely sorted"));
        }
        prior = Some(key);
    }
    Ok(())
}

struct NonceEvidenceProjection {
    schema: V3Schema,
    request_target_field: &'static str,
    request_payload_field: &'static str,
    result_target_field: &'static str,
    result_payload_field: &'static str,
}

fn verify_nonce_evidence(
    target: &Value,
    journals: &StoreJournals,
    projection: NonceEvidenceProjection,
) -> Result<(), WireError> {
    let receipt = field(target, "auditReceipt")?;
    if receipt.is_null() {
        return Err(failure(
            "verify-only nonce evidence lacks its audit receipt",
        ));
    }
    let frame = frame_for_receipt(journals, receipt)
        .ok_or_else(|| failure("nonce evidence receipt is absent from replay"))?;
    if frame.schema != projection.schema || frame.receipt.journal_id() != AUDIT_JOURNAL_ID {
        return Err(failure("nonce evidence receipt schema/journal drift"));
    }
    let request = decode(
        field(target, projection.request_target_field)?,
        "bytesBase64",
        MAX_LIFECYCLE_BYTES,
    )?;
    let result = decode(
        field(target, projection.result_target_field)?,
        "bytesBase64",
        MAX_LIFECYCLE_BYTES,
    )?;
    if decode(
        &frame.value,
        projection.request_payload_field,
        MAX_LIFECYCLE_BYTES,
    )? != request
        || decode(
            &frame.value,
            projection.result_payload_field,
            MAX_LIFECYCLE_BYTES,
        )? != result
        || field(&frame.value, "nonce")? != field(target, "nonce")?
    {
        return Err(failure("nonce evidence exact request/result drift"));
    }
    Ok(())
}

fn receipt_sequence(receipt: &Value) -> Result<u64, WireError> {
    canonical_decimal(text(receipt, "sequence")?, "receipt sequence")
}

fn expected_receipt_suffix(
    journals: &StoreJournals,
    journal_id: &str,
    after_sequence: u64,
    through_sequence: u64,
) -> Result<Vec<Value>, WireError> {
    if after_sequence > through_sequence {
        return Err(failure("receipt suffix begins after its terminal head"));
    }
    Ok(journals
        .replay(journal_id)?
        .frames
        .iter()
        .filter(|frame| {
            let sequence = frame.receipt.sequence().parse::<u64>().unwrap_or(u64::MAX);
            sequence > after_sequence && sequence <= through_sequence
        })
        .map(|frame| frame.receipt.to_embedded_value())
        .collect())
}

fn phase_locator(target: &Value) -> Result<&Value, WireError> {
    match text(target, "historicalPhase")? {
        "PlanOnly" => field(target, "historicalRecoveryPlanReceipt"),
        "IntentWithoutEffect" => field(target, "historicalIntentReceipt"),
        "EffectWithoutCompletion" => {
            let effect = field(target, "historicalEffect")?;
            if text(effect, "tag")? == "HistoricalJournalEffectReceipt"
                && text(field(effect, "resultingReceipt")?, "journalId")? == AUDIT_JOURNAL_ID
            {
                field(effect, "resultingReceipt")
            } else {
                field(target, "historicalIntentReceipt")
            }
        }
        "CompletionWithoutInventories" => field(target, "historicalCompletionReceipt"),
        "InventoriesWithoutSeal" => field(target, "historicalInventoryReceipts")?
            .as_array()
            .and_then(|receipts| receipts.last())
            .ok_or_else(|| failure("historical inventory locator is absent")),
        _ => Err(failure("historical recovery phase is unknown")),
    }
}

fn verify_historical_pre_recovery_heads(
    heads: &Value,
    current_plan: &Value,
) -> Result<(), WireError> {
    for (evidence_field, plan_field) in [
        ("authorityHead", "preRecoveryAuthorityHead"),
        ("episodesHead", "preRecoveryEpisodesHead"),
        ("commandsHead", "preRecoveryCommandsHead"),
        ("auditHead", "preRecoveryAuditHead"),
    ] {
        if field(heads, evidence_field)? != field(current_plan, plan_field)? {
            return Err(failure("historical replay pre-recovery head vector drift"));
        }
    }
    Ok(())
}

fn verify_filesystem_absence_observation(
    historical_target: &Value,
    directories: &FixedDirectoryCapabilities,
) -> Result<(), WireError> {
    match text(historical_target, "kind")? {
        "ReconcileOrphanTemporary" => {
            let source = field(field(historical_target, "validation")?, "temporaryEntry")?;
            let (role, name, file_role) = entry_parts(source)?;
            if observed_entry(directory_for_role(directories, role)?, name, file_role)? != *source {
                return Err(failure(
                    "historical orphan target changed during absence proof",
                ));
            }
            for destination in ["publicationDestination", "quarantineDestination"] {
                let value = field(historical_target, destination)?;
                if !value.is_null() {
                    let (entry, role, name, file_role) = destination_parts(value)?;
                    if observed_entry(directory_for_role(directories, role)?, name, file_role)?
                        != *entry
                    {
                        return Err(failure(
                            "historical orphan destination changed during absence proof",
                        ));
                    }
                }
            }
        }
        "ReconcileIngressBody" => {
            for destination in ["contentDestination", "quarantineDestination"] {
                let value = field(historical_target, destination)?;
                let (entry, role, name, file_role) = destination_parts(value)?;
                if observed_entry(directory_for_role(directories, role)?, name, file_role)?
                    != *entry
                {
                    return Err(failure(
                        "historical ingress target changed during absence proof",
                    ));
                }
            }
        }
        "ReconcileIngressAuditReference" => {
            let source = field(historical_target, "bodyEntry")?;
            let (role, name, file_role) = entry_parts(source)?;
            if observed_entry(directory_for_role(directories, role)?, name, file_role)? != *source {
                return Err(failure("historical ingress reference body changed"));
            }
            let destination = field(historical_target, "quarantineDestination")?;
            let (entry, role, name, file_role) = destination_parts(destination)?;
            if observed_entry(directory_for_role(directories, role)?, name, file_role)? != *entry {
                return Err(failure("historical ingress quarantine target changed"));
            }
        }
        _ => {
            return Err(failure(
                "historical filesystem absence kind is not supported",
            ));
        }
    }
    Ok(())
}

fn verify_historical_replay_evidence(
    payload: &Value,
    historical_intent: Option<&ObservedFrame>,
    current_plan: &Value,
    journals: &StoreJournals,
    directories: &FixedDirectoryCapabilities,
) -> Result<(), WireError> {
    let replay = field(payload, "replayEvidence")?;
    verify_historical_pre_recovery_heads(field(replay, "preRecoveryHeads")?, current_plan)?;
    let locator = field(payload, "historicalArtifactReceipt")?;
    let audit_head = field(current_plan, "preRecoveryAuditHead")?;
    let suffix = expected_receipt_suffix(
        journals,
        AUDIT_JOURNAL_ID,
        receipt_sequence(locator)?,
        canonical_decimal(text(audit_head, "sequence")?, "audit head sequence")?,
    )?;
    if field(replay, "auditSuffixReceipts")? != &Value::Array(suffix.clone()) {
        return Err(failure(
            "historical audit replay suffix is not exact/contiguous",
        ));
    }
    let historical_plan_id = text(payload, "historicalPlanId")?;
    let historical_repair_id = text(payload, "historicalRepairId")?;
    match text(replay, "tag")? {
        "PlanOnlyReplayAbsenceEvidence" => {
            if !field(replay, "matchingIntentReceipt")?.is_null()
                || suffix.iter().any(|receipt| {
                    frame_for_receipt(journals, receipt).is_some_and(|frame| {
                        frame.schema == V3Schema::RepairIntent
                            && frame.value.get("planId").and_then(Value::as_str)
                                == Some(historical_plan_id)
                            && frame.value.get("repairId").and_then(Value::as_str)
                                == Some(historical_repair_id)
                    })
                })
            {
                return Err(failure("historical plan-only intent absence is false"));
            }
        }
        "IntentWithoutEffectReplayAbsenceEvidence" => {
            let intent = historical_intent
                .ok_or_else(|| failure("historical intent replay evidence lacks intent"))?;
            if field(replay, "historicalIntentReceipt")? != &intent.receipt.to_embedded_value()
                || suffix.iter().any(|receipt| {
                    frame_for_receipt(journals, receipt).is_some_and(|frame| {
                        (frame.schema == V3Schema::RepairCompletion
                            && frame.value.get("planId").and_then(Value::as_str)
                                == Some(historical_plan_id)
                            && frame.value.get("repairId").and_then(Value::as_str)
                                == Some(historical_repair_id))
                            || (frame.schema == V3Schema::HistoricalRecoveryReconciled
                                && frame.value.get("historicalPlanId").and_then(Value::as_str)
                                    == Some(historical_plan_id)
                                && frame
                                    .value
                                    .get("historicalRepairId")
                                    .and_then(Value::as_str)
                                    == Some(historical_repair_id))
                    })
                })
            {
                return Err(failure(
                    "historical intent effect/completion absence is false",
                ));
            }
            let operation = field(&intent.value, "operationParameters")?;
            let absence = field(replay, "effectAbsence")?;
            match text(absence, "tag")? {
                "VerifyOnlyEffectAbsenceEvidence" => {
                    if text(operation, "effectClass")? != "VerifyOnly"
                        || text(absence, "operationParametersSha256")?
                            != digest(&canonical(operation))
                    {
                        return Err(failure("historical verify-only absence digest drift"));
                    }
                }
                "JournalAppendEffectAbsenceEvidence" => {
                    let expectation = operation_append_expectation(operation).ok_or_else(|| {
                        failure("historical journal absence lacks append expectation")
                    })?;
                    if text(operation, "effectClass")? != "JournalAppend"
                        || field(absence, "appendExpectation")? != expectation
                        || !field(absence, "matchingEffectReceipt")?.is_null()
                    {
                        return Err(failure("historical journal absence expectation drift"));
                    }
                    let journal_id = text(expectation, "journalId")?;
                    let plan_head = match journal_id {
                        AUTHORITY_JOURNAL_ID => "preRecoveryAuthorityHead",
                        EPISODE_JOURNAL_ID => "preRecoveryEpisodesHead",
                        COMMAND_JOURNAL_ID => "preRecoveryCommandsHead",
                        AUDIT_JOURNAL_ID => "preRecoveryAuditHead",
                        _ => return Err(failure("historical absence journal is unknown")),
                    };
                    if field(absence, "destinationHead")? != field(current_plan, plan_head)? {
                        return Err(failure("historical absence destination head drift"));
                    }
                    let prior = field(expectation, "priorReceipt")?;
                    let prior_sequence = if prior.is_null() {
                        0
                    } else {
                        receipt_sequence(prior)?
                    };
                    let destination_sequence = canonical_decimal(
                        text(field(absence, "destinationHead")?, "sequence")?,
                        "destination head sequence",
                    )?;
                    let destination_suffix = expected_receipt_suffix(
                        journals,
                        journal_id,
                        prior_sequence,
                        destination_sequence,
                    )?;
                    if field(absence, "destinationSuffixReceipts")?
                        != &Value::Array(destination_suffix.clone())
                        || !destination_suffix.is_empty()
                    {
                        return Err(failure(
                            "historical journal expected coordinate is occupied",
                        ));
                    }
                }
                "FilesystemMutationEffectAbsenceEvidence" => {
                    if text(operation, "effectClass")? != "FilesystemMutation" {
                        return Err(failure("historical filesystem absence class drift"));
                    }
                    let target = field(&intent.value, "targetIdentity")?;
                    let planned = canonical(target);
                    if canonical_bytes(field(absence, "plannedTargetIdentityBytes")?)? != planned
                        || canonical_bytes(field(absence, "observedTargetIdentityBytes")?)?
                            != planned
                        || text(absence, "observedTargetIdentitySha256")? != digest(&planned)
                    {
                        return Err(failure("historical filesystem absence bytes drift"));
                    }
                    verify_filesystem_absence_observation(target, directories)?;
                }
                _ => return Err(failure("historical effect absence arm is unknown")),
            }
        }
        _ => return Err(failure("historical replay evidence arm is unknown")),
    }
    Ok(())
}

fn verify_recursive_historical_locator_order(
    historical_kind: &str,
    historical_element: &Value,
    current_locator: &Value,
) -> Result<(), WireError> {
    if historical_kind == "ReconcileIncompleteRecoveryArtifact" {
        let nested = field(historical_element, "targetIdentity")?;
        if receipt_sequence(phase_locator(nested)?)? >= receipt_sequence(current_locator)? {
            return Err(failure("recursive historical locator does not decrease"));
        }
    }
    Ok(())
}

fn verify_historical_noop_completion_proof(
    payload: &Value,
    journals: &StoreJournals,
) -> Result<(), WireError> {
    if field(payload, "historicalCompletionResultTag")?.as_str() != Some("NoOp") {
        return Ok(());
    }
    let completion = frame_for_receipt(journals, field(payload, "historicalCompletionReceipt")?)
        .ok_or_else(|| failure("historical NoOp completion receipt is absent"))?;
    if completion.schema != V3Schema::RepairCompletion
        || completion
            .value
            .pointer("/result/tag")
            .and_then(Value::as_str)
            != Some("NoOp")
        || completion.value.pointer("/result/proofReason") != payload.get("proofReason")
        || field(payload, "proofReason")?.is_null()
        || !field(payload, "replayEvidence")?.is_null()
    {
        return Err(failure(
            "historical NoOp must reuse its exact approved proof only",
        ));
    }
    Ok(())
}

fn verify_historical_reconciliation(
    operation: &Value,
    expectation: &Value,
    current_plan: &RecoveryPlan,
    current_repair_id: &str,
    journals: &StoreJournals,
    directories: &FixedDirectoryCapabilities,
) -> Result<(), WireError> {
    let payload_bytes = canonical_bytes(field(expectation, "payloadBytes")?)?;
    let payload =
        parse_v3_artifact_for_parity(&payload_bytes, V3Schema::HistoricalRecoveryReconciled)?;
    let target = field(operation, "targetIdentity")?;
    for (payload_field, target_field) in [
        ("historicalPlanId", "historicalPlanId"),
        (
            "historicalRecoveryPlanReceipt",
            "historicalRecoveryPlanReceipt",
        ),
        ("historicalRepairId", "historicalRepairId"),
        ("historicalKind", "historicalKind"),
        ("historicalPhase", "historicalPhase"),
        ("historicalIntentReceipt", "historicalIntentReceipt"),
        ("historicalEffect", "historicalEffect"),
        ("historicalCompletionReceipt", "historicalCompletionReceipt"),
        (
            "historicalCompletionResultTag",
            "historicalCompletionResultTag",
        ),
        ("historicalInventoryReceipts", "historicalInventoryReceipts"),
        ("historicalAuditHead", "historicalAuditHead"),
        ("proofReason", "proofReason"),
    ] {
        if field(&payload, payload_field)? != field(target, target_field)? {
            return Err(failure("historical reconciliation target projection drift"));
        }
    }
    for name in ["planId", "campaignId", "pvcUid", "volumeHandle"] {
        if field(&payload, name)? != field(&current_plan.value, name)? {
            return Err(failure(
                "historical reconciliation current plan scope drift",
            ));
        }
    }
    for name in [
        "volumeGeneration",
        "volumeEnrollmentHeadDigest",
        "newReceiverEnrollmentDigest",
        "newProcessActivationDigest",
    ] {
        if field(&payload, name)? != field(&current_plan.value, name)? {
            return Err(failure(
                "historical reconciliation current authority cut drift",
            ));
        }
    }
    if text(&payload, "repairId")? != current_repair_id {
        return Err(failure("historical reconciliation repair ID drift"));
    }
    if text(&payload, "currentAuthorityHeadDigest")?
        != text(
            field(&current_plan.value, "preRecoveryAuthorityHead")?,
            "headDigest",
        )?
        || field(&payload, "historicalAuditHead")?
            != field(&current_plan.value, "preRecoveryAuditHead")?
        || field(&payload, "reconciliationDisposition")?
            != field(operation, "intendedLegalDisposition")?
    {
        return Err(failure("historical reconciliation head/disposition drift"));
    }
    let historical_plan_receipt = field(&payload, "historicalRecoveryPlanReceipt")?;
    let historical_plan_frame = frame_for_receipt(journals, historical_plan_receipt)
        .ok_or_else(|| failure("historical recovery plan receipt is absent"))?;
    if historical_plan_frame.schema != V3Schema::RecoveryPlan {
        return Err(failure("historical plan locator is not a recovery plan"));
    }
    let historical_element = field(&historical_plan_frame.value, "orderedIntents")?
        .as_array()
        .and_then(|elements| {
            elements.iter().find(|element| {
                element.get("repairId").and_then(Value::as_str)
                    == payload.get("historicalRepairId").and_then(Value::as_str)
            })
        })
        .ok_or_else(|| failure("historical repair is absent from its indexed plan"))?;
    let historical_disposition = field(historical_element, "intendedLegalDisposition")?;
    let disposition_digest = domain_digest_u64(
        "cortexkit-chaos-historical-intended-disposition/v1",
        historical_disposition,
    )?;
    if field(&payload, "historicalIntendedDisposition")? != historical_disposition
        || text(&payload, "historicalIntendedDispositionSha256")? != disposition_digest
        || field(&payload, "historicalArtifactReceipt")? != phase_locator(target)?
    {
        return Err(failure(
            "historical disposition/locator reconstruction drift",
        ));
    }
    if let Some(effect) = field(&payload, "historicalEffect")?.as_object()
        && effect
            .get("resultingDispositionSha256")
            .and_then(Value::as_str)
            != Some(&disposition_digest)
    {
        return Err(failure("historical effect disposition digest drift"));
    }
    let historical_intent = field(&payload, "historicalIntentReceipt")?
        .as_object()
        .and_then(|_| {
            frame_for_receipt(journals, field(&payload, "historicalIntentReceipt").ok()?)
        });
    if let Some(intent) = historical_intent
        && (intent.schema != V3Schema::RepairIntent
            || intent.value.get("planId") != payload.get("historicalPlanId")
            || intent.value.get("repairId") != payload.get("historicalRepairId"))
    {
        return Err(failure("historical intent locator drift"));
    }
    verify_historical_noop_completion_proof(&payload, journals)?;
    if field(&payload, "historicalCompletionResultTag")?.as_str() != Some("NoOp")
        && !field(&payload, "replayEvidence")?.is_null()
    {
        verify_historical_replay_evidence(
            &payload,
            historical_intent,
            &current_plan.value,
            journals,
            directories,
        )?;
    } else if !field(&payload, "proofReason")?.is_null()
        && field(&payload, "proofReason")? != field(target, "proofReason")?
    {
        return Err(failure("historical approved proof reason drift"));
    }
    verify_recursive_historical_locator_order(
        text(&payload, "historicalKind")?,
        historical_element,
        field(&payload, "historicalArtifactReceipt")?,
    )?;
    Ok(())
}

fn verify_only_recovery_effect(
    operation: &Value,
    journals: &StoreJournals,
    directories: &FixedDirectoryCapabilities,
    lifecycle: &ReplayedLifecycle,
    roots: &VerifiedAuthorityAnchors,
) -> Result<(), WireError> {
    let target = field(operation, "targetIdentity")?;
    match text(operation, "kind")? {
        "RetainUnreferencedT0" => {
            let entry = field(target, "bundleEntry")?;
            let (role, name, file_role) = entry_parts(entry)?;
            let observed = observed_entry(directory_for_role(directories, role)?, name, file_role)?;
            let content = field(field(entry, "fileIdentity")?, "contentIdentity")?;
            let bundle_bytes = field(target, "bundleBytes")?;
            if observed != *entry
                || text(content, "contentSha256")? != text(bundle_bytes, "sha256")?
                || text(content, "byteLength")? != text(bundle_bytes, "byteLength")?
            {
                return Err(failure("unreferenced T0 verify-only identity drift"));
            }
        }
        "ReconcileIngressBody" => {
            let entry = field(field(target, "contentDestination")?, "entry")?;
            let (role, name, file_role) = entry_parts(entry)?;
            if observed_entry(directory_for_role(directories, role)?, name, file_role)? != *entry
                || entry.pointer("/fileIdentity/contentIdentity")
                    != Some(field(target, "expectedBodyIdentity")?)
            {
                return Err(failure("ingress body verify-only identity drift"));
            }
            verify_reference_receipts(field(target, "auditReferenceReceipts")?, journals)?;
            verify_reference_receipts(field(target, "episodeReferenceReceipts")?, journals)?;
        }
        "ReconcileIngressAuditReference" => {
            let entry = field(target, "bodyEntry")?;
            let (role, name, file_role) = entry_parts(entry)?;
            if observed_entry(directory_for_role(directories, role)?, name, file_role)? != *entry
                || entry.pointer("/fileIdentity/contentIdentity")
                    != Some(field(target, "bodyIdentity")?)
                || text(target, "missingDirection")? != "None"
                || !field(target, "reconstructedReferenceAppend")?.is_null()
            {
                return Err(failure("ingress reference verify-only identity drift"));
            }
            verify_reference_receipts(field(target, "auditReferenceReceipts")?, journals)?;
            verify_reference_receipts(field(target, "episodeReferenceReceipts")?, journals)?;
        }
        "ReconcileRejectedNonceBurn" => verify_nonce_evidence(
            target,
            journals,
            NonceEvidenceProjection {
                schema: V3Schema::CommandRejected,
                request_target_field: "authenticatedRequestBytes",
                request_payload_field: "acceptControlCommandRequestBytesBase64",
                result_target_field: "rejectionResultBytes",
                result_payload_field: "rejectionResultBytesBase64",
            },
        )?,
        "ReconcileAbandonedNonceReservation" => verify_nonce_evidence(
            target,
            journals,
            NonceEvidenceProjection {
                schema: V3Schema::CommandPreparationAbandoned,
                request_target_field: "authenticatedRequestBytes",
                request_payload_field: "acceptControlCommandRequestBytesBase64",
                result_target_field: "abandonmentResultBytes",
                result_payload_field: "abandonmentResultBytesBase64",
            },
        )?,
        "ReconcileAuthorityPrerequisite" => {
            let expected = field(target, "authorityPriorReceipt")?;
            let frame = frame_for_receipt(journals, expected)
                .ok_or_else(|| failure("authority prerequisite receipt is absent from replay"))?;
            if frame.receipt.journal_id() != AUTHORITY_JOURNAL_ID {
                return Err(failure(
                    "authority prerequisite receipt is not an authority record",
                ));
            }
            verify_journal_head_binding(
                field(target, "authorityPriorHead")?,
                AUTHORITY_JOURNAL_ID,
                Some(&frame.receipt),
            )?;
            verify_prerequisite_evidence(
                field(target, "prerequisite")?,
                expected,
                journals,
                lifecycle,
                roots,
            )?;
        }
        _ => {
            return Err(failure(
                "verify-only recovery kind is outside the exact roster",
            ));
        }
    }
    Ok(())
}

fn verify_filesystem_completion(
    result: &Value,
    effect: &PerformedFilesystemEffect,
) -> Result<(), WireError> {
    let receipt = field(result, "resultingReceipt")?;
    if text(receipt, "tag")? != "FilesystemAppliedEffectReceipt"
        || field(receipt, "preEntries")? != &Value::Array(effect.pre_entries.clone())
        || field(receipt, "postEntries")? != &Value::Array(effect.post_entries.clone())
    {
        return Err(failure(
            "filesystem completion entries differ from live effect",
        ));
    }
    let vector = field(result, "requiredFsyncReceiptVector")?;
    let items = field(vector, "items")?
        .as_array()
        .ok_or_else(|| failure("filesystem completion fsync vector must be an array"))?;
    if items != &effect.required_fsync_receipts
        || items.len() != effect.required_fsync_plan.len()
        || canonical_decimal(text(vector, "itemCount")?, "fsync itemCount")? != items.len() as u64
        || text(vector, "vectorSha256")?
            != domain_digest(
                "cortexkit-chaos-aimock-required-fsync-vector/v1",
                field(vector, "items")?,
            )?
    {
        return Err(failure(
            "filesystem completion fsync receipts differ from native effects",
        ));
    }
    for (index, (item, requirement)) in items.iter().zip(&effect.required_fsync_plan).enumerate() {
        if text(item, "nativeOperationId")? != effect.operation_id
            || text(item, "processActivationDigest")? != effect.process_activation_digest
            || canonical_decimal(text(item, "operationSequence")?, "operationSequence")?
                != (index + 1) as u64
            || text(item, "tag")? != text(requirement, "receiptTag")?
            || text(item, "directoryRole")? != text(requirement, "directoryRole")?
            || text(item, "entryName")? != text(requirement, "entryName")?
            || field(item, "success")? != &Value::Bool(true)
        {
            return Err(failure("filesystem completion fsync receipt drift"));
        }
    }
    if field(receipt, "requiredFsyncReceiptVectorSha256")? != field(vector, "vectorSha256")? {
        return Err(failure(
            "filesystem effect does not bind its exact fsync vector",
        ));
    }
    let quarantine = effect.mutation == "QuarantineNoReplace";
    let supplied_quarantine = field(receipt, "quarantineProof")?;
    if quarantine {
        let source = effect
            .pre_entries
            .iter()
            .find(|entry| !entry["fileIdentity"].is_null())
            .ok_or_else(|| failure("quarantine effect lacks its source entry"))?;
        let destination = effect
            .post_entries
            .iter()
            .find(|entry| {
                entry
                    .pointer("/fileIdentity/fileRole")
                    .and_then(Value::as_str)
                    == Some("QuarantineArtifact")
            })
            .ok_or_else(|| failure("quarantine effect lacks its destination entry"))?;
        let sequences = items
            .iter()
            .map(|item| field(item, "operationSequence").cloned())
            .collect::<Result<Vec<_>, WireError>>()?;
        let expected = json!({
            "schemaVersion": "chaos.aimock-recovery-nested/v1",
            "tag": "QuarantineProof",
            "sourceEntry": source,
            "quarantineEntry": destination,
            "contentIdentity": field(field(source, "fileIdentity")?, "contentIdentity")?,
            "fsyncOperationSequences": sequences,
        });
        if supplied_quarantine != &expected {
            return Err(failure("filesystem quarantine proof drift"));
        }
    } else if !supplied_quarantine.is_null() {
        return Err(failure("non-quarantine effect carries quarantine proof"));
    }
    let effect_without_digest = json!({
        "schemaVersion": "chaos.aimock-recovery-nested/v1",
        "tag": "FilesystemAppliedEffectReceipt",
        "preEntries": effect.pre_entries,
        "postEntries": effect.post_entries,
        "quarantineProof": supplied_quarantine,
        "requiredFsyncReceiptVectorSha256": text(vector, "vectorSha256")?,
    });
    if text(receipt, "effectSha256")?
        != domain_digest(
            "cortexkit-chaos-aimock-filesystem-effect/v1",
            &effect_without_digest,
        )?
    {
        return Err(failure("filesystem effect digest drift"));
    }
    Ok(())
}

fn verify_source_prefix_heads(value: &Value, journals: &StoreJournals) -> Result<(), WireError> {
    for (field_name, journal_id, nullable) in [
        ("authority", AUTHORITY_JOURNAL_ID, false),
        ("episodes", EPISODE_JOURNAL_ID, true),
        ("commands", COMMAND_JOURNAL_ID, true),
        ("audit", AUDIT_JOURNAL_ID, false),
    ] {
        let observed = journals.replay(journal_id)?.latest_receipt();
        let supplied = field(value, field_name)?;
        match observed {
            Some(receipt) if supplied == &receipt.to_embedded_value() => {}
            None if nullable && supplied.is_null() => {}
            _ => return Err(failure("inventory source journal prefix head drift")),
        }
    }
    Ok(())
}

#[derive(Zeroize, ZeroizeOnDrop)]
struct ReceiverSecret {
    seed: Zeroizing<[u8; 32]>,
    key_id: String,
    spki_sha256: String,
}

impl ReceiverSecret {
    fn generate() -> Result<Self, WireError> {
        let mut seed = Zeroizing::new([0_u8; 32]);
        getrandom::fill(seed.as_mut())
            .map_err(|source| failure(format!("receiver key generation failed: {source}")))?;
        let signing_key = SigningKey::from_bytes(&seed);
        let mut spki = SPKI_PREFIX.to_vec();
        spki.extend_from_slice(signing_key.verifying_key().as_bytes());
        let spki_sha256 = digest(&spki);
        let key_id = format!("receiver:{spki_sha256}");
        Ok(Self {
            seed,
            key_id,
            spki_sha256,
        })
    }

    fn trusted_public(&self) -> TrustedBootstrapKey {
        TrustedBootstrapKey {
            role: "authority-sidecar".to_owned(),
            key_id: self.key_id.clone(),
            spki_sha256: self.spki_sha256.clone(),
            raw_public_key: SigningKey::from_bytes(&self.seed)
                .verifying_key()
                .to_bytes(),
        }
    }

    fn spki_base64(&self) -> String {
        let signing_key = SigningKey::from_bytes(&self.seed);
        let mut spki = SPKI_PREFIX.to_vec();
        spki.extend_from_slice(signing_key.verifying_key().as_bytes());
        BASE64.encode(spki)
    }

    fn sign_envelope(
        &self,
        payload: &[u8],
        schema: V3Schema,
        tag: &str,
        role: &str,
        domain: &str,
    ) -> Result<Vec<u8>, WireError> {
        parse_v3_artifact_for_parity(payload, schema)?;
        let mut preimage = domain.as_bytes().to_vec();
        preimage.push(0);
        let length = u32::try_from(payload.len())
            .map_err(|_| failure("lifecycle signing payload exceeds u32"))?;
        preimage.extend_from_slice(&length.to_be_bytes());
        preimage.extend_from_slice(payload);
        let signing_key = SigningKey::from_bytes(&self.seed);
        let signature = signing_key.sign(&preimage);
        let envelope = json!({
            "schemaVersion": SINGLE_SIGNER_SCHEMA,
            "tag": "SingleSignerEnvelope",
            "innerPayloadSchemaVersion": schema.version(),
            "innerPayloadTag": tag,
            "signerRole": role,
            "signerKeyId": self.key_id,
            "signerSpkiSha256": self.spki_sha256,
            "payloadBase64": BASE64.encode(payload),
            "payloadSha256": digest(payload),
            "signatureBase64": BASE64.encode(signature.to_bytes()),
        });
        let bytes = canonical(&envelope);
        parse_v3_artifact_for_parity(&bytes, V3Schema::SingleSignerEnvelope)?;
        Ok(bytes)
    }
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

impl AuthorityContext {
    fn assert_current(&self) -> Result<(), WireError> {
        self.store_root.assert_live()?;
        self.receiver_lock.assert_identity_and_locks_held()?;
        verify_hardening_capability_evidence(
            &self.hardening,
            &self.store_root,
            &self.receiver_lock,
        )?;
        self.directories.assert_live()?;
        self.journals.assert_live()?;
        self.validity.assert_live(self.clock.as_ref())?;
        let (readiness_bytes, readiness_receipt, readiness_validity) = self
            .lifecycle
            .readiness
            .as_ref()
            .ok_or_else(|| failure("authority context has no retained readiness cut"))?;
        readiness_validity.assert_live(self.clock.as_ref())?;
        if self.revoked || self.lifecycle.revoked || self.lifecycle.phase != LifecyclePhase::Ready {
            return Err(failure(
                "authority context is not at the live readiness phase",
            ));
        }
        if readiness_receipt != &self.readiness_receipt
            || self.journals.replay(AUTHORITY_JOURNAL_ID)?.latest_receipt()
                != Some(&self.readiness_receipt)
        {
            return Err(failure(
                "authority readiness receipt is not the live authority head",
            ));
        }
        let readiness_envelope =
            parse_v3_artifact_for_parity(readiness_bytes, V3Schema::SingleSignerEnvelope)?;
        let readiness_payload = decode(&readiness_envelope, "payloadBase64", MAX_LIFECYCLE_BYTES)?;
        let readiness =
            parse_v3_artifact_for_parity(&readiness_payload, V3Schema::AuthorityReadiness)?;
        let enrollment = self
            .lifecycle
            .enrollment
            .as_ref()
            .ok_or_else(|| failure("authority context lost receiver enrollment"))?;
        let activation = self
            .lifecycle
            .activation
            .as_ref()
            .ok_or_else(|| failure("authority context lost process activation"))?;
        let freshness = self
            .lifecycle
            .freshness
            .as_ref()
            .ok_or_else(|| failure("authority context lost current freshness"))?;
        freshness.2.assert_live(self.clock.as_ref())?;
        let retained_public = self.receiver_secret.trusted_public();
        let lifecycle_public = self
            .lifecycle
            .receiver_key
            .as_ref()
            .ok_or_else(|| failure("authority context lost receiver public key"))?;
        if retained_public.key_id != lifecycle_public.key_id
            || retained_public.spki_sha256 != lifecycle_public.spki_sha256
            || retained_public.raw_public_key != lifecycle_public.raw_public_key
            || digest(&enrollment.0) != self.receiver_enrollment_digest
            || digest(&activation.0) != self.process_activation_digest
            || digest(&freshness.0) != self.freshness_head_digest
            || self.roots.admission_head_digest() != self.admission_head_digest
            || self.roots.volume_enrollment_head_digest() != self.volume_enrollment_head_digest
            || text(&readiness, "receiverEnrollmentDigest")? != self.receiver_enrollment_digest
            || text(&readiness, "processActivationDigest")? != self.process_activation_digest
            || text(&readiness, "currentFreshnessHeadDigest")? != self.freshness_head_digest
            || text(&readiness, "admissionHeadDigest")? != self.admission_head_digest
            || text(&readiness, "volumeEnrollmentHeadDigest")? != self.volume_enrollment_head_digest
            || field(&readiness, "receiverEnrollmentReceipt")? != &enrollment.1.to_embedded_value()
            || field(&readiness, "processActivationReceipt")? != &activation.1.to_embedded_value()
            || field(&readiness, "currentFreshnessHeadReceipt")? != &freshness.1.to_embedded_value()
        {
            return Err(failure("authority context retained lifecycle cut drift"));
        }
        let seal = self
            .lifecycle
            .recovery_seal
            .as_ref()
            .ok_or_else(|| failure("authority context lost recovery seal"))?;
        if field(&readiness, "recoverySealReceipt")? != &seal.to_embedded_value()
            || field(&readiness, "priorAuthorityReceipt")? != &seal.to_embedded_value()
        {
            return Err(failure("authority context readiness/seal cut drift"));
        }
        for (axis, journal_id) in [
            ("episodes", EPISODE_JOURNAL_ID),
            ("commands", COMMAND_JOURNAL_ID),
            ("audit", AUDIT_JOURNAL_ID),
        ] {
            let receipt = self.journals.replay(journal_id)?.latest_receipt();
            let supplied = field(&readiness, &format!("{axis}Receipt"))?;
            if !(matches!(receipt, Some(value) if supplied == &value.to_embedded_value())
                || receipt.is_none() && supplied.is_null())
            {
                return Err(failure("authority context readiness journal receipt drift"));
            }
            verify_journal_head_binding(
                field(&readiness, &format!("{axis}Head"))?,
                journal_id,
                receipt,
            )?;
        }
        verify_journal_head_binding(
            field(&readiness, "authorityHead")?,
            AUTHORITY_JOURNAL_ID,
            Some(seal),
        )?;
        if field(&readiness, "authorityReceipt")? != &seal.to_embedded_value() {
            return Err(failure(
                "authority context readiness authority predecessor drift",
            ));
        }
        Ok(())
    }

    fn authority_cut(&self) -> Result<AuthorityUse<'_>, WireError> {
        self.assert_current()?;
        Ok(AuthorityUse { context: self })
    }
}

struct AuthorityUse<'a> {
    context: &'a AuthorityContext,
}

impl AuthorityUse<'_> {
    fn receiver_enrollment_digest(&self) -> &str {
        &self.context.receiver_enrollment_digest
    }

    fn process_activation_digest(&self) -> &str {
        &self.context.process_activation_digest
    }

    fn freshness_head_digest(&self) -> &str {
        &self.context.freshness_head_digest
    }

    fn admission_head_digest(&self) -> &str {
        &self.context.admission_head_digest
    }

    fn volume_enrollment_head_digest(&self) -> &str {
        &self.context.volume_enrollment_head_digest
    }

    fn readiness_receipt(&self) -> &StoreAppendReceipt {
        &self.context.readiness_receipt
    }
}

struct AuthorityReady {
    context: AuthorityContext,
}

impl AuthorityReady {
    fn use_authority(&self) -> Result<AuthorityUse<'_>, WireError> {
        self.context.authority_cut()
    }
}

struct AuthorityLifecycleAdapter {
    roots: VerifiedAuthorityAnchors,
    hardening: InheritedFdProcessHardeningProof,
    store_root: VerifiedStoreDirectory,
    receiver_lock: ReceiverLockGuard,
    directories: FixedDirectoryCapabilities,
    journals: StoreJournals,
    lifecycle: ReplayedLifecycle,
    receiver_secret: Option<ReceiverSecret>,
    recovery: Option<RecoveryExecution>,
    clock: Box<dyn TrustedMonotonicClock + Send + Sync>,
}

impl AuthorityLifecycleAdapter {
    /// Production cannot call this until a native host-bootstrap verifier can construct `VerifiedAuthorityAnchors` from the fixed trust roots.
    fn bootstrap_unavailable_boundary(
        roots: VerifiedAuthorityAnchors,
        hardening: InheritedFdProcessHardeningProof,
        clock: Box<dyn TrustedMonotonicClock + Send + Sync>,
    ) -> Result<Self, WireError> {
        let store_root = VerifiedStoreDirectory::open(Path::new(STORE_ROOT))?;
        Self::bootstrap_with_store(
            roots,
            hardening,
            clock,
            store_root,
            RequiredStoreOwner {
                uid: 65_532,
                gid: 65_532,
            },
        )
    }

    #[cfg(test)]
    fn bootstrap_for_test(
        roots: VerifiedAuthorityAnchors,
        hardening: InheritedFdProcessHardeningProof,
        clock: Box<dyn TrustedMonotonicClock + Send + Sync>,
        test_root: TestStoreRoot,
    ) -> Result<Self, WireError> {
        let store_root = VerifiedStoreDirectory::open(&test_root.path)?;
        Self::bootstrap_with_store(roots, hardening, clock, store_root, test_root.owner)
    }

    fn bootstrap_with_store(
        roots: VerifiedAuthorityAnchors,
        hardening: InheritedFdProcessHardeningProof,
        clock: Box<dyn TrustedMonotonicClock + Send + Sync>,
        store_root: VerifiedStoreDirectory,
        owner: RequiredStoreOwner,
    ) -> Result<Self, WireError> {
        let hello = parse_v3_artifact_for_parity(
            roots.pre_lock_session_hello_bytes(),
            V3Schema::PreLockSessionHello,
        )?;
        verify_bootstrap_exactness(&roots, &hardening, &hello)?;
        let receiver_lock = ReceiverLockGuard::acquire(&store_root, owner)?;
        receiver_lock.assert_identity_and_locks_held()?;
        verify_hardening_capability_evidence(&hardening, &store_root, &receiver_lock)?;
        let directories = FixedDirectoryCapabilities::open(&store_root, owner)?;
        directories.assert_live()?;
        let journals = StoreJournals::open(&store_root)?;
        let lifecycle = replay_authority_lifecycle(journals.replay(AUTHORITY_JOURNAL_ID)?, &roots)?;
        if let Some((_, _, validity)) = lifecycle.readiness.as_ref() {
            validity.assert_live(clock.as_ref())?;
        }
        Ok(Self {
            roots,
            hardening,
            store_root,
            receiver_lock,
            directories,
            journals,
            lifecycle,
            receiver_secret: None,
            recovery: None,
            clock,
        })
    }

    fn assert_runtime_capabilities(&self) -> Result<(), WireError> {
        self.receiver_lock.assert_identity_and_locks_held()?;
        self.directories.assert_live()
    }

    fn begin_receiver_enrollment(&mut self) -> Result<EnrollmentPublicMaterial<'_>, WireError> {
        self.assert_runtime_capabilities()?;
        if !matches!(
            self.lifecycle.phase,
            LifecyclePhase::GenesisProof | LifecyclePhase::Superseded
        ) {
            return Err(failure("receiver enrollment is not the next lifecycle cut"));
        }
        self.receiver_secret = Some(ReceiverSecret::generate()?);
        let secret = self
            .receiver_secret
            .as_ref()
            .expect("receiver secret was just installed");
        Ok(EnrollmentPublicMaterial {
            key_id: &secret.key_id,
            spki_sha256: &secret.spki_sha256,
            spki_base64: secret.spki_base64(),
        })
    }

    fn append_host_lifecycle_envelope(
        &mut self,
        kind: AuthorityRecordKind,
        envelope_bytes: &[u8],
    ) -> Result<StoreAppendReceipt, WireError> {
        let parsed = self.verify_lifecycle_envelope(kind, envelope_bytes)?;
        verify_lifecycle_join(&self.roots, &self.hardening, kind, &parsed)?;
        if kind == AuthorityRecordKind::ReceiverEnrollment {
            let expected = self
                .receiver_secret
                .as_ref()
                .ok_or_else(|| failure("enrollment cannot precede private key generation"))?;
            let public = receiver_key_from_enrollment(&parsed)?;
            if public.key_id != expected.key_id
                || public.spki_sha256 != expected.spki_sha256
                || public.raw_public_key
                    != SigningKey::from_bytes(&expected.seed)
                        .verifying_key()
                        .to_bytes()
            {
                return Err(failure(
                    "host enrollment does not bind the generated receiver key",
                ));
            }
        }
        if kind == AuthorityRecordKind::VolumeEnrollmentHeadAcknowledged
            && field(&parsed, "everEnrolled")? != &Value::Bool(true)
        {
            return Err(failure("volume acknowledgment is not everEnrolled:true"));
        }
        self.append_wrapped(kind, envelope_bytes)
    }

    fn append_sidecar_lifecycle_payload(
        &mut self,
        kind: AuthorityRecordKind,
        payload_bytes: &[u8],
    ) -> Result<StoreAppendReceipt, WireError> {
        if !matches!(
            kind,
            AuthorityRecordKind::StoreReplayHeadReceipt | AuthorityRecordKind::AuthorityReadiness
        ) {
            return Err(failure(
                "sidecar signing is closed to typed lifecycle artifacts",
            ));
        }
        let parsed = parse_v3_artifact_for_parity(payload_bytes, kind.schema())?;
        verify_lifecycle_join(&self.roots, &self.hardening, kind, &parsed)?;
        ValidityWindow::from_payload(&parsed)?.assert_live(self.clock.as_ref())?;
        let secret = self
            .receiver_secret
            .as_ref()
            .ok_or_else(|| failure("sidecar lifecycle signing has no live receiver seed"))?;
        let (role, domain) = kind
            .signer()
            .expect("sidecar lifecycle kind has signer mapping");
        let envelope =
            secret.sign_envelope(payload_bytes, kind.schema(), kind.tag(), role, domain)?;
        ValidityWindow::from_payload(&parsed)?.assert_live(self.clock.as_ref())?;
        self.append_wrapped(kind, &envelope)
    }

    fn verify_lifecycle_envelope(
        &self,
        kind: AuthorityRecordKind,
        envelope: &[u8],
    ) -> Result<Value, WireError> {
        let keys = supplied_keys(
            &self.roots,
            self.receiver_secret
                .as_ref()
                .map(ReceiverSecret::trusted_public)
                .as_ref(),
        );
        if let Some((role, domain)) = kind.signer() {
            verify_single_signer_envelope_against_supplied_keys(
                envelope,
                kind.schema(),
                kind.tag(),
                role,
                domain,
                &keys,
            )?;
        } else if let Some(domain) = kind.dual_domain() {
            verify_dual_signer_envelope_against_supplied_keys(
                envelope,
                kind.schema(),
                kind.tag(),
                domain,
                &keys,
            )?;
        } else {
            return Err(failure("unsigned lifecycle artifact is not accepted here"));
        }
        let envelope_value = parse_v3_artifact_for_parity(
            envelope,
            if kind.encoding() == "DualSignerEnvelope" {
                V3Schema::DualSignerEnvelope
            } else {
                V3Schema::SingleSignerEnvelope
            },
        )?;
        let payload = decode(&envelope_value, "payloadBase64", MAX_LIFECYCLE_BYTES)?;
        let payload = parse_v3_artifact_for_parity(&payload, kind.schema())?;
        if payload.get("notBefore").is_some() {
            ValidityWindow::from_payload(&payload)?.assert_live(self.clock.as_ref())?;
        }
        Ok(payload)
    }

    fn append_wrapped(
        &mut self,
        kind: AuthorityRecordKind,
        encoded_payload: &[u8],
    ) -> Result<StoreAppendReceipt, WireError> {
        let prior = self.current_authority_receipt_value()?;
        let wrapper = json!({
            "schemaVersion": AUTHORITY_RECORD_SCHEMA,
            "recordKind": kind.wire_name(),
            "payloadEncoding": kind.encoding(),
            "payloadSchemaVersion": kind.schema().version(),
            "payloadTag": kind.tag(),
            "payloadBytesBase64": BASE64.encode(encoded_payload),
            "payloadByteLength": encoded_payload.len().to_string(),
            "payloadSha256": digest(encoded_payload),
            "priorAuthorityReceipt": prior,
        });
        let bytes = canonical(&wrapper);
        self.append_wrapped_record(kind, encoded_payload, &bytes)
    }

    fn append_wrapped_record(
        &mut self,
        kind: AuthorityRecordKind,
        encoded_payload: &[u8],
        wrapper_bytes: &[u8],
    ) -> Result<StoreAppendReceipt, WireError> {
        self.assert_runtime_capabilities()?;
        let expected_phase = self.lifecycle.phase.transition(kind)?;
        let expected_prior = self.current_authority_receipt_value()?;
        let wrapper = parse_v3_artifact_for_parity(wrapper_bytes, V3Schema::AuthorityRecord)?;
        let wrapped_prior = field(&wrapper, "priorAuthorityReceipt")?;
        if wrapped_prior != &expected_prior {
            return Err(failure(
                "authority wrapper does not name its immediate prior receipt",
            ));
        }
        let receiver = self
            .receiver_secret
            .as_ref()
            .map(ReceiverSecret::trusted_public);
        let parsed_record = parse_authority_record(wrapper_bytes, &self.roots, receiver.as_ref())?;
        if parsed_record.kind != kind || parsed_record.encoded_payload != encoded_payload {
            return Err(failure(
                "authority wrapper inner payload differs from the append input",
            ));
        }
        if let Some(inner_prior) = parsed_record.inner.get("priorAuthorityReceipt")
            && inner_prior != wrapped_prior
        {
            return Err(failure(
                "lifecycle inner prior receipt disagrees with its authority wrapper",
            ));
        }
        let receipt = self.journals.append(
            AUTHORITY_JOURNAL_ID,
            wrapper_bytes,
            V3Schema::AuthorityRecord,
        )?;
        self.lifecycle.phase = expected_phase;
        match kind {
            AuthorityRecordKind::NoPriorEnrollment | AuthorityRecordKind::ReceiverSuperseded => {
                self.lifecycle.current_start = Some(kind);
                self.lifecycle.current_start_payload = Some(parsed_record.inner);
            }
            AuthorityRecordKind::ReceiverEnrollment => {
                self.lifecycle.receiver_key = receiver;
                self.lifecycle.enrollment = Some((encoded_payload.to_vec(), receipt.clone()));
            }
            AuthorityRecordKind::StoreReplayHeadReceipt => {
                self.lifecycle.store_replay = Some((encoded_payload.to_vec(), receipt.clone()));
            }
            AuthorityRecordKind::VolumeEnrollmentHeadAcknowledged => {
                self.lifecycle.volume_acknowledgement =
                    Some((encoded_payload.to_vec(), receipt.clone()));
            }
            AuthorityRecordKind::ProcessActivation => {
                self.lifecycle.activation = Some((encoded_payload.to_vec(), receipt.clone()));
            }
            AuthorityRecordKind::FreshnessHead => {
                let parsed = self.verify_lifecycle_envelope(kind, encoded_payload)?;
                let validity = ValidityWindow::from_payload(&parsed)?;
                validity.assert_live(self.clock.as_ref())?;
                self.lifecycle.freshness =
                    Some((encoded_payload.to_vec(), receipt.clone(), validity));
            }
            AuthorityRecordKind::SafePrefixRecoveryCompleted => {
                self.lifecycle.recovery_seal = Some(receipt.clone());
            }
            AuthorityRecordKind::AuthorityReadiness => {
                let envelope =
                    parse_v3_artifact_for_parity(encoded_payload, V3Schema::SingleSignerEnvelope)?;
                let readiness_bytes = decode(&envelope, "payloadBase64", MAX_LIFECYCLE_BYTES)?;
                let readiness =
                    parse_v3_artifact_for_parity(&readiness_bytes, V3Schema::AuthorityReadiness)?;
                let validity = ValidityWindow::from_payload(&readiness)?;
                validity.assert_live(self.clock.as_ref())?;
                self.lifecycle.readiness =
                    Some((encoded_payload.to_vec(), receipt.clone(), validity));
            }
            AuthorityRecordKind::Revocation => {
                self.lifecycle.revoked = true;
                self.lifecycle.readiness = None;
            }
        }
        Ok(receipt)
    }

    fn begin_recovery(&mut self, plan: RecoveryPlan) -> Result<(), WireError> {
        self.assert_runtime_capabilities()?;
        if self.lifecycle.phase != LifecyclePhase::Fresh {
            return Err(failure(
                "recovery cannot begin before a current freshness head",
            ));
        }
        self.lifecycle
            .freshness
            .as_ref()
            .ok_or_else(|| failure("fresh lifecycle phase has no freshness evidence"))?
            .2
            .assert_live(self.clock.as_ref())?;
        if self.recovery.is_some() {
            return Err(failure("a recovery plan is already active"));
        }
        plan.assert_initial_cut(&self.journals, &self.lifecycle, &self.roots)?;
        self.recovery = Some(RecoveryExecution::append_plan(plan, &mut self.journals)?);
        Ok(())
    }

    fn execute_next_recovery_repair(
        &mut self,
        intent_bytes: &[u8],
    ) -> Result<PerformedRepair, WireError> {
        self.assert_runtime_capabilities()?;
        self.lifecycle
            .freshness
            .as_ref()
            .ok_or_else(|| failure("recovery intent lacks current freshness"))?
            .2
            .assert_live(self.clock.as_ref())?;
        let activation_digest = digest(
            &self
                .lifecycle
                .activation
                .as_ref()
                .ok_or_else(|| failure("repair intent lacks process activation"))?
                .0,
        );
        self.recovery
            .as_mut()
            .ok_or_else(|| failure("repair intent has no active recovery plan"))?
            .execute_intent(
                intent_bytes,
                &mut self.journals,
                &self.directories,
                &activation_digest,
                &self.lifecycle,
                &self.roots,
            )
    }

    fn append_recovery_completion(
        &mut self,
        bytes: &[u8],
        performed: &PerformedRepair,
    ) -> Result<StoreAppendReceipt, WireError> {
        self.assert_runtime_capabilities()?;
        self.lifecycle
            .freshness
            .as_ref()
            .ok_or_else(|| failure("recovery completion lacks current freshness"))?
            .2
            .assert_live(self.clock.as_ref())?;
        self.recovery
            .as_mut()
            .ok_or_else(|| failure("repair completion has no active recovery plan"))?
            .append_completion(bytes, performed, &mut self.journals)
    }

    fn append_recovery_inventory(&mut self, bytes: &[u8]) -> Result<StoreAppendReceipt, WireError> {
        self.assert_runtime_capabilities()?;
        self.lifecycle
            .freshness
            .as_ref()
            .ok_or_else(|| failure("recovery inventory lacks current freshness"))?
            .2
            .assert_live(self.clock.as_ref())?;
        self.recovery
            .as_mut()
            .ok_or_else(|| failure("recovery inventory has no active recovery plan"))?
            .append_inventory(bytes, &mut self.journals, &self.directories)
    }

    fn append_recovery_seal(&mut self, bytes: &[u8]) -> Result<StoreAppendReceipt, WireError> {
        self.assert_runtime_capabilities()?;
        let recovery = self
            .recovery
            .as_ref()
            .ok_or_else(|| failure("recovery seal has no active recovery plan"))?;
        if !recovery.is_complete() {
            return Err(failure("recovery seal precedes completion or inventory"));
        }
        let seal = parse_v3_artifact_for_parity(bytes, V3Schema::SafePrefixRecoveryCompleted)?;
        let prior = self
            .journals
            .replay(AUTHORITY_JOURNAL_ID)?
            .latest_receipt()
            .ok_or_else(|| failure("recovery seal lacks prior authority receipt"))?;
        let final_audit = self
            .journals
            .replay(AUDIT_JOURNAL_ID)?
            .latest_receipt()
            .ok_or_else(|| failure("recovery seal lacks final audit receipt"))?;
        if field(&seal, "priorAuthorityReceipt")? != &prior.to_embedded_value()
            || field(&seal, "finalAuditReceipt")? != &final_audit.to_embedded_value()
            || field(&seal, "recoveryPlanReceipt")? != &recovery.plan_receipt.to_embedded_value()
            || text(&seal, "pendingRepairCount")? != "0"
            || field(&seal, "noPendingRepairs")? != &Value::Bool(true)
            || text(&seal, "campaignId")? != self.roots.campaign_id()
            || text(&seal, "pvcUid")? != self.roots.pvc_uid()
            || text(&seal, "volumeHandle")? != self.roots.volume_handle()
            || canonical_decimal(text(&seal, "volumeGeneration")?, "volumeGeneration")?
                != self.roots.volume_generation()
            || text(&seal, "volumeEnrollmentHeadDigest")?
                != self.roots.volume_enrollment_head_digest()
        {
            return Err(failure(
                "recovery seal does not bind the completed safe prefix",
            ));
        }
        verify_journal_head_binding(
            field(&seal, "finalEpisodesHead")?,
            EPISODE_JOURNAL_ID,
            self.journals.replay(EPISODE_JOURNAL_ID)?.latest_receipt(),
        )?;
        verify_journal_head_binding(
            field(&seal, "finalCommandsHead")?,
            COMMAND_JOURNAL_ID,
            self.journals.replay(COMMAND_JOURNAL_ID)?.latest_receipt(),
        )?;
        let enrollment = self
            .lifecycle
            .enrollment
            .as_ref()
            .ok_or_else(|| failure("recovery seal lacks current enrollment"))?;
        let activation = self
            .lifecycle
            .activation
            .as_ref()
            .ok_or_else(|| failure("recovery seal lacks current activation"))?;
        let freshness = self
            .lifecycle
            .freshness
            .as_ref()
            .ok_or_else(|| failure("recovery seal lacks current freshness"))?;
        freshness.2.assert_live(self.clock.as_ref())?;
        if text(&seal, "newReceiverEnrollmentDigest")? != digest(&enrollment.0)
            || text(&seal, "newProcessActivationDigest")? != digest(&activation.0)
        {
            return Err(failure("recovery seal activation/enrollment digest drift"));
        }
        let start_payload = self
            .lifecycle
            .current_start_payload
            .as_ref()
            .ok_or_else(|| failure("recovery seal lacks lifecycle start payload"))?;
        match self.lifecycle.current_start {
            Some(AuthorityRecordKind::NoPriorEnrollment) => {
                if !field(&seal, "oldReceiverEnrollmentDigest")?.is_null()
                    || !field(&seal, "oldProcessActivationDigest")?.is_null()
                {
                    return Err(failure(
                        "genesis recovery seal invents old authority digests",
                    ));
                }
            }
            Some(AuthorityRecordKind::ReceiverSuperseded) => {
                if field(&seal, "oldReceiverEnrollmentDigest")?
                    != field(start_payload, "oldReceiverEnrollmentDigest")?
                    || field(&seal, "oldProcessActivationDigest")?
                        != field(start_payload, "oldProcessActivationDigest")?
                {
                    return Err(failure(
                        "replacement recovery seal old authority digest drift",
                    ));
                }
            }
            _ => return Err(failure("recovery seal lifecycle start kind is invalid")),
        }
        let completion_vector = Value::Array(recovery.completion_entries.clone());
        if canonical_decimal(
            text(&seal, "orderedRepairCompletionCount")?,
            "orderedRepairCompletionCount",
        )? != recovery.completion_entries.len() as u64
            || recovery.completion_entries.len() != recovery.plan.repairs.len()
            || text(&seal, "orderedRepairCompletionVectorDigest")?
                != domain_digest(
                    "cortexkit-chaos-aimock-repair-completion-vector/v1",
                    &completion_vector,
                )?
        {
            return Err(failure("recovery seal ordered completion vector drift"));
        }
        for (category, field_name) in [
            ("ImmutableBundles", "immutableBundlesInventoryReceipt"),
            ("IngressBodies", "ingressBodiesInventoryReceipt"),
            ("HandlerClosures", "handlerClosuresInventoryReceipt"),
            ("EpisodeBoundaries", "episodeBoundariesInventoryReceipt"),
        ] {
            if field(&seal, field_name)?
                != &recovery
                    .inventories
                    .get(category)
                    .ok_or_else(|| failure("recovery seal omits an inventory category"))?
                    .0
                    .to_embedded_value()
            {
                return Err(failure("recovery seal inventory receipt drift"));
            }
        }
        verify_seal_prerequisites(
            field(&seal, "authorityPrerequisiteVector")?,
            recovery,
            self.lifecycle.current_start,
            &self.journals,
            &self.lifecycle,
            &self.roots,
        )?;
        verify_seal_summaries(&seal, recovery, &self.journals)?;
        self.append_wrapped(AuthorityRecordKind::SafePrefixRecoveryCompleted, bytes)
    }

    fn finish_readiness(mut self, payload: &[u8]) -> Result<AuthorityReady, WireError> {
        self.receiver_lock.assert_identity_and_locks_held()?;
        self.directories.assert_live()?;
        if self.lifecycle.phase != LifecyclePhase::RecoverySealed {
            return Err(failure(
                "AuthorityReady cannot exist before the recovery seal",
            ));
        }
        let readiness = parse_v3_artifact_for_parity(payload, V3Schema::AuthorityReadiness)?;
        let validity = ValidityWindow::from_payload(&readiness)?;
        validity.assert_live(self.clock.as_ref())?;
        let seal = self
            .lifecycle
            .recovery_seal
            .as_ref()
            .ok_or_else(|| failure("readiness has no observed recovery seal"))?;
        let enrollment = self
            .lifecycle
            .enrollment
            .as_ref()
            .ok_or_else(|| failure("readiness has no receiver enrollment"))?;
        let activation = self
            .lifecycle
            .activation
            .as_ref()
            .ok_or_else(|| failure("readiness has no process activation"))?;
        let volume_acknowledgement = self
            .lifecycle
            .volume_acknowledgement
            .as_ref()
            .ok_or_else(|| failure("readiness has no volume acknowledgement"))?;
        let freshness = self
            .lifecycle
            .freshness
            .as_ref()
            .ok_or_else(|| failure("readiness has no freshness head"))?;
        let freshness_envelope =
            parse_v3_artifact_for_parity(&freshness.0, V3Schema::SingleSignerEnvelope)?;
        let freshness_payload = decode(&freshness_envelope, "payloadBase64", MAX_LIFECYCLE_BYTES)?;
        let freshness_payload =
            parse_v3_artifact_for_parity(&freshness_payload, V3Schema::FreshnessHead)?;
        if field(&readiness, "recoverySealReceipt")? != &seal.to_embedded_value()
            || field(&readiness, "priorAuthorityReceipt")? != &seal.to_embedded_value()
            || text(&readiness, "receiverEnrollmentDigest")? != digest(&enrollment.0)
            || field(&readiness, "receiverEnrollmentReceipt")? != &enrollment.1.to_embedded_value()
            || text(&readiness, "processActivationDigest")? != digest(&activation.0)
            || field(&readiness, "processActivationReceipt")? != &activation.1.to_embedded_value()
            || text(&readiness, "currentFreshnessHeadDigest")? != digest(&freshness.0)
            || field(&readiness, "currentFreshnessHeadReceipt")? != &freshness.1.to_embedded_value()
            || field(&readiness, "eadAdmission")? != field(&freshness_payload, "eadAdmission")?
            || text(&readiness, "admissionHeadDigest")? != self.roots.admission_head_digest()
            || text(&readiness, "volumeEnrollmentHeadDigest")?
                != self.roots.volume_enrollment_head_digest()
            || canonical_bytes(field(&readiness, "signedVolumeHeadEnvelopeBytes")?)?
                != volume_acknowledgement.0
            || text(&readiness, "signedVolumeHeadEnvelopeSha256")?
                != digest(&volume_acknowledgement.0)
        {
            return Err(failure("readiness does not bind the current lifecycle cut"));
        }
        verify_lifecycle_head_vector(&readiness, &self.journals)?;
        let receiver_enrollment_digest = digest(&enrollment.0);
        let process_activation_digest = digest(&activation.0);
        let freshness_head_digest = digest(&freshness.0);
        let receipt = self
            .append_sidecar_lifecycle_payload(AuthorityRecordKind::AuthorityReadiness, payload)?;
        let secret = self
            .receiver_secret
            .take()
            .ok_or_else(|| failure("readiness has no live receiver seed"))?;
        let admission_head_digest = self.roots.admission_head_digest().to_owned();
        let volume_enrollment_head_digest = self.roots.volume_enrollment_head_digest().to_owned();
        let context = AuthorityContext {
            receiver_secret: secret,
            roots: self.roots,
            hardening: self.hardening,
            store_root: self.store_root,
            receiver_lock: self.receiver_lock,
            directories: self.directories,
            journals: self.journals,
            lifecycle: self.lifecycle,
            clock: self.clock,
            receiver_enrollment_digest,
            process_activation_digest,
            freshness_head_digest,
            admission_head_digest,
            volume_enrollment_head_digest,
            readiness_receipt: receipt,
            validity,
            revoked: false,
        };
        context.assert_current()?;
        Ok(AuthorityReady { context })
    }

    fn current_authority_receipt_value(&self) -> Result<Value, WireError> {
        Ok(self
            .journals
            .replay(AUTHORITY_JOURNAL_ID)?
            .latest_receipt()
            .map(StoreAppendReceipt::to_embedded_value)
            .unwrap_or(Value::Null))
    }
}

fn verify_lifecycle_head_vector(
    payload: &Value,
    journals: &StoreJournals,
) -> Result<(), WireError> {
    for (axis, journal_id) in [
        ("authority", AUTHORITY_JOURNAL_ID),
        ("episodes", EPISODE_JOURNAL_ID),
        ("commands", COMMAND_JOURNAL_ID),
        ("audit", AUDIT_JOURNAL_ID),
    ] {
        let receipt = journals.replay(journal_id)?.latest_receipt();
        let supplied_receipt = field(payload, &format!("{axis}Receipt"))?;
        match receipt {
            Some(receipt) if supplied_receipt == &receipt.to_embedded_value() => {}
            None if supplied_receipt.is_null() => {}
            _ => return Err(failure("lifecycle head vector receipt drift")),
        }
        verify_journal_head_binding(field(payload, &format!("{axis}Head"))?, journal_id, receipt)?;
    }
    Ok(())
}

fn authority_encoded_payload(frame: &ObservedFrame) -> Result<Vec<u8>, WireError> {
    if frame.schema != V3Schema::AuthorityRecord {
        return Err(failure(
            "authority prerequisite receipt is not an authority record",
        ));
    }
    decode(&frame.value, "payloadBytesBase64", MAX_LIFECYCLE_BYTES)
}

fn canonical_bytes(value: &Value) -> Result<Vec<u8>, WireError> {
    decode(value, "bytesBase64", 16 * 1024 * 1024)
}

fn verified_bound_artifact_bytes(
    artifact: &Value,
    expected_kind: &str,
    expected_schema: V3Schema,
) -> Result<Vec<u8>, WireError> {
    let bytes = canonical_bytes(field(artifact, "exactBytes")?)?;
    if text(artifact, "artifactKind")? != expected_kind
        || text(artifact, "artifactSchemaVersion")? != expected_schema.version()
        || text(artifact, "artifactSha256")? != digest(&bytes)
    {
        return Err(failure("bound authority artifact kind/schema/digest drift"));
    }
    Ok(bytes)
}

fn verify_prerequisite_evidence(
    prerequisite: &Value,
    selected_receipt: &Value,
    journals: &StoreJournals,
    lifecycle: &ReplayedLifecycle,
    roots: &VerifiedAuthorityAnchors,
) -> Result<(), WireError> {
    if canonical_decimal(
        text(prerequisite, "volumeGeneration")?,
        "prerequisite volumeGeneration",
    )? != roots.volume_generation()
        || text(prerequisite, "volumeEnrollmentHeadDigest")?
            != roots.volume_enrollment_head_digest()
    {
        return Err(failure("authority prerequisite volume cut drift"));
    }
    let frame = frame_for_receipt(journals, selected_receipt)
        .ok_or_else(|| failure("authority prerequisite receipt is absent from replay"))?;
    let encoded = authority_encoded_payload(frame)?;
    let (receipt_value, exact_bytes, expected_kind) = match text(prerequisite, "tag")? {
        "SignedVolumeHeadAcknowledgement" => (
            field(prerequisite, "authorityReceipt")?,
            canonical_bytes(field(prerequisite, "signedVolumeHeadBytes")?)?,
            "VolumeEnrollmentHeadAcknowledged",
        ),
        "NoPriorEnrollmentProof" => (
            field(prerequisite, "authorityReceipt")?,
            canonical_bytes(field(prerequisite, "exactProofBytes")?)?,
            "NoPriorEnrollment",
        ),
        "ReceiverSuperseded" => (
            field(prerequisite, "authorityReceipt")?,
            canonical_bytes(field(prerequisite, "supersessionBytes")?)?,
            "ReceiverSuperseded",
        ),
        "OldActivationRevocation" => {
            let artifact = field(prerequisite, "revocation")?;
            (
                field(artifact, "storeReceipt")?,
                verified_bound_artifact_bytes(
                    artifact,
                    "ActivationRevocation",
                    V3Schema::Revocation,
                )?,
                "Revocation",
            )
        }
        "OldSidecarDeath" | "OldBunDeath" | "ReceiverLockRelease" => {
            let component = field(prerequisite, "component")?;
            (
                field(component, "supersessionReceipt")?,
                canonical_bytes(field(component, "supersessionBytes")?)?,
                "ReceiverSuperseded",
            )
        }
        "NewReceiverEnrollment" => {
            let artifact = field(prerequisite, "enrollment")?;
            (
                field(artifact, "storeReceipt")?,
                verified_bound_artifact_bytes(
                    artifact,
                    "ReceiverEnrollment",
                    V3Schema::ReceiverEnrollment,
                )?,
                "ReceiverEnrollment",
            )
        }
        "NewProcessActivation" => {
            let artifact = field(prerequisite, "activation")?;
            (
                field(artifact, "storeReceipt")?,
                verified_bound_artifact_bytes(
                    artifact,
                    "ProcessActivation",
                    V3Schema::ProcessActivation,
                )?,
                "ProcessActivation",
            )
        }
        "CurrentFreshnessHead" => {
            let artifact = field(prerequisite, "freshness")?;
            (
                field(artifact, "storeReceipt")?,
                verified_bound_artifact_bytes(artifact, "FreshnessHead", V3Schema::FreshnessHead)?,
                "FreshnessHead",
            )
        }
        "CurrentAdmissionHead" => {
            let acknowledgement = field(prerequisite, "authorityAcknowledgementReceipt")?;
            let acknowledgement_kind = text(prerequisite, "acknowledgementRecordKind")?;
            let current_receipt = match acknowledgement_kind {
                "ProcessActivation" => lifecycle.activation.as_ref().map(|value| &value.1),
                "FreshnessHead" => lifecycle.freshness.as_ref().map(|value| &value.1),
                _ => None,
            };
            if acknowledgement != selected_receipt
                || text(&frame.value, "recordKind")? != acknowledgement_kind
                || !current_receipt
                    .is_some_and(|receipt| selected_receipt == &receipt.to_embedded_value())
            {
                return Err(failure("current admission acknowledgement receipt drift"));
            }
            let envelope = parse_v3_artifact_for_parity(&encoded, V3Schema::SingleSignerEnvelope)?;
            let inner = decode(&envelope, "payloadBase64", MAX_LIFECYCLE_BYTES)?;
            let schema = V3Schema::from_version(text(&envelope, "innerPayloadSchemaVersion")?)
                .ok_or_else(|| failure("admission acknowledgement schema is unknown"))?;
            let inner = parse_v3_artifact_for_parity(&inner, schema)?;
            if field(&inner, "eadAdmission")? != field(prerequisite, "admission")? {
                return Err(failure(
                    "current admission binding differs from authority replay",
                ));
            }
            return Ok(());
        }
        "CurrentVolumeEnrollment" => (
            field(prerequisite, "authorityAcknowledgementReceipt")?,
            canonical_bytes(field(prerequisite, "signedVolumeHeadBytes")?)?,
            "VolumeEnrollmentHeadAcknowledged",
        ),
        _ => return Err(failure("unknown authority prerequisite evidence tag")),
    };
    let repeated_digest_field = match text(prerequisite, "tag")? {
        "SignedVolumeHeadAcknowledgement" | "CurrentVolumeEnrollment" => {
            Some("signedVolumeHeadSha256")
        }
        "NoPriorEnrollmentProof" => Some("proofSha256"),
        "ReceiverSuperseded" => Some("supersessionSha256"),
        _ => None,
    };
    if repeated_digest_field.is_some_and(|name| {
        prerequisite.get(name).and_then(Value::as_str) != Some(digest(&exact_bytes).as_str())
    }) {
        return Err(failure("authority prerequisite repeated digest drift"));
    }
    if receipt_value != selected_receipt
        || encoded != exact_bytes
        || text(&frame.value, "recordKind")? != expected_kind
    {
        return Err(failure(
            "authority prerequisite exact bytes/receipt/record kind drift",
        ));
    }
    match text(prerequisite, "tag")? {
        "NewReceiverEnrollment"
            if !lifecycle
                .enrollment
                .as_ref()
                .is_some_and(|value| selected_receipt == &value.1.to_embedded_value()) =>
        {
            return Err(failure("prerequisite enrollment is not current"));
        }
        "NewProcessActivation"
            if !lifecycle
                .activation
                .as_ref()
                .is_some_and(|value| selected_receipt == &value.1.to_embedded_value()) =>
        {
            return Err(failure("prerequisite activation is not current"));
        }
        "CurrentFreshnessHead"
            if !lifecycle
                .freshness
                .as_ref()
                .is_some_and(|value| selected_receipt == &value.1.to_embedded_value()) =>
        {
            return Err(failure("prerequisite freshness is not current"));
        }
        _ => {}
    }
    Ok(())
}

fn verify_seal_prerequisites(
    value: &Value,
    recovery: &RecoveryExecution,
    current_start: Option<AuthorityRecordKind>,
    journals: &StoreJournals,
    lifecycle: &ReplayedLifecycle,
    roots: &VerifiedAuthorityAnchors,
) -> Result<(), WireError> {
    let entries = value
        .as_array()
        .ok_or_else(|| failure("seal authorityPrerequisiteVector must be an array"))?;
    let expected_tags: &[&str] = match current_start {
        Some(AuthorityRecordKind::NoPriorEnrollment) => &[
            "SignedVolumeHeadAcknowledgement",
            "NoPriorEnrollmentProof",
            "NewReceiverEnrollment",
            "NewProcessActivation",
            "CurrentFreshnessHead",
            "CurrentAdmissionHead",
            "CurrentVolumeEnrollment",
        ],
        Some(AuthorityRecordKind::ReceiverSuperseded) => &[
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
            return Err(failure(
                "recovery seal has no current genesis/supersession start",
            ));
        }
    };
    if entries.len() != expected_tags.len() {
        return Err(failure("seal authority prerequisite cardinality drift"));
    }
    let planned = recovery
        .plan
        .repairs
        .iter()
        .filter(|repair| repair.kind == "ReconcileAuthorityPrerequisite")
        .map(|repair| field(field(&repair.element, "targetIdentity")?, "prerequisite").cloned())
        .collect::<Result<Vec<_>, WireError>>()?;
    if planned.len() != entries.len() {
        return Err(failure(
            "seal prerequisites differ from the complete recovery plan",
        ));
    }
    for ((entry, expected_tag), planned) in entries.iter().zip(expected_tags).zip(planned) {
        if text(field(entry, "prerequisite")?, "tag")? != *expected_tag
            || field(entry, "prerequisite")? != &planned
            || text(entry, "disposition")? != "VerifiedExistingExact"
        {
            return Err(failure("seal authority prerequisite order/value drift"));
        }
        let authority_receipt = field(entry, "authorityReceipt")?;
        let evidence_receipt = field(entry, "evidenceReceipt")?;
        if authority_receipt.is_null() == evidence_receipt.is_null() {
            return Err(failure("seal prerequisite receipt xor drift"));
        }
        let selected = if authority_receipt.is_null() {
            evidence_receipt
        } else {
            authority_receipt
        };
        verify_prerequisite_evidence(
            field(entry, "prerequisite")?,
            selected,
            journals,
            lifecycle,
            roots,
        )?;
    }
    Ok(())
}

fn verify_seal_summaries(
    seal: &Value,
    recovery: &RecoveryExecution,
    journals: &StoreJournals,
) -> Result<(), WireError> {
    let handler_items = &recovery
        .inventories
        .get("HandlerClosures")
        .ok_or_else(|| failure("handler inventory is absent"))?
        .1["items"];
    let boundary_items = &recovery
        .inventories
        .get("EpisodeBoundaries")
        .ok_or_else(|| failure("boundary inventory is absent"))?
        .1["items"];
    let handlers = field(seal, "handlerSummary")?
        .as_array()
        .ok_or_else(|| failure("handlerSummary must be an array"))?;
    let boundaries = field(seal, "episodeBoundarySummary")?
        .as_array()
        .ok_or_else(|| failure("episodeBoundarySummary must be an array"))?;
    let handler_items = handler_items
        .as_array()
        .ok_or_else(|| failure("handler inventory items must be an array"))?;
    let boundary_items = boundary_items
        .as_array()
        .ok_or_else(|| failure("boundary inventory items must be an array"))?;
    if handlers.len() != handler_items.len() || boundaries.len() != boundary_items.len() {
        return Err(failure("seal summary/inventory cardinality drift"));
    }
    for (summary, item) in handlers.iter().zip(handler_items) {
        for name in [
            "actionId",
            "episode",
            "attempt",
            "handlerId",
            "handlerIncarnationId",
            "sourceKind",
            "proofSha256",
            "terminalReceipt",
        ] {
            if field(summary, name)? != field(item, name)? {
                return Err(failure("handler summary differs from inventory"));
            }
        }
        if field(summary, "closureOrDeathReceipt")? != field(item, "auditReceipt")? {
            return Err(failure("handler summary closure receipt drift"));
        }
    }
    for (summary, item) in boundaries.iter().zip(boundary_items) {
        for (summary_name, item_name) in [
            ("actionId", "actionId"),
            ("episode", "episode"),
            ("terminalReceipt", "terminalReceipt"),
            ("coveredClosureReceipts", "closureReceiptVector"),
            ("coveredClosureVectorDigest", "closureReceiptVectorDigest"),
            ("coveredClosureCount", "closureReceiptCount"),
            ("boundaryReceipt", "boundaryReceipt"),
            ("retainedSummarySha256", "retainedSummarySha256"),
        ] {
            if field(summary, summary_name)? != field(item, item_name)? {
                return Err(failure("episode boundary summary differs from inventory"));
            }
        }
    }
    let terminals = field(seal, "terminalSummary")?
        .as_array()
        .ok_or_else(|| failure("terminalSummary must be an array"))?;
    if terminals.len() != boundary_items.len() {
        return Err(failure("terminal summary/boundary cardinality drift"));
    }
    for (terminal, boundary) in terminals.iter().zip(boundary_items) {
        let receipt = field(boundary, "terminalReceipt")?;
        let frame = journals
            .replay(EPISODE_JOURNAL_ID)?
            .frames
            .iter()
            .find(|frame| receipt == &frame.receipt.to_embedded_value())
            .ok_or_else(|| failure("terminal summary receipt is absent from episode replay"))?;
        if field(terminal, "actionId")? != field(boundary, "actionId")?
            || field(terminal, "episode")? != field(boundary, "episode")?
            || field(terminal, "terminalReceipt")? != receipt
            || text(terminal, "terminalState")?
                != frame
                    .value
                    .get("state")
                    .or_else(|| frame.value.get("resultingState"))
                    .and_then(Value::as_str)
                    .ok_or_else(|| failure("terminal replay payload lacks state"))?
        {
            return Err(failure("terminal summary differs from episode replay"));
        }
        let cause = frame
            .value
            .get("cause")
            .or_else(|| frame.value.get("terminalCause"))
            .and_then(Value::as_str)
            .ok_or_else(|| failure("terminal replay payload lacks cause"))?;
        if text(terminal, "terminalCause")? != cause {
            return Err(failure("terminal summary cause drift"));
        }
    }
    Ok(())
}

struct EnrollmentPublicMaterial<'a> {
    key_id: &'a str,
    spki_sha256: &'a str,
    spki_base64: String,
}

fn verify_lifecycle_join(
    roots: &VerifiedAuthorityAnchors,
    hardening: &InheritedFdProcessHardeningProof,
    kind: AuthorityRecordKind,
    payload: &Value,
) -> Result<(), WireError> {
    if let Some(campaign_id) = payload.get("campaignId")
        && (campaign_id.as_str() != Some(roots.campaign_id())
            || payload.get("scenarioId").and_then(Value::as_str) != Some(roots.scenario_id())
            || payload.get("universe").and_then(Value::as_u64) != Some(roots.universe())
            || payload.get("activeMarkerDigest").and_then(Value::as_str)
                != Some(roots.active_marker_digest())
            || payload.get("admissionHeadDigest").and_then(Value::as_str)
                != Some(roots.admission_head_digest()))
    {
        return Err(failure(
            "lifecycle scope differs from trusted bootstrap roots",
        ));
    }
    if let Some(pvc_uid) = payload.get("pvcUid")
        && (pvc_uid.as_str() != Some(roots.pvc_uid())
            || payload.get("volumeHandle").and_then(Value::as_str) != Some(roots.volume_handle())
            || payload
                .get("volumeGeneration")
                .and_then(Value::as_str)
                .map(|value| canonical_decimal(value, "volumeGeneration"))
                .transpose()?
                != Some(roots.volume_generation())
            || payload
                .get("volumeEnrollmentHeadDigest")
                .and_then(Value::as_str)
                .is_some_and(|digest| digest != roots.volume_enrollment_head_digest()))
    {
        return Err(failure(
            "lifecycle volume differs from trusted bootstrap roots",
        ));
    }
    for process_field in ["newSidecarProcess", "sidecarProcess"] {
        if let Some(process) = payload.get(process_field)
            && process != &hardening.sidecar_process
        {
            return Err(failure(
                "lifecycle sidecar process differs from hardening proof",
            ));
        }
    }
    for challenge_field in ["newConnectionChallengeBase64", "challengeBase64"] {
        if payload.get(challenge_field).is_some()
            && decode(payload, challenge_field, 32)? != roots.connection_challenge()
        {
            return Err(failure("lifecycle challenge differs from pre-lock session"));
        }
    }
    if let Some(lock) = payload.get("heldLockProof")
        && lock != &hardening.held_receiver_lock_evidence
    {
        return Err(failure(
            "lifecycle lock proof differs from inherited-FD hardening",
        ));
    }
    if let Some(mount) = payload.get("storeMountIdentity")
        && mount != &hardening.store_mount_identity
    {
        return Err(failure(
            "lifecycle mount differs from inherited-FD hardening",
        ));
    }
    if kind == AuthorityRecordKind::AuthorityReadiness
        && payload.get("ready") != Some(&Value::Bool(true))
    {
        return Err(failure("authority readiness is not the literal ready cut"));
    }
    Ok(())
}

fn verify_bootstrap_exactness(
    roots: &VerifiedAuthorityAnchors,
    hardening: &InheritedFdProcessHardeningProof,
    hello: &Value,
) -> Result<(), WireError> {
    if text(hello, "campaignId")? != roots.campaign_id()
        || text(hello, "scenarioId")? != roots.scenario_id()
        || field(hello, "universe")?.as_u64() != Some(roots.universe())
        || text(hello, "activeMarkerDigest")? != roots.active_marker_digest()
        || text(hello, "admissionHeadDigest")? != roots.admission_head_digest()
    {
        return Err(failure(
            "bootstrap lifecycle scope differs from trusted roots",
        ));
    }

    // `campaignJson` is intentionally not rechecked here. Design L200 carries `activeMarkerDigest`
    // independently in the sidecar's local observation and the runner's connection observation.
    // L206 requires both values to equal the campaign digest inside the runner + host-witness
    // dual-signed v2 recipe for both acceptance and refusal.
    if text(hello, "pvcUid")? != roots.pvc_uid()
        || text(hello, "volumeHandle")? != roots.volume_handle()
        || canonical_decimal(text(hello, "volumeGeneration")?, "volumeGeneration")?
            != roots.volume_generation()
        || text(hello, "volumeEnrollmentHeadDigest")? != roots.volume_enrollment_head_digest()
        || decode(hello, "connectionChallengeBase64", 32)? != roots.connection_challenge()
        || field(hello, "newSidecarProcess")? != &hardening.sidecar_process
    {
        return Err(failure("bootstrap bytes differ from trusted host evidence"));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::fs::Permissions;
    use std::num::NonZeroU32;
    use std::os::unix::fs::PermissionsExt;
    use std::path::{Path, PathBuf};
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::sync::{Arc, OnceLock};
    #[cfg(target_os = "linux")]
    use std::sync::{Mutex, MutexGuard};
    use std::time::{SystemTime, UNIX_EPOCH};

    use ed25519_dalek::{Signer, SigningKey};
    use p256::ecdsa::SigningKey as P256SigningKey;
    use p256::ecdsa::signature::Signer as _;
    use rsa::RsaPrivateKey;
    use rsa::pkcs8::EncodePublicKey as _;
    use rsa::rand_core::{CryptoRng, Error as RsaRngError, RngCore};
    use rsa::traits::PrivateKeyParts;
    use serde_json::json;

    use super::*;

    struct TempStore(PathBuf);

    impl Drop for TempStore {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn create_store_tree(root: &Path) {
        std::fs::create_dir(root).expect("create Store root");
        std::fs::set_permissions(root, Permissions::from_mode(0o750)).expect("root mode");
        for relative in [
            "command-bundles",
            "command-bundles/sha256",
            "ingress-bodies",
            "quarantine",
        ] {
            let path = root.join(relative);
            std::fs::create_dir(&path).expect("create fixed directory");
            std::fs::set_permissions(&path, Permissions::from_mode(0o750))
                .expect("fixed directory mode");
        }
    }

    fn prepared_store(label: &str) -> (TempStore, PathBuf, RequiredStoreOwner) {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let nonce = NEXT.fetch_add(1, Ordering::Relaxed);
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("time")
            .as_nanos();
        let root = std::env::temp_dir().join(format!(
            "chaos-authority-trust-root-{label}-{}-{now}-{nonce}",
            std::process::id()
        ));
        create_store_tree(&root);
        let owner = RequiredStoreOwner {
            uid: unsafe { libc::geteuid() },
            gid: unsafe { libc::getegid() },
        };
        (TempStore(root.clone()), root, owner)
    }

    fn test_catalog() -> &'static Value {
        static CATALOG: OnceLock<Value> = OnceLock::new();
        CATALOG.get_or_init(|| {
            serde_json::from_str(include_str!("../aimock-v3-schema-catalog.json"))
                .expect("schema catalog")
        })
    }

    fn sample_schema(schema: &Value, root: &Value, seed: &str) -> Value {
        if let Some(reference) = schema.get("$ref").and_then(Value::as_str) {
            let name = reference
                .strip_prefix("#/$defs/")
                .expect("local schema ref");
            return sample_schema(&root["$defs"][name], root, seed);
        }
        if let Some(value) = schema.get("const") {
            return value.clone();
        }
        if let Some(values) = schema.get("enum").and_then(Value::as_array) {
            return values[0].clone();
        }
        if let Some(values) = schema.get("oneOf").and_then(Value::as_array) {
            return sample_schema(&values[0], root, seed);
        }
        if let Some(values) = schema.get("anyOf").and_then(Value::as_array) {
            return sample_schema(&values[0], root, seed);
        }
        match schema.get("type").and_then(Value::as_str) {
            Some("object") => Value::Object(
                schema["properties"]
                    .as_object()
                    .expect("object properties")
                    .iter()
                    .map(|(name, field_schema)| {
                        (
                            name.clone(),
                            sample_schema(field_schema, root, &format!("{seed}:{name}")),
                        )
                    })
                    .collect(),
            ),
            Some("array") => Value::Array(Vec::new()),
            Some("integer") => json!(schema.get("minimum").and_then(Value::as_u64).unwrap_or(0)),
            Some("boolean") => Value::Bool(true),
            Some("null") => Value::Null,
            Some("string") => {
                let pattern = schema.get("pattern").and_then(Value::as_str).unwrap_or("");
                if pattern.contains("[0-9a-f]{64}") {
                    Value::String(digest(seed.as_bytes()))
                } else if pattern.contains("[a-z0-9!#$&") {
                    Value::String("application/json".to_owned())
                } else if pattern.contains("A-Za-z0-9+/") {
                    Value::String(String::new())
                } else if pattern.contains("[1-9][0-9]") || pattern.contains("(0|[1-9]") {
                    Value::String("1".to_owned())
                } else {
                    Value::String("fixture".to_owned())
                }
            }
            _ => Value::Null,
        }
    }

    fn fix_sample(value: &mut Value) {
        if let Some(items) = value.as_array_mut() {
            for item in items {
                fix_sample(item);
            }
            return;
        }
        let Some(object) = value.as_object_mut() else {
            return;
        };
        for child in object.values_mut() {
            fix_sample(child);
        }
        if object.contains_key("notBefore") && object.contains_key("expiresAt") {
            object.insert("notBefore".to_owned(), Value::String("1".to_owned()));
            object.insert("expiresAt".to_owned(), Value::String("100".to_owned()));
        }
        if object.contains_key("authorityReceipt")
            && object.contains_key("authorityHead")
            && object.contains_key("episodesHead")
            && object.contains_key("commandsHead")
            && object.contains_key("auditHead")
        {
            for axis in ["authority", "episodes", "commands", "audit"] {
                object.insert(format!("{axis}Receipt"), Value::Null);
                let head = object[&format!("{axis}Head")]
                    .as_object_mut()
                    .expect("head object");
                head.insert("sequence".to_owned(), Value::String("0".to_owned()));
                head.insert("endOffset".to_owned(), Value::String("0".to_owned()));
                head.insert(
                    "headDigest".to_owned(),
                    Value::String(ZERO_SHA256.to_owned()),
                );
            }
        }
        let keys = object.keys().cloned().collect::<Vec<_>>();
        for key in keys {
            if !key.ends_with("Base64") {
                continue;
            }
            let bytes = if key.to_ascii_lowercase().contains("challenge") {
                vec![0_u8; 32]
            } else if key.to_ascii_lowercase().contains("signature") {
                vec![0_u8; 64]
            } else {
                Vec::new()
            };
            object.insert(key.clone(), Value::String(BASE64.encode(&bytes)));
            let prefix = key.trim_end_matches("Base64");
            let base = prefix.trim_end_matches("Bytes");
            for digest_name in [
                format!("{prefix}Sha256"),
                format!("{base}Sha256"),
                format!("{prefix}Digest"),
                format!("{base}Digest"),
            ] {
                if object.contains_key(&digest_name) {
                    object.insert(digest_name, Value::String(digest(&bytes)));
                }
            }
            for length_name in [
                format!("{prefix}ByteLength"),
                format!("{base}ByteLength"),
                "byteLength".to_owned(),
            ] {
                if object.contains_key(&length_name) {
                    object.insert(length_name, Value::String(bytes.len().to_string()));
                }
            }
        }
        if object.get("tag").and_then(Value::as_str) == Some("CanonicalBytes") {
            let bytes = BASE64
                .decode(object["bytesBase64"].as_str().expect("canonical bytes"))
                .expect("base64");
            object.insert(
                "byteLength".to_owned(),
                Value::String(bytes.len().to_string()),
            );
            object.insert("sha256".to_owned(), Value::String(digest(&bytes)));
        }
    }

    fn sample_artifact(schema: V3Schema, seed: &str) -> Value {
        let root = &test_catalog()["schemas"][schema.version()]["schema"];
        let mut value = sample_schema(root, root, seed);
        fix_sample(&mut value);
        value
    }

    fn sample_definition(schema: V3Schema, definition: &str, seed: &str) -> Value {
        let root = &test_catalog()["schemas"][schema.version()]["schema"];
        let mut value = sample_schema(&root["$defs"][definition], root, seed);
        fix_sample(&mut value);
        value
    }

    fn canonical_bytes_value(bytes: &[u8]) -> Value {
        json!({
            "schemaVersion": "chaos.aimock-recovery-nested/v1",
            "tag": "CanonicalBytes",
            "bytesBase64": BASE64.encode(bytes),
            "byteLength": bytes.len().to_string(),
            "sha256": digest(bytes),
        })
    }

    fn content_destination(
        directory_role: &str,
        entry: Value,
        file_role: &str,
        content_identity: Value,
    ) -> Value {
        json!({
            "schemaVersion": "chaos.aimock-recovery-nested/v1",
            "tag": "ContentDestinationIdentity",
            "directoryRole": directory_role,
            "entry": entry,
            "intendedFileRole": file_role,
            "contentIdentity": content_identity,
        })
    }

    fn fsync_requirement(
        sequence: u64,
        receipt_tag: &str,
        directory_role: &str,
        entry_name: &str,
        file_role: Option<&str>,
    ) -> Value {
        json!({
            "schemaVersion": "chaos.aimock-recovery-nested/v1",
            "tag": "FsyncRequirement",
            "operationSequence": sequence.to_string(),
            "receiptTag": receipt_tag,
            "directoryRole": directory_role,
            "fileRole": file_role,
            "entryName": entry_name,
        })
    }

    fn filesystem_operation(
        tag: &str,
        kind: &str,
        target: &Value,
        disposition: &Value,
        required_fsync_plan: Vec<Value>,
    ) -> Value {
        json!({
            "schemaVersion": "chaos.aimock-recovery-nested/v1",
            "tag": tag,
            "kind": kind,
            "targetIdentity": target,
            "intendedLegalDisposition": disposition,
            "effectClass": "FilesystemMutation",
            "requiredFsyncPlan": required_fsync_plan,
        })
    }

    fn plan_element(repair_id: &str, kind: &str, target: &Value, disposition: &Value) -> Value {
        json!({
            "schemaVersion": "chaos.aimock-recovery-nested/v1",
            "tag": "RecoveryPlanElement",
            "repairId": repair_id,
            "kind": kind,
            "targetIdentity": target,
            "expectedPriorReceipt": null,
            "plannedDependency": null,
            "expectedHead": null,
            "observedTargetBytesSha256": null,
            "intendedLegalDisposition": disposition,
        })
    }

    fn authority_prerequisite_repair(
        repair_id: &str,
        prerequisite: &Value,
        receipt: &StoreAppendReceipt,
    ) -> (Value, Value) {
        let target = json!({
            "schemaVersion": "chaos.aimock-recovery-nested/v1",
            "tag": "AuthorityPrerequisiteTarget",
            "kind": "ReconcileAuthorityPrerequisite",
            "prerequisite": prerequisite,
            "authorityPriorReceipt": receipt.to_embedded_value(),
            "authorityPriorHead": journal_head(AUTHORITY_JOURNAL_ID, Some(receipt)),
            "appendExpectation": null,
        });
        let disposition = json!({
            "schemaVersion": "chaos.aimock-recovery-nested/v1",
            "tag": "AuthorityPrerequisiteVerifiedExistingExact",
            "kind": "ReconcileAuthorityPrerequisite",
        });
        let element = plan_element(
            repair_id,
            "ReconcileAuthorityPrerequisite",
            &target,
            &disposition,
        );
        let operation = json!({
            "schemaVersion": "chaos.aimock-recovery-nested/v1",
            "tag": "ReconcileAuthorityPrerequisiteOperation",
            "kind": "ReconcileAuthorityPrerequisite",
            "targetIdentity": target,
            "intendedLegalDisposition": disposition,
            "effectClass": "VerifyOnly",
            "appendExpectation": null,
            "forbidSigning": true,
            "forbidKeyCreation": true,
            "forbidTokenCreation": true,
            "requiredFsyncPlan": [],
        });
        (element, operation)
    }

    fn intent_bytes(
        plan_id: &str,
        plan_receipt: &StoreAppendReceipt,
        element: &Value,
        operation: Value,
    ) -> Vec<u8> {
        canonical(&json!({
            "schemaVersion": V3Schema::RepairIntent.version(),
            "planId": plan_id,
            "recoveryPlanReceipt": plan_receipt.to_embedded_value(),
            "repairId": element["repairId"],
            "kind": element["kind"],
            "targetIdentity": element["targetIdentity"],
            "expectedPriorReceipt": element["expectedPriorReceipt"],
            "plannedDependency": element["plannedDependency"],
            "resolvedDependency": null,
            "expectedHead": element["expectedHead"],
            "observedTargetBytesSha256": element["observedTargetBytesSha256"],
            "intendedLegalDisposition": element["intendedLegalDisposition"],
            "operationParameters": operation,
        }))
    }

    fn no_op_completion_bytes(
        plan_id: &str,
        plan_receipt: &StoreAppendReceipt,
        element: &Value,
        performed: &PerformedRepair,
    ) -> Vec<u8> {
        canonical(&json!({
            "schemaVersion": V3Schema::RepairCompletion.version(),
            "planId": plan_id,
            "recoveryPlanReceipt": plan_receipt.to_embedded_value(),
            "repairId": element["repairId"],
            "repairIntentReceipt": performed.intent_receipt.to_embedded_value(),
            "result": {
                "schemaVersion": "chaos.aimock-recovery-nested/v1",
                "tag": "NoOp",
                "priorTargetReceipt": element["expectedPriorReceipt"],
                "priorTargetDigest": element["observedTargetBytesSha256"],
                "priorTargetHead": element["expectedHead"],
                "intendedDisposition": element["intendedLegalDisposition"],
                "proofReason": "AlreadyAtExactDisposition",
            },
        }))
    }

    fn filesystem_completion_bytes(
        plan_id: &str,
        plan_receipt: &StoreAppendReceipt,
        element: &Value,
        performed: &PerformedRepair,
    ) -> Vec<u8> {
        let Some(PerformedEffect::Filesystem(effect)) = performed.effect.as_ref() else {
            panic!("expected a filesystem effect")
        };
        let items = Value::Array(effect.required_fsync_receipts.clone());
        let vector_sha =
            domain_digest("cortexkit-chaos-aimock-required-fsync-vector/v1", &items).unwrap();
        let effect_without_digest = json!({
            "schemaVersion": "chaos.aimock-recovery-nested/v1",
            "tag": "FilesystemAppliedEffectReceipt",
            "preEntries": effect.pre_entries,
            "postEntries": effect.post_entries,
            "quarantineProof": if effect.mutation == "QuarantineNoReplace" {
                let source = effect.pre_entries.iter().find(|entry| !entry["fileIdentity"].is_null()).unwrap();
                let destination = effect.post_entries.iter().find(|entry| {
                    entry.pointer("/fileIdentity/fileRole").and_then(Value::as_str)
                        == Some("QuarantineArtifact")
                }).unwrap();
                let sequences = effect.required_fsync_receipts.iter()
                    .map(|receipt| receipt["operationSequence"].clone())
                    .collect::<Vec<_>>();
                json!({
                    "schemaVersion": "chaos.aimock-recovery-nested/v1",
                    "tag": "QuarantineProof",
                    "sourceEntry": source,
                    "quarantineEntry": destination,
                    "contentIdentity": source["fileIdentity"]["contentIdentity"],
                    "fsyncOperationSequences": sequences,
                })
            } else {
                Value::Null
            },
            "requiredFsyncReceiptVectorSha256": vector_sha,
        });
        let mut resulting_receipt = effect_without_digest.clone();
        resulting_receipt["effectSha256"] = Value::String(
            domain_digest(
                "cortexkit-chaos-aimock-filesystem-effect/v1",
                &effect_without_digest,
            )
            .unwrap(),
        );
        canonical(&json!({
            "schemaVersion": V3Schema::RepairCompletion.version(),
            "planId": plan_id,
            "recoveryPlanReceipt": plan_receipt.to_embedded_value(),
            "repairId": element["repairId"],
            "repairIntentReceipt": performed.intent_receipt.to_embedded_value(),
            "result": {
                "schemaVersion": "chaos.aimock-recovery-nested/v1",
                "tag": "Applied",
                "resultingReceipt": resulting_receipt,
                "resultingDisposition": element["intendedLegalDisposition"],
                "requiredFsyncReceiptVector": {
                    "schemaVersion": "chaos.aimock-recovery-nested/v1",
                    "tag": "RequiredFsyncReceiptVector",
                    "items": items,
                    "itemCount": effect.required_fsync_receipts.len().to_string(),
                    "vectorSha256": vector_sha,
                },
            },
        }))
    }

    fn orphan_publication_case(
        directories: &FixedDirectoryCapabilities,
        temporary_name: &str,
        destination_name: &str,
        bytes: &[u8],
    ) -> (Value, Value, Value) {
        let source = observed_entry(
            &directories.command_bundles,
            temporary_name,
            "CommandBundleTemporary",
        )
        .unwrap();
        let destination = observed_entry(
            &directories.command_bundles,
            destination_name,
            "ImmutableCommandBundleT0",
        )
        .unwrap();
        let content = source["fileIdentity"]["contentIdentity"].clone();
        let mut target = sample_definition(
            V3Schema::RecoveryPlan,
            "OrphanTemporaryTarget",
            "orphan-publication",
        );
        target["sourceDirectory"] = source["directoryIdentity"].clone();
        target["validation"]["tempNonce"] = Value::String(
            temporary_name
                .strip_prefix(".cortexkit-tmp-")
                .unwrap()
                .to_owned(),
        );
        target["validation"]["temporaryEntry"] = source;
        target["validation"]["bundleBytes"] = canonical_bytes_value(bytes);
        target["validation"]["contentIdentity"] = content.clone();
        target["validation"]["commandBundleSha256"] =
            Value::String(text(&content, "contentSha256").unwrap().to_owned());
        target["publicationDestination"] = content_destination(
            "CommandBundleDirectory",
            destination,
            "ImmutableCommandBundleT0",
            content,
        );
        target["quarantineDestination"] = Value::Null;
        let disposition = json!({
            "schemaVersion": "chaos.aimock-recovery-nested/v1",
            "tag": "PublishExactTemporaryContent",
            "kind": "ReconcileOrphanTemporary",
        });
        let operation = filesystem_operation(
            "ReconcileOrphanTemporaryOperation",
            "ReconcileOrphanTemporary",
            &target,
            &disposition,
            vec![
                fsync_requirement(
                    1,
                    "FileFsyncReceipt",
                    "CommandBundleDirectory",
                    destination_name,
                    Some("ImmutableCommandBundleT0"),
                ),
                fsync_requirement(
                    2,
                    "DirectoryFsyncReceipt",
                    "CommandBundleDirectory",
                    destination_name,
                    None,
                ),
            ],
        );
        (target, disposition, operation)
    }

    fn ingress_quarantine_case(
        directories: &FixedDirectoryCapabilities,
        source_name: &str,
        destination_name: &str,
    ) -> (Value, Value, Value) {
        let source = observed_entry(
            &directories.ingress_bodies,
            source_name,
            "ImmutableIngressBody",
        )
        .unwrap();
        let destination = observed_entry(
            &directories.quarantine,
            destination_name,
            "QuarantineArtifact",
        )
        .unwrap();
        let content = source["fileIdentity"]["contentIdentity"].clone();
        let mut target = sample_definition(
            V3Schema::RecoveryPlan,
            "IngressBodyTarget",
            "ingress-quarantine",
        );
        target["contentDestination"] = content_destination(
            "IngressBodyDirectory",
            source,
            "ImmutableIngressBody",
            content.clone(),
        );
        target["expectedBodyIdentity"] = content.clone();
        target["auditReferenceReceipts"]["items"] = Value::Array(Vec::new());
        target["episodeReferenceReceipts"]["items"] = Value::Array(Vec::new());
        target["quarantineDestination"] = content_destination(
            "QuarantineDirectory",
            destination,
            "QuarantineArtifact",
            content,
        );
        let disposition = json!({
            "schemaVersion": "chaos.aimock-recovery-nested/v1",
            "tag": "ContradictoryIngressBodyQuarantined",
            "kind": "ReconcileIngressBody",
        });
        let operation = filesystem_operation(
            "ReconcileIngressBodyOperation",
            "ReconcileIngressBody",
            &target,
            &disposition,
            vec![
                fsync_requirement(
                    1,
                    "FileFsyncReceipt",
                    "QuarantineDirectory",
                    destination_name,
                    Some("QuarantineArtifact"),
                ),
                fsync_requirement(
                    2,
                    "DirectoryFsyncReceipt",
                    "IngressBodyDirectory",
                    source_name,
                    None,
                ),
                fsync_requirement(
                    3,
                    "DirectoryFsyncReceipt",
                    "QuarantineDirectory",
                    destination_name,
                    None,
                ),
            ],
        );
        (target, disposition, operation)
    }

    fn append_inventories(
        execution: &mut RecoveryExecution,
        journals: &mut StoreJournals,
        directories: &FixedDirectoryCapabilities,
        immutable_bundle: Option<Value>,
    ) {
        for category in [
            "ImmutableBundles",
            "IngressBodies",
            "HandlerClosures",
            "EpisodeBoundaries",
        ] {
            let items = if category == "ImmutableBundles" {
                immutable_bundle.iter().cloned().collect::<Vec<_>>()
            } else {
                Vec::new()
            };
            let total_byte_length = items
                .iter()
                .map(|item| {
                    item.pointer("/bundleContentIdentity/byteLength")
                        .and_then(Value::as_str)
                        .unwrap()
                        .parse::<u64>()
                        .unwrap()
                })
                .sum::<u64>();
            let items = Value::Array(items);
            let inventory = json!({
                "schemaVersion": V3Schema::RecoveryInventory.version(),
                "planId": execution.plan.value["planId"],
                "recoveryPlanReceipt": execution.plan_receipt.to_embedded_value(),
                "category": category,
                "items": items,
                "itemCount": items.as_array().unwrap().len().to_string(),
                "totalByteLength": total_byte_length.to_string(),
                "itemVectorDigest": domain_digest(
                    "cortexkit-chaos-aimock-recovery-inventory-items/v1",
                    &items,
                ).unwrap(),
                "sourceJournalPrefixHeads": {
                    "schemaVersion": "chaos.aimock-recovery-nested/v1",
                    "tag": "SourceJournalPrefixHeads",
                    "authority": journals.replay(AUTHORITY_JOURNAL_ID).unwrap()
                        .latest_receipt().unwrap().to_embedded_value(),
                    "episodes": null,
                    "commands": null,
                    "audit": journals.replay(AUDIT_JOURNAL_ID).unwrap()
                        .latest_receipt().unwrap().to_embedded_value(),
                },
            });
            execution
                .append_inventory(&canonical(&inventory), journals, directories)
                .unwrap();
        }
    }

    fn bind_empty_pre_recovery_inventories(plan: &mut Value, heads: &[Value]) {
        for (preimage_field, root_field, directory_role) in [
            (
                "preRecoveryImmutableBundlesInventory",
                "preRecoveryImmutableBundleInventoryRoot",
                Some("CommandBundleDirectory"),
            ),
            (
                "preRecoveryIngressBodiesInventory",
                "preRecoveryIngressBodyInventoryRoot",
                Some("IngressBodyDirectory"),
            ),
            (
                "preRecoveryHandlerClosuresInventory",
                "preRecoveryHandlerClosureInventoryRoot",
                None,
            ),
            (
                "preRecoveryEpisodeBoundariesInventory",
                "preRecoveryEpisodeBoundaryInventoryRoot",
                None,
            ),
        ] {
            for scope_field in ["volumeGeneration", "volumeEnrollmentHeadDigest"] {
                plan[preimage_field][scope_field] = plan[scope_field].clone();
            }
            plan[preimage_field]["preRecoveryHeads"] = Value::Array(heads.to_vec());
            plan[preimage_field]["items"] = Value::Array(Vec::new());
            plan[preimage_field]["itemCount"] = Value::String("0".to_owned());
            plan[preimage_field]["vectorDigest"] = Value::String(
                domain_digest_u64(
                    "cortexkit-chaos-aimock-pre-recovery-inventory-vector/v1",
                    &Value::Array(Vec::new()),
                )
                .unwrap(),
            );
            if let Some(directory_role) = directory_role {
                plan[preimage_field]["directoryIdentity"]["directoryRole"] =
                    Value::String(directory_role.to_owned());
            }
            plan[root_field] = Value::String(
                domain_digest_u64(
                    "cortexkit-chaos-aimock-pre-recovery-inventory-root/v1",
                    &plan[preimage_field],
                )
                .unwrap(),
            );
        }
    }

    fn test_signing_key(byte: u8) -> SigningKey {
        SigningKey::from_bytes(&[byte; 32])
    }

    fn trusted_key(role: &str, key_id: &str, key: &SigningKey) -> TrustedBootstrapKey {
        let mut spki = SPKI_PREFIX.to_vec();
        spki.extend_from_slice(key.verifying_key().as_bytes());
        TrustedBootstrapKey {
            role: role.to_owned(),
            key_id: key_id.to_owned(),
            spki_sha256: digest(&spki),
            raw_public_key: key.verifying_key().to_bytes(),
        }
    }

    struct TestAnchorSources {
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
        signed_volume_head_envelope_bytes: Vec<u8>,
        connection_challenge: [u8; 32],
        trusted_keys: Vec<TrustedBootstrapKey>,
    }

    fn test_canonical_bytes<Schema, Encoding, VerifiedProjection>(
        bytes: Vec<u8>,
        verified_projection: VerifiedProjection,
    ) -> CanonicalBytesV2<Schema, Encoding, VerifiedProjection> {
        CanonicalBytesV2 {
            bytes,
            verified_projection,
            binding: PhantomData,
        }
    }

    fn test_sha256(value: &str) -> Sha256 {
        let decoded = hex::decode(value).expect("test SHA-256 is hex");
        Sha256(decoded.try_into().expect("test SHA-256 has 32 bytes"))
    }

    fn test_record_ref() -> AdmissionRecordRefV2 {
        AdmissionRecordRefV2 {
            record_bytes: Vec::new(),
        }
    }

    fn active_campaign_marker_test_position(sequence: u64) -> Value {
        json!({
            "sourceId": "runner-owned-source",
            "fileId": "campaign-ledger",
            "executorTerm": 1,
            "sequence": sequence,
            "offset": sequence * 100,
            "recordSha256": format!("{sequence:x}").repeat(64),
        })
    }

    fn active_campaign_marker_test_value(campaign_id: &str) -> Value {
        json!({
            "schemaVersion": "chaos.active-campaign-marker/v1",
            "campaignId": campaign_id,
            "hostLease": {
                "leaseId": "exclusive-host-lease",
                "hostIncarnation": "host-incarnation",
                "rootGeneration": 1,
                "exclusive": true,
                "acquiredPosition": active_campaign_marker_test_position(1),
            },
            "campaignCaSpkiBase64": "AQ==",
            "campaignCaSpkiSha256": "1".repeat(64),
            "admissionSignerKeyId": "admission-signer-1",
            "admissionSignerSpkiBase64": "Ag==",
            "admissionSignerSpkiSha256": "2".repeat(64),
            "releaseManifestSha256": "3".repeat(64),
            "runtimeImagePolicySha256": "4".repeat(64),
            "releaseIdentity": {
                "repository": "cortexkit/chaos",
                "runId": 1,
                "runAttempt": 1,
                "headSha": "5".repeat(40),
                "headRef": "refs/heads/main",
            },
            "campaignCaCreatedPosition": active_campaign_marker_test_position(2),
            "admissionSignerCreatedPosition": active_campaign_marker_test_position(3),
            "capabilityEvaluationPosition": active_campaign_marker_test_position(4),
            "networkCompilationPosition": active_campaign_marker_test_position(5),
            "admissionPosition": active_campaign_marker_test_position(6),
        })
    }

    fn active_campaign_marker_test_bytes(campaign_id: &str) -> Vec<u8> {
        canonical(&active_campaign_marker_test_value(campaign_id))
    }

    fn active_campaign_marker_test_file(
        label: &str,
        bytes: &[u8],
    ) -> (TempStore, PathBuf, (u32, u32)) {
        let (temporary, root, owner) = prepared_store(label);
        let path = root.join("active-campaign.json");
        std::fs::write(&path, bytes).expect("write test active-campaign marker");
        std::fs::set_permissions(&path, Permissions::from_mode(0o444))
            .expect("set test active-campaign marker mode");
        (temporary, path, (owner.uid, owner.gid))
    }

    fn read_active_campaign_marker_test_file(
        path: &Path,
        owner: (u32, u32),
    ) -> Result<VerifiedLocalActiveCampaignMarker, ActiveCampaignMarkerRejection> {
        let file = open_active_campaign_marker_descriptor(path)?;
        verify_opened_local_active_campaign_marker(file, owner)
    }

    fn active_campaign_marker_test_local(bytes: &[u8]) -> VerifiedLocalActiveCampaignMarker {
        let (_temporary, path, owner) = active_campaign_marker_test_file("verified-marker", bytes);
        read_active_campaign_marker_test_file(&path, owner)
            .expect("valid active-campaign marker passes the real descriptor verifier")
    }

    fn valid_active_campaign_marker_metadata() -> ActiveCampaignMarkerMetadata {
        ActiveCampaignMarkerMetadata {
            device: 1,
            inode: 2,
            node_type: REGULAR_FILE_TYPE,
            uid: 71,
            gid: 72,
            permissions: 0o444,
            special_bits: 0,
            nlink: 1,
            size: 1024,
            modified_seconds: 3,
            modified_nanoseconds: 4,
            changed_seconds: 5,
            changed_nanoseconds: 6,
        }
    }

    fn test_epoch(
        sources: TestAnchorSources,
    ) -> (VerifiedBootstrapEpoch, VerifiedLocalActiveCampaignMarker) {
        let TestAnchorSources {
            pre_lock_session_hello_bytes,
            active_campaign_bytes,
            host_witness_enrollment_bytes,
            campaign_id,
            scenario_id,
            universe,
            active_marker_digest,
            admission_head_digest,
            pvc_uid,
            volume_handle,
            volume_generation,
            volume_enrollment_head_digest,
            signed_volume_head_envelope_bytes,
            connection_challenge,
            trusted_keys,
        } = sources;

        let mut manifest_scope = Some(ManifestAuthorityScope {
            scenario_id,
            universe,
        });
        let manifest_members = std::array::from_fn(|index| {
            test_canonical_bytes(
                Vec::new(),
                ManifestMemberAuthorityProjection(if index == 0 {
                    manifest_scope.take()
                } else {
                    None
                }),
            )
        });
        let roster_carriers = VerifiedBoundedVector {
            values: vec![test_canonical_bytes(
                host_witness_enrollment_bytes,
                RosterCarrierAuthorityProjection::HostWitnessEnrollment,
            )],
        };
        let mut status_values: Vec<_> = trusted_keys
            .into_iter()
            .map(|key| {
                test_canonical_bytes(
                    Vec::new(),
                    StatusCarrierAuthorityProjection {
                        active_trusted_key: Some(key),
                    },
                )
            })
            .collect();
        while status_values.len() < 6 {
            status_values.push(test_canonical_bytes(
                Vec::new(),
                StatusCarrierAuthorityProjection {
                    active_trusted_key: None,
                },
            ));
        }
        let status_carriers = VerifiedBoundedVector {
            values: status_values,
        };
        let volume_heads = VerifiedBoundedVector {
            values: vec![test_canonical_bytes(
                signed_volume_head_envelope_bytes,
                VolumeHeadAuthorityProjection {
                    pvc_uid,
                    volume_handle,
                    volume_generation,
                },
            )],
        };
        let volume_head_digests = VerifiedBoundedVector {
            values: vec![test_sha256(&volume_enrollment_head_digest)],
        };

        let epoch = VerifiedBootstrapEpoch {
            local_provisioning_anchor: test_canonical_bytes(Vec::new(), ()),
            local_provisioning_anchor_descriptor: DescriptorObservationV2 {
                bytes: Vec::new(),
                role: PhantomData,
            },
            accepted: RunnerCarrierRefV2 {
                carrier_bytes: Vec::new(),
                campaign_id,
                connection_challenge,
            },
            pre_marker_bundle_frame: test_canonical_bytes(Vec::new(), ()),
            pre_marker_bundle_frame_sha256: Sha256([0; 32]),
            pre_marker_bundle: PreMarkerAuthorityBundleV2 {
                active_marker_digest: test_sha256(&active_marker_digest),
            },
            verified_fence: VerifiedFence {
                authority_bytes: Vec::new(),
            },
            campaign_declared: test_record_ref(),
            declared_lifecycle: test_canonical_bytes(Vec::new(), ()),
            final_epoch_manifest_sha256: Sha256([0; 32]),
            manifest_members,
            manifest_member_digests: std::array::from_fn(|_| Sha256([0; 32])),
            roster_carriers,
            roster_carrier_digests: VerifiedBoundedVector {
                values: vec![Sha256([0; 32])],
            },
            status_carriers,
            status_carrier_digests: VerifiedBoundedVector {
                values: (0..6).map(|_| Sha256([0; 32])).collect(),
            },
            ead_frames: std::array::from_fn(|_| test_canonical_bytes(Vec::new(), ())),
            ead_frame_digests: std::array::from_fn(|_| Sha256([0; 32])),
            volume_heads,
            volume_head_digests,
            durable_decision: test_record_ref(),
            campaign_admitted: test_record_ref(),
            campaign_lifecycle: test_canonical_bytes(
                Vec::new(),
                CampaignLifecycleAuthorityProjection {
                    admission_head_digest: test_sha256(&admission_head_digest),
                },
            ),
            runtime_observations: std::array::from_fn(|_| test_canonical_bytes(Vec::new(), ())),
            hello: test_canonical_bytes(pre_lock_session_hello_bytes, ()),
            branch: test_canonical_bytes(Vec::new(), ()),
        };
        let marker = active_campaign_marker_test_local(&active_campaign_bytes);
        (epoch, marker)
    }

    fn test_roots_from_sources(sources: TestAnchorSources) -> VerifiedAuthorityAnchors {
        let (epoch, marker) = test_epoch(sources);
        project_verified_authority_anchors(epoch, marker)
    }

    fn default_test_anchor_sources(keys: Vec<TrustedBootstrapKey>) -> TestAnchorSources {
        TestAnchorSources {
            pre_lock_session_hello_bytes: Vec::new(),
            active_campaign_bytes: active_campaign_marker_test_bytes("campaign"),
            host_witness_enrollment_bytes: Vec::new(),
            campaign_id: "campaign".to_owned(),
            scenario_id: "scenario".to_owned(),
            universe: 1,
            active_marker_digest: "1".repeat(64),
            admission_head_digest: "2".repeat(64),
            pvc_uid: "pvc".to_owned(),
            volume_handle: "volume".to_owned(),
            volume_generation: 1,
            volume_enrollment_head_digest: "3".repeat(64),
            signed_volume_head_envelope_bytes: Vec::new(),
            connection_challenge: [0_u8; 32],
            trusted_keys: keys,
        }
    }

    fn test_roots(keys: Vec<TrustedBootstrapKey>) -> VerifiedAuthorityAnchors {
        test_roots_from_sources(default_test_anchor_sources(keys))
    }

    const VERIFIED_BOOTSTRAP_EPOCH_FIELD_INVENTORY: [&str; 26] = [
        "local_provisioning_anchor",
        "local_provisioning_anchor_descriptor",
        "accepted",
        "pre_marker_bundle_frame",
        "pre_marker_bundle_frame_sha256",
        "pre_marker_bundle",
        "verified_fence",
        "campaign_declared",
        "declared_lifecycle",
        "final_epoch_manifest_sha256",
        "manifest_members",
        "manifest_member_digests",
        "roster_carriers",
        "roster_carrier_digests",
        "status_carriers",
        "status_carrier_digests",
        "ead_frames",
        "ead_frame_digests",
        "volume_heads",
        "volume_head_digests",
        "durable_decision",
        "campaign_admitted",
        "campaign_lifecycle",
        "runtime_observations",
        "hello",
        "branch",
    ];

    const AUTHORITY_ANCHOR_SOURCE_TRACE: [(&str, &str); 15] = [
        ("pre_lock_session_hello_bytes", "epoch.hello"),
        (
            "active_campaign_bytes",
            "verified local read of /var/lib/cortexkit-chaos/active-campaign.json",
        ),
        ("host_witness_enrollment_bytes", "epoch.roster_carriers"),
        ("campaign_id", "epoch.accepted"),
        ("scenario_id", "epoch.manifest_members"),
        ("universe", "epoch.manifest_members"),
        ("active_marker_digest", "epoch.pre_marker_bundle"),
        ("admission_head_digest", "epoch.campaign_lifecycle"),
        ("pvc_uid", "epoch.volume_heads"),
        ("volume_handle", "epoch.volume_heads"),
        ("volume_generation", "epoch.volume_heads"),
        ("volume_enrollment_head_digest", "epoch.volume_head_digests"),
        ("signed_volume_head_envelope_bytes", "epoch.volume_heads"),
        ("connection_challenge", "epoch.accepted"),
        ("trusted_keys", "epoch.status_carriers"),
    ];

    const EPOCH_FIELDS_DELIBERATELY_UNPROJECTED: [(&str, &str); 17] = [
        (
            "local_provisioning_anchor",
            "retained for the later host-bootstrap compiler; the authority lifecycle does not read it",
        ),
        (
            "local_provisioning_anchor_descriptor",
            "descriptor provenance is retained for later host-bootstrap use",
        ),
        (
            "pre_marker_bundle_frame",
            "the authority layer needs the verified bundle projection, not its transport frame",
        ),
        (
            "pre_marker_bundle_frame_sha256",
            "the digest binds epoch transport and is not a lifecycle comparison anchor",
        ),
        (
            "verified_fence",
            "fence verification precedes projection and the lifecycle consumes no fence carrier",
        ),
        (
            "campaign_declared",
            "the final verified lifecycle supplies the authority admission-head anchor",
        ),
        (
            "declared_lifecycle",
            "the one-entry lifecycle is retained as bootstrap evidence, not an authority anchor",
        ),
        (
            "final_epoch_manifest_sha256",
            "the final transport digest is retained outside the authority read-scope",
        ),
        (
            "manifest_member_digests",
            "manifest bytes already carry the verified scenario scope used by the authority projection",
        ),
        (
            "roster_carrier_digests",
            "the projection consumes the verified host-witness carrier bytes, not a digest alias",
        ),
        (
            "status_carrier_digests",
            "the projection consumes keys from verified status carriers, not digest aliases",
        ),
        (
            "ead_frames",
            "EAD frames establish the epoch but are not direct lifecycle comparison anchors",
        ),
        (
            "ead_frame_digests",
            "EAD vector bindings establish the epoch and stay outside the authority read-scope",
        ),
        (
            "durable_decision",
            "the campaign lifecycle already carries the verified admission-head value used here",
        ),
        (
            "campaign_admitted",
            "the admitted record establishes the final lifecycle before this projection",
        ),
        (
            "runtime_observations",
            "runtime observations establish bootstrap acceptance but are not authority anchors",
        ),
        (
            "branch",
            "branch evidence selects the verified epoch and is not reread by the lifecycle",
        ),
    ];

    const ANCHORS_SOURCED_ELSEWHERE_BY_DESIGN: [(&str, &str); 1] = [(
        "active_campaign_bytes",
        "the sidecar's own marker read supplies the L200 digest carried into L206 dual-signed digest agreement; descriptor identity is not treated as content equality",
    )];

    const ANCHORS_WITH_UNRESOLVED_V2_SOURCE: [(&str, &str); 0] = [];

    #[test]
    fn verified_bootstrap_epoch_has_the_normative_twenty_six_fields() {
        assert_eq!(
            VERIFIED_BOOTSTRAP_EPOCH_FIELD_INVENTORY,
            [
                "local_provisioning_anchor",
                "local_provisioning_anchor_descriptor",
                "accepted",
                "pre_marker_bundle_frame",
                "pre_marker_bundle_frame_sha256",
                "pre_marker_bundle",
                "verified_fence",
                "campaign_declared",
                "declared_lifecycle",
                "final_epoch_manifest_sha256",
                "manifest_members",
                "manifest_member_digests",
                "roster_carriers",
                "roster_carrier_digests",
                "status_carriers",
                "status_carrier_digests",
                "ead_frames",
                "ead_frame_digests",
                "volume_heads",
                "volume_head_digests",
                "durable_decision",
                "campaign_admitted",
                "campaign_lifecycle",
                "runtime_observations",
                "hello",
                "branch",
            ]
        );
    }

    #[test]
    fn epoch_shape_binds_normative_schemas_encodings_and_cardinalities() {
        fn assert_canonical_binding<Schema, Encoding, Projection>(
            _value: &CanonicalBytesV2<Schema, Encoding, Projection>,
            schema_id: &str,
            encoding: &str,
        ) where
            Schema: CanonicalSchemaBinding,
            Encoding: CanonicalEncodingBinding,
        {
            assert_eq!(Schema::SCHEMA_ID, schema_id);
            assert_eq!(Encoding::ENCODING, encoding);
        }

        let (epoch, _marker) = test_epoch(default_test_anchor_sources(Vec::new()));
        assert_canonical_binding(
            &epoch.local_provisioning_anchor,
            "chaos.host-promotion-provisioning-anchor/v2",
            "CanonicalJson",
        );
        assert_canonical_binding(
            &epoch.pre_marker_bundle_frame,
            "chaos.pre-marker-authority-bundle/v2",
            "CanonicalJson",
        );
        assert_canonical_binding(
            &epoch.declared_lifecycle,
            "chaos.campaign-lifecycle/v1",
            "CanonicalJson",
        );
        assert_canonical_binding(
            &epoch.campaign_lifecycle,
            "chaos.campaign-lifecycle/v1",
            "CanonicalJson",
        );
        fn requires_provisioning_anchor_descriptor(
            _descriptor: &DescriptorObservationV2<ProvisioningAnchorDescriptorRole>,
        ) {
        }
        requires_provisioning_anchor_descriptor(&epoch.local_provisioning_anchor_descriptor);
        assert_eq!(epoch.manifest_members.len(), 15);
        assert_eq!(epoch.manifest_member_digests.len(), 16);
        assert!((1..=4).contains(&epoch.roster_carriers.values.len()));
        assert!((1..=4).contains(&epoch.roster_carrier_digests.values.len()));
        assert!((6..=12).contains(&epoch.status_carriers.values.len()));
        assert!((6..=12).contains(&epoch.status_carrier_digests.values.len()));
        assert_eq!(epoch.ead_frames.len(), 12);
        assert_eq!(epoch.ead_frame_digests.len(), 12);
        assert!((1..=16).contains(&epoch.volume_heads.values.len()));
        assert!((1..=16).contains(&epoch.volume_head_digests.values.len()));
        assert_eq!(epoch.runtime_observations.len(), 2);
    }

    #[test]
    fn authority_projection_traces_every_anchor_to_its_named_source_field() {
        assert_eq!(
            AUTHORITY_ANCHOR_SOURCE_TRACE,
            [
                ("pre_lock_session_hello_bytes", "epoch.hello"),
                (
                    "active_campaign_bytes",
                    "verified local read of /var/lib/cortexkit-chaos/active-campaign.json",
                ),
                ("host_witness_enrollment_bytes", "epoch.roster_carriers",),
                ("campaign_id", "epoch.accepted"),
                ("scenario_id", "epoch.manifest_members"),
                ("universe", "epoch.manifest_members"),
                ("active_marker_digest", "epoch.pre_marker_bundle"),
                ("admission_head_digest", "epoch.campaign_lifecycle"),
                ("pvc_uid", "epoch.volume_heads"),
                ("volume_handle", "epoch.volume_heads"),
                ("volume_generation", "epoch.volume_heads"),
                ("volume_enrollment_head_digest", "epoch.volume_head_digests",),
                ("signed_volume_head_envelope_bytes", "epoch.volume_heads",),
                ("connection_challenge", "epoch.accepted"),
                ("trusted_keys", "epoch.status_carriers"),
            ]
        );
        assert_eq!(
            AUTHORITY_ANCHOR_SOURCE_TRACE
                .iter()
                .filter(|(_, source)| source.starts_with("epoch."))
                .count(),
            14
        );
    }

    #[test]
    fn authority_projection_derives_each_anchor_from_its_named_attested_source() {
        let runner = trusted_key("runner", "runner-source-key", &test_signing_key(21));
        let host = trusted_key("host-witness", "host-source-key", &test_signing_key(22));
        let mut sources = default_test_anchor_sources(vec![runner, host]);
        sources.pre_lock_session_hello_bytes = b"epoch hello bytes".to_vec();
        let active_campaign_bytes = active_campaign_marker_test_bytes("campaign-from-local-marker");
        sources.active_campaign_bytes = active_campaign_bytes.clone();
        sources.host_witness_enrollment_bytes = b"epoch host enrollment bytes".to_vec();
        sources.campaign_id = "campaign-from-accepted".to_owned();
        sources.scenario_id = "scenario-from-manifest-members".to_owned();
        sources.universe = 73;
        sources.active_marker_digest = "4".repeat(64);
        sources.admission_head_digest = "5".repeat(64);
        sources.pvc_uid = "pvc-from-volume-head".to_owned();
        sources.volume_handle = "handle-from-volume-head".to_owned();
        sources.volume_generation = 91;
        sources.volume_enrollment_head_digest = "6".repeat(64);
        sources.signed_volume_head_envelope_bytes = b"current signed volume head".to_vec();
        sources.connection_challenge = [0x7a; 32];

        let roots = test_roots_from_sources(sources);
        assert_eq!(
            roots.pre_lock_session_hello_bytes(),
            b"epoch hello bytes",
            "pre_lock_session_hello_bytes must derive from epoch.hello"
        );
        assert_eq!(
            roots.active_campaign_bytes(),
            active_campaign_bytes,
            "active_campaign_bytes must derive from the verified local marker read"
        );
        assert_eq!(
            roots.host_witness_enrollment_bytes(),
            b"epoch host enrollment bytes",
            "host_witness_enrollment_bytes must derive from epoch.roster_carriers"
        );
        assert_eq!(roots.campaign_id(), "campaign-from-accepted");
        assert_eq!(roots.scenario_id(), "scenario-from-manifest-members");
        assert_eq!(roots.universe(), 73);
        assert_eq!(roots.active_marker_digest(), "4".repeat(64));
        assert_eq!(roots.admission_head_digest(), "5".repeat(64));
        assert_eq!(roots.pvc_uid(), "pvc-from-volume-head");
        assert_eq!(roots.volume_handle(), "handle-from-volume-head");
        assert_eq!(roots.volume_generation(), 91);
        assert_eq!(roots.volume_enrollment_head_digest(), "6".repeat(64));
        assert_eq!(
            roots.signed_volume_head_envelope_bytes(),
            b"current signed volume head"
        );
        assert_eq!(roots.connection_challenge(), [0x7a; 32]);
        assert_eq!(roots.trusted_keys().len(), 2);
        assert_eq!(roots.trusted_keys()[0].key_id, "runner-source-key");
        assert_eq!(roots.trusted_keys()[1].key_id, "host-source-key");
    }

    #[test]
    fn reverse_sweep_keeps_unprojected_epoch_fields_separate_from_external_sources() {
        assert_eq!(
            EPOCH_FIELDS_DELIBERATELY_UNPROJECTED
                .iter()
                .map(|(field, _)| *field)
                .collect::<Vec<_>>(),
            vec![
                "local_provisioning_anchor",
                "local_provisioning_anchor_descriptor",
                "pre_marker_bundle_frame",
                "pre_marker_bundle_frame_sha256",
                "verified_fence",
                "campaign_declared",
                "declared_lifecycle",
                "final_epoch_manifest_sha256",
                "manifest_member_digests",
                "roster_carrier_digests",
                "status_carrier_digests",
                "ead_frames",
                "ead_frame_digests",
                "durable_decision",
                "campaign_admitted",
                "runtime_observations",
                "branch",
            ]
        );
        assert!(
            EPOCH_FIELDS_DELIBERATELY_UNPROJECTED
                .iter()
                .all(|(_, reason)| !reason.is_empty())
        );
        assert_eq!(
            ANCHORS_SOURCED_ELSEWHERE_BY_DESIGN,
            [(
                "active_campaign_bytes",
                "the sidecar's own marker read supplies the L200 digest carried into L206 dual-signed digest agreement; descriptor identity is not treated as content equality",
            )]
        );
        assert_eq!(ANCHORS_WITH_UNRESOLVED_V2_SOURCE, []);
        assert!(
            EPOCH_FIELDS_DELIBERATELY_UNPROJECTED
                .iter()
                .all(|(field, _)| *field != "active_campaign_bytes")
        );
    }

    struct BootstrapExactnessFixture {
        roots: VerifiedAuthorityAnchors,
        hardening: InheritedFdProcessHardeningProof,
        hello: Value,
    }

    fn bootstrap_exactness_fixture() -> BootstrapExactnessFixture {
        let mut sources = default_test_anchor_sources(Vec::new());
        let mut hello = sample_artifact(V3Schema::PreLockSessionHello, "bootstrap-exactness");
        patch_lifecycle_scope(&mut hello, &sources.admission_head_digest);
        patch_lifecycle_volume(&mut hello, &sources.volume_enrollment_head_digest);
        patch_lifecycle_validity(&mut hello);
        hello["activeMarkerDigest"] = Value::String(sources.active_marker_digest.clone());
        hello["connectionChallengeBase64"] =
            Value::String(BASE64.encode(sources.connection_challenge));

        let sidecar_process = hello["newSidecarProcess"].clone();
        sources.pre_lock_session_hello_bytes = canonical(&hello);
        let roots = test_roots_from_sources(sources);
        let hardening = InheritedFdProcessHardeningProof {
            sidecar_process,
            held_receiver_lock_evidence: Value::Null,
            store_mount_identity: Value::Null,
        };

        parse_v3_artifact_for_parity(&canonical(&hello), V3Schema::PreLockSessionHello)
            .expect("exactness fixture follows the production hello schema");
        verify_bootstrap_exactness(&roots, &hardening, &hello)
            .expect("exactness fixture matches its trusted roots");
        BootstrapExactnessFixture {
            roots,
            hardening,
            hello,
        }
    }

    fn different_text(value: &Value) -> Value {
        Value::String(format!(
            "{}-different",
            value.as_str().expect("text comparison fixture")
        ))
    }

    fn different_digest(value: &Value) -> Value {
        let mut bytes = value
            .as_str()
            .expect("digest comparison fixture")
            .as_bytes()
            .to_vec();
        bytes[0] = if bytes[0] == b'0' { b'1' } else { b'0' };
        Value::String(String::from_utf8(bytes).expect("lowercase digest stays UTF-8"))
    }

    fn different_universe(value: &Value) -> Value {
        json!(value.as_u64().expect("universe comparison fixture") + 1)
    }

    fn different_decimal(value: &Value) -> Value {
        Value::String(
            (value
                .as_str()
                .expect("decimal comparison fixture")
                .parse::<u64>()
                .expect("canonical decimal fixture")
                + 1)
            .to_string(),
        )
    }

    fn different_challenge(value: &Value) -> Value {
        let mut bytes = BASE64
            .decode(value.as_str().expect("challenge comparison fixture"))
            .expect("canonical challenge base64");
        bytes[0] ^= 1;
        Value::String(BASE64.encode(bytes))
    }

    fn different_sidecar_process(value: &Value) -> Value {
        let mut process = value.clone();
        process["hostPid"] = json!(
            process["hostPid"]
                .as_u64()
                .expect("sidecar process host PID")
                + 1
        );
        process
    }

    fn assert_bootstrap_exactness_rejects(
        field_name: &str,
        replacement: fn(&Value) -> Value,
        expected_error: &str,
    ) {
        let BootstrapExactnessFixture {
            roots,
            hardening,
            mut hello,
        } = bootstrap_exactness_fixture();
        let accepted_hello = hello.clone();
        let original = hello
            .get(field_name)
            .expect("comparison field exists in constructed hello");
        let replacement = replacement(original);
        assert_ne!(
            *original, replacement,
            "comparison vector must falsify its field"
        );
        hello[field_name] = replacement;

        let changed_fields = accepted_hello
            .as_object()
            .expect("constructed hello is an object")
            .keys()
            .filter(|name| accepted_hello.get(*name) != hello.get(*name))
            .map(String::as_str)
            .collect::<Vec<_>>();
        assert_eq!(changed_fields, vec![field_name]);
        parse_v3_artifact_for_parity(&canonical(&hello), V3Schema::PreLockSessionHello)
            .expect("falsifying vector remains a schema-valid hello");
        assert_error_contains(
            verify_bootstrap_exactness(&roots, &hardening, &hello),
            expected_error,
        );
    }

    #[test]
    fn bootstrap_exactness_rejects_surviving_hello_campaign_mismatch() {
        assert_bootstrap_exactness_rejects(
            "campaignId",
            different_text,
            "bootstrap lifecycle scope differs from trusted roots",
        );
    }

    #[test]
    fn bootstrap_exactness_rejects_surviving_hello_scenario_mismatch() {
        assert_bootstrap_exactness_rejects(
            "scenarioId",
            different_text,
            "bootstrap lifecycle scope differs from trusted roots",
        );
    }

    #[test]
    fn bootstrap_exactness_rejects_surviving_hello_universe_mismatch() {
        assert_bootstrap_exactness_rejects(
            "universe",
            different_universe,
            "bootstrap lifecycle scope differs from trusted roots",
        );
    }

    #[test]
    fn bootstrap_exactness_rejects_surviving_hello_active_marker_mismatch() {
        assert_bootstrap_exactness_rejects(
            "activeMarkerDigest",
            different_digest,
            "bootstrap lifecycle scope differs from trusted roots",
        );
    }

    #[test]
    fn bootstrap_exactness_rejects_surviving_hello_admission_head_mismatch() {
        assert_bootstrap_exactness_rejects(
            "admissionHeadDigest",
            different_digest,
            "bootstrap lifecycle scope differs from trusted roots",
        );
    }

    #[test]
    fn bootstrap_exactness_rejects_surviving_hello_pvc_mismatch() {
        assert_bootstrap_exactness_rejects(
            "pvcUid",
            different_text,
            "bootstrap bytes differ from trusted host evidence",
        );
    }

    #[test]
    fn bootstrap_exactness_rejects_surviving_hello_volume_handle_mismatch() {
        assert_bootstrap_exactness_rejects(
            "volumeHandle",
            different_text,
            "bootstrap bytes differ from trusted host evidence",
        );
    }

    #[test]
    fn bootstrap_exactness_rejects_surviving_hello_volume_generation_mismatch() {
        assert_bootstrap_exactness_rejects(
            "volumeGeneration",
            different_decimal,
            "bootstrap bytes differ from trusted host evidence",
        );
    }

    #[test]
    fn bootstrap_exactness_rejects_surviving_hello_volume_enrollment_head_mismatch() {
        assert_bootstrap_exactness_rejects(
            "volumeEnrollmentHeadDigest",
            different_digest,
            "bootstrap bytes differ from trusted host evidence",
        );
    }

    #[test]
    fn bootstrap_exactness_rejects_surviving_hello_connection_challenge_mismatch() {
        assert_bootstrap_exactness_rejects(
            "connectionChallengeBase64",
            different_challenge,
            "bootstrap bytes differ from trusted host evidence",
        );
    }

    #[test]
    fn bootstrap_exactness_rejects_surviving_hello_sidecar_process_mismatch() {
        assert_bootstrap_exactness_rejects(
            "newSidecarProcess",
            different_sidecar_process,
            "bootstrap bytes differ from trusted host evidence",
        );
    }

    fn set_canonical_test_bytes(value: &mut Value, bytes: &[u8]) {
        value["bytesBase64"] = Value::String(BASE64.encode(bytes));
        value["byteLength"] = Value::String(bytes.len().to_string());
        value["sha256"] = Value::String(digest(bytes));
    }

    fn patch_lifecycle_scope(value: &mut Value, admission: &str) {
        value["campaignId"] = Value::String("campaign".to_owned());
        value["scenarioId"] = Value::String("scenario".to_owned());
        value["universe"] = json!(1);
        if value.get("activeMarkerDigest").is_some() {
            value["activeMarkerDigest"] = Value::String("1".repeat(64));
        }
        if value.get("admissionHeadDigest").is_some() {
            value["admissionHeadDigest"] = Value::String(admission.to_owned());
        }
    }

    fn patch_lifecycle_volume(value: &mut Value, volume_digest: &str) {
        value["pvcUid"] = Value::String("pvc".to_owned());
        value["volumeHandle"] = Value::String("volume".to_owned());
        value["volumeGeneration"] = Value::String("1".to_owned());
        if value.get("volumeEnrollmentHeadDigest").is_some() {
            value["volumeEnrollmentHeadDigest"] = Value::String(volume_digest.to_owned());
        }
        if value.get("rootGeneration").is_some() {
            value["rootGeneration"] = Value::String("1".to_owned());
        }
    }

    fn patch_lifecycle_validity(value: &mut Value) {
        value["bootId"] = Value::String("boot".to_owned());
        value["notBefore"] = Value::String("1".to_owned());
        value["expiresAt"] = Value::String("100".to_owned());
    }

    fn set_lifecycle_head_vector(value: &mut Value, journals: &StoreJournals) {
        for (axis, journal_id, journal) in [
            ("authority", AUTHORITY_JOURNAL_ID, &journals.authority),
            ("episodes", EPISODE_JOURNAL_ID, &journals.episodes),
            ("commands", COMMAND_JOURNAL_ID, &journals.commands),
            ("audit", AUDIT_JOURNAL_ID, &journals.audit),
        ] {
            let receipt = journals.replay(journal_id).unwrap().latest_receipt();
            value[format!("{axis}Receipt")] = receipt
                .map(StoreAppendReceipt::to_embedded_value)
                .unwrap_or(Value::Null);
            let (device, inode) = journal.descriptor_identity();
            value[format!("{axis}Head")] = json!({
                "schemaVersion": "chaos.aimock-journal-head-binding/v1",
                "tag": "JournalHeadBinding",
                "journalId": journal_id,
                "fileIdentity": {"device": device, "inode": inode},
                "sequence": receipt.map_or("0", StoreAppendReceipt::sequence),
                "endOffset": receipt.map_or("0", StoreAppendReceipt::end_offset),
                "headDigest": receipt.map_or(ZERO_SHA256, StoreAppendReceipt::head_digest),
            });
        }
    }

    struct AdapterTestClock;

    impl TrustedMonotonicClock for AdapterTestClock {
        fn boot_id(&self) -> Result<String, WireError> {
            Ok("boot".to_owned())
        }

        fn now_boottime(&self) -> Result<u64, WireError> {
            Ok(10)
        }
    }

    struct AdapterFixture {
        _cleanup: TempStore,
        root: PathBuf,
        adapter: AuthorityLifecycleAdapter,
        runner_signing: SigningKey,
        host_signing: SigningKey,
        runner: TrustedBootstrapKey,
        host: TrustedBootstrapKey,
        admission: String,
        initial_volume: String,
        no_prior: Value,
        ead_admission: Value,
        sidecar_process: Value,
    }

    struct EnrollmentStep {
        payload: Value,
        envelope: Vec<u8>,
        receipt: StoreAppendReceipt,
    }

    fn lifecycle_adapter_fixture(label: &str) -> AdapterFixture {
        let (cleanup, path, owner) = prepared_store(label);
        let lock_path = path.join(RECEIVER_LOCK_ENTRY);
        std::fs::write(&lock_path, b"").unwrap();
        std::fs::set_permissions(&lock_path, Permissions::from_mode(0o640)).unwrap();
        File::open(&lock_path).unwrap().sync_all().unwrap();
        File::open(&path).unwrap().sync_all().unwrap();

        let runner_signing = test_signing_key(11);
        let host_signing = test_signing_key(12);
        let runner = trusted_key("runner", "runner-key", &runner_signing);
        let host = trusted_key("host-witness", "host-key", &host_signing);
        let admission = "a".repeat(64);
        let initial_volume = "b".repeat(64);
        let active_campaign_bytes = active_campaign_marker_test_bytes("adapter-campaign");
        let host_enrollment_bytes = b"exact host enrollment bytes".to_vec();

        let mut no_prior = sample_artifact(V3Schema::NoPriorEnrollment, "no-prior");
        patch_lifecycle_scope(&mut no_prior, &admission);
        patch_lifecycle_volume(&mut no_prior, &initial_volume);
        patch_lifecycle_validity(&mut no_prior);
        no_prior["activeMarkerDigest"] = Value::String("1".repeat(64));
        let sidecar_process = no_prior["newSidecarProcess"].clone();
        let lock_metadata = std::fs::metadata(&lock_path).unwrap();
        no_prior["heldLockProof"]["lockDevice"] = Value::String(lock_metadata.dev().to_string());
        no_prior["heldLockProof"]["lockInode"] = Value::String(lock_metadata.ino().to_string());
        no_prior["heldLockProof"]["ownerProcess"] = sidecar_process.clone();
        let root_metadata = std::fs::metadata(&path).unwrap();
        no_prior["storeMountIdentity"]["mountDevice"] =
            Value::String(root_metadata.dev().to_string());
        no_prior["storeMountIdentity"]["mountInode"] =
            Value::String(root_metadata.ino().to_string());
        no_prior["storeMountIdentity"]["rootDirectoryIdentity"]["device"] =
            Value::String(root_metadata.dev().to_string());
        no_prior["storeMountIdentity"]["rootDirectoryIdentity"]["inode"] =
            Value::String(root_metadata.ino().to_string());

        let mut ead_admission =
            sample_artifact(V3Schema::ProcessActivation, "ead-admission")["eadAdmission"].clone();
        ead_admission["campaignId"] = Value::String("campaign".to_owned());
        ead_admission["admissionHeadSha256"] = Value::String(admission.clone());

        let mut hello = sample_artifact(V3Schema::PreLockSessionHello, "hello");
        patch_lifecycle_scope(&mut hello, &admission);
        patch_lifecycle_volume(&mut hello, &initial_volume);
        patch_lifecycle_validity(&mut hello);
        hello["activeMarkerDigest"] = Value::String("1".repeat(64));
        hello["newSidecarProcess"] = sidecar_process.clone();
        hello["connectionChallengeBase64"] = Value::String(BASE64.encode([0_u8; 32]));

        let roots = test_roots_from_sources(TestAnchorSources {
            pre_lock_session_hello_bytes: canonical(&hello),
            active_campaign_bytes,
            host_witness_enrollment_bytes: host_enrollment_bytes,
            campaign_id: "campaign".to_owned(),
            scenario_id: "scenario".to_owned(),
            universe: 1,
            active_marker_digest: "1".repeat(64),
            admission_head_digest: admission.clone(),
            pvc_uid: "pvc".to_owned(),
            volume_handle: "volume".to_owned(),
            volume_generation: 1,
            volume_enrollment_head_digest: initial_volume.clone(),
            signed_volume_head_envelope_bytes: Vec::new(),
            connection_challenge: [0_u8; 32],
            trusted_keys: vec![host.clone(), runner.clone()],
        });
        let hardening = InheritedFdProcessHardeningProof {
            sidecar_process: sidecar_process.clone(),
            held_receiver_lock_evidence: no_prior["heldLockProof"].clone(),
            store_mount_identity: no_prior["storeMountIdentity"].clone(),
        };
        let adapter = AuthorityLifecycleAdapter::bootstrap_for_test(
            roots,
            hardening,
            Box::new(AdapterTestClock),
            TestStoreRoot {
                path: path.clone(),
                owner,
            },
        )
        .unwrap();
        AdapterFixture {
            _cleanup: cleanup,
            root: path,
            adapter,
            runner_signing,
            host_signing,
            runner,
            host,
            admission,
            initial_volume,
            no_prior,
            ead_admission,
            sidecar_process,
        }
    }

    fn append_adapter_genesis(fixture: &mut AdapterFixture) -> StoreAppendReceipt {
        let envelope = dual_envelope(
            V3Schema::NoPriorEnrollment,
            "NoPriorEnrollment",
            "cortexkit-chaos-no-prior-enrollment/v1",
            &fixture.no_prior,
            (&fixture.runner, &fixture.runner_signing),
            (&fixture.host, &fixture.host_signing),
        );
        fixture
            .adapter
            .append_host_lifecycle_envelope(AuthorityRecordKind::NoPriorEnrollment, &envelope)
            .unwrap()
    }

    fn append_adapter_enrollment(
        fixture: &mut AdapterFixture,
        prior: &StoreAppendReceipt,
    ) -> EnrollmentStep {
        let material = fixture.adapter.begin_receiver_enrollment().unwrap();
        let receiver_key_id = material.key_id.to_owned();
        let receiver_spki_sha256 = material.spki_sha256.to_owned();
        let receiver_spki_base64 = material.spki_base64.clone();
        let mut payload = sample_artifact(V3Schema::ReceiverEnrollment, "enrollment");
        patch_lifecycle_scope(&mut payload, &fixture.admission);
        patch_lifecycle_volume(&mut payload, &fixture.initial_volume);
        patch_lifecycle_validity(&mut payload);
        payload["activeMarkerDigest"] = Value::String("1".repeat(64));
        payload["receiverRole"] = Value::String("authority-sidecar".to_owned());
        payload["receiverId"] = Value::String("receiver".to_owned());
        payload["receiverIncarnation"] = Value::String("2".repeat(64));
        payload["enrollmentId"] = Value::String("3".repeat(64));
        payload["receiverKeyId"] = Value::String(receiver_key_id);
        payload["receiverSpkiSha256"] = Value::String(receiver_spki_sha256);
        payload["receiverPublicKeySpkiBase64"] = Value::String(receiver_spki_base64);
        payload["challengeBase64"] = Value::String(BASE64.encode([0_u8; 32]));
        payload["sidecarProcess"] = fixture.sidecar_process.clone();
        payload["priorAuthorityReceipt"] = prior.to_embedded_value();
        let envelope = single_envelope(
            V3Schema::ReceiverEnrollment,
            "ReceiverEnrollment",
            "host-witness",
            "cortexkit-chaos-receiver-enrollment/v1",
            &payload,
            &fixture.host,
            &fixture.host_signing,
        );
        let receipt = fixture
            .adapter
            .append_host_lifecycle_envelope(AuthorityRecordKind::ReceiverEnrollment, &envelope)
            .unwrap();
        EnrollmentStep {
            payload,
            envelope,
            receipt,
        }
    }

    fn replay_payload(fixture: &AdapterFixture, enrollment: &EnrollmentStep) -> Value {
        let mut replay = sample_artifact(V3Schema::StoreReplayHeadReceipt, "replay");
        patch_lifecycle_scope(&mut replay, &fixture.admission);
        patch_lifecycle_volume(&mut replay, &fixture.initial_volume);
        patch_lifecycle_validity(&mut replay);
        copy_receiver_identity(&mut replay, &enrollment.payload);
        replay["activeMarkerDigest"] = Value::String("1".repeat(64));
        replay["receiverEnrollmentDigest"] = Value::String(digest(&enrollment.envelope));
        replay["receiverEnrollmentReceipt"] = enrollment.receipt.to_embedded_value();
        replay["heldLockProof"] = fixture.no_prior["heldLockProof"].clone();
        replay["sidecarProcess"] = fixture.sidecar_process.clone();
        set_lifecycle_head_vector(&mut replay, &fixture.adapter.journals);
        replay
    }

    fn append_adapter_replay(
        fixture: &mut AdapterFixture,
        enrollment: &EnrollmentStep,
    ) -> StoreAppendReceipt {
        let replay = replay_payload(fixture, enrollment);
        fixture
            .adapter
            .append_sidecar_lifecycle_payload(
                AuthorityRecordKind::StoreReplayHeadReceipt,
                &canonical(&replay),
            )
            .unwrap()
    }

    fn append_adapter_volume(fixture: &mut AdapterFixture) -> (Vec<u8>, StoreAppendReceipt) {
        let mut volume = sample_artifact(V3Schema::VolumeEnrollmentHead, "volume");
        patch_lifecycle_scope(&mut volume, &fixture.admission);
        patch_lifecycle_volume(&mut volume, &fixture.initial_volume);
        volume["activeMarkerDigest"] = Value::String("1".repeat(64));
        volume["everEnrolled"] = Value::Bool(true);
        set_lifecycle_head_vector(&mut volume, &fixture.adapter.journals);
        let envelope = single_envelope(
            V3Schema::VolumeEnrollmentHead,
            "VolumeEnrollmentHead",
            "runner",
            "cortexkit-chaos-volume-enrollment-head/v1",
            &volume,
            &fixture.runner,
            &fixture.runner_signing,
        );
        let receipt = fixture
            .adapter
            .append_host_lifecycle_envelope(
                AuthorityRecordKind::VolumeEnrollmentHeadAcknowledged,
                &envelope,
            )
            .unwrap();
        (envelope, receipt)
    }

    fn append_adapter_activation(
        fixture: &mut AdapterFixture,
        enrollment: &EnrollmentStep,
        volume_envelope: &[u8],
        volume_receipt: &StoreAppendReceipt,
    ) -> (Vec<u8>, StoreAppendReceipt) {
        let replay_envelope = fixture
            .adapter
            .lifecycle
            .store_replay
            .as_ref()
            .unwrap()
            .0
            .clone();
        let current_volume = fixture
            .adapter
            .roots
            .volume_enrollment_head_digest()
            .to_owned();
        let mut replay_attestation =
            sample_artifact(V3Schema::StoreReplayHeadAttestation, "replay-attestation");
        patch_lifecycle_scope(&mut replay_attestation, &fixture.admission);
        patch_lifecycle_volume(&mut replay_attestation, &current_volume);
        patch_lifecycle_validity(&mut replay_attestation);
        replay_attestation["activeMarkerDigest"] = Value::String("1".repeat(64));
        set_canonical_test_bytes(
            &mut replay_attestation["storeReplayHeadReceiptEnvelopeBytes"],
            &replay_envelope,
        );
        replay_attestation["storeReplayHeadReceiptDigest"] =
            Value::String(digest(&replay_envelope));
        replay_attestation["storeMountIdentity"] = fixture.no_prior["storeMountIdentity"].clone();
        replay_attestation["sidecarProcess"] = fixture.sidecar_process.clone();
        set_lifecycle_head_vector(&mut replay_attestation, &fixture.adapter.journals);
        let replay_attestation_envelope = single_envelope(
            V3Schema::StoreReplayHeadAttestation,
            "StoreReplayHeadAttestation",
            "host-witness",
            "cortexkit-chaos-aimock-store-replay-head-attestation/v1",
            &replay_attestation,
            &fixture.host,
            &fixture.host_signing,
        );

        let mut activation = sample_artifact(V3Schema::ProcessActivation, "activation");
        patch_lifecycle_scope(&mut activation, &fixture.admission);
        patch_lifecycle_volume(&mut activation, &current_volume);
        patch_lifecycle_validity(&mut activation);
        copy_receiver_identity(&mut activation, &enrollment.payload);
        activation["activeMarkerDigest"] = Value::String("1".repeat(64));
        activation["receiverEnrollmentDigest"] = Value::String(digest(&enrollment.envelope));
        activation["receiverEnrollmentReceipt"] = enrollment.receipt.to_embedded_value();
        activation["challengeBase64"] = Value::String(BASE64.encode([0_u8; 32]));
        activation["sidecarProcess"] = fixture.sidecar_process.clone();
        set_canonical_test_bytes(
            &mut activation["signedVolumeHeadEnvelopeBytes"],
            volume_envelope,
        );
        activation["signedVolumeHeadEnvelopeSha256"] = Value::String(digest(volume_envelope));
        activation["volumeHeadAcknowledgementReceipt"] = volume_receipt.to_embedded_value();
        set_canonical_test_bytes(
            &mut activation["storeReplayHeadReceiptEnvelopeBytes"],
            &replay_envelope,
        );
        activation["storeReplayHeadReceiptDigest"] = Value::String(digest(&replay_envelope));
        set_canonical_test_bytes(
            &mut activation["storeReplayHeadAttestationEnvelopeBytes"],
            &replay_attestation_envelope,
        );
        activation["storeReplayHeadAttestationDigest"] =
            Value::String(digest(&replay_attestation_envelope));
        activation["eadAdmission"] = fixture.ead_admission.clone();
        activation["priorAuthorityReceipt"] = volume_receipt.to_embedded_value();
        let envelope = single_envelope(
            V3Schema::ProcessActivation,
            "ProcessActivation",
            "host-witness",
            "cortexkit-chaos-process-activation/v1",
            &activation,
            &fixture.host,
            &fixture.host_signing,
        );
        let receipt = fixture
            .adapter
            .append_host_lifecycle_envelope(AuthorityRecordKind::ProcessActivation, &envelope)
            .unwrap();
        (envelope, receipt)
    }

    fn append_adapter_freshness(
        fixture: &mut AdapterFixture,
        enrollment: &EnrollmentStep,
        activation_envelope: &[u8],
        activation_receipt: &StoreAppendReceipt,
    ) -> StoreAppendReceipt {
        let current_volume = fixture
            .adapter
            .roots
            .volume_enrollment_head_digest()
            .to_owned();
        let mut freshness = sample_artifact(V3Schema::FreshnessHead, "freshness");
        patch_lifecycle_scope(&mut freshness, &fixture.admission);
        patch_lifecycle_volume(&mut freshness, &current_volume);
        patch_lifecycle_validity(&mut freshness);
        copy_receiver_identity(&mut freshness, &enrollment.payload);
        freshness["activeMarkerDigest"] = Value::String("1".repeat(64));
        freshness["receiverEnrollmentDigest"] = Value::String(digest(&enrollment.envelope));
        freshness["processActivationDigest"] = Value::String(digest(activation_envelope));
        freshness["processActivationReceipt"] = activation_receipt.to_embedded_value();
        freshness["eadAdmission"] = fixture.ead_admission.clone();
        freshness["sequence"] = Value::String("1".to_owned());
        freshness["priorFreshnessHeadDigest"] = Value::String(ZERO_SHA256.to_owned());
        freshness["priorAuthorityReceipt"] = activation_receipt.to_embedded_value();
        let envelope = single_envelope(
            V3Schema::FreshnessHead,
            "FreshnessHead",
            "host-witness",
            "cortexkit-chaos-freshness-head/v1",
            &freshness,
            &fixture.host,
            &fixture.host_signing,
        );
        fixture
            .adapter
            .append_host_lifecycle_envelope(AuthorityRecordKind::FreshnessHead, &envelope)
            .unwrap()
    }

    fn assert_illegal_lifecycle_kind(
        fixture: &mut AdapterFixture,
        kind: AuthorityRecordKind,
        seed: &str,
    ) {
        assert_error_contains(
            fixture.adapter.append_wrapped(kind, seed.as_bytes()),
            "authority lifecycle record order is illegal",
        );
    }

    struct FreshLifecycleFixture {
        fixture: AdapterFixture,
        no_prior_envelope: Vec<u8>,
        no_prior_receipt: StoreAppendReceipt,
        enrollment: EnrollmentStep,
        volume_envelope: Vec<u8>,
        volume_receipt: StoreAppendReceipt,
        activation_envelope: Vec<u8>,
        activation_receipt: StoreAppendReceipt,
        freshness_envelope: Vec<u8>,
        freshness_receipt: StoreAppendReceipt,
    }

    fn fresh_lifecycle_fixture(label: &str) -> FreshLifecycleFixture {
        let mut fixture = lifecycle_adapter_fixture(label);
        assert_eq!(fixture.adapter.lifecycle.phase, LifecyclePhase::Empty);

        let no_prior_envelope = dual_envelope(
            V3Schema::NoPriorEnrollment,
            "NoPriorEnrollment",
            "cortexkit-chaos-no-prior-enrollment/v1",
            &fixture.no_prior,
            (&fixture.runner, &fixture.runner_signing),
            (&fixture.host, &fixture.host_signing),
        );
        let no_prior_receipt = fixture
            .adapter
            .append_host_lifecycle_envelope(
                AuthorityRecordKind::NoPriorEnrollment,
                &no_prior_envelope,
            )
            .unwrap();
        assert_eq!(
            fixture.adapter.lifecycle.phase,
            LifecyclePhase::GenesisProof
        );

        let enrollment = append_adapter_enrollment(&mut fixture, &no_prior_receipt);
        assert_eq!(fixture.adapter.lifecycle.phase, LifecyclePhase::Enrolled);

        let replay = replay_payload(&fixture, &enrollment);
        fixture
            .adapter
            .append_sidecar_lifecycle_payload(
                AuthorityRecordKind::StoreReplayHeadReceipt,
                &canonical(&replay),
            )
            .unwrap();
        assert_eq!(
            fixture.adapter.lifecycle.phase,
            LifecyclePhase::ReplayAttested
        );

        let (volume_envelope, volume_receipt) = append_adapter_volume(&mut fixture);
        assert_eq!(
            fixture.adapter.lifecycle.phase,
            LifecyclePhase::VolumeAcknowledged
        );

        let (activation_envelope, activation_receipt) =
            append_adapter_activation(&mut fixture, &enrollment, &volume_envelope, &volume_receipt);
        assert_eq!(fixture.adapter.lifecycle.phase, LifecyclePhase::Activated);

        let freshness_receipt = append_adapter_freshness(
            &mut fixture,
            &enrollment,
            &activation_envelope,
            &activation_receipt,
        );
        assert_eq!(fixture.adapter.lifecycle.phase, LifecyclePhase::Fresh);
        let freshness_envelope = fixture
            .adapter
            .lifecycle
            .freshness
            .as_ref()
            .unwrap()
            .0
            .clone();

        FreshLifecycleFixture {
            fixture,
            no_prior_envelope,
            no_prior_receipt,
            enrollment,
            volume_envelope,
            volume_receipt,
            activation_envelope,
            activation_receipt,
            freshness_envelope,
            freshness_receipt,
        }
    }

    fn bound_artifact(
        kind: &str,
        schema: V3Schema,
        bytes: &[u8],
        receipt: &StoreAppendReceipt,
    ) -> Value {
        json!({
            "schemaVersion": "chaos.aimock-recovery-nested/v1",
            "tag": "BoundSignedArtifact",
            "artifactKind": kind,
            "artifactSchemaVersion": schema.version(),
            "exactBytes": canonical_bytes_value(bytes),
            "artifactSha256": digest(bytes),
            "storeReceipt": receipt.to_embedded_value(),
        })
    }

    fn prerequisite(tag: &str, volume_digest: &str, fields: Map<String, Value>) -> Value {
        let mut value = Map::from_iter([
            (
                "schemaVersion".to_owned(),
                Value::String("chaos.aimock-recovery-nested/v1".to_owned()),
            ),
            ("tag".to_owned(), Value::String(tag.to_owned())),
            ("prerequisiteKind".to_owned(), Value::String(tag.to_owned())),
            ("volumeGeneration".to_owned(), Value::String("1".to_owned())),
            (
                "volumeEnrollmentHeadDigest".to_owned(),
                Value::String(volume_digest.to_owned()),
            ),
        ]);
        value.extend(fields);
        Value::Object(value)
    }

    fn genesis_prerequisites(fresh: &FreshLifecycleFixture) -> Vec<(Value, StoreAppendReceipt)> {
        let current_volume = fresh
            .fixture
            .adapter
            .roots
            .volume_enrollment_head_digest()
            .to_owned();
        vec![
            (
                prerequisite(
                    "SignedVolumeHeadAcknowledgement",
                    &current_volume,
                    Map::from_iter([
                        (
                            "signedVolumeHeadBytes".to_owned(),
                            canonical_bytes_value(&fresh.volume_envelope),
                        ),
                        (
                            "signedVolumeHeadSha256".to_owned(),
                            Value::String(digest(&fresh.volume_envelope)),
                        ),
                        (
                            "authorityReceipt".to_owned(),
                            fresh.volume_receipt.to_embedded_value(),
                        ),
                    ]),
                ),
                fresh.volume_receipt.clone(),
            ),
            (
                prerequisite(
                    "NoPriorEnrollmentProof",
                    &current_volume,
                    Map::from_iter([
                        (
                            "exactProofBytes".to_owned(),
                            canonical_bytes_value(&fresh.no_prior_envelope),
                        ),
                        (
                            "proofSha256".to_owned(),
                            Value::String(digest(&fresh.no_prior_envelope)),
                        ),
                        (
                            "authorityReceipt".to_owned(),
                            fresh.no_prior_receipt.to_embedded_value(),
                        ),
                    ]),
                ),
                fresh.no_prior_receipt.clone(),
            ),
            (
                prerequisite(
                    "NewReceiverEnrollment",
                    &current_volume,
                    Map::from_iter([(
                        "enrollment".to_owned(),
                        bound_artifact(
                            "ReceiverEnrollment",
                            V3Schema::ReceiverEnrollment,
                            &fresh.enrollment.envelope,
                            &fresh.enrollment.receipt,
                        ),
                    )]),
                ),
                fresh.enrollment.receipt.clone(),
            ),
            (
                prerequisite(
                    "NewProcessActivation",
                    &current_volume,
                    Map::from_iter([(
                        "activation".to_owned(),
                        bound_artifact(
                            "ProcessActivation",
                            V3Schema::ProcessActivation,
                            &fresh.activation_envelope,
                            &fresh.activation_receipt,
                        ),
                    )]),
                ),
                fresh.activation_receipt.clone(),
            ),
            (
                prerequisite(
                    "CurrentFreshnessHead",
                    &current_volume,
                    Map::from_iter([(
                        "freshness".to_owned(),
                        bound_artifact(
                            "FreshnessHead",
                            V3Schema::FreshnessHead,
                            &fresh.freshness_envelope,
                            &fresh.freshness_receipt,
                        ),
                    )]),
                ),
                fresh.freshness_receipt.clone(),
            ),
            (
                prerequisite(
                    "CurrentAdmissionHead",
                    &current_volume,
                    Map::from_iter([
                        ("admission".to_owned(), fresh.fixture.ead_admission.clone()),
                        (
                            "acknowledgementRecordKind".to_owned(),
                            Value::String("FreshnessHead".to_owned()),
                        ),
                        (
                            "authorityAcknowledgementReceipt".to_owned(),
                            fresh.freshness_receipt.to_embedded_value(),
                        ),
                    ]),
                ),
                fresh.freshness_receipt.clone(),
            ),
            (
                prerequisite(
                    "CurrentVolumeEnrollment",
                    &current_volume,
                    Map::from_iter([
                        (
                            "signedVolumeHeadBytes".to_owned(),
                            canonical_bytes_value(&fresh.volume_envelope),
                        ),
                        (
                            "signedVolumeHeadSha256".to_owned(),
                            Value::String(digest(&fresh.volume_envelope)),
                        ),
                        (
                            "authorityAcknowledgementReceipt".to_owned(),
                            fresh.volume_receipt.to_embedded_value(),
                        ),
                    ]),
                ),
                fresh.volume_receipt.clone(),
            ),
        ]
    }

    fn recovery_for_prerequisites(
        prerequisites: &[(Value, StoreAppendReceipt)],
        plan_receipt: StoreAppendReceipt,
    ) -> RecoveryExecution {
        let repairs = prerequisites
            .iter()
            .enumerate()
            .map(|(index, (prerequisite, _))| PlannedRepair {
                repair_id: format!("{:064x}", index + 1),
                kind: "ReconcileAuthorityPrerequisite".to_owned(),
                element: json!({
                    "targetIdentity": {
                        "prerequisite": prerequisite,
                    },
                }),
                dependency: None,
            })
            .collect::<Vec<_>>();
        RecoveryExecution {
            plan: RecoveryPlan {
                bytes: Vec::new(),
                value: json!({"planId": "test-plan"}),
                repairs,
            },
            plan_receipt,
            next_repair: 0,
            completed_effect_receipts: BTreeMap::new(),
            completion_receipts: Vec::new(),
            completion_entries: Vec::new(),
            inventories: BTreeMap::new(),
            poisoned: false,
        }
    }

    struct PrerequisiteFixture {
        fresh: FreshLifecycleFixture,
        entries: Value,
        recovery: RecoveryExecution,
    }

    fn prerequisite_fixture(label: &str) -> PrerequisiteFixture {
        let fresh = fresh_lifecycle_fixture(label);
        let prerequisites = genesis_prerequisites(&fresh);
        let entries = Value::Array(
            prerequisites
                .iter()
                .map(|(prerequisite, receipt)| {
                    json!({
                        "prerequisite": prerequisite,
                        "authorityReceipt": receipt.to_embedded_value(),
                        "evidenceReceipt": null,
                        "disposition": "VerifiedExistingExact",
                    })
                })
                .collect(),
        );
        let recovery = recovery_for_prerequisites(&prerequisites, fresh.freshness_receipt.clone());
        PrerequisiteFixture {
            fresh,
            entries,
            recovery,
        }
    }

    fn verify_prerequisite_fixture(fixture: &PrerequisiteFixture) -> Result<(), WireError> {
        verify_seal_prerequisites(
            &fixture.entries,
            &fixture.recovery,
            Some(AuthorityRecordKind::NoPriorEnrollment),
            &fixture.fresh.fixture.adapter.journals,
            &fixture.fresh.fixture.adapter.lifecycle,
            &fixture.fresh.fixture.adapter.roots,
        )
    }

    fn append_unchecked_test_frame(
        journals: &mut StoreJournals,
        journal_id: &'static str,
        value: Value,
        schema: V3Schema,
    ) -> StoreAppendReceipt {
        let payload = canonical(&value);
        let receipt = journals
            .journal_mut(journal_id)
            .unwrap()
            .append_and_sync(&payload)
            .unwrap();
        journals
            .replay
            .get_mut(journal_id)
            .unwrap()
            .frames
            .push(ObservedFrame {
                payload,
                value,
                schema,
                receipt: receipt.clone(),
            });
        receipt
    }

    fn live_journal_head(journals: &StoreJournals, journal_id: &str) -> Value {
        let receipt = journals.replay(journal_id).unwrap().latest_receipt();
        let journal = match journal_id {
            AUTHORITY_JOURNAL_ID => &journals.authority,
            EPISODE_JOURNAL_ID => &journals.episodes,
            COMMAND_JOURNAL_ID => &journals.commands,
            AUDIT_JOURNAL_ID => &journals.audit,
            _ => panic!("fixed journal"),
        };
        let (device, inode) = journal.descriptor_identity();
        json!({
            "schemaVersion": "chaos.aimock-journal-head-binding/v1",
            "tag": "JournalHeadBinding",
            "journalId": journal_id,
            "fileIdentity": {"device": device, "inode": inode},
            "sequence": receipt.map_or("0", StoreAppendReceipt::sequence),
            "endOffset": receipt.map_or("0", StoreAppendReceipt::end_offset),
            "headDigest": receipt.map_or(ZERO_SHA256, StoreAppendReceipt::head_digest),
        })
    }

    fn complete_recovery_seal(fresh: &mut FreshLifecycleFixture) -> StoreAppendReceipt {
        let prerequisites = genesis_prerequisites(fresh);
        let plan_receipt = append_unchecked_test_frame(
            &mut fresh.fixture.adapter.journals,
            AUDIT_JOURNAL_ID,
            json!({
                "schemaVersion": V3Schema::RecoveryPlan.version(),
                "testRecord": "recovery-plan",
            }),
            V3Schema::RecoveryPlan,
        );
        let mut recovery = recovery_for_prerequisites(&prerequisites, plan_receipt.clone());
        recovery.next_repair = recovery.plan.repairs.len();
        recovery.completion_entries = recovery
            .plan
            .repairs
            .iter()
            .map(|repair| json!({"repairId": repair.repair_id}))
            .collect();
        for category in [
            "ImmutableBundles",
            "IngressBodies",
            "HandlerClosures",
            "EpisodeBoundaries",
        ] {
            let inventory = json!({
                "schemaVersion": V3Schema::RecoveryInventory.version(),
                "category": category,
                "items": [],
            });
            let receipt = append_unchecked_test_frame(
                &mut fresh.fixture.adapter.journals,
                AUDIT_JOURNAL_ID,
                inventory.clone(),
                V3Schema::RecoveryInventory,
            );
            recovery
                .inventories
                .insert(category.to_owned(), (receipt, inventory));
        }
        assert!(recovery.is_complete());
        fresh.fixture.adapter.recovery = Some(recovery);

        let recovery = fresh.fixture.adapter.recovery.as_ref().unwrap();
        let completion_vector = Value::Array(recovery.completion_entries.clone());
        let prerequisite_vector = prerequisites
            .iter()
            .map(|(prerequisite, receipt)| {
                json!({
                    "schemaVersion": "chaos.aimock-recovery-nested/v1",
                    "tag": "AuthorityPrerequisiteVectorEntry",
                    "prerequisite": prerequisite,
                    "authorityReceipt": receipt.to_embedded_value(),
                    "evidenceReceipt": null,
                    "disposition": "VerifiedExistingExact",
                })
            })
            .collect::<Vec<_>>();
        let mut seal = sample_artifact(V3Schema::SafePrefixRecoveryCompleted, "complete-seal");
        seal["campaignId"] = Value::String(fresh.fixture.adapter.roots.campaign_id().to_owned());
        seal["pvcUid"] = Value::String(fresh.fixture.adapter.roots.pvc_uid().to_owned());
        seal["volumeHandle"] =
            Value::String(fresh.fixture.adapter.roots.volume_handle().to_owned());
        seal["volumeGeneration"] =
            Value::String(fresh.fixture.adapter.roots.volume_generation().to_string());
        seal["volumeEnrollmentHeadDigest"] = Value::String(
            fresh
                .fixture
                .adapter
                .roots
                .volume_enrollment_head_digest()
                .to_owned(),
        );
        seal["oldReceiverEnrollmentDigest"] = Value::Null;
        seal["oldProcessActivationDigest"] = Value::Null;
        seal["newReceiverEnrollmentDigest"] = Value::String(digest(&fresh.enrollment.envelope));
        seal["newProcessActivationDigest"] = Value::String(digest(&fresh.activation_envelope));
        seal["priorAuthorityReceipt"] = fresh.freshness_receipt.to_embedded_value();
        seal["finalEpisodesHead"] =
            live_journal_head(&fresh.fixture.adapter.journals, EPISODE_JOURNAL_ID);
        seal["finalCommandsHead"] =
            live_journal_head(&fresh.fixture.adapter.journals, COMMAND_JOURNAL_ID);
        seal["finalAuditReceipt"] = fresh
            .fixture
            .adapter
            .journals
            .replay(AUDIT_JOURNAL_ID)
            .unwrap()
            .latest_receipt()
            .unwrap()
            .to_embedded_value();
        seal["recoveryPlanReceipt"] = plan_receipt.to_embedded_value();
        seal["orderedRepairCompletionVectorDigest"] = Value::String(
            domain_digest(
                "cortexkit-chaos-aimock-repair-completion-vector/v1",
                &completion_vector,
            )
            .unwrap(),
        );
        seal["orderedRepairCompletionCount"] =
            Value::String(recovery.completion_entries.len().to_string());
        seal["immutableBundlesInventoryReceipt"] = recovery.inventories["ImmutableBundles"]
            .0
            .to_embedded_value();
        seal["ingressBodiesInventoryReceipt"] =
            recovery.inventories["IngressBodies"].0.to_embedded_value();
        seal["handlerClosuresInventoryReceipt"] = recovery.inventories["HandlerClosures"]
            .0
            .to_embedded_value();
        seal["episodeBoundariesInventoryReceipt"] = recovery.inventories["EpisodeBoundaries"]
            .0
            .to_embedded_value();
        seal["authorityPrerequisiteVector"] = Value::Array(prerequisite_vector);
        seal["terminalSummary"] = Value::Array(Vec::new());
        seal["handlerSummary"] = Value::Array(Vec::new());
        seal["episodeBoundarySummary"] = Value::Array(Vec::new());
        seal["pendingRepairCount"] = Value::String("0".to_owned());
        seal["noPendingRepairs"] = Value::Bool(true);
        let receipt = fresh
            .fixture
            .adapter
            .append_recovery_seal(&canonical(&seal))
            .unwrap();
        assert_eq!(
            fresh.fixture.adapter.lifecycle.phase,
            LifecyclePhase::RecoverySealed
        );
        receipt
    }

    fn readiness_payload(
        fresh: &FreshLifecycleFixture,
        seal_receipt: &StoreAppendReceipt,
    ) -> Value {
        let mut readiness = sample_artifact(V3Schema::AuthorityReadiness, "readiness");
        patch_lifecycle_scope(&mut readiness, &fresh.fixture.admission);
        patch_lifecycle_volume(
            &mut readiness,
            fresh.fixture.adapter.roots.volume_enrollment_head_digest(),
        );
        patch_lifecycle_validity(&mut readiness);
        copy_receiver_identity(&mut readiness, &fresh.enrollment.payload);
        readiness["activeMarkerDigest"] = Value::String("1".repeat(64));
        readiness["receiverEnrollmentDigest"] = Value::String(digest(&fresh.enrollment.envelope));
        readiness["receiverEnrollmentReceipt"] = fresh.enrollment.receipt.to_embedded_value();
        readiness["processActivationDigest"] = Value::String(digest(&fresh.activation_envelope));
        readiness["processActivationReceipt"] = fresh.activation_receipt.to_embedded_value();
        readiness["currentFreshnessHeadDigest"] = Value::String(digest(&fresh.freshness_envelope));
        readiness["currentFreshnessHeadReceipt"] = fresh.freshness_receipt.to_embedded_value();
        readiness["eadAdmission"] = fresh.fixture.ead_admission.clone();
        set_canonical_test_bytes(
            &mut readiness["signedVolumeHeadEnvelopeBytes"],
            &fresh.volume_envelope,
        );
        readiness["signedVolumeHeadEnvelopeSha256"] = Value::String(digest(&fresh.volume_envelope));
        readiness["recoverySealReceipt"] = seal_receipt.to_embedded_value();
        readiness["priorAuthorityReceipt"] = seal_receipt.to_embedded_value();
        readiness["ready"] = Value::Bool(true);
        set_lifecycle_head_vector(&mut readiness, &fresh.fixture.adapter.journals);
        readiness
    }

    struct SummaryFixture {
        fixture: AdapterFixture,
        recovery: RecoveryExecution,
        seal: Value,
    }

    fn summary_fixture(label: &str) -> SummaryFixture {
        let mut fixture = lifecycle_adapter_fixture(label);
        let terminal_receipt = append_unchecked_test_frame(
            &mut fixture.adapter.journals,
            EPISODE_JOURNAL_ID,
            json!({
                "resultingState": "Delivered",
                "terminalCause": "ResponseFlushed",
            }),
            V3Schema::ReceiverAttestation,
        );
        let inventory_receipt = terminal_receipt.clone();
        let plan_receipt = terminal_receipt.clone();
        let handler_item = json!({
            "actionId": "action",
            "episode": 1,
            "attempt": 1,
            "handlerId": "handler",
            "handlerIncarnationId": "incarnation",
            "sourceKind": "HandlerClosed",
            "proofSha256": "1".repeat(64),
            "terminalReceipt": terminal_receipt.to_embedded_value(),
            "auditReceipt": terminal_receipt.to_embedded_value(),
        });
        let closure_receipts = Value::Array(vec![terminal_receipt.to_embedded_value()]);
        let boundary_item = json!({
            "actionId": "action",
            "episode": 1,
            "terminalReceipt": terminal_receipt.to_embedded_value(),
            "closureReceiptVector": closure_receipts,
            "closureReceiptVectorDigest": "2".repeat(64),
            "closureReceiptCount": "1",
            "boundaryReceipt": terminal_receipt.to_embedded_value(),
            "retainedSummarySha256": "3".repeat(64),
        });
        let mut recovery = recovery_for_prerequisites(&[], plan_receipt);
        recovery.inventories.insert(
            "HandlerClosures".to_owned(),
            (
                inventory_receipt.clone(),
                json!({"items": [handler_item.clone()]}),
            ),
        );
        recovery.inventories.insert(
            "EpisodeBoundaries".to_owned(),
            (inventory_receipt, json!({"items": [boundary_item.clone()]})),
        );
        let seal = json!({
            "handlerSummary": [{
                "actionId": handler_item["actionId"],
                "episode": handler_item["episode"],
                "attempt": handler_item["attempt"],
                "handlerId": handler_item["handlerId"],
                "handlerIncarnationId": handler_item["handlerIncarnationId"],
                "sourceKind": handler_item["sourceKind"],
                "proofSha256": handler_item["proofSha256"],
                "terminalReceipt": handler_item["terminalReceipt"],
                "closureOrDeathReceipt": handler_item["auditReceipt"],
            }],
            "episodeBoundarySummary": [{
                "actionId": boundary_item["actionId"],
                "episode": boundary_item["episode"],
                "terminalReceipt": boundary_item["terminalReceipt"],
                "coveredClosureReceipts": boundary_item["closureReceiptVector"],
                "coveredClosureVectorDigest": boundary_item["closureReceiptVectorDigest"],
                "coveredClosureCount": boundary_item["closureReceiptCount"],
                "boundaryReceipt": boundary_item["boundaryReceipt"],
                "retainedSummarySha256": boundary_item["retainedSummarySha256"],
            }],
            "terminalSummary": [{
                "actionId": boundary_item["actionId"],
                "episode": boundary_item["episode"],
                "terminalReceipt": boundary_item["terminalReceipt"],
                "terminalState": "Delivered",
                "terminalCause": "ResponseFlushed",
            }],
        });
        SummaryFixture {
            fixture,
            recovery,
            seal,
        }
    }

    fn verify_summary_fixture(fixture: &SummaryFixture) -> Result<(), WireError> {
        verify_seal_summaries(
            &fixture.seal,
            &fixture.recovery,
            &fixture.fixture.adapter.journals,
        )
    }

    fn sign_preimage(domain: &str, payload: &[u8]) -> Vec<u8> {
        let mut preimage = domain.as_bytes().to_vec();
        preimage.push(0);
        preimage.extend_from_slice(&(payload.len() as u32).to_be_bytes());
        preimage.extend_from_slice(payload);
        preimage
    }

    fn single_envelope(
        schema: V3Schema,
        tag: &str,
        role: &str,
        domain: &str,
        payload: &Value,
        trusted: &TrustedBootstrapKey,
        key: &SigningKey,
    ) -> Vec<u8> {
        let payload = canonical(payload);
        let signature = key.sign(&sign_preimage(domain, &payload));
        canonical(&json!({
            "schemaVersion": "chaos.aimock-single-signer-envelope/v1",
            "tag": "SingleSignerEnvelope",
            "innerPayloadSchemaVersion": schema.version(),
            "innerPayloadTag": tag,
            "signerRole": role,
            "signerKeyId": trusted.key_id,
            "signerSpkiSha256": trusted.spki_sha256,
            "payloadBase64": BASE64.encode(&payload),
            "payloadSha256": digest(&payload),
            "signatureBase64": BASE64.encode(signature.to_bytes()),
        }))
    }

    fn dual_envelope(
        schema: V3Schema,
        tag: &str,
        domain: &str,
        payload: &Value,
        runner: (&TrustedBootstrapKey, &SigningKey),
        host: (&TrustedBootstrapKey, &SigningKey),
    ) -> Vec<u8> {
        let payload = canonical(payload);
        let preimage = sign_preimage(domain, &payload);
        canonical(&json!({
            "schemaVersion": "chaos.aimock-dual-signer-envelope/v1",
            "tag": "DualSignerEnvelope",
            "innerPayloadSchemaVersion": schema.version(),
            "innerPayloadTag": tag,
            "payloadBase64": BASE64.encode(&payload),
            "payloadSha256": digest(&payload),
            "runnerKeyId": runner.0.key_id,
            "runnerSpkiSha256": runner.0.spki_sha256,
            "runnerSignatureBase64": BASE64.encode(runner.1.sign(&preimage).to_bytes()),
            "hostWitnessKeyId": host.0.key_id,
            "hostWitnessSpkiSha256": host.0.spki_sha256,
            "hostWitnessSignatureBase64": BASE64.encode(host.1.sign(&preimage).to_bytes()),
        }))
    }

    fn authority_record(
        kind: AuthorityRecordKind,
        encoded_payload: &[u8],
        prior: Value,
    ) -> Vec<u8> {
        canonical(&json!({
            "schemaVersion": "chaos.aimock-authority-record/v1",
            "recordKind": kind.wire_name(),
            "payloadEncoding": kind.encoding(),
            "payloadSchemaVersion": kind.schema().version(),
            "payloadTag": kind.tag(),
            "payloadBytesBase64": BASE64.encode(encoded_payload),
            "payloadByteLength": encoded_payload.len().to_string(),
            "payloadSha256": digest(encoded_payload),
            "priorAuthorityReceipt": prior,
        }))
    }

    fn set_receiver_material(payload: &mut Value, receiver: &TrustedBootstrapKey) {
        let mut spki = SPKI_PREFIX.to_vec();
        spki.extend_from_slice(&receiver.raw_public_key);
        payload["receiverRole"] = Value::String("authority-sidecar".to_owned());
        payload["receiverKeyId"] = Value::String(receiver.key_id.clone());
        payload["receiverSpkiSha256"] = Value::String(receiver.spki_sha256.clone());
        payload["receiverPublicKeySpkiBase64"] = Value::String(BASE64.encode(spki));
    }

    fn receiver_enrollment(receiver: &TrustedBootstrapKey, prior: Value, seed: &str) -> Value {
        let mut payload = sample_artifact(V3Schema::ReceiverEnrollment, seed);
        set_receiver_material(&mut payload, receiver);
        payload["priorAuthorityReceipt"] = prior;
        payload
    }

    fn copy_receiver_identity(payload: &mut Value, enrollment: &Value) {
        for field in [
            "receiverRole",
            "receiverId",
            "receiverIncarnation",
            "enrollmentId",
            "receiverKeyId",
            "receiverSpkiSha256",
        ] {
            if payload.get(field).is_some() {
                payload[field] = enrollment[field].clone();
            }
        }
    }

    fn store_replay_payload(enrollment: &Value, seed: &str) -> Value {
        let mut payload = sample_artifact(V3Schema::StoreReplayHeadReceipt, seed);
        copy_receiver_identity(&mut payload, enrollment);
        payload
    }

    struct TestAuthorityJournal {
        _cleanup: TempStore,
        journal: NativeStoreJournal,
    }

    impl TestAuthorityJournal {
        fn open(label: &str) -> Self {
            let (cleanup, root, _owner) = prepared_store(label);
            let directory = VerifiedStoreDirectory::open(&root).expect("open test Store");
            let (journal, _) = directory
                .open_journal(AUTHORITY_JOURNAL_ID)
                .expect("open authority journal");
            Self {
                _cleanup: cleanup,
                journal,
            }
        }

        fn append(
            &mut self,
            kind: AuthorityRecordKind,
            encoded_payload: &[u8],
            wrapped_prior: Value,
        ) -> StoreAppendReceipt {
            let record = authority_record(kind, encoded_payload, wrapped_prior);
            self.journal
                .append_and_sync(&record)
                .expect("append authority record")
        }

        fn replay(&mut self) -> JournalReplay {
            journal_replay(
                AUTHORITY_JOURNAL_ID,
                self.journal
                    .descriptor_replay_snapshot()
                    .expect("snapshot authority journal"),
            )
            .expect("replay authority journal")
        }
    }

    struct LifecycleTestKeys {
        runner_signing: SigningKey,
        host_signing: SigningKey,
        receiver_signing: SigningKey,
        runner: TrustedBootstrapKey,
        host: TrustedBootstrapKey,
        receiver: TrustedBootstrapKey,
    }

    impl LifecycleTestKeys {
        fn new() -> Self {
            let runner_signing = test_signing_key(11);
            let host_signing = test_signing_key(12);
            let receiver_signing = test_signing_key(13);
            let runner = trusted_key("runner", "runner-key", &runner_signing);
            let host = trusted_key("host-witness", "host-key", &host_signing);
            let receiver = trusted_key("authority-sidecar", "receiver-key", &receiver_signing);
            Self {
                runner_signing,
                host_signing,
                receiver_signing,
                runner,
                host,
                receiver,
            }
        }

        fn roots(&self) -> VerifiedAuthorityAnchors {
            test_roots(vec![self.runner.clone(), self.host.clone()])
        }
    }

    fn append_genesis(
        journal: &mut TestAuthorityJournal,
        keys: &LifecycleTestKeys,
        wrapped_prior: Value,
    ) -> StoreAppendReceipt {
        let payload = sample_artifact(V3Schema::NoPriorEnrollment, "genesis");
        let envelope = dual_envelope(
            V3Schema::NoPriorEnrollment,
            "NoPriorEnrollment",
            "cortexkit-chaos-no-prior-enrollment/v1",
            &payload,
            (&keys.runner, &keys.runner_signing),
            (&keys.host, &keys.host_signing),
        );
        journal.append(
            AuthorityRecordKind::NoPriorEnrollment,
            &envelope,
            wrapped_prior,
        )
    }

    fn append_enrollment(
        journal: &mut TestAuthorityJournal,
        keys: &LifecycleTestKeys,
        receiver: &TrustedBootstrapKey,
        inner_prior: Value,
        wrapped_prior: Value,
        seed: &str,
    ) -> (Value, StoreAppendReceipt) {
        let payload = receiver_enrollment(receiver, inner_prior, seed);
        let envelope = single_envelope(
            V3Schema::ReceiverEnrollment,
            "ReceiverEnrollment",
            "host-witness",
            "cortexkit-chaos-receiver-enrollment/v1",
            &payload,
            &keys.host,
            &keys.host_signing,
        );
        let receipt = journal.append(
            AuthorityRecordKind::ReceiverEnrollment,
            &envelope,
            wrapped_prior,
        );
        (payload, receipt)
    }

    fn append_store_replay(
        journal: &mut TestAuthorityJournal,
        enrollment: &Value,
        signer: (&TrustedBootstrapKey, &SigningKey),
        wrapped_prior: Value,
        seed: &str,
    ) -> StoreAppendReceipt {
        let payload = store_replay_payload(enrollment, seed);
        let envelope = single_envelope(
            V3Schema::StoreReplayHeadReceipt,
            "StoreReplayHeadReceipt",
            "authority-sidecar",
            "cortexkit-chaos-aimock-store-replay-head-receipt/v1",
            &payload,
            signer.0,
            signer.1,
        );
        journal.append(
            AuthorityRecordKind::StoreReplayHeadReceipt,
            &envelope,
            wrapped_prior,
        )
    }

    fn append_volume_acknowledgement(
        journal: &mut TestAuthorityJournal,
        keys: &LifecycleTestKeys,
        enrollment: &Value,
        wrapped_prior: Value,
    ) -> StoreAppendReceipt {
        let mut payload = sample_artifact(V3Schema::VolumeEnrollmentHead, "volume-acknowledgement");
        copy_receiver_identity(&mut payload, enrollment);
        let envelope = single_envelope(
            V3Schema::VolumeEnrollmentHead,
            "VolumeEnrollmentHead",
            "runner",
            "cortexkit-chaos-volume-enrollment-head/v1",
            &payload,
            &keys.runner,
            &keys.runner_signing,
        );
        journal.append(
            AuthorityRecordKind::VolumeEnrollmentHeadAcknowledged,
            &envelope,
            wrapped_prior,
        )
    }

    fn append_process_activation(
        journal: &mut TestAuthorityJournal,
        keys: &LifecycleTestKeys,
        enrollment: &Value,
        inner_prior: Value,
        wrapped_prior: Value,
    ) -> StoreAppendReceipt {
        let mut payload = sample_artifact(V3Schema::ProcessActivation, "process-activation");
        copy_receiver_identity(&mut payload, enrollment);
        payload["priorAuthorityReceipt"] = inner_prior;
        let envelope = single_envelope(
            V3Schema::ProcessActivation,
            "ProcessActivation",
            "host-witness",
            "cortexkit-chaos-process-activation/v1",
            &payload,
            &keys.host,
            &keys.host_signing,
        );
        journal.append(
            AuthorityRecordKind::ProcessActivation,
            &envelope,
            wrapped_prior,
        )
    }

    fn assert_error_contains<T>(result: Result<T, WireError>, expected: &str) {
        match result {
            Ok(_) => panic!("expected error containing {expected:?}"),
            Err(error) => assert!(
                error.to_string().contains(expected),
                "expected {expected:?}, got {error}"
            ),
        }
    }

    #[test]
    fn filesystem_publication_is_observed_on_disk_with_exact_fsync_descriptors() {
        let (_cleanup, root, owner) = prepared_store("filesystem-publication");
        let directory = VerifiedStoreDirectory::open(&root).unwrap();
        let directories = FixedDirectoryCapabilities::open(&directory, owner).unwrap();
        let bytes = b"exact command bundle";
        let temporary_name = format!(".cortexkit-tmp-{}", "a".repeat(64));
        let destination_name = format!("{}.json", digest(bytes));
        let temporary_path = root
            .join(COMMAND_BUNDLES_ENTRY)
            .join(COMMAND_BUNDLE_SHA256_ENTRY)
            .join(&temporary_name);
        let destination_path = temporary_path.with_file_name(&destination_name);
        std::fs::write(&temporary_path, bytes).unwrap();
        std::fs::set_permissions(&temporary_path, Permissions::from_mode(0o640)).unwrap();
        let (_, _, operation) =
            orphan_publication_case(&directories, &temporary_name, &destination_name, bytes);

        let effect =
            execute_filesystem_effect(&operation, &directories, &"b".repeat(64), &"c".repeat(64))
                .unwrap();

        assert!(!temporary_path.exists());
        assert_eq!(std::fs::read(&destination_path).unwrap(), bytes);
        let metadata = std::fs::metadata(&destination_path).unwrap();
        assert_eq!(metadata.mode() & 0o7777, 0o640);
        assert_eq!(metadata.nlink(), 1);
        assert_eq!(effect.required_fsync_receipts.len(), 2);
        let file_receipt = &effect.required_fsync_receipts[0];
        assert_eq!(file_receipt["directoryRole"], "CommandBundleDirectory");
        assert_eq!(file_receipt["entryName"], destination_name);
        assert_eq!(
            file_receipt["preMetadata"]["device"],
            metadata.dev().to_string()
        );
        assert_eq!(
            file_receipt["preMetadata"]["inode"],
            metadata.ino().to_string()
        );
        let directory_receipt = &effect.required_fsync_receipts[1];
        let directory_metadata = directories.command_bundles.descriptor.metadata().unwrap();
        assert_eq!(
            directory_receipt["postDirectoryIdentity"]["device"],
            directory_metadata.dev().to_string()
        );
        assert_eq!(
            directory_receipt["postDirectoryIdentity"]["inode"],
            directory_metadata.ino().to_string()
        );
        for receipt in &effect.required_fsync_receipts {
            assert_eq!(receipt["nativeOperationId"], effect.operation_id);
            let evidence = decode(&receipt["nativeEvidence"], "bytesBase64", 64 * 1024).unwrap();
            let evidence: Value = serde_json::from_slice(&evidence).unwrap();
            assert_eq!(evidence["nativeOperationId"], effect.operation_id);
            assert_eq!(evidence["syscall"], "fsync");
        }
    }

    #[test]
    fn no_replace_link_refuses_without_changing_existing_destination() {
        let (_cleanup, root, owner) = prepared_store("no-replace-link");
        let directory = VerifiedStoreDirectory::open(&root).unwrap();
        let directories = FixedDirectoryCapabilities::open(&directory, owner).unwrap();
        let parent = root
            .join(COMMAND_BUNDLES_ENTRY)
            .join(COMMAND_BUNDLE_SHA256_ENTRY);
        let source_name = "source";
        let destination_name = "destination";
        let source_path = parent.join(source_name);
        let destination_path = parent.join(destination_name);
        std::fs::write(&source_path, b"new bytes").unwrap();
        std::fs::write(&destination_path, b"preserved bytes").unwrap();
        let before = std::fs::metadata(&destination_path).unwrap();

        assert_error_contains(
            no_replace_link(
                &directories.command_bundles,
                source_name,
                &directories.command_bundles,
                destination_name,
            ),
            "destination already exists",
        );

        assert_eq!(
            std::fs::read(&destination_path).unwrap(),
            b"preserved bytes"
        );
        let after = std::fs::metadata(&destination_path).unwrap();
        assert_eq!(
            (before.dev(), before.ino(), before.len()),
            (after.dev(), after.ino(), after.len())
        );
        assert_eq!(std::fs::read(&source_path).unwrap(), b"new bytes");
    }

    #[test]
    fn filesystem_effect_refuses_a_missing_required_fsync_before_mutation() {
        let (_cleanup, root, owner) = prepared_store("missing-fsync");
        let directory = VerifiedStoreDirectory::open(&root).unwrap();
        let directories = FixedDirectoryCapabilities::open(&directory, owner).unwrap();
        let bytes = b"fsync plan must be complete";
        let temporary_name = format!(".cortexkit-tmp-{}", "d".repeat(64));
        let destination_name = format!("{}.json", digest(bytes));
        let temporary_path = root
            .join(COMMAND_BUNDLES_ENTRY)
            .join(COMMAND_BUNDLE_SHA256_ENTRY)
            .join(&temporary_name);
        let destination_path = temporary_path.with_file_name(&destination_name);
        std::fs::write(&temporary_path, bytes).unwrap();
        std::fs::set_permissions(&temporary_path, Permissions::from_mode(0o640)).unwrap();
        let (_, _, mut operation) =
            orphan_publication_case(&directories, &temporary_name, &destination_name, bytes);
        operation["requiredFsyncPlan"].as_array_mut().unwrap().pop();

        assert_error_contains(
            execute_filesystem_effect(&operation, &directories, &"e".repeat(64), &"f".repeat(64)),
            "fsync plan cardinality",
        );
        assert_eq!(std::fs::read(&temporary_path).unwrap(), bytes);
        assert!(!destination_path.exists());
    }

    #[test]
    fn sidecar_signing_guard_refuses_every_non_permitted_kind() {
        let mut fixture = lifecycle_adapter_fixture("sidecar-signing-complement");
        for kind in [
            AuthorityRecordKind::NoPriorEnrollment,
            AuthorityRecordKind::ReceiverSuperseded,
            AuthorityRecordKind::ReceiverEnrollment,
            AuthorityRecordKind::VolumeEnrollmentHeadAcknowledged,
            AuthorityRecordKind::ProcessActivation,
            AuthorityRecordKind::FreshnessHead,
            AuthorityRecordKind::Revocation,
            AuthorityRecordKind::SafePrefixRecoveryCompleted,
        ] {
            assert_error_contains(
                fixture
                    .adapter
                    .append_sidecar_lifecycle_payload(kind, b"not-json"),
                "sidecar signing is closed to typed lifecycle artifacts",
            );
        }
    }

    #[test]
    fn recovery_seal_append_is_refused_from_the_wrong_phase() {
        let mut fixture = lifecycle_adapter_fixture("seal-wrong-phase");
        assert_error_contains(
            fixture.adapter.append_wrapped(
                AuthorityRecordKind::SafePrefixRecoveryCompleted,
                b"not-json",
            ),
            "authority lifecycle record order is illegal",
        );
    }

    #[test]
    fn readiness_append_is_refused_from_the_wrong_phase() {
        let mut fresh = fresh_lifecycle_fixture("readiness-append-wrong-phase");
        assert_error_contains(
            fresh
                .fixture
                .adapter
                .append_wrapped(AuthorityRecordKind::AuthorityReadiness, b"not-json"),
            "authority lifecycle record order is illegal",
        );
    }

    #[test]
    fn finish_readiness_refuses_fresh_phase_before_parsing_payload() {
        let fresh = fresh_lifecycle_fixture("readiness-before-seal");
        assert_error_contains(
            fresh.fixture.adapter.finish_readiness(b"not-json"),
            "AuthorityReady cannot exist before the recovery seal",
        );
    }

    #[test]
    fn recovery_seal_refuses_an_unexecuted_repair_before_parsing_payload() {
        let mut fresh = fresh_lifecycle_fixture("incomplete-recovery-seal");
        let prerequisites = genesis_prerequisites(&fresh);
        let plan_receipt = append_unchecked_test_frame(
            &mut fresh.fixture.adapter.journals,
            AUDIT_JOURNAL_ID,
            json!({
                "schemaVersion": V3Schema::RecoveryPlan.version(),
                "testRecord": "incomplete-plan",
            }),
            V3Schema::RecoveryPlan,
        );
        let recovery = recovery_for_prerequisites(&prerequisites, plan_receipt);
        assert_eq!(recovery.next_repair, 0);
        assert!(!recovery.is_complete());
        fresh.fixture.adapter.recovery = Some(recovery);
        assert_error_contains(
            fresh.fixture.adapter.append_recovery_seal(b"not-json"),
            "recovery seal precedes completion or inventory",
        );
    }

    #[test]
    fn finish_readiness_is_the_only_path_to_a_revalidated_authority_ready() {
        let mut fresh = fresh_lifecycle_fixture("finish-readiness-only-constructor");
        let seal_receipt = complete_recovery_seal(&mut fresh);
        let readiness = readiness_payload(&fresh, &seal_receipt);
        let ready = fresh
            .fixture
            .adapter
            .finish_readiness(&canonical(&readiness))
            .unwrap();
        assert_eq!(ready.context.lifecycle.phase, LifecyclePhase::Ready);
        let authority = ready.use_authority().unwrap();
        assert_eq!(
            authority.receiver_enrollment_digest(),
            digest(&fresh.enrollment.envelope)
        );
        assert_eq!(
            authority.process_activation_digest(),
            digest(&fresh.activation_envelope)
        );
        assert_eq!(
            authority.freshness_head_digest(),
            digest(&fresh.freshness_envelope)
        );
        assert_eq!(
            authority.readiness_receipt().journal_id(),
            AUTHORITY_JOURNAL_ID
        );
    }

    #[test]
    fn readiness_rejects_an_internally_consistent_artifact_from_another_lifecycle_role() {
        let mut fresh = fresh_lifecycle_fixture("readiness-wrong-lifecycle-cut");
        let seal_receipt = complete_recovery_seal(&mut fresh);
        let mut readiness = readiness_payload(&fresh, &seal_receipt);
        readiness["receiverEnrollmentDigest"] = Value::String(digest(&fresh.activation_envelope));
        readiness["receiverEnrollmentReceipt"] = fresh.activation_receipt.to_embedded_value();
        assert_error_contains(
            fresh
                .fixture
                .adapter
                .finish_readiness(&canonical(&readiness)),
            "readiness does not bind the current lifecycle cut",
        );
    }

    #[test]
    fn seal_prerequisites_accept_the_complete_genesis_vector() {
        let fixture = prerequisite_fixture("prerequisite-positive");
        verify_prerequisite_fixture(&fixture).unwrap();
    }

    #[test]
    fn seal_prerequisites_require_an_array() {
        let mut fixture = prerequisite_fixture("prerequisite-array");
        fixture.entries = Value::Null;
        assert_error_contains(
            verify_prerequisite_fixture(&fixture),
            "authorityPrerequisiteVector must be an array",
        );
    }

    #[test]
    fn seal_prerequisites_require_a_current_lifecycle_start() {
        let fixture = prerequisite_fixture("prerequisite-start");
        assert_error_contains(
            verify_seal_prerequisites(
                &fixture.entries,
                &fixture.recovery,
                None,
                &fixture.fresh.fixture.adapter.journals,
                &fixture.fresh.fixture.adapter.lifecycle,
                &fixture.fresh.fixture.adapter.roots,
            ),
            "no current genesis/supersession start",
        );
    }

    #[test]
    fn seal_prerequisites_bind_expected_cardinality() {
        let mut fixture = prerequisite_fixture("prerequisite-cardinality");
        fixture.entries.as_array_mut().unwrap().pop();
        assert_error_contains(
            verify_prerequisite_fixture(&fixture),
            "authority prerequisite cardinality drift",
        );
    }

    #[test]
    fn seal_prerequisites_bind_the_complete_recovery_plan() {
        let mut fixture = prerequisite_fixture("prerequisite-complete-plan");
        fixture.recovery.plan.repairs.pop();
        assert_error_contains(
            verify_prerequisite_fixture(&fixture),
            "differ from the complete recovery plan",
        );
    }

    #[test]
    fn seal_prerequisites_bind_the_normative_order_independently_of_plan_order() {
        let mut fixture = prerequisite_fixture("prerequisite-order");
        fixture.entries.as_array_mut().unwrap().swap(0, 1);
        fixture.recovery.plan.repairs.swap(0, 1);
        assert_error_contains(
            verify_prerequisite_fixture(&fixture),
            "authority prerequisite order/value drift",
        );
    }

    #[test]
    fn seal_prerequisites_bind_each_value_to_its_planned_value() {
        let mut fixture = prerequisite_fixture("prerequisite-plan-value");
        fixture.recovery.plan.repairs[0].element["targetIdentity"]["prerequisite"]["planOnlyDrift"] =
            Value::Bool(true);
        assert_error_contains(
            verify_prerequisite_fixture(&fixture),
            "authority prerequisite order/value drift",
        );
    }

    #[test]
    fn seal_prerequisites_require_verified_existing_exact_disposition() {
        let mut fixture = prerequisite_fixture("prerequisite-disposition");
        fixture.entries[0]["disposition"] = Value::String("Repaired".to_owned());
        assert_error_contains(
            verify_prerequisite_fixture(&fixture),
            "authority prerequisite order/value drift",
        );
    }

    #[test]
    fn seal_prerequisites_reject_dual_receipts() {
        let mut fixture = prerequisite_fixture("prerequisite-dual-receipts");
        fixture.entries[0]["evidenceReceipt"] = fixture.entries[0]["authorityReceipt"].clone();
        assert_error_contains(
            verify_prerequisite_fixture(&fixture),
            "prerequisite receipt xor drift",
        );
    }

    #[test]
    fn seal_prerequisites_reject_absent_receipts() {
        let mut fixture = prerequisite_fixture("prerequisite-no-receipt");
        fixture.entries[0]["authorityReceipt"] = Value::Null;
        assert_error_contains(
            verify_prerequisite_fixture(&fixture),
            "prerequisite receipt xor drift",
        );
    }

    macro_rules! prerequisite_evidence_binding_test {
        ($name:ident, $index:expr) => {
            #[test]
            fn $name() {
                let mut fixture = prerequisite_fixture(stringify!($name));
                let entries = fixture.entries.as_array_mut().unwrap();
                let replacement = entries[($index + 2) % entries.len()]["authorityReceipt"].clone();
                entries[$index]["authorityReceipt"] = replacement;
                assert!(verify_prerequisite_fixture(&fixture).is_err());
            }
        };
    }

    prerequisite_evidence_binding_test!(seal_binds_signed_volume_prerequisite_evidence, 0);
    prerequisite_evidence_binding_test!(seal_binds_no_prior_prerequisite_evidence, 1);
    prerequisite_evidence_binding_test!(seal_binds_receiver_enrollment_prerequisite_evidence, 2);
    prerequisite_evidence_binding_test!(seal_binds_process_activation_prerequisite_evidence, 3);
    prerequisite_evidence_binding_test!(seal_binds_freshness_prerequisite_evidence, 4);
    prerequisite_evidence_binding_test!(seal_binds_admission_prerequisite_evidence, 5);
    prerequisite_evidence_binding_test!(seal_binds_current_volume_prerequisite_evidence, 6);

    #[test]
    fn seal_summaries_accept_a_fully_populated_fixture() {
        let fixture = summary_fixture("summary-positive");
        verify_summary_fixture(&fixture).unwrap();
    }

    #[test]
    fn seal_summaries_require_handler_inventory() {
        let mut fixture = summary_fixture("summary-handler-inventory");
        fixture.recovery.inventories.remove("HandlerClosures");
        assert_error_contains(
            verify_summary_fixture(&fixture),
            "handler inventory is absent",
        );
    }

    #[test]
    fn seal_summaries_require_boundary_inventory() {
        let mut fixture = summary_fixture("summary-boundary-inventory");
        fixture.recovery.inventories.remove("EpisodeBoundaries");
        assert_error_contains(
            verify_summary_fixture(&fixture),
            "boundary inventory is absent",
        );
    }

    #[test]
    fn seal_summaries_require_handler_summary_array() {
        let mut fixture = summary_fixture("summary-handler-array");
        fixture.seal["handlerSummary"] = Value::Null;
        assert_error_contains(
            verify_summary_fixture(&fixture),
            "handlerSummary must be an array",
        );
    }

    #[test]
    fn seal_summaries_require_boundary_summary_array() {
        let mut fixture = summary_fixture("summary-boundary-array");
        fixture.seal["episodeBoundarySummary"] = Value::Null;
        assert_error_contains(
            verify_summary_fixture(&fixture),
            "episodeBoundarySummary must be an array",
        );
    }

    #[test]
    fn seal_summaries_require_handler_inventory_items_array() {
        let mut fixture = summary_fixture("summary-handler-items-array");
        fixture
            .recovery
            .inventories
            .get_mut("HandlerClosures")
            .unwrap()
            .1["items"] = Value::Null;
        assert_error_contains(
            verify_summary_fixture(&fixture),
            "handler inventory items must be an array",
        );
    }

    #[test]
    fn seal_summaries_require_boundary_inventory_items_array() {
        let mut fixture = summary_fixture("summary-boundary-items-array");
        fixture
            .recovery
            .inventories
            .get_mut("EpisodeBoundaries")
            .unwrap()
            .1["items"] = Value::Null;
        assert_error_contains(
            verify_summary_fixture(&fixture),
            "boundary inventory items must be an array",
        );
    }

    #[test]
    fn seal_summaries_bind_handler_cardinality() {
        let mut fixture = summary_fixture("summary-handler-cardinality");
        fixture.seal["handlerSummary"] = Value::Array(Vec::new());
        assert_error_contains(
            verify_summary_fixture(&fixture),
            "summary/inventory cardinality drift",
        );
    }

    #[test]
    fn seal_summaries_bind_boundary_cardinality() {
        let mut fixture = summary_fixture("summary-boundary-cardinality");
        fixture.seal["episodeBoundarySummary"] = Value::Array(Vec::new());
        assert_error_contains(
            verify_summary_fixture(&fixture),
            "summary/inventory cardinality drift",
        );
    }

    macro_rules! handler_summary_field_binding_test {
        ($name:ident, $field:literal) => {
            #[test]
            fn $name() {
                let mut fixture = summary_fixture(stringify!($name));
                fixture.seal["handlerSummary"][0][$field] = Value::String("drift".to_owned());
                assert_error_contains(
                    verify_summary_fixture(&fixture),
                    "handler summary differs from inventory",
                );
            }
        };
    }

    handler_summary_field_binding_test!(seal_handler_summary_binds_action_id, "actionId");
    handler_summary_field_binding_test!(seal_handler_summary_binds_episode, "episode");
    handler_summary_field_binding_test!(seal_handler_summary_binds_attempt, "attempt");
    handler_summary_field_binding_test!(seal_handler_summary_binds_handler_id, "handlerId");
    handler_summary_field_binding_test!(
        seal_handler_summary_binds_handler_incarnation_id,
        "handlerIncarnationId"
    );
    handler_summary_field_binding_test!(seal_handler_summary_binds_source_kind, "sourceKind");
    handler_summary_field_binding_test!(seal_handler_summary_binds_proof_sha256, "proofSha256");
    handler_summary_field_binding_test!(
        seal_handler_summary_binds_terminal_receipt,
        "terminalReceipt"
    );

    #[test]
    fn seal_handler_summary_binds_closure_or_death_receipt() {
        let mut fixture = summary_fixture("summary-handler-closure-receipt");
        fixture.seal["handlerSummary"][0]["closureOrDeathReceipt"] = Value::Null;
        assert_error_contains(
            verify_summary_fixture(&fixture),
            "handler summary closure receipt drift",
        );
    }

    macro_rules! boundary_summary_field_binding_test {
        ($name:ident, $field:literal) => {
            #[test]
            fn $name() {
                let mut fixture = summary_fixture(stringify!($name));
                fixture.seal["episodeBoundarySummary"][0][$field] =
                    Value::String("drift".to_owned());
                assert_error_contains(
                    verify_summary_fixture(&fixture),
                    "episode boundary summary differs from inventory",
                );
            }
        };
    }

    boundary_summary_field_binding_test!(seal_boundary_summary_binds_action_id, "actionId");
    boundary_summary_field_binding_test!(seal_boundary_summary_binds_episode, "episode");
    boundary_summary_field_binding_test!(
        seal_boundary_summary_binds_terminal_receipt,
        "terminalReceipt"
    );
    boundary_summary_field_binding_test!(
        seal_boundary_summary_binds_covered_closure_receipts,
        "coveredClosureReceipts"
    );
    boundary_summary_field_binding_test!(
        seal_boundary_summary_binds_covered_closure_vector_digest,
        "coveredClosureVectorDigest"
    );
    boundary_summary_field_binding_test!(
        seal_boundary_summary_binds_covered_closure_count,
        "coveredClosureCount"
    );
    boundary_summary_field_binding_test!(
        seal_boundary_summary_binds_boundary_receipt,
        "boundaryReceipt"
    );
    boundary_summary_field_binding_test!(
        seal_boundary_summary_binds_retained_summary_sha256,
        "retainedSummarySha256"
    );

    #[test]
    fn seal_summaries_require_terminal_summary_array() {
        let mut fixture = summary_fixture("summary-terminal-array");
        fixture.seal["terminalSummary"] = Value::Null;
        assert_error_contains(
            verify_summary_fixture(&fixture),
            "terminalSummary must be an array",
        );
    }

    #[test]
    fn seal_summaries_bind_terminal_cardinality() {
        let mut fixture = summary_fixture("summary-terminal-cardinality");
        fixture.seal["terminalSummary"] = Value::Array(Vec::new());
        assert_error_contains(
            verify_summary_fixture(&fixture),
            "terminal summary/boundary cardinality drift",
        );
    }

    #[test]
    fn seal_terminal_summary_requires_receipt_in_episode_replay() {
        let mut fixture = summary_fixture("summary-terminal-replay");
        let mut missing = fixture.seal["terminalSummary"][0]["terminalReceipt"].clone();
        missing["sequence"] = Value::String("999".to_owned());
        fixture
            .recovery
            .inventories
            .get_mut("EpisodeBoundaries")
            .unwrap()
            .1["items"][0]["terminalReceipt"] = missing.clone();
        fixture.seal["episodeBoundarySummary"][0]["terminalReceipt"] = missing.clone();
        fixture.seal["terminalSummary"][0]["terminalReceipt"] = missing;
        assert_error_contains(
            verify_summary_fixture(&fixture),
            "terminal summary receipt is absent from episode replay",
        );
    }

    #[test]
    fn seal_terminal_summary_binds_action_id() {
        let mut fixture = summary_fixture("summary-terminal-action");
        fixture.seal["terminalSummary"][0]["actionId"] = Value::String("drift".to_owned());
        assert_error_contains(
            verify_summary_fixture(&fixture),
            "terminal summary differs from episode replay",
        );
    }

    #[test]
    fn seal_terminal_summary_binds_episode() {
        let mut fixture = summary_fixture("summary-terminal-episode");
        fixture.seal["terminalSummary"][0]["episode"] = Value::String("drift".to_owned());
        assert_error_contains(
            verify_summary_fixture(&fixture),
            "terminal summary differs from episode replay",
        );
    }

    #[test]
    fn seal_terminal_summary_binds_receipt() {
        let mut fixture = summary_fixture("summary-terminal-receipt");
        fixture.seal["terminalSummary"][0]["terminalReceipt"] = Value::Null;
        assert_error_contains(
            verify_summary_fixture(&fixture),
            "terminal summary differs from episode replay",
        );
    }

    #[test]
    fn seal_terminal_summary_binds_state() {
        let mut fixture = summary_fixture("summary-terminal-state");
        fixture.seal["terminalSummary"][0]["terminalState"] = Value::String("Aborted".to_owned());
        assert_error_contains(
            verify_summary_fixture(&fixture),
            "terminal summary differs from episode replay",
        );
    }

    #[test]
    fn seal_terminal_summary_requires_replay_state() {
        let mut fixture = summary_fixture("summary-terminal-missing-state");
        fixture
            .fixture
            .adapter
            .journals
            .replay
            .get_mut(EPISODE_JOURNAL_ID)
            .unwrap()
            .frames[0]
            .value = json!({"terminalCause": "ResponseFlushed"});
        assert_error_contains(
            verify_summary_fixture(&fixture),
            "terminal replay payload lacks state",
        );
    }

    #[test]
    fn seal_terminal_summary_requires_replay_cause() {
        let mut fixture = summary_fixture("summary-terminal-missing-cause");
        fixture
            .fixture
            .adapter
            .journals
            .replay
            .get_mut(EPISODE_JOURNAL_ID)
            .unwrap()
            .frames[0]
            .value = json!({"resultingState": "Delivered"});
        assert_error_contains(
            verify_summary_fixture(&fixture),
            "terminal replay payload lacks cause",
        );
    }

    #[test]
    fn seal_terminal_summary_binds_cause() {
        let mut fixture = summary_fixture("summary-terminal-cause");
        fixture.seal["terminalSummary"][0]["terminalCause"] =
            Value::String("ClientLostBeforeDelivery".to_owned());
        assert_error_contains(
            verify_summary_fixture(&fixture),
            "terminal summary cause drift",
        );
    }

    #[test]
    #[ignore = "no semantic check binds this envelope's digest to an expected value; receipt-chain coverage is not semantic verification"]
    fn volume_acknowledgement_envelope_digest_is_not_semantically_verified() {}

    #[test]
    // Covers reachability: every phase transition from genesis to a served authority cut
    // composes on one store. It does NOT prove the cut is revalidated at use — neutering
    // assert_current leaves this test green, because a walk that never goes stale cannot
    // observe staleness. The revalidation guarantee is proved by the authority_use_*
    // tests, which construct the stale states this walk never reaches.
    fn schema_valid_recovery_capstone_walks_genesis_to_authority_cut() {
        let mut fixture = lifecycle_adapter_fixture("recovery-capstone");
        assert_eq!(fixture.adapter.lifecycle.phase, LifecyclePhase::Empty);

        let no_prior_envelope = dual_envelope(
            V3Schema::NoPriorEnrollment,
            "NoPriorEnrollment",
            "cortexkit-chaos-no-prior-enrollment/v1",
            &fixture.no_prior,
            (&fixture.runner, &fixture.runner_signing),
            (&fixture.host, &fixture.host_signing),
        );
        let no_prior_receipt = fixture
            .adapter
            .append_host_lifecycle_envelope(
                AuthorityRecordKind::NoPriorEnrollment,
                &no_prior_envelope,
            )
            .unwrap();
        assert_eq!(
            fixture.adapter.lifecycle.phase,
            LifecyclePhase::GenesisProof
        );
        let enrollment = append_adapter_enrollment(&mut fixture, &no_prior_receipt);
        assert_eq!(fixture.adapter.lifecycle.phase, LifecyclePhase::Enrolled);

        let repair_bytes = b"capstone repair";
        let temporary_name = format!(".cortexkit-tmp-{}", "1".repeat(64));
        let bundle_name = format!("{}.json", digest(repair_bytes));
        let temporary_path = fixture
            .root
            .join(COMMAND_BUNDLES_ENTRY)
            .join(COMMAND_BUNDLE_SHA256_ENTRY)
            .join(&temporary_name);
        std::fs::write(&temporary_path, repair_bytes).unwrap();
        std::fs::set_permissions(&temporary_path, Permissions::from_mode(0o640)).unwrap();
        let (filesystem_target, filesystem_disposition, filesystem_operation) =
            orphan_publication_case(
                &fixture.adapter.directories,
                &temporary_name,
                &bundle_name,
                repair_bytes,
            );
        let filesystem_repair_id = "f".repeat(64);
        let filesystem_element = plan_element(
            &filesystem_repair_id,
            "ReconcileOrphanTemporary",
            &filesystem_target,
            &filesystem_disposition,
        );

        let plan_id = "4".repeat(64);
        let mut plan_value = sample_artifact(V3Schema::RecoveryPlan, "capstone-plan");
        plan_value["planId"] = Value::String(plan_id.clone());
        plan_value["orderedIntents"] = Value::Array(Vec::new());
        plan_value["campaignId"] = Value::String(fixture.adapter.roots.campaign_id().to_owned());
        plan_value["pvcUid"] = Value::String(fixture.adapter.roots.pvc_uid().to_owned());
        plan_value["volumeHandle"] =
            Value::String(fixture.adapter.roots.volume_handle().to_owned());
        plan_value["volumeGeneration"] =
            Value::String(fixture.adapter.roots.volume_generation().to_string());
        plan_value["volumeEnrollmentHeadDigest"] = Value::String(fixture.initial_volume.clone());
        plan_value["newReceiverEnrollmentDigest"] = Value::String(digest(&enrollment.envelope));
        plan_value["newProcessActivationDigest"] = Value::String("a".repeat(64));
        for (field_name, journal_id) in [
            ("preRecoveryAuthorityHead", AUTHORITY_JOURNAL_ID),
            ("preRecoveryEpisodesHead", EPISODE_JOURNAL_ID),
            ("preRecoveryCommandsHead", COMMAND_JOURNAL_ID),
            ("preRecoveryAuditHead", AUDIT_JOURNAL_ID),
        ] {
            plan_value[field_name] = live_journal_head(&fixture.adapter.journals, journal_id);
        }
        let stable_heads = [
            plan_value["preRecoveryEpisodesHead"].clone(),
            plan_value["preRecoveryCommandsHead"].clone(),
            plan_value["preRecoveryAuditHead"].clone(),
        ];
        bind_empty_pre_recovery_inventories(&mut plan_value, &stable_heads);

        let root_bindings = [
            (
                "immutableBundleRoot",
                "preRecoveryImmutableBundleInventoryRoot",
            ),
            ("ingressBodyRoot", "preRecoveryIngressBodyInventoryRoot"),
            (
                "handlerClosureRoot",
                "preRecoveryHandlerClosureInventoryRoot",
            ),
            (
                "episodeBoundaryRoot",
                "preRecoveryEpisodeBoundaryInventoryRoot",
            ),
        ];
        let committed_roots = root_bindings
            .iter()
            .map(|(_, plan_field)| plan_value[*plan_field].clone())
            .collect::<Vec<_>>();
        let mut replay = replay_payload(&fixture, &enrollment);
        for ((replay_field, _), root) in root_bindings.iter().zip(&committed_roots) {
            replay[*replay_field] = root.clone();
        }
        fixture
            .adapter
            .append_sidecar_lifecycle_payload(
                AuthorityRecordKind::StoreReplayHeadReceipt,
                &canonical(&replay),
            )
            .unwrap();
        assert_eq!(
            fixture.adapter.lifecycle.phase,
            LifecyclePhase::ReplayAttested
        );

        let (volume_envelope, volume_receipt) = append_adapter_volume(&mut fixture);
        assert_eq!(
            fixture.adapter.lifecycle.phase,
            LifecyclePhase::VolumeAcknowledged
        );
        let (activation_envelope, activation_receipt) =
            append_adapter_activation(&mut fixture, &enrollment, &volume_envelope, &volume_receipt);
        assert_eq!(fixture.adapter.lifecycle.phase, LifecyclePhase::Activated);
        let freshness_receipt = append_adapter_freshness(
            &mut fixture,
            &enrollment,
            &activation_envelope,
            &activation_receipt,
        );
        assert_eq!(fixture.adapter.lifecycle.phase, LifecyclePhase::Fresh);
        let freshness_envelope = fixture
            .adapter
            .lifecycle
            .freshness
            .as_ref()
            .unwrap()
            .0
            .clone();
        let mut fresh = FreshLifecycleFixture {
            fixture,
            no_prior_envelope,
            no_prior_receipt,
            enrollment,
            volume_envelope,
            volume_receipt,
            activation_envelope,
            activation_receipt,
            freshness_envelope,
            freshness_receipt,
        };

        let prerequisites = genesis_prerequisites(&fresh);
        let prerequisite_repairs = prerequisites
            .iter()
            .enumerate()
            .map(|(index, (prerequisite, receipt))| {
                authority_prerequisite_repair(&format!("{:064x}", index + 1), prerequisite, receipt)
            })
            .collect::<Vec<_>>();
        let mut ordered_intents = prerequisite_repairs
            .iter()
            .map(|(element, _)| element.clone())
            .collect::<Vec<_>>();
        ordered_intents.push(filesystem_element.clone());
        plan_value["orderedIntents"] = Value::Array(ordered_intents);
        plan_value["newProcessActivationDigest"] =
            Value::String(digest(&fresh.activation_envelope));
        for (field_name, journal_id) in [
            ("preRecoveryAuthorityHead", AUTHORITY_JOURNAL_ID),
            ("preRecoveryEpisodesHead", EPISODE_JOURNAL_ID),
            ("preRecoveryCommandsHead", COMMAND_JOURNAL_ID),
            ("preRecoveryAuditHead", AUDIT_JOURNAL_ID),
        ] {
            plan_value[field_name] = live_journal_head(&fresh.fixture.adapter.journals, journal_id);
        }
        for ((_, plan_field), committed_root) in root_bindings.iter().zip(&committed_roots) {
            assert_eq!(&plan_value[*plan_field], committed_root);
        }

        let plan = RecoveryPlan::parse(&canonical(&plan_value)).unwrap();
        fresh.fixture.adapter.begin_recovery(plan).unwrap();
        assert_eq!(fresh.fixture.adapter.lifecycle.phase, LifecyclePhase::Fresh);
        let plan_receipt = fresh
            .fixture
            .adapter
            .recovery
            .as_ref()
            .unwrap()
            .plan_receipt
            .clone();

        for (element, operation) in &prerequisite_repairs {
            let intent = intent_bytes(&plan_id, &plan_receipt, element, operation.clone());
            let performed = fresh
                .fixture
                .adapter
                .execute_next_recovery_repair(&intent)
                .unwrap();
            let completion = no_op_completion_bytes(&plan_id, &plan_receipt, element, &performed);
            fresh
                .fixture
                .adapter
                .append_recovery_completion(&completion, &performed)
                .unwrap();
            assert_eq!(fresh.fixture.adapter.lifecycle.phase, LifecyclePhase::Fresh);
        }

        let filesystem_intent = intent_bytes(
            &plan_id,
            &plan_receipt,
            &filesystem_element,
            filesystem_operation,
        );
        let filesystem_performed = fresh
            .fixture
            .adapter
            .execute_next_recovery_repair(&filesystem_intent)
            .unwrap();
        let filesystem_completion = filesystem_completion_bytes(
            &plan_id,
            &plan_receipt,
            &filesystem_element,
            &filesystem_performed,
        );
        fresh
            .fixture
            .adapter
            .append_recovery_completion(&filesystem_completion, &filesystem_performed)
            .unwrap();
        assert_eq!(fresh.fixture.adapter.lifecycle.phase, LifecyclePhase::Fresh);

        let published_path = temporary_path.with_file_name(&bundle_name);
        assert!(!temporary_path.exists());
        assert_eq!(std::fs::read(&published_path).unwrap(), repair_bytes);
        let observed_bundle = observed_entry(
            &fresh.fixture.adapter.directories.command_bundles,
            &bundle_name,
            "ImmutableCommandBundleT0",
        )
        .unwrap();
        let mut inventory_item = sample_definition(
            V3Schema::RecoveryInventory,
            "ImmutableBundleInventoryItem",
            "capstone-published-bundle",
        );
        inventory_item["bundleContentIdentity"] =
            observed_bundle["fileIdentity"]["contentIdentity"].clone();
        inventory_item["bundleFileIdentity"] = observed_bundle["fileIdentity"].clone();
        inventory_item["sourceT0Receipt"] = Value::Null;
        inventory_item["referenceStatus"] = Value::String("Unreferenced".to_owned());
        inventory_item["legalDisposition"] = Value::String("UnreferencedT0Retained".to_owned());

        for category in [
            "ImmutableBundles",
            "IngressBodies",
            "HandlerClosures",
            "EpisodeBoundaries",
        ] {
            let items = if category == "ImmutableBundles" {
                Value::Array(vec![inventory_item.clone()])
            } else {
                Value::Array(Vec::new())
            };
            let total_byte_length = if category == "ImmutableBundles" {
                repair_bytes.len()
            } else {
                0
            };
            let inventory = json!({
                "schemaVersion": V3Schema::RecoveryInventory.version(),
                "planId": plan_id,
                "recoveryPlanReceipt": plan_receipt.to_embedded_value(),
                "category": category,
                "items": items,
                "itemCount": items.as_array().unwrap().len().to_string(),
                "totalByteLength": total_byte_length.to_string(),
                "itemVectorDigest": domain_digest(
                    "cortexkit-chaos-aimock-recovery-inventory-items/v1",
                    &items,
                ).unwrap(),
                "sourceJournalPrefixHeads": {
                    "schemaVersion": "chaos.aimock-recovery-nested/v1",
                    "tag": "SourceJournalPrefixHeads",
                    "authority": fresh.fixture.adapter.journals
                        .replay(AUTHORITY_JOURNAL_ID).unwrap()
                        .latest_receipt().unwrap().to_embedded_value(),
                    "episodes": null,
                    "commands": null,
                    "audit": fresh.fixture.adapter.journals
                        .replay(AUDIT_JOURNAL_ID).unwrap()
                        .latest_receipt().unwrap().to_embedded_value(),
                },
            });
            fresh
                .fixture
                .adapter
                .append_recovery_inventory(&canonical(&inventory))
                .unwrap();
            assert_eq!(fresh.fixture.adapter.lifecycle.phase, LifecyclePhase::Fresh);
        }
        assert!(
            fresh
                .fixture
                .adapter
                .recovery
                .as_ref()
                .unwrap()
                .is_complete()
        );

        let seal = {
            let recovery = fresh.fixture.adapter.recovery.as_ref().unwrap();
            let completion_vector = Value::Array(recovery.completion_entries.clone());
            let prerequisite_vector = prerequisites
                .iter()
                .map(|(prerequisite, receipt)| {
                    json!({
                        "schemaVersion": "chaos.aimock-recovery-nested/v1",
                        "tag": "AuthorityPrerequisiteVectorEntry",
                        "prerequisite": prerequisite,
                        "authorityReceipt": receipt.to_embedded_value(),
                        "evidenceReceipt": null,
                        "disposition": "VerifiedExistingExact",
                    })
                })
                .collect::<Vec<_>>();
            let mut seal = sample_artifact(V3Schema::SafePrefixRecoveryCompleted, "capstone-seal");
            seal["campaignId"] =
                Value::String(fresh.fixture.adapter.roots.campaign_id().to_owned());
            seal["pvcUid"] = Value::String(fresh.fixture.adapter.roots.pvc_uid().to_owned());
            seal["volumeHandle"] =
                Value::String(fresh.fixture.adapter.roots.volume_handle().to_owned());
            seal["volumeGeneration"] =
                Value::String(fresh.fixture.adapter.roots.volume_generation().to_string());
            seal["volumeEnrollmentHeadDigest"] = Value::String(
                fresh
                    .fixture
                    .adapter
                    .roots
                    .volume_enrollment_head_digest()
                    .to_owned(),
            );
            seal["oldReceiverEnrollmentDigest"] = Value::Null;
            seal["oldProcessActivationDigest"] = Value::Null;
            seal["newReceiverEnrollmentDigest"] = Value::String(digest(&fresh.enrollment.envelope));
            seal["newProcessActivationDigest"] = Value::String(digest(&fresh.activation_envelope));
            seal["priorAuthorityReceipt"] = fresh.freshness_receipt.to_embedded_value();
            seal["finalEpisodesHead"] =
                live_journal_head(&fresh.fixture.adapter.journals, EPISODE_JOURNAL_ID);
            seal["finalCommandsHead"] =
                live_journal_head(&fresh.fixture.adapter.journals, COMMAND_JOURNAL_ID);
            seal["finalAuditReceipt"] = fresh
                .fixture
                .adapter
                .journals
                .replay(AUDIT_JOURNAL_ID)
                .unwrap()
                .latest_receipt()
                .unwrap()
                .to_embedded_value();
            seal["recoveryPlanReceipt"] = recovery.plan_receipt.to_embedded_value();
            seal["orderedRepairCompletionVectorDigest"] = Value::String(
                domain_digest(
                    "cortexkit-chaos-aimock-repair-completion-vector/v1",
                    &completion_vector,
                )
                .unwrap(),
            );
            seal["orderedRepairCompletionCount"] =
                Value::String(recovery.completion_entries.len().to_string());
            seal["immutableBundlesInventoryReceipt"] = recovery.inventories["ImmutableBundles"]
                .0
                .to_embedded_value();
            seal["ingressBodiesInventoryReceipt"] =
                recovery.inventories["IngressBodies"].0.to_embedded_value();
            seal["handlerClosuresInventoryReceipt"] = recovery.inventories["HandlerClosures"]
                .0
                .to_embedded_value();
            seal["episodeBoundariesInventoryReceipt"] = recovery.inventories["EpisodeBoundaries"]
                .0
                .to_embedded_value();
            seal["authorityPrerequisiteVector"] = Value::Array(prerequisite_vector);
            seal["terminalSummary"] = Value::Array(Vec::new());
            seal["handlerSummary"] = Value::Array(Vec::new());
            seal["episodeBoundarySummary"] = Value::Array(Vec::new());
            seal["pendingRepairCount"] = Value::String("0".to_owned());
            seal["noPendingRepairs"] = Value::Bool(true);
            seal
        };
        let seal_receipt = fresh
            .fixture
            .adapter
            .append_recovery_seal(&canonical(&seal))
            .unwrap();
        assert_eq!(
            fresh.fixture.adapter.lifecycle.phase,
            LifecyclePhase::RecoverySealed
        );

        let readiness = readiness_payload(&fresh, &seal_receipt);
        let expected_volume = fresh.fixture.initial_volume.clone();
        let ready = fresh
            .fixture
            .adapter
            .finish_readiness(&canonical(&readiness))
            .unwrap();
        let authority_cut = ready.use_authority().unwrap();
        assert_eq!(
            authority_cut.volume_enrollment_head_digest(),
            expected_volume
        );
        assert_eq!(
            authority_cut.process_activation_digest(),
            digest(&fresh.activation_envelope)
        );
    }

    #[test]
    fn two_kind_recovery_executes_once_and_completes_with_real_filesystem_state() {
        let mut fixture = lifecycle_adapter_fixture("two-kind-recovery");
        append_adapter_genesis(&mut fixture);
        let root = fixture.root.clone();
        let directories = &fixture.adapter.directories;

        let bundle_bytes = b"published by recovery";
        let temporary_name = format!(".cortexkit-tmp-{}", "1".repeat(64));
        let bundle_name = format!("{}.json", digest(bundle_bytes));
        let bundle_temporary_path = root
            .join(COMMAND_BUNDLES_ENTRY)
            .join(COMMAND_BUNDLE_SHA256_ENTRY)
            .join(&temporary_name);
        let bundle_path = bundle_temporary_path.with_file_name(&bundle_name);
        std::fs::write(&bundle_temporary_path, bundle_bytes).unwrap();
        std::fs::set_permissions(&bundle_temporary_path, Permissions::from_mode(0o640)).unwrap();

        let ingress_bytes = b"contradictory ingress body";
        let ingress_sha = digest(ingress_bytes);
        let ingress_name = format!("1-{ingress_sha}.bin");
        let ingress_path = root.join(INGRESS_BODIES_ENTRY).join(&ingress_name);
        std::fs::write(&ingress_path, ingress_bytes).unwrap();
        std::fs::set_permissions(&ingress_path, Permissions::from_mode(0o640)).unwrap();
        let first_repair_id = "2".repeat(64);
        let second_repair_id = "3".repeat(64);
        let quarantine_name = format!("{ingress_sha}-{second_repair_id}-{ingress_sha}.quarantine");
        let quarantine_path = root.join(QUARANTINE_ENTRY).join(&quarantine_name);

        let (orphan_target, orphan_disposition, orphan_operation) =
            orphan_publication_case(directories, &temporary_name, &bundle_name, bundle_bytes);
        let (ingress_target, ingress_disposition, ingress_operation) =
            ingress_quarantine_case(directories, &ingress_name, &quarantine_name);
        let elements = vec![
            plan_element(
                &first_repair_id,
                "ReconcileOrphanTemporary",
                &orphan_target,
                &orphan_disposition,
            ),
            plan_element(
                &second_repair_id,
                "ReconcileIngressBody",
                &ingress_target,
                &ingress_disposition,
            ),
        ];
        let plan_id = "4".repeat(64);
        let mut plan_value = sample_artifact(V3Schema::RecoveryPlan, "two-kind-plan");
        plan_value["planId"] = Value::String(plan_id.clone());
        plan_value["orderedIntents"] = Value::Array(elements.clone());
        let plan_heads = [
            journal_head(AUTHORITY_JOURNAL_ID, None),
            journal_head(EPISODE_JOURNAL_ID, None),
            journal_head(COMMAND_JOURNAL_ID, None),
            journal_head(AUDIT_JOURNAL_ID, None),
        ];
        for (head, field_name) in plan_heads.iter().zip([
            "preRecoveryAuthorityHead",
            "preRecoveryEpisodesHead",
            "preRecoveryCommandsHead",
            "preRecoveryAuditHead",
        ]) {
            plan_value[field_name] = head.clone();
        }
        let inventory_heads = plan_heads[1..].to_vec();
        bind_empty_pre_recovery_inventories(&mut plan_value, &inventory_heads);
        let plan = RecoveryPlan::parse(&canonical(&plan_value)).unwrap();
        let mut execution =
            RecoveryExecution::append_plan(plan, &mut fixture.adapter.journals).unwrap();
        let plan_receipt = execution.plan_receipt.clone();
        let activation = "5".repeat(64);

        let first_intent = intent_bytes(&plan_id, &plan_receipt, &elements[0], orphan_operation);
        let mut wrong_intent: Value = serde_json::from_slice(&first_intent).unwrap();
        wrong_intent["repairId"] = Value::String("f".repeat(64));
        assert_error_contains(
            execution.validate_intent(&canonical(&wrong_intent)),
            "current plan element",
        );
        let first_performed = execution
            .execute_intent_once(
                &first_intent,
                &mut fixture.adapter.journals,
                directories,
                &activation,
                &fixture.adapter.lifecycle,
                &fixture.adapter.roots,
            )
            .unwrap();
        let published_before_retry = std::fs::read(&bundle_path).unwrap();
        let published_metadata_before_retry = std::fs::metadata(&bundle_path).unwrap();
        assert_error_contains(
            execution.execute_intent_once(
                &first_intent,
                &mut fixture.adapter.journals,
                directories,
                &activation,
                &fixture.adapter.lifecycle,
                &fixture.adapter.roots,
            ),
            "differs from live dirfd observation",
        );
        assert_eq!(std::fs::read(&bundle_path).unwrap(), published_before_retry);
        let published_metadata_after_retry = std::fs::metadata(&bundle_path).unwrap();
        assert_eq!(
            (
                published_metadata_before_retry.dev(),
                published_metadata_before_retry.ino(),
                published_metadata_before_retry.len(),
                published_metadata_before_retry.mode(),
                published_metadata_before_retry.nlink(),
            ),
            (
                published_metadata_after_retry.dev(),
                published_metadata_after_retry.ino(),
                published_metadata_after_retry.len(),
                published_metadata_after_retry.mode(),
                published_metadata_after_retry.nlink(),
            )
        );
        let first_completion =
            filesystem_completion_bytes(&plan_id, &plan_receipt, &elements[0], &first_performed);
        execution
            .append_completion(
                &first_completion,
                &first_performed,
                &mut fixture.adapter.journals,
            )
            .unwrap();

        let second_intent = intent_bytes(&plan_id, &plan_receipt, &elements[1], ingress_operation);
        let second_performed = execution
            .execute_intent(
                &second_intent,
                &mut fixture.adapter.journals,
                directories,
                &activation,
                &fixture.adapter.lifecycle,
                &fixture.adapter.roots,
            )
            .unwrap();
        let second_completion =
            filesystem_completion_bytes(&plan_id, &plan_receipt, &elements[1], &second_performed);
        execution
            .append_completion(
                &second_completion,
                &second_performed,
                &mut fixture.adapter.journals,
            )
            .unwrap();

        assert!(!bundle_temporary_path.exists());
        assert_eq!(std::fs::read(&bundle_path).unwrap(), bundle_bytes);
        let bundle_metadata = std::fs::metadata(&bundle_path).unwrap();
        assert_eq!(bundle_metadata.mode() & 0o7777, 0o640);
        assert_eq!(bundle_metadata.nlink(), 1);
        assert!(!ingress_path.exists());
        assert_eq!(std::fs::read(&quarantine_path).unwrap(), ingress_bytes);
        let quarantine_metadata = std::fs::metadata(&quarantine_path).unwrap();
        assert_eq!(quarantine_metadata.mode() & 0o7777, 0o640);
        assert_eq!(quarantine_metadata.nlink(), 1);

        let observed_bundle = observed_entry(
            &directories.command_bundles,
            &bundle_name,
            "ImmutableCommandBundleT0",
        )
        .unwrap();
        let mut inventory_item = sample_definition(
            V3Schema::RecoveryInventory,
            "ImmutableBundleInventoryItem",
            "published-bundle",
        );
        inventory_item["bundleContentIdentity"] =
            observed_bundle["fileIdentity"]["contentIdentity"].clone();
        inventory_item["bundleFileIdentity"] = observed_bundle["fileIdentity"].clone();
        inventory_item["sourceT0Receipt"] = Value::Null;
        inventory_item["referenceStatus"] = Value::String("Unreferenced".to_owned());
        inventory_item["legalDisposition"] = Value::String("UnreferencedT0Retained".to_owned());
        append_inventories(
            &mut execution,
            &mut fixture.adapter.journals,
            directories,
            Some(inventory_item),
        );
        assert!(execution.is_complete());
    }

    #[test]
    fn lifecycle_adapter_exercises_every_legal_step_through_fresh() {
        let mut fixture = lifecycle_adapter_fixture("legal-through-fresh");
        assert_eq!(fixture.adapter.lifecycle.phase, LifecyclePhase::Empty);

        let genesis_receipt = append_adapter_genesis(&mut fixture);
        assert_eq!(
            fixture.adapter.lifecycle.phase,
            LifecyclePhase::GenesisProof
        );

        let enrollment = append_adapter_enrollment(&mut fixture, &genesis_receipt);
        assert_eq!(fixture.adapter.lifecycle.phase, LifecyclePhase::Enrolled);

        append_adapter_replay(&mut fixture, &enrollment);
        assert_eq!(
            fixture.adapter.lifecycle.phase,
            LifecyclePhase::ReplayAttested
        );

        let (volume_envelope, volume_receipt) = append_adapter_volume(&mut fixture);
        assert_eq!(
            fixture.adapter.lifecycle.phase,
            LifecyclePhase::VolumeAcknowledged
        );

        let (activation_envelope, activation_receipt) =
            append_adapter_activation(&mut fixture, &enrollment, &volume_envelope, &volume_receipt);
        assert_eq!(fixture.adapter.lifecycle.phase, LifecyclePhase::Activated);

        append_adapter_freshness(
            &mut fixture,
            &enrollment,
            &activation_envelope,
            &activation_receipt,
        );
        assert_eq!(fixture.adapter.lifecycle.phase, LifecyclePhase::Fresh);
    }

    #[test]
    fn lifecycle_adapter_reports_order_error_for_wrong_kind_at_every_phase() {
        let mut fixture = lifecycle_adapter_fixture("wrong-kind-every-phase");
        assert_illegal_lifecycle_kind(
            &mut fixture,
            AuthorityRecordKind::ProcessActivation,
            "wrong-empty",
        );

        let genesis_receipt = append_adapter_genesis(&mut fixture);
        assert_illegal_lifecycle_kind(
            &mut fixture,
            AuthorityRecordKind::ProcessActivation,
            "wrong-genesis",
        );

        let enrollment = append_adapter_enrollment(&mut fixture, &genesis_receipt);
        assert_illegal_lifecycle_kind(
            &mut fixture,
            AuthorityRecordKind::ProcessActivation,
            "wrong-enrolled",
        );

        append_adapter_replay(&mut fixture, &enrollment);
        assert_illegal_lifecycle_kind(
            &mut fixture,
            AuthorityRecordKind::ProcessActivation,
            "wrong-replay",
        );

        let (volume_envelope, volume_receipt) = append_adapter_volume(&mut fixture);
        assert_illegal_lifecycle_kind(
            &mut fixture,
            AuthorityRecordKind::FreshnessHead,
            "wrong-volume",
        );

        let (activation_envelope, activation_receipt) =
            append_adapter_activation(&mut fixture, &enrollment, &volume_envelope, &volume_receipt);
        assert_illegal_lifecycle_kind(
            &mut fixture,
            AuthorityRecordKind::ProcessActivation,
            "wrong-activated",
        );

        append_adapter_freshness(
            &mut fixture,
            &enrollment,
            &activation_envelope,
            &activation_receipt,
        );
        assert_illegal_lifecycle_kind(
            &mut fixture,
            AuthorityRecordKind::ProcessActivation,
            "wrong-fresh",
        );
    }

    #[test]
    fn wrapped_append_rejects_non_immediate_wrapper_receipt() {
        let mut fixture = lifecycle_adapter_fixture("bad-wrapper-prior");
        let genesis_receipt = append_adapter_genesis(&mut fixture);
        let material = fixture.adapter.begin_receiver_enrollment().unwrap();
        let receiver_key_id = material.key_id.to_owned();
        let receiver_spki_sha256 = material.spki_sha256.to_owned();
        let receiver_spki_base64 = material.spki_base64.clone();
        let mut enrollment = sample_artifact(V3Schema::ReceiverEnrollment, "bad-wrapper");
        patch_lifecycle_scope(&mut enrollment, &fixture.admission);
        patch_lifecycle_volume(&mut enrollment, &fixture.initial_volume);
        patch_lifecycle_validity(&mut enrollment);
        enrollment["activeMarkerDigest"] = Value::String("1".repeat(64));
        enrollment["receiverRole"] = Value::String("authority-sidecar".to_owned());
        enrollment["receiverKeyId"] = Value::String(receiver_key_id);
        enrollment["receiverSpkiSha256"] = Value::String(receiver_spki_sha256);
        enrollment["receiverPublicKeySpkiBase64"] = Value::String(receiver_spki_base64);
        enrollment["challengeBase64"] = Value::String(BASE64.encode([0_u8; 32]));
        enrollment["sidecarProcess"] = fixture.sidecar_process.clone();
        enrollment["priorAuthorityReceipt"] = genesis_receipt.to_embedded_value();
        let envelope = single_envelope(
            V3Schema::ReceiverEnrollment,
            "ReceiverEnrollment",
            "host-witness",
            "cortexkit-chaos-receiver-enrollment/v1",
            &enrollment,
            &fixture.host,
            &fixture.host_signing,
        );
        let wrapper = authority_record(
            AuthorityRecordKind::ReceiverEnrollment,
            &envelope,
            Value::Null,
        );
        assert_error_contains(
            fixture.adapter.append_wrapped_record(
                AuthorityRecordKind::ReceiverEnrollment,
                &envelope,
                &wrapper,
            ),
            "authority wrapper does not name its immediate prior receipt",
        );
    }

    #[test]
    fn wrapped_append_rejects_inner_prior_receipt_disagreement() {
        let mut fixture = lifecycle_adapter_fixture("bad-inner-prior");
        let genesis_receipt = append_adapter_genesis(&mut fixture);
        let material = fixture.adapter.begin_receiver_enrollment().unwrap();
        let receiver_key_id = material.key_id.to_owned();
        let receiver_spki_sha256 = material.spki_sha256.to_owned();
        let receiver_spki_base64 = material.spki_base64.clone();
        let mut enrollment = sample_artifact(V3Schema::ReceiverEnrollment, "bad-inner");
        patch_lifecycle_scope(&mut enrollment, &fixture.admission);
        patch_lifecycle_volume(&mut enrollment, &fixture.initial_volume);
        patch_lifecycle_validity(&mut enrollment);
        enrollment["activeMarkerDigest"] = Value::String("1".repeat(64));
        enrollment["receiverRole"] = Value::String("authority-sidecar".to_owned());
        enrollment["receiverKeyId"] = Value::String(receiver_key_id);
        enrollment["receiverSpkiSha256"] = Value::String(receiver_spki_sha256);
        enrollment["receiverPublicKeySpkiBase64"] = Value::String(receiver_spki_base64);
        enrollment["challengeBase64"] = Value::String(BASE64.encode([0_u8; 32]));
        enrollment["sidecarProcess"] = fixture.sidecar_process.clone();
        let mut wrong_prior = genesis_receipt.to_embedded_value();
        wrong_prior["sequence"] = Value::String("999".to_owned());
        enrollment["priorAuthorityReceipt"] = wrong_prior;
        let envelope = single_envelope(
            V3Schema::ReceiverEnrollment,
            "ReceiverEnrollment",
            "host-witness",
            "cortexkit-chaos-receiver-enrollment/v1",
            &enrollment,
            &fixture.host,
            &fixture.host_signing,
        );
        let wrapper = authority_record(
            AuthorityRecordKind::ReceiverEnrollment,
            &envelope,
            genesis_receipt.to_embedded_value(),
        );
        assert_error_contains(
            fixture.adapter.append_wrapped_record(
                AuthorityRecordKind::ReceiverEnrollment,
                &envelope,
                &wrapper,
            ),
            "lifecycle inner prior receipt disagrees with its authority wrapper",
        );
    }

    #[test]
    fn sidecar_append_uses_enrolled_receiver_and_refuses_other_signer() {
        let mut fixture = lifecycle_adapter_fixture("receiver-only-sidecar-signing");
        let genesis_receipt = append_adapter_genesis(&mut fixture);
        let enrollment = append_adapter_enrollment(&mut fixture, &genesis_receipt);
        let replay = replay_payload(&fixture, &enrollment);
        let rogue_signing = test_signing_key(99);
        let rogue = trusted_key("authority-sidecar", "rogue-receiver", &rogue_signing);
        let rogue_envelope = single_envelope(
            V3Schema::StoreReplayHeadReceipt,
            "StoreReplayHeadReceipt",
            "authority-sidecar",
            "cortexkit-chaos-store-replay-head-receipt/v1",
            &replay,
            &rogue,
            &rogue_signing,
        );
        assert!(
            fixture
                .adapter
                .append_host_lifecycle_envelope(
                    AuthorityRecordKind::StoreReplayHeadReceipt,
                    &rogue_envelope,
                )
                .is_err()
        );

        append_adapter_replay(&mut fixture, &enrollment);
        let enrolled_public = fixture
            .adapter
            .receiver_secret
            .as_ref()
            .unwrap()
            .trusted_public();
        let envelope_bytes = &fixture.adapter.lifecycle.store_replay.as_ref().unwrap().0;
        let envelope =
            parse_v3_artifact_for_parity(envelope_bytes, V3Schema::SingleSignerEnvelope).unwrap();
        assert_eq!(
            text(&envelope, "signerKeyId").unwrap(),
            enrolled_public.key_id
        );
        assert_eq!(
            text(&envelope, "signerSpkiSha256").unwrap(),
            enrolled_public.spki_sha256
        );
        fixture
            .adapter
            .verify_lifecycle_envelope(AuthorityRecordKind::StoreReplayHeadReceipt, envelope_bytes)
            .unwrap();
    }

    #[test]
    fn runtime_capability_check_rejects_each_replaced_capability() {
        let lock_fixture = lifecycle_adapter_fixture("runtime-lock");
        let lock_path = lock_fixture.root.join(RECEIVER_LOCK_ENTRY);
        std::fs::remove_file(&lock_path).unwrap();
        std::fs::write(&lock_path, b"").unwrap();
        std::fs::set_permissions(&lock_path, Permissions::from_mode(0o640)).unwrap();
        assert!(lock_fixture.adapter.assert_runtime_capabilities().is_err());

        let nested_fixture = lifecycle_adapter_fixture("runtime-command-bundle-sha256");
        let enrolled = nested_fixture
            .root
            .join(COMMAND_BUNDLES_ENTRY)
            .join(COMMAND_BUNDLE_SHA256_ENTRY);
        let displaced = nested_fixture
            .root
            .join(COMMAND_BUNDLES_ENTRY)
            .join("sha256.retained");
        std::fs::rename(&enrolled, &displaced).unwrap();
        std::fs::create_dir(&enrolled).unwrap();
        std::fs::set_permissions(&enrolled, Permissions::from_mode(0o750)).unwrap();
        assert!(
            nested_fixture
                .adapter
                .assert_runtime_capabilities()
                .is_err()
        );

        for entry in [
            COMMAND_BUNDLES_ENTRY,
            INGRESS_BODIES_ENTRY,
            QUARANTINE_ENTRY,
        ] {
            let fixture = lifecycle_adapter_fixture(&format!("runtime-{entry}"));
            let enrolled = fixture.root.join(entry);
            let displaced = fixture.root.join(format!("{entry}.retained"));
            std::fs::rename(&enrolled, &displaced).unwrap();
            std::fs::create_dir(&enrolled).unwrap();
            std::fs::set_permissions(&enrolled, Permissions::from_mode(0o750)).unwrap();
            if entry == COMMAND_BUNDLES_ENTRY {
                let sha256 = enrolled.join(COMMAND_BUNDLE_SHA256_ENTRY);
                std::fs::create_dir(&sha256).unwrap();
                std::fs::set_permissions(&sha256, Permissions::from_mode(0o750)).unwrap();
            }
            assert!(fixture.adapter.assert_runtime_capabilities().is_err());
        }
    }

    #[test]
    fn authority_record_rejects_signer_outside_verified_roots() {
        let keys = LifecycleTestKeys::new();
        let rogue_signing = test_signing_key(99);
        let rogue = trusted_key("host-witness", "rogue-host", &rogue_signing);
        let synthetic_prior =
            crate::aimock_v3::store_append_receipt_for_transport_test(77).to_embedded_value();
        let payload = receiver_enrollment(&keys.receiver, synthetic_prior, "rogue-enrollment");
        let envelope = single_envelope(
            V3Schema::ReceiverEnrollment,
            "ReceiverEnrollment",
            "host-witness",
            "cortexkit-chaos-receiver-enrollment/v1",
            &payload,
            &rogue,
            &rogue_signing,
        );
        let record = authority_record(
            AuthorityRecordKind::ReceiverEnrollment,
            &envelope,
            Value::Null,
        );

        assert_error_contains(
            parse_authority_record(&record, &keys.roots(), None),
            "supplied key",
        );
    }

    #[test]
    fn receiver_enrollment_rejects_spki_digest_mismatch() {
        let keys = LifecycleTestKeys::new();
        let roots = keys.roots();
        let mut journal = TestAuthorityJournal::open("receiver-spki-digest-mismatch");
        let genesis = append_genesis(&mut journal, &keys, Value::Null);
        let mut enrollment = receiver_enrollment(
            &keys.receiver,
            genesis.to_embedded_value(),
            "digest-mismatch",
        );
        enrollment["receiverSpkiSha256"] = Value::String("0".repeat(64));
        let envelope = single_envelope(
            V3Schema::ReceiverEnrollment,
            "ReceiverEnrollment",
            "host-witness",
            "cortexkit-chaos-receiver-enrollment/v1",
            &enrollment,
            &keys.host,
            &keys.host_signing,
        );
        journal.append(
            AuthorityRecordKind::ReceiverEnrollment,
            &envelope,
            genesis.to_embedded_value(),
        );

        assert_error_contains(
            replay_authority_lifecycle(&journal.replay(), &roots),
            "SPKI digest mismatch",
        );
    }

    #[test]
    fn enrolled_receiver_key_must_verify_the_following_record() {
        let keys = LifecycleTestKeys::new();
        let roots = keys.roots();
        let alternate_signing = test_signing_key(14);
        let alternate_receiver =
            trusted_key("authority-sidecar", "receiver-key", &alternate_signing);
        let mut journal = TestAuthorityJournal::open("receiver-following-signer");
        let genesis = append_genesis(&mut journal, &keys, Value::Null);
        let (enrollment, enrollment_receipt) = append_enrollment(
            &mut journal,
            &keys,
            &alternate_receiver,
            genesis.to_embedded_value(),
            genesis.to_embedded_value(),
            "alternate-receiver",
        );
        append_store_replay(
            &mut journal,
            &enrollment,
            (&keys.receiver, &keys.receiver_signing),
            enrollment_receipt.to_embedded_value(),
            "wrong-following-signer",
        );

        assert_error_contains(
            replay_authority_lifecycle(&journal.replay(), &roots),
            "supplied key",
        );
    }

    #[test]
    fn lifecycle_wrapper_requires_immediate_prior_receipt() {
        let keys = LifecycleTestKeys::new();
        let roots = keys.roots();
        let mut journal = TestAuthorityJournal::open("non-immediate-wrapper");
        let genesis = append_genesis(&mut journal, &keys, Value::Null);
        let (enrollment, _) = append_enrollment(
            &mut journal,
            &keys,
            &keys.receiver,
            genesis.to_embedded_value(),
            genesis.to_embedded_value(),
            "wrapper-enrollment",
        );
        append_store_replay(
            &mut journal,
            &enrollment,
            (&keys.receiver, &keys.receiver_signing),
            genesis.to_embedded_value(),
            "wrong-wrapper-prior",
        );

        assert_error_contains(
            replay_authority_lifecycle(&journal.replay(), &roots),
            "wrapper does not name its immediate prior receipt",
        );
    }

    #[test]
    fn lifecycle_inner_payload_requires_immediate_prior_receipt() {
        let keys = LifecycleTestKeys::new();
        let roots = keys.roots();
        let mut journal = TestAuthorityJournal::open("non-immediate-inner");
        let genesis = append_genesis(&mut journal, &keys, Value::Null);
        let (enrollment, enrollment_receipt) = append_enrollment(
            &mut journal,
            &keys,
            &keys.receiver,
            genesis.to_embedded_value(),
            genesis.to_embedded_value(),
            "inner-enrollment",
        );
        let store_replay_receipt = append_store_replay(
            &mut journal,
            &enrollment,
            (&keys.receiver, &keys.receiver_signing),
            enrollment_receipt.to_embedded_value(),
            "inner-store-replay",
        );
        let volume_receipt = append_volume_acknowledgement(
            &mut journal,
            &keys,
            &enrollment,
            store_replay_receipt.to_embedded_value(),
        );
        append_process_activation(
            &mut journal,
            &keys,
            &enrollment,
            genesis.to_embedded_value(),
            volume_receipt.to_embedded_value(),
        );

        assert_error_contains(
            replay_authority_lifecycle(&journal.replay(), &roots),
            "inner prior receipt is not immediate",
        );
    }

    #[test]
    fn lifecycle_refuses_non_genesis_first_record() {
        let keys = LifecycleTestKeys::new();
        let roots = keys.roots();
        let mut journal = TestAuthorityJournal::open("non-genesis-first");
        let synthetic_inner_prior =
            crate::aimock_v3::store_append_receipt_for_transport_test(90).to_embedded_value();
        append_enrollment(
            &mut journal,
            &keys,
            &keys.receiver,
            synthetic_inner_prior,
            Value::Null,
            "non-genesis-first",
        );

        assert_error_contains(
            replay_authority_lifecycle(&journal.replay(), &roots),
            "first authority record is not canonical genesis",
        );
    }

    #[test]
    fn lifecycle_refuses_genesis_with_non_null_prior() {
        let keys = LifecycleTestKeys::new();
        let roots = keys.roots();
        let mut journal = TestAuthorityJournal::open("genesis-synthetic-prior");
        let prior = crate::aimock_v3::store_append_receipt_for_transport_test(91);
        append_genesis(&mut journal, &keys, prior.to_embedded_value());

        assert_error_contains(
            replay_authority_lifecycle(&journal.replay(), &roots),
            "first authority wrapper has a synthetic prior receipt",
        );
    }

    #[test]
    fn lifecycle_phase_machine_accepts_legal_prefix_and_rejects_illegal_transition() {
        let keys = LifecycleTestKeys::new();
        let roots = keys.roots();
        let mut legal = TestAuthorityJournal::open("legal-phase-prefix");
        let genesis = append_genesis(&mut legal, &keys, Value::Null);
        let (enrollment, enrollment_receipt) = append_enrollment(
            &mut legal,
            &keys,
            &keys.receiver,
            genesis.to_embedded_value(),
            genesis.to_embedded_value(),
            "legal-enrollment",
        );
        append_store_replay(
            &mut legal,
            &enrollment,
            (&keys.receiver, &keys.receiver_signing),
            enrollment_receipt.to_embedded_value(),
            "legal-replay",
        );
        let lifecycle = replay_authority_lifecycle(&legal.replay(), &roots)
            .expect("legal lifecycle prefix must replay");
        assert_eq!(lifecycle.phase, LifecyclePhase::ReplayAttested);

        let mut illegal = TestAuthorityJournal::open("illegal-phase-transition");
        let genesis = append_genesis(&mut illegal, &keys, Value::Null);
        let (_, enrollment_receipt) = append_enrollment(
            &mut illegal,
            &keys,
            &keys.receiver,
            genesis.to_embedded_value(),
            genesis.to_embedded_value(),
            "first-enrollment",
        );
        append_enrollment(
            &mut illegal,
            &keys,
            &keys.receiver,
            enrollment_receipt.to_embedded_value(),
            enrollment_receipt.to_embedded_value(),
            "second-enrollment",
        );
        assert_error_contains(
            replay_authority_lifecycle(&illegal.replay(), &roots),
            "record order is illegal",
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn receiver_lock_identity_and_locks_assertion_requires_linux_proc_locks() {
        let _serial = serialize_hardening_proof_test();
        let (_cleanup, root, owner) = prepared_store("lock-linux-proc-required");
        let directory = VerifiedStoreDirectory::open(&root).unwrap();
        let guard = ReceiverLockGuard::acquire(&directory, owner).unwrap();
        let metadata = guard.descriptor.metadata().unwrap();
        assert_error_contains(
            observe_proc_lock_from_read(
                &metadata,
                Err(std::io::Error::new(
                    std::io::ErrorKind::PermissionDenied,
                    "test read denial",
                )),
                "POSIX",
                "fcntl",
            ),
            "/proc/locks read failed",
        );
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn darwin_receiver_lock_flock_witness_refuses_a_dropped_lock() {
        let (_cleanup, root, owner) = prepared_store("lock-darwin-flock-witness");
        let directory = VerifiedStoreDirectory::open(&root).unwrap();
        let guard = ReceiverLockGuard::acquire(&directory, owner).unwrap();
        let before = observe_darwin_flock_lock(&guard.descriptor).unwrap();
        assert_eq!(before.lock_type, libc::F_WRLCK as libc::c_short);
        assert_eq!(before.owner_pid, -1);
        guard.assert_identity_and_locks_held().unwrap();

        assert_eq!(
            unsafe { libc::flock(guard.descriptor.as_raw_fd(), libc::LOCK_UN) },
            0
        );
        let after = observe_darwin_flock_lock(&guard.descriptor).unwrap();
        assert_eq!(after.lock_type, libc::F_UNLCK as libc::c_short);
        assert_error_contains(
            guard.assert_identity_and_locks_held(),
            "receiver.lock has no held flock lock",
        );
    }

    #[cfg(target_os = "linux")]
    fn serialize_hardening_proof_test() -> MutexGuard<'static, ()> {
        static SERIAL: Mutex<()> = Mutex::new(());
        SERIAL
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    #[cfg(target_os = "linux")]
    fn receiver_lock_without_fcntl(
        directory: &VerifiedStoreDirectory,
        owner: RequiredStoreOwner,
    ) -> ReceiverLockGuard {
        drop(ReceiverLockGuard::acquire(directory, owner).unwrap());
        let root_directory = directory.duplicate_descriptor().unwrap();
        let name = CString::new(RECEIVER_LOCK_ENTRY).unwrap();
        let descriptor = unsafe {
            libc::openat(
                root_directory.as_raw_fd(),
                name.as_ptr(),
                libc::O_RDWR | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            )
        };
        assert!(descriptor >= 0);
        let descriptor = unsafe { File::from_raw_fd(descriptor) };
        let metadata = descriptor.metadata().unwrap();
        ReceiverLockGuard {
            device: metadata.dev(),
            inode: metadata.ino(),
            descriptor,
            root_directory,
            owner,
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn receiver_lock_assertion_refuses_fcntl_lock_dropped_by_unrelated_close() {
        let _serial = serialize_hardening_proof_test();
        let (_cleanup, root, owner) = prepared_store("lock-unrelated-close");
        let directory = VerifiedStoreDirectory::open(&root).unwrap();
        let guard = ReceiverLockGuard::acquire(&directory, owner).unwrap();
        let before = observe_fcntl_lock(&guard.descriptor.metadata().unwrap()).unwrap();
        assert_eq!(before.lock_type, libc::F_WRLCK as libc::c_short);
        assert_eq!(before.owner_pid, unsafe { libc::getpid() });

        let unrelated = File::open(root.join(RECEIVER_LOCK_ENTRY)).unwrap();
        drop(unrelated);

        let after = observe_fcntl_lock(&guard.descriptor.metadata().unwrap()).unwrap();
        assert_eq!(after.lock_type, libc::F_UNLCK as libc::c_short);
        assert_error_contains(
            guard.assert_identity_and_locks_held(),
            "receiver.lock has no held fcntl lock",
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn receiver_lock_acquire_installs_both_exclusive_locks_for_its_inode() {
        let _serial = serialize_hardening_proof_test();
        let (_cleanup, root, owner) = prepared_store("lock-acquire-pair");
        let directory = VerifiedStoreDirectory::open(&root).unwrap();
        let guard = ReceiverLockGuard::acquire(&directory, owner).unwrap();
        let metadata = guard.descriptor.metadata().unwrap();

        let fcntl_observation = observe_fcntl_lock(&metadata).unwrap();
        assert_eq!(fcntl_observation.lock_type, libc::F_WRLCK as libc::c_short);
        assert_eq!(fcntl_observation.owner_pid, unsafe { libc::getpid() });
        let flock_observation = observe_flock_lock(&metadata).unwrap();
        assert_eq!(flock_observation.lock_type, libc::F_WRLCK as libc::c_short);
        assert_eq!(flock_observation.owner_pid, unsafe { libc::getpid() });
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn receiver_lock_acquire_unwinds_flock_when_fcntl_exclusion_fails() {
        let _serial = serialize_hardening_proof_test();
        let (_target_cleanup, target_root, target_owner) =
            prepared_store("lock-acquire-unwind-target");
        let (_sentinel_cleanup, sentinel_root, sentinel_owner) =
            prepared_store("lock-acquire-unwind-sentinel");
        let target_directory = VerifiedStoreDirectory::open(&target_root).unwrap();
        let sentinel_directory = VerifiedStoreDirectory::open(&sentinel_root).unwrap();
        let target_guard = receiver_lock_without_fcntl(&target_directory, target_owner);
        let _sentinel_guard =
            ReceiverLockGuard::acquire(&sentinel_directory, sentinel_owner).unwrap();
        let mut ready_pipe = [-1; 2];
        let mut release_pipe = [-1; 2];
        assert_eq!(unsafe { libc::pipe(ready_pipe.as_mut_ptr()) }, 0);
        assert_eq!(unsafe { libc::pipe(release_pipe.as_mut_ptr()) }, 0);
        let child = unsafe { libc::fork() };
        assert!(child >= 0);
        if child == 0 {
            unsafe {
                libc::close(ready_pipe[0]);
                libc::close(release_pipe[1]);
            }
            let mut lock = whole_file_fcntl_lock(libc::F_WRLCK as libc::c_short);
            let locked = unsafe {
                libc::fcntl(
                    target_guard.descriptor.as_raw_fd(),
                    libc::F_SETLK,
                    &mut lock,
                )
            } == 0;
            let ready = u8::from(locked);
            let wrote = unsafe { libc::write(ready_pipe[1], std::ptr::from_ref(&ready).cast(), 1) };
            let mut release = 0_u8;
            let read =
                unsafe { libc::read(release_pipe[0], std::ptr::from_mut(&mut release).cast(), 1) };
            unsafe {
                libc::_exit(i32::from(wrote != 1 || read != 1 || !locked));
            }
        }
        unsafe {
            libc::close(ready_pipe[1]);
            libc::close(release_pipe[0]);
        }
        let mut ready = 0_u8;
        assert_eq!(
            unsafe { libc::read(ready_pipe[0], std::ptr::from_mut(&mut ready).cast(), 1) },
            1
        );
        assert_eq!(ready, 1);
        unsafe {
            libc::close(ready_pipe[0]);
        }

        assert_error_contains(
            ReceiverLockGuard::acquire(&target_directory, target_owner),
            "receiver.lock fcntl exclusion failed",
        );
        let target_metadata = target_guard.descriptor.metadata().unwrap();
        let child_fcntl = observe_fcntl_lock(&target_metadata).unwrap();
        assert_eq!(child_fcntl.lock_type, libc::F_WRLCK as libc::c_short);
        assert_eq!(child_fcntl.owner_pid, child);
        assert_eq!(
            observe_flock_lock(&target_metadata).unwrap().lock_type,
            libc::F_UNLCK as libc::c_short
        );

        let release = 1_u8;
        assert_eq!(
            unsafe { libc::write(release_pipe[1], std::ptr::from_ref(&release).cast(), 1) },
            1
        );
        unsafe {
            libc::close(release_pipe[1]);
        }
        let mut status = 0;
        assert_eq!(unsafe { libc::waitpid(child, &mut status, 0) }, child);
        assert!(libc::WIFEXITED(status));
        assert_eq!(libc::WEXITSTATUS(status), 0);
        assert_eq!(
            observe_fcntl_lock(&target_metadata).unwrap().lock_type,
            libc::F_UNLCK as libc::c_short
        );
        assert_eq!(
            observe_flock_lock(&target_metadata).unwrap().lock_type,
            libc::F_UNLCK as libc::c_short
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn fresh_receiver_lock_observes_both_exclusive_locks_and_owner() {
        let _serial = serialize_hardening_proof_test();
        let (_cleanup, root, owner) = prepared_store("lock-positive-witnesses");
        let directory = VerifiedStoreDirectory::open(&root).unwrap();
        let guard = ReceiverLockGuard::acquire(&directory, owner).unwrap();
        guard.assert_identity_and_locks_held().unwrap();

        let metadata = guard.descriptor.metadata().unwrap();
        let fcntl_observation = observe_fcntl_lock(&metadata).unwrap();
        assert_eq!(fcntl_observation.lock_type, libc::F_WRLCK as libc::c_short);
        assert_eq!(fcntl_observation.owner_pid, unsafe { libc::getpid() });
        let flock_observation = observe_flock_lock(&metadata).unwrap();
        assert_eq!(flock_observation.lock_type, libc::F_WRLCK as libc::c_short);
        assert_eq!(flock_observation.owner_pid, unsafe { libc::getpid() });
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn receiver_lock_assertion_refuses_a_dropped_flock_lock() {
        let _serial = serialize_hardening_proof_test();
        let (_cleanup, root, owner) = prepared_store("lock-dropped-flock");
        let directory = VerifiedStoreDirectory::open(&root).unwrap();
        let guard = ReceiverLockGuard::acquire(&directory, owner).unwrap();
        assert_eq!(
            unsafe { libc::flock(guard.descriptor.as_raw_fd(), libc::LOCK_UN) },
            0
        );

        let metadata = guard.descriptor.metadata().unwrap();
        let fcntl_observation = observe_fcntl_lock(&metadata).unwrap();
        assert_eq!(fcntl_observation.lock_type, libc::F_WRLCK as libc::c_short);
        let flock_observation = observe_flock_lock(&metadata).unwrap();
        assert_eq!(flock_observation.lock_type, libc::F_UNLCK as libc::c_short);
        assert_error_contains(
            guard.assert_identity_and_locks_held(),
            "receiver.lock has no held flock lock",
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn receiver_lock_assertion_refuses_a_shared_flock_lock() {
        let _serial = serialize_hardening_proof_test();
        let (_cleanup, root, owner) = prepared_store("lock-shared-flock");
        let directory = VerifiedStoreDirectory::open(&root).unwrap();
        let guard = ReceiverLockGuard::acquire(&directory, owner).unwrap();
        assert_eq!(
            unsafe { libc::flock(guard.descriptor.as_raw_fd(), libc::LOCK_SH | libc::LOCK_NB,) },
            0
        );

        let metadata = guard.descriptor.metadata().unwrap();
        assert_eq!(
            observe_fcntl_lock(&metadata).unwrap().lock_type,
            libc::F_WRLCK as libc::c_short
        );
        assert_eq!(
            observe_flock_lock(&metadata).unwrap().lock_type,
            libc::F_RDLCK as libc::c_short
        );
        assert_error_contains(
            guard.assert_identity_and_locks_held(),
            "receiver.lock flock lock is not exclusive",
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn proc_lock_observation_refuses_unreadable_empty_and_malformed_input() {
        let _serial = serialize_hardening_proof_test();
        let (_cleanup, root, owner) = prepared_store("lock-unmeasured-input");
        let directory = VerifiedStoreDirectory::open(&root).unwrap();
        let guard = ReceiverLockGuard::acquire(&directory, owner).unwrap();
        let metadata = guard.descriptor.metadata().unwrap();

        let unreadable = observe_proc_lock_from_read(
            &metadata,
            Err(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                "test read denial",
            )),
            "POSIX",
            "fcntl",
        )
        .unwrap_err()
        .to_string();
        assert!(
            unreadable.contains("/proc/locks read failed"),
            "unexpected observation error: {unreadable}"
        );
        assert!(
            !unreadable.contains("has no held"),
            "unmeasured state was misreported as lock loss: {unreadable}"
        );

        for unavailable in [
            observe_proc_lock_in(&metadata, "", "POSIX", "fcntl"),
            observe_proc_lock_in(&metadata, "not-a-proc-lock-row\n", "POSIX", "fcntl"),
        ] {
            let error = unavailable.unwrap_err().to_string();
            assert!(
                error.contains("receiver.lock lock observation unavailable"),
                "unexpected observation error: {error}"
            );
            assert!(
                !error.contains("has no held"),
                "unmeasured state was misreported as lock loss: {error}"
            );
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn proc_lock_observation_does_not_treat_a_blocked_waiter_as_held() {
        let _serial = serialize_hardening_proof_test();
        let (_cleanup, root, owner) = prepared_store("lock-blocked-waiter");
        let directory = VerifiedStoreDirectory::open(&root).unwrap();
        let guard = ReceiverLockGuard::acquire(&directory, owner).unwrap();
        let metadata = guard.descriptor.metadata().unwrap();
        let device = metadata.dev() as libc::dev_t;
        let blocked = format!(
            "1: -> POSIX ADVISORY WRITE {} {:x}:{:x}:{} 0 EOF\n",
            unsafe { libc::getpid() },
            libc::major(device),
            libc::minor(device),
            metadata.ino()
        );

        assert_eq!(
            observe_proc_lock_in(&metadata, &blocked, "POSIX", "fcntl")
                .unwrap()
                .lock_type,
            libc::F_UNLCK as libc::c_short
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn proc_lock_observation_does_not_match_another_inode() {
        let _serial = serialize_hardening_proof_test();
        let (_first_cleanup, first_root, first_owner) = prepared_store("lock-filter-first-inode");
        let (_second_cleanup, second_root, second_owner) =
            prepared_store("lock-filter-second-inode");
        let first_directory = VerifiedStoreDirectory::open(&first_root).unwrap();
        let second_directory = VerifiedStoreDirectory::open(&second_root).unwrap();
        let first_guard = receiver_lock_without_fcntl(&first_directory, first_owner);
        let second_guard = ReceiverLockGuard::acquire(&second_directory, second_owner).unwrap();
        assert_ne!(first_guard.identity(), second_guard.identity());

        let first_metadata = first_guard.descriptor.metadata().unwrap();
        assert_eq!(
            observe_fcntl_lock(&first_metadata).unwrap().lock_type,
            libc::F_UNLCK as libc::c_short
        );
        assert_eq!(
            observe_flock_lock(&first_metadata).unwrap().lock_type,
            libc::F_UNLCK as libc::c_short
        );
        let second_metadata = second_guard.descriptor.metadata().unwrap();
        assert_eq!(
            observe_fcntl_lock(&second_metadata).unwrap().lock_type,
            libc::F_WRLCK as libc::c_short
        );
        assert_eq!(
            observe_flock_lock(&second_metadata).unwrap().lock_type,
            libc::F_WRLCK as libc::c_short
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn hardening_proof_refuses_a_missing_fcntl_lock() {
        let _serial = serialize_hardening_proof_test();
        let (_cleanup, root, owner) = prepared_store("hardening-no-fcntl-lock");
        let directory = VerifiedStoreDirectory::open(&root).unwrap();
        let guard = receiver_lock_without_fcntl(&directory, owner);

        assert_error_contains(
            InheritedFdProcessHardeningProof::observe(&directory, &guard),
            "receiver.lock has no held fcntl lock",
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn hardening_proof_refuses_a_shared_fcntl_lock() {
        let _serial = serialize_hardening_proof_test();
        let (_cleanup, root, owner) = prepared_store("hardening-shared-fcntl-lock");
        let directory = VerifiedStoreDirectory::open(&root).unwrap();
        let guard = receiver_lock_without_fcntl(&directory, owner);
        let mut shared = whole_file_fcntl_lock(libc::F_RDLCK as libc::c_short);
        assert_eq!(
            unsafe { libc::fcntl(guard.descriptor.as_raw_fd(), libc::F_SETLK, &mut shared) },
            0
        );

        assert_error_contains(
            InheritedFdProcessHardeningProof::observe(&directory, &guard),
            "receiver.lock fcntl lock is not exclusive",
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn hardening_proof_refuses_a_partial_fcntl_lock() {
        let _serial = serialize_hardening_proof_test();
        let (_cleanup, root, owner) = prepared_store("hardening-partial-fcntl-lock");
        let directory = VerifiedStoreDirectory::open(&root).unwrap();
        let guard = receiver_lock_without_fcntl(&directory, owner);
        let mut partial = whole_file_fcntl_lock(libc::F_WRLCK as libc::c_short);
        partial.l_len = 1;
        assert_eq!(
            unsafe { libc::fcntl(guard.descriptor.as_raw_fd(), libc::F_SETLK, &mut partial) },
            0
        );

        assert_error_contains(
            InheritedFdProcessHardeningProof::observe(&directory, &guard),
            "receiver.lock fcntl lock is not whole-file",
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn hardening_proof_refuses_a_lock_from_another_store_root() {
        let _serial = serialize_hardening_proof_test();
        let (_first_cleanup, first_root, first_owner) =
            prepared_store("hardening-first-store-root");
        let (_second_cleanup, second_root, second_owner) =
            prepared_store("hardening-second-store-root");
        let first_directory = VerifiedStoreDirectory::open(&first_root).unwrap();
        let second_directory = VerifiedStoreDirectory::open(&second_root).unwrap();
        let guard = ReceiverLockGuard::acquire(&first_directory, first_owner).unwrap();
        assert_eq!(first_owner.uid, second_owner.uid);
        assert_eq!(first_owner.gid, second_owner.gid);

        assert_error_contains(
            InheritedFdProcessHardeningProof::observe(&second_directory, &guard),
            "receiver.lock Store root differs from the hardening Store root",
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn hardening_proof_refuses_a_lock_descriptor_without_cloexec() {
        let _serial = serialize_hardening_proof_test();
        let (_cleanup, root, owner) = prepared_store("hardening-lock-cloexec");
        let directory = VerifiedStoreDirectory::open(&root).unwrap();
        let guard = ReceiverLockGuard::acquire(&directory, owner).unwrap();
        let flags = unsafe { libc::fcntl(guard.descriptor.as_raw_fd(), libc::F_GETFD) };
        assert!(flags >= 0);
        assert_eq!(
            unsafe {
                libc::fcntl(
                    guard.descriptor.as_raw_fd(),
                    libc::F_SETFD,
                    flags & !libc::FD_CLOEXEC,
                )
            },
            0
        );

        assert_error_contains(
            InheritedFdProcessHardeningProof::observe(&directory, &guard),
            "receiver.lock descriptor lacks CLOEXEC",
        );
        assert_eq!(
            unsafe { libc::fcntl(guard.descriptor.as_raw_fd(), libc::F_SETFD, flags) },
            0
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn hardening_proof_refuses_a_replaced_store_root_path() {
        let _serial = serialize_hardening_proof_test();
        let (_cleanup, root, owner) = prepared_store("hardening-replaced-store-root");
        let directory = VerifiedStoreDirectory::open(&root).unwrap();
        let guard = ReceiverLockGuard::acquire(&directory, owner).unwrap();
        let displaced = root.with_extension("hardening-retained");
        std::fs::rename(&root, &displaced).unwrap();
        create_store_tree(&root);

        assert_error_contains(
            InheritedFdProcessHardeningProof::observe(&directory, &guard),
            "Store enrolled path identity drift",
        );

        std::fs::remove_dir_all(&root).unwrap();
        std::fs::rename(displaced, &root).unwrap();
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn hardening_proof_refuses_a_replaced_receiver_lock_path() {
        let _serial = serialize_hardening_proof_test();
        let (_cleanup, root, owner) = prepared_store("hardening-replaced-lock");
        let directory = VerifiedStoreDirectory::open(&root).unwrap();
        let guard = ReceiverLockGuard::acquire(&directory, owner).unwrap();
        let lock_path = root.join(RECEIVER_LOCK_ENTRY);
        let displaced = root.join("receiver.retained");
        std::fs::rename(&lock_path, &displaced).unwrap();
        std::fs::write(&lock_path, b"").unwrap();
        std::fs::set_permissions(&lock_path, Permissions::from_mode(0o640)).unwrap();

        assert_error_contains(
            InheritedFdProcessHardeningProof::observe(&directory, &guard),
            "receiver.lock capability drift",
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn hardening_proof_refuses_an_exclusive_lock_owned_by_another_process() {
        let _serial = serialize_hardening_proof_test();
        let (_cleanup, root, owner) = prepared_store("hardening-foreign-lock-owner");
        let directory = VerifiedStoreDirectory::open(&root).unwrap();
        let guard = receiver_lock_without_fcntl(&directory, owner);
        let mut ready_pipe = [-1; 2];
        let mut release_pipe = [-1; 2];
        assert_eq!(unsafe { libc::pipe(ready_pipe.as_mut_ptr()) }, 0);
        assert_eq!(unsafe { libc::pipe(release_pipe.as_mut_ptr()) }, 0);
        let child = unsafe { libc::fork() };
        assert!(child >= 0);
        if child == 0 {
            unsafe {
                libc::close(ready_pipe[0]);
                libc::close(release_pipe[1]);
            }
            let mut lock = whole_file_fcntl_lock(libc::F_WRLCK as libc::c_short);
            let locked =
                unsafe { libc::fcntl(guard.descriptor.as_raw_fd(), libc::F_SETLK, &mut lock) } == 0;
            let ready = u8::from(locked);
            let wrote = unsafe { libc::write(ready_pipe[1], std::ptr::from_ref(&ready).cast(), 1) };
            let mut release = 0_u8;
            let read =
                unsafe { libc::read(release_pipe[0], std::ptr::from_mut(&mut release).cast(), 1) };
            unsafe {
                libc::_exit(i32::from(wrote != 1 || read != 1 || !locked));
            }
        }
        unsafe {
            libc::close(ready_pipe[1]);
            libc::close(release_pipe[0]);
        }
        let mut ready = 0_u8;
        assert_eq!(
            unsafe { libc::read(ready_pipe[0], std::ptr::from_mut(&mut ready).cast(), 1) },
            1
        );
        assert_eq!(ready, 1);
        unsafe {
            libc::close(ready_pipe[0]);
        }

        assert_error_contains(
            InheritedFdProcessHardeningProof::observe(&directory, &guard),
            "exclusive fcntl lock is not owned by this process",
        );

        let release = 1_u8;
        assert_eq!(
            unsafe { libc::write(release_pipe[1], std::ptr::from_ref(&release).cast(), 1) },
            1
        );
        unsafe {
            libc::close(release_pipe[1]);
        }
        let mut status = 0;
        assert_eq!(unsafe { libc::waitpid(child, &mut status, 0) }, child);
        assert!(libc::WIFEXITED(status));
        assert_eq!(libc::WEXITSTATUS(status), 0);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn hardening_proof_observes_live_lock_and_store_identities() {
        let _serial = serialize_hardening_proof_test();
        let (_cleanup, root, owner) = prepared_store("hardening-positive");
        let directory = VerifiedStoreDirectory::open(&root).unwrap();
        let guard = ReceiverLockGuard::acquire(&directory, owner).unwrap();
        let proof = InheritedFdProcessHardeningProof::observe(&directory, &guard).unwrap();
        let lock_metadata = guard.descriptor.metadata().unwrap();
        let root_metadata = directory
            .duplicate_descriptor()
            .unwrap()
            .metadata()
            .unwrap();

        assert_eq!(proof.sidecar_process["pid"], std::process::id());
        assert_eq!(
            text(&proof.held_receiver_lock_evidence, "lockDevice").unwrap(),
            lock_metadata.dev().to_string()
        );
        assert_eq!(
            text(&proof.held_receiver_lock_evidence, "lockInode").unwrap(),
            lock_metadata.ino().to_string()
        );
        assert_eq!(
            proof.held_receiver_lock_evidence["ownerProcess"],
            proof.sidecar_process
        );
        assert_eq!(
            proof.held_receiver_lock_evidence["lockMode"],
            "ExclusiveFcntl"
        );
        assert_eq!(
            text(&proof.store_mount_identity, "mountDevice").unwrap(),
            root_metadata.dev().to_string()
        );
        assert_eq!(
            text(&proof.store_mount_identity, "mountInode").unwrap(),
            root_metadata.ino().to_string()
        );
        assert_eq!(
            proof.store_mount_identity["rootDirectoryIdentity"]["device"],
            root_metadata.dev().to_string()
        );
        assert_eq!(
            proof.store_mount_identity["rootDirectoryIdentity"]["inode"],
            root_metadata.ino().to_string()
        );
        verify_hardening_capability_evidence(&proof, &directory, &guard).unwrap();
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn hardening_proof_remint_observes_replaced_receiver_lock() {
        let _serial = serialize_hardening_proof_test();
        let (_cleanup, root, owner) = prepared_store("hardening-remint");
        let directory = VerifiedStoreDirectory::open(&root).unwrap();
        let first_guard = ReceiverLockGuard::acquire(&directory, owner).unwrap();
        let first = InheritedFdProcessHardeningProof::observe(&directory, &first_guard).unwrap();
        let displaced = root.join("receiver.first");
        drop(first_guard);
        std::fs::rename(root.join(RECEIVER_LOCK_ENTRY), &displaced).unwrap();

        let second_guard = ReceiverLockGuard::acquire(&directory, owner).unwrap();
        let second = InheritedFdProcessHardeningProof::observe(&directory, &second_guard).unwrap();
        assert_ne!(
            first.held_receiver_lock_evidence,
            second.held_receiver_lock_evidence
        );
        assert_ne!(
            text(&first.held_receiver_lock_evidence, "lockInode").unwrap(),
            text(&second.held_receiver_lock_evidence, "lockInode").unwrap()
        );
        verify_hardening_capability_evidence(&second, &directory, &second_guard).unwrap();
    }

    #[test]
    fn live_receiver_lock_excludes_second_writer() {
        let (_cleanup, root, owner) = prepared_store("lock-exclusion");
        let directory = VerifiedStoreDirectory::open(&root).unwrap();
        let guard = ReceiverLockGuard::acquire(&directory, owner).unwrap();
        guard.assert_identity_and_locks_held().unwrap();
        assert!(ReceiverLockGuard::acquire(&directory, owner).is_err());
        drop(guard);
        ReceiverLockGuard::acquire(&directory, owner).unwrap();
    }

    #[test]
    fn retained_capabilities_bind_kernel_identity_across_path_replacement() {
        let (_cleanup, root, owner) = prepared_store("path-replacement");
        let directory = VerifiedStoreDirectory::open(&root).unwrap();
        let retained_root = directory.duplicate_descriptor().unwrap();
        let original_root = retained_root.metadata().unwrap();
        let guard = ReceiverLockGuard::acquire(&directory, owner).unwrap();
        let capabilities = FixedDirectoryCapabilities::open(&directory, owner).unwrap();

        let displaced_root = root.with_extension("displaced");
        std::fs::rename(&root, &displaced_root).unwrap();
        create_store_tree(&root);
        let replacement_root = std::fs::metadata(&root).unwrap();
        let retained_after_swap = retained_root.metadata().unwrap();
        assert_eq!(
            (retained_after_swap.dev(), retained_after_swap.ino()),
            (original_root.dev(), original_root.ino())
        );
        assert_ne!(
            (retained_after_swap.dev(), retained_after_swap.ino()),
            (replacement_root.dev(), replacement_root.ino())
        );
        let cloned_after_swap = directory.duplicate_descriptor().unwrap();
        let cloned_after_swap = cloned_after_swap.metadata().unwrap();
        assert_eq!(
            (cloned_after_swap.dev(), cloned_after_swap.ino()),
            (original_root.dev(), original_root.ino())
        );
        assert_ne!(
            (cloned_after_swap.dev(), cloned_after_swap.ino()),
            (replacement_root.dev(), replacement_root.ino())
        );

        let displaced_lock = std::fs::metadata(displaced_root.join(RECEIVER_LOCK_ENTRY)).unwrap();
        assert_eq!(
            guard.identity(),
            (displaced_lock.dev(), displaced_lock.ino())
        );
        assert!(guard.assert_identity_and_locks_held().is_ok());

        let displaced_quarantine =
            std::fs::metadata(displaced_root.join(QUARANTINE_ENTRY)).unwrap();
        let replacement_quarantine = std::fs::metadata(root.join(QUARANTINE_ENTRY)).unwrap();
        assert_eq!(
            (
                capabilities.quarantine.device,
                capabilities.quarantine.inode
            ),
            (displaced_quarantine.dev(), displaced_quarantine.ino())
        );
        assert_ne!(
            (
                capabilities.quarantine.device,
                capabilities.quarantine.inode
            ),
            (replacement_quarantine.dev(), replacement_quarantine.ino())
        );
        capabilities.assert_live().unwrap();
    }

    #[test]
    fn retained_entry_capabilities_reject_replacement_identity() {
        let (_cleanup, root, owner) = prepared_store("entry-replacement");
        let directory = VerifiedStoreDirectory::open(&root).unwrap();
        let guard = ReceiverLockGuard::acquire(&directory, owner).unwrap();
        let lock_path = root.join(RECEIVER_LOCK_ENTRY);
        let displaced_lock = root.join("receiver.displaced");
        std::fs::rename(&lock_path, &displaced_lock).unwrap();
        std::fs::write(&lock_path, b"").unwrap();
        std::fs::set_permissions(&lock_path, Permissions::from_mode(0o640)).unwrap();
        let displaced_metadata = std::fs::metadata(&displaced_lock).unwrap();
        let replacement_metadata = std::fs::metadata(&lock_path).unwrap();
        assert_eq!(
            guard.identity(),
            (displaced_metadata.dev(), displaced_metadata.ino())
        );
        assert_ne!(
            guard.identity(),
            (replacement_metadata.dev(), replacement_metadata.ino())
        );
        assert_error_contains(
            guard.assert_identity_and_locks_held(),
            "receiver.lock capability drift",
        );
        drop(guard);

        let capabilities = FixedDirectoryCapabilities::open(&directory, owner).unwrap();
        let quarantine = root.join(QUARANTINE_ENTRY);
        let displaced_quarantine = root.join("quarantine.displaced");
        std::fs::rename(&quarantine, &displaced_quarantine).unwrap();
        std::fs::create_dir(&quarantine).unwrap();
        std::fs::set_permissions(&quarantine, Permissions::from_mode(0o750)).unwrap();
        let displaced_metadata = std::fs::metadata(&displaced_quarantine).unwrap();
        let replacement_metadata = std::fs::metadata(&quarantine).unwrap();
        assert_eq!(
            (
                capabilities.quarantine.device,
                capabilities.quarantine.inode
            ),
            (displaced_metadata.dev(), displaced_metadata.ino())
        );
        assert_ne!(
            (
                capabilities.quarantine.device,
                capabilities.quarantine.inode
            ),
            (replacement_metadata.dev(), replacement_metadata.ino())
        );
        assert!(capabilities.assert_live().is_err());
    }

    #[test]
    fn directory_assert_live_rejects_mode_drift() {
        let (_cleanup, root, owner) = prepared_store("mode-drift");
        let directory = VerifiedStoreDirectory::open(&root).unwrap();
        let capabilities = FixedDirectoryCapabilities::open(&directory, owner).unwrap();
        let quarantine = root.join(QUARANTINE_ENTRY);

        std::fs::set_permissions(&quarantine, Permissions::from_mode(0o755)).unwrap();
        assert!(capabilities.quarantine.assert_live(owner).is_err());
        std::fs::set_permissions(&quarantine, Permissions::from_mode(0o750)).unwrap();
        capabilities.quarantine.assert_live(owner).unwrap();
    }

    #[test]
    fn directory_assert_live_rejects_owner_drift() {
        let (_cleanup, root, owner) = prepared_store("owner-drift");
        let directory = VerifiedStoreDirectory::open(&root).unwrap();
        let capabilities = FixedDirectoryCapabilities::open(&directory, owner).unwrap();
        let wrong_owner = RequiredStoreOwner {
            uid: owner.uid.wrapping_add(1),
            gid: owner.gid,
        };

        assert_ne!(wrong_owner.uid, owner.uid);
        assert!(capabilities.quarantine.assert_live(wrong_owner).is_err());
        capabilities.quarantine.assert_live(owner).unwrap();
    }

    #[test]
    fn descriptor_replay_snapshot_binds_written_payload_bytes() {
        let (_cleanup, root, _owner) = prepared_store("replay-bytes");
        let directory = VerifiedStoreDirectory::open(&root).unwrap();
        let (mut journal, _) = directory.open_journal(AUDIT_JOURNAL_ID).unwrap();
        let payloads: [&[u8]; 3] = [
            br#"{"payload":"first payload written to the descriptor","schemaVersion":"chaos.aimock-no-prior-enrollment/v1"}"#,
            br#"{"payload":"second payload with distinct bytes","schemaVersion":"chaos.aimock-no-prior-enrollment/v1"}"#,
            br#"{"payload":"third payload including a newline\n","schemaVersion":"chaos.aimock-no-prior-enrollment/v1"}"#,
        ];
        let appended: Vec<_> = payloads
            .iter()
            .map(|payload| journal.append_and_sync(payload).unwrap())
            .collect();

        let snapshot = journal.descriptor_replay_snapshot().unwrap();
        assert_eq!(snapshot.journal_id(), AUDIT_JOURNAL_ID);
        assert_eq!(snapshot.frames().len(), payloads.len());
        for ((frame, written), receipt) in
            snapshot.frames().iter().zip(payloads).zip(appended.iter())
        {
            let independently_computed = hex::encode(Sha256Hasher::digest(written));
            assert_eq!(frame.payload(), written);
            assert_eq!(frame.receipt().payload_sha256(), independently_computed);
            assert_eq!(frame.receipt(), receipt);
        }
    }

    #[test]
    fn store_journals_assert_live_rejects_journal_path_replacement() {
        let (_cleanup, root, _owner) = prepared_store("journal-replacement");
        let directory = VerifiedStoreDirectory::open(&root).unwrap();
        let journals = StoreJournals::open(&directory).unwrap();
        assert!(
            journals
                .replay(AUTHORITY_JOURNAL_ID)
                .unwrap()
                .frames
                .is_empty()
        );
        journals.assert_live().unwrap();

        let enrolled = root.join(AUTHORITY_JOURNAL_ID);
        let displaced = root.join("authority.displaced");
        std::fs::rename(&enrolled, &displaced).unwrap();
        std::fs::write(&enrolled, b"").unwrap();
        std::fs::set_permissions(&enrolled, Permissions::from_mode(0o640)).unwrap();
        assert!(journals.assert_live().is_err());
    }

    #[derive(Clone)]
    struct SharedTestClock {
        now: Arc<AtomicU64>,
    }

    impl TrustedMonotonicClock for SharedTestClock {
        fn boot_id(&self) -> Result<String, WireError> {
            Ok("test-boot".to_owned())
        }

        fn now_boottime(&self) -> Result<u64, WireError> {
            Ok(self.now.load(Ordering::SeqCst))
        }
    }

    struct AuthorityFixture {
        _cleanup: TempStore,
        root: PathBuf,
        owner: RequiredStoreOwner,
        context: AuthorityContext,
        now: Arc<AtomicU64>,
    }

    fn receiver_secret_from_seed(byte: u8) -> ReceiverSecret {
        let seed = Zeroizing::new([byte; 32]);
        let signing_key = SigningKey::from_bytes(&seed);
        let mut spki = SPKI_PREFIX.to_vec();
        spki.extend_from_slice(signing_key.verifying_key().as_bytes());
        let spki_sha256 = digest(&spki);
        ReceiverSecret {
            seed,
            key_id: format!("receiver:{spki_sha256}"),
            spki_sha256,
        }
    }

    fn sign_test_lifecycle_payload(
        receiver: &ReceiverSecret,
        schema: V3Schema,
        tag: &str,
        role: &str,
        domain: &str,
        seed: &str,
    ) -> Vec<u8> {
        receiver
            .sign_envelope(
                &canonical(&sample_artifact(schema, seed)),
                schema,
                tag,
                role,
                domain,
            )
            .unwrap()
    }

    fn journal_head(journal_id: &str, receipt: Option<&StoreAppendReceipt>) -> Value {
        match receipt {
            Some(receipt) => json!({
                "schemaVersion": "chaos.aimock-journal-head-binding/v1",
                "tag": "JournalHeadBinding",
                "journalId": journal_id,
                "fileIdentity": {"device": receipt.device(), "inode": receipt.inode()},
                "sequence": receipt.sequence(),
                "endOffset": receipt.end_offset(),
                "headDigest": receipt.head_digest(),
            }),
            None => json!({
                "schemaVersion": "chaos.aimock-journal-head-binding/v1",
                "tag": "JournalHeadBinding",
                "journalId": journal_id,
                "fileIdentity": {"device": "0", "inode": "0"},
                "sequence": "0",
                "endOffset": "0",
                "headDigest": ZERO_SHA256,
            }),
        }
    }

    fn append_authority_record(
        journal: &mut NativeStoreJournal,
        kind: AuthorityRecordKind,
        payload: &[u8],
        prior: Option<&StoreAppendReceipt>,
    ) -> StoreAppendReceipt {
        let record = authority_record(
            kind,
            payload,
            prior.map_or(Value::Null, StoreAppendReceipt::to_embedded_value),
        );
        parse_v3_artifact_for_parity(&record, V3Schema::AuthorityRecord).unwrap();
        journal.append_and_sync(&record).unwrap()
    }

    fn authority_fixture(label: &str) -> AuthorityFixture {
        let (cleanup, root, owner) = prepared_store(label);
        let store_root = VerifiedStoreDirectory::open(&root).unwrap();
        let receiver_secret = receiver_secret_from_seed(42);
        let receiver_public = receiver_secret.trusted_public();
        let (mut authority_journal, receipts) =
            store_root.open_journal(AUTHORITY_JOURNAL_ID).unwrap();
        assert!(receipts.is_empty());

        let enrollment_bytes = sign_test_lifecycle_payload(
            &receiver_secret,
            V3Schema::ReceiverEnrollment,
            "ReceiverEnrollment",
            "host-witness",
            "cortexkit-chaos-receiver-enrollment/v1",
            "context-enrollment",
        );
        let enrollment_receipt = append_authority_record(
            &mut authority_journal,
            AuthorityRecordKind::ReceiverEnrollment,
            &enrollment_bytes,
            None,
        );
        let activation_bytes = sign_test_lifecycle_payload(
            &receiver_secret,
            V3Schema::ProcessActivation,
            "ProcessActivation",
            "host-witness",
            "cortexkit-chaos-process-activation/v1",
            "context-activation",
        );
        let activation_receipt = append_authority_record(
            &mut authority_journal,
            AuthorityRecordKind::ProcessActivation,
            &activation_bytes,
            Some(&enrollment_receipt),
        );
        let freshness_bytes = sign_test_lifecycle_payload(
            &receiver_secret,
            V3Schema::FreshnessHead,
            "FreshnessHead",
            "host-witness",
            "cortexkit-chaos-freshness-head/v1",
            "context-freshness",
        );
        let freshness_receipt = append_authority_record(
            &mut authority_journal,
            AuthorityRecordKind::FreshnessHead,
            &freshness_bytes,
            Some(&activation_receipt),
        );
        let seal_bytes = canonical(&sample_artifact(
            V3Schema::SafePrefixRecoveryCompleted,
            "context-seal",
        ));
        let seal_receipt = append_authority_record(
            &mut authority_journal,
            AuthorityRecordKind::SafePrefixRecoveryCompleted,
            &seal_bytes,
            Some(&freshness_receipt),
        );

        let receiver_enrollment_digest = digest(&enrollment_bytes);
        let process_activation_digest = digest(&activation_bytes);
        let freshness_head_digest = digest(&freshness_bytes);
        let admission_head_digest = "2".repeat(64);
        let volume_enrollment_head_digest = "3".repeat(64);
        let mut readiness = sample_artifact(V3Schema::AuthorityReadiness, "context-readiness");
        readiness["bootId"] = Value::String("test-boot".to_owned());
        readiness["notBefore"] = Value::String("1".to_owned());
        readiness["expiresAt"] = Value::String("100".to_owned());
        readiness["receiverEnrollmentDigest"] = Value::String(receiver_enrollment_digest.clone());
        readiness["receiverEnrollmentReceipt"] = enrollment_receipt.to_embedded_value();
        readiness["processActivationDigest"] = Value::String(process_activation_digest.clone());
        readiness["processActivationReceipt"] = activation_receipt.to_embedded_value();
        readiness["currentFreshnessHeadDigest"] = Value::String(freshness_head_digest.clone());
        readiness["currentFreshnessHeadReceipt"] = freshness_receipt.to_embedded_value();
        readiness["admissionHeadDigest"] = Value::String(admission_head_digest.clone());
        readiness["volumeEnrollmentHeadDigest"] =
            Value::String(volume_enrollment_head_digest.clone());
        readiness["recoverySealReceipt"] = seal_receipt.to_embedded_value();
        readiness["priorAuthorityReceipt"] = seal_receipt.to_embedded_value();
        readiness["authorityReceipt"] = seal_receipt.to_embedded_value();
        readiness["authorityHead"] = journal_head(AUTHORITY_JOURNAL_ID, Some(&seal_receipt));
        for (axis, journal_id) in [
            ("episodes", EPISODE_JOURNAL_ID),
            ("commands", COMMAND_JOURNAL_ID),
            ("audit", AUDIT_JOURNAL_ID),
        ] {
            readiness[format!("{axis}Receipt")] = Value::Null;
            readiness[format!("{axis}Head")] = journal_head(journal_id, None);
        }
        readiness["ready"] = Value::Bool(true);
        let readiness_bytes = receiver_secret
            .sign_envelope(
                &canonical(&readiness),
                V3Schema::AuthorityReadiness,
                "AuthorityReadiness",
                "authority-sidecar",
                "cortexkit-chaos-aimock-authority-readiness/v1",
            )
            .unwrap();
        let readiness_receipt = append_authority_record(
            &mut authority_journal,
            AuthorityRecordKind::AuthorityReadiness,
            &readiness_bytes,
            Some(&seal_receipt),
        );
        drop(authority_journal);

        let receiver_lock = ReceiverLockGuard::acquire(&store_root, owner).unwrap();
        let (lock_device, lock_inode) = receiver_lock.identity();
        let (root_device, root_inode) = store_root.descriptor_identity();
        let sidecar_process = json!({"pid": "1", "startTime": "1"});
        let hardening = InheritedFdProcessHardeningProof {
            sidecar_process: sidecar_process.clone(),
            held_receiver_lock_evidence: json!({
                "lockDevice": lock_device.to_string(),
                "lockInode": lock_inode.to_string(),
                "ownerProcess": sidecar_process,
                "lockMode": "ExclusiveFcntl",
            }),
            store_mount_identity: json!({
                "mountDevice": root_device,
                "mountInode": root_inode,
                "rootDirectoryIdentity": {"device": root_device, "inode": root_inode},
            }),
        };
        let directories = FixedDirectoryCapabilities::open(&store_root, owner).unwrap();
        let journals = StoreJournals::open(&store_root).unwrap();
        let validity = ValidityWindow {
            boot_id: "test-boot".to_owned(),
            not_before: 1,
            expires_at: 100,
        };
        let lifecycle = ReplayedLifecycle {
            phase: LifecyclePhase::Ready,
            current_start: None,
            current_start_payload: None,
            receiver_key: Some(receiver_public),
            enrollment: Some((enrollment_bytes, enrollment_receipt)),
            store_replay: None,
            volume_acknowledgement: None,
            activation: Some((activation_bytes, activation_receipt)),
            freshness: Some((freshness_bytes, freshness_receipt, validity.clone())),
            recovery_seal: Some(seal_receipt),
            readiness: Some((readiness_bytes, readiness_receipt.clone(), validity.clone())),
            revoked: false,
        };
        let now = Arc::new(AtomicU64::new(10));
        let roots = test_roots(vec![]);
        let context = AuthorityContext {
            receiver_secret,
            roots,
            hardening,
            store_root,
            receiver_lock,
            directories,
            journals,
            lifecycle,
            clock: Box::new(SharedTestClock { now: now.clone() }),
            receiver_enrollment_digest,
            process_activation_digest,
            freshness_head_digest,
            admission_head_digest,
            volume_enrollment_head_digest,
            readiness_receipt,
            validity,
            revoked: false,
        };
        AuthorityFixture {
            _cleanup: cleanup,
            root,
            owner,
            context,
            now,
        }
    }

    fn assert_seed_zeroized_on_drop(secret: ReceiverSecret) {
        let layout = std::alloc::Layout::new::<ReceiverSecret>();
        let raw = unsafe { std::alloc::alloc(layout) }.cast::<ReceiverSecret>();
        if raw.is_null() {
            std::alloc::handle_alloc_error(layout);
        }
        unsafe {
            raw.write(secret);
            let seed = (*raw).seed.as_ptr();
            assert!(
                std::slice::from_raw_parts(seed, 32)
                    .iter()
                    .any(|byte| *byte != 0)
            );
            std::ptr::drop_in_place(raw);
            assert!(
                std::slice::from_raw_parts(seed, 32)
                    .iter()
                    .all(|byte| *byte == 0)
            );
            std::alloc::dealloc(raw.cast(), layout);
        }
    }

    #[test]
    fn authority_use_exposes_only_a_revalidated_current_cut() {
        let mut fixture = authority_fixture("current-cut");
        let authority = fixture.context.authority_cut().unwrap();
        assert_eq!(
            authority.receiver_enrollment_digest(),
            fixture.context.receiver_enrollment_digest
        );
        assert_eq!(
            authority.process_activation_digest(),
            fixture.context.process_activation_digest
        );
        assert_eq!(
            authority.freshness_head_digest(),
            fixture.context.freshness_head_digest
        );
        assert_eq!(
            authority.admission_head_digest(),
            fixture.context.admission_head_digest
        );
        assert_eq!(
            authority.volume_enrollment_head_digest(),
            fixture.context.volume_enrollment_head_digest
        );
        assert_eq!(
            authority.readiness_receipt(),
            &fixture.context.readiness_receipt
        );

        let generated = ReceiverSecret::generate().unwrap();
        assert_eq!(
            digest(&BASE64.decode(generated.spki_base64()).unwrap()),
            generated.spki_sha256
        );

        fixture.context.revoked = true;
        assert_error_contains(
            fixture.context.authority_cut(),
            "authority context is not at the live readiness phase",
        );
    }

    #[test]
    fn authority_use_revalidates_store_root_path_identity() {
        let fixture = authority_fixture("context-store-root");
        fixture.context.authority_cut().unwrap();
        let displaced = fixture.root.with_extension("retained-store-root");
        std::fs::rename(&fixture.root, &displaced).unwrap();
        std::fs::create_dir(&fixture.root).unwrap();
        std::fs::set_permissions(&fixture.root, Permissions::from_mode(0o750)).unwrap();
        assert_error_contains(
            fixture.context.authority_cut(),
            "Store enrolled path identity drift",
        );
        std::fs::remove_dir(&fixture.root).unwrap();
        std::fs::rename(displaced, &fixture.root).unwrap();
    }

    #[test]
    fn authority_use_revalidates_receiver_lock_capability() {
        let fixture = authority_fixture("context-lock");
        fixture.context.authority_cut().unwrap();
        std::fs::set_permissions(
            fixture.root.join(RECEIVER_LOCK_ENTRY),
            Permissions::from_mode(0o600),
        )
        .unwrap();
        assert_error_contains(
            fixture.context.authority_cut(),
            "receiver.lock capability drift",
        );
    }

    #[test]
    fn authority_use_revalidates_hardening_evidence() {
        let mut fixture = authority_fixture("context-hardening");
        fixture.context.authority_cut().unwrap();
        fixture.context.hardening.held_receiver_lock_evidence["lockInode"] =
            Value::String("0".to_owned());
        assert_error_contains(
            fixture.context.authority_cut(),
            "signed held-lock evidence differs from the live receiver.lock capability",
        );
    }

    #[test]
    fn authority_use_revalidates_fixed_directories() {
        let fixture = authority_fixture("context-directories");
        fixture.context.authority_cut().unwrap();
        std::fs::set_permissions(
            fixture.root.join(QUARANTINE_ENTRY),
            Permissions::from_mode(0o700),
        )
        .unwrap();
        assert_error_contains(
            fixture.context.authority_cut(),
            "QuarantineDirectory directory capability drift",
        );
    }

    #[test]
    fn authority_use_revalidates_store_journals() {
        let fixture = authority_fixture("context-journals");
        fixture.context.authority_cut().unwrap();
        std::fs::set_permissions(
            fixture.root.join(AUDIT_JOURNAL_ID),
            Permissions::from_mode(0o600),
        )
        .unwrap();
        assert_error_contains(
            fixture.context.authority_cut(),
            "Store journal mode is not exactly 0640",
        );
    }

    #[test]
    fn authority_use_revalidates_context_validity_window() {
        let mut fixture = authority_fixture("context-validity");
        fixture.context.authority_cut().unwrap();
        fixture.context.validity.expires_at = 10;
        assert_error_contains(
            fixture.context.authority_cut(),
            "authority freshness is not currently valid",
        );
    }

    #[test]
    fn authority_use_refuses_stale_readiness_receipt() {
        let mut fixture = authority_fixture("stale-readiness");
        fixture.context.authority_cut().unwrap();
        let payload = canonical(&sample_artifact(
            V3Schema::SafePrefixRecoveryCompleted,
            "new-live-authority-head",
        ));
        fixture
            .context
            .journals
            .append(
                AUTHORITY_JOURNAL_ID,
                &payload,
                V3Schema::SafePrefixRecoveryCompleted,
            )
            .unwrap();
        assert_error_contains(
            fixture.context.authority_cut(),
            "authority readiness receipt is not the live authority head",
        );
    }

    #[test]
    fn authority_use_refuses_expiry_equality_at_every_use() {
        let fixture = authority_fixture("expiry-equality");
        fixture.context.authority_cut().unwrap();
        fixture.now.store(100, Ordering::SeqCst);
        assert_error_contains(
            fixture.context.authority_cut(),
            "authority freshness is not currently valid",
        );
    }

    #[test]
    fn revoked_authority_context_is_refused() {
        let mut fixture = authority_fixture("revoked-context");
        fixture.context.authority_cut().unwrap();
        fixture.context.revoked = true;
        assert_error_contains(
            fixture.context.authority_cut(),
            "authority context is not at the live readiness phase",
        );
    }

    #[test]
    fn receiver_secret_seed_is_zeroized_when_secret_drops() {
        assert_seed_zeroized_on_drop(receiver_secret_from_seed(73));
        let mut fixture = authority_fixture("zeroize-sentinel");
        fixture.context.authority_cut().unwrap();
        fixture.context.revoked = true;
        assert_error_contains(
            fixture.context.authority_cut(),
            "authority context is not at the live readiness phase",
        );
    }

    struct TestClock {
        boot: String,
        now: u64,
    }

    impl TrustedMonotonicClock for TestClock {
        fn boot_id(&self) -> Result<String, WireError> {
            Ok(self.boot.clone())
        }

        fn now_boottime(&self) -> Result<u64, WireError> {
            Ok(self.now)
        }
    }

    #[test]
    fn production_clock_is_not_constructible_from_test_clock() {
        fn accepts_production(_: LinuxBoottimeClock) {}
        accepts_production(LinuxBoottimeClock);
        let test = TestClock {
            boot: "boot".to_owned(),
            now: 1,
        };
        assert_eq!(test.now_boottime().unwrap(), 1);
    }

    fn bootstrap_epoch_fixture(name: &str) -> Vec<u8> {
        match name {
            "manifest-campaign" => include_bytes!(
                "../../../fixtures/chaos-wire/bootstrap-v2-frames/frames/manifest-member.campaign-provenance-admission.frame.json"
            )
            .to_vec(),
            "manifest-release" => include_bytes!(
                "../../../fixtures/chaos-wire/bootstrap-v2-frames/frames/manifest-member.release-manifest.frame.json"
            )
            .to_vec(),
            "manifest-runtime" => include_bytes!(
                "../../../fixtures/chaos-wire/bootstrap-v2-frames/frames/manifest-member.runtime-image-policy.frame.json"
            )
            .to_vec(),
            "manifest-source" => include_bytes!(
                "../../../fixtures/chaos-wire/bootstrap-v2-frames/frames/manifest-member.source-lock.frame.json"
            )
            .to_vec(),
            "manifest-checkout" => include_bytes!(
                "../../../fixtures/chaos-wire/bootstrap-v2-frames/frames/manifest-member.checkout-record-set.frame.json"
            )
            .to_vec(),
            "manifest-artifact" => include_bytes!(
                "../../../fixtures/chaos-wire/bootstrap-v2-frames/frames/manifest-member.artifact-manifest.frame.json"
            )
            .to_vec(),
            "manifest-scenario" => include_bytes!(
                "../../../fixtures/chaos-wire/bootstrap-v2-frames/frames/manifest-member.scenario-catalog.frame.json"
            )
            .to_vec(),
            "manifest-workload" => include_bytes!(
                "../../../fixtures/chaos-wire/bootstrap-v2-frames/frames/manifest-member.workload-catalog.frame.json"
            )
            .to_vec(),
            "manifest-host" => include_bytes!(
                "../../../fixtures/chaos-wire/bootstrap-v2-frames/frames/manifest-member.host-witness-manifest.frame.json"
            )
            .to_vec(),
            "manifest-network-input" => include_bytes!(
                "../../../fixtures/chaos-wire/bootstrap-v2-frames/frames/manifest-member.network-compiler-input.frame.json"
            )
            .to_vec(),
            "manifest-allowlist" => include_bytes!(
                "../../../fixtures/chaos-wire/bootstrap-v2-frames/frames/manifest-member.network-allowlist.frame.json"
            )
            .to_vec(),
            "manifest-forbidden" => include_bytes!(
                "../../../fixtures/chaos-wire/bootstrap-v2-frames/frames/manifest-member.network-forbidden.frame.json"
            )
            .to_vec(),
            "pre-marker" => include_bytes!(
                "../../../fixtures/chaos-wire/bootstrap-v2-frames/frames/schema.pre-marker-authority-bundle.frame.json"
            )
            .to_vec(),
            "roster" => include_bytes!(
                "../../../fixtures/chaos-wire/bootstrap-v2-frames/frames/schema.bootstrap-trust-roster-genesis-recipe.frame.json"
            )
            .to_vec(),
            "roster-rotation" => include_bytes!(
                "../../../fixtures/chaos-wire/bootstrap-v2-frames/frames/schema.bootstrap-trust-roster-rotation-recipe.frame.json"
            )
            .to_vec(),
            "status" => include_bytes!(
                "../../../fixtures/chaos-wire/bootstrap-v2-frames/frames/schema.bootstrap-trust-status-recipe.frame.json"
            )
            .to_vec(),
            "t0" => include_bytes!(
                "../../../fixtures/chaos-wire/bootstrap-v2-frames/frames/schema.tokenrequest-response-observation.frame.json"
            )
            .to_vec(),
            "t1" => include_bytes!(
                "../../../fixtures/chaos-wire/bootstrap-v2-frames/frames/schema.credentialless-executor-attestation.frame.json"
            )
            .to_vec(),
            "t2" => include_bytes!(
                "../../../fixtures/chaos-wire/bootstrap-v2-frames/frames/schema.executor-epoch-admission-recipe.frame.json"
            )
            .to_vec(),
            "t3" => include_bytes!(
                "../../../fixtures/chaos-wire/bootstrap-v2-frames/frames/schema.executor-pre-lease-admission-evidence.frame.json"
            )
            .to_vec(),
            "t4" => include_bytes!(
                "../../../fixtures/chaos-wire/bootstrap-v2-frames/frames/schema.credential-unseal-lease-issued.frame.json"
            )
            .to_vec(),
            "t5" => include_bytes!(
                "../../../fixtures/chaos-wire/bootstrap-v2-frames/frames/schema.credential-unseal-lease-consumed.frame.json"
            )
            .to_vec(),
            "t6" => include_bytes!(
                "../../../fixtures/chaos-wire/bootstrap-v2-frames/frames/schema.credential-receive-released.frame.json"
            )
            .to_vec(),
            "t7" => include_bytes!(
                "../../../fixtures/chaos-wire/bootstrap-v2-frames/frames/schema.secret-free-delivery-receipt.frame.json"
            )
            .to_vec(),
            "t8" => include_bytes!(
                "../../../fixtures/chaos-wire/bootstrap-v2-frames/frames/schema.executor-post-release-evidence.frame.json"
            )
            .to_vec(),
            "t9" => include_bytes!(
                "../../../fixtures/chaos-wire/bootstrap-v2-frames/frames/schema.ead-durable-decision-recipe.frame.json"
            )
            .to_vec(),
            "t11" => include_bytes!(
                "../../../fixtures/chaos-wire/bootstrap-v2-frames/frames/schema.executor-admission-proof.frame.json"
            )
            .to_vec(),
            "t12" => include_bytes!(
                "../../../fixtures/chaos-wire/bootstrap-v2-frames/frames/schema.campaign-admitted-recipe.frame.json"
            )
            .to_vec(),
            "volume" => include_bytes!(
                "../../../fixtures/chaos-wire/bootstrap-v2-frames/frames/schema.volume-enrollment-head-v1.frame.json"
            )
            .to_vec(),
            "runtime" => include_bytes!(
                "../../../fixtures/chaos-wire/bootstrap-v2-frames/frames/schema.runtime-process-observation.frame.json"
            )
            .to_vec(),
            "hello" => include_bytes!(
                "../../../fixtures/chaos-wire/bootstrap-v2-frames/frames/schema.pre-lock-session-hello.frame.json"
            )
            .to_vec(),
            "branch" => include_bytes!(
                "../../../fixtures/chaos-wire/bootstrap-v2-frames/frames/schema.host-bootstrap-branch-witness.frame.json"
            )
            .to_vec(),
            "manifest" => include_bytes!(
                "../../../fixtures/chaos-wire/bootstrap-v2-frames/frames/schema.bootstrap-epoch-manifest.frame.json"
            )
            .to_vec(),
            _ => panic!("unknown bootstrap epoch fixture {name}"),
        }
    }

    fn bootstrap_epoch_test_wrapper(bytes: &[u8]) -> Value {
        serde_json::from_slice(bytes).expect("fixture frame wrapper")
    }

    fn bootstrap_epoch_test_frame_kind(bytes: &[u8]) -> String {
        bootstrap_epoch_test_wrapper(bytes)
            .get("frameKind")
            .and_then(Value::as_str)
            .expect("fixture frameKind")
            .to_owned()
    }

    fn bootstrap_epoch_test_payload(wrapper: &Value) -> Value {
        let bytes = BASE64
            .decode(
                wrapper
                    .get("payloadBase64")
                    .and_then(Value::as_str)
                    .expect("fixture payloadBase64"),
            )
            .expect("fixture payload base64");
        serde_json::from_slice(&bytes).expect("fixture JSON payload")
    }

    fn bootstrap_epoch_test_hash(bytes: &[u8]) -> String {
        hex::encode(Sha256Hasher::digest(bytes))
    }

    fn bootstrap_epoch_test_domain_digest(domain: &str, value: &Value) -> String {
        let bytes = canonical_value(value).into_bytes();
        let mut preimage = domain.as_bytes().to_vec();
        preimage.push(0);
        preimage.extend_from_slice(
            &u32::try_from(bytes.len())
                .expect("test vector canonical bytes fit u32")
                .to_be_bytes(),
        );
        preimage.extend_from_slice(&bytes);
        bootstrap_epoch_test_hash(&preimage)
    }

    fn bootstrap_epoch_test_member_kind(schema_id: &str) -> &str {
        match schema_id {
            "chaos.campaign-provenance-admission/v1" => "CampaignProvenanceAdmission",
            "chaos.release-manifest/v1" => "ReleaseManifest",
            "chaos.runtime-image-policy/v1" => "RuntimeImagePolicy",
            "chaos.source-lock/v1" => "SourceLock",
            "chaos.checkout-record/v1" => "CheckoutRecordSet",
            "chaos.artifact-manifest/v1" => "ArtifactManifest",
            "chaos.scenario-catalog/v1" => "ScenarioCatalog",
            "chaos.workload-catalog/v1" => "WorkloadCatalog",
            "chaos.host-witness-manifest/v2" => "HostWitnessManifest",
            "chaos.network-compiler-input/v1" => "NetworkCompilerInput",
            "chaos.network-allowlist/v1" => "NetworkAllowlist",
            "chaos.network-forbidden/v1" => "NetworkForbidden",
            _ => panic!("unexpected manifest member schema {schema_id}"),
        }
    }

    fn bootstrap_epoch_test_vector(
        prior: &[Vec<u8>],
        frame_kinds: &[&str],
        domain: &str,
        full_frame_digest: bool,
    ) -> String {
        let entries: Vec<Value> = prior
            .iter()
            .filter_map(|bytes| {
                let wrapper = bootstrap_epoch_test_wrapper(bytes);
                let kind = wrapper.get("frameKind")?.as_str()?.to_owned();
                frame_kinds
                    .contains(&kind.as_str())
                    .then_some((bytes, wrapper, kind))
            })
            .enumerate()
            .map(|(index, (bytes, wrapper, kind))| {
                json!({
                    "index": index,
                    "kind": kind,
                    "sha256": if full_frame_digest {
                        bootstrap_epoch_test_hash(bytes)
                    } else {
                        wrapper
                            .get("payloadSha256")
                            .and_then(Value::as_str)
                            .expect("fixture payloadSha256")
                            .to_owned()
                    },
                })
            })
            .collect();
        bootstrap_epoch_test_domain_digest(
            domain,
            &json!({"count": entries.len(), "entries": entries}),
        )
    }

    fn bootstrap_epoch_test_manifest_vector(prior: &[Vec<u8>], manifest: &Value) -> String {
        let mut projections = vec![
            manifest
                .get("localMarkerProjection")
                .expect("fixture local marker projection")
                .clone(),
        ];
        for bytes in prior {
            let wrapper = bootstrap_epoch_test_wrapper(bytes);
            if wrapper.get("frameKind").and_then(Value::as_str) != Some("CampaignManifestMember") {
                continue;
            }
            let schema_id = wrapper
                .get("schemaId")
                .and_then(Value::as_str)
                .expect("fixture schemaId");
            projections.push(json!({
                "memberKind": bootstrap_epoch_test_member_kind(schema_id),
                "encoding": wrapper.get("encoding").expect("fixture encoding"),
                "schemaId": schema_id,
                "byteLength": wrapper.get("decodedLength").expect("fixture decodedLength"),
                "sha256": wrapper.get("payloadSha256").expect("fixture payloadSha256"),
                "source": "RunnerExactBytes",
            }));
        }
        bootstrap_epoch_test_domain_digest(
            MANIFEST_MEMBER_VECTOR_DOMAIN,
            &json!({
                "projectionCount": projections.len(),
                "projections": projections,
            }),
        )
    }

    fn bootstrap_epoch_test_count(prior: &[Vec<u8>], frame_kinds: &[&str]) -> usize {
        prior
            .iter()
            .filter(|bytes| {
                let kind = bootstrap_epoch_test_frame_kind(bytes);
                frame_kinds.contains(&kind.as_str())
            })
            .count()
    }

    fn bootstrap_epoch_terminal_frame(
        prior: &[Vec<u8>],
        mutate: impl FnOnce(&mut Map<String, Value>),
    ) -> Vec<u8> {
        let mut wrapper = bootstrap_epoch_test_wrapper(&bootstrap_epoch_fixture("manifest"));
        let mut manifest = bootstrap_epoch_test_payload(&wrapper);
        let object = manifest.as_object_mut().expect("manifest object");
        object.insert(
            "rosterRecordCount".to_owned(),
            bootstrap_epoch_test_count(prior, &["RosterRecord"])
                .clamp(1, 4)
                .into(),
        );
        object.insert(
            "statusRecordCount".to_owned(),
            bootstrap_epoch_test_count(prior, &["EnrollmentStatusRecord"])
                .clamp(6, 12)
                .into(),
        );
        object.insert("eadFrameCount".to_owned(), 12_u64.into());
        object.insert(
            "volumeHeadCount".to_owned(),
            bootstrap_epoch_test_count(prior, &["VolumeEnrollmentHead"])
                .clamp(1, 16)
                .into(),
        );
        object.insert("transmittedMemberCount".to_owned(), 15_u64.into());
        object.insert("projectionCount".to_owned(), 16_u64.into());
        object.insert(
            "epochFrameCount".to_owned(),
            u64::try_from(prior.len() + 1)
                .expect("test epoch count fits u64")
                .into(),
        );
        object.insert(
            "connectionInboundFrameCount".to_owned(),
            u64::try_from(prior.len() + 2)
                .expect("test inbound count fits u64")
                .into(),
        );
        object.insert(
            "rosterVectorSha256".to_owned(),
            bootstrap_epoch_test_vector(prior, &["RosterRecord"], ROSTER_VECTOR_DOMAIN, false)
                .into(),
        );
        object.insert(
            "statusVectorSha256".to_owned(),
            bootstrap_epoch_test_vector(
                prior,
                &["EnrollmentStatusRecord"],
                STATUS_VECTOR_DOMAIN,
                false,
            )
            .into(),
        );
        object.insert(
            "eadVectorSha256".to_owned(),
            bootstrap_epoch_test_vector(prior, &EAD_FRAME_ORDER, EAD_VECTOR_DOMAIN, false).into(),
        );
        object.insert(
            "volumeHeadVectorSha256".to_owned(),
            bootstrap_epoch_test_vector(
                prior,
                &["VolumeEnrollmentHead"],
                VOLUME_HEAD_VECTOR_DOMAIN,
                false,
            )
            .into(),
        );
        object.insert(
            "bootstrapFrameVectorSha256".to_owned(),
            bootstrap_epoch_test_vector(
                prior,
                &[
                    "CampaignManifestMember",
                    "PreMarkerAuthorityBundle",
                    "RosterRecord",
                    "EnrollmentStatusRecord",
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
                    "VolumeEnrollmentHead",
                    "RuntimeObservation",
                    "PreLockSessionHello",
                    "HostBootstrapBranchWitness",
                ],
                BOOTSTRAP_FRAME_VECTOR_DOMAIN,
                true,
            )
            .into(),
        );
        let manifest_vector = bootstrap_epoch_test_manifest_vector(prior, &manifest);
        manifest.as_object_mut().expect("manifest object").insert(
            "manifestMemberVectorSha256".to_owned(),
            manifest_vector.into(),
        );
        mutate(manifest.as_object_mut().expect("manifest object"));

        let payload_bytes = canonical_value(&manifest).into_bytes();
        let wrapper_object = wrapper.as_object_mut().expect("wrapper object");
        wrapper_object.insert(
            "payloadBase64".to_owned(),
            BASE64.encode(&payload_bytes).into(),
        );
        wrapper_object.insert(
            "decodedLength".to_owned(),
            u64::try_from(payload_bytes.len())
                .expect("test manifest bytes fit u64")
                .into(),
        );
        wrapper_object.insert(
            "payloadSha256".to_owned(),
            bootstrap_epoch_test_hash(&payload_bytes).into(),
        );
        canonical_value(&wrapper).into_bytes()
    }

    fn bootstrap_epoch_prior_frames() -> Vec<Vec<u8>> {
        let manifest_members = [
            "manifest-campaign",
            "manifest-release",
            "manifest-runtime",
            "manifest-source",
            "manifest-checkout",
            "manifest-artifact",
            "manifest-scenario",
            "manifest-workload",
            "manifest-host",
            "manifest-network-input",
            "manifest-allowlist",
            "manifest-forbidden",
            "manifest-artifact",
            "manifest-source",
            "manifest-host",
        ];
        let mut frames: Vec<Vec<u8>> = manifest_members
            .into_iter()
            .map(bootstrap_epoch_fixture)
            .collect();
        frames.push(bootstrap_epoch_fixture("pre-marker"));
        frames.push(bootstrap_epoch_fixture("roster"));
        frames.extend((0..6).map(|_| bootstrap_epoch_fixture("status")));
        frames.extend(
            [
                "t0", "t1", "t2", "t3", "t4", "t5", "t6", "t7", "t8", "t9", "t11", "t12",
            ]
            .into_iter()
            .map(bootstrap_epoch_fixture),
        );
        frames.push(bootstrap_epoch_fixture("volume"));
        frames.extend((0..2).map(|_| bootstrap_epoch_fixture("runtime")));
        frames.push(bootstrap_epoch_fixture("hello"));
        frames.push(bootstrap_epoch_fixture("branch"));
        frames
    }

    fn bootstrap_epoch_with_prior(
        prior: Vec<Vec<u8>>,
        mutate: impl FnOnce(&mut Map<String, Value>),
    ) -> Vec<Vec<u8>> {
        let terminal = bootstrap_epoch_terminal_frame(&prior, mutate);
        prior.into_iter().chain([terminal]).collect()
    }

    fn bootstrap_epoch_valid_frames() -> Vec<Vec<u8>> {
        bootstrap_epoch_with_prior(bootstrap_epoch_prior_frames(), |_| {})
    }

    fn bootstrap_epoch_remove_first(prior: &mut Vec<Vec<u8>>, frame_kind: &str) {
        let index = prior
            .iter()
            .position(|bytes| bootstrap_epoch_test_frame_kind(bytes) == frame_kind)
            .expect("frame kind to remove");
        prior.remove(index);
    }

    fn bootstrap_epoch_insert_before(
        prior: &mut Vec<Vec<u8>>,
        before_kind: &str,
        fixture: &str,
        count: usize,
    ) {
        let index = prior
            .iter()
            .position(|bytes| bootstrap_epoch_test_frame_kind(bytes) == before_kind)
            .expect("following frame kind");
        prior.splice(
            index..index,
            (0..count).map(|_| bootstrap_epoch_fixture(fixture)),
        );
    }

    fn assert_bootstrap_epoch_rejection(frames: &[Vec<u8>], expected: BootstrapEpochRejectionCode) {
        assert_eq!(
            bootstrap_epoch_accumulator_verdict(frames),
            BootstrapEpochAccumulatorVerdict::Rejected(expected)
        );
    }

    struct TrustRosterTestKeys {
        old_campaign_ca: SigningKey,
        old_admission_signer: SigningKey,
        new_campaign_ca: SigningKey,
        new_admission_signer: SigningKey,
        marker_ceremony: SigningKey,
    }

    impl TrustRosterTestKeys {
        fn fixed() -> Self {
            Self {
                old_campaign_ca: SigningKey::from_bytes(&[31; 32]),
                old_admission_signer: SigningKey::from_bytes(&[32; 32]),
                new_campaign_ca: SigningKey::from_bytes(&[33; 32]),
                new_admission_signer: SigningKey::from_bytes(&[34; 32]),
                marker_ceremony: SigningKey::from_bytes(&[35; 32]),
            }
        }
    }

    fn provisioning_anchor_test_spki(signing_key: &SigningKey) -> Vec<u8> {
        let mut spki = SPKI_PREFIX.to_vec();
        spki.extend_from_slice(signing_key.verifying_key().as_bytes());
        spki
    }

    fn provisioning_anchor_test_ledger_binding(
        kind: &str,
        ledger_id: &str,
        path: &str,
        device: &str,
    ) -> Value {
        let file_identity = json!({
            "device": device,
            "inode": "11",
            "nodeType": "Regular",
            "uid": 0,
            "gid": 0,
            "mode": "0600",
            "nlink": 1
        });
        json!({
            "kind": kind,
            "ledgerId": ledger_id,
            "path": BASE64.encode(path.as_bytes()),
            "fileIdentitySha256": domain_digest(
                "cortexkit-chaos-host-promotion-ledger-file-identity-digest/v2",
                &file_identity,
            )
            .expect("test ledger identity digest"),
            "fileIdentity": file_identity
        })
    }

    fn refresh_provisioning_anchor_test_digests(anchor: &mut Value) {
        let key = anchor["provisionerKey"].clone();
        anchor["provisionerKeyDigest"] = Value::String(
            domain_digest(PROVISIONER_KEY_DIGEST_DOMAIN, &key).expect("test key digest"),
        );
        let preimage =
            provisioning_anchor_without_field(anchor, "hostPromotionProvisioningAnchorSha256")
                .expect("test anchor object");
        anchor["hostPromotionProvisioningAnchorSha256"] = Value::String(
            domain_digest(PROVISIONING_ANCHOR_DIGEST_DOMAIN, &preimage)
                .expect("test anchor digest"),
        );
    }

    fn provisioning_anchor_test_value(seed: u8) -> Value {
        let signing_key = test_signing_key(seed);
        let spki = provisioning_anchor_test_spki(&signing_key);
        let mut anchor = json!({
            "schemaVersion": "chaos.host-promotion-provisioning-anchor/v2",
            "tag": "HostPromotionProvisioningAnchor",
            "anchorId": format!("{seed:02x}").repeat(32),
            "anchorGeneration": 1,
            "machineIdSha256": "1".repeat(64),
            "provisionerKey": {
                "role": "HostPromotionProvisioner",
                "keyId": format!("provisioner-{seed}"),
                "spkiDerBase64": BASE64.encode(&spki),
                "spkiSha256": digest(&spki),
                "algorithm": "Ed25519"
            },
            "provisionerKeyDigest": ZERO_SHA256,
            "ledgerBindings": [
                provisioning_anchor_test_ledger_binding(
                    "Machine",
                    "host-promotion-machine-enrollment.v2.jsonl",
                    "/var/lib/cortexkit-chaos/host-promotion-machine-enrollment.v2.jsonl",
                    "101",
                ),
                provisioning_anchor_test_ledger_binding(
                    "Runner",
                    "host-promotion-runner-enrollment.v2.jsonl",
                    "/var/lib/cortexkit-chaos/host-promotion-runner-enrollment.v2.jsonl",
                    "102",
                ),
                provisioning_anchor_test_ledger_binding(
                    "HostWitness",
                    "host-promotion-host-witness-enrollment.v2.jsonl",
                    "/var/lib/cortexkit-chaos/host-promotion-host-witness-enrollment.v2.jsonl",
                    "103",
                )
            ],
            "hostPromotionProvisioningAnchorSha256": ZERO_SHA256
        });
        refresh_provisioning_anchor_test_digests(&mut anchor);
        anchor
    }

    fn provisioning_anchor_test_bytes(seed: u8) -> Vec<u8> {
        canonical(&provisioning_anchor_test_value(seed))
    }

    fn provisioning_anchor_test_local(seed: u8) -> VerifiedLocalProvisioningAnchor {
        let bytes = provisioning_anchor_test_bytes(seed);
        let value: Value = serde_json::from_slice(&bytes).expect("test anchor JSON");
        let (provisioner_key, anchor_digest) =
            verify_local_provisioning_anchor_value(&value).expect("valid local test anchor");
        VerifiedLocalProvisioningAnchor {
            canonical_bytes: test_canonical_bytes(bytes.clone(), ()),
            descriptor: DescriptorObservationV2 {
                bytes,
                role: PhantomData,
            },
            provisioner_key,
            anchor_digest,
        }
    }

    fn set_test_authority_anchor(authority: &mut Value, anchor_bytes: &[u8]) {
        authority["provisioningAnchor"] = json!({
            "schemaVersion": "chaos.canonical-bytes/v2",
            "schemaId": "chaos.host-promotion-provisioning-anchor/v2",
            "encoding": "CanonicalJson",
            "bytesBase64": BASE64.encode(anchor_bytes),
            "byteLength": anchor_bytes.len(),
            "sha256": digest(anchor_bytes)
        });
        let anchor: Value = serde_json::from_slice(anchor_bytes).expect("test anchor JSON");
        authority["provisioningAnchorSha256"] =
            anchor["hostPromotionProvisioningAnchorSha256"].clone();
    }

    fn provisioning_anchor_test_authority(anchor_bytes: &[u8]) -> Value {
        let mut authority: Value = serde_json::from_str(include_str!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../fixtures/chaos-wire/bootstrap-v2-schema/host-promotion-authority.v2.valid.json"
        )))
        .expect("host-promotion authority sample");
        set_test_authority_anchor(&mut authority, anchor_bytes);
        authority
    }

    fn provisioning_anchor_test_authority_bytes(anchor_bytes: &[u8]) -> Vec<u8> {
        canonical(&provisioning_anchor_test_authority(anchor_bytes))
    }

    fn provisioning_anchor_test_file(
        label: &str,
        bytes: &[u8],
    ) -> (TempStore, PathBuf, (u32, u32)) {
        let (temporary, root, owner) = prepared_store(label);
        let path = root.join("host-promotion-provisioning-anchor.json");
        std::fs::write(&path, bytes).expect("write test provisioning anchor");
        std::fs::set_permissions(&path, Permissions::from_mode(0o444))
            .expect("set test anchor mode");
        (temporary, path, (owner.uid, owner.gid))
    }

    fn read_provisioning_anchor_test_file(
        path: &Path,
        owner: (u32, u32),
    ) -> Result<VerifiedLocalProvisioningAnchor, ProvisioningAnchorRejection> {
        let file = open_provisioning_anchor_descriptor(path)?;
        verify_opened_local_provisioning_anchor(file, owner)
    }

    fn assert_provisioning_anchor_rejection<T>(
        result: Result<T, ProvisioningAnchorRejection>,
        expected: ProvisioningAnchorRejectionCode,
    ) {
        let error = result.err().expect("provisioning anchor must reject");
        assert_eq!(error.code, expected, "{}", error.detail);
    }

    #[derive(Clone)]
    enum EnrollmentRecipeTestSubjectKey {
        Ed25519(SigningKey),
        P256(P256SigningKey),
        Rsa(RsaPrivateKey),
    }

    struct EnrollmentRecipeP256Rng(u64);

    impl p256::elliptic_curve::rand_core::TryRng for EnrollmentRecipeP256Rng {
        type Error = p256::elliptic_curve::rand_core::Infallible;

        fn try_next_u32(&mut self) -> Result<u32, Self::Error> {
            Ok(self.try_next_u64()? as u32)
        }

        fn try_next_u64(&mut self) -> Result<u64, Self::Error> {
            self.0 ^= self.0 << 13;
            self.0 ^= self.0 >> 7;
            self.0 ^= self.0 << 17;
            Ok(self.0)
        }

        fn try_fill_bytes(&mut self, destination: &mut [u8]) -> Result<(), Self::Error> {
            for chunk in destination.chunks_mut(8) {
                let bytes = self.try_next_u64()?.to_le_bytes();
                chunk.copy_from_slice(&bytes[..chunk.len()]);
            }
            Ok(())
        }
    }

    impl p256::elliptic_curve::rand_core::TryCryptoRng for EnrollmentRecipeP256Rng {}

    impl EnrollmentRecipeTestSubjectKey {
        fn ed25519(seed: u8) -> Self {
            Self::Ed25519(test_signing_key(seed))
        }

        fn p256(seed: u8) -> Self {
            Self::P256(P256SigningKey::from_slice(&[seed; 32]).expect("P-256 test scalar"))
        }

        fn rsa() -> Self {
            Self::Rsa(trust_roster_test_rsa_private_key())
        }

        fn algorithm(&self) -> &'static str {
            match self {
                Self::Ed25519(_) => "Ed25519",
                Self::P256(_) => "EcdsaP256Sha256LowS",
                Self::Rsa(_) => "RsaPssSha256Salt32",
            }
        }

        fn spki(&self) -> Vec<u8> {
            match self {
                Self::Ed25519(key) => provisioning_anchor_test_spki(key),
                Self::P256(key) => trust_roster_test_p256_spki(key),
                Self::Rsa(key) => trust_roster_test_rsa_spki(key),
            }
        }

        fn key_value(&self, role: &str) -> Value {
            let spki = self.spki();
            json!({
                "role": role,
                "keyId": format!("{}-subject-key", role.to_ascii_lowercase()),
                "spkiDerBase64": BASE64.encode(&spki),
                "spkiSha256": digest(&spki),
                "algorithm": self.algorithm(),
            })
        }

        fn signature_value(&self, role: &str, preimage: &[u8], variant: u8) -> Value {
            let key = self.key_value(role);
            let signature = match self {
                Self::Ed25519(signing_key) => signing_key.sign(preimage).to_bytes().to_vec(),
                Self::P256(signing_key) if variant == 0 => {
                    let signature: P256Signature = signing_key.sign(preimage);
                    signature.normalize_s().to_der().as_bytes().to_vec()
                }
                Self::P256(signing_key) => {
                    use p256::ecdsa::signature::RandomizedSigner as _;

                    let mut rng = EnrollmentRecipeP256Rng(u64::from(variant) + 1);
                    let signature: P256Signature = signing_key.sign_with_rng(&mut rng, preimage);
                    signature.normalize_s().to_der().as_bytes().to_vec()
                }
                Self::Rsa(private_key) => enrollment_recipe_test_rsa_signature(
                    private_key,
                    preimage,
                    0xa5_u8.wrapping_add(variant),
                ),
            };
            json!({
                "keyId": key["keyId"],
                "role": role,
                "spkiDerBase64": key["spkiDerBase64"],
                "spkiSha256": key["spkiSha256"],
                "algorithm": key["algorithm"],
                "signatureBase64": BASE64.encode(signature),
            })
        }
    }

    fn enrollment_recipe_test_rsa_signature(
        private_key: &RsaPrivateKey,
        preimage: &[u8],
        salt_byte: u8,
    ) -> Vec<u8> {
        let public_key = RsaPublicKey::from(private_key);
        let encoded_bits = public_key.n().bits() - 1;
        let encoded_length = encoded_bits.div_ceil(8);
        let message_hash = Sha256Hasher::digest(preimage);
        let salt = vec![salt_byte; 32];
        let mut hash_preimage = vec![0u8; 8];
        hash_preimage.extend_from_slice(&message_hash);
        hash_preimage.extend_from_slice(&salt);
        let hash = Sha256Hasher::digest(&hash_preimage);
        let mut database = vec![0u8; encoded_length - salt.len() - hash.len() - 2];
        database.push(1);
        database.extend_from_slice(&salt);
        let mask = mgf1_sha256(&hash, database.len());
        for (byte, mask) in database.iter_mut().zip(mask) {
            *byte ^= mask;
        }
        database[0] &= 0xff >> (encoded_length * 8 - encoded_bits);
        let mut encoded = database;
        encoded.extend_from_slice(&hash);
        encoded.push(0xbc);
        let signature = BigUint::from_bytes_be(&encoded).modpow(private_key.d(), private_key.n());
        let signature = signature.to_bytes_be();
        let mut padded = vec![0u8; public_key.size()];
        padded[public_key.size() - signature.len()..].copy_from_slice(&signature);
        padded
    }

    struct EnrollmentRecipeTestFixture {
        anchor_seed: u8,
        provisioner: SigningKey,
        machine_recipe: Value,
        runner_recipe: Value,
        host_witness_recipe: Value,
        runner_key: EnrollmentRecipeTestSubjectKey,
        host_witness_key: EnrollmentRecipeTestSubjectKey,
    }

    impl EnrollmentRecipeTestFixture {
        fn new(
            runner_key: EnrollmentRecipeTestSubjectKey,
            host_witness_key: EnrollmentRecipeTestSubjectKey,
        ) -> Self {
            let anchor_seed = 71;
            let provisioner = test_signing_key(anchor_seed);
            let anchor = provisioning_anchor_test_value(anchor_seed);
            let mut fixture = Self {
                anchor_seed,
                provisioner,
                machine_recipe: enrollment_recipe_test_machine(&anchor),
                runner_recipe: enrollment_recipe_test_subject_recipe(
                    &anchor,
                    LongLivedRecipeKind::Runner,
                    &runner_key,
                    0x31,
                ),
                host_witness_recipe: enrollment_recipe_test_subject_recipe(
                    &anchor,
                    LongLivedRecipeKind::HostWitness,
                    &host_witness_key,
                    0x42,
                ),
                runner_key,
                host_witness_key,
            };
            fixture.resign_all();
            fixture
        }

        fn ed25519() -> Self {
            Self::new(
                EnrollmentRecipeTestSubjectKey::ed25519(72),
                EnrollmentRecipeTestSubjectKey::ed25519(73),
            )
        }

        fn resign_all(&mut self) {
            enrollment_recipe_test_sign_machine(&mut self.machine_recipe, &self.provisioner);
            enrollment_recipe_test_sign_subject(
                &mut self.runner_recipe,
                LongLivedRecipeKind::Runner,
                &self.runner_key,
                &self.provisioner,
                0,
                true,
            );
            enrollment_recipe_test_sign_subject(
                &mut self.host_witness_recipe,
                LongLivedRecipeKind::HostWitness,
                &self.host_witness_key,
                &self.provisioner,
                0,
                true,
            );
        }

        fn authority_value(&self) -> Value {
            self.authority_value_with_machine_carrier_field("recipe")
        }

        fn authority_value_with_machine_carrier_field(&self, field_name: &str) -> Value {
            let anchor_bytes = provisioning_anchor_test_bytes(self.anchor_seed);
            let mut authority = provisioning_anchor_test_authority(&anchor_bytes);
            authority["machineEnrollment"] = enrollment_recipe_test_carrier(
                &self.machine_recipe,
                LongLivedRecipeKind::Machine,
                field_name,
            );
            authority["runnerWitness"] =
                enrollment_recipe_test_witness(&self.runner_recipe, LongLivedRecipeKind::Runner);
            authority["hostWitness"] = enrollment_recipe_test_witness(
                &self.host_witness_recipe,
                LongLivedRecipeKind::HostWitness,
            );
            authority
        }

        fn verdict(&self) -> LongLivedRecipeVerdict {
            long_lived_enrollment_recipe_verdict(
                provisioning_anchor_test_local(self.anchor_seed),
                &canonical(&self.authority_value()),
            )
        }

        fn verify(self) -> Result<VerifiedLongLivedEnrollmentRecipes, LongLivedRecipeRejection> {
            let authority_bytes = canonical(&self.authority_value());
            let root = verify_provisioning_anchor_convergence(
                provisioning_anchor_test_local(self.anchor_seed),
                &authority_bytes,
            )
            .expect("test anchor converges");
            verify_long_lived_enrollment_recipes(root)
        }
    }

    fn enrollment_recipe_test_machine(anchor: &Value) -> Value {
        let mut recipe: Value = serde_json::from_str(include_str!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../fixtures/chaos-wire/bootstrap-v2-schema/long-lived-machine-enrollment-recipe.v2.valid.json"
        )))
        .expect("Machine recipe sample");
        enrollment_recipe_test_common_fields(&mut recipe, anchor, LongLivedRecipeKind::Machine);
        recipe
    }

    fn enrollment_recipe_test_subject_recipe(
        anchor: &Value,
        kind: LongLivedRecipeKind,
        key: &EnrollmentRecipeTestSubjectKey,
        challenge_byte: u8,
    ) -> Value {
        let source = match kind {
            LongLivedRecipeKind::Runner => include_str!(concat!(
                env!("CARGO_MANIFEST_DIR"),
                "/../../fixtures/chaos-wire/bootstrap-v2-schema/long-lived-runner-enrollment-recipe.v2.valid.json"
            )),
            LongLivedRecipeKind::HostWitness => include_str!(concat!(
                env!("CARGO_MANIFEST_DIR"),
                "/../../fixtures/chaos-wire/bootstrap-v2-schema/long-lived-host-witness-enrollment-recipe.v2.valid.json"
            )),
            LongLivedRecipeKind::Machine => unreachable!("Machine has no subject recipe"),
        };
        let mut recipe: Value = serde_json::from_str(source).expect("subject recipe sample");
        enrollment_recipe_test_common_fields(&mut recipe, anchor, kind);
        recipe["subjectKey"] = key.key_value(kind.kind());
        recipe["subject"]["role"] = Value::String(kind.kind().to_owned());
        for field_name in ["machineIdSha256", "bootId", "nodeUid", "hostIncarnation"] {
            recipe["subject"][field_name] = recipe[field_name].clone();
        }
        let challenge = [challenge_byte; 32];
        recipe["subjectPopChallengeBase64"] = Value::String(BASE64.encode(challenge));
        recipe["subjectPopChallengeSha256"] = Value::String(digest(&challenge));
        recipe
    }

    fn enrollment_recipe_test_common_fields(
        recipe: &mut Value,
        anchor: &Value,
        kind: LongLivedRecipeKind,
    ) {
        recipe["provisioningAnchorId"] = anchor["anchorId"].clone();
        recipe["provisioningAnchorGeneration"] = anchor["anchorGeneration"].clone();
        recipe["provisioningAnchorSha256"] =
            anchor["hostPromotionProvisioningAnchorSha256"].clone();
        recipe["provisionerKeyDigest"] = anchor["provisionerKeyDigest"].clone();
        recipe["machineIdSha256"] = anchor["machineIdSha256"].clone();
        recipe["bootId"] = Value::String("boot-71".to_owned());
        recipe["nodeUid"] = Value::String("node-71".to_owned());
        recipe["hostIncarnation"] = Value::String("host-71".to_owned());
        recipe["enrollmentId"] = Value::String(
            match kind {
                LongLivedRecipeKind::Machine => "a",
                LongLivedRecipeKind::Runner => "b",
                LongLivedRecipeKind::HostWitness => "c",
            }
            .repeat(64),
        );
        recipe["enrollmentEpoch"] = Value::from(1);
        recipe["validity"] = json!({
            "notBeforeBoottime": "1",
            "expiresAtBoottime": "2",
        });
        recipe["observedPriorLedgerReceipt"] = Value::Null;
        recipe["observedPriorLedgerHead"] = json!({
            "ledgerId": match kind {
                LongLivedRecipeKind::Machine => "host-promotion-machine-enrollment.v2.jsonl",
                LongLivedRecipeKind::Runner => "host-promotion-runner-enrollment.v2.jsonl",
                LongLivedRecipeKind::HostWitness => "host-promotion-host-witness-enrollment.v2.jsonl",
            },
            "fileIdentitySha256": "d".repeat(64),
            "sequence": 0,
            "endOffset": 0,
            "headSha256": ZERO_SHA256,
        });
    }

    fn enrollment_recipe_test_provisioner_signature(
        recipe: &Value,
        provisioner: &SigningKey,
        domain: &str,
    ) -> Value {
        let spki = provisioning_anchor_test_spki(provisioner);
        let preimage =
            recipe_signature_preimage(domain, recipe).expect("test provisioner preimage");
        json!({
            "keyId": format!("provisioner-{}", 71),
            "role": "HostPromotionProvisioner",
            "spkiDerBase64": BASE64.encode(&spki),
            "spkiSha256": digest(&spki),
            "algorithm": "Ed25519",
            "signatureBase64": BASE64.encode(provisioner.sign(&preimage).to_bytes()),
        })
    }

    fn enrollment_recipe_test_sign_machine(recipe: &mut Value, provisioner: &SigningKey) {
        let kind = LongLivedRecipeKind::Machine;
        recipe[kind.recipe_digest_field()] = Value::String(
            domain_digest(
                kind.recipe_digest_domain(),
                &recipe_digest_preimage(recipe, kind),
            )
            .expect("Machine test digest"),
        );
        let mut preimage = recipe.clone();
        preimage
            .as_object_mut()
            .expect("Machine recipe")
            .remove("provisionerSignature");
        recipe["provisionerSignature"] = enrollment_recipe_test_provisioner_signature(
            &preimage,
            provisioner,
            kind.provisioner_domain(),
        );
    }

    fn enrollment_recipe_test_sign_subject(
        recipe: &mut Value,
        kind: LongLivedRecipeKind,
        subject_key: &EnrollmentRecipeTestSubjectKey,
        provisioner: &SigningKey,
        signature_variant: u8,
        sign_provisioner: bool,
    ) {
        recipe["subjectPopChallengeSha256"] = Value::String(digest(
            &BASE64
                .decode(
                    recipe["subjectPopChallengeBase64"]
                        .as_str()
                        .expect("challenge"),
                )
                .expect("challenge base64"),
        ));
        recipe["subjectPopSha256"] = Value::String(
            domain_digest(
                kind.subject_pop_digest_domain()
                    .expect("subject POP digest"),
                &subject_pop_digest_preimage(recipe),
            )
            .expect("subject POP digest"),
        );
        let signature_preimage = recipe_signature_preimage(
            kind.subject_pop_domain().expect("subject POP domain"),
            &subject_pop_signature_preimage(recipe),
        )
        .expect("subject POP signature preimage");
        recipe["subjectPopSignature"] =
            subject_key.signature_value(kind.kind(), &signature_preimage, signature_variant);
        recipe[kind.recipe_digest_field()] = Value::String(
            domain_digest(
                kind.recipe_digest_domain(),
                &recipe_digest_preimage(recipe, kind),
            )
            .expect("subject recipe digest"),
        );
        if sign_provisioner {
            let mut preimage = recipe.clone();
            preimage
                .as_object_mut()
                .expect("subject recipe")
                .remove("provisionerSignature");
            recipe["provisionerSignature"] = enrollment_recipe_test_provisioner_signature(
                &preimage,
                provisioner,
                kind.provisioner_domain(),
            );
        }
    }

    fn enrollment_recipe_test_wrapper(schema_id: &str, bytes: &[u8]) -> Value {
        json!({
            "schemaVersion": "chaos.canonical-bytes/v2",
            "schemaId": schema_id,
            "encoding": "CanonicalJson",
            "bytesBase64": BASE64.encode(bytes),
            "byteLength": bytes.len(),
            "sha256": digest(bytes),
        })
    }

    fn enrollment_recipe_test_carrier(
        recipe: &Value,
        kind: LongLivedRecipeKind,
        field_name: &str,
    ) -> Value {
        let recipe_bytes = canonical(recipe);
        let carrier = Value::Object(Map::from_iter([(
            field_name.to_owned(),
            enrollment_recipe_test_wrapper(kind.schema_version(), &recipe_bytes),
        )]));
        enrollment_recipe_test_wrapper(kind.carrier_schema_version(), &canonical(&carrier))
    }

    fn enrollment_recipe_test_witness(recipe: &Value, kind: LongLivedRecipeKind) -> Value {
        let witness = json!({
            "witnessRole": kind.kind(),
            "longLivedEnrollment": enrollment_recipe_test_carrier(recipe, kind, "recipe"),
        });
        enrollment_recipe_test_wrapper("chaos.host-promotion-witness/v2", &canonical(&witness))
    }

    #[derive(Clone, Copy, Debug, Eq, PartialEq)]
    enum LongLivedRecipeVerdict {
        Accepted,
        Rejected(LongLivedRecipeRejectionCode),
    }

    fn long_lived_enrollment_recipe_verdict(
        local_anchor: VerifiedLocalProvisioningAnchor,
        authority_bytes: &[u8],
    ) -> LongLivedRecipeVerdict {
        let root = match verify_provisioning_anchor_convergence(local_anchor, authority_bytes) {
            Ok(root) => root,
            Err(_) => {
                return LongLivedRecipeVerdict::Rejected(
                    LongLivedRecipeRejectionCode::CarrierInvalidJson,
                );
            }
        };
        match verify_long_lived_enrollment_recipes(root) {
            Ok(_) => LongLivedRecipeVerdict::Accepted,
            Err(error) => LongLivedRecipeVerdict::Rejected(error.code),
        }
    }

    fn assert_enrollment_recipe_rejection(
        fixture: &EnrollmentRecipeTestFixture,
        expected: LongLivedRecipeRejectionCode,
    ) {
        assert_eq!(
            fixture.verdict(),
            LongLivedRecipeVerdict::Rejected(expected)
        );
    }

    #[test]
    fn enrollment_recipe_machine_positive_vector_accepts_real_signature() {
        let verified = EnrollmentRecipeTestFixture::ed25519()
            .verify()
            .expect("three signed recipes verify");
        assert_eq!(verified.machine_recipe["kind"], "Machine");
        assert_eq!(
            verified.root.local_anchor.provisioner_key.key_id,
            "provisioner-71"
        );
    }

    #[test]
    fn enrollment_recipe_runner_positive_vector_accepts_real_signature() {
        let verified = EnrollmentRecipeTestFixture::ed25519()
            .verify()
            .expect("three signed recipes verify");
        assert_eq!(verified.runner_recipe["kind"], "Runner");
        assert_eq!(verified.runner_key.role, "Runner");
    }

    #[test]
    fn enrollment_recipe_host_witness_positive_vector_accepts_real_signature() {
        let verified = EnrollmentRecipeTestFixture::ed25519()
            .verify()
            .expect("three signed recipes verify");
        assert_eq!(verified.host_witness_recipe["kind"], "HostWitness");
        assert_eq!(verified.host_witness_key.role, "HostWitness");
    }

    #[test]
    fn enrollment_recipe_p256_and_rsa_positive_vectors_accept_real_signatures() {
        assert_eq!(
            EnrollmentRecipeTestFixture::new(
                EnrollmentRecipeTestSubjectKey::p256(74),
                EnrollmentRecipeTestSubjectKey::rsa(),
            )
            .verdict(),
            LongLivedRecipeVerdict::Accepted,
        );
    }

    #[test]
    fn enrollment_recipe_falsification_rejects_wrong_schema_version() {
        let mut fixture = EnrollmentRecipeTestFixture::ed25519();
        fixture.machine_recipe["schemaVersion"] = Value::String("chaos.unsigned-recipe/v2".into());
        assert_enrollment_recipe_rejection(
            &fixture,
            LongLivedRecipeRejectionCode::SchemaVersionMismatch,
        );
    }

    #[test]
    fn enrollment_recipe_falsification_rejects_wrong_tag() {
        let mut fixture = EnrollmentRecipeTestFixture::ed25519();
        fixture.runner_recipe["tag"] = Value::String("SignedRecipe".into());
        assert_enrollment_recipe_rejection(&fixture, LongLivedRecipeRejectionCode::TagMismatch);
    }

    #[test]
    fn enrollment_recipe_falsification_rejects_wrong_kind() {
        let mut fixture = EnrollmentRecipeTestFixture::ed25519();
        fixture.host_witness_recipe["kind"] = Value::String("Runner".into());
        assert_enrollment_recipe_rejection(&fixture, LongLivedRecipeRejectionCode::KindMismatch);
    }

    #[test]
    fn enrollment_recipe_falsification_rejects_open_field_set() {
        let mut fixture = EnrollmentRecipeTestFixture::ed25519();
        fixture.runner_recipe["unsignedAlias"] = Value::Bool(true);
        assert_enrollment_recipe_rejection(
            &fixture,
            LongLivedRecipeRejectionCode::FieldClosureMismatch,
        );
    }

    #[test]
    fn enrollment_recipe_falsification_rejects_nested_schema_drift() {
        let mut fixture = EnrollmentRecipeTestFixture::ed25519();
        fixture.host_witness_recipe["validity"]["unknown"] = Value::Bool(true);
        assert_enrollment_recipe_rejection(
            &fixture,
            LongLivedRecipeRejectionCode::RecipeSchemaViolation,
        );
    }

    #[test]
    fn enrollment_recipe_falsification_rejects_inconsistent_recipe_wrapper() {
        let fixture = EnrollmentRecipeTestFixture::ed25519();
        let mut authority = fixture.authority_value();
        authority["machineEnrollment"]["byteLength"] = Value::from(1);
        assert_eq!(
            long_lived_enrollment_recipe_verdict(
                provisioning_anchor_test_local(fixture.anchor_seed),
                &canonical(&authority),
            ),
            LongLivedRecipeVerdict::Rejected(
                LongLivedRecipeRejectionCode::CanonicalBytesWrapperMismatch,
            ),
        );
    }

    #[test]
    fn enrollment_recipe_falsification_rejects_missing_complete_recipe() {
        let fixture = EnrollmentRecipeTestFixture::ed25519();
        let anchor_bytes = provisioning_anchor_test_bytes(fixture.anchor_seed);
        let mut authority = provisioning_anchor_test_authority(&anchor_bytes);
        authority["machineEnrollment"] = enrollment_recipe_test_wrapper(
            LongLivedRecipeKind::Machine.carrier_schema_version(),
            &canonical(&json!({})),
        );
        authority["runnerWitness"] =
            enrollment_recipe_test_witness(&fixture.runner_recipe, LongLivedRecipeKind::Runner);
        authority["hostWitness"] = enrollment_recipe_test_witness(
            &fixture.host_witness_recipe,
            LongLivedRecipeKind::HostWitness,
        );
        assert_eq!(
            long_lived_enrollment_recipe_verdict(
                provisioning_anchor_test_local(fixture.anchor_seed),
                &canonical(&authority),
            ),
            LongLivedRecipeVerdict::Rejected(LongLivedRecipeRejectionCode::RecipeMissing),
        );
    }

    #[test]
    fn enrollment_recipe_falsification_rejects_unsigned_signed_recipe_alias() {
        let mut fixture = EnrollmentRecipeTestFixture::ed25519();
        fixture
            .machine_recipe
            .as_object_mut()
            .expect("Machine recipe")
            .remove("provisionerSignature");
        let authority = fixture.authority_value_with_machine_carrier_field("signedRecipe");
        assert_eq!(
            long_lived_enrollment_recipe_verdict(
                provisioning_anchor_test_local(fixture.anchor_seed),
                &canonical(&authority),
            ),
            LongLivedRecipeVerdict::Rejected(LongLivedRecipeRejectionCode::UnsignedSignedRecipe,),
        );
    }

    #[test]
    fn enrollment_recipe_falsification_rejects_machine_fake_pop() {
        let mut fixture = EnrollmentRecipeTestFixture::ed25519();
        fixture.machine_recipe["subjectPopSignature"] =
            fixture.runner_recipe["subjectPopSignature"].clone();
        assert_enrollment_recipe_rejection(
            &fixture,
            LongLivedRecipeRejectionCode::MachinePopForbidden,
        );
    }

    #[test]
    fn enrollment_recipe_falsification_rejects_missing_provisioner_signature() {
        let mut fixture = EnrollmentRecipeTestFixture::ed25519();
        fixture
            .machine_recipe
            .as_object_mut()
            .expect("Machine recipe")
            .remove("provisionerSignature");
        assert_enrollment_recipe_rejection(
            &fixture,
            LongLivedRecipeRejectionCode::ProvisionerSignatureMissing,
        );
    }

    #[test]
    fn enrollment_recipe_falsification_rejects_wrong_provisioner_role() {
        let mut fixture = EnrollmentRecipeTestFixture::ed25519();
        fixture.machine_recipe["provisionerSignature"]["role"] = Value::String("Runner".into());
        assert_enrollment_recipe_rejection(
            &fixture,
            LongLivedRecipeRejectionCode::ProvisionerRoleMismatch,
        );
    }

    #[test]
    fn enrollment_recipe_falsification_rejects_wrong_provisioner_key() {
        let mut fixture = EnrollmentRecipeTestFixture::ed25519();
        fixture.machine_recipe["provisionerSignature"]["keyId"] = Value::String("other-key".into());
        assert_enrollment_recipe_rejection(
            &fixture,
            LongLivedRecipeRejectionCode::ProvisionerKeyMismatch,
        );
    }

    #[test]
    fn enrollment_recipe_falsification_rejects_wrong_provisioner_spki() {
        let mut fixture = EnrollmentRecipeTestFixture::ed25519();
        fixture.machine_recipe["provisionerSignature"]["spkiSha256"] =
            Value::String("e".repeat(64));
        assert_enrollment_recipe_rejection(
            &fixture,
            LongLivedRecipeRejectionCode::ProvisionerSpkiMismatch,
        );
    }

    #[test]
    fn enrollment_recipe_falsification_rejects_wrong_provisioner_algorithm() {
        let mut fixture = EnrollmentRecipeTestFixture::ed25519();
        fixture.machine_recipe["provisionerSignature"]["algorithm"] =
            Value::String("EcdsaP256Sha256LowS".into());
        assert_enrollment_recipe_rejection(
            &fixture,
            LongLivedRecipeRejectionCode::ProvisionerAlgorithmMismatch,
        );
    }

    #[test]
    fn enrollment_recipe_falsification_rejects_wrong_provisioner_signature_key() {
        let mut fixture = EnrollmentRecipeTestFixture::ed25519();
        let mut preimage = fixture.machine_recipe.clone();
        preimage
            .as_object_mut()
            .expect("Machine recipe")
            .remove("provisionerSignature");
        let signature_preimage =
            recipe_signature_preimage(LONG_LIVED_MACHINE_PROVISIONER_DOMAIN, &preimage)
                .expect("provisioner preimage");
        fixture.machine_recipe["provisionerSignature"]["signatureBase64"] =
            Value::String(BASE64.encode(test_signing_key(99).sign(&signature_preimage).to_bytes()));
        assert_enrollment_recipe_rejection(
            &fixture,
            LongLivedRecipeRejectionCode::ProvisionerSignatureInvalid,
        );
    }

    #[test]
    fn enrollment_recipe_falsification_rejects_wrong_provisioner_domain() {
        let mut fixture = EnrollmentRecipeTestFixture::ed25519();
        let mut preimage = fixture.machine_recipe.clone();
        preimage
            .as_object_mut()
            .expect("Machine recipe")
            .remove("provisionerSignature");
        fixture.machine_recipe["provisionerSignature"] =
            enrollment_recipe_test_provisioner_signature(
                &preimage,
                &fixture.provisioner,
                "cortexkit-chaos-bootstrap-runner-enrollment/v2",
            );
        assert_enrollment_recipe_rejection(
            &fixture,
            LongLivedRecipeRejectionCode::ProvisionerSignatureInvalid,
        );
    }

    #[test]
    fn enrollment_recipe_falsification_rejects_wrong_anchor_identity() {
        let mut fixture = EnrollmentRecipeTestFixture::ed25519();
        fixture.runner_recipe["provisioningAnchorId"] = Value::String("f".repeat(64));
        assert_enrollment_recipe_rejection(
            &fixture,
            LongLivedRecipeRejectionCode::AnchorIdMismatch,
        );
    }

    #[test]
    fn enrollment_recipe_falsification_rejects_wrong_anchor_generation() {
        let mut fixture = EnrollmentRecipeTestFixture::ed25519();
        fixture.runner_recipe["provisioningAnchorGeneration"] = Value::from(2);
        assert_enrollment_recipe_rejection(
            &fixture,
            LongLivedRecipeRejectionCode::AnchorGenerationMismatch,
        );
    }

    #[test]
    fn enrollment_recipe_falsification_rejects_wrong_anchor_key_digest() {
        let mut fixture = EnrollmentRecipeTestFixture::ed25519();
        fixture.runner_recipe["provisionerKeyDigest"] = Value::String("f".repeat(64));
        assert_enrollment_recipe_rejection(
            &fixture,
            LongLivedRecipeRejectionCode::AnchorKeyDigestMismatch,
        );
    }

    #[test]
    fn enrollment_recipe_falsification_rejects_wrong_anchor_machine() {
        let mut fixture = EnrollmentRecipeTestFixture::ed25519();
        fixture.runner_recipe["machineIdSha256"] = Value::String("f".repeat(64));
        fixture.runner_recipe["subject"]["machineIdSha256"] = Value::String("f".repeat(64));
        assert_enrollment_recipe_rejection(
            &fixture,
            LongLivedRecipeRejectionCode::AnchorMachineMismatch,
        );
    }

    #[test]
    fn enrollment_recipe_falsification_rejects_wrong_authority_anchor_digest_alias() {
        let fixture = EnrollmentRecipeTestFixture::ed25519();
        let mut authority = fixture.authority_value();
        authority["provisioningAnchorSha256"] = Value::String("f".repeat(64));
        assert_eq!(
            long_lived_enrollment_recipe_verdict(
                provisioning_anchor_test_local(fixture.anchor_seed),
                &canonical(&authority),
            ),
            LongLivedRecipeVerdict::Rejected(
                LongLivedRecipeRejectionCode::AuthorityAnchorDigestMismatch,
            ),
        );
    }

    #[test]
    fn enrollment_recipe_falsification_rejects_subject_identity_drift() {
        let mut fixture = EnrollmentRecipeTestFixture::ed25519();
        fixture.runner_recipe["subject"]["bootId"] = Value::String("other-boot".into());
        assert_enrollment_recipe_rejection(
            &fixture,
            LongLivedRecipeRejectionCode::SubjectIdentityMismatch,
        );
    }

    #[test]
    fn enrollment_recipe_falsification_rejects_subject_key_role_drift() {
        let mut fixture = EnrollmentRecipeTestFixture::ed25519();
        fixture.runner_recipe["subjectKey"]["role"] = Value::String("HostWitness".into());
        assert_enrollment_recipe_rejection(
            &fixture,
            LongLivedRecipeRejectionCode::SubjectKeyRoleMismatch,
        );
    }

    #[test]
    fn enrollment_recipe_falsification_rejects_malformed_subject_key_spki() {
        let mut fixture = EnrollmentRecipeTestFixture::ed25519();
        fixture.runner_recipe["subjectKey"]["spkiDerBase64"] =
            Value::String(BASE64.encode([1; 32]));
        fixture.runner_recipe["subjectKey"]["spkiSha256"] = Value::String(digest(&[1; 32]));
        assert_enrollment_recipe_rejection(
            &fixture,
            LongLivedRecipeRejectionCode::SubjectKeyMalformedSpki,
        );
    }

    #[test]
    fn enrollment_recipe_falsification_rejects_subject_key_spki_digest_drift() {
        let mut fixture = EnrollmentRecipeTestFixture::ed25519();
        fixture.runner_recipe["subjectKey"]["spkiSha256"] = Value::String("f".repeat(64));
        assert_enrollment_recipe_rejection(
            &fixture,
            LongLivedRecipeRejectionCode::SubjectKeySpkiDigestMismatch,
        );
    }

    #[test]
    fn enrollment_recipe_falsification_rejects_wrong_witness_role() {
        let fixture = EnrollmentRecipeTestFixture::ed25519();
        let anchor_bytes = provisioning_anchor_test_bytes(fixture.anchor_seed);
        let mut authority = fixture.authority_value();
        let wrong_witness = json!({
            "witnessRole": "HostWitness",
            "longLivedEnrollment": enrollment_recipe_test_carrier(
                &fixture.runner_recipe,
                LongLivedRecipeKind::Runner,
                "recipe",
            ),
        });
        authority["runnerWitness"] = enrollment_recipe_test_wrapper(
            "chaos.host-promotion-witness/v2",
            &canonical(&wrong_witness),
        );
        set_test_authority_anchor(&mut authority, &anchor_bytes);
        assert_eq!(
            long_lived_enrollment_recipe_verdict(
                provisioning_anchor_test_local(fixture.anchor_seed),
                &canonical(&authority),
            ),
            LongLivedRecipeVerdict::Rejected(LongLivedRecipeRejectionCode::WitnessRoleMismatch),
        );
    }

    #[test]
    fn enrollment_recipe_falsification_rejects_short_subject_challenge() {
        let mut fixture = EnrollmentRecipeTestFixture::ed25519();
        fixture.runner_recipe["subjectPopChallengeBase64"] = Value::String(BASE64.encode([1; 31]));
        assert_enrollment_recipe_rejection(
            &fixture,
            LongLivedRecipeRejectionCode::SubjectPopChallengeLength,
        );
    }

    #[test]
    fn enrollment_recipe_falsification_rejects_all_zero_subject_challenge() {
        let mut fixture = EnrollmentRecipeTestFixture::ed25519();
        fixture.runner_recipe["subjectPopChallengeBase64"] = Value::String(BASE64.encode([0; 32]));
        enrollment_recipe_test_sign_subject(
            &mut fixture.runner_recipe,
            LongLivedRecipeKind::Runner,
            &fixture.runner_key,
            &fixture.provisioner,
            0,
            true,
        );
        assert_enrollment_recipe_rejection(
            &fixture,
            LongLivedRecipeRejectionCode::SubjectPopChallengeAllZero,
        );
    }

    #[test]
    fn enrollment_recipe_falsification_rejects_subject_challenge_digest_drift() {
        let mut fixture = EnrollmentRecipeTestFixture::ed25519();
        fixture.runner_recipe["subjectPopChallengeSha256"] = Value::String("f".repeat(64));
        assert_enrollment_recipe_rejection(
            &fixture,
            LongLivedRecipeRejectionCode::SubjectPopChallengeDigestMismatch,
        );
    }

    #[test]
    fn enrollment_recipe_falsification_rejects_reused_subject_challenge() {
        let mut fixture = EnrollmentRecipeTestFixture::ed25519();
        fixture.host_witness_recipe["subjectPopChallengeBase64"] =
            fixture.runner_recipe["subjectPopChallengeBase64"].clone();
        enrollment_recipe_test_sign_subject(
            &mut fixture.host_witness_recipe,
            LongLivedRecipeKind::HostWitness,
            &fixture.host_witness_key,
            &fixture.provisioner,
            0,
            true,
        );
        assert_enrollment_recipe_rejection(
            &fixture,
            LongLivedRecipeRejectionCode::SubjectPopChallengeReused,
        );
    }

    #[test]
    fn enrollment_recipe_falsification_rejects_missing_subject_signature() {
        let mut fixture = EnrollmentRecipeTestFixture::ed25519();
        fixture
            .runner_recipe
            .as_object_mut()
            .expect("Runner recipe")
            .remove("subjectPopSignature");
        assert_enrollment_recipe_rejection(
            &fixture,
            LongLivedRecipeRejectionCode::SubjectSignatureMissing,
        );
    }

    #[test]
    fn enrollment_recipe_falsification_rejects_wrong_subject_signature_role() {
        let mut fixture = EnrollmentRecipeTestFixture::ed25519();
        fixture.runner_recipe["subjectPopSignature"]["role"] = Value::String("HostWitness".into());
        assert_enrollment_recipe_rejection(
            &fixture,
            LongLivedRecipeRejectionCode::SubjectSignatureRoleMismatch,
        );
    }

    #[test]
    fn enrollment_recipe_falsification_rejects_wrong_subject_signature_key() {
        let mut fixture = EnrollmentRecipeTestFixture::ed25519();
        fixture.runner_recipe["subjectPopSignature"]["keyId"] = Value::String("other-key".into());
        assert_enrollment_recipe_rejection(
            &fixture,
            LongLivedRecipeRejectionCode::SubjectSignatureKeyMismatch,
        );
    }

    #[test]
    fn enrollment_recipe_falsification_rejects_wrong_subject_signature_spki() {
        let mut fixture = EnrollmentRecipeTestFixture::ed25519();
        fixture.runner_recipe["subjectPopSignature"]["spkiSha256"] = Value::String("f".repeat(64));
        assert_enrollment_recipe_rejection(
            &fixture,
            LongLivedRecipeRejectionCode::SubjectSignatureSpkiMismatch,
        );
    }

    #[test]
    fn enrollment_recipe_falsification_rejects_wrong_subject_signature_algorithm() {
        let mut fixture = EnrollmentRecipeTestFixture::ed25519();
        fixture.runner_recipe["subjectPopSignature"]["algorithm"] =
            Value::String("EcdsaP256Sha256LowS".into());
        assert_enrollment_recipe_rejection(
            &fixture,
            LongLivedRecipeRejectionCode::SubjectSignatureAlgorithmMismatch,
        );
    }

    #[test]
    fn enrollment_recipe_falsification_rejects_subject_pop_digest_drift() {
        let mut fixture = EnrollmentRecipeTestFixture::ed25519();
        fixture.runner_recipe["subjectPopSha256"] = Value::String("f".repeat(64));
        assert_enrollment_recipe_rejection(
            &fixture,
            LongLivedRecipeRejectionCode::SubjectPopDigestMismatch,
        );
    }

    #[test]
    fn enrollment_recipe_falsification_rejects_wrong_subject_preimage() {
        let mut fixture = EnrollmentRecipeTestFixture::ed25519();
        fixture.runner_recipe["subjectPopSignature"] = fixture.runner_key.signature_value(
            "Runner",
            &recipe_signature_preimage(
                LONG_LIVED_RUNNER_SUBJECT_POP_DOMAIN,
                &json!({"wrong": "preimage"}),
            )
            .expect("wrong POP preimage"),
            0,
        );
        assert_enrollment_recipe_rejection(
            &fixture,
            LongLivedRecipeRejectionCode::SubjectPopSignatureInvalid,
        );
    }

    #[test]
    fn enrollment_recipe_falsification_rejects_wrong_subject_domain() {
        let mut fixture = EnrollmentRecipeTestFixture::ed25519();
        fixture.runner_recipe["subjectPopSignature"] = fixture.runner_key.signature_value(
            "Runner",
            &recipe_signature_preimage(
                "cortexkit-chaos-bootstrap-runner-enrollment-pop/v2",
                &subject_pop_signature_preimage(&fixture.runner_recipe),
            )
            .expect("wrong POP domain"),
            0,
        );
        assert_enrollment_recipe_rejection(
            &fixture,
            LongLivedRecipeRejectionCode::SubjectPopSignatureInvalid,
        );
    }

    #[test]
    fn enrollment_recipe_falsification_rejects_cryptographic_wrong_subject_key() {
        let mut fixture = EnrollmentRecipeTestFixture::ed25519();
        let preimage = recipe_signature_preimage(
            LONG_LIVED_RUNNER_SUBJECT_POP_DOMAIN,
            &subject_pop_signature_preimage(&fixture.runner_recipe),
        )
        .expect("subject POP preimage");
        fixture.runner_recipe["subjectPopSignature"]["signatureBase64"] =
            Value::String(BASE64.encode(test_signing_key(98).sign(&preimage).to_bytes()));
        assert_enrollment_recipe_rejection(
            &fixture,
            LongLivedRecipeRejectionCode::SubjectPopSignatureInvalid,
        );
    }

    #[test]
    fn enrollment_recipe_falsification_rejects_valid_p256_signature_substitution() {
        let mut fixture = EnrollmentRecipeTestFixture::new(
            EnrollmentRecipeTestSubjectKey::p256(75),
            EnrollmentRecipeTestSubjectKey::ed25519(76),
        );
        let original = fixture.runner_recipe["subjectPopSignature"]["signatureBase64"].clone();
        let preimage = recipe_signature_preimage(
            LONG_LIVED_RUNNER_SUBJECT_POP_DOMAIN,
            &subject_pop_signature_preimage(&fixture.runner_recipe),
        )
        .expect("subject POP preimage");
        fixture.runner_recipe["subjectPopSignature"] =
            fixture.runner_key.signature_value("Runner", &preimage, 1);
        assert_ne!(
            fixture.runner_recipe["subjectPopSignature"]["signatureBase64"],
            original
        );
        assert_enrollment_recipe_rejection(
            &fixture,
            LongLivedRecipeRejectionCode::ValidSubjectSignatureSubstitution,
        );
    }

    #[test]
    fn enrollment_recipe_falsification_rejects_valid_rsa_signature_substitution() {
        let mut fixture = EnrollmentRecipeTestFixture::new(
            EnrollmentRecipeTestSubjectKey::rsa(),
            EnrollmentRecipeTestSubjectKey::ed25519(77),
        );
        let original = fixture.runner_recipe["subjectPopSignature"]["signatureBase64"].clone();
        let preimage = recipe_signature_preimage(
            LONG_LIVED_RUNNER_SUBJECT_POP_DOMAIN,
            &subject_pop_signature_preimage(&fixture.runner_recipe),
        )
        .expect("subject POP preimage");
        fixture.runner_recipe["subjectPopSignature"] =
            fixture.runner_key.signature_value("Runner", &preimage, 1);
        assert_ne!(
            fixture.runner_recipe["subjectPopSignature"]["signatureBase64"],
            original
        );
        assert_enrollment_recipe_rejection(
            &fixture,
            LongLivedRecipeRejectionCode::ValidSubjectSignatureSubstitution,
        );
    }

    #[test]
    fn enrollment_recipe_falsification_rejects_subject_bytes_changed_after_provisioner_signing() {
        let mut fixture = EnrollmentRecipeTestFixture::new(
            EnrollmentRecipeTestSubjectKey::rsa(),
            EnrollmentRecipeTestSubjectKey::ed25519(78),
        );
        let preimage = recipe_signature_preimage(
            LONG_LIVED_RUNNER_SUBJECT_POP_DOMAIN,
            &subject_pop_signature_preimage(&fixture.runner_recipe),
        )
        .expect("subject POP preimage");
        fixture.runner_recipe["subjectPopSignature"] =
            fixture.runner_key.signature_value("Runner", &preimage, 2);
        fixture.runner_recipe[LongLivedRecipeKind::Runner.recipe_digest_field()] = Value::String(
            domain_digest(
                LONG_LIVED_RUNNER_RECIPE_DIGEST_DOMAIN,
                &recipe_digest_preimage(&fixture.runner_recipe, LongLivedRecipeKind::Runner),
            )
            .expect("replacement recipe digest"),
        );
        assert_enrollment_recipe_rejection(
            &fixture,
            LongLivedRecipeRejectionCode::SubjectSignatureAfterProvisionerSigning,
        );
    }

    #[test]
    fn enrollment_recipe_falsification_rejects_legacy_digest_before_subject_signature() {
        let mut fixture = EnrollmentRecipeTestFixture::ed25519();
        let kind = LongLivedRecipeKind::Runner;
        let mut legacy = recipe_digest_preimage(&fixture.runner_recipe, kind);
        legacy
            .as_object_mut()
            .expect("recipe preimage")
            .remove("subjectPopSignature");
        fixture.runner_recipe[kind.recipe_digest_field()] = Value::String(
            domain_digest(kind.recipe_digest_domain(), &legacy).expect("legacy digest"),
        );
        let mut provisioner_preimage = fixture.runner_recipe.clone();
        provisioner_preimage
            .as_object_mut()
            .expect("Runner recipe")
            .remove("provisionerSignature");
        fixture.runner_recipe["provisionerSignature"] =
            enrollment_recipe_test_provisioner_signature(
                &provisioner_preimage,
                &fixture.provisioner,
                kind.provisioner_domain(),
            );
        assert_enrollment_recipe_rejection(
            &fixture,
            LongLivedRecipeRejectionCode::LegacyRecipeDigestOrdering,
        );
    }

    #[test]
    fn enrollment_recipe_falsification_rejects_old_recipe_digest_domain() {
        let mut fixture = EnrollmentRecipeTestFixture::ed25519();
        let kind = LongLivedRecipeKind::Runner;
        fixture.runner_recipe[kind.recipe_digest_field()] = Value::String(
            domain_digest(
                kind.provisioner_domain(),
                &recipe_digest_preimage(&fixture.runner_recipe, kind),
            )
            .expect("old-domain digest"),
        );
        let mut provisioner_preimage = fixture.runner_recipe.clone();
        provisioner_preimage
            .as_object_mut()
            .expect("Runner recipe")
            .remove("provisionerSignature");
        fixture.runner_recipe["provisionerSignature"] =
            enrollment_recipe_test_provisioner_signature(
                &provisioner_preimage,
                &fixture.provisioner,
                kind.provisioner_domain(),
            );
        assert_enrollment_recipe_rejection(
            &fixture,
            LongLivedRecipeRejectionCode::LegacyRecipeDigestOrdering,
        );
    }

    #[test]
    fn enrollment_recipe_falsification_rejects_digest_excluding_signature_bytes() {
        let mut fixture = EnrollmentRecipeTestFixture::ed25519();
        let kind = LongLivedRecipeKind::Runner;
        let mut excluded = recipe_digest_preimage(&fixture.runner_recipe, kind);
        excluded["subjectPopSignature"]
            .as_object_mut()
            .expect("subject signature")
            .remove("signatureBase64");
        fixture.runner_recipe[kind.recipe_digest_field()] = Value::String(
            domain_digest(kind.recipe_digest_domain(), &excluded).expect("signatureless digest"),
        );
        let mut provisioner_preimage = fixture.runner_recipe.clone();
        provisioner_preimage
            .as_object_mut()
            .expect("Runner recipe")
            .remove("provisionerSignature");
        fixture.runner_recipe["provisionerSignature"] =
            enrollment_recipe_test_provisioner_signature(
                &provisioner_preimage,
                &fixture.provisioner,
                kind.provisioner_domain(),
            );
        assert_enrollment_recipe_rejection(
            &fixture,
            LongLivedRecipeRejectionCode::RecipeDigestExcludesSubjectSignatureBytes,
        );
    }

    #[test]
    fn enrollment_recipe_rejection_code_emitter_audit_reports_forty_three_production_emitters() {
        const ALL_CODES: [LongLivedRecipeRejectionCode; 43] = [
            LongLivedRecipeRejectionCode::AuthorityAnchorDigestMismatch,
            LongLivedRecipeRejectionCode::CanonicalBytesWrapperMismatch,
            LongLivedRecipeRejectionCode::CarrierInvalidJson,
            LongLivedRecipeRejectionCode::RecipeMissing,
            LongLivedRecipeRejectionCode::UnsignedSignedRecipe,
            LongLivedRecipeRejectionCode::RecipeInvalidJson,
            LongLivedRecipeRejectionCode::SchemaVersionMismatch,
            LongLivedRecipeRejectionCode::TagMismatch,
            LongLivedRecipeRejectionCode::KindMismatch,
            LongLivedRecipeRejectionCode::FieldClosureMismatch,
            LongLivedRecipeRejectionCode::RecipeSchemaViolation,
            LongLivedRecipeRejectionCode::MachinePopForbidden,
            LongLivedRecipeRejectionCode::ProvisionerSignatureMissing,
            LongLivedRecipeRejectionCode::ProvisionerRoleMismatch,
            LongLivedRecipeRejectionCode::ProvisionerKeyMismatch,
            LongLivedRecipeRejectionCode::ProvisionerSpkiMismatch,
            LongLivedRecipeRejectionCode::ProvisionerAlgorithmMismatch,
            LongLivedRecipeRejectionCode::ProvisionerSignatureInvalid,
            LongLivedRecipeRejectionCode::AnchorIdMismatch,
            LongLivedRecipeRejectionCode::AnchorGenerationMismatch,
            LongLivedRecipeRejectionCode::AnchorKeyDigestMismatch,
            LongLivedRecipeRejectionCode::AnchorMachineMismatch,
            LongLivedRecipeRejectionCode::SubjectIdentityMismatch,
            LongLivedRecipeRejectionCode::SubjectKeyRoleMismatch,
            LongLivedRecipeRejectionCode::SubjectKeyMalformedSpki,
            LongLivedRecipeRejectionCode::SubjectKeySpkiDigestMismatch,
            LongLivedRecipeRejectionCode::SubjectSignatureMissing,
            LongLivedRecipeRejectionCode::SubjectSignatureRoleMismatch,
            LongLivedRecipeRejectionCode::SubjectSignatureKeyMismatch,
            LongLivedRecipeRejectionCode::SubjectSignatureSpkiMismatch,
            LongLivedRecipeRejectionCode::SubjectSignatureAlgorithmMismatch,
            LongLivedRecipeRejectionCode::SubjectPopChallengeLength,
            LongLivedRecipeRejectionCode::SubjectPopChallengeAllZero,
            LongLivedRecipeRejectionCode::SubjectPopChallengeDigestMismatch,
            LongLivedRecipeRejectionCode::SubjectPopChallengeReused,
            LongLivedRecipeRejectionCode::SubjectPopDigestMismatch,
            LongLivedRecipeRejectionCode::SubjectPopSignatureInvalid,
            LongLivedRecipeRejectionCode::ValidSubjectSignatureSubstitution,
            LongLivedRecipeRejectionCode::SubjectSignatureAfterProvisionerSigning,
            LongLivedRecipeRejectionCode::LegacyRecipeDigestOrdering,
            LongLivedRecipeRejectionCode::RecipeDigestExcludesSubjectSignatureBytes,
            LongLivedRecipeRejectionCode::RecipeDigestMismatch,
            LongLivedRecipeRejectionCode::WitnessRoleMismatch,
        ];
        let production_source = include_str!("aimock_v3_authority.rs")
            .split_once("struct RunnerCarrierRefV2 {")
            .expect("recipe verifier precedes the existing runner carrier")
            .0;
        let declaration = production_source
            .split_once("enum LongLivedRecipeRejectionCode {")
            .and_then(|(_, remainder)| remainder.split_once("}\n\n#[derive(Debug)]"))
            .expect("recipe rejection declaration has a stable boundary")
            .0;
        let declared: BTreeSet<_> = declaration
            .lines()
            .map(str::trim)
            .filter(|line| !line.is_empty())
            .map(|line| line.trim_end_matches(','))
            .collect();
        assert_eq!(
            declared.len(),
            43,
            "declared recipe rejection-code count drifted"
        );
        for code in ALL_CODES {
            let code_name = format!("{code:?}");
            assert!(
                declared.contains(code_name.as_str()),
                "emitter audit omits {code:?}"
            );
            let emitter = format!("LongLivedRecipeRejectionCode::{code:?}");
            assert!(
                production_source.contains(&emitter),
                "declared recipe rejection {code:?} has no production emitter",
            );
        }
    }

    #[derive(Clone)]
    struct HostPromotionLedgerTestFixture {
        anchor_seed: u8,
        authority: Value,
        replays: [HostPromotionLedgerReplay; 3],
        runner_key: EnrollmentRecipeTestSubjectKey,
        host_witness_key: EnrollmentRecipeTestSubjectKey,
    }

    fn host_promotion_ledger_test_recipe(
        fixture: &EnrollmentRecipeTestFixture,
        kind: LongLivedRecipeKind,
        sequence: u64,
        prior_receipt: Option<&Value>,
        prior_head: &Value,
    ) -> Value {
        let mut recipe = match kind {
            LongLivedRecipeKind::Machine => fixture.machine_recipe.clone(),
            LongLivedRecipeKind::Runner => fixture.runner_recipe.clone(),
            LongLivedRecipeKind::HostWitness => fixture.host_witness_recipe.clone(),
        };
        recipe["enrollmentEpoch"] = Value::from(sequence);
        recipe["enrollmentId"] = Value::String(
            format!("{:02x}", kind.binding_index() as u64 * 16 + sequence).repeat(32),
        );
        recipe["observedPriorLedgerReceipt"] = prior_receipt.cloned().unwrap_or(Value::Null);
        recipe["observedPriorLedgerHead"] = prior_head.clone();
        match kind {
            LongLivedRecipeKind::Machine => {
                enrollment_recipe_test_sign_machine(&mut recipe, &fixture.provisioner);
            }
            LongLivedRecipeKind::Runner => {
                let challenge = [0x30_u8.wrapping_add(sequence as u8); 32];
                recipe["subjectPopChallengeBase64"] = Value::String(BASE64.encode(challenge));
                enrollment_recipe_test_sign_subject(
                    &mut recipe,
                    kind,
                    &fixture.runner_key,
                    &fixture.provisioner,
                    0,
                    true,
                );
            }
            LongLivedRecipeKind::HostWitness => {
                let challenge = [0x70_u8.wrapping_add(sequence as u8); 32];
                recipe["subjectPopChallengeBase64"] = Value::String(BASE64.encode(challenge));
                enrollment_recipe_test_sign_subject(
                    &mut recipe,
                    kind,
                    &fixture.host_witness_key,
                    &fixture.provisioner,
                    0,
                    true,
                );
            }
        }
        recipe
    }

    fn host_promotion_ledger_test_head(
        kind: LongLivedRecipeKind,
        binding: &Value,
        receipt: &Value,
    ) -> Value {
        json!({
            "ledgerId": kind.ledger_id(),
            "fileIdentitySha256": binding["fileIdentitySha256"],
            "sequence": receipt["sequence"],
            "endOffset": receipt["endOffset"],
            "headSha256": receipt["headSha256"],
        })
    }

    fn host_promotion_ledger_test_root(
        kind: LongLivedRecipeKind,
        record: &Value,
        anchor_digest: &str,
    ) -> Value {
        json!({
            "kind": kind.kind(),
            "currentRecordSha256": record["recordSha256"],
            "receipt": record["receipt"],
            "head": record["resultingHead"],
            "provisioningAnchorSha256": anchor_digest,
        })
    }

    fn host_promotion_ledger_test_record(
        fixture: &EnrollmentRecipeTestFixture,
        anchor: &Value,
        kind: LongLivedRecipeKind,
        sequence: u64,
        prior_receipt: Option<&Value>,
        prior_head: &Value,
    ) -> Value {
        let binding = &anchor["ledgerBindings"][kind.binding_index()];
        let recipe =
            host_promotion_ledger_test_recipe(fixture, kind, sequence, prior_receipt, prior_head);
        let recipe_bytes = canonical(&recipe);
        let start_offset = prior_head["endOffset"].as_u64().expect("prior end offset");
        let framed_length = u64::try_from(recipe_bytes.len() + 1).expect("recipe framed length");
        let end_offset = start_offset + framed_length;
        let mut framed_bytes = recipe_bytes.clone();
        framed_bytes.push(b'\n');
        let mut receipt = json!({
            "schemaVersion": "chaos.host-promotion-ledger-receipt/v2",
            "ledgerId": kind.ledger_id(),
            "fileIdentity": binding["fileIdentity"],
            "fileObservationBefore": {
                "stableIdentity": binding["fileIdentity"],
                "size": start_offset.to_string(),
            },
            "fileObservationAfter": {
                "stableIdentity": binding["fileIdentity"],
                "size": end_offset.to_string(),
            },
            "sequence": sequence,
            "startOffset": start_offset,
            "endOffset": end_offset,
            "framedLength": framed_length,
            "previousHeadSha256": prior_head["headSha256"],
            "payloadSha256": digest(&recipe_bytes),
            "frameSha256": digest(&framed_bytes),
            "headSha256": ZERO_SHA256,
        });
        let mut receipt_preimage = receipt.as_object().expect("receipt").clone();
        receipt_preimage.remove("headSha256");
        receipt["headSha256"] = Value::String(
            domain_digest(
                HOST_PROMOTION_LEDGER_HEAD_DIGEST_DOMAIN,
                &Value::Object(receipt_preimage),
            )
            .expect("receipt head digest"),
        );
        let resulting_head = host_promotion_ledger_test_head(kind, binding, &receipt);
        let mut record = json!({
            "schemaVersion": kind.carrier_schema_version(),
            "recordKind": kind.kind(),
            "tag": "LongLivedEnrollmentRecord",
            "recipe": enrollment_recipe_test_wrapper(kind.schema_version(), &recipe_bytes),
            "receipt": receipt,
            "resultingHead": resulting_head,
            "recordSha256": ZERO_SHA256,
        });
        let mut record_preimage = record.as_object().expect("record").clone();
        record_preimage.remove("recordSha256");
        record["recordSha256"] = Value::String(
            domain_digest(
                HOST_PROMOTION_ENROLLMENT_RECORD_DIGEST_DOMAIN,
                &Value::Object(record_preimage),
            )
            .expect("record digest"),
        );
        record
    }

    fn host_promotion_ledger_test_chain(
        fixture: &EnrollmentRecipeTestFixture,
        anchor: &Value,
        kind: LongLivedRecipeKind,
        record_count: usize,
    ) -> (Vec<Value>, Value) {
        let binding = &anchor["ledgerBindings"][kind.binding_index()];
        let mut prior_head = json!({
            "ledgerId": kind.ledger_id(),
            "fileIdentitySha256": binding["fileIdentitySha256"],
            "sequence": 0,
            "endOffset": 0,
            "headSha256": ZERO_SHA256,
        });
        let mut records = Vec::with_capacity(record_count);
        for sequence in 1..=record_count {
            let record = host_promotion_ledger_test_record(
                fixture,
                anchor,
                kind,
                u64::try_from(sequence).expect("test sequence"),
                records.last().map(|record: &Value| &record["receipt"]),
                &prior_head,
            );
            prior_head = record["resultingHead"].clone();
            records.push(record);
        }
        (records, prior_head)
    }

    fn host_promotion_ledger_test_witness(
        kind: LongLivedRecipeKind,
        current_record: &Value,
        current_root: &Value,
        machine_record: &Value,
        machine_root: &Value,
    ) -> Value {
        let witness = json!({
            "witnessRole": kind.kind(),
            "longLivedEnrollment": enrollment_recipe_test_wrapper(
                kind.carrier_schema_version(),
                &canonical(current_record),
            ),
            "longLivedEnrollmentRoot": current_root,
            "machineEnrollment": enrollment_recipe_test_wrapper(
                LongLivedRecipeKind::Machine.carrier_schema_version(),
                &canonical(machine_record),
            ),
            "machineEnrollmentRoot": machine_root,
        });
        enrollment_recipe_test_wrapper("chaos.host-promotion-witness/v2", &canonical(&witness))
    }

    impl HostPromotionLedgerTestFixture {
        fn new(record_count: usize) -> Self {
            Self::new_with_subject_keys(
                record_count,
                EnrollmentRecipeTestSubjectKey::ed25519(72),
                EnrollmentRecipeTestSubjectKey::ed25519(73),
            )
        }

        fn new_with_subject_keys(
            record_count: usize,
            runner_key: EnrollmentRecipeTestSubjectKey,
            host_witness_key: EnrollmentRecipeTestSubjectKey,
        ) -> Self {
            let recipe_fixture =
                EnrollmentRecipeTestFixture::new(runner_key.clone(), host_witness_key.clone());
            let anchor_seed = recipe_fixture.anchor_seed;
            let anchor = provisioning_anchor_test_value(anchor_seed);
            let mut chain_values = Vec::with_capacity(3);
            let mut observed_heads = Vec::with_capacity(3);
            for kind in [
                LongLivedRecipeKind::Machine,
                LongLivedRecipeKind::Runner,
                LongLivedRecipeKind::HostWitness,
            ] {
                let (records, observed_head) =
                    host_promotion_ledger_test_chain(&recipe_fixture, &anchor, kind, record_count);
                chain_values.push(records);
                observed_heads.push(observed_head);
            }
            let anchor_digest = anchor["hostPromotionProvisioningAnchorSha256"]
                .as_str()
                .expect("anchor digest");
            let current_records = chain_values
                .iter()
                .map(|records| records.last().expect("current record").clone())
                .collect::<Vec<_>>();
            let roots = [
                host_promotion_ledger_test_root(
                    LongLivedRecipeKind::Machine,
                    &current_records[0],
                    anchor_digest,
                ),
                host_promotion_ledger_test_root(
                    LongLivedRecipeKind::Runner,
                    &current_records[1],
                    anchor_digest,
                ),
                host_promotion_ledger_test_root(
                    LongLivedRecipeKind::HostWitness,
                    &current_records[2],
                    anchor_digest,
                ),
            ];
            let anchor_bytes = canonical(&anchor);
            let mut authority = provisioning_anchor_test_authority(&anchor_bytes);
            authority["machineEnrollment"] = enrollment_recipe_test_wrapper(
                LongLivedRecipeKind::Machine.carrier_schema_version(),
                &canonical(&current_records[0]),
            );
            authority["machineEnrollmentRoot"] = roots[0].clone();
            authority["runnerWitness"] = host_promotion_ledger_test_witness(
                LongLivedRecipeKind::Runner,
                &current_records[1],
                &roots[1],
                &current_records[0],
                &roots[0],
            );
            authority["hostWitness"] = host_promotion_ledger_test_witness(
                LongLivedRecipeKind::HostWitness,
                &current_records[2],
                &roots[2],
                &current_records[0],
                &roots[0],
            );
            authority["validity"] = json!({
                "notBeforeBoottime": "10",
                "expiresAtBoottime": "20",
            });
            let replays = [
                HostPromotionLedgerReplay {
                    kind: LongLivedRecipeKind::Machine,
                    record_bytes: chain_values.remove(0).iter().map(canonical).collect(),
                    observed_current_head: observed_heads.remove(0),
                },
                HostPromotionLedgerReplay {
                    kind: LongLivedRecipeKind::Runner,
                    record_bytes: chain_values.remove(0).iter().map(canonical).collect(),
                    observed_current_head: observed_heads.remove(0),
                },
                HostPromotionLedgerReplay {
                    kind: LongLivedRecipeKind::HostWitness,
                    record_bytes: chain_values.remove(0).iter().map(canonical).collect(),
                    observed_current_head: observed_heads.remove(0),
                },
            ];
            Self {
                anchor_seed,
                authority,
                replays,
                runner_key,
                host_witness_key,
            }
        }

        fn replay_record(&self, chain: usize, record: usize) -> Value {
            serde_json::from_slice(&self.replays[chain].record_bytes[record])
                .expect("ledger test record")
        }

        fn set_replay_record(&mut self, chain: usize, record: usize, value: Value) {
            self.replays[chain].record_bytes[record] = canonical(&value);
        }

        fn mutate_replay_record(
            &mut self,
            chain: usize,
            record: usize,
            mutate: impl FnOnce(&mut Value),
        ) {
            let mut value = self.replay_record(chain, record);
            mutate(&mut value);
            self.set_replay_record(chain, record, value);
        }

        fn mutate_replay_recipe(
            &mut self,
            chain: usize,
            record: usize,
            mutate: impl FnOnce(&mut Value),
        ) {
            self.mutate_replay_record(chain, record, |value| {
                let wrapper = &mut value["recipe"];
                let bytes = BASE64
                    .decode(wrapper["bytesBase64"].as_str().expect("recipe base64"))
                    .expect("recipe bytes");
                let mut recipe: Value = serde_json::from_slice(&bytes).expect("recipe");
                mutate(&mut recipe);
                *wrapper = enrollment_recipe_test_wrapper(
                    LongLivedRecipeKind::Machine.schema_version(),
                    &canonical(&recipe),
                );
            });
        }

        fn witness_value(&self, field_name: &str) -> Value {
            let bytes = BASE64
                .decode(
                    self.authority[field_name]["bytesBase64"]
                        .as_str()
                        .expect("witness base64"),
                )
                .expect("witness bytes");
            serde_json::from_slice(&bytes).expect("witness")
        }

        fn set_witness_value(&mut self, field_name: &str, witness: &Value) {
            self.authority[field_name] = enrollment_recipe_test_wrapper(
                "chaos.host-promotion-witness/v2",
                &canonical(witness),
            );
        }

        fn current_root(&self, chain: usize) -> Value {
            match chain {
                0 => self.authority["machineEnrollmentRoot"].clone(),
                1 => self.witness_value("runnerWitness")["longLivedEnrollmentRoot"].clone(),
                2 => self.witness_value("hostWitness")["longLivedEnrollmentRoot"].clone(),
                _ => unreachable!("three ledger chains"),
            }
        }

        fn set_current_root(&mut self, chain: usize, root: Value) {
            match chain {
                0 => self.authority["machineEnrollmentRoot"] = root,
                1 | 2 => {
                    let field_name = if chain == 1 {
                        "runnerWitness"
                    } else {
                        "hostWitness"
                    };
                    let mut witness = self.witness_value(field_name);
                    witness["longLivedEnrollmentRoot"] = root;
                    self.set_witness_value(field_name, &witness);
                }
                _ => unreachable!("three ledger chains"),
            }
        }

        fn verdict(&self) -> HostPromotionLedgerVerdict {
            let local_anchor = provisioning_anchor_test_local(self.anchor_seed);
            let authority_bytes = canonical(&self.authority);
            let root = match verify_provisioning_anchor_convergence(local_anchor, &authority_bytes)
            {
                Ok(root) => root,
                Err(_) => {
                    return HostPromotionLedgerVerdict::Rejected(
                        HostPromotionLedgerRejectionCode::EnrollmentRecordForged,
                    );
                }
            };
            match verify_host_promotion_enrollment_ledgers(root, &self.replays) {
                Ok(_) => HostPromotionLedgerVerdict::Accepted,
                Err(error) => HostPromotionLedgerVerdict::Rejected(error.code),
            }
        }
    }

    #[derive(Clone, Copy, Debug, Eq, PartialEq)]
    enum HostPromotionLedgerVerdict {
        Accepted,
        Rejected(HostPromotionLedgerRejectionCode),
    }

    #[derive(Clone, Copy)]
    enum HostPromotionLedgerTestMutation {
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

    fn apply_host_promotion_ledger_test_mutation(
        fixture: &mut HostPromotionLedgerTestFixture,
        mutation: HostPromotionLedgerTestMutation,
    ) {
        match mutation {
            HostPromotionLedgerTestMutation::KindSelectedLedgerMismatch => {
                fixture.mutate_replay_record(0, 0, |record| {
                    record["receipt"]["ledgerId"] =
                        Value::String(LongLivedRecipeKind::Runner.ledger_id().to_owned());
                });
            }
            HostPromotionLedgerTestMutation::LedgerFileIdentityMismatch => {
                fixture.mutate_replay_record(0, 0, |record| {
                    record["receipt"]["fileIdentity"]["inode"] = Value::String("999".to_owned());
                });
            }
            HostPromotionLedgerTestMutation::CrossLedgerReplay => {
                fixture.replays[0].kind = LongLivedRecipeKind::Runner;
            }
            HostPromotionLedgerTestMutation::CrossAnchorReplay => {
                fixture.mutate_replay_recipe(0, 0, |recipe| {
                    recipe["provisioningAnchorSha256"] = Value::String("e".repeat(64));
                });
            }
            HostPromotionLedgerTestMutation::RunnerBootstrapLedgerSubstitution => {
                fixture.mutate_replay_record(0, 0, |record| {
                    record["receipt"]["schemaVersion"] =
                        Value::String("chaos.runner-ledger-receipt/v2".to_owned());
                    record["receipt"]["ledgerId"] =
                        Value::String("bootstrap-roster.v2.jsonl".to_owned());
                });
            }
            HostPromotionLedgerTestMutation::EnrollmentRecipeMissing => {
                fixture.mutate_replay_record(0, 0, |record| {
                    record["recipe"] = Value::Null;
                });
            }
            HostPromotionLedgerTestMutation::EnrollmentRecipeForged => {
                fixture.mutate_replay_recipe(0, 0, |recipe| {
                    recipe["bootId"] = Value::String("forged-boot".to_owned());
                });
            }
            HostPromotionLedgerTestMutation::EnrollmentRecipeReordered => {
                let first = fixture.replay_record(0, 0)["recipe"].clone();
                let second = fixture.replay_record(0, 1)["recipe"].clone();
                fixture.mutate_replay_record(0, 0, |record| record["recipe"] = second);
                fixture.mutate_replay_record(0, 1, |record| record["recipe"] = first);
            }
            HostPromotionLedgerTestMutation::EnrollmentRecordMissing => {
                fixture.replays[0].record_bytes.clear();
            }
            HostPromotionLedgerTestMutation::EnrollmentRecordForged => {
                fixture.mutate_replay_record(0, 0, |record| {
                    record["recordSha256"] = Value::String("f".repeat(64));
                });
            }
            HostPromotionLedgerTestMutation::EnrollmentRecordReordered => {
                fixture.replays[0].record_bytes.swap(0, 1);
            }
            HostPromotionLedgerTestMutation::EnrollmentRootMissing => {
                fixture.set_current_root(1, Value::Null);
            }
            HostPromotionLedgerTestMutation::EnrollmentRootForged => {
                let mut root = fixture.current_root(1);
                root["currentRecordSha256"] = Value::String("f".repeat(64));
                fixture.set_current_root(1, root);
            }
            HostPromotionLedgerTestMutation::EnrollmentRootReordered => {
                let runner_root = fixture.current_root(1);
                let host_root = fixture.current_root(2);
                fixture.set_current_root(1, host_root);
                fixture.set_current_root(2, runner_root);
            }
            HostPromotionLedgerTestMutation::EnrollmentReceiptMissing => {
                fixture.mutate_replay_record(0, 0, |record| {
                    record["receipt"] = Value::Null;
                });
            }
            HostPromotionLedgerTestMutation::EnrollmentReceiptForged => {
                fixture.mutate_replay_record(0, 0, |record| {
                    record["receipt"]["payloadSha256"] = Value::String("f".repeat(64));
                });
            }
            HostPromotionLedgerTestMutation::EnrollmentReceiptReordered => {
                let first = fixture.replay_record(0, 0)["receipt"].clone();
                let second = fixture.replay_record(0, 1)["receipt"].clone();
                fixture.mutate_replay_record(0, 0, |record| record["receipt"] = second);
                fixture.mutate_replay_record(0, 1, |record| record["receipt"] = first);
            }
            HostPromotionLedgerTestMutation::EnrollmentHeadMissing => {
                fixture.mutate_replay_record(0, 0, |record| {
                    record["resultingHead"] = Value::Null;
                });
            }
            HostPromotionLedgerTestMutation::EnrollmentHeadForged => {
                fixture.mutate_replay_record(0, 0, |record| {
                    record["resultingHead"]["headSha256"] = Value::String("f".repeat(64));
                });
            }
            HostPromotionLedgerTestMutation::EnrollmentHeadReordered => {
                let first = fixture.replay_record(0, 0)["resultingHead"].clone();
                let second = fixture.replay_record(0, 1)["resultingHead"].clone();
                fixture.mutate_replay_record(0, 0, |record| record["resultingHead"] = second);
                fixture.mutate_replay_record(0, 1, |record| record["resultingHead"] = first);
            }
            HostPromotionLedgerTestMutation::SuccessorGap => {
                fixture.mutate_replay_record(0, 1, |record| {
                    let start = record["receipt"]["startOffset"].as_u64().expect("start") + 1;
                    record["receipt"]["startOffset"] = Value::from(start);
                    record["receipt"]["fileObservationBefore"]["size"] =
                        Value::String(start.to_string());
                });
            }
            HostPromotionLedgerTestMutation::DuplicateSuccessor => {
                let duplicate = fixture.replays[0].record_bytes[0].clone();
                fixture.replays[0].record_bytes.insert(1, duplicate);
            }
            HostPromotionLedgerTestMutation::OmittedSuccessor => {
                fixture.replays[0].record_bytes.pop();
            }
            HostPromotionLedgerTestMutation::StaleNonCurrentRoot => {
                let first = fixture.replay_record(1, 0);
                let anchor_digest = fixture.current_root(1)["provisioningAnchorSha256"]
                    .as_str()
                    .expect("anchor digest")
                    .to_owned();
                fixture.set_current_root(
                    1,
                    host_promotion_ledger_test_root(
                        LongLivedRecipeKind::Runner,
                        &first,
                        &anchor_digest,
                    ),
                );
            }
            HostPromotionLedgerTestMutation::NullPriorReceiptAfterGenesis => {
                fixture.mutate_replay_recipe(0, 1, |recipe| {
                    recipe["observedPriorLedgerReceipt"] = Value::Null;
                });
            }
            HostPromotionLedgerTestMutation::NonNullGenesisReceipt => {
                let receipt = fixture.replay_record(0, 0)["receipt"].clone();
                fixture.mutate_replay_recipe(0, 0, |recipe| {
                    recipe["observedPriorLedgerReceipt"] = receipt;
                });
            }
            HostPromotionLedgerTestMutation::EnrollmentEpochSkipped => {
                fixture.mutate_replay_recipe(0, 1, |recipe| {
                    recipe["enrollmentEpoch"] = Value::from(3);
                });
            }
            HostPromotionLedgerTestMutation::EnrollmentEpochRegressed => {
                fixture.mutate_replay_recipe(0, 1, |recipe| {
                    recipe["enrollmentEpoch"] = Value::from(1);
                });
            }
            HostPromotionLedgerTestMutation::ReceiptSequenceSkipped => {
                fixture.mutate_replay_record(0, 1, |record| {
                    record["receipt"]["sequence"] = Value::from(3);
                });
            }
            HostPromotionLedgerTestMutation::ReceiptSequenceRegressed => {
                fixture.mutate_replay_record(0, 1, |record| {
                    record["receipt"]["sequence"] = Value::from(1);
                });
            }
            HostPromotionLedgerTestMutation::RecipeCarriesOwnReceiptOrHead => {
                let receipt = fixture.replay_record(0, 1)["receipt"].clone();
                fixture.mutate_replay_recipe(0, 1, |recipe| {
                    recipe["observedPriorLedgerReceipt"] = receipt;
                });
            }
            HostPromotionLedgerTestMutation::RecipeCarriesFutureReceiptOrHead => {
                fixture.mutate_replay_recipe(0, 1, |recipe| {
                    recipe["observedPriorLedgerHead"]["sequence"] = Value::from(3);
                });
            }
            HostPromotionLedgerTestMutation::RunnerLedgerDomainSubstitution => {
                fixture.mutate_replay_record(0, 0, |record| {
                    let mut preimage = record["receipt"].as_object().expect("receipt").clone();
                    preimage.remove("headSha256");
                    record["receipt"]["headSha256"] = Value::String(
                        domain_digest(RUNNER_LEDGER_HEAD_DIGEST_DOMAIN, &Value::Object(preimage))
                            .expect("runner receipt domain digest"),
                    );
                });
            }
        }
    }

    fn assert_host_promotion_ledger_rejection(
        mutation: HostPromotionLedgerTestMutation,
        expected: HostPromotionLedgerRejectionCode,
    ) {
        let mut fixture = HostPromotionLedgerTestFixture::new(2);
        apply_host_promotion_ledger_test_mutation(&mut fixture, mutation);
        assert_eq!(
            fixture.verdict(),
            HostPromotionLedgerVerdict::Rejected(expected)
        );
        match mutation {
            HostPromotionLedgerTestMutation::RecipeCarriesOwnReceiptOrHead => {
                let own_head = fixture.replay_record(0, 1)["resultingHead"].clone();
                let mut head_fixture = HostPromotionLedgerTestFixture::new(2);
                head_fixture.mutate_replay_recipe(0, 1, |recipe| {
                    recipe["observedPriorLedgerHead"] = own_head;
                });
                assert_eq!(
                    head_fixture.verdict(),
                    HostPromotionLedgerVerdict::Rejected(expected)
                );
            }
            HostPromotionLedgerTestMutation::RecipeCarriesFutureReceiptOrHead => {
                let mut future_receipt = fixture.replay_record(0, 1)["receipt"].clone();
                future_receipt["sequence"] = Value::from(3);
                let mut receipt_fixture = HostPromotionLedgerTestFixture::new(2);
                receipt_fixture.mutate_replay_recipe(0, 1, |recipe| {
                    recipe["observedPriorLedgerReceipt"] = future_receipt;
                });
                assert_eq!(
                    receipt_fixture.verdict(),
                    HostPromotionLedgerVerdict::Rejected(expected)
                );
            }
            _ => {}
        }
    }

    #[test]
    fn host_promotion_ledger_positive_genesis_accepts_all_three_kind_selected_chains() {
        assert_eq!(
            HostPromotionLedgerTestFixture::new(1).verdict(),
            HostPromotionLedgerVerdict::Accepted
        );
    }

    #[test]
    fn host_promotion_ledger_positive_multi_record_current_chains_accept() {
        assert_eq!(
            HostPromotionLedgerTestFixture::new(2).verdict(),
            HostPromotionLedgerVerdict::Accepted
        );
    }

    macro_rules! host_promotion_ledger_rejection_test {
        ($name:ident, $mutation:ident, $code:ident) => {
            #[test]
            fn $name() {
                assert_host_promotion_ledger_rejection(
                    HostPromotionLedgerTestMutation::$mutation,
                    HostPromotionLedgerRejectionCode::$code,
                );
            }
        };
    }

    host_promotion_ledger_rejection_test!(
        host_promotion_ledger_falsification_rejects_wrong_kind_selected_ledger,
        KindSelectedLedgerMismatch,
        KindSelectedLedgerMismatch
    );
    host_promotion_ledger_rejection_test!(
        host_promotion_ledger_falsification_rejects_wrong_file_identity,
        LedgerFileIdentityMismatch,
        LedgerFileIdentityMismatch
    );
    host_promotion_ledger_rejection_test!(
        host_promotion_ledger_falsification_rejects_cross_ledger_replay,
        CrossLedgerReplay,
        CrossLedgerReplay
    );
    host_promotion_ledger_rejection_test!(
        host_promotion_ledger_falsification_rejects_cross_anchor_replay,
        CrossAnchorReplay,
        CrossAnchorReplay
    );
    host_promotion_ledger_rejection_test!(
        host_promotion_ledger_falsification_rejects_runner_bootstrap_ledger_substitution,
        RunnerBootstrapLedgerSubstitution,
        RunnerBootstrapLedgerSubstitution
    );
    host_promotion_ledger_rejection_test!(
        host_promotion_ledger_falsification_rejects_missing_enrollment_recipe,
        EnrollmentRecipeMissing,
        EnrollmentRecipeMissing
    );
    host_promotion_ledger_rejection_test!(
        host_promotion_ledger_falsification_rejects_forged_enrollment_recipe,
        EnrollmentRecipeForged,
        EnrollmentRecipeForged
    );
    host_promotion_ledger_rejection_test!(
        host_promotion_ledger_falsification_rejects_reordered_enrollment_recipe,
        EnrollmentRecipeReordered,
        EnrollmentRecipeReordered
    );
    host_promotion_ledger_rejection_test!(
        host_promotion_ledger_falsification_rejects_missing_enrollment_record,
        EnrollmentRecordMissing,
        EnrollmentRecordMissing
    );
    host_promotion_ledger_rejection_test!(
        host_promotion_ledger_falsification_rejects_forged_enrollment_record,
        EnrollmentRecordForged,
        EnrollmentRecordForged
    );
    host_promotion_ledger_rejection_test!(
        host_promotion_ledger_falsification_rejects_reordered_enrollment_record,
        EnrollmentRecordReordered,
        EnrollmentRecordReordered
    );
    host_promotion_ledger_rejection_test!(
        host_promotion_ledger_falsification_rejects_missing_enrollment_root,
        EnrollmentRootMissing,
        EnrollmentRootMissing
    );
    host_promotion_ledger_rejection_test!(
        host_promotion_ledger_falsification_rejects_forged_enrollment_root,
        EnrollmentRootForged,
        EnrollmentRootForged
    );
    host_promotion_ledger_rejection_test!(
        host_promotion_ledger_falsification_rejects_reordered_enrollment_root,
        EnrollmentRootReordered,
        EnrollmentRootReordered
    );
    host_promotion_ledger_rejection_test!(
        host_promotion_ledger_falsification_rejects_missing_enrollment_receipt,
        EnrollmentReceiptMissing,
        EnrollmentReceiptMissing
    );
    host_promotion_ledger_rejection_test!(
        host_promotion_ledger_falsification_rejects_forged_enrollment_receipt,
        EnrollmentReceiptForged,
        EnrollmentReceiptForged
    );
    host_promotion_ledger_rejection_test!(
        host_promotion_ledger_falsification_rejects_reordered_enrollment_receipt,
        EnrollmentReceiptReordered,
        EnrollmentReceiptReordered
    );
    host_promotion_ledger_rejection_test!(
        host_promotion_ledger_falsification_rejects_missing_enrollment_head,
        EnrollmentHeadMissing,
        EnrollmentHeadMissing
    );
    host_promotion_ledger_rejection_test!(
        host_promotion_ledger_falsification_rejects_forged_enrollment_head,
        EnrollmentHeadForged,
        EnrollmentHeadForged
    );
    host_promotion_ledger_rejection_test!(
        host_promotion_ledger_falsification_rejects_reordered_enrollment_head,
        EnrollmentHeadReordered,
        EnrollmentHeadReordered
    );
    host_promotion_ledger_rejection_test!(
        host_promotion_ledger_falsification_rejects_successor_gap,
        SuccessorGap,
        SuccessorGap
    );
    host_promotion_ledger_rejection_test!(
        host_promotion_ledger_falsification_rejects_duplicate_successor,
        DuplicateSuccessor,
        DuplicateSuccessor
    );
    host_promotion_ledger_rejection_test!(
        host_promotion_ledger_falsification_rejects_omitted_successor,
        OmittedSuccessor,
        OmittedSuccessor
    );
    host_promotion_ledger_rejection_test!(
        host_promotion_ledger_falsification_rejects_stale_non_current_root,
        StaleNonCurrentRoot,
        StaleNonCurrentRoot
    );
    host_promotion_ledger_rejection_test!(
        host_promotion_ledger_falsification_rejects_null_prior_receipt_after_genesis,
        NullPriorReceiptAfterGenesis,
        NullPriorReceiptAfterGenesis
    );
    host_promotion_ledger_rejection_test!(
        host_promotion_ledger_falsification_rejects_non_null_genesis_receipt,
        NonNullGenesisReceipt,
        NonNullGenesisReceipt
    );
    host_promotion_ledger_rejection_test!(
        host_promotion_ledger_falsification_rejects_skipped_enrollment_epoch,
        EnrollmentEpochSkipped,
        EnrollmentEpochSkipped
    );
    host_promotion_ledger_rejection_test!(
        host_promotion_ledger_falsification_rejects_regressed_enrollment_epoch,
        EnrollmentEpochRegressed,
        EnrollmentEpochRegressed
    );
    host_promotion_ledger_rejection_test!(
        host_promotion_ledger_falsification_rejects_skipped_receipt_sequence,
        ReceiptSequenceSkipped,
        ReceiptSequenceSkipped
    );
    host_promotion_ledger_rejection_test!(
        host_promotion_ledger_falsification_rejects_regressed_receipt_sequence,
        ReceiptSequenceRegressed,
        ReceiptSequenceRegressed
    );
    host_promotion_ledger_rejection_test!(
        host_promotion_ledger_falsification_rejects_recipe_carrying_own_receipt_or_head,
        RecipeCarriesOwnReceiptOrHead,
        RecipeCarriesOwnReceiptOrHead
    );
    host_promotion_ledger_rejection_test!(
        host_promotion_ledger_falsification_rejects_recipe_carrying_future_receipt_or_head,
        RecipeCarriesFutureReceiptOrHead,
        RecipeCarriesFutureReceiptOrHead
    );
    host_promotion_ledger_rejection_test!(
        host_promotion_ledger_falsification_rejects_runner_ledger_domain_substitution,
        RunnerLedgerDomainSubstitution,
        RunnerLedgerDomainSubstitution
    );

    #[test]
    fn host_promotion_ledger_rejection_code_emitter_audit_reports_thirty_three_emitters() {
        const ALL_CODES: [HostPromotionLedgerRejectionCode; 33] = [
            HostPromotionLedgerRejectionCode::KindSelectedLedgerMismatch,
            HostPromotionLedgerRejectionCode::LedgerFileIdentityMismatch,
            HostPromotionLedgerRejectionCode::CrossLedgerReplay,
            HostPromotionLedgerRejectionCode::CrossAnchorReplay,
            HostPromotionLedgerRejectionCode::RunnerBootstrapLedgerSubstitution,
            HostPromotionLedgerRejectionCode::EnrollmentRecipeMissing,
            HostPromotionLedgerRejectionCode::EnrollmentRecipeForged,
            HostPromotionLedgerRejectionCode::EnrollmentRecipeReordered,
            HostPromotionLedgerRejectionCode::EnrollmentRecordMissing,
            HostPromotionLedgerRejectionCode::EnrollmentRecordForged,
            HostPromotionLedgerRejectionCode::EnrollmentRecordReordered,
            HostPromotionLedgerRejectionCode::EnrollmentRootMissing,
            HostPromotionLedgerRejectionCode::EnrollmentRootForged,
            HostPromotionLedgerRejectionCode::EnrollmentRootReordered,
            HostPromotionLedgerRejectionCode::EnrollmentReceiptMissing,
            HostPromotionLedgerRejectionCode::EnrollmentReceiptForged,
            HostPromotionLedgerRejectionCode::EnrollmentReceiptReordered,
            HostPromotionLedgerRejectionCode::EnrollmentHeadMissing,
            HostPromotionLedgerRejectionCode::EnrollmentHeadForged,
            HostPromotionLedgerRejectionCode::EnrollmentHeadReordered,
            HostPromotionLedgerRejectionCode::SuccessorGap,
            HostPromotionLedgerRejectionCode::DuplicateSuccessor,
            HostPromotionLedgerRejectionCode::OmittedSuccessor,
            HostPromotionLedgerRejectionCode::StaleNonCurrentRoot,
            HostPromotionLedgerRejectionCode::NullPriorReceiptAfterGenesis,
            HostPromotionLedgerRejectionCode::NonNullGenesisReceipt,
            HostPromotionLedgerRejectionCode::EnrollmentEpochSkipped,
            HostPromotionLedgerRejectionCode::EnrollmentEpochRegressed,
            HostPromotionLedgerRejectionCode::ReceiptSequenceSkipped,
            HostPromotionLedgerRejectionCode::ReceiptSequenceRegressed,
            HostPromotionLedgerRejectionCode::RecipeCarriesOwnReceiptOrHead,
            HostPromotionLedgerRejectionCode::RecipeCarriesFutureReceiptOrHead,
            HostPromotionLedgerRejectionCode::RunnerLedgerDomainSubstitution,
        ];
        let production_source = include_str!("aimock_v3_authority.rs")
            .split_once("struct RunnerCarrierRefV2 {")
            .expect("ledger verifier precedes the existing runner carrier")
            .0;
        let declaration = production_source
            .split_once("enum HostPromotionLedgerRejectionCode {")
            .and_then(|(_, remainder)| remainder.split_once("}\n\n#[derive(Debug)]"))
            .expect("ledger rejection declaration has a stable boundary")
            .0;
        let declared = declaration
            .lines()
            .map(str::trim)
            .filter(|line| !line.is_empty())
            .map(|line| line.trim_end_matches(','))
            .collect::<BTreeSet<_>>();
        assert_eq!(
            declared.len(),
            33,
            "declared ledger rejection-code count drifted"
        );
        for code in ALL_CODES {
            let code_name = format!("{code:?}");
            assert!(
                declared.contains(code_name.as_str()),
                "emitter audit omits {code:?}"
            );
            let emitter = format!("HostPromotionLedgerRejectionCode::{code:?}");
            assert!(
                production_source.contains(&emitter),
                "declared ledger rejection {code:?} has no production emitter",
            );
        }
    }

    struct HostPromotionAuthorityTestClock {
        now_boottime: u64,
    }

    impl TrustedMonotonicClock for HostPromotionAuthorityTestClock {
        fn boot_id(&self) -> Result<String, WireError> {
            Ok("boot-71".to_owned())
        }

        fn now_boottime(&self) -> Result<u64, WireError> {
            Ok(self.now_boottime)
        }
    }

    #[derive(Clone)]
    struct HostPromotionAuthorityTestFixture {
        ledger: HostPromotionLedgerTestFixture,
        now_boottime: u64,
    }

    impl HostPromotionAuthorityTestFixture {
        fn new() -> Self {
            Self::new_with_subject_keys(
                EnrollmentRecipeTestSubjectKey::ed25519(72),
                EnrollmentRecipeTestSubjectKey::ed25519(73),
            )
        }

        fn new_with_subject_keys(
            runner_key: EnrollmentRecipeTestSubjectKey,
            host_witness_key: EnrollmentRecipeTestSubjectKey,
        ) -> Self {
            let mut fixture = Self {
                ledger: HostPromotionLedgerTestFixture::new_with_subject_keys(
                    1,
                    runner_key,
                    host_witness_key,
                ),
                now_boottime: 15,
            };
            fixture.resign();
            fixture
        }

        fn resign(&mut self) {
            let digest_preimage = host_promotion_authority_digest_preimage(&self.ledger.authority)
                .expect("test authority digest preimage");
            self.ledger.authority["hostPromotionAuthoritySha256"] = Value::String(
                domain_digest(HOST_PROMOTION_AUTHORITY_DIGEST_DOMAIN, &digest_preimage)
                    .expect("test authority digest"),
            );
            self.sign_current_digest();
        }

        fn sign_current_digest(&mut self) {
            let runner_preimage = host_promotion_authority_signature_preimage(
                &self.ledger.authority,
                HOST_PROMOTION_AUTHORITY_RUNNER_SIGNATURE_DOMAIN,
                HostPromotionAuthorityRejectionCode::RunnerSignatureInvalid,
            )
            .expect("Runner authority signature preimage");
            let host_witness_preimage = host_promotion_authority_signature_preimage(
                &self.ledger.authority,
                HOST_PROMOTION_AUTHORITY_HOST_WITNESS_SIGNATURE_DOMAIN,
                HostPromotionAuthorityRejectionCode::HostWitnessSignatureInvalid,
            )
            .expect("HostWitness authority signature preimage");
            let runner_signature =
                self.ledger
                    .runner_key
                    .signature_value("Runner", &runner_preimage, 0);
            let host_witness_signature = self.ledger.host_witness_key.signature_value(
                "HostWitness",
                &host_witness_preimage,
                0,
            );
            self.ledger.authority["runnerSignature"] = runner_signature;
            self.ledger.authority["hostWitnessSignature"] = host_witness_signature;
        }

        fn verify(
            &self,
        ) -> Result<
            VerifiedHostPromotionAuthoritySignatures,
            HostPromotionAuthorityVerificationRejection,
        > {
            verify_host_promotion_authority(
                provisioning_anchor_test_local(self.ledger.anchor_seed),
                &canonical(&self.ledger.authority),
                &self.ledger.replays,
                &HostPromotionAuthorityTestClock {
                    now_boottime: self.now_boottime,
                },
            )
        }

        fn verdict(&self) -> HostPromotionAuthorityTestVerdict {
            match self.verify() {
                Ok(_) => HostPromotionAuthorityTestVerdict::Accepted,
                Err(HostPromotionAuthorityVerificationRejection::Authority(error)) => {
                    HostPromotionAuthorityTestVerdict::AuthorityRejected(error.code)
                }
                Err(HostPromotionAuthorityVerificationRejection::ProvisioningAnchor(error)) => {
                    HostPromotionAuthorityTestVerdict::ProvisioningRejected(error.code)
                }
                Err(HostPromotionAuthorityVerificationRejection::EnrollmentLedger(error)) => {
                    HostPromotionAuthorityTestVerdict::LedgerRejected(error.code)
                }
                Err(HostPromotionAuthorityVerificationRejection::TrustedClock(_)) => {
                    HostPromotionAuthorityTestVerdict::ClockRejected
                }
            }
        }
    }

    #[derive(Clone, Copy, Debug, Eq, PartialEq)]
    enum HostPromotionAuthorityTestVerdict {
        Accepted,
        AuthorityRejected(HostPromotionAuthorityRejectionCode),
        ProvisioningRejected(ProvisioningAnchorRejectionCode),
        LedgerRejected(HostPromotionLedgerRejectionCode),
        ClockRejected,
    }

    fn assert_host_promotion_authority_rejection(
        fixture: &HostPromotionAuthorityTestFixture,
        expected: HostPromotionAuthorityRejectionCode,
    ) {
        assert_eq!(
            fixture.verdict(),
            HostPromotionAuthorityTestVerdict::AuthorityRejected(expected)
        );
    }

    fn parsed_test_subject_key(
        key: &EnrollmentRecipeTestSubjectKey,
        kind: LongLivedRecipeKind,
    ) -> VerifiedEnrollmentSubjectKey {
        parse_subject_key(&json!({ "subjectKey": key.key_value(kind.kind()) }), kind)
            .expect("test subject key parses")
    }

    #[test]
    fn host_promotion_authority_falsification_matrix_positive_control_accepts_real_derived_ed25519_signatures()
     {
        let fixture = HostPromotionAuthorityTestFixture::new();
        let verified = fixture.verify().expect("authority must verify");
        assert_eq!(
            verified.authority_digest,
            fixture.ledger.authority["hostPromotionAuthoritySha256"]
        );
        assert_eq!(
            verified.ledger_chains.enrollment.runner_key.spki_sha256,
            fixture.ledger.authority["runnerSignature"]["spkiSha256"]
        );
        assert_eq!(
            verified
                .ledger_chains
                .enrollment
                .host_witness_key
                .spki_sha256,
            fixture.ledger.authority["hostWitnessSignature"]["spkiSha256"]
        );
    }

    #[test]
    fn host_promotion_authority_positive_vectors_accept_derived_p256_and_rsa_signatures() {
        assert_eq!(
            HostPromotionAuthorityTestFixture::new_with_subject_keys(
                EnrollmentRecipeTestSubjectKey::p256(74),
                EnrollmentRecipeTestSubjectKey::rsa(),
            )
            .verdict(),
            HostPromotionAuthorityTestVerdict::Accepted
        );
    }

    #[test]
    fn host_promotion_authority_falsification_rejects_missing_runner_signature() {
        let mut fixture = HostPromotionAuthorityTestFixture::new();
        fixture
            .ledger
            .authority
            .as_object_mut()
            .expect("authority")
            .remove("runnerSignature");
        assert_host_promotion_authority_rejection(
            &fixture,
            HostPromotionAuthorityRejectionCode::RunnerSignatureMissing,
        );
    }

    #[test]
    fn host_promotion_authority_falsification_rejects_missing_host_witness_signature() {
        let mut fixture = HostPromotionAuthorityTestFixture::new();
        fixture
            .ledger
            .authority
            .as_object_mut()
            .expect("authority")
            .remove("hostWitnessSignature");
        assert_host_promotion_authority_rejection(
            &fixture,
            HostPromotionAuthorityRejectionCode::HostWitnessSignatureMissing,
        );
    }

    #[test]
    fn host_promotion_authority_falsification_rejects_perfect_runner_signature_from_unenrolled_key()
    {
        let mut fixture = HostPromotionAuthorityTestFixture::new();
        let unenrolled = EnrollmentRecipeTestSubjectKey::ed25519(91);
        let preimage = host_promotion_authority_signature_preimage(
            &fixture.ledger.authority,
            HOST_PROMOTION_AUTHORITY_RUNNER_SIGNATURE_DOMAIN,
            HostPromotionAuthorityRejectionCode::RunnerSignatureInvalid,
        )
        .expect("Runner authority preimage");
        fixture.ledger.authority["runnerSignature"] =
            unenrolled.signature_value("Runner", &preimage, 0);
        verify_subject_signature_crypto(
            &fixture.ledger.authority["runnerSignature"],
            &parsed_test_subject_key(&unenrolled, LongLivedRecipeKind::Runner),
            &preimage,
        )
        .expect("the unenrolled Runner signature is cryptographically perfect");
        assert_host_promotion_authority_rejection(
            &fixture,
            HostPromotionAuthorityRejectionCode::RunnerKeyNotEnrolled,
        );
    }

    #[test]
    fn host_promotion_authority_falsification_rejects_perfect_host_witness_signature_from_unenrolled_key()
     {
        let mut fixture = HostPromotionAuthorityTestFixture::new();
        let unenrolled = EnrollmentRecipeTestSubjectKey::ed25519(92);
        let preimage = host_promotion_authority_signature_preimage(
            &fixture.ledger.authority,
            HOST_PROMOTION_AUTHORITY_HOST_WITNESS_SIGNATURE_DOMAIN,
            HostPromotionAuthorityRejectionCode::HostWitnessSignatureInvalid,
        )
        .expect("HostWitness authority preimage");
        fixture.ledger.authority["hostWitnessSignature"] =
            unenrolled.signature_value("HostWitness", &preimage, 0);
        verify_subject_signature_crypto(
            &fixture.ledger.authority["hostWitnessSignature"],
            &parsed_test_subject_key(&unenrolled, LongLivedRecipeKind::HostWitness),
            &preimage,
        )
        .expect("the unenrolled HostWitness signature is cryptographically perfect");
        assert_host_promotion_authority_rejection(
            &fixture,
            HostPromotionAuthorityRejectionCode::HostWitnessKeyNotEnrolled,
        );
    }

    #[test]
    fn host_promotion_authority_falsification_rejects_caller_keyring_even_with_a_perfect_signature()
    {
        let mut fixture = HostPromotionAuthorityTestFixture::new();
        let carried_key = EnrollmentRecipeTestSubjectKey::ed25519(93);
        let preimage = host_promotion_authority_signature_preimage(
            &fixture.ledger.authority,
            HOST_PROMOTION_AUTHORITY_RUNNER_SIGNATURE_DOMAIN,
            HostPromotionAuthorityRejectionCode::RunnerSignatureInvalid,
        )
        .expect("Runner authority preimage");
        fixture.ledger.authority["runnerSignature"] =
            carried_key.signature_value("Runner", &preimage, 0);
        fixture.ledger.authority["callerKeyring"] = json!({
            "Runner": carried_key.key_value("Runner"),
        });
        assert_eq!(
            fixture.verdict(),
            HostPromotionAuthorityTestVerdict::ProvisioningRejected(
                ProvisioningAnchorRejectionCode::CallerKeyringForbidden
            )
        );
    }

    #[test]
    fn host_promotion_authority_falsification_rejects_authority_carried_signing_key_field() {
        let mut fixture = HostPromotionAuthorityTestFixture::new();
        let carried_key = EnrollmentRecipeTestSubjectKey::ed25519(94);
        let preimage = host_promotion_authority_signature_preimage(
            &fixture.ledger.authority,
            HOST_PROMOTION_AUTHORITY_RUNNER_SIGNATURE_DOMAIN,
            HostPromotionAuthorityRejectionCode::RunnerSignatureInvalid,
        )
        .expect("Runner authority preimage");
        fixture.ledger.authority["runnerSignature"] =
            carried_key.signature_value("Runner", &preimage, 0);
        fixture.ledger.authority["authoritySigningKey"] = carried_key.key_value("Runner");
        assert_eq!(
            fixture.verdict(),
            HostPromotionAuthorityTestVerdict::ProvisioningRejected(
                ProvisioningAnchorRejectionCode::AuthoritySchemaViolation
            )
        );
    }

    #[test]
    fn host_promotion_authority_falsification_rejects_runner_host_witness_role_substitution() {
        let mut fixture = HostPromotionAuthorityTestFixture::new();
        let runner = fixture.ledger.authority["runnerSignature"].clone();
        fixture.ledger.authority["runnerSignature"] =
            fixture.ledger.authority["hostWitnessSignature"].clone();
        fixture.ledger.authority["hostWitnessSignature"] = runner;
        assert_host_promotion_authority_rejection(
            &fixture,
            HostPromotionAuthorityRejectionCode::SignatureRoleSubstitution,
        );
    }

    #[test]
    fn host_promotion_authority_falsification_rejects_admission_authority_role_substitution() {
        let mut fixture = HostPromotionAuthorityTestFixture::new();
        fixture.ledger.authority["admissionAuthority"]["role"] = Value::String("Runner".to_owned());
        fixture.resign();
        assert_host_promotion_authority_rejection(
            &fixture,
            HostPromotionAuthorityRejectionCode::AdmissionAuthorityRoleMismatch,
        );
    }

    #[test]
    fn host_promotion_authority_falsification_rejects_admission_authority_key_role_substitution() {
        let mut fixture = HostPromotionAuthorityTestFixture::new();
        fixture.ledger.authority["admissionAuthorityKey"]["role"] =
            Value::String("Runner".to_owned());
        fixture.resign();
        assert_host_promotion_authority_rejection(
            &fixture,
            HostPromotionAuthorityRejectionCode::AdmissionAuthorityKeyRoleMismatch,
        );
    }

    #[test]
    fn host_promotion_authority_falsification_rejects_admission_authority_key_proof_role_substitution()
     {
        let mut fixture = HostPromotionAuthorityTestFixture::new();
        fixture.ledger.authority["admissionAuthorityKeyProof"]["role"] =
            Value::String("Runner".to_owned());
        fixture.resign();
        assert_host_promotion_authority_rejection(
            &fixture,
            HostPromotionAuthorityRejectionCode::AdmissionAuthorityKeyProofRoleMismatch,
        );
    }

    #[test]
    fn host_promotion_authority_falsification_rejects_plain_hash_anchor_digest_alias() {
        let mut fixture = HostPromotionAuthorityTestFixture::new();
        let plain_hash = fixture.ledger.authority["provisioningAnchor"]["sha256"].clone();
        fixture.ledger.authority["provisioningAnchorSha256"] = plain_hash;
        fixture.resign();
        assert_host_promotion_authority_rejection(
            &fixture,
            HostPromotionAuthorityRejectionCode::ProvisioningAnchorDomainDigestMismatch,
        );
    }

    #[test]
    fn host_promotion_authority_falsification_reuses_anchor_byte_identity_check() {
        let mut fixture = HostPromotionAuthorityTestFixture::new();
        let alternate_anchor = provisioning_anchor_test_bytes(95);
        fixture.ledger.authority["provisioningAnchor"] = json!({
            "schemaVersion": "chaos.canonical-bytes/v2",
            "schemaId": "chaos.host-promotion-provisioning-anchor/v2",
            "encoding": "CanonicalJson",
            "bytesBase64": BASE64.encode(&alternate_anchor),
            "byteLength": alternate_anchor.len(),
            "sha256": digest(&alternate_anchor),
        });
        fixture.resign();
        assert_eq!(
            fixture.verdict(),
            HostPromotionAuthorityTestVerdict::ProvisioningRejected(
                ProvisioningAnchorRejectionCode::AuthorityAnchorBytesMismatch
            )
        );
    }

    #[test]
    fn host_promotion_authority_falsification_rejects_inverted_validity_window() {
        let mut fixture = HostPromotionAuthorityTestFixture::new();
        fixture.ledger.authority["validity"] = json!({
            "notBeforeBoottime": "20",
            "expiresAtBoottime": "20",
        });
        fixture.resign();
        assert_host_promotion_authority_rejection(
            &fixture,
            HostPromotionAuthorityRejectionCode::ValidityWindowInverted,
        );
    }

    #[test]
    fn host_promotion_authority_falsification_rejects_not_yet_valid_window() {
        let mut fixture = HostPromotionAuthorityTestFixture::new();
        fixture.ledger.authority["validity"] = json!({
            "notBeforeBoottime": "16",
            "expiresAtBoottime": "20",
        });
        fixture.resign();
        assert_host_promotion_authority_rejection(
            &fixture,
            HostPromotionAuthorityRejectionCode::ValidityNotYetValid,
        );
    }

    #[test]
    fn host_promotion_authority_falsification_rejects_expired_window_at_equality() {
        let mut fixture = HostPromotionAuthorityTestFixture::new();
        fixture.ledger.authority["validity"] = json!({
            "notBeforeBoottime": "10",
            "expiresAtBoottime": "15",
        });
        fixture.resign();
        assert_host_promotion_authority_rejection(
            &fixture,
            HostPromotionAuthorityRejectionCode::ValidityExpired,
        );
    }

    #[test]
    fn host_promotion_authority_falsification_rejects_digest_over_wrong_field_set() {
        let fixture = HostPromotionAuthorityTestFixture::new();
        let complete = host_promotion_authority_digest_preimage(&fixture.ledger.authority)
            .expect("complete authority digest preimage");
        let mut omitted = complete.clone();
        omitted
            .as_object_mut()
            .expect("authority digest object")
            .remove("campaignPromotionIntent");
        let mut added = complete.clone();
        added["undeclaredAuthorityField"] = Value::Bool(true);
        let mut substituted = complete;
        substituted["campaignPromotionIntentSha256"] = Value::String("e".repeat(64));
        for wrong_preimage in [omitted, added, substituted] {
            let mut mutated = fixture.clone();
            mutated.ledger.authority["hostPromotionAuthoritySha256"] = Value::String(
                domain_digest(HOST_PROMOTION_AUTHORITY_DIGEST_DOMAIN, &wrong_preimage)
                    .expect("wrong-field-set digest"),
            );
            mutated.sign_current_digest();
            assert_host_promotion_authority_rejection(
                &mutated,
                HostPromotionAuthorityRejectionCode::AuthorityDigestMismatch,
            );
        }
    }

    #[test]
    fn host_promotion_authority_falsification_rejects_runner_signature_over_different_digest() {
        let mut fixture = HostPromotionAuthorityTestFixture::new();
        let mut different_authority = fixture.ledger.authority.clone();
        different_authority["hostPromotionAuthoritySha256"] = Value::String("f".repeat(64));
        let different_preimage = host_promotion_authority_signature_preimage(
            &different_authority,
            HOST_PROMOTION_AUTHORITY_RUNNER_SIGNATURE_DOMAIN,
            HostPromotionAuthorityRejectionCode::RunnerSignatureInvalid,
        )
        .expect("different Runner authority preimage");
        fixture.ledger.authority["runnerSignature"] =
            fixture
                .ledger
                .runner_key
                .signature_value("Runner", &different_preimage, 0);
        assert_host_promotion_authority_rejection(
            &fixture,
            HostPromotionAuthorityRejectionCode::RunnerSignatureInvalid,
        );
    }

    #[test]
    fn host_promotion_authority_falsification_rejects_invalid_host_witness_signature() {
        let mut fixture = HostPromotionAuthorityTestFixture::new();
        fixture.ledger.authority["hostWitnessSignature"]["signatureBase64"] =
            Value::String(BASE64.encode([0_u8; 64]));
        assert_host_promotion_authority_rejection(
            &fixture,
            HostPromotionAuthorityRejectionCode::HostWitnessSignatureInvalid,
        );
    }

    #[test]
    fn host_promotion_authority_falsification_rejects_wrong_schema_or_tag() {
        for field_name in ["schemaVersion", "tag"] {
            let mut fixture = HostPromotionAuthorityTestFixture::new();
            fixture.ledger.authority[field_name] = Value::String("wrong".to_owned());
            fixture.resign();
            assert_eq!(
                fixture.verdict(),
                HostPromotionAuthorityTestVerdict::ProvisioningRejected(
                    ProvisioningAnchorRejectionCode::AuthoritySchemaViolation
                )
            );
        }
    }

    #[test]
    fn host_promotion_authority_rejection_code_emitter_audit_reports_fifteen_emitters() {
        const ALL_CODES: [HostPromotionAuthorityRejectionCode; 15] = [
            HostPromotionAuthorityRejectionCode::RunnerSignatureMissing,
            HostPromotionAuthorityRejectionCode::HostWitnessSignatureMissing,
            HostPromotionAuthorityRejectionCode::RunnerKeyNotEnrolled,
            HostPromotionAuthorityRejectionCode::HostWitnessKeyNotEnrolled,
            HostPromotionAuthorityRejectionCode::SignatureRoleSubstitution,
            HostPromotionAuthorityRejectionCode::AdmissionAuthorityRoleMismatch,
            HostPromotionAuthorityRejectionCode::AdmissionAuthorityKeyRoleMismatch,
            HostPromotionAuthorityRejectionCode::AdmissionAuthorityKeyProofRoleMismatch,
            HostPromotionAuthorityRejectionCode::ProvisioningAnchorDomainDigestMismatch,
            HostPromotionAuthorityRejectionCode::ValidityWindowInverted,
            HostPromotionAuthorityRejectionCode::ValidityNotYetValid,
            HostPromotionAuthorityRejectionCode::ValidityExpired,
            HostPromotionAuthorityRejectionCode::AuthorityDigestMismatch,
            HostPromotionAuthorityRejectionCode::RunnerSignatureInvalid,
            HostPromotionAuthorityRejectionCode::HostWitnessSignatureInvalid,
        ];
        let production_source = include_str!("aimock_v3_authority.rs")
            .split_once("struct RunnerCarrierRefV2 {")
            .expect("authority verifier precedes the existing runner carrier")
            .0;
        let declaration = production_source
            .split_once("enum HostPromotionAuthorityRejectionCode {")
            .and_then(|(_, remainder)| remainder.split_once("}\n\n#[derive(Debug)]"))
            .expect("authority rejection declaration has a stable boundary")
            .0;
        let declared = declaration
            .lines()
            .map(str::trim)
            .filter(|line| !line.is_empty())
            .map(|line| line.trim_end_matches(','))
            .collect::<BTreeSet<_>>();
        assert_eq!(
            declared.len(),
            15,
            "declared authority rejection-code count drifted"
        );
        for code in ALL_CODES {
            let code_name = format!("{code:?}");
            assert!(
                declared.contains(code_name.as_str()),
                "emitter audit omits {code:?}"
            );
            let emitter = format!("HostPromotionAuthorityRejectionCode::{code:?}");
            assert!(
                production_source.contains(&emitter),
                "declared authority rejection {code:?} has no production emitter",
            );
        }
    }

    fn valid_provisioning_anchor_metadata() -> ProvisioningAnchorMetadata {
        ProvisioningAnchorMetadata {
            device: 1,
            inode: 2,
            node_type: REGULAR_FILE_TYPE,
            uid: 71,
            gid: 72,
            permissions: 0o444,
            special_bits: 0,
            nlink: 1,
            size: 512,
            modified_seconds: 3,
            modified_nanoseconds: 4,
            changed_seconds: 5,
            changed_nanoseconds: 6,
        }
    }

    #[cfg(test)]
    #[derive(Clone, Copy, Debug, Eq, PartialEq)]
    enum ProvisioningAnchorVerdict {
        Accepted,
        Rejected(ProvisioningAnchorRejectionCode),
    }

    #[cfg(test)]
    fn provisioning_anchor_convergence_verdict(
        local_anchor: VerifiedLocalProvisioningAnchor,
        authority_bytes: &[u8],
    ) -> ProvisioningAnchorVerdict {
        match verify_provisioning_anchor_convergence(local_anchor, authority_bytes) {
            Ok(_) => ProvisioningAnchorVerdict::Accepted,
            Err(error) => ProvisioningAnchorVerdict::Rejected(error.code),
        }
    }

    #[test]
    fn provisioning_anchor_positive_vector_accepts_and_retains_exact_descriptor_bytes() {
        let anchor_bytes = provisioning_anchor_test_bytes(41);
        let (_temporary, path, owner) =
            provisioning_anchor_test_file("anchor-positive", &anchor_bytes);
        let local = read_provisioning_anchor_test_file(&path, owner).expect("valid local anchor");
        assert_eq!(local.canonical_bytes.bytes, anchor_bytes);
        assert_eq!(local.descriptor.bytes, anchor_bytes);
        assert_eq!(local.provisioner_key.role, "HostPromotionProvisioner");
        assert_eq!(local.provisioner_key.key_id, "provisioner-41");
        assert_eq!(local.provisioner_key.raw_public_key.len(), 32);
        assert_eq!(local.anchor_digest.len(), 64);
        let authority_bytes = provisioning_anchor_test_authority_bytes(&anchor_bytes);
        assert_eq!(
            provisioning_anchor_convergence_verdict(
                provisioning_anchor_test_local(41),
                &authority_bytes,
            ),
            ProvisioningAnchorVerdict::Accepted
        );
        let verified = verify_provisioning_anchor_convergence(local, &authority_bytes)
            .expect("local and transmitted anchors converge");
        assert_eq!(verified.local_anchor.descriptor.bytes, anchor_bytes);
        assert_eq!(verified.authority_bytes, authority_bytes);
    }

    #[test]
    fn provisioning_anchor_falsification_root_reader_accepts_no_promotion_input() {
        let source = include_str!("aimock_v3_authority.rs");
        let signature = source
            .split_once("fn read_local_provisioning_anchor_before_promotion")
            .and_then(|(_, suffix)| suffix.split_once('{'))
            .map(|(signature, _)| signature)
            .expect("fixed local reader has a source-visible signature");
        assert_eq!(
            signature.split_whitespace().collect::<Vec<_>>().join(" "),
            "() -> Result<VerifiedLocalProvisioningAnchor, ProvisioningAnchorRejection>"
        );
    }

    #[test]
    fn provisioning_anchor_falsification_rejects_alternate_path() {
        assert_provisioning_anchor_rejection(
            read_local_provisioning_anchor_at_fixed_path(Path::new("/tmp/alternate-anchor.json")),
            ProvisioningAnchorRejectionCode::AlternatePath,
        );
    }

    #[test]
    fn provisioning_anchor_falsification_rejects_symlink_without_following() {
        let bytes = provisioning_anchor_test_bytes(42);
        let (_temporary, path, owner) = provisioning_anchor_test_file("anchor-symlink", &bytes);
        let symlink = path.with_file_name("alternate-anchor-link.json");
        std::os::unix::fs::symlink(&path, &symlink).expect("create anchor symlink");
        assert_provisioning_anchor_rejection(
            read_provisioning_anchor_test_file(&symlink, owner),
            ProvisioningAnchorRejectionCode::OpenFailed,
        );
    }

    #[test]
    fn provisioning_anchor_falsification_rejects_descriptor_not_read_only() {
        let bytes = provisioning_anchor_test_bytes(43);
        let (_temporary, path, _owner) = provisioning_anchor_test_file("anchor-read-only", &bytes);
        std::fs::set_permissions(&path, Permissions::from_mode(0o644))
            .expect("make test anchor writable");
        let file = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(&path)
            .expect("open test anchor read-write");
        assert_provisioning_anchor_rejection(
            assert_provisioning_anchor_descriptor_flags(&file),
            ProvisioningAnchorRejectionCode::DescriptorNotReadOnly,
        );
    }

    #[test]
    fn provisioning_anchor_falsification_rejects_descriptor_without_cloexec() {
        let bytes = provisioning_anchor_test_bytes(44);
        let (_temporary, path, _owner) = provisioning_anchor_test_file("anchor-cloexec", &bytes);
        let file = open_provisioning_anchor_descriptor(&path).expect("open test anchor");
        let flags = unsafe { libc::fcntl(file.as_raw_fd(), libc::F_GETFD) };
        assert!(flags >= 0);
        assert_eq!(
            unsafe { libc::fcntl(file.as_raw_fd(), libc::F_SETFD, flags & !libc::FD_CLOEXEC) },
            0
        );
        assert_provisioning_anchor_rejection(
            assert_provisioning_anchor_descriptor_flags(&file),
            ProvisioningAnchorRejectionCode::DescriptorNotCloseOnExec,
        );
    }

    #[test]
    fn provisioning_anchor_falsification_rejects_non_root_owner() {
        let metadata = valid_provisioning_anchor_metadata();
        assert_provisioning_anchor_rejection(
            assert_provisioning_anchor_metadata(&metadata, (metadata.uid + 1, metadata.gid)),
            ProvisioningAnchorRejectionCode::OwnerMismatch,
        );
    }

    #[test]
    fn provisioning_anchor_falsification_rejects_non_regular_file() {
        let mut metadata = valid_provisioning_anchor_metadata();
        metadata.node_type = crate::aimock_v3::DIRECTORY_FILE_TYPE;
        assert_provisioning_anchor_rejection(
            assert_provisioning_anchor_metadata(&metadata, (metadata.uid, metadata.gid)),
            ProvisioningAnchorRejectionCode::RegularFileRequired,
        );
    }

    #[test]
    fn provisioning_anchor_falsification_rejects_mode_other_than_0444() {
        let mut metadata = valid_provisioning_anchor_metadata();
        metadata.permissions = 0o440;
        assert_provisioning_anchor_rejection(
            assert_provisioning_anchor_metadata(&metadata, (metadata.uid, metadata.gid)),
            ProvisioningAnchorRejectionCode::ModeMismatch,
        );
    }

    #[test]
    fn provisioning_anchor_falsification_rejects_special_mode_bits() {
        let mut metadata = valid_provisioning_anchor_metadata();
        metadata.special_bits = 0o4000;
        assert_provisioning_anchor_rejection(
            assert_provisioning_anchor_metadata(&metadata, (metadata.uid, metadata.gid)),
            ProvisioningAnchorRejectionCode::SpecialBitsPresent,
        );
    }

    #[test]
    fn provisioning_anchor_falsification_rejects_link_count_other_than_one() {
        let mut metadata = valid_provisioning_anchor_metadata();
        metadata.nlink = 2;
        assert_provisioning_anchor_rejection(
            assert_provisioning_anchor_metadata(&metadata, (metadata.uid, metadata.gid)),
            ProvisioningAnchorRejectionCode::LinkCountMismatch,
        );
    }

    #[test]
    fn provisioning_anchor_falsification_rejects_more_than_eight_kibibytes() {
        let mut metadata = valid_provisioning_anchor_metadata();
        metadata.size = (MAX_LOCAL_PROVISIONING_ANCHOR_BYTES + 1) as u64;
        assert_provisioning_anchor_rejection(
            assert_provisioning_anchor_metadata(&metadata, (metadata.uid, metadata.gid)),
            ProvisioningAnchorRejectionCode::SizeLimitExceeded,
        );
    }

    #[test]
    fn provisioning_anchor_falsification_rejects_metadata_drift_across_read() {
        let before = valid_provisioning_anchor_metadata();
        let mut after = before.clone();
        after.changed_nanoseconds += 1;
        assert_provisioning_anchor_rejection(
            assert_provisioning_anchor_metadata_stable(&before, &after),
            ProvisioningAnchorRejectionCode::MetadataChanged,
        );
    }

    #[test]
    fn provisioning_anchor_falsification_rejects_byte_drift_across_read() {
        assert_provisioning_anchor_rejection(
            assert_provisioning_anchor_bytes_stable(b"first bytes", b"other bytes"),
            ProvisioningAnchorRejectionCode::BytesChanged,
        );
    }

    #[test]
    fn provisioning_anchor_falsification_rejects_duplicate_json_keys() {
        assert_provisioning_anchor_rejection(
            strict_canonical_provisioning_json(
                br#"{"schemaVersion":"one","schemaVersion":"two"}"#,
                MAX_LOCAL_PROVISIONING_ANCHOR_BYTES,
                ProvisioningAnchorRejectionCode::SizeLimitExceeded,
            ),
            ProvisioningAnchorRejectionCode::DuplicateJsonKey,
        );
    }

    #[test]
    fn provisioning_anchor_falsification_rejects_lone_surrogate() {
        assert_provisioning_anchor_rejection(
            strict_canonical_provisioning_json(
                br#"{"keyId":"\uD800"}"#,
                MAX_LOCAL_PROVISIONING_ANCHOR_BYTES,
                ProvisioningAnchorRejectionCode::SizeLimitExceeded,
            ),
            ProvisioningAnchorRejectionCode::LoneSurrogate,
        );
    }

    #[test]
    fn provisioning_anchor_falsification_rejects_noncanonical_json_bytes() {
        let value = provisioning_anchor_test_value(45);
        let bytes = serde_json::to_vec_pretty(&value).expect("pretty test anchor");
        assert_provisioning_anchor_rejection(
            strict_canonical_provisioning_json(
                &bytes,
                MAX_LOCAL_PROVISIONING_ANCHOR_BYTES,
                ProvisioningAnchorRejectionCode::SizeLimitExceeded,
            ),
            ProvisioningAnchorRejectionCode::CanonicalJsonMismatch,
        );
    }

    #[test]
    fn provisioning_anchor_falsification_rejects_invalid_json() {
        assert_provisioning_anchor_rejection(
            strict_canonical_provisioning_json(
                b"not-json",
                MAX_LOCAL_PROVISIONING_ANCHOR_BYTES,
                ProvisioningAnchorRejectionCode::SizeLimitExceeded,
            ),
            ProvisioningAnchorRejectionCode::InvalidJson,
        );
    }

    #[test]
    fn provisioning_anchor_falsification_rejects_second_raw_public_key_encoding() {
        let mut anchor = provisioning_anchor_test_value(46);
        anchor["provisionerKey"]["rawPublicKeyBase64"] = Value::String(BASE64.encode([7_u8; 32]));
        refresh_provisioning_anchor_test_digests(&mut anchor);
        assert_provisioning_anchor_rejection(
            verify_local_provisioning_anchor_value(&anchor),
            ProvisioningAnchorRejectionCode::SchemaViolation,
        );
    }

    #[test]
    fn provisioning_anchor_falsification_rejects_wrong_provisioner_role() {
        let mut anchor = provisioning_anchor_test_value(47);
        anchor["provisionerKey"]["role"] = Value::String("Runner".to_owned());
        refresh_provisioning_anchor_test_digests(&mut anchor);
        assert_provisioning_anchor_rejection(
            verify_local_provisioning_anchor_value(&anchor),
            ProvisioningAnchorRejectionCode::ProvisionerRoleMismatch,
        );
    }

    #[test]
    fn provisioning_anchor_falsification_rejects_non_ed25519_algorithm() {
        let mut anchor = provisioning_anchor_test_value(48);
        anchor["provisionerKey"]["algorithm"] = Value::String("EcdsaP256Sha256LowS".to_owned());
        refresh_provisioning_anchor_test_digests(&mut anchor);
        assert_provisioning_anchor_rejection(
            verify_local_provisioning_anchor_value(&anchor),
            ProvisioningAnchorRejectionCode::ProvisionerAlgorithmMismatch,
        );
    }

    #[test]
    fn provisioning_anchor_falsification_rejects_empty_provisioner_key_id() {
        let mut anchor = provisioning_anchor_test_value(60);
        anchor["provisionerKey"]["keyId"] = Value::String(String::new());
        refresh_provisioning_anchor_test_digests(&mut anchor);
        assert_provisioning_anchor_rejection(
            verify_local_provisioning_anchor_value(&anchor),
            ProvisioningAnchorRejectionCode::ProvisionerKeyIdMissing,
        );
    }

    #[test]
    fn provisioning_anchor_falsification_rejects_noncanonical_ed25519_spki() {
        let mut anchor = provisioning_anchor_test_value(49);
        anchor["provisionerKey"]["spkiDerBase64"] = Value::String(BASE64.encode([9_u8; 32]));
        anchor["provisionerKey"]["spkiSha256"] = Value::String(digest(&[9_u8; 32]));
        refresh_provisioning_anchor_test_digests(&mut anchor);
        assert_provisioning_anchor_rejection(
            verify_local_provisioning_anchor_value(&anchor),
            ProvisioningAnchorRejectionCode::MalformedProvisionerSpki,
        );
    }

    #[test]
    fn provisioning_anchor_falsification_rejects_spki_digest_mismatch() {
        let mut anchor = provisioning_anchor_test_value(50);
        anchor["provisionerKey"]["spkiSha256"] = Value::String("a".repeat(64));
        refresh_provisioning_anchor_test_digests(&mut anchor);
        assert_provisioning_anchor_rejection(
            verify_local_provisioning_anchor_value(&anchor),
            ProvisioningAnchorRejectionCode::ProvisionerSpkiDigestMismatch,
        );
    }

    #[test]
    fn provisioning_anchor_falsification_rejects_provisioner_key_digest_mismatch() {
        let mut anchor = provisioning_anchor_test_value(51);
        anchor["provisionerKeyDigest"] = Value::String("b".repeat(64));
        let preimage =
            provisioning_anchor_without_field(&anchor, "hostPromotionProvisioningAnchorSha256")
                .expect("test anchor");
        anchor["hostPromotionProvisioningAnchorSha256"] = Value::String(
            domain_digest(PROVISIONING_ANCHOR_DIGEST_DOMAIN, &preimage)
                .expect("test anchor digest"),
        );
        assert_provisioning_anchor_rejection(
            verify_local_provisioning_anchor_value(&anchor),
            ProvisioningAnchorRejectionCode::ProvisionerKeyDigestMismatch,
        );
    }

    #[test]
    fn provisioning_anchor_falsification_rejects_anchor_domain_digest_mismatch() {
        let mut anchor = provisioning_anchor_test_value(52);
        anchor["hostPromotionProvisioningAnchorSha256"] = Value::String("c".repeat(64));
        assert_provisioning_anchor_rejection(
            verify_local_provisioning_anchor_value(&anchor),
            ProvisioningAnchorRejectionCode::AnchorDigestMismatch,
        );
    }

    #[test]
    fn provisioning_anchor_falsification_rejects_caller_supplied_keyring() {
        let anchor_bytes = provisioning_anchor_test_bytes(53);
        let mut authority = provisioning_anchor_test_authority(&anchor_bytes);
        authority["callerKeyring"] = json!([]);
        assert_eq!(
            provisioning_anchor_convergence_verdict(
                provisioning_anchor_test_local(53),
                &canonical(&authority),
            ),
            ProvisioningAnchorVerdict::Rejected(
                ProvisioningAnchorRejectionCode::CallerKeyringForbidden
            )
        );
    }

    #[test]
    fn provisioning_anchor_falsification_rejects_digest_only_anchor() {
        let anchor_bytes = provisioning_anchor_test_bytes(54);
        let mut authority = provisioning_anchor_test_authority(&anchor_bytes);
        authority["provisioningAnchor"] = Value::String("d".repeat(64));
        assert_eq!(
            provisioning_anchor_convergence_verdict(
                provisioning_anchor_test_local(54),
                &canonical(&authority),
            ),
            ProvisioningAnchorVerdict::Rejected(
                ProvisioningAnchorRejectionCode::DigestOnlyAnchorForbidden
            )
        );
    }

    #[test]
    fn provisioning_anchor_falsification_rejects_second_full_anchor() {
        let anchor_bytes = provisioning_anchor_test_bytes(55);
        let mut authority = provisioning_anchor_test_authority(&anchor_bytes);
        authority["secondProvisioningAnchor"] = authority["provisioningAnchor"].clone();
        assert_eq!(
            provisioning_anchor_convergence_verdict(
                provisioning_anchor_test_local(55),
                &canonical(&authority),
            ),
            ProvisioningAnchorVerdict::Rejected(
                ProvisioningAnchorRejectionCode::SecondFullAnchorForbidden
            )
        );
    }

    #[test]
    fn provisioning_anchor_falsification_rejects_unknown_authority_shape() {
        let anchor_bytes = provisioning_anchor_test_bytes(59);
        let mut authority = provisioning_anchor_test_authority(&anchor_bytes);
        authority["alternateAuthorityField"] = Value::Bool(true);
        assert_eq!(
            provisioning_anchor_convergence_verdict(
                provisioning_anchor_test_local(59),
                &canonical(&authority),
            ),
            ProvisioningAnchorVerdict::Rejected(
                ProvisioningAnchorRejectionCode::AuthoritySchemaViolation
            )
        );
    }

    #[test]
    fn provisioning_anchor_falsification_rejects_authority_anchor_wrapper_drift() {
        let anchor_bytes = provisioning_anchor_test_bytes(56);
        let mut authority = provisioning_anchor_test_authority(&anchor_bytes);
        authority["provisioningAnchor"]["byteLength"] = Value::from(anchor_bytes.len() as u64 + 1);
        assert_eq!(
            provisioning_anchor_convergence_verdict(
                provisioning_anchor_test_local(56),
                &canonical(&authority),
            ),
            ProvisioningAnchorVerdict::Rejected(
                ProvisioningAnchorRejectionCode::AuthorityAnchorWrapperMismatch
            )
        );
    }

    #[test]
    fn provisioning_anchor_falsification_rejects_alternate_spki_by_byte_identity() {
        let local = provisioning_anchor_test_local(57);
        let alternate_anchor_bytes = provisioning_anchor_test_bytes(58);
        let authority_bytes = provisioning_anchor_test_authority_bytes(&alternate_anchor_bytes);
        assert_eq!(
            provisioning_anchor_convergence_verdict(local, &authority_bytes),
            ProvisioningAnchorVerdict::Rejected(
                ProvisioningAnchorRejectionCode::AuthorityAnchorBytesMismatch
            )
        );
    }

    #[test]
    fn provisioning_anchor_rejection_code_emitter_audit_reports_thirty_production_emitters() {
        const ALL_CODES: [ProvisioningAnchorRejectionCode; 30] = [
            ProvisioningAnchorRejectionCode::AlternatePath,
            ProvisioningAnchorRejectionCode::OpenFailed,
            ProvisioningAnchorRejectionCode::DescriptorNotReadOnly,
            ProvisioningAnchorRejectionCode::DescriptorNotCloseOnExec,
            ProvisioningAnchorRejectionCode::OwnerMismatch,
            ProvisioningAnchorRejectionCode::RegularFileRequired,
            ProvisioningAnchorRejectionCode::ModeMismatch,
            ProvisioningAnchorRejectionCode::SpecialBitsPresent,
            ProvisioningAnchorRejectionCode::LinkCountMismatch,
            ProvisioningAnchorRejectionCode::SizeLimitExceeded,
            ProvisioningAnchorRejectionCode::MetadataChanged,
            ProvisioningAnchorRejectionCode::BytesChanged,
            ProvisioningAnchorRejectionCode::InvalidJson,
            ProvisioningAnchorRejectionCode::DuplicateJsonKey,
            ProvisioningAnchorRejectionCode::LoneSurrogate,
            ProvisioningAnchorRejectionCode::CanonicalJsonMismatch,
            ProvisioningAnchorRejectionCode::SchemaViolation,
            ProvisioningAnchorRejectionCode::ProvisionerRoleMismatch,
            ProvisioningAnchorRejectionCode::ProvisionerAlgorithmMismatch,
            ProvisioningAnchorRejectionCode::ProvisionerKeyIdMissing,
            ProvisioningAnchorRejectionCode::MalformedProvisionerSpki,
            ProvisioningAnchorRejectionCode::ProvisionerSpkiDigestMismatch,
            ProvisioningAnchorRejectionCode::ProvisionerKeyDigestMismatch,
            ProvisioningAnchorRejectionCode::AnchorDigestMismatch,
            ProvisioningAnchorRejectionCode::CallerKeyringForbidden,
            ProvisioningAnchorRejectionCode::DigestOnlyAnchorForbidden,
            ProvisioningAnchorRejectionCode::SecondFullAnchorForbidden,
            ProvisioningAnchorRejectionCode::AuthoritySchemaViolation,
            ProvisioningAnchorRejectionCode::AuthorityAnchorWrapperMismatch,
            ProvisioningAnchorRejectionCode::AuthorityAnchorBytesMismatch,
        ];
        let production_source = include_str!("aimock_v3_authority.rs")
            .split_once("#[cfg(test)]\n    #[derive(Clone, Copy, Debug, Eq, PartialEq)]\n    enum ProvisioningAnchorVerdict")
            .expect("test verdict boundary follows production provisioning-anchor verifier")
            .0;
        let declaration = production_source
            .split_once("enum ProvisioningAnchorRejectionCode {")
            .and_then(|(_, remainder)| remainder.split_once("}\n\n#[derive(Debug)]"))
            .expect("provisioning-anchor rejection declaration has a stable boundary")
            .0;
        let declared: BTreeSet<_> = declaration
            .lines()
            .map(str::trim)
            .filter(|line| !line.is_empty())
            .map(|line| line.trim_end_matches(','))
            .collect();
        assert_eq!(declared.len(), 30, "declared rejection-code count drifted");
        for code in ALL_CODES {
            let code_name = format!("{code:?}");
            assert!(
                declared.contains(code_name.as_str()),
                "emitter audit omits declared provisioning-anchor rejection {code:?}"
            );
            let emitter = format!("ProvisioningAnchorRejectionCode::{code:?}");
            assert!(
                production_source.contains(&emitter),
                "declared provisioning-anchor rejection {code:?} has no production emitter"
            );
        }
    }

    #[derive(Clone, Copy, Debug, Eq, PartialEq)]
    enum ActiveCampaignMarkerVerdict {
        Accepted,
        Rejected(ActiveCampaignMarkerRejectionCode),
    }

    fn active_campaign_marker_read_verdict<T>(
        result: &Result<T, ActiveCampaignMarkerRejection>,
    ) -> ActiveCampaignMarkerVerdict {
        match result {
            Ok(_) => ActiveCampaignMarkerVerdict::Accepted,
            Err(error) => ActiveCampaignMarkerVerdict::Rejected(error.code),
        }
    }

    fn assert_active_campaign_marker_rejection<T>(
        result: Result<T, ActiveCampaignMarkerRejection>,
        expected: ActiveCampaignMarkerRejectionCode,
    ) {
        assert_eq!(
            active_campaign_marker_read_verdict(&result),
            ActiveCampaignMarkerVerdict::Rejected(expected)
        );
        let error = result.err().expect("active-campaign marker must reject");
        assert_eq!(error.code, expected, "{}", error.detail);
    }

    #[test]
    fn active_campaign_marker_positive_vector_accepts_exact_source_json_and_expected_digest() {
        let mut marker_bytes = active_campaign_marker_test_bytes("positive-vector");
        marker_bytes.push(b'\n');
        let (_temporary, path, owner) =
            active_campaign_marker_test_file("marker-positive", &marker_bytes);
        let result = read_active_campaign_marker_test_file(&path, owner);
        assert_eq!(
            active_campaign_marker_read_verdict(&result),
            ActiveCampaignMarkerVerdict::Accepted
        );
        let verified = result.expect("well-formed active-campaign marker");
        assert_eq!(verified.exact_fixed_bytes, marker_bytes);
        assert_eq!(
            verified.active_marker_digest,
            "56e7384afa0eafe77515fea8e9398f155d2933c7d565b7aadbf09acdda781776"
        );
    }

    #[test]
    fn active_campaign_marker_digest_binds_the_exact_bytes_read_on_exact_values() {
        let mut first_bytes = active_campaign_marker_test_bytes("digest-vector-a");
        first_bytes.push(b'\n');
        let mut second_bytes = active_campaign_marker_test_bytes("digest-vector-b");
        second_bytes.push(b'\n');
        let first = active_campaign_marker_test_local(&first_bytes);
        let second = active_campaign_marker_test_local(&second_bytes);
        assert_eq!(
            first.active_marker_digest,
            "eed17a503eb89f7892388b71cf92e1f07c44b0c7a848f41d289ce4b38759cf03"
        );
        assert_eq!(
            second.active_marker_digest,
            "65573feb4866d810cb91042858fef1a0089eefe29750a22005a68891b2f2e1b4"
        );
        assert_eq!(first.exact_fixed_bytes, first_bytes);
        assert_eq!(second.exact_fixed_bytes, second_bytes);
    }

    #[test]
    fn active_campaign_marker_falsification_root_reader_accepts_no_input() {
        let source = include_str!("aimock_v3_authority.rs");
        let signature = source
            .split_once("fn read_local_active_campaign_marker_before_bootstrap")
            .and_then(|(_, suffix)| suffix.split_once('{'))
            .map(|(signature, _)| signature)
            .expect("active-campaign marker root-reader signature");
        let parameters = signature
            .split_once("->")
            .map(|(parameters, _)| parameters.trim())
            .expect("root reader has an explicit result type");
        assert_eq!(parameters, "()");
    }

    #[test]
    fn active_campaign_marker_falsification_binds_fixed_path_root_owner_and_one_mib_cap() {
        assert_eq!(
            LOCAL_ACTIVE_CAMPAIGN_MARKER_PATH,
            "/var/lib/cortexkit-chaos/active-campaign.json"
        );
        assert_eq!(MAX_LOCAL_ACTIVE_CAMPAIGN_MARKER_BYTES, 1_048_576);
        let source = include_str!("aimock_v3_authority.rs");
        let fixed_path_reader = source
            .split_once("fn read_local_active_campaign_marker_at_fixed_path")
            .and_then(|(_, suffix)| {
                suffix.split_once("fn read_local_active_campaign_marker_before_bootstrap")
            })
            .map(|(body, _)| body)
            .expect("fixed-path active-campaign marker reader source");
        assert!(
            fixed_path_reader.contains("verify_opened_local_active_campaign_marker(file, (0, 0))")
        );
    }

    #[test]
    fn active_campaign_marker_falsification_opens_and_reads_one_descriptor_once() {
        let source = include_str!("aimock_v3_authority.rs");
        let opened_verifier = source
            .split_once("fn verify_opened_local_active_campaign_marker")
            .and_then(|(_, suffix)| suffix.split_once("fn open_active_campaign_marker_descriptor"))
            .map(|(body, _)| body)
            .expect("opened active-campaign marker verifier source");
        assert_eq!(
            opened_verifier
                .matches("read_active_campaign_marker_descriptor_bytes(&mut file)?")
                .count(),
            1,
            "the exact bytes and their digest must come from one descriptor read"
        );
        let fixed_path_reader = source
            .split_once("fn read_local_active_campaign_marker_at_fixed_path")
            .and_then(|(_, suffix)| {
                suffix.split_once("fn read_local_active_campaign_marker_before_bootstrap")
            })
            .map(|(body, _)| body)
            .expect("fixed-path active-campaign marker reader source");
        assert_eq!(
            fixed_path_reader
                .matches("open_active_campaign_marker_descriptor(path)?")
                .count(),
            1,
            "the fixed local root must be opened once"
        );
    }

    #[test]
    fn active_campaign_marker_falsification_rejects_alternate_path() {
        assert_active_campaign_marker_rejection(
            read_local_active_campaign_marker_at_fixed_path(Path::new(
                "/tmp/alternate-active-campaign.json",
            )),
            ActiveCampaignMarkerRejectionCode::AlternatePath,
        );
    }

    #[test]
    fn active_campaign_marker_falsification_rejects_symlink_without_following() {
        let bytes = active_campaign_marker_test_bytes("symlink-vector");
        let (_temporary, path, owner) = active_campaign_marker_test_file("marker-symlink", &bytes);
        let symlink = path.with_file_name("active-campaign-link.json");
        std::os::unix::fs::symlink(&path, &symlink).expect("create active-campaign symlink");
        assert_active_campaign_marker_rejection(
            read_active_campaign_marker_test_file(&symlink, owner),
            ActiveCampaignMarkerRejectionCode::OpenFailed,
        );
    }

    #[test]
    fn active_campaign_marker_falsification_rejects_descriptor_not_read_only() {
        let bytes = active_campaign_marker_test_bytes("read-only-vector");
        let (_temporary, path, _owner) =
            active_campaign_marker_test_file("marker-read-only", &bytes);
        std::fs::set_permissions(&path, Permissions::from_mode(0o644))
            .expect("make test marker writable");
        let file = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(path)
            .expect("open read-write test marker");
        assert_active_campaign_marker_rejection(
            assert_active_campaign_marker_descriptor_flags(&file),
            ActiveCampaignMarkerRejectionCode::DescriptorNotReadOnly,
        );
    }

    #[test]
    fn active_campaign_marker_falsification_rejects_descriptor_without_cloexec() {
        let bytes = active_campaign_marker_test_bytes("cloexec-vector");
        let (_temporary, path, _owner) = active_campaign_marker_test_file("marker-cloexec", &bytes);
        let file = open_active_campaign_marker_descriptor(&path).expect("open test marker");
        let descriptor_flags = unsafe { libc::fcntl(file.as_raw_fd(), libc::F_GETFD) };
        assert!(descriptor_flags >= 0);
        assert_eq!(
            unsafe {
                libc::fcntl(
                    file.as_raw_fd(),
                    libc::F_SETFD,
                    descriptor_flags & !libc::FD_CLOEXEC,
                )
            },
            0
        );
        assert_active_campaign_marker_rejection(
            assert_active_campaign_marker_descriptor_flags(&file),
            ActiveCampaignMarkerRejectionCode::DescriptorNotCloseOnExec,
        );
    }

    #[test]
    fn active_campaign_marker_falsification_rejects_non_root_owner() {
        let metadata = valid_active_campaign_marker_metadata();
        assert_active_campaign_marker_rejection(
            assert_active_campaign_marker_metadata(&metadata, (metadata.uid + 1, metadata.gid)),
            ActiveCampaignMarkerRejectionCode::OwnerMismatch,
        );
    }

    #[test]
    fn active_campaign_marker_falsification_rejects_non_regular_file() {
        let mut metadata = valid_active_campaign_marker_metadata();
        metadata.node_type = crate::aimock_v3::DIRECTORY_FILE_TYPE;
        assert_active_campaign_marker_rejection(
            assert_active_campaign_marker_metadata(&metadata, (metadata.uid, metadata.gid)),
            ActiveCampaignMarkerRejectionCode::RegularFileRequired,
        );
    }

    #[test]
    fn active_campaign_marker_falsification_rejects_mode_other_than_0444() {
        let mut metadata = valid_active_campaign_marker_metadata();
        metadata.permissions = 0o440;
        assert_active_campaign_marker_rejection(
            assert_active_campaign_marker_metadata(&metadata, (metadata.uid, metadata.gid)),
            ActiveCampaignMarkerRejectionCode::ModeMismatch,
        );
    }

    #[test]
    fn active_campaign_marker_falsification_rejects_special_mode_bits() {
        let mut metadata = valid_active_campaign_marker_metadata();
        metadata.special_bits = 0o4000;
        assert_active_campaign_marker_rejection(
            assert_active_campaign_marker_metadata(&metadata, (metadata.uid, metadata.gid)),
            ActiveCampaignMarkerRejectionCode::SpecialBitsPresent,
        );
    }

    #[test]
    fn active_campaign_marker_falsification_rejects_link_count_other_than_one() {
        let mut metadata = valid_active_campaign_marker_metadata();
        metadata.nlink = 2;
        assert_active_campaign_marker_rejection(
            assert_active_campaign_marker_metadata(&metadata, (metadata.uid, metadata.gid)),
            ActiveCampaignMarkerRejectionCode::LinkCountMismatch,
        );
    }

    #[test]
    fn active_campaign_marker_falsification_rejects_oversize_metadata() {
        let mut metadata = valid_active_campaign_marker_metadata();
        metadata.size = (MAX_LOCAL_ACTIVE_CAMPAIGN_MARKER_BYTES + 1) as u64;
        assert_active_campaign_marker_rejection(
            assert_active_campaign_marker_metadata(&metadata, (metadata.uid, metadata.gid)),
            ActiveCampaignMarkerRejectionCode::SizeLimitExceeded,
        );
    }

    #[test]
    fn active_campaign_marker_falsification_rejects_oversize_descriptor_read() {
        let bytes = vec![b' '; MAX_LOCAL_ACTIVE_CAMPAIGN_MARKER_BYTES + 1];
        let (_temporary, path, _owner) =
            active_campaign_marker_test_file("marker-read-cap", &bytes);
        let mut file = open_active_campaign_marker_descriptor(&path).expect("open oversize marker");
        assert_active_campaign_marker_rejection(
            read_active_campaign_marker_descriptor_bytes(&mut file),
            ActiveCampaignMarkerRejectionCode::SizeLimitExceeded,
        );
    }

    #[test]
    fn active_campaign_marker_falsification_rejects_metadata_drift_across_read() {
        let before = valid_active_campaign_marker_metadata();
        let mut after = before.clone();
        after.changed_nanoseconds += 1;
        assert_active_campaign_marker_rejection(
            assert_active_campaign_marker_metadata_stable(&before, &after),
            ActiveCampaignMarkerRejectionCode::MetadataChanged,
        );
    }

    #[test]
    fn active_campaign_marker_falsification_rejects_invalid_json() {
        assert_active_campaign_marker_rejection(
            strict_active_campaign_marker_json(br#"{"#),
            ActiveCampaignMarkerRejectionCode::InvalidJson,
        );
    }

    #[test]
    fn active_campaign_marker_falsification_rejects_duplicate_json_keys() {
        assert_active_campaign_marker_rejection(
            strict_active_campaign_marker_json(br#"{"schemaVersion":1,"schemaVersion":2}"#),
            ActiveCampaignMarkerRejectionCode::DuplicateJsonKey,
        );
    }

    #[test]
    fn active_campaign_marker_falsification_rejects_lone_surrogate() {
        assert_active_campaign_marker_rejection(
            strict_active_campaign_marker_json(br#"{"value":"\ud800"}"#),
            ActiveCampaignMarkerRejectionCode::LoneSurrogate,
        );
    }

    #[test]
    fn active_campaign_marker_falsification_rejects_schema_violation() {
        let mut value = active_campaign_marker_test_value("schema-vector");
        value
            .as_object_mut()
            .expect("test marker object")
            .remove("campaignId");
        let bytes = canonical(&value);
        let (_temporary, path, owner) = active_campaign_marker_test_file("marker-schema", &bytes);
        assert_active_campaign_marker_rejection(
            read_active_campaign_marker_test_file(&path, owner),
            ActiveCampaignMarkerRejectionCode::SchemaViolation,
        );
    }

    #[test]
    fn active_campaign_marker_rejection_code_emitter_audit_reports_fifteen_production_emitters() {
        const ALL_CODES: [ActiveCampaignMarkerRejectionCode; 15] = [
            ActiveCampaignMarkerRejectionCode::AlternatePath,
            ActiveCampaignMarkerRejectionCode::OpenFailed,
            ActiveCampaignMarkerRejectionCode::DescriptorNotReadOnly,
            ActiveCampaignMarkerRejectionCode::DescriptorNotCloseOnExec,
            ActiveCampaignMarkerRejectionCode::OwnerMismatch,
            ActiveCampaignMarkerRejectionCode::RegularFileRequired,
            ActiveCampaignMarkerRejectionCode::ModeMismatch,
            ActiveCampaignMarkerRejectionCode::SpecialBitsPresent,
            ActiveCampaignMarkerRejectionCode::LinkCountMismatch,
            ActiveCampaignMarkerRejectionCode::SizeLimitExceeded,
            ActiveCampaignMarkerRejectionCode::MetadataChanged,
            ActiveCampaignMarkerRejectionCode::InvalidJson,
            ActiveCampaignMarkerRejectionCode::DuplicateJsonKey,
            ActiveCampaignMarkerRejectionCode::LoneSurrogate,
            ActiveCampaignMarkerRejectionCode::SchemaViolation,
        ];
        let production_source = include_str!("aimock_v3_authority.rs")
            .split_once("#[cfg(test)]\nmod tests {")
            .expect("test module follows production active-campaign marker reader")
            .0;
        let declaration = production_source
            .split_once("enum ActiveCampaignMarkerRejectionCode {")
            .and_then(|(_, remainder)| remainder.split_once("}\n\n#[derive(Debug)]"))
            .expect("active-campaign marker rejection declaration has a stable boundary")
            .0;
        let declared: BTreeSet<_> = declaration
            .lines()
            .map(str::trim)
            .filter(|line| !line.is_empty())
            .map(|line| line.trim_end_matches(','))
            .collect();
        assert_eq!(declared.len(), 15, "declared rejection-code count drifted");
        for code in ALL_CODES {
            let code_name = format!("{code:?}");
            assert!(
                declared.contains(code_name.as_str()),
                "emitter audit omits declared active-campaign marker rejection {code:?}"
            );
            let emitter = format!("ActiveCampaignMarkerRejectionCode::{code:?}");
            assert!(
                production_source.contains(&emitter),
                "declared active-campaign marker rejection {code:?} has no production emitter"
            );
        }
    }

    fn trust_roster_test_spki(signing_key: &SigningKey) -> Vec<u8> {
        let mut spki = SPKI_PREFIX.to_vec();
        spki.extend_from_slice(signing_key.verifying_key().as_bytes());
        spki
    }

    fn trust_roster_test_control_root(signing_key: &SigningKey, role: &str, key_id: &str) -> Value {
        let spki = trust_roster_test_spki(signing_key);
        json!({
            "role": role,
            "keyId": key_id,
            "spkiDerBase64": BASE64.encode(&spki),
            "spkiSha256": bootstrap_epoch_test_hash(&spki),
            "algorithm": "Ed25519",
        })
    }

    fn trust_roster_test_signature(
        signing_key: &SigningKey,
        root: &Value,
        domain: &str,
        signed_recipe: &Value,
    ) -> Value {
        let bytes = canonical_value(signed_recipe).into_bytes();
        let mut preimage = domain.as_bytes().to_vec();
        preimage.push(0);
        preimage.extend_from_slice(
            &u32::try_from(bytes.len())
                .expect("trust roster test preimage fits u32")
                .to_be_bytes(),
        );
        preimage.extend_from_slice(&bytes);
        json!({
            "keyId": root.get("keyId").expect("test root keyId"),
            "role": root.get("role").expect("test root role"),
            "spkiDerBase64": root.get("spkiDerBase64").expect("test root SPKI"),
            "spkiSha256": root.get("spkiSha256").expect("test root digest"),
            "algorithm": root.get("algorithm").expect("test root algorithm"),
            "signatureBase64": BASE64.encode(signing_key.sign(&preimage).to_bytes()),
        })
    }

    fn trust_roster_test_digest(domain: &str, value: &Value) -> String {
        bootstrap_epoch_test_domain_digest(domain, value)
    }

    fn trust_roster_test_roster_digest(
        campaign_ca: &Value,
        admission_signer: &Value,
        policy: &str,
    ) -> String {
        trust_roster_test_digest(
            ROSTER_DIGEST_DOMAIN,
            &json!({
                "campaignCa": campaign_ca,
                "admissionSigner": admission_signer,
                "policy": policy,
            }),
        )
    }

    fn trust_roster_test_marker() -> VerifiedLocalActiveCampaignMarker {
        let bytes = active_campaign_marker_test_bytes("trust-roster-campaign");
        active_campaign_marker_test_local(&bytes)
    }

    fn trust_roster_test_marker_key(keys: &TrustRosterTestKeys) -> TrustedBootstrapKey {
        let spki = trust_roster_test_spki(&keys.marker_ceremony);
        TrustedBootstrapKey {
            role: "HostPromotionProvisioner".to_owned(),
            key_id: "marker-ceremony".to_owned(),
            spki_sha256: bootstrap_epoch_test_hash(&spki),
            raw_public_key: keys.marker_ceremony.verifying_key().to_bytes(),
        }
    }

    fn trust_roster_test_genesis_recipe(
        keys: &TrustRosterTestKeys,
        active_marker_digest: &str,
    ) -> Value {
        let campaign_ca =
            trust_roster_test_control_root(&keys.old_campaign_ca, "CampaignCa", "campaign-ca-1");
        let admission_signer = trust_roster_test_control_root(
            &keys.old_admission_signer,
            "AdmissionSigner",
            "admission-signer-1",
        );
        let roster_sha256 =
            trust_roster_test_roster_digest(&campaign_ca, &admission_signer, CONTROL_ROOT_POLICY);
        let mut recipe = json!({
            "schemaVersion": "chaos.bootstrap-trust-roster-genesis-recipe/v2",
            "tag": "BootstrapTrustRosterGenesisRecipe",
            "activeMarkerDigest": active_marker_digest,
            "rosterVersion": 1,
            "campaignCa": campaign_ca,
            "admissionSigner": admission_signer,
            "policy": CONTROL_ROOT_POLICY,
            "observedPriorRosterReceipt": null,
            "observedPriorRosterHead": {
                "ledgerId": "bootstrap-roster.v2.jsonl",
                "fileIdentitySha256": "00".repeat(32),
                "sequence": 0,
                "endOffset": 0,
                "headSha256": "00".repeat(32),
            },
            "rosterSha256": roster_sha256,
        });
        let recipe_digest = trust_roster_test_digest(ROSTER_GENESIS_RECIPE_DIGEST_DOMAIN, &recipe);
        recipe
            .as_object_mut()
            .expect("genesis recipe object")
            .insert("rosterGenesisRecipeSha256".to_owned(), recipe_digest.into());
        let signed_recipe = recipe.clone();
        let campaign_signature = trust_roster_test_signature(
            &keys.old_campaign_ca,
            recipe.get("campaignCa").expect("campaign root"),
            ROSTER_GENESIS_CAMPAIGN_CA_SIGNATURE_DOMAIN,
            &signed_recipe,
        );
        let admission_signature = trust_roster_test_signature(
            &keys.old_admission_signer,
            recipe.get("admissionSigner").expect("admission root"),
            ROSTER_GENESIS_ADMISSION_SIGNER_SIGNATURE_DOMAIN,
            &signed_recipe,
        );
        let object = recipe.as_object_mut().expect("genesis recipe object");
        object.insert("campaignCaSignature".to_owned(), campaign_signature);
        object.insert("admissionSignerSignature".to_owned(), admission_signature);
        recipe
    }

    fn trust_roster_test_frame(fixture: &str, recipe: &Value) -> Vec<u8> {
        let mut wrapper = bootstrap_epoch_test_wrapper(&bootstrap_epoch_fixture(fixture));
        let payload_bytes = canonical_value(recipe).into_bytes();
        let object = wrapper.as_object_mut().expect("roster wrapper object");
        object.insert(
            "payloadBase64".to_owned(),
            BASE64.encode(&payload_bytes).into(),
        );
        object.insert(
            "decodedLength".to_owned(),
            u64::try_from(payload_bytes.len())
                .expect("trust roster payload length fits u64")
                .into(),
        );
        object.insert(
            "payloadSha256".to_owned(),
            bootstrap_epoch_test_hash(&payload_bytes).into(),
        );
        canonical_value(&wrapper).into_bytes()
    }

    fn trust_roster_test_rotation_recipe(
        keys: &TrustRosterTestKeys,
        active_marker_digest: &str,
        genesis_recipe: &Value,
        genesis_frame: &[u8],
    ) -> Value {
        let fixture_wrapper =
            bootstrap_epoch_test_wrapper(&bootstrap_epoch_fixture("roster-rotation"));
        let fixture_recipe = bootstrap_epoch_test_payload(&fixture_wrapper);
        let old_roster_receipt = fixture_recipe
            .pointer("/oldRoster/receipt")
            .expect("rotation fixture receipt")
            .clone();
        let old_roster_head = fixture_recipe
            .pointer("/oldRoster/head")
            .expect("rotation fixture head")
            .clone();
        let new_campaign_ca =
            trust_roster_test_control_root(&keys.new_campaign_ca, "CampaignCa", "campaign-ca-2");
        let new_admission_signer = trust_roster_test_control_root(
            &keys.new_admission_signer,
            "AdmissionSigner",
            "admission-signer-2",
        );
        let new_roster_sha256 = trust_roster_test_roster_digest(
            &new_campaign_ca,
            &new_admission_signer,
            CONTROL_ROOT_POLICY,
        );
        let old_roster_sha256 = genesis_recipe
            .get("rosterSha256")
            .expect("genesis roster digest")
            .clone();
        let mut recipe = json!({
            "schemaVersion": "chaos.bootstrap-trust-roster-rotation-recipe/v2",
            "tag": "BootstrapTrustRosterRotationRecipe",
            "oldRosterVersion": 1,
            "oldRosterSha256": old_roster_sha256,
            "oldRoster": {
                "carrierSha256": bootstrap_epoch_test_wrapper(genesis_frame)
                    .get("payloadSha256")
                    .expect("genesis frame payload digest"),
                "receipt": old_roster_receipt,
                "head": old_roster_head,
            },
            "newRosterVersion": 2,
            "newActiveMarkerDigest": active_marker_digest,
            "newCampaignCa": new_campaign_ca,
            "newAdmissionSigner": new_admission_signer,
            "newPolicy": CONTROL_ROOT_POLICY,
            "newRosterSha256": new_roster_sha256,
            "observedPriorRosterReceipt": fixture_recipe
                .pointer("/oldRoster/receipt")
                .expect("rotation fixture receipt"),
            "observedPriorRosterHead": fixture_recipe
                .pointer("/oldRoster/head")
                .expect("rotation fixture head"),
        });
        let recipe_digest = trust_roster_test_digest(ROSTER_ROTATION_RECIPE_DIGEST_DOMAIN, &recipe);
        recipe
            .as_object_mut()
            .expect("rotation recipe object")
            .insert(
                "rosterRotationRecipeSha256".to_owned(),
                recipe_digest.into(),
            );
        let signed_recipe = recipe.clone();
        let old_campaign_ca = genesis_recipe.get("campaignCa").expect("old campaign root");
        let old_admission_signer = genesis_recipe
            .get("admissionSigner")
            .expect("old admission root");
        let marker_root = trust_roster_test_control_root(
            &keys.marker_ceremony,
            "HostPromotionProvisioner",
            "marker-ceremony",
        );
        let old_campaign_signature = trust_roster_test_signature(
            &keys.old_campaign_ca,
            old_campaign_ca,
            ROSTER_ROTATION_OLD_CAMPAIGN_CA_SIGNATURE_DOMAIN,
            &signed_recipe,
        );
        let old_admission_signature = trust_roster_test_signature(
            &keys.old_admission_signer,
            old_admission_signer,
            ROSTER_ROTATION_OLD_ADMISSION_SIGNER_SIGNATURE_DOMAIN,
            &signed_recipe,
        );
        let marker_signature = trust_roster_test_signature(
            &keys.marker_ceremony,
            &marker_root,
            ROSTER_ROTATION_NEW_MARKER_CEREMONY_SIGNATURE_DOMAIN,
            &signed_recipe,
        );
        let object = recipe.as_object_mut().expect("rotation recipe object");
        object.insert("oldCampaignCaSignature".to_owned(), old_campaign_signature);
        object.insert(
            "oldAdmissionSignerSignature".to_owned(),
            old_admission_signature,
        );
        object.insert("newMarkerCeremonySignature".to_owned(), marker_signature);
        recipe
    }

    struct TrustRosterTestFixture {
        accumulated: AccumulatedBootstrapEpochFrames,
        active_marker: VerifiedLocalActiveCampaignMarker,
        marker_ceremony_key: TrustedBootstrapKey,
    }

    impl TrustRosterTestFixture {
        fn verdict(&self) -> BootstrapTrustRosterVerdict {
            bootstrap_trust_roster_verdict(
                &self.accumulated,
                BootstrapTrustRosterLocalAnchors {
                    active_marker: &self.active_marker,
                    marker_ceremony_key: &self.marker_ceremony_key,
                },
            )
        }

        fn verify(&self) -> Result<VerifiedBootstrapTrustRoster, BootstrapTrustRosterRejection> {
            verify_bootstrap_trust_roster(
                &self.accumulated,
                BootstrapTrustRosterLocalAnchors {
                    active_marker: &self.active_marker,
                    marker_ceremony_key: &self.marker_ceremony_key,
                },
            )
        }
    }

    fn trust_roster_test_fixture(with_rotation: bool) -> TrustRosterTestFixture {
        let keys = TrustRosterTestKeys::fixed();
        let active_marker = trust_roster_test_marker();
        let active_marker_digest = active_marker.active_marker_digest.clone();
        let genesis_recipe = trust_roster_test_genesis_recipe(&keys, &active_marker_digest);
        let genesis_frame = trust_roster_test_frame("roster", &genesis_recipe);
        let mut prior = bootstrap_epoch_prior_frames();
        let genesis_index = prior
            .iter()
            .position(|frame| bootstrap_epoch_test_frame_kind(frame) == "RosterRecord")
            .expect("genesis roster position");
        prior[genesis_index] = genesis_frame.clone();
        if with_rotation {
            let rotation_recipe = trust_roster_test_rotation_recipe(
                &keys,
                &active_marker_digest,
                &genesis_recipe,
                &genesis_frame,
            );
            prior.insert(
                genesis_index + 1,
                trust_roster_test_frame("roster-rotation", &rotation_recipe),
            );
        }
        let frames = bootstrap_epoch_with_prior(prior, |_| {});
        let accumulated = accumulate_bootstrap_epoch_frames(&frames)
            .expect("trust roster test epoch accumulates before semantic verification");
        TrustRosterTestFixture {
            accumulated,
            active_marker,
            marker_ceremony_key: trust_roster_test_marker_key(&keys),
        }
    }

    fn trust_roster_test_recipe_mut(
        accumulated: &mut AccumulatedBootstrapEpochFrames,
        roster_index: usize,
    ) -> &mut Map<String, Value> {
        accumulated
            .prior_frames
            .iter_mut()
            .filter(|frame| frame.frame_kind == "RosterRecord")
            .nth(roster_index)
            .expect("roster frame to mutate")
            .payload
            .as_object_mut()
            .expect("roster payload object")
    }

    fn trust_roster_test_nested_object_mut<'a>(
        recipe: &'a mut Map<String, Value>,
        field_name: &str,
    ) -> &'a mut Map<String, Value> {
        recipe
            .get_mut(field_name)
            .and_then(Value::as_object_mut)
            .expect("nested trust roster object")
    }

    fn assert_trust_roster_mutation(
        with_rotation: bool,
        roster_index: usize,
        expected: BootstrapTrustRosterRejectionCode,
        mutate: impl FnOnce(&mut Map<String, Value>),
    ) {
        let mut fixture = trust_roster_test_fixture(with_rotation);
        assert_eq!(fixture.verdict(), BootstrapTrustRosterVerdict::Accepted);
        mutate(trust_roster_test_recipe_mut(
            &mut fixture.accumulated,
            roster_index,
        ));
        assert_eq!(
            fixture.verdict(),
            BootstrapTrustRosterVerdict::Rejected(expected)
        );
    }

    fn trust_roster_test_invalidate_signature(recipe: &mut Map<String, Value>, field_name: &str) {
        trust_roster_test_nested_object_mut(recipe, field_name).insert(
            "signatureBase64".to_owned(),
            BASE64.encode([0_u8; 64]).into(),
        );
    }

    fn trust_roster_test_duplicate_control_root(
        recipe: &mut Map<String, Value>,
        campaign_field: &str,
        admission_field: &str,
    ) {
        let admission = recipe
            .get(admission_field)
            .and_then(Value::as_object)
            .expect("admission root")
            .clone();
        let campaign = trust_roster_test_nested_object_mut(recipe, campaign_field);
        for field in ["keyId", "spkiDerBase64", "spkiSha256"] {
            campaign.insert(
                field.to_owned(),
                admission.get(field).expect("admission key field").clone(),
            );
        }
    }

    fn trust_roster_test_control_root_for_spki(algorithm: &str, spki: &[u8]) -> Value {
        json!({
            "role": "CampaignCa",
            "keyId": "campaign-ca-1",
            "spkiDerBase64": BASE64.encode(spki),
            "spkiSha256": bootstrap_epoch_test_hash(spki),
            "algorithm": algorithm,
        })
    }

    fn trust_roster_test_signature_from_bytes(root: &Value, signature: &[u8]) -> Value {
        json!({
            "keyId": root.get("keyId").expect("test root keyId"),
            "role": root.get("role").expect("test root role"),
            "spkiDerBase64": root.get("spkiDerBase64").expect("test root SPKI"),
            "spkiSha256": root.get("spkiSha256").expect("test root digest"),
            "algorithm": root.get("algorithm").expect("test root algorithm"),
            "signatureBase64": BASE64.encode(signature),
        })
    }

    fn trust_roster_test_install_campaign_root(
        recipe: &mut Value,
        campaign_root: Value,
        admission_signer: &SigningKey,
        campaign_signer: impl FnOnce(&[u8]) -> Vec<u8>,
    ) {
        let object = recipe.as_object_mut().expect("genesis recipe object");
        object.remove("campaignCaSignature");
        object.remove("admissionSignerSignature");
        object.insert("campaignCa".to_owned(), campaign_root);

        let campaign = object.get("campaignCa").expect("campaign root");
        let admission = object.get("admissionSigner").expect("admission root");
        let roster_sha256 =
            trust_roster_test_roster_digest(campaign, admission, CONTROL_ROOT_POLICY);
        object.insert("rosterSha256".to_owned(), roster_sha256.into());
        let mut digest_fields = object.clone();
        digest_fields.remove("rosterGenesisRecipeSha256");
        let recipe_digest = trust_roster_test_digest(
            ROSTER_GENESIS_RECIPE_DIGEST_DOMAIN,
            &Value::Object(digest_fields),
        );
        object.insert("rosterGenesisRecipeSha256".to_owned(), recipe_digest.into());

        let signed_recipe = Value::Object(object.clone());
        let campaign_preimage = trust_roster_signature_preimage(
            ROSTER_GENESIS_CAMPAIGN_CA_SIGNATURE_DOMAIN,
            &signed_recipe,
        )
        .expect("campaign signature preimage");
        let campaign_signature = trust_roster_test_signature_from_bytes(
            signed_recipe.get("campaignCa").expect("campaign root"),
            &campaign_signer(&campaign_preimage),
        );
        let admission_signature = trust_roster_test_signature(
            admission_signer,
            signed_recipe
                .get("admissionSigner")
                .expect("admission root"),
            ROSTER_GENESIS_ADMISSION_SIGNER_SIGNATURE_DOMAIN,
            &signed_recipe,
        );
        object.insert("campaignCaSignature".to_owned(), campaign_signature);
        object.insert("admissionSignerSignature".to_owned(), admission_signature);
    }

    fn trust_roster_test_p256_signing_key() -> P256SigningKey {
        P256SigningKey::from_slice(&[41; 32]).expect("fixed P-256 test scalar")
    }

    fn trust_roster_test_p256_spki(signing_key: &P256SigningKey) -> Vec<u8> {
        const P256_SPKI_PREFIX: &[u8] = &[
            0x30, 0x59, 0x30, 0x13, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, 0x06,
            0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07, 0x03, 0x42, 0x00,
        ];
        let mut spki = P256_SPKI_PREFIX.to_vec();
        spki.extend_from_slice(signing_key.verifying_key().to_sec1_point(false).as_bytes());
        spki
    }

    fn trust_roster_test_p256_signature(
        signing_key: &P256SigningKey,
        preimage: &[u8],
    ) -> P256Signature {
        let signature: P256Signature = signing_key.sign(preimage);
        signature.normalize_s()
    }

    fn trust_roster_test_high_s_signature(signature: &P256Signature) -> P256Signature {
        const P256_ORDER: [u8; 32] = [
            0xff, 0xff, 0xff, 0xff, 0x00, 0x00, 0x00, 0x00, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
            0xff, 0xff, 0xbc, 0xe6, 0xfa, 0xad, 0xa7, 0x17, 0x9e, 0x84, 0xf3, 0xb9, 0xca, 0xc2,
            0xfc, 0x63, 0x25, 0x51,
        ];
        let scalars = signature.to_bytes();
        let mut r = [0u8; 32];
        r.copy_from_slice(&scalars[..32]);
        let mut high_s = [0u8; 32];
        let mut borrow = 0u16;
        for index in (0..32).rev() {
            let minuend = u16::from(P256_ORDER[index]);
            let subtrahend = u16::from(scalars[32 + index]) + borrow;
            if minuend >= subtrahend {
                high_s[index] = u8::try_from(minuend - subtrahend).expect("P-256 byte");
                borrow = 0;
            } else {
                high_s[index] = u8::try_from(minuend + 256 - subtrahend).expect("P-256 byte");
                borrow = 1;
            }
        }
        assert_eq!(borrow, 0, "P-256 order exceeds low S");
        P256Signature::from_scalars(r, high_s).expect("high-S P-256 signature")
    }

    fn trust_roster_test_permissive_der(signature: &P256Signature) -> Vec<u8> {
        fn integer(value: &[u8], redundant_zero: bool) -> Vec<u8> {
            let first_nonzero = value
                .iter()
                .position(|byte| *byte != 0)
                .expect("ECDSA scalar is non-zero");
            let value = &value[first_nonzero..];
            let mut encoded = vec![0x02];
            let required_zero = value[0] & 0x80 != 0;
            encoded.push(
                u8::try_from(
                    value.len() + usize::from(required_zero) + usize::from(redundant_zero),
                )
                .expect("P-256 DER integer length"),
            );
            if redundant_zero {
                encoded.push(0);
            }
            if required_zero {
                encoded.push(0);
            }
            encoded.extend_from_slice(value);
            encoded
        }

        let scalars = signature.to_bytes();
        let r = integer(&scalars[..32], true);
        let s = integer(&scalars[32..], false);
        let mut encoded = vec![
            0x30,
            u8::try_from(r.len() + s.len()).expect("P-256 DER sequence length"),
        ];
        encoded.extend_from_slice(&r);
        encoded.extend_from_slice(&s);
        encoded
    }

    struct TrustRosterTestRng;

    impl RngCore for TrustRosterTestRng {
        fn next_u32(&mut self) -> u32 {
            let mut bytes = [0u8; 4];
            self.fill_bytes(&mut bytes);
            u32::from_le_bytes(bytes)
        }

        fn next_u64(&mut self) -> u64 {
            let mut bytes = [0u8; 8];
            self.fill_bytes(&mut bytes);
            u64::from_le_bytes(bytes)
        }

        fn fill_bytes(&mut self, destination: &mut [u8]) {
            getrandom::fill(destination).expect("operating-system randomness for RSA test key");
        }

        fn try_fill_bytes(&mut self, destination: &mut [u8]) -> Result<(), RsaRngError> {
            getrandom::fill(destination).map_err(|_| {
                RsaRngError::from(NonZeroU32::new(1).expect("non-zero RNG error code"))
            })
        }
    }

    impl CryptoRng for TrustRosterTestRng {}

    fn trust_roster_test_rsa_private_key() -> RsaPrivateKey {
        static KEY: OnceLock<RsaPrivateKey> = OnceLock::new();
        KEY.get_or_init(|| {
            RsaPrivateKey::new(&mut TrustRosterTestRng, 3072)
                .expect("generate 3072-bit RSA test key")
        })
        .clone()
    }

    fn trust_roster_test_rsa_2048_private_key() -> RsaPrivateKey {
        static KEY: OnceLock<RsaPrivateKey> = OnceLock::new();
        KEY.get_or_init(|| {
            RsaPrivateKey::new(&mut TrustRosterTestRng, 2048)
                .expect("generate 2048-bit RSA test key")
        })
        .clone()
    }

    fn trust_roster_test_rsa_spki(private_key: &RsaPrivateKey) -> Vec<u8> {
        RsaPublicKey::from(private_key)
            .to_public_key_der()
            .expect("RSA test SPKI")
            .as_bytes()
            .to_vec()
    }

    fn trust_roster_test_rsa_pss_signature(
        private_key: &RsaPrivateKey,
        preimage: &[u8],
        salt_length: usize,
    ) -> Vec<u8> {
        let public_key = RsaPublicKey::from(private_key);
        let modulus_bits = public_key.n().bits();
        let encoded_bits = modulus_bits - 1;
        let encoded_length = encoded_bits.div_ceil(8);
        let message_hash = Sha256Hasher::digest(preimage);
        let salt = vec![0xa5; salt_length];
        let mut hash_preimage = vec![0u8; 8];
        hash_preimage.extend_from_slice(&message_hash);
        hash_preimage.extend_from_slice(&salt);
        let hash = Sha256Hasher::digest(&hash_preimage);
        let padding_length = encoded_length
            .checked_sub(salt_length + hash.len() + 2)
            .expect("RSA-PSS salt fits modulus");
        let mut database = vec![0u8; padding_length];
        database.push(1);
        database.extend_from_slice(&salt);
        let mask = mgf1_sha256(&hash, database.len());
        for (byte, mask) in database.iter_mut().zip(mask) {
            *byte ^= mask;
        }
        let unused_bits = encoded_length * 8 - encoded_bits;
        database[0] &= 0xff >> unused_bits;
        let mut encoded = database;
        encoded.extend_from_slice(&hash);
        encoded.push(0xbc);
        let signature = BigUint::from_bytes_be(&encoded).modpow(private_key.d(), private_key.n());
        let signature = signature.to_bytes_be();
        let mut padded = vec![0u8; public_key.size()];
        padded[public_key.size() - signature.len()..].copy_from_slice(&signature);
        padded
    }

    fn trust_roster_test_fixture_from_genesis_recipe(
        keys: &TrustRosterTestKeys,
        active_marker: VerifiedLocalActiveCampaignMarker,
        genesis_recipe: &Value,
    ) -> TrustRosterTestFixture {
        let genesis_frame = trust_roster_test_frame("roster", genesis_recipe);
        let mut prior = bootstrap_epoch_prior_frames();
        let genesis_index = prior
            .iter()
            .position(|frame| bootstrap_epoch_test_frame_kind(frame) == "RosterRecord")
            .expect("genesis roster position");
        prior[genesis_index] = genesis_frame;
        let frames = bootstrap_epoch_with_prior(prior, |_| {});
        let accumulated = accumulate_bootstrap_epoch_frames(&frames)
            .expect("policy-permitted roster reaches semantic verification");
        TrustRosterTestFixture {
            accumulated,
            active_marker,
            marker_ceremony_key: trust_roster_test_marker_key(keys),
        }
    }

    fn trust_roster_test_campaign_algorithm_fixture(
        campaign_root: Value,
        campaign_signer: impl FnOnce(&[u8]) -> Vec<u8>,
    ) -> TrustRosterTestFixture {
        let keys = TrustRosterTestKeys::fixed();
        let active_marker = trust_roster_test_marker();
        let active_marker_digest = active_marker.active_marker_digest.clone();
        let mut genesis_recipe = trust_roster_test_genesis_recipe(&keys, &active_marker_digest);
        trust_roster_test_install_campaign_root(
            &mut genesis_recipe,
            campaign_root,
            &keys.old_admission_signer,
            campaign_signer,
        );
        trust_roster_test_fixture_from_genesis_recipe(&keys, active_marker, &genesis_recipe)
    }

    macro_rules! trust_roster_mutation_test {
        (
            $name:ident,
            rotation = $rotation:expr,
            roster = $roster_index:expr,
            rejects = $code:ident,
            |$recipe:ident| $body:block
        ) => {
            #[test]
            fn $name() {
                assert_trust_roster_mutation(
                    $rotation,
                    $roster_index,
                    BootstrapTrustRosterRejectionCode::$code,
                    |$recipe| $body,
                );
            }
        };
    }

    #[test]
    fn trust_roster_genesis_accepts_marker_anchored_ed25519_two_of_two() {
        let fixture = trust_roster_test_fixture(false);
        assert_eq!(fixture.verdict(), BootstrapTrustRosterVerdict::Accepted);
        let verified = fixture.verify().expect("valid genesis roster verifies");
        assert_eq!(verified.roster_version, 1);
        assert_eq!(verified.campaign_ca.role, "CampaignCa");
        assert_eq!(verified.admission_signer.role, "AdmissionSigner");
        assert_ne!(
            verified.campaign_ca.spki_der,
            verified.admission_signer.spki_der
        );
    }

    #[test]
    fn trust_roster_rotation_accepts_increment_and_all_three_ed25519_signatures() {
        let fixture = trust_roster_test_fixture(true);
        assert_eq!(fixture.verdict(), BootstrapTrustRosterVerdict::Accepted);
        let verified = fixture.verify().expect("valid rotation verifies");
        assert_eq!(verified.roster_version, 2);
        assert_eq!(verified.campaign_ca.key_id, "campaign-ca-2");
        assert_eq!(verified.admission_signer.key_id, "admission-signer-2");
    }

    trust_roster_mutation_test!(
        trust_roster_genesis_rejects_local_marker_mismatch,
        rotation = false,
        roster = 0,
        rejects = GenesisMarkerMismatch,
        |recipe| {
            recipe.insert("activeMarkerDigest".to_owned(), "11".repeat(32).into());
        }
    );
    trust_roster_mutation_test!(
        trust_roster_genesis_rejects_version_other_than_one,
        rotation = false,
        roster = 0,
        rejects = GenesisRosterVersionMismatch,
        |recipe| {
            recipe.insert("rosterVersion".to_owned(), 2_u64.into());
        }
    );
    trust_roster_mutation_test!(
        trust_roster_genesis_rejects_policy_substitution,
        rotation = false,
        roster = 0,
        rejects = RosterPolicyMismatch,
        |recipe| {
            recipe.insert("policy".to_owned(), "OneOfTwo".into());
        }
    );
    trust_roster_mutation_test!(
        trust_roster_genesis_rejects_missing_campaign_ca_signature,
        rotation = false,
        roster = 0,
        rejects = MissingCampaignCaSignature,
        |recipe| {
            recipe.remove("campaignCaSignature");
        }
    );
    trust_roster_mutation_test!(
        trust_roster_genesis_rejects_missing_admission_signer_signature,
        rotation = false,
        roster = 0,
        rejects = MissingAdmissionSignerSignature,
        |recipe| {
            recipe.remove("admissionSignerSignature");
        }
    );
    trust_roster_mutation_test!(
        trust_roster_genesis_rejects_duplicate_control_root_key,
        rotation = false,
        roster = 0,
        rejects = DuplicateControlRootKey,
        |recipe| {
            trust_roster_test_duplicate_control_root(recipe, "campaignCa", "admissionSigner");
        }
    );
    trust_roster_mutation_test!(
        trust_roster_genesis_rejects_roster_digest_mismatch,
        rotation = false,
        roster = 0,
        rejects = RosterDigestMismatch,
        |recipe| {
            recipe.insert("rosterSha256".to_owned(), "11".repeat(32).into());
        }
    );
    trust_roster_mutation_test!(
        trust_roster_genesis_rejects_recipe_digest_mismatch,
        rotation = false,
        roster = 0,
        rejects = RecipeDigestMismatch,
        |recipe| {
            recipe.insert(
                "rosterGenesisRecipeSha256".to_owned(),
                "11".repeat(32).into(),
            );
        }
    );
    trust_roster_mutation_test!(
        trust_roster_genesis_rejects_invalid_campaign_ca_signature,
        rotation = false,
        roster = 0,
        rejects = SignatureVerificationFailed,
        |recipe| {
            trust_roster_test_invalidate_signature(recipe, "campaignCaSignature");
        }
    );
    trust_roster_mutation_test!(
        trust_roster_genesis_rejects_invalid_admission_signer_signature,
        rotation = false,
        roster = 0,
        rejects = SignatureVerificationFailed,
        |recipe| {
            trust_roster_test_invalidate_signature(recipe, "admissionSignerSignature");
        }
    );

    trust_roster_mutation_test!(
        trust_roster_rotation_names_missing_old_campaign_ca_signature,
        rotation = true,
        roster = 1,
        rejects = MissingOldCampaignCaSignature,
        |recipe| {
            recipe.remove("oldCampaignCaSignature");
        }
    );
    trust_roster_mutation_test!(
        trust_roster_rotation_names_missing_old_admission_signer_signature,
        rotation = true,
        roster = 1,
        rejects = MissingOldAdmissionSignerSignature,
        |recipe| {
            recipe.remove("oldAdmissionSignerSignature");
        }
    );
    trust_roster_mutation_test!(
        trust_roster_rotation_names_missing_new_marker_ceremony_signature,
        rotation = true,
        roster = 1,
        rejects = MissingNewMarkerCeremonySignature,
        |recipe| {
            recipe.remove("newMarkerCeremonySignature");
        }
    );
    trust_roster_mutation_test!(
        trust_roster_rotation_names_duplicate_control_root_key,
        rotation = true,
        roster = 1,
        rejects = DuplicateControlRootKey,
        |recipe| {
            trust_roster_test_duplicate_control_root(recipe, "newCampaignCa", "newAdmissionSigner");
        }
    );
    trust_roster_mutation_test!(
        trust_roster_rotation_names_control_root_role_substitution,
        rotation = true,
        roster = 1,
        rejects = ControlRootRoleSubstitution,
        |recipe| {
            trust_roster_test_nested_object_mut(recipe, "newCampaignCa")
                .insert("role".to_owned(), "AdmissionSigner".into());
        }
    );
    trust_roster_mutation_test!(
        trust_roster_rotation_names_malformed_control_root_spki,
        rotation = true,
        roster = 1,
        rejects = MalformedControlRootSpki,
        |recipe| {
            trust_roster_test_nested_object_mut(recipe, "newCampaignCa").insert(
                "spkiDerBase64".to_owned(),
                BASE64.encode(b"not an SPKI").into(),
            );
        }
    );
    trust_roster_mutation_test!(
        trust_roster_rotation_names_control_root_spki_role_mismatch,
        rotation = true,
        roster = 1,
        rejects = ControlRootSpkiRoleMismatch,
        |recipe| {
            trust_roster_test_nested_object_mut(recipe, "oldCampaignCaSignature")
                .insert("keyId".to_owned(), "other-campaign-ca".into());
        }
    );
    #[test]
    fn trust_roster_rotation_names_every_old_roster_binding_or_version_mismatch() {
        for mutation in 0..6 {
            assert_trust_roster_mutation(
                true,
                1,
                BootstrapTrustRosterRejectionCode::OldRosterOrMarkerMismatch,
                |recipe| match mutation {
                    0 => {
                        recipe.insert("oldRosterVersion".to_owned(), 2_u64.into());
                    }
                    1 => {
                        recipe.insert("oldRosterSha256".to_owned(), "11".repeat(32).into());
                    }
                    2 => {
                        trust_roster_test_nested_object_mut(recipe, "oldRoster")
                            .insert("carrierSha256".to_owned(), "11".repeat(32).into());
                    }
                    3 => {
                        recipe.insert("observedPriorRosterReceipt".to_owned(), Value::Null);
                    }
                    4 => {
                        recipe.insert("observedPriorRosterHead".to_owned(), Value::Null);
                    }
                    5 => {
                        recipe.insert("newRosterVersion".to_owned(), 3_u64.into());
                    }
                    _ => unreachable!("closed old-roster mutation matrix"),
                },
            );
        }
    }
    trust_roster_mutation_test!(
        trust_roster_rotation_names_new_marker_ceremony_mismatch,
        rotation = true,
        roster = 1,
        rejects = NewMarkerCeremonyMismatch,
        |recipe| {
            recipe.insert("newActiveMarkerDigest".to_owned(), "11".repeat(32).into());
        }
    );
    #[test]
    fn trust_roster_rotation_names_every_control_root_algorithm_policy_mismatch() {
        for mutation in 0..2 {
            assert_trust_roster_mutation(
                true,
                1,
                BootstrapTrustRosterRejectionCode::ControlRootAlgorithmMismatch,
                |recipe| match mutation {
                    0 => {
                        trust_roster_test_nested_object_mut(recipe, "newAdmissionSigner")
                            .insert("algorithm".to_owned(), "EcdsaP256Sha256LowS".into());
                    }
                    1 => {
                        trust_roster_test_nested_object_mut(recipe, "newCampaignCa")
                            .insert("algorithm".to_owned(), "UnregisteredAlgorithm".into());
                    }
                    _ => unreachable!("closed algorithm mutation matrix"),
                },
            );
        }
    }
    trust_roster_mutation_test!(
        trust_roster_rotation_rejects_policy_substitution,
        rotation = true,
        roster = 1,
        rejects = RosterPolicyMismatch,
        |recipe| {
            recipe.insert("newPolicy".to_owned(), "OneOfTwo".into());
        }
    );
    trust_roster_mutation_test!(
        trust_roster_rotation_rejects_new_roster_digest_mismatch,
        rotation = true,
        roster = 1,
        rejects = RosterDigestMismatch,
        |recipe| {
            recipe.insert("newRosterSha256".to_owned(), "11".repeat(32).into());
        }
    );
    trust_roster_mutation_test!(
        trust_roster_rotation_rejects_recipe_digest_mismatch,
        rotation = true,
        roster = 1,
        rejects = RecipeDigestMismatch,
        |recipe| {
            recipe.insert(
                "rosterRotationRecipeSha256".to_owned(),
                "11".repeat(32).into(),
            );
        }
    );
    #[test]
    fn trust_roster_rotation_rejects_forbidden_threshold_fallback_and_emergency_key_fields() {
        for (field, value) in [
            ("threshold", json!(2)),
            ("fallback", json!(true)),
            ("emergencyKey", json!({"keyId": "escape"})),
        ] {
            assert_trust_roster_mutation(
                true,
                1,
                BootstrapTrustRosterRejectionCode::ForbiddenRosterPolicyEscape,
                |recipe| {
                    recipe.insert(field.to_owned(), value);
                },
            );
        }
    }
    trust_roster_mutation_test!(
        trust_roster_rotation_rejects_invalid_old_campaign_ca_signature,
        rotation = true,
        roster = 1,
        rejects = SignatureVerificationFailed,
        |recipe| {
            trust_roster_test_invalidate_signature(recipe, "oldCampaignCaSignature");
        }
    );
    trust_roster_mutation_test!(
        trust_roster_rotation_rejects_invalid_old_admission_signer_signature,
        rotation = true,
        roster = 1,
        rejects = SignatureVerificationFailed,
        |recipe| {
            trust_roster_test_invalidate_signature(recipe, "oldAdmissionSignerSignature");
        }
    );
    trust_roster_mutation_test!(
        trust_roster_rotation_rejects_invalid_new_marker_ceremony_signature,
        rotation = true,
        roster = 1,
        rejects = NewMarkerCeremonyMismatch,
        |recipe| {
            trust_roster_test_invalidate_signature(recipe, "newMarkerCeremonySignature");
        }
    );

    #[test]
    fn trust_roster_genesis_accepts_p256_low_s_strict_der_signature() {
        let signing_key = trust_roster_test_p256_signing_key();
        let root = trust_roster_test_control_root_for_spki(
            "EcdsaP256Sha256LowS",
            &trust_roster_test_p256_spki(&signing_key),
        );
        let fixture = trust_roster_test_campaign_algorithm_fixture(root, |preimage| {
            trust_roster_test_p256_signature(&signing_key, preimage)
                .to_der()
                .as_bytes()
                .to_vec()
        });
        assert_eq!(fixture.verdict(), BootstrapTrustRosterVerdict::Accepted);
    }

    #[test]
    fn trust_roster_genesis_accepts_rsa_pss_sha256_salt32_modulus_3072_signature() {
        let private_key = trust_roster_test_rsa_private_key();
        let root = trust_roster_test_control_root_for_spki(
            "RsaPssSha256Salt32",
            &trust_roster_test_rsa_spki(&private_key),
        );
        let fixture = trust_roster_test_campaign_algorithm_fixture(root, |preimage| {
            trust_roster_test_rsa_pss_signature(&private_key, preimage, 32)
        });
        assert_eq!(fixture.verdict(), BootstrapTrustRosterVerdict::Accepted);
    }

    #[test]
    fn trust_roster_p256_rejects_high_s_signature() {
        let signing_key = trust_roster_test_p256_signing_key();
        let root = trust_roster_test_control_root_for_spki(
            "EcdsaP256Sha256LowS",
            &trust_roster_test_p256_spki(&signing_key),
        );
        let fixture = trust_roster_test_campaign_algorithm_fixture(root, |preimage| {
            trust_roster_test_high_s_signature(&trust_roster_test_p256_signature(
                &signing_key,
                preimage,
            ))
            .to_der()
            .as_bytes()
            .to_vec()
        });
        assert_eq!(
            fixture.verdict(),
            BootstrapTrustRosterVerdict::Rejected(
                BootstrapTrustRosterRejectionCode::P256SignatureHighS
            )
        );
    }

    #[test]
    fn trust_roster_p256_rejects_permissive_der_signature() {
        let signing_key = trust_roster_test_p256_signing_key();
        let root = trust_roster_test_control_root_for_spki(
            "EcdsaP256Sha256LowS",
            &trust_roster_test_p256_spki(&signing_key),
        );
        let fixture = trust_roster_test_campaign_algorithm_fixture(root, |preimage| {
            trust_roster_test_permissive_der(&trust_roster_test_p256_signature(
                &signing_key,
                preimage,
            ))
        });
        assert_eq!(
            fixture.verdict(),
            BootstrapTrustRosterVerdict::Rejected(
                BootstrapTrustRosterRejectionCode::P256SignatureNotStrictDer
            )
        );
    }

    #[test]
    fn trust_roster_rsa_pss_rejects_wrong_salt_length() {
        let private_key = trust_roster_test_rsa_private_key();
        let root = trust_roster_test_control_root_for_spki(
            "RsaPssSha256Salt32",
            &trust_roster_test_rsa_spki(&private_key),
        );
        let fixture = trust_roster_test_campaign_algorithm_fixture(root, |preimage| {
            trust_roster_test_rsa_pss_signature(&private_key, preimage, 20)
        });
        assert_eq!(
            fixture.verdict(),
            BootstrapTrustRosterVerdict::Rejected(
                BootstrapTrustRosterRejectionCode::RsaPssSaltLengthMismatch
            )
        );
    }

    #[test]
    fn trust_roster_rsa_pss_rejects_modulus_below_3072_bits() {
        let private_key = trust_roster_test_rsa_2048_private_key();
        let root = trust_roster_test_control_root_for_spki(
            "RsaPssSha256Salt32",
            &trust_roster_test_rsa_spki(&private_key),
        );
        let fixture = trust_roster_test_campaign_algorithm_fixture(root, |preimage| {
            trust_roster_test_rsa_pss_signature(&private_key, preimage, 32)
        });
        assert_eq!(
            fixture.verdict(),
            BootstrapTrustRosterVerdict::Rejected(
                BootstrapTrustRosterRejectionCode::RsaModulusBelow3072Bits
            )
        );
    }

    #[test]
    fn trust_roster_rejection_code_emitter_audit_reports_twenty_three_production_emitters() {
        const ALL_CODES: [BootstrapTrustRosterRejectionCode; 23] = [
            BootstrapTrustRosterRejectionCode::GenesisMarkerMismatch,
            BootstrapTrustRosterRejectionCode::GenesisRosterVersionMismatch,
            BootstrapTrustRosterRejectionCode::RosterPolicyMismatch,
            BootstrapTrustRosterRejectionCode::MissingCampaignCaSignature,
            BootstrapTrustRosterRejectionCode::MissingAdmissionSignerSignature,
            BootstrapTrustRosterRejectionCode::MissingOldCampaignCaSignature,
            BootstrapTrustRosterRejectionCode::MissingOldAdmissionSignerSignature,
            BootstrapTrustRosterRejectionCode::MissingNewMarkerCeremonySignature,
            BootstrapTrustRosterRejectionCode::DuplicateControlRootKey,
            BootstrapTrustRosterRejectionCode::ControlRootRoleSubstitution,
            BootstrapTrustRosterRejectionCode::MalformedControlRootSpki,
            BootstrapTrustRosterRejectionCode::ControlRootSpkiRoleMismatch,
            BootstrapTrustRosterRejectionCode::OldRosterOrMarkerMismatch,
            BootstrapTrustRosterRejectionCode::NewMarkerCeremonyMismatch,
            BootstrapTrustRosterRejectionCode::ControlRootAlgorithmMismatch,
            BootstrapTrustRosterRejectionCode::P256SignatureNotStrictDer,
            BootstrapTrustRosterRejectionCode::P256SignatureHighS,
            BootstrapTrustRosterRejectionCode::RsaPssSaltLengthMismatch,
            BootstrapTrustRosterRejectionCode::RsaModulusBelow3072Bits,
            BootstrapTrustRosterRejectionCode::RosterDigestMismatch,
            BootstrapTrustRosterRejectionCode::RecipeDigestMismatch,
            BootstrapTrustRosterRejectionCode::SignatureVerificationFailed,
            BootstrapTrustRosterRejectionCode::ForbiddenRosterPolicyEscape,
        ];
        assert_eq!(ALL_CODES.len(), 23);
        let production_source = include_str!("aimock_v3_authority.rs")
            .split_once("#[cfg(test)]\n#[derive(Clone, Copy, Debug, Eq, PartialEq)]\nenum BootstrapTrustRosterVerdict")
            .expect("test verdict boundary follows production roster verifier")
            .0;
        let declaration = production_source
            .split_once("enum BootstrapTrustRosterRejectionCode {")
            .and_then(|(_, remainder)| remainder.split_once("}\n\n#[derive(Debug)]"))
            .expect("trust-roster rejection declaration has a stable production boundary")
            .0;
        let declared: BTreeSet<_> = declaration
            .lines()
            .map(str::trim)
            .filter(|line| !line.is_empty())
            .map(|line| line.trim_end_matches(','))
            .collect();
        assert_eq!(declared.len(), 23, "declared rejection-code count drifted");
        for code in ALL_CODES {
            let code_name = format!("{code:?}");
            assert!(
                declared.contains(code_name.as_str()),
                "emitter audit omits declared trust-roster rejection {code:?}"
            );
            let emitter = format!("BootstrapTrustRosterRejectionCode::{code:?}");
            assert!(
                production_source.contains(&emitter),
                "declared trust-roster rejection {code:?} has no production emitter"
            );
        }
    }

    #[test]
    fn bootstrap_epoch_accumulator_accepts_a_complete_ordered_epoch() {
        let frames = bootstrap_epoch_valid_frames();
        assert_eq!(frames.len(), 41);
        assert_eq!(
            bootstrap_epoch_accumulator_verdict(&frames),
            BootstrapEpochAccumulatorVerdict::Accepted
        );
        let accumulated = accumulate_bootstrap_epoch_frames(&frames).expect("accepted epoch");
        assert_eq!(accumulated.prior_frames.len(), 40);
        assert!(!accumulated.final_manifest_frame.is_empty());
        assert!(!accumulated.final_manifest_payload.is_empty());
        assert_ne!(accumulated.final_manifest_sha256.0, [0; 32]);
    }

    #[test]
    fn bootstrap_epoch_accumulator_rejects_too_few_manifest_members() {
        let mut prior = bootstrap_epoch_prior_frames();
        bootstrap_epoch_remove_first(&mut prior, "CampaignManifestMember");
        assert_bootstrap_epoch_rejection(
            &bootstrap_epoch_with_prior(prior, |_| {}),
            BootstrapEpochRejectionCode::ManifestMemberCountBelowMinimum,
        );
    }

    #[test]
    fn bootstrap_epoch_accumulator_rejects_too_many_manifest_members() {
        let mut prior = bootstrap_epoch_prior_frames();
        bootstrap_epoch_insert_before(
            &mut prior,
            "PreMarkerAuthorityBundle",
            "manifest-artifact",
            1,
        );
        assert_bootstrap_epoch_rejection(
            &bootstrap_epoch_with_prior(prior, |_| {}),
            BootstrapEpochRejectionCode::ManifestMemberCountAboveMaximum,
        );
    }

    #[test]
    fn bootstrap_epoch_accumulator_rejects_roster_below_minimum() {
        let mut prior = bootstrap_epoch_prior_frames();
        bootstrap_epoch_remove_first(&mut prior, "RosterRecord");
        assert_bootstrap_epoch_rejection(
            &bootstrap_epoch_with_prior(prior, |_| {}),
            BootstrapEpochRejectionCode::RosterCountBelowMinimum,
        );
    }

    #[test]
    fn bootstrap_epoch_accumulator_rejects_roster_above_maximum() {
        let mut prior = bootstrap_epoch_prior_frames();
        bootstrap_epoch_insert_before(&mut prior, "EnrollmentStatusRecord", "roster", 4);
        assert_bootstrap_epoch_rejection(
            &bootstrap_epoch_with_prior(prior, |_| {}),
            BootstrapEpochRejectionCode::RosterCountAboveMaximum,
        );
    }

    #[test]
    fn bootstrap_epoch_accumulator_rejects_status_below_minimum() {
        let mut prior = bootstrap_epoch_prior_frames();
        bootstrap_epoch_remove_first(&mut prior, "EnrollmentStatusRecord");
        assert_bootstrap_epoch_rejection(
            &bootstrap_epoch_with_prior(prior, |_| {}),
            BootstrapEpochRejectionCode::StatusCountBelowMinimum,
        );
    }

    #[test]
    fn bootstrap_epoch_accumulator_rejects_status_above_maximum() {
        let mut prior = bootstrap_epoch_prior_frames();
        bootstrap_epoch_insert_before(&mut prior, "TokenRequestObservation", "status", 7);
        assert_bootstrap_epoch_rejection(
            &bootstrap_epoch_with_prior(prior, |_| {}),
            BootstrapEpochRejectionCode::StatusCountAboveMaximum,
        );
    }

    #[test]
    fn bootstrap_epoch_accumulator_rejects_ead_below_exact_count() {
        let mut prior = bootstrap_epoch_prior_frames();
        bootstrap_epoch_remove_first(&mut prior, "TokenRequestObservation");
        assert_bootstrap_epoch_rejection(
            &bootstrap_epoch_with_prior(prior, |_| {}),
            BootstrapEpochRejectionCode::EadCountBelowMinimum,
        );
    }

    #[test]
    fn bootstrap_epoch_accumulator_rejects_ead_above_exact_count() {
        let mut prior = bootstrap_epoch_prior_frames();
        bootstrap_epoch_insert_before(&mut prior, "VolumeEnrollmentHead", "t12", 1);
        assert_bootstrap_epoch_rejection(
            &bootstrap_epoch_with_prior(prior, |_| {}),
            BootstrapEpochRejectionCode::EadCountAboveMaximum,
        );
    }

    #[test]
    fn bootstrap_epoch_accumulator_rejects_volume_heads_below_minimum() {
        let mut prior = bootstrap_epoch_prior_frames();
        bootstrap_epoch_remove_first(&mut prior, "VolumeEnrollmentHead");
        assert_bootstrap_epoch_rejection(
            &bootstrap_epoch_with_prior(prior, |_| {}),
            BootstrapEpochRejectionCode::VolumeHeadCountBelowMinimum,
        );
    }

    #[test]
    fn bootstrap_epoch_accumulator_rejects_volume_heads_above_maximum() {
        let mut prior = bootstrap_epoch_prior_frames();
        bootstrap_epoch_insert_before(&mut prior, "RuntimeObservation", "volume", 16);
        assert_bootstrap_epoch_rejection(
            &bootstrap_epoch_with_prior(prior, |_| {}),
            BootstrapEpochRejectionCode::VolumeHeadCountAboveMaximum,
        );
    }

    #[test]
    fn bootstrap_epoch_accumulator_rejects_runtime_observations_below_exact_count() {
        let mut prior = bootstrap_epoch_prior_frames();
        bootstrap_epoch_remove_first(&mut prior, "RuntimeObservation");
        assert_bootstrap_epoch_rejection(
            &bootstrap_epoch_with_prior(prior, |_| {}),
            BootstrapEpochRejectionCode::RuntimeObservationCountBelowMinimum,
        );
    }

    #[test]
    fn bootstrap_epoch_accumulator_rejects_runtime_observations_above_exact_count() {
        let mut prior = bootstrap_epoch_prior_frames();
        bootstrap_epoch_insert_before(&mut prior, "PreLockSessionHello", "runtime", 1);
        assert_bootstrap_epoch_rejection(
            &bootstrap_epoch_with_prior(prior, |_| {}),
            BootstrapEpochRejectionCode::RuntimeObservationCountAboveMaximum,
        );
    }

    #[test]
    fn bootstrap_epoch_accumulator_rejects_missing_fixed_frames() {
        for frame_kind in [
            "PreMarkerAuthorityBundle",
            "PreLockSessionHello",
            "HostBootstrapBranchWitness",
        ] {
            let mut prior = bootstrap_epoch_prior_frames();
            bootstrap_epoch_remove_first(&mut prior, frame_kind);
            assert_bootstrap_epoch_rejection(
                &bootstrap_epoch_with_prior(prior, |_| {}),
                BootstrapEpochRejectionCode::FixedFrameCountMismatch,
            );
        }
    }

    #[test]
    fn bootstrap_epoch_accumulator_rejects_every_phase_boundary_reorder() {
        let baseline = bootstrap_epoch_prior_frames();
        let boundary_indexes: Vec<usize> = baseline
            .windows(2)
            .enumerate()
            .filter_map(|(index, pair)| {
                let left_kind = bootstrap_epoch_test_frame_kind(&pair[0]);
                let right_kind = bootstrap_epoch_test_frame_kind(&pair[1]);
                let left = bootstrap_epoch_frame_class(&left_kind)?;
                let right = bootstrap_epoch_frame_class(&right_kind)?;
                (left != right).then_some(index)
            })
            .collect();
        assert_eq!(boundary_indexes.len(), 8);
        for index in boundary_indexes {
            let mut prior = baseline.clone();
            prior.swap(index, index + 1);
            assert_bootstrap_epoch_rejection(
                &bootstrap_epoch_with_prior(prior, |_| {}),
                BootstrapEpochRejectionCode::FrameOrderMismatch,
            );
        }
    }

    #[test]
    fn bootstrap_epoch_accumulator_rejects_every_ead_reorder() {
        let baseline = bootstrap_epoch_prior_frames();
        let ead_indexes: Vec<usize> = baseline
            .iter()
            .enumerate()
            .filter_map(|(index, bytes)| {
                let kind = bootstrap_epoch_test_frame_kind(bytes);
                EAD_FRAME_ORDER.contains(&kind.as_str()).then_some(index)
            })
            .collect();
        assert_eq!(ead_indexes.len(), 12);
        for pair in ead_indexes.windows(2) {
            let mut prior = baseline.clone();
            prior.swap(pair[0], pair[1]);
            assert_bootstrap_epoch_rejection(
                &bootstrap_epoch_with_prior(prior, |_| {}),
                BootstrapEpochRejectionCode::EadOrderMismatch,
            );
        }
    }

    #[test]
    fn bootstrap_epoch_accumulator_rejects_manifest_count_field_mismatch() {
        for field in ["rosterRecordCount", "statusRecordCount", "volumeHeadCount"] {
            let frames = bootstrap_epoch_with_prior(bootstrap_epoch_prior_frames(), |manifest| {
                let value = manifest[field].as_u64().expect("count field");
                manifest.insert(field.to_owned(), (value + 1).into());
            });
            assert_bootstrap_epoch_rejection(
                &frames,
                BootstrapEpochRejectionCode::ManifestCountFieldMismatch,
            );
        }
    }

    #[test]
    fn bootstrap_epoch_accumulator_rejects_projection_arithmetic() {
        let frames = bootstrap_epoch_with_prior(bootstrap_epoch_prior_frames(), |manifest| {
            manifest.insert("projectionCount".to_owned(), 15_u64.into());
        });
        assert_bootstrap_epoch_rejection(
            &frames,
            BootstrapEpochRejectionCode::ProjectionCountMismatch,
        );
    }

    #[test]
    fn bootstrap_epoch_accumulator_rejects_epoch_frame_count_mismatch() {
        let frames = bootstrap_epoch_with_prior(bootstrap_epoch_prior_frames(), |manifest| {
            manifest.insert("epochFrameCount".to_owned(), 40_u64.into());
        });
        assert_bootstrap_epoch_rejection(
            &frames,
            BootstrapEpochRejectionCode::EpochFrameCountMismatch,
        );
    }

    #[test]
    fn bootstrap_epoch_accumulator_rejects_inbound_frame_arithmetic() {
        let frames = bootstrap_epoch_with_prior(bootstrap_epoch_prior_frames(), |manifest| {
            manifest.insert("connectionInboundFrameCount".to_owned(), 41_u64.into());
        });
        assert_bootstrap_epoch_rejection(
            &frames,
            BootstrapEpochRejectionCode::ConnectionInboundFrameCountMismatch,
        );
    }

    fn assert_bootstrap_epoch_vector_mismatch(field: &str, expected: BootstrapEpochRejectionCode) {
        let frames = bootstrap_epoch_with_prior(bootstrap_epoch_prior_frames(), |manifest| {
            manifest.insert(field.to_owned(), "11".repeat(32).into());
        });
        assert_bootstrap_epoch_rejection(&frames, expected);
    }

    #[test]
    fn bootstrap_epoch_accumulator_names_manifest_vector_mismatch() {
        assert_bootstrap_epoch_vector_mismatch(
            "manifestMemberVectorSha256",
            BootstrapEpochRejectionCode::ManifestMemberVectorMismatch,
        );
    }

    #[test]
    fn bootstrap_epoch_accumulator_names_roster_vector_mismatch() {
        assert_bootstrap_epoch_vector_mismatch(
            "rosterVectorSha256",
            BootstrapEpochRejectionCode::RosterVectorMismatch,
        );
    }

    #[test]
    fn bootstrap_epoch_accumulator_names_status_vector_mismatch() {
        assert_bootstrap_epoch_vector_mismatch(
            "statusVectorSha256",
            BootstrapEpochRejectionCode::StatusVectorMismatch,
        );
    }

    #[test]
    fn bootstrap_epoch_accumulator_names_ead_vector_mismatch() {
        assert_bootstrap_epoch_vector_mismatch(
            "eadVectorSha256",
            BootstrapEpochRejectionCode::EadVectorMismatch,
        );
    }

    #[test]
    fn bootstrap_epoch_accumulator_names_volume_head_vector_mismatch() {
        assert_bootstrap_epoch_vector_mismatch(
            "volumeHeadVectorSha256",
            BootstrapEpochRejectionCode::VolumeHeadVectorMismatch,
        );
    }

    #[test]
    fn bootstrap_epoch_accumulator_names_bootstrap_frame_vector_mismatch() {
        assert_bootstrap_epoch_vector_mismatch(
            "bootstrapFrameVectorSha256",
            BootstrapEpochRejectionCode::BootstrapFrameVectorMismatch,
        );
    }

    #[test]
    fn bootstrap_epoch_accumulator_rejects_successor_frames() {
        for successor in [bootstrap_epoch_fixture("runtime"), b"not-json".to_vec()] {
            let mut frames = bootstrap_epoch_valid_frames();
            frames.push(successor);
            assert_bootstrap_epoch_rejection(&frames, BootstrapEpochRejectionCode::SuccessorFrame);
        }
    }

    #[test]
    fn bootstrap_epoch_accumulator_rejects_a_manifest_own_digest() {
        let frames = bootstrap_epoch_with_prior(bootstrap_epoch_prior_frames(), |manifest| {
            manifest.insert(
                "bootstrapEpochManifestSha256".to_owned(),
                "11".repeat(32).into(),
            );
        });
        assert_bootstrap_epoch_rejection(&frames, BootstrapEpochRejectionCode::ManifestOwnDigest);
    }

    #[test]
    fn bootstrap_epoch_accumulator_rejects_a_manifest_future_digest() {
        let frames = bootstrap_epoch_with_prior(bootstrap_epoch_prior_frames(), |manifest| {
            manifest.insert("successorFrameSha256".to_owned(), "11".repeat(32).into());
        });
        assert_bootstrap_epoch_rejection(
            &frames,
            BootstrapEpochRejectionCode::ManifestFutureDigest,
        );
    }

    #[test]
    fn bootstrap_epoch_accumulator_requires_a_terminal_manifest() {
        assert_bootstrap_epoch_rejection(
            &bootstrap_epoch_prior_frames(),
            BootstrapEpochRejectionCode::TerminalManifestMissing,
        );
    }
}
