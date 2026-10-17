//! Kernel-backed trust roots for the production v3 authority sidecar.
//!
//! Construction starts from a verified Store directory and kernel descriptors. Caller-supplied
//! keyrings, paths, clocks, and replay summaries cannot be converted into these capabilities.

/// The authority recovery walk builds a plan and carries genesis or replacement starts to
/// `AuthorityReady`. Eleven helper or metadata definitions remain unreachable through production
/// success and error paths, so this module temporarily allows them as unused.
/// `authority-reachability-baseline.txt` lists the exact definitions and fails when that set grows or
/// shrinks.
#[allow(dead_code)]
#[path = "aimock_v3_recovery_compiler.rs"]
mod recovery_compiler;

#[path = "aimock_v3_authority/freshness_lease.rs"]
mod freshness_lease;

use std::collections::{BTreeMap, BTreeSet};

use std::ffi::CString;

use std::fs::File;

use std::io::{Read, Seek, SeekFrom, Write};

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
    AUDIT_JOURNAL_ID, AUTHORITY_JOURNAL_ID, BuiltPreRecoveryInventoryRootForParity,
    COMMAND_JOURNAL_ID, DIRECTORY_FILE_TYPE, DescriptorReplaySnapshot, EPISODE_JOURNAL_ID,
    FILE_TYPE_MASK, MAX_COMMAND_BUNDLE_BYTES, MAX_PROVIDER_BODY_BYTES, NativeStoreJournal,
    PreRecoveryEmbeddedInventoryCategorySizes, PreRecoveryInventoryCategoryForParity,
    PreRecoveryInventoryContentScanBudgetForParity, PreRecoveryInventoryScopeForParity,
    PreRecoveryPhysicalInventoryObservationForParity, REGULAR_FILE_TYPE,
    RetainedStoreReplayEntryForParity, StoreAppendReceipt, SuppliedPublicKey,
    SuppliedPublicKeyVector, V3Schema, VerifiedStoreDirectory, ZERO_SHA256,
    build_pre_recovery_journal_inventory_root_for_parity,
    build_pre_recovery_physical_inventory_root_for_parity, canonicalize_v3_bytes,
    encode_native_store_frame_v3, enforce_pre_recovery_embedded_inventory_cap_for_parity,
    parse_v3_artifact_for_parity, signed_control_preimage_v3,
    verify_dual_signer_envelope_against_supplied_keys,
    verify_single_signer_envelope_against_supplied_keys,
};

use crate::authority_probe::{
    AuthorityLifecyclePhase as LifecyclePhase, LiveAuthorityLifecyclePhase,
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

const RECEIVER_KEY_PUBLICATION_SCHEMA: &str = "chaos.aimock-receiver-key-publication/v1";

const RECEIVER_KEY_POSSESSION_DOMAIN: &str = "cortexkit-chaos-aimock-receiver-key-possession/v1";

const MAX_LIFECYCLE_BYTES: usize = 1024 * 1024;

const SPKI_PREFIX: &[u8] = &[
    0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00,
];

const LOCAL_PROVISIONING_ANCHOR_PATH: &str =
    "/var/lib/cortexkit-chaos/host-promotion-provisioning-anchor.json";

const MAX_LOCAL_PROVISIONING_ANCHOR_BYTES: usize = 8 * 1024;

const LOCAL_ACTIVE_CAMPAIGN_MARKER_PATH: &str = "/var/lib/cortexkit-chaos/active-campaign.json";

const MAX_LOCAL_ACTIVE_CAMPAIGN_MARKER_BYTES: usize = 1024 * 1024;

const ADMISSION_AUTHORITY_STREAM_PATH: &str =
    "/var/lib/cortexkit-chaos/admission-authority.v2.jsonl";

const ADMISSION_AUTHORITY_LEDGER_FILE: &str = "admission-authority.v2.jsonl";

const ADMISSION_AUTHORITY_SOURCE_ID: &str = "chaos-admission-authority";

const MAX_ADMISSION_AUTHORITY_SIGNED_FRAME_BYTES: usize = 256 * 1024;

const MAX_HOST_PROMOTION_AUTHORITY_BYTES: usize = 256 * 1024;

const MAX_LONG_LIVED_ENROLLMENT_RECIPE_BYTES: usize = 64 * 1024;

const LOCAL_SIDECAR_SIGNING_KEY_DIRECTORY_PATH: &str =
    "/var/lib/cortexkit-chaos/sidecar-anchor-signing-key";

const SIDECAR_SIGNING_KEY_BUNDLE_ENTRY: &str = "public-bundle.v1.json";

const SIDECAR_SIGNING_KEY_SECRET_ENTRY: &str = "secret.seed";

const SIDECAR_SIGNING_KEY_BUNDLE_SCHEMA: &str = "chaos.sidecar-anchor-signing-key-bundle/v1";

const SIDECAR_SIGNING_KEY_BUNDLE_SIGNATURE_DOMAIN: &str =
    "cortexkit-chaos-aimock-sidecar-anchor-signing-key-bundle-provisioner/v1";

const SIDECAR_SIGNING_KEY_SUPERSESSION_PROVENANCE_DOMAIN: &str =
    "cortexkit-chaos-aimock-sidecar-anchor-signing-key-supersession-provenance/v1";

const SIDECAR_SIGNING_KEY_REVOCATION_PROVENANCE_DOMAIN: &str =
    "cortexkit-chaos-aimock-sidecar-anchor-signing-key-revocation-provenance/v1";

const MAX_SIDECAR_SIGNING_KEY_BUNDLE_BYTES: usize = 64 * 1024;

const SIDECAR_SIGNING_KEY_SECRET_BYTES: usize = 32;

const SIDECAR_UID: u32 = 65_532;

const SIDECAR_GID: u32 = 65_532;

const MAX_HOST_PROMOTION_LEDGER_RECEIPT_BYTES: usize = 4 * 1024;

const MAX_HOST_PROMOTION_LEDGER_HEAD_BYTES: usize = 1024;

const HOST_PROMOTION_LEDGER_FILE_IDENTITY_DIGEST_DOMAIN: &str =
    "cortexkit-chaos-host-promotion-ledger-file-identity-digest/v2";

const HOST_PROMOTION_LEDGER_HEAD_DIGEST_DOMAIN: &str =
    "cortexkit-chaos-host-promotion-ledger-head-digest/v2";

const HOST_PROMOTION_ENROLLMENT_RECORD_DIGEST_DOMAIN: &str =
    "cortexkit-chaos-host-promotion-enrollment-record-digest/v2";

const RUNNER_LEDGER_FILE_IDENTITY_DIGEST_DOMAIN: &str =
    "cortexkit-chaos-runner-ledger-file-identity-digest/v2";

const RUNNER_LEDGER_HEAD_DIGEST_DOMAIN: &str = "cortexkit-chaos-runner-ledger-head-digest/v2";

const RUNNER_DURABLE_RECORD_DIGEST_DOMAIN: &str = "cortexkit-chaos-runner-durable-record-digest/v2";

const ADMISSION_AUTHORITY_FILE_IDENTITY_DIGEST_DOMAIN: &str =
    "cortexkit-chaos-admission-authority-file-identity-digest/v2";

const ADMISSION_AUTHORITY_HEAD_DIGEST_DOMAIN: &str =
    "cortexkit-chaos-admission-authority-head-digest/v2";

const ADMISSION_AUTHORITY_RECORD_DIGEST_DOMAIN: &str =
    "cortexkit-chaos-admission-authority-record-digest/v2";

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

const HOST_PROMOTION_ADMISSION_AUTHORITY_KEY_POP_DOMAIN: &str =
    "cortexkit-chaos-host-promotion-admission-authority-key-pop/v2";

const CAMPAIGN_PROMOTION_INTENT_DIGEST_DOMAIN: &str =
    "cortexkit-chaos-campaign-promotion-intent-digest/v2";

const EXCLUSIVE_HOST_PROMOTION_LEASE_DIGEST_DOMAIN: &str =
    "cortexkit-chaos-host-promotion-exclusive-lease-digest/v2";

const HOST_PROMOTION_WITNESS_DIGEST_DOMAIN: &str =
    "cortexkit-chaos-host-promotion-witness-digest/v2";

const HOST_PROMOTION_RUNNER_WITNESS_SIGNATURE_DOMAIN: &str =
    "cortexkit-chaos-host-promotion-runner-witness/v2";

const HOST_PROMOTION_HOST_WITNESS_SIGNATURE_DOMAIN: &str =
    "cortexkit-chaos-host-promotion-host-witness/v2";

const PROVISIONER_KEY_DIGEST_DOMAIN: &str =
    "cortexkit-chaos-host-promotion-provisioner-key-digest/v2";

const PROVISIONING_ANCHOR_DIGEST_DOMAIN: &str =
    "cortexkit-chaos-host-promotion-provisioning-anchor-digest/v2";

const ADMITTED_CAMPAIGN_LIFECYCLE_SCHEMA: &str = include_str!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../src/chaos/schema/campaign-lifecycle.v1.schema.json"
));

const HOST_PROMOTION_PROVISIONING_ANCHOR_SCHEMA: &str = include_str!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../src/chaos/schema/aimock-bootstrap-v2/host-promotion-provisioning-anchor.v2.schema.json"
));

const HOST_PROMOTION_AUTHORITY_SCHEMA: &str = include_str!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../src/chaos/schema/aimock-bootstrap-v2/host-promotion-authority.v2.schema.json"
));

const HOST_PROMOTION_WITNESS_SCHEMA: &str = include_str!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../src/chaos/schema/aimock-bootstrap-v2/host-promotion-witness.v2.schema.json"
));

const CAMPAIGN_PROMOTION_INTENT_SCHEMA: &str = include_str!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../src/chaos/schema/aimock-bootstrap-v2/campaign-promotion-intent.v2.schema.json"
));

const EXCLUSIVE_HOST_PROMOTION_LEASE_SCHEMA: &str = include_str!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../src/chaos/schema/aimock-bootstrap-v2/exclusive-host-promotion-lease.v2.schema.json"
));

/// Maximum decoded byte length of a CampaignPromotionIntentV2 (its 16 KiB schema cap).
const MAX_CAMPAIGN_PROMOTION_INTENT_BYTES: usize = 16 * 1024;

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

const VOLUME_ENROLLMENT_HEAD_SCHEMA: &str = include_str!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../src/chaos/schema/aimock-volume-enrollment-head.v1.schema.json"
));

const ARTIFACT_MANIFEST_SCHEMA: &str = include_str!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../src/chaos/schema/artifact-manifest.v1.schema.json"
));

const CAMPAIGN_PROVENANCE_ADMISSION_SCHEMA: &str = include_str!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../src/chaos/schema/campaign-provenance-admission.v1.schema.json"
));

const CHECKOUT_RECORD_SCHEMA: &str = include_str!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../src/chaos/schema/checkout-record.v1.schema.json"
));

const HOST_WITNESS_MANIFEST_SCHEMA: &str = include_str!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../src/chaos/schema/aimock-bootstrap-v2/host-witness-manifest.v2.schema.json"
));

const NETWORK_ALLOWLIST_SCHEMA: &str = include_str!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../src/chaos/schema/network-allowlist.v1.schema.json"
));

const NETWORK_COMPILER_INPUT_SCHEMA: &str = include_str!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../src/chaos/schema/network-compiler-input.v1.schema.json"
));

const NETWORK_FORBIDDEN_SCHEMA: &str = include_str!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../src/chaos/schema/network-forbidden.v1.schema.json"
));

const RELEASE_MANIFEST_SCHEMA: &str = include_str!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../src/chaos/schema/release-manifest.v1.schema.json"
));

const RUNTIME_IMAGE_POLICY_SCHEMA: &str = include_str!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../src/chaos/schema/runtime-image-policy.v1.schema.json"
));

const SCENARIO_CATALOG_SCHEMA: &str = include_str!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../src/chaos/schema/scenario-catalog.v1.schema.json"
));

const SOURCE_LOCK_SCHEMA: &str = include_str!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../src/chaos/schema/source-lock.v1.schema.json"
));

const WORKLOAD_CATALOG_SCHEMA: &str = include_str!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../src/chaos/schema/workload-catalog.v1.schema.json"
));

const ADMISSION_AUTHORITY_RECORD_SCHEMA: &str = include_str!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../src/chaos/schema/aimock-bootstrap-v2/admission-authority-record.v2.schema.json"
));

const BOOTSTRAP_TRUST_STATUS_RECIPE_SCHEMA: &str = include_str!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../src/chaos/schema/aimock-bootstrap-v2/bootstrap-trust-status-recipe.v2.schema.json"
));

const BOOTSTRAP_RUNNER_ENROLLMENT_RECIPE_SCHEMA: &str = include_str!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../src/chaos/schema/aimock-bootstrap-v2/bootstrap-runner-enrollment-recipe.v2.schema.json"
));

const BOOTSTRAP_HOST_WITNESS_ENROLLMENT_RECIPE_SCHEMA: &str = include_str!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../src/chaos/schema/aimock-bootstrap-v2/bootstrap-host-witness-enrollment-recipe.v2.schema.json"
));

const BOOTSTRAP_VERIFIER_ENROLLMENT_RECIPE_SCHEMA: &str = include_str!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../src/chaos/schema/aimock-bootstrap-v2/bootstrap-executor-admission-verifier-enrollment-recipe.v2.schema.json"
));

const ENROLLMENT_ROLE_POP_SCHEMA: &str = include_str!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../src/chaos/schema/aimock-bootstrap-v2/enrollment-role-proof-of-possession.v2.schema.json"
));

const ADMISSION_AUTHORITY_SIGNED_FRAME_SCHEMA: &str = include_str!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../src/chaos/schema/aimock-bootstrap-v2/admission-authority-signed-frame.v2.schema.json"
));

const ADMISSION_CONTROL_ACTION_RECIPE_SCHEMA: &str = include_str!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../src/chaos/schema/aimock-bootstrap-v2/admission-control-action-recipe.v2.schema.json"
));

const MAX_BOOTSTRAP_STATUS_CARRIER_BYTES: usize = 262_144;

const STATUS_RECIPE_DIGEST_DOMAIN: &str = "cortexkit-chaos-bootstrap-trust-status-recipe-digest/v2";

const STATUS_SIGNATURE_DOMAIN: &str = "cortexkit-chaos-bootstrap-trust-status/v2";

const RUNNER_ENROLLMENT_RECIPE_DIGEST_DOMAIN: &str =
    "cortexkit-chaos-bootstrap-runner-enrollment-recipe-digest/v2";

const RUNNER_ENROLLMENT_SIGNATURE_DOMAIN: &str = "cortexkit-chaos-bootstrap-runner-enrollment/v2";

const RUNNER_ENROLLMENT_POP_SIGNATURE_DOMAIN: &str =
    "cortexkit-chaos-bootstrap-runner-enrollment-pop/v2";

const HOST_WITNESS_ENROLLMENT_RECIPE_DIGEST_DOMAIN: &str =
    "cortexkit-chaos-bootstrap-host-witness-enrollment-recipe-digest/v2";

const HOST_WITNESS_ENROLLMENT_SIGNATURE_DOMAIN: &str =
    "cortexkit-chaos-bootstrap-host-witness-enrollment/v2";

const HOST_WITNESS_ENROLLMENT_POP_SIGNATURE_DOMAIN: &str =
    "cortexkit-chaos-bootstrap-host-witness-enrollment-pop/v2";

const VERIFIER_ENROLLMENT_RECIPE_DIGEST_DOMAIN: &str =
    "cortexkit-chaos-bootstrap-executor-admission-verifier-enrollment-recipe-digest/v2";

const VERIFIER_ENROLLMENT_SIGNATURE_DOMAIN: &str =
    "cortexkit-chaos-bootstrap-executor-admission-verifier-enrollment/v2";

const VERIFIER_ENROLLMENT_POP_SIGNATURE_DOMAIN: &str =
    "cortexkit-chaos-bootstrap-executor-admission-verifier-enrollment-pop/v2";

const ENROLLMENT_ROLE_POP_DIGEST_DOMAIN: &str =
    "cortexkit-chaos-bootstrap-enrollment-role-pop-digest/v2";

const ADMISSION_CONTROL_ACTION_RECIPE_DIGEST_DOMAIN: &str =
    "cortexkit-chaos-admission-control-action-recipe-digest/v2";

const TOKEN_REQUEST_OBSERVATION_SCHEMA: &str = include_str!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../src/chaos/schema/aimock-bootstrap-v2/tokenrequest-response-observation.v2.schema.json"
));

const CREDENTIALLESS_ATTESTATION_SCHEMA: &str = include_str!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../src/chaos/schema/aimock-bootstrap-v2/credentialless-executor-attestation.v2.schema.json"
));

const EXECUTOR_EPOCH_ADMISSION_SCHEMA: &str = include_str!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../src/chaos/schema/aimock-bootstrap-v2/executor-epoch-admission-recipe.v2.schema.json"
));

const PRE_LEASE_EVIDENCE_SCHEMA: &str = include_str!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../src/chaos/schema/aimock-bootstrap-v2/executor-pre-lease-admission-evidence.v2.schema.json"
));

const CREDENTIAL_LEASE_ISSUED_SCHEMA: &str = include_str!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../src/chaos/schema/aimock-bootstrap-v2/credential-unseal-lease-issued.v2.schema.json"
));

#[cfg(test)]
const CREDENTIAL_LEASE_ISSUED_RECIPE_FIXTURE: &str = include_str!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../fixtures/chaos-wire/bootstrap-v2-schema/credential-unseal-lease-issued-recipe.v2.valid.json"
));

#[cfg(test)]
const CREDENTIAL_LEASE_CONSUMED_RECIPE_FIXTURE: &str = include_str!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../fixtures/chaos-wire/bootstrap-v2-schema/credential-unseal-lease-consumed-recipe.v2.valid.json"
));

#[cfg(test)]
const CREDENTIAL_RECEIVE_RELEASED_RECIPE_FIXTURE: &str = include_str!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../fixtures/chaos-wire/bootstrap-v2-schema/credential-receive-released-recipe.v2.valid.json"
));

const CREDENTIAL_LEASE_ISSUED_RECIPE_SCHEMA: &str = include_str!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../src/chaos/schema/aimock-bootstrap-v2/credential-unseal-lease-issued-recipe.v2.schema.json"
));

const CREDENTIAL_LEASE_CONSUMED_SCHEMA: &str = include_str!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../src/chaos/schema/aimock-bootstrap-v2/credential-unseal-lease-consumed.v2.schema.json"
));

const CREDENTIAL_LEASE_CONSUMED_RECIPE_SCHEMA: &str = include_str!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../src/chaos/schema/aimock-bootstrap-v2/credential-unseal-lease-consumed-recipe.v2.schema.json"
));

const CREDENTIAL_RECEIVE_RELEASED_SCHEMA: &str = include_str!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../src/chaos/schema/aimock-bootstrap-v2/credential-receive-released.v2.schema.json"
));

const CREDENTIAL_RECEIVE_RELEASED_RECIPE_SCHEMA: &str = include_str!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../src/chaos/schema/aimock-bootstrap-v2/credential-receive-released-recipe.v2.schema.json"
));

const SECRET_FREE_DELIVERY_RECEIPT_SCHEMA: &str = include_str!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../src/chaos/schema/aimock-bootstrap-v2/secret-free-delivery-receipt.v2.schema.json"
));

const POST_RELEASE_EVIDENCE_SCHEMA: &str = include_str!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../src/chaos/schema/aimock-bootstrap-v2/executor-post-release-evidence.v2.schema.json"
));

const EAD_DURABLE_DECISION_SCHEMA: &str = include_str!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../src/chaos/schema/aimock-bootstrap-v2/ead-durable-decision-recipe.v2.schema.json"
));

const EXECUTOR_ADMISSION_PROOF_SCHEMA: &str = include_str!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../src/chaos/schema/aimock-bootstrap-v2/executor-admission-proof.v2.schema.json"
));

const CAMPAIGN_ADMITTED_SCHEMA: &str = include_str!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../src/chaos/schema/aimock-bootstrap-v2/campaign-admitted-recipe.v2.schema.json"
));

const RUNTIME_PROCESS_OBSERVATION_SCHEMA: &str = include_str!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../src/chaos/schema/aimock-bootstrap-v2/runtime-process-observation.v2.schema.json"
));

const HOST_BOOTSTRAP_BRANCH_WITNESS_SCHEMA: &str = include_str!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../src/chaos/schema/aimock-bootstrap-v2/host-bootstrap-branch-witness.v2.schema.json"
));

fn failure(message: impl Into<String>) -> WireError {
    WireError(message.into())
}

fn widen_to_u64(value: impl Into<u64>) -> u64 {
    value.into()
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
    algorithm: String,
    spki_der: Vec<u8>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum TrustedBootstrapKeyMaterialRejection {
    UnsupportedAlgorithm,
    MalformedEd25519Spki,
    WeakEd25519Key,
    MalformedP256Spki,
    MalformedRsaSpki,
    RsaModulusBelow3072Bits,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum TrustedBootstrapSignatureRejection {
    MalformedTrustedKey(TrustedBootstrapKeyMaterialRejection),
    MalformedEd25519Signature,
    Ed25519VerificationFailed,
    MalformedP256Signature,
    P256SignatureNotStrictDer,
    P256SignatureHighS,
    P256VerificationFailed,
    MalformedRsaPssSignature,
    RsaPssSaltLengthMismatch,
    RsaPssVerificationFailed,
}

fn validate_trusted_bootstrap_key_material(
    algorithm: &str,
    spki_der: &[u8],
) -> Result<(), TrustedBootstrapKeyMaterialRejection> {
    match algorithm {
        "Ed25519" => {
            let ed25519_public_key: [u8; 32] = spki_der
                .strip_prefix(SPKI_PREFIX)
                .and_then(|bytes| bytes.try_into().ok())
                .ok_or(TrustedBootstrapKeyMaterialRejection::MalformedEd25519Spki)?;
            let key = VerifyingKey::from_bytes(&ed25519_public_key)
                .map_err(|_| TrustedBootstrapKeyMaterialRejection::MalformedEd25519Spki)?;
            if key.is_weak() {
                return Err(TrustedBootstrapKeyMaterialRejection::WeakEd25519Key);
            }
            Ok(())
        }
        "EcdsaP256Sha256LowS" => P256VerifyingKey::from_public_key_der(spki_der)
            .map(|_| ())
            .map_err(|_| TrustedBootstrapKeyMaterialRejection::MalformedP256Spki),
        "RsaPssSha256Salt32" => {
            let key = RsaPublicKey::from_public_key_der(spki_der)
                .map_err(|_| TrustedBootstrapKeyMaterialRejection::MalformedRsaSpki)?;
            if key.n().bits() < 3072 {
                return Err(TrustedBootstrapKeyMaterialRejection::RsaModulusBelow3072Bits);
            }
            Ok(())
        }
        _ => Err(TrustedBootstrapKeyMaterialRejection::UnsupportedAlgorithm),
    }
}

fn trusted_bootstrap_key_from_parts(
    role: &str,
    key_id: &str,
    spki_sha256: &str,
    algorithm: &str,
    spki_der: Vec<u8>,
) -> Result<TrustedBootstrapKey, TrustedBootstrapKeyMaterialRejection> {
    validate_trusted_bootstrap_key_material(algorithm, &spki_der)?;
    Ok(TrustedBootstrapKey {
        role: role.to_owned(),
        key_id: key_id.to_owned(),
        spki_sha256: spki_sha256.to_owned(),
        algorithm: algorithm.to_owned(),
        spki_der,
    })
}

fn verify_trusted_bootstrap_signature(
    key: &TrustedBootstrapKey,
    preimage: &[u8],
    signature_bytes: &[u8],
) -> Result<(), TrustedBootstrapSignatureRejection> {
    // All current constructors validate the key before storing it. Repeat that validation here so
    // a future constructor cannot bypass the check.
    validate_trusted_bootstrap_key_material(&key.algorithm, &key.spki_der)
        .map_err(TrustedBootstrapSignatureRejection::MalformedTrustedKey)?;
    // The validator accepts only the algorithms handled below, so the fallback is unreachable.
    match key.algorithm.as_str() {
        "Ed25519" => {
            let ed25519_public_key: [u8; 32] = key.spki_der[SPKI_PREFIX.len()..]
                .try_into()
                .expect("validated Ed25519 SPKI width");
            let verifying_key = VerifyingKey::from_bytes(&ed25519_public_key)
                .expect("validated Ed25519 verifying key");
            let signature = Signature::from_slice(signature_bytes)
                .map_err(|_| TrustedBootstrapSignatureRejection::MalformedEd25519Signature)?;
            verifying_key
                .verify(preimage, &signature)
                .map_err(|_| TrustedBootstrapSignatureRejection::Ed25519VerificationFailed)
        }
        "EcdsaP256Sha256LowS" => {
            let signature = parse_permissive_p256_der(signature_bytes)
                .ok_or(TrustedBootstrapSignatureRejection::MalformedP256Signature)?;
            if signature.to_der().as_bytes() != signature_bytes {
                return Err(TrustedBootstrapSignatureRejection::P256SignatureNotStrictDer);
            }
            if signature.normalize_s() != signature {
                return Err(TrustedBootstrapSignatureRejection::P256SignatureHighS);
            }
            P256VerifyingKey::from_public_key_der(&key.spki_der)
                .expect("validated P-256 SPKI")
                .verify(preimage, &signature)
                .map_err(|_| TrustedBootstrapSignatureRejection::P256VerificationFailed)
        }
        "RsaPssSha256Salt32" => {
            let public_key =
                RsaPublicKey::from_public_key_der(&key.spki_der).expect("validated RSA SPKI");
            let salt_length = rsa_pss_sha256_salt_length(&public_key, signature_bytes)
                .ok_or(TrustedBootstrapSignatureRejection::MalformedRsaPssSignature)?;
            let signature = RsaPssSignature::try_from(signature_bytes)
                .map_err(|_| TrustedBootstrapSignatureRejection::MalformedRsaPssSignature)?;
            RsaPssVerifyingKey::<Sha256Hasher>::new_with_salt_len(public_key, salt_length)
                .verify(preimage, &signature)
                .map_err(|_| TrustedBootstrapSignatureRejection::RsaPssVerificationFailed)?;
            if salt_length != 32 {
                return Err(TrustedBootstrapSignatureRejection::RsaPssSaltLengthMismatch);
            }
            Ok(())
        }
        _ => unreachable!("trusted bootstrap key algorithm was validated"),
    }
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
    HostPromotionAuthorityV2,
    "chaos.host-promotion-authority/v2"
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

schema_binding!(RunnerDurableRecordV2, "chaos.runner-durable-record/v2");

schema_binding!(
    AdmissionAuthorityRecordV2,
    "chaos.admission-authority-record/v2"
);

struct CanonicalBytesV2<Schema, Encoding, VerifiedProjection = ()> {
    bytes: Vec<u8>,
    verified_projection: VerifiedProjection,
    binding: PhantomData<(Schema, Encoding)>,
}

struct ProvisioningAnchorDescriptorRole;

struct VerifiedLocalProvisioningAnchorProjection;

struct VerifiedPreMarkerAuthorityBundleFrame;

struct VerifiedBootstrapEadFrame;

struct VerifiedBootstrapRuntimeObservation;

struct VerifiedPreLockSessionHelloProjection;

struct VerifiedBootstrapBranchWitnessProjection;

/// Descriptor metadata cannot prove content identity: an in-place rewrite can preserve file
/// identity and size while changing bytes. A local trust-root reader must retain the bytes it
/// actually read instead of re-reading the path later.
struct DescriptorObservationV2<Role> {
    bytes: Vec<u8>,
    role: PhantomData<Role>,
}

struct Sha256([u8; 32]);

impl Sha256 {
    fn to_hex(&self) -> String {
        hex::encode(self.0)
    }

    fn into_hex(self) -> String {
        self.to_hex()
    }
}

fn authority_signature_joins_enrolled_key(signature: &Value, key: &TrustedBootstrapKey) -> bool {
    signature.get("keyId").and_then(Value::as_str) == Some(key.key_id.as_str())
        && signature.get("spkiDerBase64").and_then(Value::as_str)
            == Some(BASE64.encode(&key.spki_der).as_str())
        && signature.get("spkiSha256").and_then(Value::as_str) == Some(key.spki_sha256.as_str())
        && signature.get("algorithm").and_then(Value::as_str) == Some(key.algorithm.as_str())
}

#[path = "aimock_v3_authority/verified_runner_carrier_ref.rs"]
mod verified_runner_carrier_ref;

#[cfg(test)]
use verified_runner_carrier_ref::RunnerCarrierRefV2;

use verified_runner_carrier_ref::resolve_runner_carrier;

#[path = "aimock_v3_authority/verified_admission_record_ref.rs"]
mod verified_admission_record_ref;

use verified_admission_record_ref::VerifiedAdmissionRecordRefV2;

use verified_admission_record_ref::resolve_admission_record;

#[path = "aimock_v3_authority/verified_pre_marker_authority.rs"]
mod verified_pre_marker_authority;

#[cfg(test)]
use verified_pre_marker_authority::{
    PreMarkerAuthorityBundleRejectionCode, VerifiedFenceRejectionCode,
    admission_authority_record_schema_error_for_test, verify_pre_marker_authority_test_frame,
};

use verified_pre_marker_authority::{
    PreMarkerAuthorityBundleV2, PreMarkerAuthorityVerificationRejection, VerifiedFence,
    verify_pre_marker_authority_bundle,
};

#[path = "aimock_v3_authority/verified_bounded_vectors.rs"]
mod verified_bounded_vectors;

use verified_bounded_vectors::{VerifiedBoundedVector, VerifiedBoundedVectorCardinalityRejection};

// This disabled compile probe deliberately bypasses `try_new`. Enabling it in this parent module
// must fail with E0451 because only the checked constructor can initialize the private field.
#[cfg(any())]
fn verified_bounded_vector_private_fields_compile_probe() -> VerifiedBoundedVector<(), 1, 4> {
    VerifiedBoundedVector { values: Vec::new() }
}

impl StatusCarrierAuthorityProjection {
    const fn carries_host_witness_enrollment(&self) -> bool {
        self.host_witness_enrollment
    }
}

// A disposable `cfg(all())` mutation must fail: the roster family cannot represent subject
// enrollment authority.
#[cfg(any())]
const ROSTER_HOST_WITNESS_ENROLLMENT_COMPILE_PROBE: RosterCarrierAuthorityProjection =
    RosterCarrierAuthorityProjection::HostWitnessEnrollment;

#[path = "aimock_v3_authority/verified_bootstrap_epoch.rs"]
mod verified_bootstrap_epoch;

use verified_bootstrap_epoch::VerifiedBootstrapEpoch;

use verified_bootstrap_epoch::project_verified_bootstrap_epoch;

// Enabling this intentionally invalid probe must fail with Rust error E0451 for accessing private
// fields. Because the probe is in the parent module rather than `verified_bootstrap_epoch`, sibling
// code cannot construct `VerifiedBootstrapEpoch` directly and must use the verified projection.
#[cfg(any())]
fn verified_bootstrap_epoch_private_fields_compile_probe() -> VerifiedBootstrapEpoch {
    VerifiedBootstrapEpoch {
        local_provisioning_anchor: todo!(),
        local_provisioning_anchor_descriptor: todo!(),
        accepted: todo!(),
        pre_marker_bundle_frame: todo!(),
        pre_marker_bundle_frame_sha256: todo!(),
        pre_marker_bundle: todo!(),
        verified_fence: todo!(),
        campaign_declared: todo!(),
        declared_lifecycle: todo!(),
        final_epoch_manifest_sha256: todo!(),
        manifest_members: todo!(),
        manifest_member_digests: todo!(),
        roster_carriers: todo!(),
        roster_carrier_digests: todo!(),
        status_carriers: todo!(),
        status_carrier_digests: todo!(),
        ead_frames: todo!(),
        ead_frame_digests: todo!(),
        volume_heads: todo!(),
        volume_head_digests: todo!(),
        durable_decision: todo!(),
        campaign_admitted: todo!(),
        campaign_lifecycle: todo!(),
        runtime_observations: todo!(),
        hello: todo!(),
        branch: todo!(),
    }
}

mod sidecar_authority;

mod sidecar_bootstrap_exchange;

pub(crate) use sidecar_authority::run_sidecar;

#[path = "aimock_v3_authority/verified_acceptance_artifacts.rs"]
mod verified_acceptance_artifacts;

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

#[path = "aimock_v3_authority/projected_authority_anchors.rs"]
mod projected_authority_anchors;

use projected_authority_anchors::VerifiedAuthorityAnchors;

use projected_authority_anchors::project_verified_authority_anchors;

// This disabled compile probe deliberately uses a direct struct literal. A disposable `cfg(all())`
// mutation must fail with E0451 because the fields are private, proving that code in this module
// must use the projection function instead.
#[cfg(any())]
fn verified_authority_anchors_private_fields_compile_probe() -> VerifiedAuthorityAnchors {
    VerifiedAuthorityAnchors {
        pre_lock_session_hello_bytes: Vec::new(),
        active_campaign_bytes: Vec::new(),
        host_witness_enrollment_bytes: Vec::new(),
        campaign_id: String::new(),
        scenario_id: String::new(),
        universe: 0,
        active_marker_digest: String::new(),
        admission_head_digest: String::new(),
        pvc_uid: String::new(),
        volume_handle: String::new(),
        volume_generation: 0,
        volume_enrollment_head_digest: String::new(),
        current_volume_head_payload_bytes: Vec::new(),
        connection_attempt_id: String::new(),
        connection_challenge: [0; 32],
        trusted_keys: Vec::new(),
    }
}

fn is_lower_hex_64(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

fn canonical_bytes(value: &Value) -> Result<Vec<u8>, WireError> {
    decode(value, "bytesBase64", 16 * 1024 * 1024)
}

include!("aimock_v3_authority/model.rs");

#[path = "aimock_v3_authority/provisioning.rs"]
mod provisioning;
use provisioning::*;

#[path = "aimock_v3_authority/enrollment.rs"]
mod enrollment;
use enrollment::*;

#[path = "aimock_v3_authority/session_anchor.rs"]
mod session_anchor;
use session_anchor::*;

#[path = "aimock_v3_authority/promotion_ledger.rs"]
mod promotion_ledger;
use promotion_ledger::*;

#[path = "aimock_v3_authority/host_promotion.rs"]
mod host_promotion;
use host_promotion::*;

#[path = "aimock_v3_authority/runner_ledger.rs"]
mod runner_ledger;
use runner_ledger::*;

#[path = "aimock_v3_authority/admission_stream.rs"]
mod admission_stream;
use admission_stream::*;

#[path = "aimock_v3_authority/bootstrap_accumulator.rs"]
mod bootstrap_accumulator;
use bootstrap_accumulator::*;

#[path = "aimock_v3_authority/active_marker.rs"]
mod active_marker;
use active_marker::*;

#[path = "aimock_v3_authority/manifest_members.rs"]
mod manifest_members;
use manifest_members::*;

#[path = "aimock_v3_authority/trust_roster.rs"]
mod trust_roster;
use trust_roster::*;

#[path = "aimock_v3_authority/volume_heads.rs"]
mod volume_heads;
use volume_heads::*;

#[path = "aimock_v3_authority/ead.rs"]
mod ead;
use ead::*;

#[path = "aimock_v3_authority/status_carriers.rs"]
mod status_carriers;
use status_carriers::*;

#[path = "aimock_v3_authority/runtime_observations.rs"]
mod runtime_observations;
use runtime_observations::*;

#[path = "aimock_v3_authority/branch_witness.rs"]
mod branch_witness;
use branch_witness::*;

#[path = "aimock_v3_authority/session_hello.rs"]
mod session_hello;
use session_hello::*;

#[path = "aimock_v3_authority/receiver_store.rs"]
mod receiver_store;
use receiver_store::*;

#[path = "aimock_v3_authority/clock.rs"]
mod clock;

#[path = "aimock_v3_authority/journals.rs"]
mod journals;
use journals::*;

#[path = "aimock_v3_authority/recovery.rs"]
mod recovery;
use recovery::*;

#[path = "aimock_v3_authority/lifecycle_records.rs"]
mod lifecycle_records;
use lifecycle_records::*;

#[path = "aimock_v3_authority/filesystem.rs"]
mod filesystem;
use filesystem::*;

#[path = "aimock_v3_authority/lifecycle_evidence.rs"]
mod lifecycle_evidence;
use lifecycle_evidence::*;

#[path = "aimock_v3_authority/lifecycle/mod.rs"]
mod lifecycle;
use lifecycle::*;

#[cfg(test)]
mod tests {
    mod freshness_lease_tests {
        include!("aimock_v3_freshness_lease_authority_tests.rs");
    }
    mod freshness_driver_tests {
        include!("aimock_v3_authority_tests.rs");
    }
    #[cfg(target_os = "linux")]
    mod bun_wiring_tests {
        include!("aimock_v3_bun_wiring_tests.rs");
    }
    #[cfg(target_os = "linux")]
    mod bun_listener_process_tests {
        include!("aimock_v3_bun_listener_process_tests.rs");
    }
    use std::fs::Permissions;
    use std::io::{Read as _, Write as _};
    use std::num::NonZeroU32;
    use std::os::unix::fs::PermissionsExt;
    use std::path::{Path, PathBuf};
    use std::process::{Command, Stdio};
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

    include!("aimock_v3_authority/tests/source_audits.rs");
    include!("aimock_v3_authority/tests/session_anchor.rs");
    include!("aimock_v3_authority/tests/support.rs");
    include!("aimock_v3_authority/tests/epoch.rs");
    include!("aimock_v3_authority/tests/lifecycle.rs");
    include!("aimock_v3_authority/tests/manifest.rs");
    include!("aimock_v3_authority/tests/enrollment.rs");
    include!("aimock_v3_authority/tests/promotion_ledger.rs");
    include!("aimock_v3_authority/tests/admission_stream.rs");
    include!("aimock_v3_authority/tests/runner_ledger.rs");
    include!("aimock_v3_authority/tests/host_promotion.rs");
    include!("aimock_v3_authority/tests/pre_marker.rs");
    include!("aimock_v3_authority/tests/provisioning.rs");
    include!("aimock_v3_authority/tests/active_marker.rs");
    include!("aimock_v3_authority/tests/trust_roster.rs");
    include!("aimock_v3_authority/tests/volume_heads.rs");
    include!("aimock_v3_authority/tests/ead.rs");
    include!("aimock_v3_authority/tests/status_carriers.rs");
    include!("aimock_v3_authority/tests/runtime_observations.rs");
    include!("aimock_v3_authority/tests/branch_witness.rs");
    include!("aimock_v3_authority/tests/session_hello.rs");
    include!("aimock_v3_authority/tests/bootstrap_vectors.rs");
    include!("aimock_v3_authority/tests/bootstrap_exchange.rs");
    include!("aimock_v3_authority/tests/acceptance.rs");
}
