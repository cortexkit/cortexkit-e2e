import { createHash } from "node:crypto";
import { cpSync, existsSync, mkdirSync, mkdtempSync, readFileSync, readdirSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, relative, resolve } from "node:path";
import { spawnSync } from "node:child_process";

// Use the same pinned Rust parser as the bootstrap contract verifier's offline
// syn visitor, adding field visibility and physical source ranges to its inventory.
const manifest = `[package]\nname = "authority-split-syn"\nversion = "0.0.0"\nedition = "2021"\n[workspace]\n[dependencies]\nsyn = { version = "=2.0.118", features = ["full", "visit"] }\nquote = "1"\nproc-macro2 = { version = "1", features = ["span-locations"] }\n`;
const root = resolve(import.meta.dir, "..");
const authority = "native/chaos-wire/src/aimock_v3_authority.rs";
const directory = authority.slice(0, -3);
const seals: Readonly<Record<string, string>> = {
  verified_runner_carrier_ref: "RunnerCarrierRefV2",
  verified_admission_record_ref: "VerifiedAdmissionRecordRefV2",
  verified_pre_marker_authority: "PreMarkerAuthorityBundleV2",
  verified_bounded_vectors: "VerifiedBoundedVector",
  verified_bootstrap_epoch: "VerifiedBootstrapEpoch",
  verified_acceptance_artifacts: "VerifiedAcceptanceArtifacts",
  projected_authority_anchors: "VerifiedAuthorityAnchors",
};

// Each entry names an item that other nested authority modules need to call.
// Exposing an item's name never authorizes exposing its token's private fields.
export const visibilityAllowlist: Readonly<Record<string, { from: string; to: string; reason: string }>> = {
  "method:ProvisioningAnchorRejection::new": {
    "from": "private",
    "to": "pub(super)",
    "reason": "Unchanged implementation is needed by existing authority-root descendants; its new file is provisioning.rs."
  },
  "fn:provisioning_anchor_rejection": {
    "from": "private",
    "to": "pub(super)",
    "reason": "Unchanged implementation is needed by existing authority-root descendants; its new file is provisioning.rs."
  },
  "method:ProvisioningAnchorMetadata::from_file": {
    "from": "private",
    "to": "pub(super)",
    "reason": "Unchanged implementation is needed by existing authority-root descendants; its new file is provisioning.rs."
  },
  "fn:assert_provisioning_anchor_descriptor_flags": {
    "from": "private",
    "to": "pub(super)",
    "reason": "Unchanged implementation is needed by existing authority-root descendants; its new file is provisioning.rs."
  },
  "fn:assert_provisioning_anchor_metadata": {
    "from": "private",
    "to": "pub(super)",
    "reason": "Unchanged implementation is needed by existing authority-root descendants; its new file is provisioning.rs."
  },
  "fn:assert_provisioning_anchor_metadata_stable": {
    "from": "private",
    "to": "pub(super)",
    "reason": "Unchanged implementation is needed by existing authority-root descendants; its new file is provisioning.rs."
  },
  "fn:assert_provisioning_anchor_bytes_stable": {
    "from": "private",
    "to": "pub(super)",
    "reason": "Unchanged implementation is needed by existing authority-root descendants; its new file is provisioning.rs."
  },
  "fn:read_provisioning_anchor_descriptor_bytes": {
    "from": "private",
    "to": "pub(super)",
    "reason": "Unchanged implementation is needed by existing authority-root descendants; its new file is provisioning.rs."
  },
  "fn:strict_canonical_provisioning_json": {
    "from": "private",
    "to": "pub(super)",
    "reason": "Unchanged implementation is needed by existing authority-root descendants; its new file is provisioning.rs."
  },
  "fn:assert_closed_provisioning_schema": {
    "from": "private",
    "to": "pub(super)",
    "reason": "Unchanged implementation is needed by existing authority-root descendants; its new file is provisioning.rs."
  },
  "fn:provisioning_anchor_without_field": {
    "from": "private",
    "to": "pub(super)",
    "reason": "Unchanged implementation is needed by existing authority-root descendants; its new file is provisioning.rs."
  },
  "fn:verify_local_provisioning_anchor_value": {
    "from": "private",
    "to": "pub(super)",
    "reason": "Unchanged implementation is needed by existing authority-root descendants; its new file is provisioning.rs."
  },
  "method:VerifiedLocalProvisioningAnchor::sidecar_signing_key_enrollment_public_keys": {
    "from": "private",
    "to": "pub(super)",
    "reason": "Unchanged implementation is needed by existing authority-root descendants; its new file is provisioning.rs."
  },
  "fn:verify_opened_local_provisioning_anchor": {
    "from": "private",
    "to": "pub(super)",
    "reason": "Unchanged implementation is needed by existing authority-root descendants; its new file is provisioning.rs."
  },
  "fn:open_provisioning_anchor_descriptor": {
    "from": "private",
    "to": "pub(super)",
    "reason": "Unchanged implementation is needed by existing authority-root descendants; its new file is provisioning.rs."
  },
  "fn:read_local_provisioning_anchor_at_fixed_path": {
    "from": "private",
    "to": "pub(super)",
    "reason": "Unchanged implementation is needed by existing authority-root descendants; its new file is provisioning.rs."
  },
  "fn:read_local_provisioning_anchor_before_promotion": {
    "from": "private",
    "to": "pub(super)",
    "reason": "Unchanged implementation is needed by existing authority-root descendants; its new file is provisioning.rs."
  },
  "fn:verify_provisioning_anchor_convergence": {
    "from": "private",
    "to": "pub(super)",
    "reason": "Unchanged implementation is needed by existing authority-root descendants; its new file is provisioning.rs."
  },
  "fn:long_lived_recipe_rejection": {
    "from": "private",
    "to": "pub(super)",
    "reason": "Unchanged implementation is needed by existing authority-root descendants; its new file is enrollment.rs."
  },
  "method:LongLivedRecipeKind::kind": {
    "from": "private",
    "to": "pub(super)",
    "reason": "Unchanged implementation is needed by existing authority-root descendants; its new file is enrollment.rs."
  },
  "method:LongLivedRecipeKind::schema_version": {
    "from": "private",
    "to": "pub(super)",
    "reason": "Unchanged implementation is needed by existing authority-root descendants; its new file is enrollment.rs."
  },
  "method:LongLivedRecipeKind::carrier_schema_version": {
    "from": "private",
    "to": "pub(super)",
    "reason": "Unchanged implementation is needed by existing authority-root descendants; its new file is enrollment.rs."
  },
  "method:LongLivedRecipeKind::ledger_id": {
    "from": "private",
    "to": "pub(super)",
    "reason": "Unchanged implementation is needed by existing authority-root descendants; its new file is enrollment.rs."
  },
  "method:LongLivedRecipeKind::ledger_path": {
    "from": "private",
    "to": "pub(super)",
    "reason": "Unchanged implementation is needed by existing authority-root descendants; its new file is enrollment.rs."
  },
  "method:LongLivedRecipeKind::binding_index": {
    "from": "private",
    "to": "pub(super)",
    "reason": "Unchanged implementation is needed by existing authority-root descendants; its new file is enrollment.rs."
  },
  "method:LongLivedRecipeKind::carrier_schema_source": {
    "from": "private",
    "to": "pub(super)",
    "reason": "Unchanged implementation is needed by existing authority-root descendants; its new file is enrollment.rs."
  },
  "method:LongLivedRecipeKind::tag": {
    "from": "private",
    "to": "pub(super)",
    "reason": "Unchanged implementation is needed by existing authority-root descendants; its new file is enrollment.rs."
  },
  "method:LongLivedRecipeKind::schema_source": {
    "from": "private",
    "to": "pub(super)",
    "reason": "Unchanged implementation is needed by existing authority-root descendants; its new file is enrollment.rs."
  },
  "method:LongLivedRecipeKind::recipe_digest_field": {
    "from": "private",
    "to": "pub(super)",
    "reason": "Unchanged implementation is needed by existing authority-root descendants; its new file is enrollment.rs."
  },
  "method:LongLivedRecipeKind::recipe_digest_domain": {
    "from": "private",
    "to": "pub(super)",
    "reason": "Unchanged implementation is needed by existing authority-root descendants; its new file is enrollment.rs."
  },
  "method:LongLivedRecipeKind::provisioner_domain": {
    "from": "private",
    "to": "pub(super)",
    "reason": "Unchanged implementation is needed by existing authority-root descendants; its new file is enrollment.rs."
  },
  "method:LongLivedRecipeKind::subject_pop_digest_domain": {
    "from": "private",
    "to": "pub(super)",
    "reason": "Unchanged implementation is needed by existing authority-root descendants; its new file is enrollment.rs."
  },
  "method:LongLivedRecipeKind::subject_pop_domain": {
    "from": "private",
    "to": "pub(super)",
    "reason": "Unchanged implementation is needed by existing authority-root descendants; its new file is enrollment.rs."
  },
  "method:LongLivedRecipeKind::fields": {
    "from": "private",
    "to": "pub(super)",
    "reason": "Unchanged implementation is needed by existing authority-root descendants; its new file is enrollment.rs."
  },
  "fn:recipe_value_text": {
    "from": "private",
    "to": "pub(super)",
    "reason": "Unchanged implementation is needed by existing authority-root descendants; its new file is enrollment.rs."
  },
  "fn:strict_canonical_recipe_json": {
    "from": "private",
    "to": "pub(super)",
    "reason": "Unchanged implementation is needed by existing authority-root descendants; its new file is enrollment.rs."
  },
  "fn:canonical_recipe_wrapper_bytes": {
    "from": "private",
    "to": "pub(super)",
    "reason": "Unchanged implementation is needed by existing authority-root descendants; its new file is enrollment.rs."
  },
  "fn:recipe_from_enrollment_carrier": {
    "from": "private",
    "to": "pub(super)",
    "reason": "Unchanged implementation is needed by existing authority-root descendants; its new file is enrollment.rs."
  },
  "fn:witness_recipe_from_authority": {
    "from": "private",
    "to": "pub(super)",
    "reason": "Unchanged implementation is needed by existing authority-root descendants; its new file is enrollment.rs."
  },
  "fn:assert_recipe_top_level_shape": {
    "from": "private",
    "to": "pub(super)",
    "reason": "Unchanged implementation is needed by existing authority-root descendants; its new file is enrollment.rs."
  },
  "fn:assert_recipe_schema": {
    "from": "private",
    "to": "pub(super)",
    "reason": "Unchanged implementation is needed by existing authority-root descendants; its new file is enrollment.rs."
  },
  "fn:assert_recipe_anchor_joins": {
    "from": "private",
    "to": "pub(super)",
    "reason": "Unchanged implementation is needed by existing authority-root descendants; its new file is enrollment.rs."
  },
  "fn:assert_provisioner_signature_metadata": {
    "from": "private",
    "to": "pub(super)",
    "reason": "Unchanged implementation is needed by existing authority-root descendants; its new file is enrollment.rs."
  },
  "fn:recipe_signature_preimage": {
    "from": "private",
    "to": "pub(super)",
    "reason": "Unchanged implementation is needed by existing authority-root descendants; its new file is enrollment.rs."
  },
  "fn:verify_provisioner_signature": {
    "from": "private",
    "to": "pub(super)",
    "reason": "Unchanged implementation is needed by existing authority-root descendants; its new file is enrollment.rs."
  },
  "fn:parse_subject_key": {
    "from": "private",
    "to": "pub(super)",
    "reason": "Unchanged implementation is needed by existing authority-root descendants; its new file is enrollment.rs."
  },
  "fn:assert_subject_signature_metadata": {
    "from": "private",
    "to": "pub(super)",
    "reason": "Unchanged implementation is needed by existing authority-root descendants; its new file is enrollment.rs."
  },
  "fn:verify_subject_signature_crypto": {
    "from": "private",
    "to": "pub(super)",
    "reason": "Unchanged implementation is needed by existing authority-root descendants; its new file is enrollment.rs."
  },
  "fn:subject_pop_digest_preimage": {
    "from": "private",
    "to": "pub(super)",
    "reason": "Unchanged implementation is needed by existing authority-root descendants; its new file is enrollment.rs."
  },
  "fn:subject_pop_signature_preimage": {
    "from": "private",
    "to": "pub(super)",
    "reason": "Unchanged implementation is needed by existing authority-root descendants; its new file is enrollment.rs."
  },
  "fn:recipe_digest_preimage": {
    "from": "private",
    "to": "pub(super)",
    "reason": "Unchanged implementation is needed by existing authority-root descendants; its new file is enrollment.rs."
  },
  "fn:assert_subject_recipe_digest": {
    "from": "private",
    "to": "pub(super)",
    "reason": "Unchanged implementation is needed by existing authority-root descendants; its new file is enrollment.rs."
  },
  "fn:verify_machine_recipe": {
    "from": "private",
    "to": "pub(super)",
    "reason": "Unchanged implementation is needed by existing authority-root descendants; its new file is enrollment.rs."
  },
  "fn:verify_subject_recipe": {
    "from": "private",
    "to": "pub(super)",
    "reason": "Unchanged implementation is needed by existing authority-root descendants; its new file is enrollment.rs."
  },
  "fn:verify_long_lived_enrollment_recipes": {
    "from": "private",
    "to": "pub(super)",
    "reason": "Unchanged implementation is needed by existing authority-root descendants; its new file is enrollment.rs."
  },
  "method:VerifiedLongLivedEnrollmentRecipes::sidecar_signing_key_enrollment_public_keys": {
    "from": "private",
    "to": "pub(super)",
    "reason": "Unchanged implementation is needed by existing authority-root descendants; its new file is enrollment.rs."
  },
  "fn:sidecar_signing_key_rejection": {
    "from": "private",
    "to": "pub(super)",
    "reason": "Unchanged implementation is needed by existing authority-root descendants; its new file is session_anchor.rs."
  },
  "method:VerifiedSidecarSigningKey::trusted_public": {
    "from": "private",
    "to": "pub(super)",
    "reason": "Unchanged implementation is needed by existing authority-root descendants; its new file is session_anchor.rs."
  },
  "method:VerifiedSidecarSigningKey::session_anchor_authority": {
    "from": "private",
    "to": "pub(super)",
    "reason": "Unchanged implementation is needed by existing authority-root descendants; its new file is session_anchor.rs."
  },
  "method:VerifiedSidecarSigningKey::sign_session_anchor": {
    "from": "private",
    "to": "pub(super)",
    "reason": "Unchanged implementation is needed by existing authority-root descendants; its new file is session_anchor.rs."
  },
  "fn:sidecar_signing_key_signature_preimage": {
    "from": "private",
    "to": "pub(super)",
    "reason": "Unchanged implementation is needed by existing authority-root descendants; its new file is session_anchor.rs."
  },
  "fn:sidecar_signing_key_exact_fields": {
    "from": "private",
    "to": "pub(super)",
    "reason": "Unchanged implementation is needed by existing authority-root descendants; its new file is session_anchor.rs."
  },
  "fn:parse_sidecar_signing_public_key": {
    "from": "private",
    "to": "pub(super)",
    "reason": "Unchanged implementation is needed by existing authority-root descendants; its new file is session_anchor.rs."
  },
  "fn:signing_metadata_matches_key": {
    "from": "private",
    "to": "pub(super)",
    "reason": "Unchanged implementation is needed by existing authority-root descendants; its new file is session_anchor.rs."
  },
  "fn:verify_sidecar_signing_key_issuer": {
    "from": "private",
    "to": "pub(super)",
    "reason": "Unchanged implementation is needed by existing authority-root descendants; its new file is session_anchor.rs."
  },
  "fn:verified_sidecar_signing_key_history": {
    "from": "private",
    "to": "pub(super)",
    "reason": "Unchanged implementation is needed by existing authority-root descendants; its new file is session_anchor.rs."
  },
  "fn:verify_sidecar_signing_key_delivery": {
    "from": "private",
    "to": "pub(super)",
    "reason": "Unchanged implementation is needed by existing authority-root descendants; its new file is session_anchor.rs."
  },
  "method:SidecarSigningKeyFileMetadata::from_file": {
    "from": "private",
    "to": "pub(super)",
    "reason": "Unchanged implementation is needed by existing authority-root descendants; its new file is session_anchor.rs."
  },
  "fn:assert_sidecar_signing_key_descriptor_flags": {
    "from": "private",
    "to": "pub(super)",
    "reason": "Unchanged implementation is needed by existing authority-root descendants; its new file is session_anchor.rs."
  },
  "fn:open_sidecar_signing_key_directory": {
    "from": "private",
    "to": "pub(super)",
    "reason": "Unchanged implementation is needed by existing authority-root descendants; its new file is session_anchor.rs."
  },
  "fn:open_sidecar_signing_key_file": {
    "from": "private",
    "to": "pub(super)",
    "reason": "Unchanged implementation is needed by existing authority-root descendants; its new file is session_anchor.rs."
  },
  "fn:read_sidecar_signing_key_file": {
    "from": "private",
    "to": "pub(super)",
    "reason": "Unchanged implementation is needed by existing authority-root descendants; its new file is session_anchor.rs."
  },
  "fn:read_verified_sidecar_signing_key_from_directory": {
    "from": "private",
    "to": "pub(super)",
    "reason": "Unchanged implementation is needed by existing authority-root descendants; its new file is session_anchor.rs."
  },
  "fn:read_verified_sidecar_signing_key_at_fixed_path": {
    "from": "private",
    "to": "pub(super)",
    "reason": "Unchanged implementation is needed by existing authority-root descendants; its new file is session_anchor.rs."
  },
  "fn:read_verified_sidecar_signing_key_before_bootstrap": {
    "from": "private",
    "to": "pub(super)",
    "reason": "Unchanged implementation is needed by existing authority-root descendants; its new file is session_anchor.rs."
  },
  "fn:host_promotion_ledger_rejection": {
    "from": "private",
    "to": "pub(super)",
    "reason": "Unchanged implementation is needed by existing authority-root descendants; its new file is promotion_ledger.rs."
  },
  "fn:host_promotion_ledger_acquisition_rejection": {
    "from": "private",
    "to": "pub(super)",
    "reason": "Unchanged implementation is needed by existing authority-root descendants; its new file is promotion_ledger.rs."
  },
  "method:HostPromotionLedgerMetadata::from_file": {
    "from": "private",
    "to": "pub(super)",
    "reason": "Unchanged implementation is needed by existing authority-root descendants; its new file is promotion_ledger.rs."
  },
  "method:HostPromotionLedgerMetadata::stable_identity": {
    "from": "private",
    "to": "pub(super)",
    "reason": "Unchanged implementation is needed by existing authority-root descendants; its new file is promotion_ledger.rs."
  },
  "fn:open_host_promotion_ledger_descriptor": {
    "from": "private",
    "to": "pub(super)",
    "reason": "Unchanged implementation is needed by existing authority-root descendants; its new file is promotion_ledger.rs."
  },
  "fn:open_host_promotion_ledger_test_descriptor": {
    "from": "private",
    "to": "pub(super)",
    "reason": "Unchanged implementation is needed by existing authority-root descendants; its new file is promotion_ledger.rs."
  },
  "fn:assert_host_promotion_ledger_descriptor": {
    "from": "private",
    "to": "pub(super)",
    "reason": "Unchanged implementation is needed by existing authority-root descendants; its new file is promotion_ledger.rs."
  },
  "fn:assert_host_promotion_ledger_snapshot_complete": {
    "from": "private",
    "to": "pub(super)",
    "reason": "Unchanged implementation is needed by existing authority-root descendants; its new file is promotion_ledger.rs."
  },
  "fn:reconstruct_host_promotion_ledger_record": {
    "from": "private",
    "to": "pub(super)",
    "reason": "Unchanged implementation is needed by existing authority-root descendants; its new file is promotion_ledger.rs."
  },
  "fn:parse_host_promotion_ledger_jsonl": {
    "from": "private",
    "to": "pub(super)",
    "reason": "Unchanged implementation is needed by existing authority-root descendants; its new file is promotion_ledger.rs."
  },
  "fn:read_opened_host_promotion_ledger_once": {
    "from": "private",
    "to": "pub(super)",
    "reason": "Unchanged implementation is needed by existing authority-root descendants; its new file is promotion_ledger.rs."
  },
  "fn:read_one_host_promotion_ledger_replay": {
    "from": "private",
    "to": "pub(super)",
    "reason": "Unchanged implementation is needed by existing authority-root descendants; its new file is promotion_ledger.rs."
  },
  "fn:read_host_promotion_ledger_replays_before_bootstrap": {
    "from": "private",
    "to": "pub(super)",
    "reason": "Unchanged implementation is needed by existing authority-root descendants; its new file is promotion_ledger.rs."
  },
  "fn:ledger_value_u64": {
    "from": "private",
    "to": "pub(super)",
    "reason": "Unchanged implementation is needed by existing authority-root descendants; its new file is promotion_ledger.rs."
  },
  "fn:ledger_value_text": {
    "from": "private",
    "to": "pub(super)",
    "reason": "Unchanged implementation is needed by existing authority-root descendants; its new file is promotion_ledger.rs."
  },
  "fn:host_promotion_ledger_json": {
    "from": "private",
    "to": "pub(super)",
    "reason": "Unchanged implementation is needed by existing authority-root descendants; its new file is promotion_ledger.rs."
  },
  "fn:host_promotion_ledger_wrapper_bytes": {
    "from": "private",
    "to": "pub(super)",
    "reason": "Unchanged implementation is needed by existing authority-root descendants; its new file is promotion_ledger.rs."
  },
  "fn:current_host_promotion_ledger_artifacts": {
    "from": "private",
    "to": "pub(super)",
    "reason": "Unchanged implementation is needed by existing authority-root descendants; its new file is promotion_ledger.rs."
  },
  "fn:parse_host_promotion_ledger_record": {
    "from": "private",
    "to": "pub(super)",
    "reason": "Unchanged implementation is needed by existing authority-root descendants; its new file is promotion_ledger.rs."
  },
  "fn:reordered_permutation": {
    "from": "private",
    "to": "pub(super)",
    "reason": "Unchanged implementation is needed by existing authority-root descendants; its new file is promotion_ledger.rs."
  },
  "fn:host_promotion_record_is_forged": {
    "from": "private",
    "to": "pub(super)",
    "reason": "Unchanged implementation is needed by existing authority-root descendants; its new file is promotion_ledger.rs."
  },
  "fn:host_promotion_receipt_is_forged": {
    "from": "private",
    "to": "pub(super)",
    "reason": "Unchanged implementation is needed by existing authority-root descendants; its new file is promotion_ledger.rs."
  },
  "fn:host_promotion_head_is_forged": {
    "from": "private",
    "to": "pub(super)",
    "reason": "Unchanged implementation is needed by existing authority-root descendants; its new file is promotion_ledger.rs."
  },
  "fn:host_promotion_root_is_forged": {
    "from": "private",
    "to": "pub(super)",
    "reason": "Unchanged implementation is needed by existing authority-root descendants; its new file is promotion_ledger.rs."
  },
  "fn:verify_host_promotion_record_recipe": {
    "from": "private",
    "to": "pub(super)",
    "reason": "Unchanged implementation is needed by existing authority-root descendants; its new file is promotion_ledger.rs."
  },
  "fn:verify_one_host_promotion_ledger_chain": {
    "from": "private",
    "to": "pub(super)",
    "reason": "Unchanged implementation is needed by existing authority-root descendants; its new file is promotion_ledger.rs."
  },
  "fn:verify_host_promotion_enrollment_ledgers": {
    "from": "private",
    "to": "pub(super)",
    "reason": "Unchanged implementation is needed by existing authority-root descendants; its new file is promotion_ledger.rs."
  },
  "fn:host_promotion_authority_rejection": {
    "from": "private",
    "to": "pub(super)",
    "reason": "Unchanged implementation is needed by existing authority-root descendants; its new file is host_promotion.rs."
  },
  "fn:assert_host_promotion_authority_roles_and_signatures": {
    "from": "private",
    "to": "pub(super)",
    "reason": "Unchanged implementation is needed by existing authority-root descendants; its new file is host_promotion.rs."
  },
  "fn:assert_host_promotion_authority_anchor_digest": {
    "from": "private",
    "to": "pub(super)",
    "reason": "Unchanged implementation is needed by existing authority-root descendants; its new file is host_promotion.rs."
  },
  "fn:host_promotion_authority_digest_preimage": {
    "from": "private",
    "to": "pub(super)",
    "reason": "Unchanged implementation is needed by existing authority-root descendants; its new file is host_promotion.rs."
  },
  "fn:host_promotion_authority_signature_preimage": {
    "from": "private",
    "to": "pub(super)",
    "reason": "Unchanged implementation is needed by existing authority-root descendants; its new file is host_promotion.rs."
  },
  "fn:verify_runner_host_promotion_authority_signature": {
    "from": "private",
    "to": "pub(super)",
    "reason": "Unchanged implementation is needed by existing authority-root descendants; its new file is host_promotion.rs."
  },
  "fn:verify_host_witness_host_promotion_authority_signature": {
    "from": "private",
    "to": "pub(super)",
    "reason": "Unchanged implementation is needed by existing authority-root descendants; its new file is host_promotion.rs."
  },
  "fn:verify_host_promotion_authority_signatures": {
    "from": "private",
    "to": "pub(super)",
    "reason": "Unchanged implementation is needed by existing authority-root descendants; its new file is host_promotion.rs."
  },
  "fn:decode_host_promotion_authority_member": {
    "from": "private",
    "to": "pub(super)",
    "reason": "Unchanged implementation is needed by existing authority-root descendants; its new file is host_promotion.rs."
  },
  "fn:host_promotion_trailing_digest": {
    "from": "private",
    "to": "pub(super)",
    "reason": "Unchanged implementation is needed by existing authority-root descendants; its new file is host_promotion.rs."
  },
  "fn:admission_authority_key_from_authority": {
    "from": "private",
    "to": "pub(super)",
    "reason": "Unchanged implementation is needed by existing authority-root descendants; its new file is host_promotion.rs."
  },
  "fn:verify_admission_authority_key_proof": {
    "from": "private",
    "to": "pub(super)",
    "reason": "Unchanged implementation is needed by existing authority-root descendants; its new file is host_promotion.rs."
  },
  "fn:verify_host_promotion_intent_lease_and_key_proof": {
    "from": "private",
    "to": "pub(super)",
    "reason": "Unchanged implementation is needed by existing authority-root descendants; its new file is host_promotion.rs."
  },
  "fn:verify_host_promotion_witness": {
    "from": "private",
    "to": "pub(super)",
    "reason": "Unchanged implementation is needed by existing authority-root descendants; its new file is host_promotion.rs."
  },
  "fn:host_promotion_validity_bounds": {
    "from": "private",
    "to": "pub(super)",
    "reason": "Unchanged implementation is needed by existing authority-root descendants; its new file is host_promotion.rs."
  },
  "fn:assert_host_promotion_validity_intersection": {
    "from": "private",
    "to": "pub(super)",
    "reason": "Unchanged implementation is needed by existing authority-root descendants; its new file is host_promotion.rs."
  },
  "fn:verify_host_promotion_authority": {
    "from": "private",
    "to": "pub(super)",
    "reason": "Unchanged implementation is needed by existing authority-root descendants; its new file is host_promotion.rs."
  },
  "method:RunnerLedgerId::as_str": {
    "from": "private",
    "to": "pub(super)",
    "reason": "Unchanged implementation is needed by existing authority-root descendants; its new file is runner_ledger.rs."
  },
  "method:RunnerRecordKind::from_name": {
    "from": "private",
    "to": "pub(super)",
    "reason": "Unchanged implementation is needed by existing authority-root descendants; its new file is runner_ledger.rs."
  },
  "method:RunnerRecordKind::ledger_id": {
    "from": "private",
    "to": "pub(super)",
    "reason": "Unchanged implementation is needed by existing authority-root descendants; its new file is runner_ledger.rs."
  },
  "method:RunnerRecordKind::recipe_schema": {
    "from": "private",
    "to": "pub(super)",
    "reason": "Unchanged implementation is needed by existing authority-root descendants; its new file is runner_ledger.rs."
  },
  "method:RunnerRecordKind::prior_fields": {
    "from": "private",
    "to": "pub(super)",
    "reason": "Unchanged implementation is needed by existing authority-root descendants; its new file is runner_ledger.rs."
  },
  "fn:runner_ledger_rejection": {
    "from": "private",
    "to": "pub(super)",
    "reason": "Unchanged implementation is needed by existing authority-root descendants; its new file is runner_ledger.rs."
  },
  "method:RunnerLedgerMetadata::from_file": {
    "from": "private",
    "to": "pub(super)",
    "reason": "Unchanged implementation is needed by existing authority-root descendants; its new file is runner_ledger.rs."
  },
  "method:RunnerLedgerMetadata::stable_identity": {
    "from": "private",
    "to": "pub(super)",
    "reason": "Unchanged implementation is needed by existing authority-root descendants; its new file is runner_ledger.rs."
  },
  "fn:open_runner_ledger_descriptor": {
    "from": "private",
    "to": "pub(super)",
    "reason": "Unchanged implementation is needed by existing authority-root descendants; its new file is runner_ledger.rs."
  },
  "fn:assert_runner_ledger_descriptor": {
    "from": "private",
    "to": "pub(super)",
    "reason": "Unchanged implementation is needed by existing authority-root descendants; its new file is runner_ledger.rs."
  },
  "fn:read_runner_ledger_once": {
    "from": "private",
    "to": "pub(super)",
    "reason": "Unchanged implementation is needed by existing authority-root descendants; its new file is runner_ledger.rs."
  },
  "fn:runner_ledger_exact_fields": {
    "from": "private",
    "to": "pub(super)",
    "reason": "Unchanged implementation is needed by existing authority-root descendants; its new file is runner_ledger.rs."
  },
  "fn:runner_ledger_u64": {
    "from": "private",
    "to": "pub(super)",
    "reason": "Unchanged implementation is needed by existing authority-root descendants; its new file is runner_ledger.rs."
  },
  "fn:runner_ledger_text": {
    "from": "private",
    "to": "pub(super)",
    "reason": "Unchanged implementation is needed by existing authority-root descendants; its new file is runner_ledger.rs."
  },
  "fn:runner_ledger_recipe_bytes": {
    "from": "private",
    "to": "pub(super)",
    "reason": "Unchanged implementation is needed by existing authority-root descendants; its new file is runner_ledger.rs."
  },
  "fn:runner_ledger_genesis_head": {
    "from": "private",
    "to": "pub(super)",
    "reason": "Unchanged implementation is needed by existing authority-root descendants; its new file is runner_ledger.rs."
  },
  "fn:verify_runner_ledger": {
    "from": "private",
    "to": "pub(super)",
    "reason": "Unchanged implementation is needed by existing authority-root descendants; its new file is runner_ledger.rs."
  },
  "fn:runner_carrier_resolution_rejection": {
    "from": "private",
    "to": "pub(super)",
    "reason": "Unchanged implementation is needed by existing authority-root descendants; its new file is runner_ledger.rs."
  },
  "fn:admission_authority_replay_rejection": {
    "from": "private",
    "to": "pub(super)",
    "reason": "Unchanged implementation is needed by existing authority-root descendants; its new file is admission_stream.rs."
  },
  "method:AdmissionAuthorityStableIdentity::as_value": {
    "from": "private",
    "to": "pub(super)",
    "reason": "Unchanged implementation is needed by existing authority-root descendants; its new file is admission_stream.rs."
  },
  "method:AdmissionAuthorityMetadata::from_file": {
    "from": "private",
    "to": "pub(super)",
    "reason": "Unchanged implementation is needed by existing authority-root descendants; its new file is admission_stream.rs."
  },
  "fn:assert_admission_authority_metadata_contract": {
    "from": "private",
    "to": "pub(super)",
    "reason": "Unchanged implementation is needed by existing authority-root descendants; its new file is admission_stream.rs."
  },
  "fn:assert_admission_authority_identity_stable": {
    "from": "private",
    "to": "pub(super)",
    "reason": "Unchanged implementation is needed by existing authority-root descendants; its new file is admission_stream.rs."
  },
  "fn:assert_admission_authority_snapshot_complete": {
    "from": "private",
    "to": "pub(super)",
    "reason": "Unchanged implementation is needed by existing authority-root descendants; its new file is admission_stream.rs."
  },
  "fn:open_admission_authority_c_path": {
    "from": "private",
    "to": "pub(super)",
    "reason": "Unchanged implementation is needed by existing authority-root descendants; its new file is admission_stream.rs."
  },
  "fn:open_admission_authority_descriptor": {
    "from": "private",
    "to": "pub(super)",
    "reason": "Unchanged implementation is needed by existing authority-root descendants; its new file is admission_stream.rs."
  },
  "fn:open_admission_authority_test_descriptor": {
    "from": "private",
    "to": "pub(super)",
    "reason": "Unchanged implementation is needed by existing authority-root descendants; its new file is admission_stream.rs."
  },
  "fn:assert_admission_authority_descriptor": {
    "from": "private",
    "to": "pub(super)",
    "reason": "Unchanged implementation is needed by existing authority-root descendants; its new file is admission_stream.rs."
  },
  "fn:read_admission_authority_descriptor_once": {
    "from": "private",
    "to": "pub(super)",
    "reason": "Unchanged implementation is needed by existing authority-root descendants; its new file is admission_stream.rs."
  },
  "fn:admission_authority_exact_fields": {
    "from": "private",
    "to": "pub(super)",
    "reason": "Unchanged implementation is needed by existing authority-root descendants; its new file is admission_stream.rs."
  },
  "fn:admission_authority_u64": {
    "from": "private",
    "to": "pub(super)",
    "reason": "Unchanged implementation is needed by existing authority-root descendants; its new file is admission_stream.rs."
  },
  "fn:admission_authority_text": {
    "from": "private",
    "to": "pub(super)",
    "reason": "Unchanged implementation is needed by existing authority-root descendants; its new file is admission_stream.rs."
  },
  "fn:admission_authority_recipe_schema": {
    "from": "private",
    "to": "pub(super)",
    "reason": "Unchanged implementation is needed by existing authority-root descendants; its new file is admission_stream.rs."
  },
  "fn:decode_admission_authority_canonical_json": {
    "from": "private",
    "to": "pub(super)",
    "reason": "Unchanged implementation is needed by existing authority-root descendants; its new file is admission_stream.rs."
  },
  "fn:assert_admission_authority_record_schema": {
    "from": "private",
    "to": "pub(super)",
    "reason": "Unchanged implementation is needed by existing authority-root descendants; its new file is admission_stream.rs."
  },
  "fn:admission_authority_genesis_head": {
    "from": "private",
    "to": "pub(super)",
    "reason": "Unchanged implementation is needed by existing authority-root descendants; its new file is admission_stream.rs."
  },
  "fn:admission_record_resolution_rejection": {
    "from": "private",
    "to": "pub(super)",
    "reason": "Unchanged implementation is needed by existing authority-root descendants; its new file is admission_stream.rs."
  },
  "fn:assert_admission_authority_prior_receipt_state": {
    "from": "private",
    "to": "pub(super)",
    "reason": "Unchanged implementation is needed by existing authority-root descendants; its new file is admission_stream.rs."
  },
  "fn:verify_admission_authority_stream": {
    "from": "private",
    "to": "pub(super)",
    "reason": "Unchanged implementation is needed by existing authority-root descendants; its new file is admission_stream.rs."
  },
  "fn:verify_opened_admission_authority_stream": {
    "from": "private",
    "to": "pub(super)",
    "reason": "Unchanged implementation is needed by existing authority-root descendants; its new file is admission_stream.rs."
  },
  "method:BootstrapEpochRejection::new": {
    "from": "private",
    "to": "pub(super)",
    "reason": "Unchanged implementation is needed by existing authority-root descendants; its new file is bootstrap_accumulator.rs."
  },
  "method:BootstrapEpochFrameClass::rank": {
    "from": "private",
    "to": "pub(super)",
    "reason": "Unchanged implementation is needed by existing authority-root descendants; its new file is bootstrap_accumulator.rs."
  },
  "fn:bootstrap_epoch_rejection": {
    "from": "private",
    "to": "pub(super)",
    "reason": "Unchanged implementation is needed by existing authority-root descendants; its new file is bootstrap_accumulator.rs."
  },
  "fn:bootstrap_epoch_frame_class": {
    "from": "private",
    "to": "pub(super)",
    "reason": "Unchanged implementation is needed by existing authority-root descendants; its new file is bootstrap_accumulator.rs."
  },
  "fn:raw_bootstrap_frame_kind": {
    "from": "private",
    "to": "pub(super)",
    "reason": "Unchanged implementation is needed by existing authority-root descendants; its new file is bootstrap_accumulator.rs."
  },
  "fn:raw_terminal_manifest_payload": {
    "from": "private",
    "to": "pub(super)",
    "reason": "Unchanged implementation is needed by existing authority-root descendants; its new file is bootstrap_accumulator.rs."
  },
  "fn:manifest_forbidden_digest_field": {
    "from": "private",
    "to": "pub(super)",
    "reason": "Unchanged implementation is needed by existing authority-root descendants; its new file is bootstrap_accumulator.rs."
  },
  "fn:parse_accumulated_bootstrap_frame": {
    "from": "private",
    "to": "pub(super)",
    "reason": "Unchanged implementation is needed by existing authority-root descendants; its new file is bootstrap_accumulator.rs."
  },
  "method:ManifestMemberKind::from_registration": {
    "from": "private",
    "to": "pub(super)",
    "reason": "Unchanged implementation is needed by existing authority-root descendants; its new file is bootstrap_accumulator.rs."
  },
  "method:ManifestMemberKind::projection_label": {
    "from": "private",
    "to": "pub(super)",
    "reason": "Unchanged implementation is needed by existing authority-root descendants; its new file is bootstrap_accumulator.rs."
  },
  "fn:manifest_member_kind": {
    "from": "private",
    "to": "pub(super)",
    "reason": "Unchanged implementation is needed by existing authority-root descendants; its new file is bootstrap_accumulator.rs."
  },
  "fn:vector_entry": {
    "from": "private",
    "to": "pub(super)",
    "reason": "Unchanged implementation is needed by existing authority-root descendants; its new file is bootstrap_accumulator.rs."
  },
  "fn:accumulated_vector_digest": {
    "from": "private",
    "to": "pub(super)",
    "reason": "Unchanged implementation is needed by existing authority-root descendants; its new file is bootstrap_accumulator.rs."
  },
  "fn:accumulated_manifest_vector_digest": {
    "from": "private",
    "to": "pub(super)",
    "reason": "Unchanged implementation is needed by existing authority-root descendants; its new file is bootstrap_accumulator.rs."
  },
  "fn:manifest_u64": {
    "from": "private",
    "to": "pub(super)",
    "reason": "Unchanged implementation is needed by existing authority-root descendants; its new file is bootstrap_accumulator.rs."
  },
  "fn:manifest_digest": {
    "from": "private",
    "to": "pub(super)",
    "reason": "Unchanged implementation is needed by existing authority-root descendants; its new file is bootstrap_accumulator.rs."
  },
  "fn:check_count_range": {
    "from": "private",
    "to": "pub(super)",
    "reason": "Unchanged implementation is needed by existing authority-root descendants; its new file is bootstrap_accumulator.rs."
  },
  "fn:accumulate_bootstrap_epoch_frames": {
    "from": "private",
    "to": "pub(super)",
    "reason": "Unchanged implementation is needed by existing authority-root descendants; its new file is bootstrap_accumulator.rs."
  },
  "fn:bootstrap_epoch_accumulator_verdict": {
    "from": "private",
    "to": "pub(super)",
    "reason": "Unchanged implementation is needed by existing authority-root descendants; its new file is bootstrap_accumulator.rs."
  },
  "fn:active_campaign_marker_rejection": {
    "from": "private",
    "to": "pub(super)",
    "reason": "Unchanged implementation is needed by existing authority-root descendants; its new file is active_marker.rs."
  },
  "method:ActiveCampaignMarkerMetadata::from_file": {
    "from": "private",
    "to": "pub(super)",
    "reason": "Unchanged implementation is needed by existing authority-root descendants; its new file is active_marker.rs."
  },
  "fn:assert_active_campaign_marker_descriptor_flags": {
    "from": "private",
    "to": "pub(super)",
    "reason": "Unchanged implementation is needed by existing authority-root descendants; its new file is active_marker.rs."
  },
  "fn:assert_active_campaign_marker_metadata": {
    "from": "private",
    "to": "pub(super)",
    "reason": "Unchanged implementation is needed by existing authority-root descendants; its new file is active_marker.rs."
  },
  "fn:assert_active_campaign_marker_metadata_stable": {
    "from": "private",
    "to": "pub(super)",
    "reason": "Unchanged implementation is needed by existing authority-root descendants; its new file is active_marker.rs."
  },
  "fn:active_campaign_marker_file_observation": {
    "from": "private",
    "to": "pub(super)",
    "reason": "Unchanged implementation is needed by existing authority-root descendants; its new file is active_marker.rs."
  },
  "fn:active_campaign_marker_descriptor_observation": {
    "from": "private",
    "to": "pub(super)",
    "reason": "Unchanged implementation is needed by existing authority-root descendants; its new file is active_marker.rs."
  },
  "fn:read_active_campaign_marker_descriptor_bytes": {
    "from": "private",
    "to": "pub(super)",
    "reason": "Unchanged implementation is needed by existing authority-root descendants; its new file is active_marker.rs."
  },
  "fn:strict_active_campaign_marker_json": {
    "from": "private",
    "to": "pub(super)",
    "reason": "Unchanged implementation is needed by existing authority-root descendants; its new file is active_marker.rs."
  },
  "fn:assert_active_campaign_marker_schema": {
    "from": "private",
    "to": "pub(super)",
    "reason": "Unchanged implementation is needed by existing authority-root descendants; its new file is active_marker.rs."
  },
  "fn:active_campaign_marker_spki": {
    "from": "private",
    "to": "pub(super)",
    "reason": "Unchanged implementation is needed by existing authority-root descendants; its new file is active_marker.rs."
  },
  "fn:active_campaign_marker_control_keys": {
    "from": "private",
    "to": "pub(super)",
    "reason": "Unchanged implementation is needed by existing authority-root descendants; its new file is active_marker.rs."
  },
  "fn:verify_opened_local_active_campaign_marker": {
    "from": "private",
    "to": "pub(super)",
    "reason": "Unchanged implementation is needed by existing authority-root descendants; its new file is active_marker.rs."
  },
  "fn:open_active_campaign_marker_descriptor": {
    "from": "private",
    "to": "pub(super)",
    "reason": "Unchanged implementation is needed by existing authority-root descendants; its new file is active_marker.rs."
  },
  "fn:read_local_active_campaign_marker_at_fixed_path": {
    "from": "private",
    "to": "pub(super)",
    "reason": "Unchanged implementation is needed by existing authority-root descendants; its new file is active_marker.rs."
  },
  "fn:read_local_active_campaign_marker_before_bootstrap": {
    "from": "private",
    "to": "pub(super)",
    "reason": "Unchanged implementation is needed by existing authority-root descendants; its new file is active_marker.rs."
  },
  "fn:manifest_member_rejection": {
    "from": "private",
    "to": "pub(super)",
    "reason": "Unchanged implementation is needed by existing authority-root descendants; its new file is manifest_members.rs."
  },
  "fn:strict_manifest_member_json": {
    "from": "private",
    "to": "pub(super)",
    "reason": "Unchanged implementation is needed by existing authority-root descendants; its new file is manifest_members.rs."
  },
  "fn:assert_manifest_member_schema": {
    "from": "private",
    "to": "pub(super)",
    "reason": "Unchanged implementation is needed by existing authority-root descendants; its new file is manifest_members.rs."
  },
  "fn:checkout_origin_matches_pin": {
    "from": "private",
    "to": "pub(super)",
    "reason": "Unchanged implementation is needed by existing authority-root descendants; its new file is manifest_members.rs."
  },
  "fn:assert_checkout_record_reviewed_vector": {
    "from": "private",
    "to": "pub(super)",
    "reason": "Unchanged implementation is needed by existing authority-root descendants; its new file is manifest_members.rs."
  },
  "fn:verify_one_json_manifest_member_with_projection": {
    "from": "private",
    "to": "pub(super)",
    "reason": "Unchanged implementation is needed by existing authority-root descendants; its new file is manifest_members.rs."
  },
  "fn:verify_one_json_manifest_member": {
    "from": "private",
    "to": "pub(super)",
    "reason": "Unchanged implementation is needed by existing authority-root descendants; its new file is manifest_members.rs."
  },
  "fn:manifest_member_spec": {
    "from": "private",
    "to": "pub(super)",
    "reason": "Unchanged implementation is needed by existing authority-root descendants; its new file is manifest_members.rs."
  },
  "fn:verify_json_manifest_members": {
    "from": "private",
    "to": "pub(super)",
    "reason": "Unchanged implementation is needed by existing authority-root descendants; its new file is manifest_members.rs."
  },
  "method:BootstrapTrustRosterRejection::new": {
    "from": "private",
    "to": "pub(super)",
    "reason": "Unchanged implementation is needed by existing authority-root descendants; its new file is trust_roster.rs."
  },
  "method:VerifiedBootstrapTrustRoster::current_controller": {
    "from": "private",
    "to": "pub(super)",
    "reason": "Unchanged implementation is needed by existing authority-root descendants; its new file is trust_roster.rs."
  },
  "fn:volume_head_vector_rejection": {
    "from": "private",
    "to": "pub(super)",
    "reason": "Unchanged implementation is needed by existing authority-root descendants; its new file is volume_heads.rs."
  },
  "method:VerifiedBootstrapVolumeHeadVectors::manifest_authority_scope": {
    "from": "private",
    "to": "pub(super)",
    "reason": "Unchanged implementation is needed by existing authority-root descendants; its new file is volume_heads.rs."
  },
  "fn:bootstrap_volume_head_cardinality_rejection": {
    "from": "private",
    "to": "pub(super)",
    "reason": "Unchanged implementation is needed by existing authority-root descendants; its new file is volume_heads.rs."
  },
  "fn:exact_volume_head_payload": {
    "from": "private",
    "to": "pub(super)",
    "reason": "Unchanged implementation is needed by existing authority-root descendants; its new file is volume_heads.rs."
  },
  "fn:volume_head_decimal": {
    "from": "private",
    "to": "pub(super)",
    "reason": "Unchanged implementation is needed by existing authority-root descendants; its new file is volume_heads.rs."
  },
  "fn:volume_head_nested_decimal": {
    "from": "private",
    "to": "pub(super)",
    "reason": "Unchanged implementation is needed by existing authority-root descendants; its new file is volume_heads.rs."
  },
  "fn:volume_head_journal_snapshot": {
    "from": "private",
    "to": "pub(super)",
    "reason": "Unchanged implementation is needed by existing authority-root descendants; its new file is volume_heads.rs."
  },
  "fn:verify_volume_head_journal_progression": {
    "from": "private",
    "to": "pub(super)",
    "reason": "Unchanged implementation is needed by existing authority-root descendants; its new file is volume_heads.rs."
  },
  "fn:verify_volume_head_constant": {
    "from": "private",
    "to": "pub(super)",
    "reason": "Unchanged implementation is needed by existing authority-root descendants; its new file is volume_heads.rs."
  },
  "fn:selected_bootstrap_volume_head_vectors": {
    "from": "private",
    "to": "pub(super)",
    "reason": "Unchanged implementation is needed by existing authority-root descendants; its new file is volume_heads.rs."
  },
  "fn:verify_bootstrap_volume_head_vectors": {
    "from": "private",
    "to": "pub(super)",
    "reason": "Unchanged implementation is needed by existing authority-root descendants; its new file is volume_heads.rs."
  },
  "fn:verify_bootstrap_volume_heads": {
    "from": "private",
    "to": "pub(super)",
    "reason": "Unchanged implementation is needed by existing authority-root descendants; its new file is volume_heads.rs."
  },
  "fn:bootstrap_volume_head_vector_verdict": {
    "from": "private",
    "to": "pub(super)",
    "reason": "Unchanged implementation is needed by existing authority-root descendants; its new file is volume_heads.rs."
  },
  "fn:ead_vector_rejection": {
    "from": "private",
    "to": "pub(super)",
    "reason": "Unchanged implementation is needed by existing authority-root descendants; its new file is ead.rs."
  },
  "associated_const:BootstrapEadCut::ALL": {
    "from": "private",
    "to": "pub(super)",
    "reason": "Unchanged implementation is needed by existing authority-root descendants; its new file is ead.rs."
  },
  "method:BootstrapEadCut::label": {
    "from": "private",
    "to": "pub(super)",
    "reason": "Unchanged implementation is needed by existing authority-root descendants; its new file is ead.rs."
  },
  "method:BootstrapEadCut::frame_kind": {
    "from": "private",
    "to": "pub(super)",
    "reason": "Unchanged implementation is needed by existing authority-root descendants; its new file is ead.rs."
  },
  "method:BootstrapEadCut::registration_id": {
    "from": "private",
    "to": "pub(super)",
    "reason": "Unchanged implementation is needed by existing authority-root descendants; its new file is ead.rs."
  },
  "method:BootstrapEadCut::schema_id": {
    "from": "private",
    "to": "pub(super)",
    "reason": "Unchanged implementation is needed by existing authority-root descendants; its new file is ead.rs."
  },
  "method:BootstrapEadCut::schema_source": {
    "from": "private",
    "to": "pub(super)",
    "reason": "Unchanged implementation is needed by existing authority-root descendants; its new file is ead.rs."
  },
  "method:BootstrapEadCut::cap": {
    "from": "private",
    "to": "pub(super)",
    "reason": "Unchanged implementation is needed by existing authority-root descendants; its new file is ead.rs."
  },
  "method:BootstrapEadCut::digest_field": {
    "from": "private",
    "to": "pub(super)",
    "reason": "Unchanged implementation is needed by existing authority-root descendants; its new file is ead.rs."
  },
  "method:BootstrapEadCut::digest_domain": {
    "from": "private",
    "to": "pub(super)",
    "reason": "Unchanged implementation is needed by existing authority-root descendants; its new file is ead.rs."
  },
  "method:BootstrapEadCut::detached_signature": {
    "from": "private",
    "to": "pub(super)",
    "reason": "Unchanged implementation is needed by existing authority-root descendants; its new file is ead.rs."
  },
  "method:BootstrapEadCut::admission_record": {
    "from": "private",
    "to": "pub(super)",
    "reason": "Unchanged implementation is needed by existing authority-root descendants; its new file is ead.rs."
  },
  "method:BootstrapEadCut::admission_recipe_schema_source": {
    "from": "private",
    "to": "pub(super)",
    "reason": "Unchanged implementation is needed by existing authority-root descendants; its new file is ead.rs."
  },
  "method:BootstrapEadCut::admission_recipe_digest": {
    "from": "private",
    "to": "pub(super)",
    "reason": "Unchanged implementation is needed by existing authority-root descendants; its new file is ead.rs."
  },
  "fn:ead_value_without_fields": {
    "from": "private",
    "to": "pub(super)",
    "reason": "Unchanged implementation is needed by existing authority-root descendants; its new file is ead.rs."
  },
  "fn:assert_ead_closed_schema": {
    "from": "private",
    "to": "pub(super)",
    "reason": "Unchanged implementation is needed by existing authority-root descendants; its new file is ead.rs."
  },
  "fn:verify_ead_frame_cap": {
    "from": "private",
    "to": "pub(super)",
    "reason": "Unchanged implementation is needed by existing authority-root descendants; its new file is ead.rs."
  },
  "fn:exact_ead_payload": {
    "from": "private",
    "to": "pub(super)",
    "reason": "Unchanged implementation is needed by existing authority-root descendants; its new file is ead.rs."
  },
  "fn:ead_signature_preimage": {
    "from": "private",
    "to": "pub(super)",
    "reason": "Unchanged implementation is needed by existing authority-root descendants; its new file is ead.rs."
  },
  "fn:verify_ead_signature": {
    "from": "private",
    "to": "pub(super)",
    "reason": "Unchanged implementation is needed by existing authority-root descendants; its new file is ead.rs."
  },
  "fn:ead_signer_key": {
    "from": "private",
    "to": "pub(super)",
    "reason": "Unchanged implementation is needed by existing authority-root descendants; its new file is ead.rs."
  },
  "fn:verify_detached_ead_signature": {
    "from": "private",
    "to": "pub(super)",
    "reason": "Unchanged implementation is needed by existing authority-root descendants; its new file is ead.rs."
  },
  "fn:ead_record_ref_value": {
    "from": "private",
    "to": "pub(super)",
    "reason": "Unchanged implementation is needed by existing authority-root descendants; its new file is ead.rs."
  },
  "fn:ead_record_pointer": {
    "from": "private",
    "to": "pub(super)",
    "reason": "Unchanged implementation is needed by existing authority-root descendants; its new file is ead.rs."
  },
  "fn:verify_ead_admission_record": {
    "from": "private",
    "to": "pub(super)",
    "reason": "Unchanged implementation is needed by existing authority-root descendants; its new file is ead.rs."
  },
  "fn:verify_ead_recipe_digest": {
    "from": "private",
    "to": "pub(super)",
    "reason": "Unchanged implementation is needed by existing authority-root descendants; its new file is ead.rs."
  },
  "fn:json_has_forbidden_ead_witness": {
    "from": "private",
    "to": "pub(super)",
    "reason": "Unchanged implementation is needed by existing authority-root descendants; its new file is ead.rs."
  },
  "fn:json_contains_ead_object": {
    "from": "private",
    "to": "pub(super)",
    "reason": "Unchanged implementation is needed by existing authority-root descendants; its new file is ead.rs."
  },
  "fn:verify_no_future_ead_authority_witness": {
    "from": "private",
    "to": "pub(super)",
    "reason": "Unchanged implementation is needed by existing authority-root descendants; its new file is ead.rs."
  },
  "fn:verify_ead_backward_references": {
    "from": "private",
    "to": "pub(super)",
    "reason": "Unchanged implementation is needed by existing authority-root descendants; its new file is ead.rs."
  },
  "fn:verify_t2_pre_marker_pointer": {
    "from": "private",
    "to": "pub(super)",
    "reason": "Unchanged implementation is needed by existing authority-root descendants; its new file is ead.rs."
  },
  "fn:selected_bootstrap_ead_vectors": {
    "from": "private",
    "to": "pub(super)",
    "reason": "Unchanged implementation is needed by existing authority-root descendants; its new file is ead.rs."
  },
  "fn:verify_bootstrap_ead_vectors": {
    "from": "private",
    "to": "pub(super)",
    "reason": "Unchanged implementation is needed by existing authority-root descendants; its new file is ead.rs."
  },
  "fn:verify_bootstrap_ead_frames": {
    "from": "private",
    "to": "pub(super)",
    "reason": "Unchanged implementation is needed by existing authority-root descendants; its new file is ead.rs."
  },
  "fn:bootstrap_ead_vector_verdict": {
    "from": "private",
    "to": "pub(super)",
    "reason": "Unchanged implementation is needed by existing authority-root descendants; its new file is ead.rs."
  },
  "fn:roster_carrier_vector_rejection": {
    "from": "private",
    "to": "pub(super)",
    "reason": "Unchanged implementation is needed by existing authority-root descendants; its new file is trust_roster.rs."
  },
  "fn:trust_roster_rejection": {
    "from": "private",
    "to": "pub(super)",
    "reason": "Unchanged implementation is needed by existing authority-root descendants; its new file is trust_roster.rs."
  },
  "fn:trust_roster_object": {
    "from": "private",
    "to": "pub(super)",
    "reason": "Unchanged implementation is needed by existing authority-root descendants; its new file is trust_roster.rs."
  },
  "fn:trust_roster_text": {
    "from": "private",
    "to": "pub(super)",
    "reason": "Unchanged implementation is needed by existing authority-root descendants; its new file is trust_roster.rs."
  },
  "fn:trust_roster_u64": {
    "from": "private",
    "to": "pub(super)",
    "reason": "Unchanged implementation is needed by existing authority-root descendants; its new file is trust_roster.rs."
  },
  "fn:trust_roster_has_only_fields": {
    "from": "private",
    "to": "pub(super)",
    "reason": "Unchanged implementation is needed by existing authority-root descendants; its new file is trust_roster.rs."
  },
  "fn:trust_roster_without_fields": {
    "from": "private",
    "to": "pub(super)",
    "reason": "Unchanged implementation is needed by existing authority-root descendants; its new file is trust_roster.rs."
  },
  "fn:trust_roster_domain_digest": {
    "from": "private",
    "to": "pub(super)",
    "reason": "Unchanged implementation is needed by existing authority-root descendants; its new file is trust_roster.rs."
  },
  "fn:trust_roster_signature_preimage": {
    "from": "private",
    "to": "pub(super)",
    "reason": "Unchanged implementation is needed by existing authority-root descendants; its new file is trust_roster.rs."
  },
  "fn:parse_bootstrap_control_root": {
    "from": "private",
    "to": "pub(super)",
    "reason": "Unchanged implementation is needed by existing authority-root descendants; its new file is trust_roster.rs."
  },
  "fn:bootstrap_control_roots_are_duplicate": {
    "from": "private",
    "to": "pub(super)",
    "reason": "Unchanged implementation is needed by existing authority-root descendants; its new file is trust_roster.rs."
  },
  "fn:require_distinct_controller_root": {
    "from": "private",
    "to": "pub(super)",
    "reason": "Unchanged implementation is needed by existing authority-root descendants; its new file is trust_roster.rs."
  },
  "fn:expected_roster_digest": {
    "from": "private",
    "to": "pub(super)",
    "reason": "Unchanged implementation is needed by existing authority-root descendants; its new file is trust_roster.rs."
  },
  "fn:required_trust_roster_signature": {
    "from": "private",
    "to": "pub(super)",
    "reason": "Unchanged implementation is needed by existing authority-root descendants; its new file is trust_roster.rs."
  },
  "fn:verify_control_root_signature": {
    "from": "private",
    "to": "pub(super)",
    "reason": "Unchanged implementation is needed by existing authority-root descendants; its new file is trust_roster.rs."
  },
  "fn:verify_marker_ceremony_signature": {
    "from": "private",
    "to": "pub(super)",
    "reason": "Unchanged implementation is needed by existing authority-root descendants; its new file is trust_roster.rs."
  },
  "fn:verify_bootstrap_trust_roster_genesis": {
    "from": "private",
    "to": "pub(super)",
    "reason": "Unchanged implementation is needed by existing authority-root descendants; its new file is trust_roster.rs."
  },
  "fn:verify_bootstrap_trust_roster_rotation": {
    "from": "private",
    "to": "pub(super)",
    "reason": "Unchanged implementation is needed by existing authority-root descendants; its new file is trust_roster.rs."
  },
  "fn:verify_bootstrap_trust_roster_sequence": {
    "from": "private",
    "to": "pub(super)",
    "reason": "Unchanged implementation is needed by existing authority-root descendants; its new file is trust_roster.rs."
  },
  "fn:selected_bootstrap_roster_carrier_vectors": {
    "from": "private",
    "to": "pub(super)",
    "reason": "Unchanged implementation is needed by existing authority-root descendants; its new file is trust_roster.rs."
  },
  "fn:bootstrap_roster_vector_cardinality_rejection": {
    "from": "private",
    "to": "pub(super)",
    "reason": "Unchanged implementation is needed by existing authority-root descendants; its new file is trust_roster.rs."
  },
  "fn:verify_bootstrap_roster_carrier_vectors": {
    "from": "private",
    "to": "pub(super)",
    "reason": "Unchanged implementation is needed by existing authority-root descendants; its new file is trust_roster.rs."
  },
  "fn:verify_bootstrap_roster_carriers": {
    "from": "private",
    "to": "pub(super)",
    "reason": "Unchanged implementation is needed by existing authority-root descendants; its new file is trust_roster.rs."
  },
  "fn:verify_bootstrap_trust_roster": {
    "from": "private",
    "to": "pub(super)",
    "reason": "Unchanged implementation is needed by existing authority-root descendants; its new file is trust_roster.rs."
  },
  "fn:status_carrier_vector_rejection": {
    "from": "private",
    "to": "pub(super)",
    "reason": "Unchanged implementation is needed by existing authority-root descendants; its new file is status_carriers.rs."
  },
  "associated_const:BootstrapStatusRecipeArm::ALL": {
    "from": "private",
    "to": "pub(super)",
    "reason": "Unchanged implementation is needed by existing authority-root descendants; its new file is status_carriers.rs."
  },
  "method:BootstrapStatusRecipeArm::from_route": {
    "from": "private",
    "to": "pub(super)",
    "reason": "Unchanged implementation is needed by existing authority-root descendants; its new file is status_carriers.rs."
  },
  "method:BootstrapStatusRecipeArm::schema_source": {
    "from": "private",
    "to": "pub(super)",
    "reason": "Unchanged implementation is needed by existing authority-root descendants; its new file is status_carriers.rs."
  },
  "method:BootstrapStatusRecipeArm::expected_role": {
    "from": "private",
    "to": "pub(super)",
    "reason": "Unchanged implementation is needed by existing authority-root descendants; its new file is status_carriers.rs."
  },
  "method:BootstrapStatusRecipeArm::digest_field": {
    "from": "private",
    "to": "pub(super)",
    "reason": "Unchanged implementation is needed by existing authority-root descendants; its new file is status_carriers.rs."
  },
  "method:BootstrapStatusRecipeArm::digest_domain": {
    "from": "private",
    "to": "pub(super)",
    "reason": "Unchanged implementation is needed by existing authority-root descendants; its new file is status_carriers.rs."
  },
  "method:BootstrapStatusRecipeArm::signature_domain": {
    "from": "private",
    "to": "pub(super)",
    "reason": "Unchanged implementation is needed by existing authority-root descendants; its new file is status_carriers.rs."
  },
  "method:BootstrapStatusRecipeArm::pop_signature_domain": {
    "from": "private",
    "to": "pub(super)",
    "reason": "Unchanged implementation is needed by existing authority-root descendants; its new file is status_carriers.rs."
  },
  "method:BootstrapStatusRecipeArm::is_host_witness_enrollment": {
    "from": "private",
    "to": "pub(super)",
    "reason": "Unchanged implementation is needed by existing authority-root descendants; its new file is status_carriers.rs."
  },
  "fn:bootstrap_ead_signer_keys": {
    "from": "private",
    "to": "pub(super)",
    "reason": "Unchanged implementation is needed by existing authority-root descendants; its new file is status_carriers.rs."
  },
  "fn:status_value_without_fields": {
    "from": "private",
    "to": "pub(super)",
    "reason": "Unchanged implementation is needed by existing authority-root descendants; its new file is status_carriers.rs."
  },
  "fn:assert_status_closed_schema": {
    "from": "private",
    "to": "pub(super)",
    "reason": "Unchanged implementation is needed by existing authority-root descendants; its new file is status_carriers.rs."
  },
  "fn:decode_status_canonical_bytes": {
    "from": "private",
    "to": "pub(super)",
    "reason": "Unchanged implementation is needed by existing authority-root descendants; its new file is status_carriers.rs."
  },
  "fn:status_signature_preimage": {
    "from": "private",
    "to": "pub(super)",
    "reason": "Unchanged implementation is needed by existing authority-root descendants; its new file is status_carriers.rs."
  },
  "fn:parse_status_subject_key": {
    "from": "private",
    "to": "pub(super)",
    "reason": "Unchanged implementation is needed by existing authority-root descendants; its new file is status_carriers.rs."
  },
  "fn:verify_status_signature_metadata_and_crypto": {
    "from": "private",
    "to": "pub(super)",
    "reason": "Unchanged implementation is needed by existing authority-root descendants; its new file is status_carriers.rs."
  },
  "fn:status_admission_root_for_signature": {
    "from": "private",
    "to": "pub(super)",
    "reason": "Unchanged implementation is needed by existing authority-root descendants; its new file is status_carriers.rs."
  },
  "fn:verify_enrollment_pop_witness": {
    "from": "private",
    "to": "pub(super)",
    "reason": "Unchanged implementation is needed by existing authority-root descendants; its new file is status_carriers.rs."
  },
  "fn:verify_one_bootstrap_status_recipe": {
    "from": "private",
    "to": "pub(super)",
    "reason": "Unchanged implementation is needed by existing authority-root descendants; its new file is status_carriers.rs."
  },
  "fn:selected_bootstrap_status_carrier_vectors": {
    "from": "private",
    "to": "pub(super)",
    "reason": "Unchanged implementation is needed by existing authority-root descendants; its new file is status_carriers.rs."
  },
  "fn:bootstrap_status_vector_cardinality_rejection": {
    "from": "private",
    "to": "pub(super)",
    "reason": "Unchanged implementation is needed by existing authority-root descendants; its new file is status_carriers.rs."
  },
  "fn:verify_bootstrap_status_carrier_vectors": {
    "from": "private",
    "to": "pub(super)",
    "reason": "Unchanged implementation is needed by existing authority-root descendants; its new file is status_carriers.rs."
  },
  "fn:verify_bootstrap_status_carriers": {
    "from": "private",
    "to": "pub(super)",
    "reason": "Unchanged implementation is needed by existing authority-root descendants; its new file is status_carriers.rs."
  },
  "associated_const:RuntimeObservationArm::ALL": {
    "from": "private",
    "to": "pub(super)",
    "reason": "Unchanged implementation is needed by existing authority-root descendants; its new file is runtime_observations.rs."
  },
  "method:RuntimeObservationArm::from_value": {
    "from": "private",
    "to": "pub(super)",
    "reason": "Unchanged implementation is needed by existing authority-root descendants; its new file is runtime_observations.rs."
  },
  "method:RuntimeObservationArm::subject_role": {
    "from": "private",
    "to": "pub(super)",
    "reason": "Unchanged implementation is needed by existing authority-root descendants; its new file is runtime_observations.rs."
  },
  "method:RuntimeObservationArm::signature_domain": {
    "from": "private",
    "to": "pub(super)",
    "reason": "Unchanged implementation is needed by existing authority-root descendants; its new file is runtime_observations.rs."
  },
  "fn:runtime_observation_rejection": {
    "from": "private",
    "to": "pub(super)",
    "reason": "Unchanged implementation is needed by existing authority-root descendants; its new file is runtime_observations.rs."
  },
  "fn:runtime_observation_value_without_fields": {
    "from": "private",
    "to": "pub(super)",
    "reason": "Unchanged implementation is needed by existing authority-root descendants; its new file is runtime_observations.rs."
  },
  "fn:exact_runtime_observation_payload": {
    "from": "private",
    "to": "pub(super)",
    "reason": "Unchanged implementation is needed by existing authority-root descendants; its new file is runtime_observations.rs."
  },
  "fn:assert_runtime_observation_constants": {
    "from": "private",
    "to": "pub(super)",
    "reason": "Unchanged implementation is needed by existing authority-root descendants; its new file is runtime_observations.rs."
  },
  "fn:assert_runtime_observation_schema": {
    "from": "private",
    "to": "pub(super)",
    "reason": "Unchanged implementation is needed by existing authority-root descendants; its new file is runtime_observations.rs."
  },
  "fn:runtime_observation_signature_preimage": {
    "from": "private",
    "to": "pub(super)",
    "reason": "Unchanged implementation is needed by existing authority-root descendants; its new file is runtime_observations.rs."
  },
  "fn:runtime_observation_signer_key": {
    "from": "private",
    "to": "pub(super)",
    "reason": "Unchanged implementation is needed by existing authority-root descendants; its new file is runtime_observations.rs."
  },
  "fn:verify_runtime_observation_signature": {
    "from": "private",
    "to": "pub(super)",
    "reason": "Unchanged implementation is needed by existing authority-root descendants; its new file is runtime_observations.rs."
  },
  "fn:selected_bootstrap_runtime_observations": {
    "from": "private",
    "to": "pub(super)",
    "reason": "Unchanged implementation is needed by existing authority-root descendants; its new file is runtime_observations.rs."
  },
  "fn:verify_bootstrap_runtime_observation_vectors": {
    "from": "private",
    "to": "pub(super)",
    "reason": "Unchanged implementation is needed by existing authority-root descendants; its new file is runtime_observations.rs."
  },
  "fn:verify_bootstrap_runtime_observations": {
    "from": "private",
    "to": "pub(super)",
    "reason": "Unchanged implementation is needed by existing authority-root descendants; its new file is runtime_observations.rs."
  },
  "fn:bootstrap_runtime_observation_verdict": {
    "from": "private",
    "to": "pub(super)",
    "reason": "Unchanged implementation is needed by existing authority-root descendants; its new file is runtime_observations.rs."
  },
  "method:BootstrapBranchKind::from_value": {
    "from": "private",
    "to": "pub(super)",
    "reason": "Unchanged implementation is needed by existing authority-root descendants; its new file is branch_witness.rs."
  },
  "fn:branch_witness_rejection": {
    "from": "private",
    "to": "pub(super)",
    "reason": "Unchanged implementation is needed by existing authority-root descendants; its new file is branch_witness.rs."
  },
  "fn:branch_value_without_fields": {
    "from": "private",
    "to": "pub(super)",
    "reason": "Unchanged implementation is needed by existing authority-root descendants; its new file is branch_witness.rs."
  },
  "fn:branch_signature_preimage": {
    "from": "private",
    "to": "pub(super)",
    "reason": "Unchanged implementation is needed by existing authority-root descendants; its new file is branch_witness.rs."
  },
  "fn:branch_signer_key": {
    "from": "private",
    "to": "pub(super)",
    "reason": "Unchanged implementation is needed by existing authority-root descendants; its new file is branch_witness.rs."
  },
  "fn:verify_branch_role_signature": {
    "from": "private",
    "to": "pub(super)",
    "reason": "Unchanged implementation is needed by existing authority-root descendants; its new file is branch_witness.rs."
  },
  "fn:branch_runner_carrier_pointer": {
    "from": "private",
    "to": "pub(super)",
    "reason": "Unchanged implementation is needed by existing authority-root descendants; its new file is branch_witness.rs."
  },
  "fn:resolve_branch_status_carrier": {
    "from": "private",
    "to": "pub(super)",
    "reason": "Unchanged implementation is needed by existing authority-root descendants; its new file is branch_witness.rs."
  },
  "fn:resolve_branch_enrollment_status_authority": {
    "from": "private",
    "to": "pub(super)",
    "reason": "Unchanged implementation is needed by existing authority-root descendants; its new file is branch_witness.rs."
  },
  "fn:branch_admission_record_pointer": {
    "from": "private",
    "to": "pub(super)",
    "reason": "Unchanged implementation is needed by existing authority-root descendants; its new file is branch_witness.rs."
  },
  "fn:branch_admission_pointer_aliases_equal": {
    "from": "private",
    "to": "pub(super)",
    "reason": "Unchanged implementation is needed by existing authority-root descendants; its new file is branch_witness.rs."
  },
  "fn:resolve_branch_admission_record": {
    "from": "private",
    "to": "pub(super)",
    "reason": "Unchanged implementation is needed by existing authority-root descendants; its new file is branch_witness.rs."
  },
  "fn:verify_branch_admission_action_signature": {
    "from": "private",
    "to": "pub(super)",
    "reason": "Unchanged implementation is needed by existing authority-root descendants; its new file is branch_witness.rs."
  },
  "fn:assert_genesis_branch_authority": {
    "from": "private",
    "to": "pub(super)",
    "reason": "Unchanged implementation is needed by existing authority-root descendants; its new file is branch_witness.rs."
  },
  "fn:assert_supersession_branch_authority": {
    "from": "private",
    "to": "pub(super)",
    "reason": "Unchanged implementation is needed by existing authority-root descendants; its new file is branch_witness.rs."
  },
  "fn:exact_branch_payload": {
    "from": "private",
    "to": "pub(super)",
    "reason": "Unchanged implementation is needed by existing authority-root descendants; its new file is branch_witness.rs."
  },
  "fn:verify_bootstrap_branch_witnesses": {
    "from": "private",
    "to": "pub(super)",
    "reason": "Unchanged implementation is needed by existing authority-root descendants; its new file is branch_witness.rs."
  },
  "fn:selected_bootstrap_branch_witnesses": {
    "from": "private",
    "to": "pub(super)",
    "reason": "Unchanged implementation is needed by existing authority-root descendants; its new file is branch_witness.rs."
  },
  "fn:verify_bootstrap_branch_witness": {
    "from": "private",
    "to": "pub(super)",
    "reason": "Unchanged implementation is needed by existing authority-root descendants; its new file is branch_witness.rs."
  },
  "fn:bootstrap_branch_witness_verdict": {
    "from": "private",
    "to": "pub(super)",
    "reason": "Unchanged implementation is needed by existing authority-root descendants; its new file is branch_witness.rs."
  },
  "fn:pre_lock_hello_rejection": {
    "from": "private",
    "to": "pub(super)",
    "reason": "Unchanged implementation is needed by existing authority-root descendants; its new file is session_hello.rs."
  },
  "fn:duplicated_hello_carrier": {
    "from": "private",
    "to": "pub(super)",
    "reason": "Unchanged implementation is needed by existing authority-root descendants; its new file is session_hello.rs."
  },
  "fn:hello_value_without_fields": {
    "from": "private",
    "to": "pub(super)",
    "reason": "Unchanged implementation is needed by existing authority-root descendants; its new file is session_hello.rs."
  },
  "fn:verify_hello_campaign_lifecycle": {
    "from": "private",
    "to": "pub(super)",
    "reason": "Unchanged implementation is needed by existing authority-root descendants; its new file is session_hello.rs."
  },
  "fn:pre_lock_hello_signature_preimage": {
    "from": "private",
    "to": "pub(super)",
    "reason": "Unchanged implementation is needed by existing authority-root descendants; its new file is session_hello.rs."
  },
  "fn:hello_signer_key": {
    "from": "private",
    "to": "pub(super)",
    "reason": "Unchanged implementation is needed by existing authority-root descendants; its new file is session_hello.rs."
  },
  "fn:verify_pre_lock_hello_signature": {
    "from": "private",
    "to": "pub(super)",
    "reason": "Unchanged implementation is needed by existing authority-root descendants; its new file is session_hello.rs."
  },
  "fn:hello_semantic_vector_digest": {
    "from": "private",
    "to": "pub(super)",
    "reason": "Unchanged implementation is needed by existing authority-root descendants; its new file is session_hello.rs."
  },
  "fn:hello_count": {
    "from": "private",
    "to": "pub(super)",
    "reason": "Unchanged implementation is needed by existing authority-root descendants; its new file is session_hello.rs."
  },
  "fn:hello_digest_equals": {
    "from": "private",
    "to": "pub(super)",
    "reason": "Unchanged implementation is needed by existing authority-root descendants; its new file is session_hello.rs."
  },
  "fn:verify_pre_lock_session_hello_frame": {
    "from": "private",
    "to": "pub(super)",
    "reason": "Unchanged implementation is needed by existing authority-root descendants; its new file is session_hello.rs."
  },
  "fn:verify_pre_lock_session_hello": {
    "from": "private",
    "to": "pub(super)",
    "reason": "Unchanged implementation is needed by existing authority-root descendants; its new file is session_hello.rs."
  },
  "fn:pre_lock_session_hello_verdict": {
    "from": "private",
    "to": "pub(super)",
    "reason": "Unchanged implementation is needed by existing authority-root descendants; its new file is session_hello.rs."
  },
  "fn:bootstrap_status_carrier_vector_verdict": {
    "from": "private",
    "to": "pub(super)",
    "reason": "Unchanged implementation is needed by existing authority-root descendants; its new file is session_hello.rs."
  },
  "fn:bootstrap_trust_roster_verdict": {
    "from": "private",
    "to": "pub(super)",
    "reason": "Unchanged implementation is needed by existing authority-root descendants; its new file is session_hello.rs."
  },
  "fn:bootstrap_roster_carrier_vector_verdict": {
    "from": "private",
    "to": "pub(super)",
    "reason": "Unchanged implementation is needed by existing authority-root descendants; its new file is session_hello.rs."
  },
  "method:DirectoryCapability::open_child": {
    "from": "private",
    "to": "pub(super)",
    "reason": "Unchanged implementation is needed by existing authority-root descendants; its new file is receiver_store.rs."
  },
  "method:DirectoryCapability::assert_live": {
    "from": "private",
    "to": "pub(super)",
    "reason": "Unchanged implementation is needed by existing authority-root descendants; its new file is receiver_store.rs."
  },
  "method:FixedDirectoryCapabilities::open": {
    "from": "private",
    "to": "pub(super)",
    "reason": "Unchanged implementation is needed by existing authority-root descendants; its new file is receiver_store.rs."
  },
  "method:FixedDirectoryCapabilities::assert_live": {
    "from": "private",
    "to": "pub(super)",
    "reason": "Unchanged implementation is needed by existing authority-root descendants; its new file is receiver_store.rs."
  },
  "method:ReceiverLockGuard::acquire": {
    "from": "private",
    "to": "pub(super)",
    "reason": "Unchanged implementation is needed by existing authority-root descendants; its new file is receiver_store.rs."
  },
  "method:ReceiverLockGuard::assert_identity": {
    "from": "private",
    "to": "pub(super)",
    "reason": "Unchanged implementation is needed by existing authority-root descendants; its new file is receiver_store.rs."
  },
  "method:ReceiverLockGuard::assert_identity_and_locks_held": {
    "from": "private",
    "to": "pub(super)",
    "reason": "Unchanged implementation is needed by existing authority-root descendants; its new file is receiver_store.rs."
  },
  "method:ReceiverLockGuard::identity": {
    "from": "private",
    "to": "pub(super)",
    "reason": "Unchanged implementation is needed by existing authority-root descendants; its new file is receiver_store.rs."
  },
  "fn:sidecar_session_anchor_rejection": {
    "from": "private",
    "to": "pub(super)",
    "reason": "Unchanged implementation is needed by existing authority-root descendants; its new file is session_anchor.rs."
  },
  "method:SidecarSessionAnchorAuthority::resolve_signer": {
    "from": "private",
    "to": "pub(super)",
    "reason": "Unchanged implementation is needed by existing authority-root descendants; its new file is session_anchor.rs."
  },
  "fn:sidecar_session_anchor_campaign_id": {
    "from": "private",
    "to": "pub(super)",
    "reason": "Unchanged implementation is needed by existing authority-root descendants; its new file is session_anchor.rs."
  },
  "method:ExplicitSessionGenesisCeremony::from_local_marker": {
    "from": "private",
    "to": "pub(super)",
    "reason": "Unchanged implementation is needed by existing authority-root descendants; its new file is session_anchor.rs."
  },
  "method:SessionAnchorReplayStart::bootstrap_v2_replay_mode": {
    "from": "private",
    "to": "pub(super)",
    "reason": "Unchanged implementation is needed by existing authority-root descendants; its new file is session_anchor.rs."
  },
  "fn:session_anchor_head_parts": {
    "from": "private",
    "to": "pub(super)",
    "reason": "Unchanged implementation is needed by existing authority-root descendants; its new file is session_anchor.rs."
  },
  "fn:session_anchor_signature_preimage": {
    "from": "private",
    "to": "pub(super)",
    "reason": "Unchanged implementation is needed by existing authority-root descendants; its new file is session_anchor.rs."
  },
  "method:SidecarSessionAnchorStore::under_receiver_lock": {
    "from": "private",
    "to": "pub(super)",
    "reason": "Unchanged implementation is needed by existing authority-root descendants; its new file is session_anchor.rs."
  },
  "method:SidecarSessionAnchorStore::begin_explicit_genesis": {
    "from": "private",
    "to": "pub(super)",
    "reason": "Unchanged implementation is needed by existing authority-root descendants; its new file is session_anchor.rs."
  },
  "method:SidecarSessionAnchorStore::load_retained": {
    "from": "private",
    "to": "pub(super)",
    "reason": "Unchanged implementation is needed by existing authority-root descendants; its new file is session_anchor.rs."
  },
  "method:SidecarSessionAnchorStore::read_anchor_bytes": {
    "from": "private",
    "to": "pub(super)",
    "reason": "Unchanged implementation is needed by existing authority-root descendants; its new file is session_anchor.rs."
  },
  "method:SidecarSessionAnchorStore::read_retained": {
    "from": "private",
    "to": "pub(super)",
    "reason": "Unchanged implementation is needed by existing authority-root descendants; its new file is session_anchor.rs."
  },
  "method:SidecarSessionAnchorStore::persist_anchor_bytes": {
    "from": "private",
    "to": "pub(super)",
    "reason": "Unchanged implementation is needed by existing authority-root descendants; its new file is session_anchor.rs."
  },
  "method:SidecarSessionAnchorStore::retain_verified_session": {
    "from": "private",
    "to": "pub(super)",
    "reason": "Unchanged implementation is needed by existing authority-root descendants; its new file is session_anchor.rs."
  },
  "method:SidecarSessionAnchorStore::retain_verified_session_with_interruption": {
    "from": "private",
    "to": "pub(super)",
    "reason": "Unchanged implementation is needed by existing authority-root descendants; its new file is session_anchor.rs."
  },
  "method:SidecarSessionAnchorStore::retain_verified_session_inner": {
    "from": "private",
    "to": "pub(super)",
    "reason": "Unchanged implementation is needed by existing authority-root descendants; its new file is session_anchor.rs."
  },
  "fn:whole_file_fcntl_lock": {
    "from": "private",
    "to": "pub(super)",
    "reason": "Unchanged implementation is needed by existing authority-root descendants; its new file is receiver_store.rs."
  },
  "method:PreBootstrapReceiverStore::acquire": {
    "from": "private",
    "to": "pub(super)",
    "reason": "Unchanged implementation is needed by existing authority-root descendants; its new file is session_anchor.rs."
  },
  "method:PreBootstrapReceiverStore::select_session_anchor_replay_start": {
    "from": "private",
    "to": "pub(super)",
    "reason": "Unchanged implementation is needed by existing authority-root descendants; its new file is session_anchor.rs."
  },
  "method:InheritedFdProcessHardeningProof::observe": {
    "from": "private",
    "to": "pub(super)",
    "reason": "Unchanged implementation is needed by existing authority-root descendants; its new file is receiver_store.rs."
  },
  "fn:assert_descriptor_cloexec": {
    "from": "private",
    "to": "pub(super)",
    "reason": "Unchanged implementation is needed by existing authority-root descendants; its new file is receiver_store.rs."
  },
  "fn:read_receiver_fdinfo_once": {
    "from": "private",
    "to": "pub(super)",
    "reason": "Unchanged implementation is needed by existing authority-root descendants; its new file is receiver_store.rs."
  },
  "fn:read_receiver_fdinfo_from": {
    "from": "private",
    "to": "pub(super)",
    "reason": "Unchanged implementation is needed by existing authority-root descendants; its new file is receiver_store.rs."
  },
  "fn:observe_proc_lock": {
    "from": "private",
    "to": "pub(super)",
    "reason": "Unchanged implementation is needed by existing authority-root descendants; its new file is receiver_store.rs."
  },
  "fn:observe_proc_lock_in": {
    "from": "private",
    "to": "pub(super)",
    "reason": "Unchanged implementation is needed by existing authority-root descendants; its new file is receiver_store.rs."
  },
  "fn:observe_fcntl_lock": {
    "from": "private",
    "to": "pub(super)",
    "reason": "Unchanged implementation is needed by existing authority-root descendants; its new file is receiver_store.rs."
  },
  "fn:observe_flock_lock": {
    "from": "private",
    "to": "pub(super)",
    "reason": "Unchanged implementation is needed by existing authority-root descendants; its new file is receiver_store.rs."
  },
  "fn:observe_darwin_flock_lock": {
    "from": "private",
    "to": "pub(super)",
    "reason": "Unchanged implementation is needed by existing authority-root descendants; its new file is receiver_store.rs."
  },
  "fn:verify_hardening_capability_evidence": {
    "from": "private",
    "to": "pub(super)",
    "reason": "Unchanged implementation is needed by existing authority-root descendants; its new file is receiver_store.rs."
  },
  "method:ValidityWindow::from_payload": {
    "from": "private",
    "to": "pub(super)",
    "reason": "Unchanged implementation is needed by existing authority-root descendants; its new file is clock.rs."
  },
  "method:ValidityWindow::assert_live": {
    "from": "private",
    "to": "pub(super)",
    "reason": "Unchanged implementation is needed by existing authority-root descendants; its new file is clock.rs."
  },
  "method:JournalReplay::latest_receipt": {
    "from": "private",
    "to": "pub(super)",
    "reason": "Unchanged implementation is needed by existing authority-root descendants; its new file is journals.rs."
  },
  "method:CompletedStoreReplay::replay": {
    "from": "private",
    "to": "pub(super)",
    "reason": "Unchanged implementation is needed by existing authority-root descendants; its new file is journals.rs."
  },
  "method:StoreJournals::open": {
    "from": "private",
    "to": "pub(super)",
    "reason": "Unchanged implementation is needed by existing authority-root descendants; its new file is journals.rs."
  },
  "method:StoreJournals::replay": {
    "from": "private",
    "to": "pub(super)",
    "reason": "Unchanged implementation is needed by existing authority-root descendants; its new file is journals.rs."
  },
  "method:StoreJournals::journal": {
    "from": "private",
    "to": "pub(super)",
    "reason": "Unchanged implementation is needed by existing authority-root descendants; its new file is journals.rs."
  },
  "method:StoreJournals::journal_mut": {
    "from": "private",
    "to": "pub(super)",
    "reason": "Unchanged implementation is needed by existing authority-root descendants; its new file is journals.rs."
  },
  "method:StoreJournals::assert_live": {
    "from": "private",
    "to": "pub(super)",
    "reason": "Unchanged implementation is needed by existing authority-root descendants; its new file is journals.rs."
  },
  "method:StoreJournals::complete_descriptor_replay": {
    "from": "private",
    "to": "pub(super)",
    "reason": "Unchanged implementation is needed by existing authority-root descendants; its new file is journals.rs."
  },
  "method:StoreJournals::append": {
    "from": "private",
    "to": "pub(super)",
    "reason": "Unchanged implementation is needed by existing authority-root descendants; its new file is journals.rs."
  },
  "method:StoreJournals::append_expected": {
    "from": "private",
    "to": "pub(super)",
    "reason": "Unchanged implementation is needed by existing authority-root descendants; its new file is journals.rs."
  },
  "method:StoreJournals::append_from_expectation": {
    "from": "private",
    "to": "pub(super)",
    "reason": "Unchanged implementation is needed by existing authority-root descendants; its new file is journals.rs."
  },
  "fn:open_journal": {
    "from": "private",
    "to": "pub(super)",
    "reason": "Unchanged implementation is needed by existing authority-root descendants; its new file is journals.rs."
  },
  "fn:journal_replay": {
    "from": "private",
    "to": "pub(super)",
    "reason": "Unchanged implementation is needed by existing authority-root descendants; its new file is journals.rs."
  },
  "fn:fixed_journal_id": {
    "from": "private",
    "to": "pub(super)",
    "reason": "Unchanged implementation is needed by existing authority-root descendants; its new file is journals.rs."
  },
  "fn:operation_append_expectation": {
    "from": "private",
    "to": "pub(super)",
    "reason": "Unchanged implementation is needed by existing authority-root descendants; its new file is recovery.rs."
  },
  "fn:verify_recovery_append_route": {
    "from": "private",
    "to": "pub(super)",
    "reason": "Unchanged implementation is needed by existing authority-root descendants; its new file is recovery.rs."
  },
  "fn:verify_resolved_dependency": {
    "from": "private",
    "to": "pub(super)",
    "reason": "Unchanged implementation is needed by existing authority-root descendants; its new file is recovery.rs."
  },
  "fn:verify_dependent_transaction_materialization": {
    "from": "private",
    "to": "pub(super)",
    "reason": "Unchanged implementation is needed by existing authority-root descendants; its new file is recovery.rs."
  },
  "method:AuthorityRecordKind::parse": {
    "from": "private",
    "to": "pub(super)",
    "reason": "Unchanged implementation is needed by existing authority-root descendants; its new file is lifecycle_records.rs."
  },
  "method:AuthorityRecordKind::wire_name": {
    "from": "private",
    "to": "pub(super)",
    "reason": "Unchanged implementation is needed by existing authority-root descendants; its new file is lifecycle_records.rs."
  },
  "method:AuthorityRecordKind::schema": {
    "from": "private",
    "to": "pub(super)",
    "reason": "Unchanged implementation is needed by existing authority-root descendants; its new file is lifecycle_records.rs."
  },
  "method:AuthorityRecordKind::tag": {
    "from": "private",
    "to": "pub(super)",
    "reason": "Unchanged implementation is needed by existing authority-root descendants; its new file is lifecycle_records.rs."
  },
  "method:AuthorityRecordKind::encoding": {
    "from": "private",
    "to": "pub(super)",
    "reason": "Unchanged implementation is needed by existing authority-root descendants; its new file is lifecycle_records.rs."
  },
  "method:AuthorityRecordKind::signer": {
    "from": "private",
    "to": "pub(super)",
    "reason": "Unchanged implementation is needed by existing authority-root descendants; its new file is lifecycle_records.rs."
  },
  "method:AuthorityRecordKind::dual_domain": {
    "from": "private",
    "to": "pub(super)",
    "reason": "Unchanged implementation is needed by existing authority-root descendants; its new file is lifecycle_records.rs."
  },
  "fn:lifecycle_signer_role": {
    "from": "private",
    "to": "pub(super)",
    "reason": "Unchanged implementation is needed by existing authority-root descendants; its new file is lifecycle_records.rs."
  },
  "fn:trusted_lifecycle_keys": {
    "from": "private",
    "to": "pub(super)",
    "reason": "Unchanged implementation is needed by existing authority-root descendants; its new file is lifecycle_records.rs."
  },
  "fn:selected_trusted_lifecycle_key": {
    "from": "private",
    "to": "pub(super)",
    "reason": "Unchanged implementation is needed by existing authority-root descendants; its new file is lifecycle_records.rs."
  },
  "fn:assert_lifecycle_envelope_ed25519_contract": {
    "from": "private",
    "to": "pub(super)",
    "reason": "Unchanged implementation is needed by existing authority-root descendants; its new file is lifecycle_records.rs."
  },
  "fn:ed25519_supplied_lifecycle_keys": {
    "from": "private",
    "to": "pub(super)",
    "reason": "Unchanged implementation is needed by existing authority-root descendants; its new file is lifecycle_records.rs."
  },
  "fn:verify_single_signer_envelope_against_trusted_keys": {
    "from": "private",
    "to": "pub(super)",
    "reason": "Unchanged implementation is needed by existing authority-root descendants; its new file is lifecycle_records.rs."
  },
  "fn:verify_dual_signer_envelope_against_trusted_keys": {
    "from": "private",
    "to": "pub(super)",
    "reason": "Unchanged implementation is needed by existing authority-root descendants; its new file is lifecycle_records.rs."
  },
  "fn:parse_authority_record": {
    "from": "private",
    "to": "pub(super)",
    "reason": "Unchanged implementation is needed by existing authority-root descendants; its new file is lifecycle_records.rs."
  },
  "method:LifecyclePhase::transition": {
    "from": "private",
    "to": "pub(super)",
    "reason": "Unchanged implementation is needed by existing authority-root descendants; its new file is lifecycle_records.rs."
  },
  "method:ReplayedLifecycle::empty": {
    "from": "private",
    "to": "pub(super)",
    "reason": "Unchanged implementation is needed by existing authority-root descendants; its new file is lifecycle_records.rs."
  },
  "fn:receiver_key_from_enrollment": {
    "from": "private",
    "to": "pub(super)",
    "reason": "Unchanged implementation is needed by existing authority-root descendants; its new file is lifecycle_records.rs."
  },
  "fn:replay_authority_lifecycle": {
    "from": "private",
    "to": "pub(super)",
    "reason": "Unchanged implementation is needed by existing authority-root descendants; its new file is lifecycle_records.rs."
  },
  "fn:verify_journal_head_binding": {
    "from": "private",
    "to": "pub(super)",
    "reason": "Unchanged implementation is needed by existing authority-root descendants; its new file is journals.rs."
  },
  "method:RecoveryPlan::parse": {
    "from": "private",
    "to": "pub(super)",
    "reason": "Unchanged implementation is needed by existing authority-root descendants; its new file is recovery.rs."
  },
  "method:RecoveryPlan::assert_initial_cut": {
    "from": "private",
    "to": "pub(super)",
    "reason": "Unchanged implementation is needed by existing authority-root descendants; its new file is recovery.rs."
  },
  "method:RecoveryExecution::append_plan": {
    "from": "private",
    "to": "pub(super)",
    "reason": "Unchanged implementation is needed by existing authority-root descendants; its new file is recovery.rs."
  },
  "method:RecoveryExecution::validate_intent": {
    "from": "private",
    "to": "pub(super)",
    "reason": "Unchanged implementation is needed by existing authority-root descendants; its new file is recovery.rs."
  },
  "method:RecoveryExecution::execute_intent": {
    "from": "private",
    "to": "pub(super)",
    "reason": "Unchanged implementation is needed by existing authority-root descendants; its new file is recovery.rs."
  },
  "method:RecoveryExecution::execute_intent_once": {
    "from": "private",
    "to": "pub(super)",
    "reason": "Unchanged implementation is needed by existing authority-root descendants; its new file is recovery.rs."
  },
  "method:RecoveryExecution::append_completion": {
    "from": "private",
    "to": "pub(super)",
    "reason": "Unchanged implementation is needed by existing authority-root descendants; its new file is recovery.rs."
  },
  "method:RecoveryExecution::append_inventory": {
    "from": "private",
    "to": "pub(super)",
    "reason": "Unchanged implementation is needed by existing authority-root descendants; its new file is recovery.rs."
  },
  "method:RecoveryExecution::is_complete": {
    "from": "private",
    "to": "pub(super)",
    "reason": "Unchanged implementation is needed by existing authority-root descendants; its new file is recovery.rs."
  },
  "fn:inventory_item_key": {
    "from": "private",
    "to": "pub(super)",
    "reason": "Unchanged implementation is needed by existing authority-root descendants; its new file is filesystem.rs."
  },
  "fn:verify_inventory_item": {
    "from": "private",
    "to": "pub(super)",
    "reason": "Unchanged implementation is needed by existing authority-root descendants; its new file is filesystem.rs."
  },
  "fn:directory_for_role": {
    "from": "private",
    "to": "pub(super)",
    "reason": "Unchanged implementation is needed by existing authority-root descendants; its new file is filesystem.rs."
  },
  "fn:validate_entry_name": {
    "from": "private",
    "to": "pub(super)",
    "reason": "Unchanged implementation is needed by existing authority-root descendants; its new file is filesystem.rs."
  },
  "fn:allocation_unit": {
    "from": "private",
    "to": "pub(super)",
    "reason": "Unchanged implementation is needed by existing authority-root descendants; its new file is filesystem.rs."
  },
  "fn:file_metadata_value": {
    "from": "private",
    "to": "pub(super)",
    "reason": "Unchanged implementation is needed by existing authority-root descendants; its new file is filesystem.rs."
  },
  "fn:directory_identity_value": {
    "from": "private",
    "to": "pub(super)",
    "reason": "Unchanged implementation is needed by existing authority-root descendants; its new file is filesystem.rs."
  },
  "fn:open_entry": {
    "from": "private",
    "to": "pub(super)",
    "reason": "Unchanged implementation is needed by existing authority-root descendants; its new file is filesystem.rs."
  },
  "fn:observed_entry": {
    "from": "private",
    "to": "pub(super)",
    "reason": "Unchanged implementation is needed by existing authority-root descendants; its new file is filesystem.rs."
  },
  "fn:filesystem_entry_sort_key": {
    "from": "private",
    "to": "pub(super)",
    "reason": "Unchanged implementation is needed by existing authority-root descendants; its new file is filesystem.rs."
  },
  "fn:entry_parts": {
    "from": "private",
    "to": "pub(super)",
    "reason": "Unchanged implementation is needed by existing authority-root descendants; its new file is filesystem.rs."
  },
  "fn:destination_parts": {
    "from": "private",
    "to": "pub(super)",
    "reason": "Unchanged implementation is needed by existing authority-root descendants; its new file is filesystem.rs."
  },
  "fn:validate_role_entry_name": {
    "from": "private",
    "to": "pub(super)",
    "reason": "Unchanged implementation is needed by existing authority-root descendants; its new file is filesystem.rs."
  },
  "fn:clear_errno": {
    "from": "private",
    "to": "pub(super)",
    "reason": "Unchanged implementation is needed by existing authority-root descendants; its new file is filesystem.rs."
  },
  "fn:observe_directory_snapshot": {
    "from": "private",
    "to": "pub(super)",
    "reason": "Unchanged implementation is needed by existing authority-root descendants; its new file is filesystem.rs."
  },
  "fn:snapshot_entry": {
    "from": "private",
    "to": "pub(super)",
    "reason": "Unchanged implementation is needed by existing authority-root descendants; its new file is filesystem.rs."
  },
  "fn:native_fsync_evidence": {
    "from": "private",
    "to": "pub(super)",
    "reason": "Unchanged implementation is needed by existing authority-root descendants; its new file is filesystem.rs."
  },
  "fn:execute_required_fsyncs": {
    "from": "private",
    "to": "pub(super)",
    "reason": "Unchanged implementation is needed by existing authority-root descendants; its new file is filesystem.rs."
  },
  "fn:validate_fsync_plan": {
    "from": "private",
    "to": "pub(super)",
    "reason": "Unchanged implementation is needed by existing authority-root descendants; its new file is filesystem.rs."
  },
  "fn:no_replace_link": {
    "from": "private",
    "to": "pub(super)",
    "reason": "Unchanged implementation is needed by existing authority-root descendants; its new file is filesystem.rs."
  },
  "fn:unlink_entry": {
    "from": "private",
    "to": "pub(super)",
    "reason": "Unchanged implementation is needed by existing authority-root descendants; its new file is filesystem.rs."
  },
  "fn:execute_filesystem_effect": {
    "from": "private",
    "to": "pub(super)",
    "reason": "Unchanged implementation is needed by existing authority-root descendants; its new file is filesystem.rs."
  },
  "fn:frame_for_receipt": {
    "from": "private",
    "to": "pub(super)",
    "reason": "Unchanged implementation is needed by existing authority-root descendants; its new file is recovery.rs."
  },
  "fn:verify_reference_receipts": {
    "from": "private",
    "to": "pub(super)",
    "reason": "Unchanged implementation is needed by existing authority-root descendants; its new file is recovery.rs."
  },
  "fn:verify_nonce_evidence": {
    "from": "private",
    "to": "pub(super)",
    "reason": "Unchanged implementation is needed by existing authority-root descendants; its new file is recovery.rs."
  },
  "fn:receipt_sequence": {
    "from": "private",
    "to": "pub(super)",
    "reason": "Unchanged implementation is needed by existing authority-root descendants; its new file is recovery.rs."
  },
  "fn:expected_receipt_suffix": {
    "from": "private",
    "to": "pub(super)",
    "reason": "Unchanged implementation is needed by existing authority-root descendants; its new file is recovery.rs."
  },
  "fn:phase_locator": {
    "from": "private",
    "to": "pub(super)",
    "reason": "Unchanged implementation is needed by existing authority-root descendants; its new file is recovery.rs."
  },
  "fn:verify_historical_pre_recovery_heads": {
    "from": "private",
    "to": "pub(super)",
    "reason": "Unchanged implementation is needed by existing authority-root descendants; its new file is recovery.rs."
  },
  "fn:verify_filesystem_absence_observation": {
    "from": "private",
    "to": "pub(super)",
    "reason": "Unchanged implementation is needed by existing authority-root descendants; its new file is recovery.rs."
  },
  "fn:verify_historical_replay_evidence": {
    "from": "private",
    "to": "pub(super)",
    "reason": "Unchanged implementation is needed by existing authority-root descendants; its new file is recovery.rs."
  },
  "fn:verify_recursive_historical_locator_order": {
    "from": "private",
    "to": "pub(super)",
    "reason": "Unchanged implementation is needed by existing authority-root descendants; its new file is recovery.rs."
  },
  "fn:verify_historical_noop_completion_proof": {
    "from": "private",
    "to": "pub(super)",
    "reason": "Unchanged implementation is needed by existing authority-root descendants; its new file is recovery.rs."
  },
  "fn:verify_historical_reconciliation": {
    "from": "private",
    "to": "pub(super)",
    "reason": "Unchanged implementation is needed by existing authority-root descendants; its new file is recovery.rs."
  },
  "fn:verify_only_recovery_effect": {
    "from": "private",
    "to": "pub(super)",
    "reason": "Unchanged implementation is needed by existing authority-root descendants; its new file is recovery.rs."
  },
  "fn:verify_filesystem_completion": {
    "from": "private",
    "to": "pub(super)",
    "reason": "Unchanged implementation is needed by existing authority-root descendants; its new file is recovery.rs."
  },
  "fn:verify_source_prefix_heads": {
    "from": "private",
    "to": "pub(super)",
    "reason": "Unchanged implementation is needed by existing authority-root descendants; its new file is recovery.rs."
  },
  "method:ReceiverSecret::generate": {
    "from": "private",
    "to": "pub(in crate::aimock_v3_authority)",
    "reason": "Unchanged implementation is needed by existing authority-root descendants; its new file is lifecycle/receiver.rs."
  },
  "method:ReceiverSecret::trusted_public": {
    "from": "private",
    "to": "pub(in crate::aimock_v3_authority)",
    "reason": "Unchanged implementation is needed by existing authority-root descendants; its new file is lifecycle/receiver.rs."
  },
  "method:ReceiverSecret::spki_base64": {
    "from": "private",
    "to": "pub(in crate::aimock_v3_authority)",
    "reason": "Unchanged implementation is needed by existing authority-root descendants; its new file is lifecycle/receiver.rs."
  },
  "method:ReceiverSecret::public_material": {
    "from": "private",
    "to": "pub(in crate::aimock_v3_authority)",
    "reason": "Unchanged implementation is needed by existing authority-root descendants; its new file is lifecycle/receiver.rs."
  },
  "method:ReceiverSecret::sign_possession": {
    "from": "private",
    "to": "pub(in crate::aimock_v3_authority)",
    "reason": "Unchanged implementation is needed by existing authority-root descendants; its new file is lifecycle/receiver.rs."
  },
  "method:ReceiverSecret::sign_envelope": {
    "from": "private",
    "to": "pub(in crate::aimock_v3_authority)",
    "reason": "Unchanged implementation is needed by existing authority-root descendants; its new file is lifecycle/receiver.rs."
  },
  "fn:controller_signature_rejection": {
    "from": "private",
    "to": "pub(in crate::aimock_v3_authority)",
    "reason": "Unchanged implementation is needed by existing authority-root descendants; its new file is lifecycle/current.rs."
  },
  "method:AuthorityContext::controller_signed_action_identity": {
    "from": "private",
    "to": "pub(in crate::aimock_v3_authority)",
    "reason": "Unchanged implementation is needed by existing authority-root descendants; its new file is lifecycle/current.rs."
  },
  "method:AuthorityContext::assert_current": {
    "from": "private",
    "to": "pub(in crate::aimock_v3_authority)",
    "reason": "Unchanged implementation is needed by existing authority-root descendants; its new file is lifecycle/current.rs."
  },
  "method:AuthorityContext::assert_current_before_authority_ready": {
    "from": "private",
    "to": "pub(in crate::aimock_v3_authority)",
    "reason": "Unchanged implementation is needed by existing authority-root descendants; its new file is lifecycle/current.rs."
  },
  "method:AuthorityContext::assert_current_at_phase": {
    "from": "private",
    "to": "pub(in crate::aimock_v3_authority)",
    "reason": "Unchanged implementation is needed by existing authority-root descendants; its new file is lifecycle/current.rs."
  },
  "method:AuthorityContext::authority_cut": {
    "from": "private",
    "to": "pub(in crate::aimock_v3_authority)",
    "reason": "Unchanged implementation is needed by existing authority-root descendants; its new file is lifecycle/current.rs."
  },
  "method:AuthorityUse < '_ >::receiver_enrollment_digest": {
    "from": "private",
    "to": "pub(in crate::aimock_v3_authority)",
    "reason": "Unchanged implementation is needed by existing authority-root descendants; its new file is lifecycle/current.rs."
  },
  "method:AuthorityUse < '_ >::process_activation_digest": {
    "from": "private",
    "to": "pub(in crate::aimock_v3_authority)",
    "reason": "Unchanged implementation is needed by existing authority-root descendants; its new file is lifecycle/current.rs."
  },
  "method:AuthorityUse < '_ >::freshness_head_digest": {
    "from": "private",
    "to": "pub(in crate::aimock_v3_authority)",
    "reason": "Unchanged implementation is needed by existing authority-root descendants; its new file is lifecycle/current.rs."
  },
  "method:AuthorityUse < '_ >::admission_head_digest": {
    "from": "private",
    "to": "pub(in crate::aimock_v3_authority)",
    "reason": "Unchanged implementation is needed by existing authority-root descendants; its new file is lifecycle/current.rs."
  },
  "method:AuthorityUse < '_ >::volume_enrollment_head_digest": {
    "from": "private",
    "to": "pub(in crate::aimock_v3_authority)",
    "reason": "Unchanged implementation is needed by existing authority-root descendants; its new file is lifecycle/current.rs."
  },
  "method:AuthorityUse < '_ >::readiness_receipt": {
    "from": "private",
    "to": "pub(in crate::aimock_v3_authority)",
    "reason": "Unchanged implementation is needed by existing authority-root descendants; its new file is lifecycle/current.rs."
  },
  "method:AuthorityReady::use_authority": {
    "from": "private",
    "to": "pub(in crate::aimock_v3_authority)",
    "reason": "Unchanged implementation is needed by existing authority-root descendants; its new file is lifecycle/current.rs."
  },
  "method:AuthorityReady::into_lifecycle_adapter": {
    "from": "private",
    "to": "pub(in crate::aimock_v3_authority)",
    "reason": "Unchanged implementation is needed by existing authority-root descendants; its new file is lifecycle/current.rs."
  },
  "fn:receiver_key_publication_rejection": {
    "from": "private",
    "to": "pub(in crate::aimock_v3_authority)",
    "reason": "Unchanged implementation is needed by existing authority-root descendants; its new file is lifecycle/receiver.rs."
  },
  "fn:receiver_key_possession_preimage": {
    "from": "private",
    "to": "pub(in crate::aimock_v3_authority)",
    "reason": "Unchanged implementation is needed by existing authority-root descendants; its new file is lifecycle/receiver.rs."
  },
  "fn:verify_receiver_key_publication": {
    "from": "private",
    "to": "pub(in crate::aimock_v3_authority)",
    "reason": "Unchanged implementation is needed by existing authority-root descendants; its new file is lifecycle/receiver.rs."
  },
  "fn:runner_lifecycle_rejection": {
    "from": "private",
    "to": "pub(in crate::aimock_v3_authority)",
    "reason": "Unchanged implementation is needed by existing authority-root descendants; its new file is lifecycle/runner_events.rs."
  },
  "method:RunnerLifecycleEventKind::parse": {
    "from": "private",
    "to": "pub(in crate::aimock_v3_authority)",
    "reason": "Unchanged implementation is needed by existing authority-root descendants; its new file is lifecycle/runner_events.rs."
  },
  "fn:parse_runner_lifecycle_event": {
    "from": "private",
    "to": "pub(in crate::aimock_v3_authority)",
    "reason": "Unchanged implementation is needed by existing authority-root descendants; its new file is lifecycle/runner_events.rs."
  },
  "fn:store_replay_head_mint_rejection": {
    "from": "private",
    "to": "pub(in crate::aimock_v3_authority)",
    "reason": "Unchanged implementation is needed by existing authority-root descendants; its new file is lifecycle/runner_events.rs."
  },
  "fn:signed_lifecycle_payload_bytes": {
    "from": "private",
    "to": "pub(in crate::aimock_v3_authority)",
    "reason": "Unchanged implementation is needed by existing authority-root descendants; its new file is lifecycle/runner_events.rs."
  },
  "fn:signed_lifecycle_payload": {
    "from": "private",
    "to": "pub(in crate::aimock_v3_authority)",
    "reason": "Unchanged implementation is needed by existing authority-root descendants; its new file is lifecycle/runner_events.rs."
  },
  "fn:verify_equal_lifecycle_fields": {
    "from": "private",
    "to": "pub(in crate::aimock_v3_authority)",
    "reason": "Unchanged implementation is needed by existing authority-root descendants; its new file is lifecycle/runner_events.rs."
  },
  "fn:verify_exact_canonical_bytes_field": {
    "from": "private",
    "to": "pub(in crate::aimock_v3_authority)",
    "reason": "Unchanged implementation is needed by existing authority-root descendants; its new file is lifecycle/runner_events.rs."
  },
  "fn:verify_non_regressing_lifecycle_head_vector": {
    "from": "private",
    "to": "pub(in crate::aimock_v3_authority)",
    "reason": "Unchanged implementation is needed by existing authority-root descendants; its new file is lifecycle/runner_events.rs."
  },
  "method:AuthorityLifecycleAdapter::bootstrap_unavailable_boundary": {
    "from": "private",
    "to": "pub(in crate::aimock_v3_authority)",
    "reason": "Unchanged implementation is needed by existing authority-root descendants; its new file is lifecycle/transitions.rs."
  },
  "method:AuthorityLifecycleAdapter::bootstrap_with_store": {
    "from": "private",
    "to": "pub(in crate::aimock_v3_authority)",
    "reason": "Unchanged implementation is needed by existing authority-root descendants; its new file is lifecycle/transitions.rs."
  },
  "method:AuthorityLifecycleAdapter::bootstrap_with_store_and_phase": {
    "from": "private",
    "to": "pub(in crate::aimock_v3_authority)",
    "reason": "Unchanged implementation is needed by existing authority-root descendants; its new file is lifecycle/transitions.rs."
  },
  "method:AuthorityLifecycleAdapter::assert_runtime_capabilities": {
    "from": "private",
    "to": "pub(in crate::aimock_v3_authority)",
    "reason": "Unchanged implementation is needed by existing authority-root descendants; its new file is lifecycle/transitions.rs."
  },
  "method:AuthorityLifecycleAdapter::receiver_identity_for_next_enrollment": {
    "from": "private",
    "to": "pub(in crate::aimock_v3_authority)",
    "reason": "Unchanged implementation is needed by existing authority-root descendants; its new file is lifecycle/transitions.rs."
  },
  "method:AuthorityLifecycleAdapter::begin_receiver_enrollment": {
    "from": "private",
    "to": "pub(in crate::aimock_v3_authority)",
    "reason": "Unchanged implementation is needed by existing authority-root descendants; its new file is lifecycle/transitions.rs."
  },
  "method:AuthorityLifecycleAdapter::emit_receiver_key_publication": {
    "from": "private",
    "to": "pub(in crate::aimock_v3_authority)",
    "reason": "Unchanged implementation is needed by existing authority-root descendants; its new file is lifecycle/transitions.rs."
  },
  "method:AuthorityLifecycleAdapter::admit_volume_enrollment_head": {
    "from": "private",
    "to": "pub(in crate::aimock_v3_authority)",
    "reason": "Unchanged implementation is needed by existing authority-root descendants; its new file is lifecycle/transitions.rs."
  },
  "method:AuthorityLifecycleAdapter::verify_volume_enrollment_head_durable_effect": {
    "from": "private",
    "to": "pub(in crate::aimock_v3_authority)",
    "reason": "Unchanged implementation is needed by existing authority-root descendants; its new file is lifecycle/transitions.rs."
  },
  "method:AuthorityLifecycleAdapter::admit_process_activation": {
    "from": "private",
    "to": "pub(in crate::aimock_v3_authority)",
    "reason": "Unchanged implementation is needed by existing authority-root descendants; its new file is lifecycle/transitions.rs."
  },
  "method:AuthorityLifecycleAdapter::verify_process_activation_durable_effect": {
    "from": "private",
    "to": "pub(in crate::aimock_v3_authority)",
    "reason": "Unchanged implementation is needed by existing authority-root descendants; its new file is lifecycle/transitions.rs."
  },
  "method:AuthorityLifecycleAdapter::admit_freshness_head": {
    "from": "private",
    "to": "pub(in crate::aimock_v3_authority)",
    "reason": "Unchanged implementation is needed by existing authority-root descendants; its new file is lifecycle/transitions.rs."
  },
  "method:AuthorityLifecycleAdapter::verify_freshness_head_durable_effect": {
    "from": "private",
    "to": "pub(in crate::aimock_v3_authority)",
    "reason": "Unchanged implementation is needed by existing authority-root descendants; its new file is lifecycle/transitions.rs."
  },
  "method:AuthorityLifecycleAdapter::append_host_lifecycle_envelope": {
    "from": "private",
    "to": "pub(in crate::aimock_v3_authority)",
    "reason": "Unchanged implementation is needed by existing authority-root descendants; its new file is lifecycle/transitions.rs."
  },
  "method:AuthorityLifecycleAdapter::mint_store_replay_head_receipt": {
    "from": "pub(super)",
    "to": "pub(in crate::aimock_v3_authority)",
    "reason": "Unchanged implementation is needed by existing authority-root descendants; its new file is lifecycle/transitions.rs."
  },
  "method:AuthorityLifecycleAdapter::append_sidecar_lifecycle_payload": {
    "from": "private",
    "to": "pub(in crate::aimock_v3_authority)",
    "reason": "Unchanged implementation is needed by existing authority-root descendants; its new file is lifecycle/transitions.rs."
  },
  "method:AuthorityLifecycleAdapter::verify_lifecycle_envelope": {
    "from": "private",
    "to": "pub(in crate::aimock_v3_authority)",
    "reason": "Unchanged implementation is needed by existing authority-root descendants; its new file is lifecycle/transitions.rs."
  },
  "method:AuthorityLifecycleAdapter::append_wrapped": {
    "from": "private",
    "to": "pub(in crate::aimock_v3_authority)",
    "reason": "Unchanged implementation is needed by existing authority-root descendants; its new file is lifecycle/transitions.rs."
  },
  "method:AuthorityLifecycleAdapter::append_wrapped_record": {
    "from": "private",
    "to": "pub(in crate::aimock_v3_authority)",
    "reason": "Unchanged implementation is needed by existing authority-root descendants; its new file is lifecycle/transitions.rs."
  },
  "method:AuthorityLifecycleAdapter::compile_and_append_recovery": {
    "from": "private",
    "to": "pub(in crate::aimock_v3_authority)",
    "reason": "Unchanged implementation is needed by existing authority-root descendants; its new file is lifecycle/transitions.rs."
  },
  "method:AuthorityLifecycleAdapter::drive_recovery_to_readiness": {
    "from": "private",
    "to": "pub(in crate::aimock_v3_authority)",
    "reason": "Unchanged implementation is needed by existing authority-root descendants; its new file is lifecycle/transitions.rs."
  },
  "method:AuthorityLifecycleAdapter::execute_next_recovery_repair": {
    "from": "private",
    "to": "pub(in crate::aimock_v3_authority)",
    "reason": "Unchanged implementation is needed by existing authority-root descendants; its new file is lifecycle/transitions.rs."
  },
  "method:AuthorityLifecycleAdapter::append_recovery_completion": {
    "from": "private",
    "to": "pub(in crate::aimock_v3_authority)",
    "reason": "Unchanged implementation is needed by existing authority-root descendants; its new file is lifecycle/transitions.rs."
  },
  "method:AuthorityLifecycleAdapter::append_recovery_inventory": {
    "from": "private",
    "to": "pub(in crate::aimock_v3_authority)",
    "reason": "Unchanged implementation is needed by existing authority-root descendants; its new file is lifecycle/transitions.rs."
  },
  "method:AuthorityLifecycleAdapter::append_recovery_seal": {
    "from": "private",
    "to": "pub(in crate::aimock_v3_authority)",
    "reason": "Unchanged implementation is needed by existing authority-root descendants; its new file is lifecycle/transitions.rs."
  },
  "method:AuthorityLifecycleAdapter::finish_readiness": {
    "from": "private",
    "to": "pub(in crate::aimock_v3_authority)",
    "reason": "Unchanged implementation is needed by existing authority-root descendants; its new file is lifecycle/transitions.rs."
  },
  "method:AuthorityLifecycleAdapter::current_authority_receipt_value": {
    "from": "private",
    "to": "pub(in crate::aimock_v3_authority)",
    "reason": "Unchanged implementation is needed by existing authority-root descendants; its new file is lifecycle/transitions.rs."
  },
  "fn:lifecycle_record_admission_rejection": {
    "from": "private",
    "to": "pub(in crate::aimock_v3_authority)",
    "reason": "Unchanged implementation is needed by existing authority-root descendants; its new file is lifecycle/transitions.rs."
  },
  "fn:admit_runner_lifecycle_event": {
    "from": "private",
    "to": "pub(in crate::aimock_v3_authority)",
    "reason": "Unchanged implementation is needed by existing authority-root descendants; its new file is lifecycle/transitions.rs."
  },
  "fn:admit_one_runner_lifecycle_event": {
    "from": "private",
    "to": "pub(in crate::aimock_v3_authority)",
    "reason": "Unchanged implementation is needed by existing authority-root descendants; its new file is lifecycle/transitions.rs."
  },
  "method:SharedBunAuthority::new": {
    "from": "private",
    "to": "pub(in crate::aimock_v3_authority)",
    "reason": "Unchanged implementation is needed by existing authority-root descendants; its new file is lifecycle/bun_authority.rs."
  },
  "method:SharedBunAuthority::lock": {
    "from": "private",
    "to": "pub(in crate::aimock_v3_authority)",
    "reason": "Unchanged implementation is needed by existing authority-root descendants; its new file is lifecycle/bun_authority.rs."
  },
  "method:SharedBunAuthority::poison": {
    "from": "private",
    "to": "pub(in crate::aimock_v3_authority)",
    "reason": "Unchanged implementation is needed by existing authority-root descendants; its new file is lifecycle/bun_authority.rs."
  },
  "method:SharedBunAuthority::snapshot_from_adapter": {
    "from": "private",
    "to": "pub(in crate::aimock_v3_authority)",
    "reason": "Unchanged implementation is needed by existing authority-root descendants; its new file is lifecycle/bun_authority.rs."
  },
  "method:BunOperationCapability < '_ >::write_unmatched_ingress": {
    "from": "private",
    "to": "pub(in crate::aimock_v3_authority)",
    "reason": "Unchanged implementation is needed by existing authority-root descendants; its new file is lifecycle/bun_authority.rs."
  },
  "fn:run_bun_accept_loop": {
    "from": "private",
    "to": "pub(in crate::aimock_v3_authority)",
    "reason": "Unchanged implementation is needed by existing authority-root descendants; its new file is lifecycle/bun_authority.rs."
  },
  "fn:spawn_bun_accept_loop": {
    "from": "private",
    "to": "pub(in crate::aimock_v3_authority)",
    "reason": "Unchanged implementation is needed by existing authority-root descendants; its new file is lifecycle/bun_authority.rs."
  },
  "fn:drive_runner_lifecycle_events": {
    "from": "private",
    "to": "pub(in crate::aimock_v3_authority)",
    "reason": "Unchanged implementation is needed by existing authority-root descendants; its new file is lifecycle/bun_authority.rs."
  },
  "fn:drive_runner_lifecycle_events_shared": {
    "from": "private",
    "to": "pub(in crate::aimock_v3_authority)",
    "reason": "Unchanged implementation is needed by existing authority-root descendants; its new file is lifecycle/bun_authority.rs."
  },
  "fn:drive_runner_lifecycle_events_with_bun_acceptor": {
    "from": "private",
    "to": "pub(in crate::aimock_v3_authority)",
    "reason": "Unchanged implementation is needed by existing authority-root descendants; its new file is lifecycle/bun_authority.rs."
  },
  "fn:verify_lifecycle_head_vector": {
    "from": "private",
    "to": "pub(super)",
    "reason": "Unchanged implementation is needed by existing authority-root descendants; its new file is lifecycle_evidence.rs."
  },
  "fn:completed_replay_head": {
    "from": "private",
    "to": "pub(super)",
    "reason": "Unchanged implementation is needed by existing authority-root descendants; its new file is lifecycle_evidence.rs."
  },
  "fn:physical_store_replay_inventory_root": {
    "from": "private",
    "to": "pub(super)",
    "reason": "Unchanged implementation is needed by existing authority-root descendants; its new file is lifecycle_evidence.rs."
  },
  "fn:retained_replay_entries": {
    "from": "private",
    "to": "pub(super)",
    "reason": "Unchanged implementation is needed by existing authority-root descendants; its new file is lifecycle_evidence.rs."
  },
  "fn:journal_store_replay_inventory_root": {
    "from": "private",
    "to": "pub(super)",
    "reason": "Unchanged implementation is needed by existing authority-root descendants; its new file is lifecycle_evidence.rs."
  },
  "fn:store_replay_inventory_roots": {
    "from": "private",
    "to": "pub(super)",
    "reason": "Unchanged implementation is needed by existing authority-root descendants; its new file is lifecycle_evidence.rs."
  },
  "fn:completed_lifecycle_head_vector": {
    "from": "private",
    "to": "pub(super)",
    "reason": "Unchanged implementation is needed by existing authority-root descendants; its new file is lifecycle_evidence.rs."
  },
  "fn:authority_encoded_payload": {
    "from": "private",
    "to": "pub(super)",
    "reason": "Unchanged implementation is needed by existing authority-root descendants; its new file is lifecycle_evidence.rs."
  },
  "fn:verified_bound_artifact_bytes": {
    "from": "private",
    "to": "pub(super)",
    "reason": "Unchanged implementation is needed by existing authority-root descendants; its new file is lifecycle_evidence.rs."
  },
  "fn:verify_prerequisite_evidence": {
    "from": "private",
    "to": "pub(super)",
    "reason": "Unchanged implementation is needed by existing authority-root descendants; its new file is lifecycle_evidence.rs."
  },
  "fn:verify_seal_prerequisites": {
    "from": "private",
    "to": "pub(super)",
    "reason": "Unchanged implementation is needed by existing authority-root descendants; its new file is lifecycle_evidence.rs."
  },
  "fn:verify_seal_summaries": {
    "from": "private",
    "to": "pub(super)",
    "reason": "Unchanged implementation is needed by existing authority-root descendants; its new file is lifecycle_evidence.rs."
  },
  "fn:verify_no_prior_enrollment_durable_effect": {
    "from": "private",
    "to": "pub(super)",
    "reason": "Unchanged implementation is needed by existing authority-root descendants; its new file is lifecycle_evidence.rs."
  },
  "fn:verify_receiver_supersession_durable_effect": {
    "from": "private",
    "to": "pub(super)",
    "reason": "Unchanged implementation is needed by existing authority-root descendants; its new file is lifecycle_evidence.rs."
  },
  "fn:verify_lifecycle_join": {
    "from": "private",
    "to": "pub(super)",
    "reason": "Unchanged implementation is needed by existing authority-root descendants; its new file is lifecycle_evidence.rs."
  },
  "fn:verify_bootstrap_exactness": {
    "from": "private",
    "to": "pub(super)",
    "reason": "Unchanged implementation is needed by existing authority-root descendants; its new file is lifecycle_evidence.rs."
  }
};

type AuditAllowance = { before: string; after: string; removed: string[]; added: string[] };
export const sourceAuditAllowlist: Readonly<Record<string, AuditAllowance>> = {
  "receiver_fdinfo_rejections_have_production_emitters": {
    "before": "9eb150114a746b437128390ac691cf4fcf30582cc5f0d583b19f775624459ea6",
    "after": "3e15aab895b3980b7ea5a5102dba133aae84c37d1b2063b78f327a1ec326b203",
    "removed": [
      "let source = include_str!(\"../aimock_v3_authority.rs\");",
      "let production = source.split(\"\\n#[cfg(test)]\\nmod tests\").next().unwrap();"
    ],
    "added": [
      "let production = include_str!(\"receiver_store.rs\");",
      "assert_eq!(production.matches(\"fn read_receiver_fdinfo_from(\").count(), 1,",
      "\"fdinfo audit must see the receiver-store lock observer\");"
    ]
  },
  "tests::promotion_ledger_acquisition_root_reader_has_no_path_input_and_fixed_order": {
    "before": "fb625a7f8d3e4bf9d8fb475a1ec515aaa4f14f197ea50b2368ab2c9256eae206",
    "after": "418d7fef75c6403f60faecab2d0d4063c50c456a8683b9acc50aaad9cfb2513b",
    "removed": [
      "let production_source = include_str!(\"aimock_v3_authority.rs\")",
      ".split_once(\"#[cfg(test)]\\nmod tests {\")",
      ".expect(\"production source precedes tests\")",
      ".and_then(|(_, suffix)| {",
      "suffix.split_once(\"\\n}\\n\\nstruct VerifiedHostPromotionLedgerChains\")",
      "})"
    ],
    "added": [
      "let production_source = audited_authority_source!(\"fn read_host_promotion_ledger_replays_before_bootstrap()\"; \"../promotion_ledger.rs\");",
      ".and_then(|(_, suffix)| suffix.split_once(\"\\n}\"))"
    ]
  },
  "tests::promotion_ledger_acquisition_rejection_code_emitter_audit_reports_nine_emitters": {
    "before": "c9f53be163475c9fdb29c419f46843e7caa35b4892f5c04d99c2580f5ce72329",
    "after": "cfe08d229fc3dd896936bcf28bd788eb2347e7ee8859bae20924d702915fdd32",
    "removed": [
      "let production_source = include_str!(\"aimock_v3_authority.rs\")",
      ".split_once(\"#[cfg(test)]\\nmod tests {\")",
      ".expect(\"production source precedes tests\")"
    ],
    "added": [
      "let production_source = audited_authority_source!(\"fn read_host_promotion_ledger_replays_before_bootstrap()\"; \"../promotion_ledger.rs\");"
    ]
  },
  "tests::host_promotion_ledger_rejection_code_emitter_audit_reports_thirty_three_emitters": {
    "before": "c61addd0a3bb956da98c93089d51fe0bf4aa6851028287f328cee9193dc18310",
    "after": "acfab2342bb19306ba81e05e02190b105ec53e366f64b3115a6780944c680726",
    "removed": [
      "let production_source = include_str!(\"aimock_v3_authority.rs\")",
      ".split_once(\"struct AcceptedCarrierEpochProjectionV2 {\")",
      ".expect(\"ledger verifier precedes the accepted-carrier epoch projection\")"
    ],
    "added": [
      "let production_source = audited_authority_source!(\"fn read_host_promotion_ledger_replays_before_bootstrap()\"; \"../promotion_ledger.rs\");"
    ]
  },
  "tests::provisioning_anchor_rejection_code_emitter_audit_reports_thirty_production_emitters": {
    "before": "228f1f6627f1843516b09269ae5db88a5d86aebb1e156892880e429a37785227",
    "after": "a4dea7694e2b9ccc30557a86f7236aa6b81e18246de1fc1c8ccde8dc62413399",
    "removed": [
      "let production_source = include_str!(\"aimock_v3_authority.rs\")",
      ".split_once(\"#[cfg(test)]\\n    #[derive(Clone, Copy, Debug, Eq, PartialEq)]\\n    enum ProvisioningAnchorVerdict\")",
      ".expect(\"test verdict boundary follows production provisioning-anchor verifier\")"
    ],
    "added": [
      "let production_source = audited_authority_source!(\"fn read_local_provisioning_anchor_before_promotion(\"; \"../provisioning.rs\");"
    ]
  },
  "tests::active_campaign_marker_falsification_root_reader_accepts_no_input": {
    "before": "f20fa013bfa18e10a8465623881eaadcb5e54759fba488d86b16cb189c8d6227",
    "after": "1f3ea0ebd9978e1260b492c69338c1c1d559b0837fe2438c75f2894254bcd8aa",
    "removed": [
      "let source = include_str!(\"aimock_v3_authority.rs\");"
    ],
    "added": [
      "let source = audited_authority_source!(\"fn read_local_active_campaign_marker_before_bootstrap()\"; \"../active_marker.rs\");"
    ]
  },
  "tests::active_campaign_marker_falsification_binds_fixed_path_root_owner_and_one_mib_cap": {
    "before": "b68d34127add780ace78a2b6a8b3e7d1bb9469ada7c57d9c0641b57c42fe1936",
    "after": "7dd8ac74dcd806c702f6cf3109b849b15f0d326b94ea6b2d5aeb5b1053ec8c17",
    "removed": [
      "let source = include_str!(\"aimock_v3_authority.rs\");"
    ],
    "added": [
      "let source = audited_authority_source!(\"fn read_local_active_campaign_marker_before_bootstrap()\"; \"../active_marker.rs\");"
    ]
  },
  "tests::active_campaign_marker_falsification_opens_and_reads_one_descriptor_once": {
    "before": "4233b6cb102a4e8ec14dd511d632a72bb1654ea586459ab1d02f9e64885254c6",
    "after": "dce00d1a1d30b8ba5f369d647ee8cfd630add12df5830ed027d205da431346f4",
    "removed": [
      "let source = include_str!(\"aimock_v3_authority.rs\");"
    ],
    "added": [
      "let source = audited_authority_source!(\"fn read_local_active_campaign_marker_before_bootstrap()\"; \"../active_marker.rs\");"
    ]
  },
  "tests::active_campaign_marker_rejection_code_emitter_audit_reports_sixteen_production_emitters": {
    "before": "b89a26bff1f20f2cca587f7b481f24d612b335ef848642b3992861c6b4ab48af",
    "after": "c5c476d0a6043f84ca79ce7141fe60cb20ad8ce75be0788d7a586ee1c5996e9e",
    "removed": [
      "let production_source = include_str!(\"aimock_v3_authority.rs\")",
      ".split_once(\"#[cfg(test)]\\nmod tests {\")",
      ".expect(\"test module follows production active-campaign marker reader\")"
    ],
    "added": [
      "let production_source = audited_authority_source!(\"fn read_local_active_campaign_marker_before_bootstrap()\"; \"../active_marker.rs\");"
    ]
  },
  "tests::volume_head_per_arm_isolation_denominators_are_named": {
    "before": "f3d47f89c69bd928a7dc2608fab57beddadb4614c05e7a1e8f35be85d6556df5",
    "after": "ce362cb5fa54b0f5683c0f625ffd1b7fabe3d0f3d6204f11260fd63140c538c5",
    "removed": [
      "let source = include_str!(\"aimock_v3_authority.rs\");"
    ],
    "added": [
      "let source = audited_authority_source!(\"fn verify_bootstrap_volume_heads(\"; \"../volume_heads.rs\", \"volume_heads.rs\");"
    ]
  },
  "tests::volume_head_rejection_code_emitter_audit_reports_thirty_two_emitters": {
    "before": "ebb840b29d90544610da9821499552c3804790c77e1770ec5b8e64bfe2068ce7",
    "after": "1d53f49608e6f3ff4e69d241fe4990c27ecca9107514f2e41abeb40b464ccc0f",
    "removed": [
      "let production_source = include_str!(\"aimock_v3_authority.rs\")",
      ".split_once(\"#[cfg(test)]\\n#[derive(Clone, Copy, Debug, Eq, PartialEq)]\\nenum BootstrapVolumeHeadVectorVerdict\")",
      ".expect(\"test verdict follows production volume-head verifier\")",
      ".0;"
    ],
    "added": [
      "let production_source = audited_authority_source!(\"fn verify_bootstrap_volume_heads(\"; \"../volume_heads.rs\");"
    ]
  },
  "tests::ead_rejection_code_emitter_audit_covers_post_append_carriage": {
    "before": "ce1a15cb538525e4a15d03af9916a9907dec14e072029ec743264f2692b7214b",
    "after": "a24fabbda4cabafc001e2bac3bc0ac54191b21e8ae6d20d47f637bbd01afc2b3",
    "removed": [
      "let production_source = include_str!(\"aimock_v3_authority.rs\")",
      ".split_once(\"#[cfg(test)]\\nmod tests\")",
      ".expect(\"production/test source boundary\")",
      ".0;"
    ],
    "added": [
      "let production_source = audited_authority_source!(\"fn verify_bootstrap_ead_frames(\"; \"../ead.rs\");"
    ]
  },
  "tests::ead_enrolled_qualifier_is_prose_variation_for_signature_verification": {
    "before": "9c80cef5d61c747c4c57e68615b011c92c8731dc91c917d3dfe415a019564c0d",
    "after": "da44a3497c5dce925d6a7589a8313ae150bdd00c1843389b2a2df85e27dc1e0d",
    "removed": [
      "let source = include_str!(\"aimock_v3_authority.rs\");"
    ],
    "added": [
      "let source = audited_authority_source!(\"fn verify_bootstrap_ead_frames(\"; \"../ead.rs\");"
    ]
  },
  "tests::ead_rejection_codes_each_have_a_production_emitter": {
    "before": "c89d2cf277707cfcf3f438402717e7279a8b11b3fa5a10a68410d8abf100637d",
    "after": "be3152905849971d6c498e46954bacdeac30df065cb50f4fe4bc272c96fe2844",
    "removed": [
      "let production_source = include_str!(\"aimock_v3_authority.rs\")",
      ".split_once(\"#[cfg(test)]\\nmod tests {\")",
      ".expect(\"test module follows production EAD emitters\")",
      ".0;"
    ],
    "added": [
      "let production_source = audited_authority_source!(\"fn verify_bootstrap_ead_frames(\"; \"../ead.rs\");"
    ]
  },
  "tests::ead_mutation_harness_is_file_based_non_vacuous_and_restores_bytes": {
    "before": "e0e3b8e638e3dd11aa683eea0f5019db70fc5a02364a51bd153cb92a68eb4143",
    "after": "596e6830fc6d3d8e217b4bca81376e6b08273003178d31d239288d0ac6e7578a",
    "removed": [
      "let source = include_str!(\"aimock_v3_authority.rs\");"
    ],
    "added": [
      "let source = audited_authority_source!(\"fn verify_bootstrap_ead_frames(\"; \"../ead.rs\", \"ead.rs\", \"status_carriers.rs\");"
    ]
  },
  "tests::acceptance_artifacts_falsification_matrix_reports_both_directions_as_a_table": {
    "before": "20755135c435bd81e92257e89b10ac57cf0ea752beb77f1819a01c5581e5d66e",
    "after": "70743bae6dcbaf891ed4cb392676939ace9c9a169f963688d2751d062cd39a1d",
    "removed": [
      "let source = include_str!(\"aimock_v3_authority.rs\");"
    ],
    "added": [
      "let source = audited_authority_source!(\"struct VerifiedAcceptanceArtifacts {\"; \"../verified_acceptance_artifacts.rs\", \"acceptance.rs\");"
    ]
  },
  "tests::acceptance_artifacts_multi_arm_audit_reports_six_conditions_and_eighteen_arms": {
    "before": "27d94c834c8bea6dda4ee308520d02d6562d0d7e78dc6a9cf9b455245c45628b",
    "after": "dfc3798f34d955fef94c1e4410177e1d360875e95ebef0124395eeb558f39f37",
    "removed": [
      "let source = include_str!(\"aimock_v3_authority.rs\");"
    ],
    "added": [
      "let source = audited_authority_source!(\"struct VerifiedAcceptanceArtifacts {\"; \"../verified_acceptance_artifacts.rs\", \"acceptance.rs\");"
    ]
  },
  "tests::acceptance_artifacts_rejection_emitter_audit_reports_twenty_four_production_emitters": {
    "before": "26ba04dbbb481140f384623d554ed24f10ed09663f759c73e75d6fda7e7446c0",
    "after": "216c926ef5c1d02048b93683c2a092ad3a772b7789db9675c1b85063ea75d0c0",
    "removed": [
      "let production_source = include_str!(\"aimock_v3_authority.rs\")",
      ".split_once(\"#[cfg(test)]\\nmod tests {\")",
      ".expect(\"test module follows production acceptance verifier\")",
      ".and_then(|(_, remainder)| remainder.split_once(\"}\\n\\n    #[derive(Debug)]\"))"
    ],
    "added": [
      "let production_source = audited_authority_source!(\"struct VerifiedAcceptanceArtifacts {\"; \"../verified_acceptance_artifacts.rs\");",
      ".and_then(|(_, remainder)| remainder.split_once(\"}\\n\\n#[derive(Debug)]\"))"
    ]
  },
  "tests::acceptance_artifacts_exchange_caller_tripwire_keeps_sole_constructor": {
    "before": "00c3df4bc922abee01bc71d6fd8d60f3d5b134f03b46a2445d9cc936c87e6f3b",
    "after": "ef846d12493923a5b6608f4dfaa19d8493d71eba427c1739fc788cac35b4b54f",
    "removed": [
      "let production_source = include_str!(\"aimock_v3_authority.rs\")",
      ".split_once(\"#[cfg(test)]\\nmod tests {\")",
      ".expect(\"test module follows production acceptance verifier\")",
      ".0;",
      "let exchange_source = include_str!(\"aimock_v3_authority/sidecar_bootstrap_exchange.rs\");"
    ],
    "added": [
      "let production_source = audited_authority_source!(\"struct VerifiedAcceptanceArtifacts {\"; \"../provisioning.rs\", \"../enrollment.rs\", \"../session_anchor.rs\", \"../promotion_ledger.rs\", \"../host_promotion.rs\", \"../runner_ledger.rs\", \"../admission_stream.rs\", \"../verified_runner_carrier_ref.rs\", \"../verified_admission_record_ref.rs\", \"../verified_pre_marker_authority.rs\", \"../verified_bounded_vectors.rs\", \"../bootstrap_accumulator.rs\", \"../verified_bootstrap_epoch.rs\", \"../active_marker.rs\", \"../manifest_members.rs\", \"../verified_acceptance_artifacts.rs\", \"../trust_roster.rs\", \"../volume_heads.rs\", \"../ead.rs\", \"../status_carriers.rs\", \"../runtime_observations.rs\", \"../branch_witness.rs\", \"../session_hello.rs\", \"../projected_authority_anchors.rs\", \"../receiver_store.rs\", \"../clock.rs\", \"../journals.rs\", \"../filesystem.rs\", \"../recovery.rs\", \"../lifecycle_records.rs\", \"../lifecycle/receiver.rs\", \"../lifecycle/runner_events.rs\", \"../lifecycle/transitions.rs\", \"../lifecycle/current.rs\", \"../lifecycle_evidence.rs\", \"../lifecycle/bun_authority.rs\");",
      "let exchange_source = include_str!(\"../sidecar_bootstrap_exchange.rs\");"
    ]
  },
  "tests::every_manifest_member_rejection_code_has_a_production_emitter": {
    "before": "c54ca385978650ecec60bf8354b457172fa53c3355bc61bb53ad2d159d6d59f3",
    "after": "5546b0a3bab05927797078d709622a353eb1133734b0e3f82395a9cd7df16c4e",
    "removed": [
      "let source = include_str!(\"aimock_v3_authority.rs\");"
    ],
    "added": [
      "let source = audited_authority_source!(\"fn verify_json_manifest_members(\"; \"../manifest_members.rs\", \"manifest.rs\");"
    ]
  },
  "tests::branch_witness_signature_isolation_denominator_names_both_arms": {
    "before": "574ae3f56e4a8d3850827d808b3cfd316a2dd3763ff4f5c397190b3ebed23fa1",
    "after": "e77c23a1917d090f867ffbc85a88199d99683aabd12af4c719c8aff3be3824cd",
    "removed": [
      "let source = include_str!(\"aimock_v3_authority.rs\");"
    ],
    "added": [
      "let source = audited_authority_source!(\"fn verify_bootstrap_branch_witness(\"; \"../branch_witness.rs\", \"branch_witness.rs\");"
    ]
  },
  "tests::branch_witness_per_arm_isolation_denominator_names_two_vectors": {
    "before": "02db4c7c09bbfd00806532dcdcb6147e6bfae67dfc2b7a8d601ba2689b327b3d",
    "after": "ea748a58b8303bfb2a59059570cdc437184cbc22f7c6b80f7a7c1e9ac27f1529",
    "removed": [
      "let source = include_str!(\"aimock_v3_authority.rs\");"
    ],
    "added": [
      "let source = audited_authority_source!(\"fn verify_bootstrap_branch_witness(\"; \"../branch_witness.rs\", \"branch_witness.rs\");"
    ]
  },
  "tests::branch_witness_rejection_code_emitter_audit_reports_twenty_two_emitters": {
    "before": "aa304a9f23c2cd45c87ece1ce8e3f82e8c807e65a8970df98d95e5037698986e",
    "after": "3ad4ee03b3ead55d77bf09af6492ab32dce4e01729ee6a3bb428417993011ace",
    "removed": [
      "let production_source = include_str!(\"aimock_v3_authority.rs\")",
      ".split_once(\"#[cfg(test)]\\n#[derive(Clone, Copy, Debug, Eq, PartialEq)]\\nenum BootstrapBranchWitnessVerdict\")",
      ".expect(\"branch test verdict follows production verifier\")",
      ".0;"
    ],
    "added": [
      "let production_source = audited_authority_source!(\"fn verify_bootstrap_branch_witness(\"; \"../branch_witness.rs\");"
    ]
  },
  "tests::sidecar_session_anchor_rejection_code_emitter_audit_is_complete": {
    "before": "beecb29f038c4bfd9e54d3c6f1ae68292c30398986781fc99dcfde3bc8d5cc19",
    "after": "38582be36645537115de1345f03fe6463bc5beccc7e9285dcf257ef6a97f94af",
    "removed": [
      "let source = include_str!(\"aimock_v3_authority.rs\");"
    ],
    "added": [
      "let source = audited_authority_source!(\"fn read_verified_sidecar_signing_key_before_bootstrap(\"; \"../session_anchor.rs\");"
    ]
  },
  "tests::sidecar_signing_key_rejection_code_emitter_audit_is_complete": {
    "before": "972285696ca48bf1ff4c386f8f9cff42ae0acc18bacd7f104aad399792e41dfc",
    "after": "2b77b619f4918a7a20706c69af14c0edf1a69517bfc9c5b6ada63e1a7c565241",
    "removed": [
      "let source = include_str!(\"aimock_v3_authority.rs\");"
    ],
    "added": [
      "let source = audited_authority_source!(\"fn read_verified_sidecar_signing_key_before_bootstrap(\"; \"../session_anchor.rs\");"
    ]
  },
  "tests::sidecar_session_anchor_api_has_no_optional_missing_file_downgrade": {
    "before": "97c34d6e3e397b2c2711a82a11b1b4aea61b0e6abf5aeeca01ce8aa5022626d3",
    "after": "85c225c62446572cb2c2c6c5f6715d20212bcdf6241ddd3c9f5fc2ea78223ced",
    "removed": [
      "let source = include_str!(\"aimock_v3_authority.rs\");"
    ],
    "added": [
      "let source = audited_authority_source!(\"fn read_verified_sidecar_signing_key_before_bootstrap(\"; \"../session_anchor.rs\");"
    ]
  },
  "tests::provisioning_anchor_falsification_root_reader_accepts_no_promotion_input": {
    "before": "6f8bef063deae5d29f42173b89727c06fc8f7ac46a0bf756a4a088690f7a9826",
    "after": "500e51efe72baee8af939eccd60feacf5810c28cdd675403fc2f74b3ed5fcf1c",
    "removed": [
      "let source = include_str!(\"aimock_v3_authority.rs\");"
    ],
    "added": [
      "let source = audited_authority_source!(\"fn read_local_provisioning_anchor_before_promotion(\"; \"../provisioning.rs\");"
    ]
  },
  "tests::pre_marker_authority_rejection_code_emitter_audit_reports_sixty_two_emitters": {
    "before": "c93b561f631c1ece77369bae4f75b56770dc26fe0bd98d04ba70ca15337f9113",
    "after": "fe98f691bbfc6831e3b619d3a08a51e166ea2f45812d81294c482704d36d9f79",
    "removed": [
      "let production_source = include_str!(\"aimock_v3_authority.rs\")",
      ".split_once(\"#[cfg(test)]\\nmod tests\")",
      ".expect(\"production authority source precedes tests\")",
      ".0;"
    ],
    "added": [
      "let production_source = audited_authority_source!(\"struct PreMarkerAuthorityBundleV2 {\"; \"../verified_pre_marker_authority.rs\", \"../active_marker.rs\");"
    ]
  },
  "tests::host_promotion_authority_rejection_code_emitter_audit_reports_thirty_nine_emitters": {
    "before": "2494b231555015ead53ae023941f9ed66784378bacea810841e720f99ececeed",
    "after": "d531f552ece47d0bca775eb5fe6e98095944c4d677e720d03984a48d892eebe5",
    "removed": [
      "let production_source = include_str!(\"aimock_v3_authority.rs\")",
      ".split_once(\"struct AcceptedCarrierEpochProjectionV2 {\")",
      ".expect(\"authority verifier precedes the accepted-carrier epoch projection\")"
    ],
    "added": [
      "let production_source = audited_authority_source!(\"fn verify_host_promotion_authority(\"; \"../host_promotion.rs\");"
    ]
  },
  "tests::status_carrier_vector_rejection_code_emitter_audit_reports_nineteen_emitters": {
    "before": "7870ee5013f354cdec0e5ca251ee41c74f1b1a94b8102acb820b5839e595c6cb",
    "after": "91459be521f7df9a74bb667b01ba6e9ffba7f0bcab5ab7431c80e1f4bc51dbba",
    "removed": [
      "let production_source = include_str!(\"aimock_v3_authority.rs\")",
      ".split_once(\"#[cfg(test)]\\nmod tests {\")",
      ".expect(\"test module follows the status vector verifier\")"
    ],
    "added": [
      "let production_source = audited_authority_source!(\"fn verify_bootstrap_status_carriers(\"; \"../status_carriers.rs\");"
    ]
  },
  "tests::roster_carrier_vector_rejection_code_emitter_audit_reports_seven_emitters": {
    "before": "ffaaed11008f957e2c84ffaac78616d8c5ed89252c677afb7a72779f0716db29",
    "after": "bcc2c8308649c7a81145575c9816b47505398c6a56ac075ff82d4b41ad2c3d3d",
    "removed": [
      "let production_source = include_str!(\"aimock_v3_authority.rs\")",
      ".split_once(\"#[cfg(test)]\\nmod tests {\")",
      ".expect(\"test module follows the roster vector verifier\")"
    ],
    "added": [
      "let production_source = audited_authority_source!(\"fn verify_bootstrap_roster_carriers(\"; \"../trust_roster.rs\");"
    ]
  },
  "tests::trusted_bootstrap_rejection_emitter_audit_reports_sixteen_production_emitters": {
    "before": "5bdebcfa3ac7bbebdfff5deb1db8614cf7ba4f453d2b87cb62c64ad15c3bdecd",
    "after": "8a9a718240a14f4e28b984212ccebc3c4afb524d8220a94fc08330a4ae222781",
    "removed": [
      "let production_source = include_str!(\"aimock_v3_authority.rs\")",
      ".split_once(\"#[cfg(test)]\\nmod tests {\")",
      ".expect(\"test module follows production trusted-key verifier\")",
      ".0;"
    ],
    "added": [
      "let production_source = audited_authority_source!(\"fn verify_bootstrap_roster_carriers(\"; \"../trust_roster.rs\");"
    ]
  },
  "tests::trust_roster_rejection_code_emitter_audit_reports_twenty_seven_production_emitters": {
    "before": "e4851f10adeb666f8a7ea475e9ff37f983179f13069e3e451daff8fdc05cf251",
    "after": "dd13b0a89d23adab9520a5d54b12f5400fb46f0a3fae74d51f11ad3044f73098",
    "removed": [
      "let production_source = include_str!(\"aimock_v3_authority.rs\")",
      ".split_once(\"#[cfg(test)]\\n#[derive(Clone, Copy, Debug, Eq, PartialEq)]\\nenum BootstrapTrustRosterVerdict\")",
      ".expect(\"test verdict boundary follows production roster verifier\")"
    ],
    "added": [
      "let production_source = audited_authority_source!(\"fn verify_bootstrap_roster_carriers(\"; \"../trust_roster.rs\");"
    ]
  },
  "tests::pre_lock_session_hello_rejection_codes_each_have_a_production_emitter": {
    "before": "56aad3bb9a93aefeb91498894527400ca6a803c3d30e0ff04e720155270d8abc",
    "after": "928b1ee587bb9acd97633807bd5185133b27f855679462956d00cb0894ad6e5e",
    "removed": [
      "let production_source = include_str!(\"aimock_v3_authority.rs\")",
      ".split_once(\"#[cfg(test)]\\nmod tests {\")",
      ".expect(\"test module follows production hello emitters\")",
      ".0;"
    ],
    "added": [
      "let production_source = audited_authority_source!(\"fn verify_pre_lock_session_hello(\"; \"../session_hello.rs\");"
    ]
  },
  "tests::pre_lock_session_hello_isolation_matrix_names_2_signature_4_count_and_5_digest_arms": {
    "before": "5b130e9c1a1eaa42ddf2ee3a5021c19c4cde7816ef530e4a631f31191a406389",
    "after": "483a8e75360dcae4a3fac16a41d45f3a1a821cb94ff89b4a126fc045c942e6c4",
    "removed": [
      "let source = include_str!(\"aimock_v3_authority.rs\");"
    ],
    "added": [
      "let source = audited_authority_source!(\"fn verify_pre_lock_session_hello(\"; \"../session_hello.rs\", \"session_hello.rs\");"
    ]
  },
  "tests::bootstrap_epoch_semantic_vector_partition_is_exhaustive_and_disjoint": {
    "before": "a4480831513c1ae42479c5f6bfcdddb5629b8e6aa832c7522b1973f3e1af25ac",
    "after": "eaebfd02e850b144e83bc6e610318b32fd6b947cfa703c716dc48990a5a47c51",
    "removed": [
      "let production_source = include_str!(\"aimock_v3_authority.rs\")",
      ".split_once(\"#[cfg(test)]\\nmod tests {\")",
      ".expect(\"test module follows the semantic-vector ledger\")",
      "remainder.split_once(\"}\\n\\nstruct StrictExactJsonV2Attestation\")"
    ],
    "added": [
      "let production_source = audited_authority_source!(\"struct VerifiedBootstrapEpoch {\"; \"../provisioning.rs\", \"../enrollment.rs\", \"../session_anchor.rs\", \"../promotion_ledger.rs\", \"../host_promotion.rs\", \"../runner_ledger.rs\", \"../admission_stream.rs\", \"../verified_runner_carrier_ref.rs\", \"../verified_admission_record_ref.rs\", \"../verified_pre_marker_authority.rs\", \"../verified_bounded_vectors.rs\", \"../bootstrap_accumulator.rs\", \"../verified_bootstrap_epoch.rs\", \"../active_marker.rs\", \"../manifest_members.rs\", \"../verified_acceptance_artifacts.rs\", \"../trust_roster.rs\", \"../volume_heads.rs\", \"../ead.rs\", \"../status_carriers.rs\", \"../runtime_observations.rs\", \"../branch_witness.rs\", \"../session_hello.rs\", \"../projected_authority_anchors.rs\", \"../receiver_store.rs\", \"../clock.rs\", \"../journals.rs\", \"../filesystem.rs\", \"../recovery.rs\", \"../lifecycle_records.rs\", \"../lifecycle/receiver.rs\", \"../lifecycle/runner_events.rs\", \"../lifecycle/transitions.rs\", \"../lifecycle/current.rs\", \"../lifecycle_evidence.rs\", \"../lifecycle/bun_authority.rs\");",
      "remainder.split_once(\"}\\n\\nimpl VerifiedBootstrapEpoch\")"
    ]
  },
  "tests::status_carrier_per_arm_isolation_denominator_names_four_vectors": {
    "before": "6b4c05fcbb5fb2bb5685331c6f39f4661b9da9143869d311f314b89800d46ffd",
    "after": "f39d27c53e5b918ead05da1b296407e9f4581985f4eb32c535608ea21d73e5f1",
    "removed": [
      "let source = include_str!(\"aimock_v3_authority.rs\");"
    ],
    "added": [
      "let source = audited_authority_source!(\"fn verify_bootstrap_status_carriers(\"; \"../status_carriers.rs\", \"session_hello.rs\");"
    ]
  },
  "tests::runtime_observation_per_arm_isolation_denominator_names_two_vectors": {
    "before": "693ea8ddb5b4ebad7c20ee132b86ea08e0710dabdd337a0dcb05e1f45f41e7cf",
    "after": "b58f977698fdc686ffe5e088822bc015169f4b8508fcf8f24f2fcff1cb326d5e",
    "removed": [
      "let source = include_str!(\"aimock_v3_authority.rs\");"
    ],
    "added": [
      "let source = audited_authority_source!(\"fn verify_bootstrap_runtime_observations(\"; \"../runtime_observations.rs\", \"runtime_observations.rs\");"
    ]
  },
  "tests::runtime_observation_rejection_code_emitter_audit_reports_twenty_one_emitters": {
    "before": "ee5541a60423d8d307f33971ae307bcf6d8584248304bb1057c1ac8fef58651f",
    "after": "ce3fb498d52221b15cdebae70d59a5d50a763431ca6ac33918e39799d963e30d",
    "removed": [
      "let production_source = include_str!(\"aimock_v3_authority.rs\")",
      ".split_once(\"#[cfg(test)]\\n#[derive(Clone, Copy, Debug, Eq, PartialEq)]\\nenum BootstrapRuntimeObservationVerdict\")",
      ".expect(\"runtime test verdict follows production verifier\")",
      ".0;"
    ],
    "added": [
      "let production_source = audited_authority_source!(\"fn verify_bootstrap_runtime_observations(\"; \"../runtime_observations.rs\");"
    ]
  },
  "tests::admission_record_resolver_rejection_arm_denominator_is_six": {
    "before": "1311b2af6d2ae328871eb6e8a961c80ff7628b771a9edb55a98f43c26852c9b4",
    "after": "95dd31a79b9533adb71a33edf6f578a1392261cab7fae558b35f41bc4c7bd8d3",
    "removed": [
      "let source = include_str!(\"aimock_v3_authority.rs\");"
    ],
    "added": [
      "let source = audited_authority_source!(\"fn verify_admission_authority_stream(\"; \"../admission_stream.rs\", \"../verified_admission_record_ref.rs\", \"runner_ledger.rs\");"
    ]
  },
  "tests::admission_record_resolver_rejection_code_emitter_audit_reports_six_emitters": {
    "before": "f23948dcf86c56e1567d95729725306baa4dcce4d7c583d03b3a7fdf4d4e333d",
    "after": "7b4adc7399283325f11d1298510fcdea81e53c221c3e72f7c70818091f49a8ae",
    "removed": [
      "let production_source = include_str!(\"aimock_v3_authority.rs\")",
      ".split_once(\"#[cfg(test)]\\nmod tests {\")",
      ".expect(\"production source precedes tests\")"
    ],
    "added": [
      "let production_source = audited_authority_source!(\"fn verify_admission_authority_stream(\"; \"../admission_stream.rs\", \"../verified_admission_record_ref.rs\");"
    ]
  },
  "tests::runner_session_ledger_rejection_code_emitter_audit_reports_fifteen_emitters": {
    "before": "ca9d37735e3ce5afe85eb53a92ed8bfe683e1b086ef14748f86c0182ab51a930",
    "after": "ecfafbef5e8464e632d46d4ea19c0c4c8bcd5a81fb7b6e7bda57ffb57fafaec8",
    "removed": [
      "let production_source = include_str!(\"aimock_v3_authority.rs\")",
      ".split_once(\"struct AcceptedCarrierEpochProjectionV2 {\")",
      ".expect(\"runner-ledger verifier precedes the accepted-carrier epoch projection\")"
    ],
    "added": [
      "let production_source = audited_authority_source!(\"fn verify_runner_ledger(\"; \"../runner_ledger.rs\");"
    ]
  },
  "tests::runner_carrier_resolution_rejection_code_emitter_audit_reports_five_emitters": {
    "before": "1b5e34fde4816a46cf54e73222177156148fe2189c7619f764be58d62baeb107",
    "after": "397b6e3a5f28fc6867f38c943e55ce13e3805ade005556bee8b9872039f2e3de",
    "removed": [
      "let production_source = include_str!(\"aimock_v3_authority.rs\")",
      ".split_once(\"#[cfg(test)]\\nmod tests {\")",
      ".expect(\"production source precedes tests\")"
    ],
    "added": [
      "let production_source = audited_authority_source!(\"fn verify_runner_ledger(\"; \"../runner_ledger.rs\", \"../verified_runner_carrier_ref.rs\");"
    ]
  },
  "tests::runner_carrier_ref_has_one_constructor_and_one_branch_production_caller": {
    "before": "af8dd7d8bc161727b8e7b1f366f376fdf5c62be78e109c78682386341d71e3b6",
    "after": "d3d30db425de2117aec29bea49b7cb9f5d8da2fc2b533cd667dc077fbdafa534",
    "removed": [
      "let production_source = include_str!(\"aimock_v3_authority.rs\")",
      ".split_once(\"#[cfg(test)]\\nmod tests {\")",
      ".expect(\"production source precedes tests\")",
      ".0;",
      "let resolver_module = production_source",
      ".split_once(\"mod verified_runner_carrier_ref {\")",
      ".and_then(|(_, remainder)| {",
      "remainder.split_once(\"/// The acceptance-layer fields projected\")",
      "})",
      ".expect(\"runner-carrier resolver module has a stable boundary\")",
      ".0;",
      ".matches(\"        Ok(RunnerCarrierRefV2 {\")"
    ],
    "added": [
      "let production_source = audited_authority_source!(\"struct RunnerCarrierRefV2 {\"; \"../provisioning.rs\", \"../enrollment.rs\", \"../session_anchor.rs\", \"../promotion_ledger.rs\", \"../host_promotion.rs\", \"../runner_ledger.rs\", \"../admission_stream.rs\", \"../verified_runner_carrier_ref.rs\", \"../verified_admission_record_ref.rs\", \"../verified_pre_marker_authority.rs\", \"../verified_bounded_vectors.rs\", \"../bootstrap_accumulator.rs\", \"../verified_bootstrap_epoch.rs\", \"../active_marker.rs\", \"../manifest_members.rs\", \"../verified_acceptance_artifacts.rs\", \"../trust_roster.rs\", \"../volume_heads.rs\", \"../ead.rs\", \"../status_carriers.rs\", \"../runtime_observations.rs\", \"../branch_witness.rs\", \"../session_hello.rs\", \"../projected_authority_anchors.rs\", \"../receiver_store.rs\", \"../clock.rs\", \"../journals.rs\", \"../filesystem.rs\", \"../recovery.rs\", \"../lifecycle_records.rs\", \"../lifecycle/receiver.rs\", \"../lifecycle/runner_events.rs\", \"../lifecycle/transitions.rs\", \"../lifecycle/current.rs\", \"../lifecycle_evidence.rs\", \"../lifecycle/bun_authority.rs\");",
      "let resolver_module = include_str!(\"../verified_runner_carrier_ref.rs\");",
      ".matches(\"    Ok(RunnerCarrierRefV2 {\")"
    ]
  },
  "tests::admission_authority_replay_multi_arm_denominator_is_sixteen": {
    "before": "5fc61c0c3b5ac9a307672636713482966e099ec9072820ddda3838dbdbe6dbb5",
    "after": "18ae4264a3303db54d65daf26463f606a4c2da64e2ee58003c5990a94e6b730b",
    "removed": [
      "let source = include_str!(\"aimock_v3_authority.rs\");"
    ],
    "added": [
      "let source = audited_authority_source!(\"fn verify_admission_authority_stream(\"; \"../admission_stream.rs\", \"admission_stream.rs\");"
    ]
  },
  "tests::admission_authority_replay_rejection_code_emitter_audit_reports_twenty_two_emitters": {
    "before": "a95f5c16cd11498c9b98754e06016175698c9dc0a37fd084d69c537d388e7246",
    "after": "6ecf67e4487cb535bad5c0a36996075adf67e1324381e233847c7042d4e2cca8",
    "removed": [
      "let production_source = include_str!(\"aimock_v3_authority.rs\")",
      ".split_once(\"#[cfg(test)]\\nmod tests {\")",
      ".expect(\"production source precedes tests\")"
    ],
    "added": [
      "let production_source = audited_authority_source!(\"fn verify_admission_authority_stream(\"; \"../admission_stream.rs\");"
    ]
  },
  "tests::admission_authority_replay_capability_has_one_constructor_and_is_not_clone": {
    "before": "f6f3fae6f272e4694fee5843d2bcd161d7d32ca9be80898be9a93504d78bb6a2",
    "after": "bd72b12a91cf0527583aff0fd5d92924f6f03d69afc8b16726dd5c958e714cd4",
    "removed": [
      "let production_source = include_str!(\"aimock_v3_authority.rs\")",
      ".split_once(\"#[cfg(test)]\\nmod tests {\")",
      ".expect(\"production source precedes tests\")"
    ],
    "added": [
      "let production_source = audited_authority_source!(\"struct VerifiedAdmissionAuthorityReplay {\"; \"../provisioning.rs\", \"../enrollment.rs\", \"../session_anchor.rs\", \"../promotion_ledger.rs\", \"../host_promotion.rs\", \"../runner_ledger.rs\", \"../admission_stream.rs\", \"../verified_runner_carrier_ref.rs\", \"../verified_admission_record_ref.rs\", \"../verified_pre_marker_authority.rs\", \"../verified_bounded_vectors.rs\", \"../bootstrap_accumulator.rs\", \"../verified_bootstrap_epoch.rs\", \"../active_marker.rs\", \"../manifest_members.rs\", \"../verified_acceptance_artifacts.rs\", \"../trust_roster.rs\", \"../volume_heads.rs\", \"../ead.rs\", \"../status_carriers.rs\", \"../runtime_observations.rs\", \"../branch_witness.rs\", \"../session_hello.rs\", \"../projected_authority_anchors.rs\", \"../receiver_store.rs\", \"../clock.rs\", \"../journals.rs\", \"../filesystem.rs\", \"../recovery.rs\", \"../lifecycle_records.rs\", \"../lifecycle/receiver.rs\", \"../lifecycle/runner_events.rs\", \"../lifecycle/transitions.rs\", \"../lifecycle/current.rs\", \"../lifecycle_evidence.rs\", \"../lifecycle/bun_authority.rs\");"
    ]
  },
  "tests::admission_record_resolution_rejection_code_emitter_audit_reports_six_emitters": {
    "before": "78bb4947c4af6089d826c996823d3548e2a299adc259ebaab0795c512f6db332",
    "after": "7e89d2b01639190ca9b80cba818ded825340fbb3eeb3d38ccdf242ffffd4776e",
    "removed": [
      "let production_source = include_str!(\"aimock_v3_authority.rs\")",
      ".split_once(\"#[cfg(test)]\\nmod tests {\")",
      ".expect(\"test module follows the admission-record resolver\")"
    ],
    "added": [
      "let production_source = audited_authority_source!(\"fn verify_admission_authority_stream(\"; \"../admission_stream.rs\", \"../verified_admission_record_ref.rs\");"
    ]
  },
  "tests::receiver_lock_precedes_authority_anchors_and_the_same_guard_survives_bootstrap": {
    "before": "4b1c02ab21f73f5821174d8ebc88a0468328af4aad3bfb3771364ae13e0d8508",
    "after": "653d11f3a0d6bb5b050fc27e55fc6423a610426e9abcb94d47aa0fe0456002b1",
    "removed": [
      "let production = include_str!(\"aimock_v3_authority.rs\")",
      ".split(\"#[cfg(test)]\\nmod tests\")",
      ".next()",
      ".expect(\"production source precedes tests\");",
      "let wiring = include_str!(\"aimock_v3_authority/sidecar_authority.rs\");"
    ],
    "added": [
      "let production = audited_authority_source!(\"impl ReceiverLockGuard {\"; \"../receiver_store.rs\", \"../session_anchor.rs\");",
      "let wiring = include_str!(\"../sidecar_authority.rs\");"
    ]
  },
  "tests::store_replay_head_mint_rejection_codes_have_production_emitters": {
    "before": "ddbdc4d701fa6b09bf3a51a70b6c8a9157b56d1dfbfa0aff2d553fcf41d96bab",
    "after": "1d1ab7a8bfa5730aed2cf4958beabf097d28fe8ddcf0300e2bea2fd995051994",
    "removed": [
      "let production = include_str!(\"aimock_v3_authority.rs\")",
      ".split(\"#[cfg(test)]\\nmod tests\")",
      ".next()",
      ".unwrap();"
    ],
    "added": [
      "let production = audited_authority_source!(\"fn mint_store_replay_head_receipt(\"; \"../lifecycle/transitions.rs\", \"../lifecycle/runner_events.rs\");"
    ]
  },
  "tests::runner_event_boundary_codes_have_production_emitters": {
    "before": "493f64408bb4f1bb6027478b6e9961775b1db7ead3b76cbf77fa082d326f80fc",
    "after": "02c4ecceec815b24bbd87e5120cf9c2ffc8f70cadbfef5fe70fe12f9930dcfa3",
    "removed": [
      "include_str!(\"aimock_v3_authority.rs\")",
      ".split(\"#[cfg(test)]\\nmod tests\")",
      ".next()",
      ".unwrap(),",
      "include_str!(\"aimock_v3_authority/freshness_lease.rs\"),"
    ],
    "added": [
      "&audited_authority_source!(\"fn parse_runner_lifecycle_event(\"; \"../lifecycle/runner_events.rs\", \"../lifecycle/transitions.rs\", \"../lifecycle/bun_authority.rs\"),",
      "include_str!(\"../freshness_lease.rs\"),"
    ]
  },
  "tests::receiver_key_publication_rejection_codes_have_production_emitters": {
    "before": "829aa01757e7ef3caab7d7af9897123f2ca04573429b9689465d7261eaee2b50",
    "after": "ceaad62248f6315117d8bd766f98f33b8ec261d50f049495ed0539c1af9caeef",
    "removed": [
      "let production = include_str!(\"aimock_v3_authority.rs\")",
      ".split(\"#[cfg(test)]\\nmod tests\")",
      ".next()",
      ".unwrap();"
    ],
    "added": [
      "let production = audited_authority_source!(\"fn verify_receiver_key_publication(\"; \"../lifecycle/receiver.rs\", \"../lifecycle/transitions.rs\");"
    ]
  },
  "tests::controller_signature_rejection_emitter_audit": {
    "before": "e7f732f01ed30d2e2261de7a470f89629cdca9a397ad0e1b8dd9c1dd71c7052e",
    "after": "9e7fc3371ee8909391d88c7bde204f6c56f48f45420f612cef08aed001756c34",
    "removed": [
      "let production = include_str!(\"aimock_v3_authority.rs\")",
      ".split_once(\"#[cfg(test)]\\nmod tests {\")",
      ".split_once(\"    fn controller_signed_action_identity(\")",
      ".split_once(\"    fn assert_current(\")"
    ],
    "added": [
      "let production = audited_authority_source!(\"fn controller_signed_action_identity(\"; \"../lifecycle/current.rs\");",
      ".split_once(\"    pub(in crate::aimock_v3_authority) fn controller_signed_action_identity(\")",
      ".split_once(\"    pub(in crate::aimock_v3_authority) fn assert_current(\")"
    ]
  },
  "tests::enrollment_recipe_rejection_code_emitter_audit_reports_forty_three_production_emitters": {
    "before": "56ec6227732806d78f024745d8e2e3282e68d0c2189137ac126658b83ef7ec99",
    "after": "95d4ae25d38545cd292f06002d80d2252fa704571bc535ee46a8180facb59bf1",
    "removed": [
      "let production_source = include_str!(\"aimock_v3_authority.rs\")",
      ".split_once(\"struct AcceptedCarrierEpochProjectionV2 {\")",
      ".expect(\"recipe verifier precedes the accepted-carrier epoch projection\")"
    ],
    "added": [
      "let production_source = audited_authority_source!(\"fn verify_long_lived_enrollment_recipes(\"; \"../enrollment.rs\");"
    ]
  },
  "tests::bootstrap_epoch_projection_emits_no_rejection_codes": {
    "before": "3e76e3c458d0706aecb4ba35fc8a7b9ad57537f2010cd18de613249d5be765d3",
    "after": "dd4c9c931ace252420139ccdd32902f146e41dcfc335646fd8f07bdcab792162",
    "removed": [
      "let module = include_str!(\"aimock_v3_authority.rs\")",
      ".split_once(\"mod verified_bootstrap_epoch {\")",
      ".and_then(|(_, remainder)| {",
      "remainder.split_once(\"\\n}\\n\\nuse verified_bootstrap_epoch::VerifiedBootstrapEpoch;\")",
      "})",
      ".expect(\"verified epoch submodule has stable boundaries\")",
      ".0;"
    ],
    "added": [
      "let module = audited_authority_source!(@module \"struct VerifiedBootstrapEpoch {\"; \"../verified_bootstrap_epoch.rs\");"
    ]
  },
  "tests::declared_lifecycle_tripwire_finds_no_verified_lifecycle_type": {
    "before": "29f28fe1aa93f6466b08b652bdc2d427d30c27b471c4a01ce2cf521d9330d382",
    "after": "104d5051a467b4af538b971883ce5e3a22ed3f647ffb1e35b79182520ab2b8d5",
    "removed": [
      "let production_source = include_str!(\"aimock_v3_authority.rs\")",
      ".split_once(\"#[cfg(test)]\\nmod tests {\")",
      ".expect(\"tests follow production authority code\")",
      ".0;"
    ],
    "added": [
      "let production_source = audited_authority_source!(\"struct VerifiedBootstrapEpoch {\"; \"../provisioning.rs\", \"../enrollment.rs\", \"../session_anchor.rs\", \"../promotion_ledger.rs\", \"../host_promotion.rs\", \"../runner_ledger.rs\", \"../admission_stream.rs\", \"../verified_runner_carrier_ref.rs\", \"../verified_admission_record_ref.rs\", \"../verified_pre_marker_authority.rs\", \"../verified_bounded_vectors.rs\", \"../bootstrap_accumulator.rs\", \"../verified_bootstrap_epoch.rs\", \"../active_marker.rs\", \"../manifest_members.rs\", \"../verified_acceptance_artifacts.rs\", \"../trust_roster.rs\", \"../volume_heads.rs\", \"../ead.rs\", \"../status_carriers.rs\", \"../runtime_observations.rs\", \"../branch_witness.rs\", \"../session_hello.rs\", \"../projected_authority_anchors.rs\", \"../receiver_store.rs\", \"../clock.rs\", \"../journals.rs\", \"../filesystem.rs\", \"../recovery.rs\", \"../lifecycle_records.rs\", \"../lifecycle/receiver.rs\", \"../lifecycle/runner_events.rs\", \"../lifecycle/transitions.rs\", \"../lifecycle/current.rs\", \"../lifecycle_evidence.rs\", \"../lifecycle/bun_authority.rs\");"
    ]
  },
  "tests::epoch_shape_binds_normative_schemas_encodings_and_cardinalities": {
    "before": "6977f9c1dee02b135c04deff68fdbe1b4d1ec10ab891019490919257be2fe149",
    "after": "a7e3152cd1653b6b287b584b816a3982a514265f237945f2f22cdf49afc06411",
    "removed": [
      "let production_source = include_str!(\"aimock_v3_authority.rs\")",
      ".split_once(\"#[cfg(test)]\\nmod tests {\")",
      ".expect(\"tests follow production epoch code\")",
      "remainder.split_once(\"\\n    }\\n\\n    impl VerifiedBootstrapEpoch\")"
    ],
    "added": [
      "let production_source = audited_authority_source!(\"struct VerifiedBootstrapEpoch {\"; \"../verified_bootstrap_epoch.rs\");",
      "remainder.split_once(\"\\n}\\n\\nimpl VerifiedBootstrapEpoch\")"
    ]
  },
  "tests::verified_bootstrap_epoch_constructor_is_private_and_has_no_bypass": {
    "before": "45068ec158319d9a925317afae0f1ad3e7ee2eda7441da2399509cbc3ae35602",
    "after": "3594ef8834a374f62a179eb4bd03666cac05710616459254df775d32e30777d4",
    "removed": [
      "let production_source = include_str!(\"aimock_v3_authority.rs\")",
      ".split_once(\"#[cfg(test)]\\nmod tests {\")",
      ".expect(\"tests follow production epoch code\")",
      ".0;",
      "let module = production_source",
      ".split_once(\"mod verified_bootstrap_epoch {\")",
      ".and_then(|(_, remainder)| {",
      "remainder.split_once(\"\\n}\\n\\nuse verified_bootstrap_epoch::VerifiedBootstrapEpoch;\")",
      "})",
      ".expect(\"verified epoch submodule has stable boundaries\")",
      ".0;",
      ".matches(\"            VerifiedBootstrapEpoch {\")"
    ],
    "added": [
      "let module = audited_authority_source!(@module \"struct VerifiedBootstrapEpoch {\"; \"../verified_bootstrap_epoch.rs\");",
      ".matches(\"        VerifiedBootstrapEpoch {\")"
    ]
  }
};
export const sourceRoutingAllowlist: Readonly<Record<string, string>> = {
  "native/chaos-wire/src/aimock_v3_authority/tests/source_audits.rs": "c926980a428add923037eed888878e8ef98bc4fafffa34c76e7a0e7ed1d88868"
};

type Row = { key: string; kind: string; visibility: string; line: number; endLine: number; column: number; endColumn: number };
type Item = { kind: string; name: string; start: number; end: number };
type Analysis = { rows: Row[]; top: Item[] };
function run(command: string, args: string[], cwd = root): string {
  const result = spawnSync(command, args, { cwd, encoding: "utf8", maxBuffer: 128 * 1024 * 1024, env: { ...process.env, RUSTC_WRAPPER: "", CARGO_BUILD_RUSTC_WRAPPER: "" } });
  if (result.status !== 0) throw new Error(`${command} ${args.join(" ")} failed (${result.status}, ${result.signal}, ${String(result.error)}):\n${result.stderr}\n${result.stdout}`);
  return result.stdout;
}
export function analyzerBinary(): string {
  const source = readFileSync(join(root, "scripts/probes/authority-split-syn.rs"), "utf8");
  const hash = createHash("sha256").update(source).update(manifest).digest("hex");
  const cache = join(tmpdir(), `authority-split-syn-${hash}`);
  const binary = join(cache, "target/debug/authority-split-syn");
  if (!existsSync(binary)) {
    mkdirSync(join(cache, "src"), { recursive: true });
    writeFileSync(join(cache, "Cargo.toml"), manifest);
    writeFileSync(join(cache, "src/main.rs"), source);
    process.stdout.write(run("cargo", ["build", "--offline", "--target-dir", join(cache, "target"), "--manifest-path", join(cache, "Cargo.toml")], cache));
  }
  return binary;
}
export function analyze(path: string): Analysis {
  const parsed = JSON.parse(run(analyzerBinary(), [path])) as Analysis;
  if (!Array.isArray(parsed.rows) || !Array.isArray(parsed.top) || parsed.top.length === 0) throw new Error(`incomplete syn inventory: ${path}`);
  return parsed;
}
function filesUnder(path: string): string[] {
  return readdirSync(path, { withFileTypes: true }).flatMap((entry) => entry.isDirectory() ? filesUnder(join(path, entry.name)) : entry.name.endsWith(".rs") ? [join(path, entry.name)] : []);
}
function logicalKey(key: string): string {
  // The split introduces private module prefixes absent from the monolithic file.
  // Remove those prefixes so the visibility comparison matches the same items.
  const parts = key.split("::");
  return parts.filter((part) => !implementationModules.has(part)).join("::");
}
const implementationModules = new Set([
  "provisioning", "enrollment", "session_anchor", "promotion_ledger", "host_promotion", "runner_ledger", "admission_stream", "bootstrap_accumulator", "active_marker", "manifest_members", "trust_roster", "volume_heads", "ead", "status_carriers", "runtime_observations", "branch_witness", "session_hello", "receiver_store", "clock", "journals", "filesystem", "recovery", "lifecycle", "lifecycle_records", "receiver", "runner_events", "transitions", "current", "lifecycle_evidence", "bun_authority",
]);
function normalized(source: string): Map<string, number> {
  const counts = new Map<string, number>();
  // Routing statements may span several physical lines. All other code is counted.
  const routed = source.replace(/^\s*(?:#\[[^\n]+\]\s*)*(?:pub(?:\([^)]*\))?\s+)?use\s[\s\S]*?;[ \t]*$/gm, "").replace(/^\s*(?:pub(?:\([^)]*\))?\s+)?mod\s+\w+\s*;[ \t]*$/gm, "").replace(/^\s*include!\([^;]+;[ \t]*$/gm, "").replace(/^\s*\/\/!.*$/gm, "").replace(/^(\s*)pub(?:\([^)]*\))?\s+/gm, "$1");
  const formatted = spawnSync("rustfmt", ["--edition", "2024", "--emit", "stdout"], { input: routed, encoding: "utf8", maxBuffer: 32 * 1024 * 1024 });
  if (formatted.status !== 0) { mkdirSync(join(root, ".cortexkit/internal-docs/investigations"), { recursive: true }); writeFileSync(join(root, ".cortexkit/internal-docs/investigations/authority-normalization-input.rs"), routed); throw new Error(`normalized Rust source cannot be formatted: ${formatted.stderr}`); }
  for (let line of formatted.stdout.split("\n")) {
    line = line.trim();
    if (!line || line.startsWith("//!")) continue;
    line = line.replace(/^pub(?:\([^)]*\))?\s+/, "");
    counts.set(line, (counts.get(line) ?? 0) + 1);
  }
  return counts;
}
function differences(before: Map<string, number>, after: Map<string, number>): string[] {
  return [...new Set([...before.keys(), ...after.keys()])].sort().flatMap((line) => {
    const delta = (after.get(line) ?? 0) - (before.get(line) ?? 0);
    return delta ? [`${delta > 0 ? "added" : "missing"} ${Math.abs(delta)}: ${line}`] : [];
  });
}
function inventories(paths: string[], base: string, revision: "before" | "after" = "after"): { source: string; rows: Row[] } {
  let source = "";
  const rows: Row[] = [];
  for (const path of paths) {
    const rel = relative(base, path).replaceAll("\\", "/");
    const text = readFileSync(path, "utf8");
    if (sourceRoutingAllowlist[rel]) {
      if (createHash("sha256").update(text).digest("hex") !== sourceRoutingAllowlist[rel]) throw new Error(`unreviewed audit routing edit: ${rel}`);
      continue;
    }
    const ast = analyze(path);
    // Includes retain the including namespace; normalize only their file paths.
    const lines = text.replace(/(include(?:_str)?!\(\s*)"([^"\n]+)"/g, (_match, prefix: string, target: string) => `${prefix}${JSON.stringify(relative(base, resolve(dirname(path), target)).replaceAll("\\", "/"))}`).replace(/"(\.\.\/[^"\n]+)"/g, (_match, target: string) => JSON.stringify(relative(base, resolve(dirname(path), target)).replaceAll("\\", "/"))).split("\n");
    for (const row of ast.rows.filter((row) => row.kind === "fn")) {
      const key = (rel.startsWith(`${directory}/tests/`) ? "tests::" : "") + row.key;
      const allowance = sourceAuditAllowlist[key];
      if (!allowance) continue;
      const body = text.split("\n").slice(row.line - 1, row.endLine).join("\n");
      if (createHash("sha256").update(body).digest("hex") !== allowance[revision]) throw new Error(`unreviewed source-audit edit: ${key} (${revision})`);
      for (let index = row.line - 1; index < row.endLine; index++) lines[index] = "";
    }
    for (let index = 0; index < lines.length; index++) if (/^\s*#\[path = /.test(lines[index] ?? "")) lines[index] = "";
    for (const row of ast.rows.filter((row) => row.kind === "mod")) {
      const item = { kind: row.kind, name: row.key.split("::").at(-1), start: row.line, end: row.endLine };
      if (item.kind === "mod") {
        const opening = lines.findIndex((line, index) => index >= item.start - 1 && /^\s*(?:pub(?:\([^)]*\))?\s+)?mod\s+\w+\s*\{\s*$/.test(line));
        if (opening < 0 || opening >= item.end) continue;
        lines[opening] = "";
        lines[item.end - 1] = "";
      }
    }
    source += `${lines.join("\n")}\n`;
    let scope = "";
    if (rel.startsWith(`${directory}/tests/`)) scope = "tests::";
    else if (rel.startsWith(`${directory}/`) && !/\/(?:model|execution_model|bootstrap_model)\.rs$/.test(rel)) {
      const owner = rel.slice(directory.length + 1, -3).split("/").filter((part) => part !== "mod").join("::");
      scope = `${owner}::`;
    }
    rows.push(...ast.rows.filter((row) => row.kind !== "mod").map((row) => ({ ...row, key: logicalKey(scope + row.key) })));
  }
  return { source, rows };
}
function visibilityDiff(before: Row[], after: Row[]): string[] {
  const groups = (rows: Row[]): Map<string, string[]> => {
    const result = new Map<string, string[]>();
    for (const row of rows) {
      const key = `${row.kind}:${row.key}`;
      const entries = result.get(key) ?? [];
      entries.push(row.visibility);
      result.set(key, entries);
    }
    for (const entries of result.values()) entries.sort();
    return result;
  };
  const left = groups(before), right = groups(after);
  const failures: string[] = [];
  for (const [key, values] of left) {
    const actual = right.get(key);
    if (!actual || actual.length !== values.length) { failures.push(`visibility inventory missing/ambiguous ${key}`); continue; }
    for (let index = 0; index < values.length; index++) {
      if (values[index] === actual[index]) continue;
      console.log(`visibility ${key}: ${values[index]} -> ${actual[index]}`);
      if (key.startsWith("field:") || visibilityAllowlist[key]?.from !== values[index] || visibilityAllowlist[key]?.to !== actual[index]) failures.push(`unapproved visibility change ${key}: ${values[index]} -> ${actual[index]}`);
    }
  }
  for (const key of right.keys()) if (!left.has(key)) failures.push(`new item/field ${key}`);
  return failures;
}
function e0451(scratch: string, paths: string[]): string[] {
  const probes: string[] = [];
  for (const [seal, type] of Object.entries(seals)) {
    const path = paths.find((path) => path.endsWith(`/${seal}.rs`)) ?? join(scratch, authority);
    const ast = analyze(path);
    const fields = ast.rows.filter((row) => row.kind === "field" && row.key.startsWith(`${path.endsWith(`/${seal}.rs`) ? "" : `${seal}::`}${type}::`));
    if (fields.length === 0) throw new Error(`E0451 instrument cannot see fields for ${seal}::${type}`);
    const generic = seal === "verified_bounded_vectors" ? "::<(), 0, 1>" : "";
    probes.push(`#[allow(unreachable_code, unused)] fn seal_probe_${seal}() { let _ = super::${seal}::${type}${generic} { ${fields[0]?.key.split("::").at(-1)}: loop {}, ..loop {} }; }`);
  }
  const path = join(scratch, authority);
  writeFileSync(path, `${readFileSync(path, "utf8")}\n#[cfg(test)] mod authority_split_sibling_probes { ${probes.join("\n")} }\n`);
  const result = spawnSync("cargo", ["check", "--locked", "-p", "chaos-wire", "--lib", "--tests", "--message-format=json"], { cwd: scratch, encoding: "utf8", maxBuffer: 64 * 1024 * 1024, env: { ...process.env, RUSTC_WRAPPER: "", CARGO_BUILD_RUSTC_WRAPPER: "", CARGO_TARGET_DIR: join(root, "target/authority-split-e0451") } });
  const diagnostics = result.stdout.split("\n").filter((line) => line.startsWith("{")).map((line) => JSON.parse(line) as { reason?: string; message?: { level?: string; code?: { code: string }; rendered?: string } });
  const unrelated = diagnostics.filter((row) => row.reason === "compiler-message" && row.message?.level === "error" && row.message.code?.code !== "E0451");
  if (unrelated.length) throw new Error(`E0451 compilation had unrelated errors: ${unrelated.map((row) => row.message?.rendered).join("\n")}`);
  const messages = diagnostics.filter((row) => row.reason === "compiler-message" && row.message?.code?.code === "E0451");
  if (result.status === 0 || messages.length === 0) throw new Error(`E0451 instrument produced no privacy diagnostics (${result.status}): ${result.stderr}\n${result.stdout.slice(-10000)}`);
  return Object.keys(seals).flatMap((seal) => {
    const found = messages.some((row) => row.message?.rendered?.includes(seals[seal] ?? "<missing>"));
    console.log(`E0451 ${seal}: ${found ? "sealed" : "NOT SEALED"}`);
    return found ? [] : [`E0451 missing for ${seal}`];
  });
}
export function main(): void {
  const base = process.argv.find((arg) => arg.startsWith("--base="))?.slice(7) ?? "f2fea4a";
  const scratch = mkdtempSync(join(tmpdir(), "authority-split-verify-"));
  try {
    const baseRoot = join(scratch, "base"), current = join(scratch, "current");
    mkdirSync(baseRoot); mkdirSync(current);
    const basePaths = run("git", ["ls-tree", "-r", "--name-only", base, "--", authority, `${directory}/`]).trim().split("\n").filter((path) => path.endsWith(".rs"));
    if (!basePaths.includes(authority)) throw new Error(`base authority missing at ${base}`);
    for (const path of basePaths) { mkdirSync(dirname(join(baseRoot, path)), { recursive: true }); writeFileSync(join(baseRoot, path), run("git", ["show", `${base}:${path}`])); }
    const paths = [join(root, authority), ...filesUnder(join(root, directory))];
    const before = inventories(basePaths.map((path) => join(baseRoot, path)), baseRoot, "before"), after = inventories(paths, root);
    if (!before.rows.some((row) => row.key === "verified_bootstrap_epoch::VerifiedBootstrapEpoch") || !after.rows.some((row) => row.key === "verified_bootstrap_epoch::VerifiedBootstrapEpoch")) throw new Error("positive control: epoch declaration missing from AST inventory");
    const failures = [...differences(normalized(before.source), normalized(after.source)), ...visibilityDiff(before.rows, after.rows)];
    console.log(`moved-lines: ${basePaths.length} base / ${paths.length} current files; ${before.rows.length} base / ${after.rows.length} current AST rows; epoch positive control found`);
    if (process.argv.includes("--self-test")) {
      const controlRoot = join(scratch, "controls");
      mkdirSync(controlRoot);
      for (const path of paths) { const destination = join(controlRoot, relative(root, path)); mkdirSync(dirname(destination), { recursive: true }); cpSync(path, destination); }
      const controlPaths = paths.map((path) => join(controlRoot, relative(root, path)));
      const clean = inventories(controlPaths, controlRoot);
      const logicPath = join(controlRoot, authority);
      const original = readFileSync(logicPath, "utf8");
      const logic = original.replace("const MAX_LIFECYCLE_BYTES: usize = 1024 * 1024;", "const MAX_LIFECYCLE_BYTES: usize = 1023 * 1024; // NON-VACUITY BREAK");
      if (logic === original) throw new Error("logic control anchor missing");
      const saved = join(scratch, "control-original.rs");
      const stat = (path: string, expected: boolean): void => {
        const result = spawnSync("git", ["diff", "--no-index", "--stat", saved, path], { encoding: "utf8" });
        if ((result.status === 1) !== expected || (!!result.stdout.trim()) !== expected) throw new Error("scratch diff evidence does not match mutation state");
        console.log(`CONTROL diff --stat ${relative(controlRoot, path)}: ${result.stdout.trim() || "empty"}`);
      };
      writeFileSync(saved, original);
      writeFileSync(logicPath, logic);
      stat(logicPath, true);
      const logicRed = differences(normalized(clean.source), normalized(inventories(controlPaths, controlRoot).source));
      writeFileSync(logicPath, original);
      stat(logicPath, false);
      if (!logicRed.some((line) => line.includes("1023 * 1024"))) throw new Error("moved-lines control did not redden");
      console.log("CONTROL moved-lines rejects changed logic: red; visibility and E0451 unchanged");
      const sealedPath = controlPaths.find((path) => path.endsWith("/verified_bounded_vectors.rs")) ?? logicPath;
      const sealedOriginal = readFileSync(sealedPath, "utf8");
      for (const visibility of ["pub(crate)", "pub(super)"]) {
        const mutant = sealedOriginal.replace("values: Vec<T>", `${visibility} values: Vec<T>`);
        if (mutant === sealedOriginal) throw new Error("sealed field control anchor missing");
        writeFileSync(saved, sealedOriginal);
        writeFileSync(sealedPath, mutant);
        stat(sealedPath, true);
        const red = visibilityDiff(clean.rows, inventories(controlPaths, controlRoot).rows);
        if (!red.some((line) => line.includes("field:verified_bounded_vectors::VerifiedBoundedVector::values"))) throw new Error("visibility control did not redden");
        writeFileSync(sealedPath, sealedOriginal);
        stat(sealedPath, false);
        console.log(`NON-VACUITY BREAK CONTROL visibility rejects ${visibility} sealed field: red; moved-lines unchanged`);
      }
      if (differences(normalized(clean.source), normalized(inventories(controlPaths, controlRoot).source)).length) throw new Error("control restore differs");
      console.log("CONTROL all scratch mutations restored byte-identically");
    }
    if (!process.argv.includes("--skip-e0451")) {
      const archive = spawnSync("git", ["archive", "HEAD"], { cwd: root, maxBuffer: 256 * 1024 * 1024 });
      if (archive.status !== 0) throw new Error("git archive failed");
      const extracted = spawnSync("tar", ["-x", "-C", current], { input: archive.stdout });
      if (extracted.status !== 0) throw new Error("archive extraction failed");
      for (const path of paths) { mkdirSync(dirname(join(current, relative(root, path))), { recursive: true }); cpSync(path, join(current, relative(root, path))); }
      for (const path of filesUnder(join(root, "scripts/probes"))) { mkdirSync(dirname(join(current, relative(root, path))), { recursive: true }); cpSync(path, join(current, relative(root, path))); }
      failures.push(...e0451(current, paths.map((path) => join(current, relative(root, path)))));
      if (process.argv.includes("--self-test")) {
        const sealedPath = existsSync(join(current, directory, "verified_bounded_vectors.rs")) ? join(current, directory, "verified_bounded_vectors.rs") : join(current, authority);
        // The field-privacy check appends a test module to the scratch source.
        // Restore the real source before rerunning it to avoid duplicate literals.
        const authorityPath = join(current, authority);
        writeFileSync(authorityPath, readFileSync(join(root, authority), "utf8"));
        const original = readFileSync(sealedPath, "utf8");
        const saved = join(scratch, "e0451-original.rs");
        writeFileSync(saved, original);
        const diffStat = (expected: number): void => {
          const diff = spawnSync("git", ["diff", "--no-index", "--stat", saved, sealedPath], { encoding: "utf8" });
          if (diff.status !== expected || !!diff.stdout.trim() !== (expected === 1)) throw new Error("E0451 scratch diff does not match mutation state");
          console.log(`CONTROL E0451 diff --stat ${relative(current, sealedPath)}: ${diff.stdout.trim() || "empty"}`);
        };
        writeFileSync(sealedPath, original.replace("values: Vec<T>", "pub(super) values: Vec<T>"));
        diffStat(1);
        const red = e0451(current, paths.map((path) => join(current, relative(root, path))));
        writeFileSync(sealedPath, original);
        diffStat(0);
        if (red.length !== 1 || red[0] !== "E0451 missing for verified_bounded_vectors") throw new Error(`E0451 control failed: ${red.join(", ")}`);
        console.log("NON-VACUITY BREAK CONTROL E0451 rejects unsealed bounded vector: red; other six seals remain defended; scratch restored");
      }
    }
    for (const finding of failures) console.error(finding);
    console.log(`authority split: ${failures.length} findings`);
    process.exitCode = failures.length ? 1 : 0;
  } finally { rmSync(scratch, { recursive: true, force: true }); }
}
if (import.meta.main) { try { main(); } catch (error) { console.error(`BROKEN INSTRUMENT: ${String(error)}`); process.exitCode = 3; } }
