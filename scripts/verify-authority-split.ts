import { createHash } from "node:crypto";
import { cpSync, existsSync, mkdirSync, mkdtempSync, readFileSync, readdirSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, relative, resolve } from "node:path";
import { spawnSync } from "node:child_process";
import { resolveCommit } from "./commit-aliases.js";

// Use the same pinned Rust parser as the bootstrap contract verifier's offline
// syn visitor, adding field visibility and physical source ranges to its inventory.
const manifest = `[package]\nname = "authority-split-syn"\nversion = "0.0.0"\nedition = "2021"\n[workspace]\n[dependencies]\nsyn = { version = "=2.0.118", features = ["full", "visit"] }\nquote = "1"\nproc-macro2 = { version = "1", features = ["span-locations"] }\n`;
const root = resolve(import.meta.dir, "..");
// The last commit before the authority module was split into files; the split is compared with it.
export const DEFAULT_BASE = "f2fea4ac071982da8324f0f24faeacc810c2164c";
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
  // The default base is pinned, so it goes through the alias table. A --base the caller typed
  // names a commit in the current history and is used as given.
  const requested = process.argv.find((arg) => arg.startsWith("--base="))?.slice(7);
  const base = requested === undefined ? resolveCommit(DEFAULT_BASE) : { resolved: requested, label: requested };
  const scratch = mkdtempSync(join(tmpdir(), "authority-split-verify-"));
  try {
    const baseRoot = join(scratch, "base"), current = join(scratch, "current");
    mkdirSync(baseRoot); mkdirSync(current);
    const basePaths = run("git", ["ls-tree", "-r", "--name-only", base.resolved, "--", authority, `${directory}/`]).trim().split("\n").filter((path) => path.endsWith(".rs"));
    if (!basePaths.includes(authority)) throw new Error(`base authority missing at ${base.label}`);
    for (const path of basePaths) { mkdirSync(dirname(join(baseRoot, path)), { recursive: true }); writeFileSync(join(baseRoot, path), run("git", ["show", `${base.resolved}:${path}`])); }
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
