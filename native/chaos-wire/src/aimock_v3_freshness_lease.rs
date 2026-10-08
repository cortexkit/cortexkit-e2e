use base64::{Engine, engine::general_purpose::STANDARD as BASE64};

use crate::WireError;
use crate::aimock_v3::{
    CryptographicallyVerifiedAgainstSuppliedKeys, SuppliedPublicKeyVector, V3Schema,
    parse_v3_artifact_for_parity, verify_signed_control_envelope_v3_against_supplied_keys,
};

/// Verify a delivery payload, including the decoded payload of a FreshnessLeaseAdmitted record.
/// The result retains the exact lease envelope bytes, not the delivery wrapper, and confers
/// only offline supplied-key verification, never live authority or lease currency.
pub fn verify_freshness_lease_delivery_against_supplied_keys(
    bytes: &[u8],
    keys: &SuppliedPublicKeyVector,
) -> Result<CryptographicallyVerifiedAgainstSuppliedKeys, WireError> {
    let delivery = parse_v3_artifact_for_parity(bytes, V3Schema::FreshnessLeaseDelivery)?;
    let encoded = delivery["freshnessLeaseEnvelopeBytesBase64"]
        .as_str()
        .ok_or_else(|| WireError("freshness lease envelope bytes missing".into()))?;
    let envelope = BASE64
        .decode(encoded)
        .map_err(|_| WireError("freshness lease envelope base64 invalid".into()))?;
    verify_signed_control_envelope_v3_against_supplied_keys(
        &envelope,
        V3Schema::AimockFreshnessLease,
        keys,
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::aimock_v3::signed_control_preimage_v3;
    use crate::canonical_value;
    use ed25519_dalek::{Signer, SigningKey};
    use serde_json::Value;
    use sha2::{Digest, Sha256};

    fn corpus_input(name: &str) -> Vec<u8> {
        let corpus: Value = serde_json::from_str(include_str!(
            "../../../fixtures/chaos-wire/aimock-authority.v3.normalized.json"
        ))
        .unwrap();
        let input = corpus["fixedNonKernelInputs"]
            .as_array()
            .unwrap()
            .iter()
            .find(|input| input["inputName"] == name)
            .unwrap();
        BASE64
            .decode(input["exactBytes"]["bytesBase64"].as_str().unwrap())
            .unwrap()
    }

    fn keys() -> SuppliedPublicKeyVector {
        serde_json::from_slice(&corpus_input("real-signature-supplied-public-keys")).unwrap()
    }

    fn delivery_from(name: &str) -> Vec<u8> {
        let outer: Value = serde_json::from_slice(&corpus_input(name)).unwrap();
        let kind_field = if name == "real-signature-freshness-lease-delivery" {
            "eventKind"
        } else {
            "recordKind"
        };
        assert_eq!(
            outer[kind_field],
            if kind_field == "eventKind" {
                "FreshnessLeaseDelivery"
            } else {
                "FreshnessLeaseAdmitted"
            }
        );
        assert_eq!(outer["payloadEncoding"], "CanonicalPayload");
        BASE64
            .decode(outer["payloadBytesBase64"].as_str().unwrap())
            .unwrap()
    }

    fn deliveries() -> [Vec<u8>; 2] {
        [
            delivery_from("real-signature-freshness-lease-delivery"),
            delivery_from("real-signature-freshness-lease-admitted"),
        ]
    }

    fn envelope_bytes(delivery: &Value) -> Vec<u8> {
        BASE64
            .decode(
                delivery["freshnessLeaseEnvelopeBytesBase64"]
                    .as_str()
                    .unwrap(),
            )
            .unwrap()
    }

    fn assert_token(bytes: &[u8]) {
        let delivery: Value = serde_json::from_slice(bytes).unwrap();
        let envelope = envelope_bytes(&delivery);
        let token = verify_freshness_lease_delivery_against_supplied_keys(bytes, &keys()).unwrap();
        assert_eq!(
            token.schema_for_offline_inspection(),
            V3Schema::AimockFreshnessLease
        );
        assert_eq!(token.bytes_for_offline_inspection(), envelope);
    }

    fn assert_envelope_refused(mutate: impl Fn(&mut Value), resign: bool, expected_error: &str) {
        for bytes in deliveries() {
            let mut delivery: Value = serde_json::from_slice(&bytes).unwrap();
            let mut envelope: Value = serde_json::from_slice(&envelope_bytes(&delivery)).unwrap();
            mutate(&mut envelope);
            if resign {
                let payload = BASE64
                    .decode(envelope["payloadBase64"].as_str().unwrap())
                    .unwrap();
                // The corpus admission signer uses seed 4. A valid signature isolates header
                // refusals from the independent altered-signature refusal below.
                let preimage = signed_control_preimage_v3(&envelope, &payload).unwrap();
                envelope["signatureBase64"] = BASE64
                    .encode(SigningKey::from_bytes(&[4; 32]).sign(&preimage).to_bytes())
                    .into();
            }
            let changed = canonical_value(&envelope).into_bytes();
            // Keep the wrapper digest valid so rejection observes the changed envelope itself.
            delivery["freshnessLeaseEnvelopeBytesBase64"] = BASE64.encode(&changed).into();
            delivery["freshnessLeaseEnvelopeSha256"] = hex::encode(Sha256::digest(&changed)).into();
            let error = verify_freshness_lease_delivery_against_supplied_keys(
                canonical_value(&delivery).as_bytes(),
                &keys(),
            )
            .unwrap_err();
            assert_eq!(error.0, expected_error);
        }
    }

    #[test]
    fn corpus_delivery_returns_exact_freshness_lease_token() {
        assert_token(&delivery_from("real-signature-freshness-lease-delivery"));
    }

    #[test]
    fn corpus_admitted_payload_returns_exact_freshness_lease_token() {
        let [delivery, admitted] = deliveries();
        assert_eq!(delivery, admitted);
        assert_token(&admitted);
    }

    #[test]
    fn freshness_lease_delivery_refuses_digest_mismatch() {
        for bytes in deliveries() {
            let mut delivery: Value = serde_json::from_slice(&bytes).unwrap();
            delivery["freshnessLeaseEnvelopeSha256"] = "0".repeat(64).into();
            let error = verify_freshness_lease_delivery_against_supplied_keys(
                canonical_value(&delivery).as_bytes(),
                &keys(),
            )
            .unwrap_err();
            assert_eq!(
                error.0,
                "payload.freshnessLeaseEnvelopeSha256 exact-byte digest drift"
            );
        }
    }

    #[test]
    fn freshness_lease_delivery_refuses_wrong_payload_type() {
        assert_envelope_refused(
            |envelope| {
                // Use a valid alternative envelope so its nested schema and role checks
                // do not shadow the delivery wrapper's payload-type restriction.
                *envelope = serde_json::from_slice(&corpus_input("real-signature-action-envelope"))
                    .unwrap();
            },
            false,
            "payload.freshnessLeaseEnvelopeBytesBase64 signed-control payload type drift",
        );
    }

    #[test]
    fn freshness_lease_delivery_refuses_wrong_signer_role() {
        assert_envelope_refused(
            |envelope| envelope["signerRole"] = "controller".into(),
            true,
            "signed-control payload/signer mapping drift",
        );
    }

    #[test]
    fn freshness_lease_delivery_refuses_unknown_key_id() {
        assert_envelope_refused(
            |envelope| envelope["signerKeyId"] = "unknown-admission-signer".into(),
            true,
            "supplied key role/SPKI mismatch",
        );
    }

    #[test]
    fn freshness_lease_delivery_refuses_altered_signature_bytes() {
        assert_envelope_refused(
            |envelope| {
                let mut signature = BASE64
                    .decode(envelope["signatureBase64"].as_str().unwrap())
                    .unwrap();
                // Preserve the encoded R point and canonical scalar range so rejection
                // reaches signature verification rather than signature shape validation.
                signature[32] ^= 1;
                envelope["signatureBase64"] = BASE64.encode(signature).into();
            },
            false,
            "supplied-key signature mismatch",
        );
    }
}
