import {
  parseChaosAimockV3ArtifactForParity,
  verifySignedControlEnvelopeV3AgainstSuppliedKeys,
  type CryptographicallyVerifiedAgainstSuppliedKeys,
  type SuppliedPublicKeyVector,
} from "./aimock-authority-v3.js";

/**
 * Verify a delivery payload, including the decoded payload of a FreshnessLeaseAdmitted record.
 * The result describes the lease envelope, not the delivery wrapper; supplied-key verification
 * is offline evidence only and establishes neither live authority nor lease currency.
 */
export function verifyFreshnessLeaseDeliveryAgainstSuppliedKeys(
  bytes: Uint8Array,
  keys: SuppliedPublicKeyVector,
): CryptographicallyVerifiedAgainstSuppliedKeys {
  const delivery = parseChaosAimockV3ArtifactForParity(
    bytes,
    "chaos.aimock-freshness-lease-delivery/v1",
  );
  const envelope = Buffer.from(String(delivery.freshnessLeaseEnvelopeBytesBase64), "base64");
  return verifySignedControlEnvelopeV3AgainstSuppliedKeys(
    envelope,
    "chaos.aimock-freshness-lease/v3",
    keys,
  );
}
