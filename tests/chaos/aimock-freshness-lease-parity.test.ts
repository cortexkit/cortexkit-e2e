import { createHash, createPrivateKey, sign } from "node:crypto";
import { readFileSync } from "node:fs";
import { describe, expect, test } from "bun:test";
import {
  canonicalAimockV3Json,
  inspectCryptographicallyVerifiedAgainstSuppliedKeys,
  signedControlPreimageV3ForParity,
  type CryptographicallyVerifiedAgainstSuppliedKeys,
  type SuppliedPublicKeyVector,
} from "../../src/chaos/aimock-authority-v3.js";
import { verifyFreshnessLeaseDeliveryAgainstSuppliedKeys } from "../../src/chaos/aimock-freshness-lease-parity.js";

type JsonObject = Record<string, unknown>;
type OfflineTokenHasAuthority = CryptographicallyVerifiedAgainstSuppliedKeys extends { authority: unknown } ? true : false;
const corpus = JSON.parse(readFileSync(new URL("../../fixtures/chaos-wire/aimock-authority.v3.normalized.json", import.meta.url), "utf8")) as {
  fixedNonKernelInputs: Array<{ inputName: string; exactBytes: { bytesBase64: string } }>;
};
const sha = (bytes: Uint8Array) => createHash("sha256").update(bytes).digest("hex");
const canonicalBytes = (value: unknown): Buffer => Buffer.from(canonicalAimockV3Json(value));
const json = (bytes: Uint8Array) => JSON.parse(Buffer.from(bytes).toString("utf8")) as JsonObject;
function corpusInput(name: string): Buffer {
  const input = corpus.fixedNonKernelInputs.find((input) => input.inputName === name);
  if (!input) throw new Error(`missing corpus input ${name}`);
  return Buffer.from(input.exactBytes.bytesBase64, "base64");
}
const keys = json(corpusInput("real-signature-supplied-public-keys")) as unknown as SuppliedPublicKeyVector;
function deliveryFrom(name: string): Buffer {
  const outer = json(corpusInput(name));
  if (name === "real-signature-freshness-lease-delivery") expect(outer.eventKind).toBe("FreshnessLeaseDelivery");
  else expect(outer.recordKind).toBe("FreshnessLeaseAdmitted");
  expect(outer.payloadEncoding).toBe("CanonicalPayload");
  return Buffer.from(String(outer.payloadBytesBase64), "base64");
}
function deliveries(): Buffer[] {
  return [deliveryFrom("real-signature-freshness-lease-delivery"), deliveryFrom("real-signature-freshness-lease-admitted")];
}
function envelopeBytes(delivery: JsonObject): Buffer {
  return Buffer.from(String(delivery.freshnessLeaseEnvelopeBytesBase64), "base64");
}
function assertToken(bytes: Buffer): void {
  const envelope = envelopeBytes(json(bytes));
  const token = verifyFreshnessLeaseDeliveryAgainstSuppliedKeys(bytes, keys);
  const inspected = inspectCryptographicallyVerifiedAgainstSuppliedKeys(token);
  expect(inspected).toEqual(json(envelope));
  expect(canonicalBytes(inspected)).toEqual(envelope);
  expect(inspected.payloadType).toBe("aimock-freshness-lease");
  expect(json(Buffer.from(String(inspected.payloadBase64), "base64")).schemaVersion).toBe("chaos.aimock-freshness-lease/v3");
  const hasAuthority: OfflineTokenHasAuthority = false;
  expect(hasAuthority).toBeFalse();
  expect(Object.keys(token)).toEqual([]);
}
function assertEnvelopeRefused(mutate: (envelope: JsonObject) => void, expectedError: RegExp, resign = false): void {
  for (const bytes of deliveries()) {
    const delivery = json(bytes);
    const envelope = json(envelopeBytes(delivery));
    mutate(envelope);
    if (resign) {
      // The corpus admission signer uses seed 4. A valid signature isolates header
      // refusals from the independent altered-signature refusal below.
      const privateKey = createPrivateKey({
        key: Buffer.concat([Buffer.from("302e020100300506032b657004220420", "hex"), Buffer.alloc(32, 4)]),
        format: "der",
        type: "pkcs8",
      });
      const payload = Buffer.from(String(envelope.payloadBase64), "base64");
      envelope.signatureBase64 = sign(null, signedControlPreimageV3ForParity(envelope, payload), privateKey).toString("base64");
    }
    const changed = canonicalBytes(envelope);
    // Keep the wrapper digest valid so rejection observes the changed envelope itself.
    delivery.freshnessLeaseEnvelopeBytesBase64 = changed.toString("base64");
    delivery.freshnessLeaseEnvelopeSha256 = sha(changed);
    expect(() => verifyFreshnessLeaseDeliveryAgainstSuppliedKeys(canonicalBytes(delivery), keys)).toThrow(expectedError);
  }
}

describe("freshness lease supplied-key parity", () => {
  test("corpus delivery returns exact freshness lease token", () => {
    assertToken(deliveryFrom("real-signature-freshness-lease-delivery"));
  });
  test("corpus admitted payload returns exact freshness lease token", () => {
    const [delivery, admitted] = deliveries();
    expect(admitted).toEqual(delivery);
    assertToken(admitted!);
  });
  test("freshness lease delivery refuses digest mismatch", () => {
    for (const bytes of deliveries()) {
      const delivery = json(bytes);
      delivery.freshnessLeaseEnvelopeSha256 = "0".repeat(64);
      expect(() => verifyFreshnessLeaseDeliveryAgainstSuppliedKeys(canonicalBytes(delivery), keys)).toThrow(/^payload\.freshnessLeaseEnvelopeSha256 does not hash exact decoded bytes$/);
    }
  });
  test("freshness lease delivery refuses wrong payloadType", () => {
    assertEnvelopeRefused((envelope) => {
      // Use a valid alternative envelope so its nested schema and role checks
      // do not shadow the delivery wrapper's payload-type restriction.
      Object.assign(envelope, json(corpusInput("real-signature-action-envelope")));
    }, /^payload\.freshnessLeaseEnvelopeBytesBase64 signed-control payload type drift$/);
  });
  test("freshness lease delivery refuses wrong signerRole", () => {
    assertEnvelopeRefused((envelope) => { envelope.signerRole = "controller"; }, /^signed-control payload\/signer drift$/, true);
  });
  test("freshness lease delivery refuses unknown key id", () => {
    assertEnvelopeRefused((envelope) => { envelope.signerKeyId = "unknown-admission-signer"; }, /^supplied key role\/SPKI mismatch$/, true);
  });
  test("freshness lease delivery refuses altered signature bytes", () => {
    assertEnvelopeRefused((envelope) => {
      const signature = Buffer.from(String(envelope.signatureBase64), "base64");
      // Preserve the encoded R point and canonical scalar range so rejection
      // reaches signature verification rather than signature shape validation.
      signature[32]! ^= 1;
      envelope.signatureBase64 = signature.toString("base64");
    }, /^signature mismatch$/);
  });
});
