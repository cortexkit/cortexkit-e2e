import { describe, expect, test } from "bun:test";
import { createHash, createPrivateKey, sign } from "node:crypto";
import { readFileSync } from "node:fs";

import { CANONICAL_RFC3339_GRAMMAR, type SignedControlEnvelope, type TrustedEd25519Keyring, signedEnvelopePreimage, validateSignedEnvelopeBytes, validateCredentialUnsealAuthorityShape, assertGrantRequestAuthorityShape } from "../../src/chaos/schema.js";
import { canonicalJson } from "../../src/chaos/durable.js";

type Mutation = { op: "set" | "remove"; path: string[]; value?: unknown; target?: "lease" | "response" };
type Vector = { name: string; accepted: boolean; mutations: Mutation[] };
type AuthorityParityCorpus = {
  rfc3339Policy: string;
  tokenReview: { requestEnvelope: string; base: Record<string, unknown>; vectors: Vector[] };
  credentialUnseal: { baseLease: Record<string, unknown>; baseResponse: Record<string, unknown>; vectors: Vector[] };
  spawnLease: { baseEnvelope: string; vectors: Vector[] };
};

const corpus = JSON.parse(readFileSync("fixtures/chaos-wire/authority-parity.v1.json", "utf8")) as AuthorityParityCorpus;
const keyring = JSON.parse(readFileSync("fixtures/chaos-wire/trusted-keyring.valid.json", "utf8")) as TrustedEd25519Keyring;

function clone<T>(value: T): T {
  return structuredClone(value);
}

function mutate(value: Record<string, unknown>, mutation: Mutation): void {
  let parent = value;
  for (const segment of mutation.path.slice(0, -1)) {
    const child = parent[segment];
    if (child === null || typeof child !== "object" || Array.isArray(child)) throw new Error(`mutation path is not an object: ${mutation.path.join(".")}`);
    parent = child as Record<string, unknown>;
  }
  const field = mutation.path.at(-1);
  if (field === undefined) throw new Error("mutation path must not be empty");
  if (mutation.op === "remove") delete parent[field];
  else parent[field] = clone(mutation.value);
}

function expectAdmission(vector: Vector, admission: () => void): void {
  if (vector.accepted) expect(admission, vector.name).not.toThrow();
  else expect(admission, vector.name).toThrow();
}

function signSpawnPayload(payload: Record<string, unknown>): Uint8Array {
  const source = JSON.parse(readFileSync(`fixtures/chaos-wire/${corpus.spawnLease.baseEnvelope}`, "utf8")) as SignedControlEnvelope;
  const payloadBytes = Buffer.from(canonicalJson(payload));
  const envelope: SignedControlEnvelope = {
    ...source,
    payloadBase64: payloadBytes.toString("base64"),
    payloadSha256: createHash("sha256").update(payloadBytes).digest("hex"),
    signatureBase64: "",
  };
  const seed = Buffer.from("c5aa8df43f9f837bedb7442f31dcb7b166d38535076f094b85ce3a2e0b4458f7", "hex");
  const privateKey = createPrivateKey({ key: Buffer.concat([Buffer.from("302e020100300506032b657004220420", "hex"), seed]), format: "der", type: "pkcs8" });
  envelope.signatureBase64 = sign(null, signedEnvelopePreimage(envelope, payloadBytes), privateKey).toString("base64");
  return Buffer.from(canonicalJson(envelope));
}

describe("shared TypeScript/Rust authority parity corpus", () => {
  test("applies exact RFC3339 instant ordering to real signed grant request authority", () => {
    expect(corpus.rfc3339Policy).toBe(CANONICAL_RFC3339_GRAMMAR);
    const request = validateSignedEnvelopeBytes(readFileSync(`fixtures/chaos-wire/${corpus.tokenReview.requestEnvelope}`), keyring);
    for (const vector of corpus.tokenReview.vectors) {
      const review = clone(corpus.tokenReview.base);
      for (const mutation of vector.mutations) mutate(review, mutation);
      expectAdmission(vector, () => assertGrantRequestAuthorityShape(request, review));
    }
  });

  test("enforces exact credential response and lease joins", () => {
    for (const vector of corpus.credentialUnseal.vectors) {
      const lease = clone(corpus.credentialUnseal.baseLease);
      const response = clone(corpus.credentialUnseal.baseResponse);
      for (const mutation of vector.mutations) mutate(mutation.target === "response" ? response : lease, mutation);
      expectAdmission(vector, () => { validateCredentialUnsealAuthorityShape(lease, response); });
    }
  });

  test("parses typed SpawnLease fields and rejects schema or semantic mutations", () => {
    const source = JSON.parse(readFileSync(`fixtures/chaos-wire/${corpus.spawnLease.baseEnvelope}`, "utf8")) as SignedControlEnvelope;
    const basePayload = JSON.parse(Buffer.from(source.payloadBase64, "base64").toString("utf8")) as Record<string, unknown>;
    for (const vector of corpus.spawnLease.vectors) {
      const payload = clone(basePayload);
      for (const mutation of vector.mutations) mutate(payload, mutation);
      expectAdmission(vector, () => { validateSignedEnvelopeBytes(signSpawnPayload(payload), keyring); });
    }
  });
});
