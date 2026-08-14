/**
 * Canonicalization parity tests for `canonicalizeBootstrapV2ForParity` and the
 * deterministic error framework. Expectations are the F0 language-neutral
 * canonicalization corpus (an independent deliverable derived from the normative
 * appendices), not values produced by the implementation under test. The
 * multi-candidate selection cases state the expected winning code from the
 * appendix ordinals directly.
 */

import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { afterAll, describe, expect, test } from "bun:test";
import { serializeMaterializedBoundaryFrame } from "../../scripts/materialize-chaos-aimock-bootstrap-v2-frames";
import { CHAOS_AIMOCK_BOOTSTRAP_V2_EXISTING_V1_BINDINGS } from "../../src/chaos/aimock-bootstrap-v2-schema-registry.generated";
import {
  canonicalizeBootstrapV2ForParity,
  enforceBootstrapV2CapForParity,
  parseBootstrapV2ArtifactForParity,
  type BootstrapV2CanonicalizationResultForParity,
  type BootstrapV2ParityError,
  type BootstrapV2ParityErrorCode,
  type BootstrapV2SourceFormatForParity,
} from "../../src/chaos/aimock-bootstrap-v2-schema";

let registeredTestCount = 0;
function countedTest(name: string, callback: () => void): void {
  registeredTestCount += 1;
  test(name, callback);
}

function countedTestEach<T extends readonly [unknown, ...unknown[]]>(rows: readonly T[]) {
  registeredTestCount += rows.length;
  return test.each(rows);
}

interface CorpusBlob {
  readonly blobId: string;
  readonly bytesBase64: string;
  readonly byteLength: number;
  readonly sha256: string;
}

interface CorpusExpected {
  readonly tag: "JsonData" | "OpaqueBinary" | "Rejected";
  readonly canonicalBlobId?: string;
  readonly canonicalSha256?: string;
  readonly semanticAuthority?: boolean;
  readonly error?: { readonly code: string; readonly path: string; readonly observed?: number; readonly limit?: number };
}

interface CorpusRow {
  readonly caseId: string;
  readonly sourceFormat: BootstrapV2SourceFormatForParity;
  readonly sourceBlobId: string;
  readonly expected: CorpusExpected;
}

interface Corpus {
  readonly rows: readonly CorpusRow[];
  readonly blobs: readonly CorpusBlob[];
}

const corpusPath = resolve(import.meta.dir, "../../fixtures/chaos-wire/bootstrap-v2-canonicalization/corpus.v1.json");
const corpus = JSON.parse(readFileSync(corpusPath, "utf8")) as Corpus;
const blobs = new Map(corpus.blobs.map((blob) => [blob.blobId, blob]));

function blobBytes(blobId: string): Uint8Array {
  const blob = blobs.get(blobId);
  if (blob === undefined) throw new Error(`missing corpus blob ${blobId}`);
  return new Uint8Array(Buffer.from(blob.bytesBase64, "base64"));
}

function bytesToHex(bytes: Uint8Array): string {
  return Buffer.from(bytes).toString("hex");
}

const jsonAndOpaqueRows = corpus.rows.filter(
  (row) => row.sourceFormat === "CanonicalJson" || row.sourceFormat === "ExactSourceJson" || row.sourceFormat === "OpaqueBinary",
);
const yamlRows = corpus.rows.filter((row) => row.sourceFormat === "CanonicalYaml" || row.sourceFormat === "ExactSourceYaml");

describe("canonicalizeBootstrapV2ForParity — F0 corpus parity", () => {
  countedTest("covers every JSON and OpaqueBinary corpus row", () => {
    expect(jsonAndOpaqueRows.length).toBeGreaterThanOrEqual(13);
  });

  for (const row of jsonAndOpaqueRows) {
    countedTest(`corpus row ${row.caseId} [${row.sourceFormat}]`, () => {
      const source = blobBytes(row.sourceBlobId);
      const result = canonicalizeBootstrapV2ForParity(source, row.sourceFormat);

      if (row.expected.tag === "Rejected") {
        expect(result.tag).toBe("Rejected");
        if (result.tag !== "Rejected") return;
        expect(result.semanticAuthority).toBe(false);
        // Exact error tuple from the F0 corpus (independent of this implementation).
        const expectedError = row.expected.error;
        if (expectedError === undefined) throw new Error(`corpus row ${row.caseId} missing expected error`);
        expect(result.error).toEqual(expectedError as BootstrapV2ParityError);
        return;
      }

      // Success arm: JsonData and OpaqueBinary both map to the parity Canonicalized arm.
      expect(result.tag).toBe("Canonicalized");
      if (result.tag !== "Canonicalized") return;
      expect(result.semanticAuthority).toBe(false);
      const expectedSha = row.expected.canonicalSha256;
      const expectedBlobId = row.expected.canonicalBlobId;
      if (expectedSha === undefined || expectedBlobId === undefined) {
        throw new Error(`corpus row ${row.caseId} missing canonical expectation`);
      }
      const expectedBytes = blobBytes(expectedBlobId);
      expect(result.canonicalSha256).toBe(expectedSha);
      expect(bytesToHex(result.canonicalBytes)).toBe(bytesToHex(expectedBytes));
      // The emitted bytes must be an owned copy with byteOffset 0 (ABI byte container).
      expect(result.canonicalBytes.byteOffset).toBe(0);
    });
  }

  countedTest("OpaqueBinary retains exact bytes even for invalid UTF-8", () => {
    const row = corpus.rows.find((candidate) => candidate.caseId === "opaque-invalid-utf8");
    expect(row).toBeDefined();
    const source = blobBytes(row!.sourceBlobId);
    const result = canonicalizeBootstrapV2ForParity(source, "OpaqueBinary");
    expect(result.tag).toBe("Canonicalized");
    if (result.tag !== "Canonicalized") return;
    expect(bytesToHex(result.canonicalBytes)).toBe(bytesToHex(source));
    expect(result.semanticAuthority).toBe(false);
  });

  countedTest("canonical output is an owned copy, not a view into the input", () => {
    const source = new TextEncoder().encode('{"b":2,"a":1}');
    const result = canonicalizeBootstrapV2ForParity(source, "CanonicalJson");
    expect(result.tag).toBe("Canonicalized");
    if (result.tag !== "Canonicalized") return;
    expect(result.canonicalBytes.buffer.byteLength).toBe(result.canonicalBytes.byteLength);
  });
});

describe("YAML formats fail closed (unreachable-by-catalog)", () => {
  countedTest("every YAML corpus input is rejected with SourceFormatNotImplemented, never a success arm or throw", () => {
    expect(yamlRows.length).toBeGreaterThanOrEqual(2);
    for (const row of yamlRows) {
      const source = blobBytes(row.sourceBlobId);
      const result = canonicalizeBootstrapV2ForParity(source, row.sourceFormat);
      expect(result.tag).toBe("Rejected");
      if (result.tag !== "Rejected") return;
      expect(result.semanticAuthority).toBe(false);
      // The deferred-format rejection vector: a closed ABI arm naming an absence
      // in the implementation, not an input-defect code, and never a throw.
      expect(result.error.code).toBe("SourceFormatNotImplemented");
      expect(result.error.path).toBe("/sourceFormat");
      expect(result.error.observed).toBeUndefined();
      expect(result.error.limit).toBeUndefined();
    }
  });

  countedTest("a well-formed YAML input still fails closed (no silent success, no throw)", () => {
    const yaml = new TextEncoder().encode("a: 1\nb: 2\n");
    for (const sourceFormat of ["CanonicalYaml", "ExactSourceYaml"] as const) {
      const result = canonicalizeBootstrapV2ForParity(yaml, sourceFormat);
      expect(result.tag).toBe("Rejected");
      if (result.tag !== "Rejected") return;
      expect(result.error.code).toBe("SourceFormatNotImplemented");
      expect(result.error.path).toBe("/sourceFormat");
    }
  });

  // JSON is a subset of YAML, so this input is valid under both grammars. If a YAML
  // format ever reached the JSON path instead of the deferred-format rejection, it
  // would canonicalize SUCCESSFULLY and return plausible bytes produced by the wrong
  // grammar. That failure emits no error code at all, so neither a rejection-code
  // assertion nor a does-not-throw assertion can observe it; only requiring the
  // deferred-format rejection for an input JSON would accept catches it.
  countedTest("a JSON-compatible YAML input is rejected rather than canonicalized by the JSON path", () => {
    const jsonCompatibleYaml = new TextEncoder().encode('{"a": 1}');
    for (const sourceFormat of ["CanonicalYaml", "ExactSourceYaml"] as const) {
      const result = canonicalizeBootstrapV2ForParity(jsonCompatibleYaml, sourceFormat);
      expect(result.tag, `${sourceFormat} canonicalized an input through the JSON grammar`).toBe("Rejected");
      if (result.tag !== "Rejected") return;
      expect(result.error.code).toBe("SourceFormatNotImplemented");
      expect(result.error.path).toBe("/sourceFormat");
    }

    // Control: the same bytes under a JSON format DO canonicalize, proving the input
    // is genuinely acceptable to the JSON path and the rejection above comes from the
    // format arm rather than from the bytes being malformed.
    const control = canonicalizeBootstrapV2ForParity(jsonCompatibleYaml, "CanonicalJson");
    expect(control.tag).toBe("Canonicalized");
  });

  // OpaqueBinary retains input bytes exactly; CanonicalJson re-emits them under RFC 8785.
  // Those two paths produce IDENTICAL output for input that is already canonical JSON, so
  // no assertion over such an input can tell which one ran. This vector therefore uses
  // JSON whose canonical form differs from its source bytes — the only shape where exact
  // retention and canonical emission disagree. The one OpaqueBinary corpus row is invalid
  // UTF-8, so a mistaken fall-through to JSON currently fails on decoding instead, which
  // catches the defect for a reason unrelated to what is being asserted.
  countedTest("OpaqueBinary retains decodable JSON exactly rather than canonicalizing it", () => {
    const noncanonicalJson = new TextEncoder().encode('{ "a" : 1 }');
    const retained = canonicalizeBootstrapV2ForParity(noncanonicalJson, "OpaqueBinary");
    expect(retained.tag).toBe("Canonicalized");
    if (retained.tag !== "Canonicalized") return;
    expect(new TextDecoder().decode(retained.canonicalBytes)).toBe('{ "a" : 1 }');

    // Control: the same bytes under CanonicalJson are re-emitted canonically. Without
    // this the assertion above would also pass if OpaqueBinary had silently routed
    // through JSON and the input had happened to be canonical already.
    const canonicalized = canonicalizeBootstrapV2ForParity(noncanonicalJson, "CanonicalJson");
    expect(canonicalized.tag).toBe("Canonicalized");
    if (canonicalized.tag !== "Canonicalized") return;
    expect(new TextDecoder().decode(canonicalized.canonicalBytes)).toBe('{"a":1}');
  });
});

describe("canonicalize is total over the closed source-format enum", () => {
  const ALL_FORMATS: readonly BootstrapV2SourceFormatForParity[] = [
    "CanonicalJson",
    "CanonicalYaml",
    "ExactSourceJson",
    "ExactSourceYaml",
    "OpaqueBinary",
  ];

  // Totality: every declared member of the closed five-member source-format enum
  // returns a Canonicalized or Rejected arm rather than throwing. This is the test
  // that catches a restored throwing deferred-format guard: reverting the YAML arms
  // to a throw makes the CanonicalYaml and ExactSourceYaml iterations fail.
  countedTest("no declared source format causes a throw", () => {
    const source = new TextEncoder().encode('{"a":1}');
    for (const sourceFormat of ALL_FORMATS) {
      let result: BootstrapV2CanonicalizationResultForParity | undefined;
      expect(() => {
        result = canonicalizeBootstrapV2ForParity(source, sourceFormat);
      }).not.toThrow();
      expect(result, `${sourceFormat} returned no result`).toBeDefined();
      expect(result!.semanticAuthority).toBe(false);
      expect(
        result!.tag === "Canonicalized" || result!.tag === "Rejected",
        `${sourceFormat} produced a non-closed arm`,
      ).toBe(true);
    }
  });
});

describe("standalone raw-source bound (inclusive 2,097,152)", () => {
  const LIMIT = 2_097_152;

  countedTest("limit-1 and limit are accepted; limit+1 is rejected", () => {
    const within = new Uint8Array(LIMIT - 1);
    const atLimit = new Uint8Array(LIMIT);
    const over = new Uint8Array(LIMIT + 1);

    expect(canonicalizeBootstrapV2ForParity(within, "OpaqueBinary").tag).toBe("Canonicalized");
    expect(canonicalizeBootstrapV2ForParity(atLimit, "OpaqueBinary").tag).toBe("Canonicalized");

    const rejected = canonicalizeBootstrapV2ForParity(over, "OpaqueBinary");
    expect(rejected.tag).toBe("Rejected");
    if (rejected.tag !== "Rejected") return;
    // The canonicalize raw-bound vector: the standalone bound emits the raw-frame
    // safety code (ArtifactRawFrameLimitExceeded) at the catalog path /frameBytes.
    expect(rejected.error.code).toBe("ArtifactRawFrameLimitExceeded");
    expect(rejected.error.path).toBe("/frameBytes");
    expect(rejected.error.observed).toBe(LIMIT + 1);
    expect(rejected.error.limit).toBe(LIMIT);
    expect(rejected.semanticAuthority).toBe(false);
  });

  countedTest("raw bound is enforced before text decoding for JSON formats too", () => {
    const over = new Uint8Array(LIMIT + 1);
    const rejected = canonicalizeBootstrapV2ForParity(over, "CanonicalJson");
    expect(rejected.tag).toBe("Rejected");
    if (rejected.tag !== "Rejected") return;
    expect(rejected.error.code).toBe("ArtifactRawFrameLimitExceeded");
    expect(rejected.error.path).toBe("/frameBytes");
    expect(rejected.error.observed).toBe(LIMIT + 1);
    expect(rejected.error.limit).toBe(LIMIT);
  });
});

describe("deterministic minimum-selection (appendix-derived expectations)", () => {
  // Ordinals below are read from validation-errors.v1.json, not from the
  // implementation. All four EnvelopeLexical JSON codes share stageOrdinal 3,
  // propertyOrdinal 0, logicalPathOrdinal 0, encodedInnerOrdinal 0 and differ only
  // by validationOrdinal: JsonSyntaxInvalid=2, DuplicateJsonKey=3,
  // JsonForbiddenLoneSurrogate=4, IntegerNotSafe=7. The minimum validationOrdinal
  // must win regardless of source position.

  countedTest("duplicate key + unsafe integer -> DuplicateJsonKey (3 < 7)", () => {
    const source = new TextEncoder().encode('{"a":1,"a":9007199254740992}');
    const result = canonicalizeBootstrapV2ForParity(source, "CanonicalJson");
    expect(result.tag).toBe("Rejected");
    if (result.tag !== "Rejected") return;
    expect(result.error.code).toBe("DuplicateJsonKey");
    expect(result.error.path).toBe("");
  });

  countedTest("selection is independent of source order (unsafe integer first)", () => {
    const source = new TextEncoder().encode('{"a":9007199254740992,"a":1}');
    const result = canonicalizeBootstrapV2ForParity(source, "CanonicalJson");
    expect(result.tag).toBe("Rejected");
    if (result.tag !== "Rejected") return;
    expect(result.error.code).toBe("DuplicateJsonKey");
  });

  countedTest("lone surrogate + unsafe integer -> JsonForbiddenLoneSurrogate (4 < 7)", () => {
    const source = new TextEncoder().encode('{"a":"\\ud800","b":9007199254740992}');
    const result = canonicalizeBootstrapV2ForParity(source, "CanonicalJson");
    expect(result.tag).toBe("Rejected");
    if (result.tag !== "Rejected") return;
    expect(result.error.code).toBe("JsonForbiddenLoneSurrogate");
  });

  countedTest("syntax + duplicate -> JsonSyntaxInvalid (2 < 3)", () => {
    const source = new TextEncoder().encode('{"a":1,"a":}');
    const result = canonicalizeBootstrapV2ForParity(source, "CanonicalJson");
    expect(result.tag).toBe("Rejected");
    if (result.tag !== "Rejected") return;
    expect(result.error.code).toBe("JsonSyntaxInvalid");
  });
});


describe("deferred YAML dispatch routes", () => {
  const deferredRoutes = [
    ["SelectedValuesExactYaml/v2", "ExactSourceYaml"],
    ["chaos.capability-manifest/v1", "ExactSourceYaml"],
    ["chaos.reviewed-dependency-provenance/v1", "CanonicalYaml"],
  ] as const;

  countedTestEach(deferredRoutes)("%s / %s resolves then rejects as unavailable", (schemaId, encoding) => {
    const payload = new TextEncoder().encode("{}");
    const frame = new TextEncoder().encode(JSON.stringify({
      schemaVersion: "chaos.bootstrap-frame/v2",
      tag: "BootstrapFrame",
      frameKind: "CampaignManifestMember",
      schemaId,
      encoding,
      payloadBase64: Buffer.from(payload).toString("base64"),
      decodedLength: payload.length,
      payloadSha256: "44136fa355b3678a1146ad16f7e8649e94fb4fc21fe77e8310c060f61caaff8a",
    }));
    const result = parseBootstrapV2ArtifactForParity(frame);
    expect(result.tag).toBe("Rejected");
    if (result.tag !== "Rejected") return;
    expect(result.error).toEqual({ code: "SourceFormatNotImplemented", path: "/sourceFormat" });
    expect(result.semanticAuthority).toBe(false);
  });
});


interface ParserCatalogRoute {
  readonly frameKind: string;
  readonly schemaId: string;
  readonly encoding: string;
}

interface ParserCatalog {
  readonly catalogRegistrations: { readonly dispatchRoutes: readonly ParserCatalogRoute[] };
}

const parserCatalogPath = resolve(import.meta.dir, "../../native/chaos-wire/aimock-bootstrap-v2-schema-catalog.json");
const parserCatalog = JSON.parse(readFileSync(parserCatalogPath, "utf8")) as ParserCatalog;
const jsonDispatchRoutes = parserCatalog.catalogRegistrations.dispatchRoutes.filter(
  (route) => route.encoding === "CanonicalJson" || route.encoding === "ExactSourceJson",
);

function frameForRoute(route: ParserCatalogRoute, payload: Uint8Array): Uint8Array {
  return new TextEncoder().encode(JSON.stringify({
    schemaVersion: "chaos.bootstrap-frame/v2",
    tag: "BootstrapFrame",
    frameKind: route.frameKind,
    schemaId: route.schemaId,
    encoding: route.encoding,
    payloadBase64: Buffer.from(payload).toString("base64"),
    decodedLength: payload.length,
    payloadSha256: Bun.CryptoHasher.hash("sha256", payload, "hex"),
  }));
}

function expectArtifactError(frame: Uint8Array, code: BootstrapV2ParityErrorCode, path: string): void {
  const result = parseBootstrapV2ArtifactForParity(frame);
  expect(result.tag).toBe("Rejected");
  if (result.tag !== "Rejected") return;
  expect(result.semanticAuthority).toBe(false);
  expect(result.error.code).toBe(code);
  expect(result.error.path).toBe(path);
}

describe("resolved JSON routes reject structurally invalid payloads", () => {
  countedTest("the catalog exposes every reachable JSON dispatch route", () => {
    expect(jsonDispatchRoutes).toHaveLength(40);
  });

  for (const route of jsonDispatchRoutes) {
    countedTest(`${route.frameKind} / ${route.schemaId} reaches its resolved schema`, () => {
      // `{}` is valid JSON and has a valid digest/base64 envelope. Rejection must
      // therefore come from the selected route schema rather than an earlier frame
      // or source-grammar guard.
      expectArtifactError(
        frameForRoute(route, new TextEncoder().encode("{}")),
        "SchemaClosedShapeViolation",
        "/payload",
      );
    });
  }

  countedTest("a valid envelope with invalid base64 wins over the route schema failure", () => {
    const route = jsonDispatchRoutes.find((candidate) => candidate.encoding === "ExactSourceJson");
    expect(route).toBeDefined();
    const frame = new TextEncoder().encode(JSON.stringify({
      schemaVersion: "chaos.bootstrap-frame/v2",
      tag: "BootstrapFrame",
      frameKind: route!.frameKind,
      schemaId: route!.schemaId,
      encoding: route!.encoding,
      payloadBase64: "e30",
      decodedLength: 2,
      payloadSha256: "44136fa355b3678a1146ad16f7e8649e94fb4fc21fe77e8310c060f61caaff8a",
    }));
    expectArtifactError(frame, "Base64SyntaxInvalid", "/payloadBase64");
  });

  countedTest("a valid envelope with a bad digest wins over malformed payload syntax", () => {
    const route = jsonDispatchRoutes[0]!;
    const payload = new TextEncoder().encode("{");
    const frame = new TextEncoder().encode(JSON.stringify({
      schemaVersion: "chaos.bootstrap-frame/v2",
      tag: "BootstrapFrame",
      frameKind: route.frameKind,
      schemaId: route.schemaId,
      encoding: route.encoding,
      payloadBase64: Buffer.from(payload).toString("base64"),
      decodedLength: payload.length,
      payloadSha256: "0000000000000000000000000000000000000000000000000000000000000000",
    }));
    expectArtifactError(frame, "DigestMismatch", "/payloadSha256");
  });
});


function campaignProvenancePayload(): Record<string, string> {
  const hash = "0".repeat(64);
  return {
    schemaVersion: "chaos.campaign-provenance-payload/v1",
    campaignId: "campaign",
    githubReleaseEvidenceSha256: hash,
    archiveSha256: hash,
    extractionIndexSha256: hash,
    releaseManifestSha256: hash,
    runtimeImagePolicySha256: hash,
    sourceLockSha256: hash,
    checkoutRecordSha256: hash,
    brocaProvenanceSha256: hash,
    artifactManifestSha256: hash,
    runtimeImageManifestDigest: `sha256:${hash}`,
    pauseImageManifestDigest: `sha256:${hash}`,
    chartSha256: hash,
    valuesSha256: hash,
    capabilitySha256: hash,
    scenarioSha256: hash,
    workloadSha256: hash,
    hostWitnessBundleSha256: hash,
    networkCompilerInputSha256: hash,
    networkAllowlistSha256: hash,
    networkForbiddenSha256: hash,
    campaignCaSpkiSha256: hash,
    admissionSignerSpkiSha256: hash,
  };
}

function campaignProvenanceAdmissionPayload(innerSource: string): Uint8Array {
  const hash = "0".repeat(64);
  return new TextEncoder().encode(JSON.stringify({
    schemaVersion: "chaos.campaign-provenance-admission/v1",
    payloadBase64: Buffer.from(innerSource).toString("base64"),
    payloadSha256: hash,
    admissionSignerKeyId: "admission-key",
    admissionSignerSpkiSha256: hash,
    signatureBase64: Buffer.alloc(64).toString("base64"),
  }));
}

describe("encoded-inner Base64DecodedJson", () => {
  const route = jsonDispatchRoutes.find((candidate) => candidate.schemaId === "chaos.campaign-provenance-admission/v1")!;

  countedTest("a valid existing-v1 payload reaches and validates its encoded child", () => {
    const outerPayload = campaignProvenanceAdmissionPayload(JSON.stringify(campaignProvenancePayload()));
    const result = parseBootstrapV2ArtifactForParity(frameForRoute(route, outerPayload));
    expect(result.tag).toBe("Parsed");
    if (result.tag !== "Parsed") return;
    expect(result.semanticAuthority).toBe(false);
    expect(result.artifact.resolvedRegistrationId).toBe("manifest-member.campaign-provenance-admission");
  });

  countedTest("a schema-valid parent with malformed decoded child returns the encoded-inner arm", () => {
    const outerPayload = campaignProvenanceAdmissionPayload("{");
    expectArtifactError(frameForRoute(route, outerPayload), "EncodedInnerParseRejected", "/payload");
  });
});


interface MaterializedFrame {
  readonly registrationId: string;
  readonly framePath: string;
}

interface MaterializedFrameManifest {
  readonly reachableJsonRouteCount: number;
  readonly frames: readonly MaterializedFrame[];
}

const materializedFrameManifestPath = resolve(import.meta.dir, "../../fixtures/chaos-wire/bootstrap-v2-frames/manifest.v1.json");
const materializedFrameManifest = JSON.parse(readFileSync(materializedFrameManifestPath, "utf8")) as MaterializedFrameManifest;
const capCoveragePath = resolve(import.meta.dir, "../../fixtures/chaos-wire/bootstrap-v2-cap-boundary-coverage.v1.json");
const capCoverage = JSON.parse(readFileSync(capCoveragePath, "utf8")) as {
  readonly rowCount: number;
  readonly provenCount: number;
  readonly deferredCount: number;
    readonly blockingSurfaceVocabulary: readonly string[];
  readonly rows: readonly {
    readonly capId: string;
    readonly boundaryKind: "bytes" | "count";
    readonly accountingDomain: string;
    readonly proofMode: string;
    readonly vectorStatus: "proven" | "deferred";
    readonly boundaryValues: readonly number[];
    readonly vectors: readonly { readonly observed: number; readonly expectedDisposition: string; readonly expectedErrorCode: string | null }[];
    readonly blockingSurface?: string;
    readonly enclosingRoutes?: readonly string[];
    readonly dominatingRoutes?: readonly { readonly enclosingCapId: string; readonly enclosingLimit: number }[];
    readonly dominanceEvidence?: { readonly accountingDomain: string; readonly proofMode: string };
  }[];
};
const normativeCaps = JSON.parse(readFileSync(resolve(import.meta.dir, "../../docs/chaos-aimock-bootstrap-v2-normative/caps-counts.v1.json"), "utf8")) as {
  readonly rows: readonly {
    readonly capId: string;
    readonly boundaryKind: "bytes" | "count";
    readonly accountingDomain: string;
    readonly inclusiveLimitBytes: number | null;
    readonly inclusiveCountRange: { readonly minimum: number; readonly maximum: number } | null;
    readonly proofMode: string;
  }[];
};

function assertCoverageManifestBlockingSurfaces(manifest: typeof capCoverage): void {
  const vocabulary = new Set(manifest.blockingSurfaceVocabulary);
  for (const row of manifest.rows) {
    if (row.vectorStatus !== "deferred") continue;
    if (row.blockingSurface === undefined) throw new Error(`${row.capId} is missing blockingSurface`);
    if (!vocabulary.has(row.blockingSurface)) throw new Error(`${row.capId} has an unknown blockingSurface ${row.blockingSurface}`);
  }
}

const materializedFrameRoot = resolve(import.meta.dir, "../..");
const parserDefectRegistrations = [
  "schema.bootstrap-trust-roster-rotation-recipe",
  "schema.bootstrap-host-witness-enrollment-recipe",
  "schema.bootstrap-executor-admission-verifier-enrollment-recipe",
  "schema.bootstrap-challenge-acceptance-recipe",
  "schema.bootstrap-runner-enrollment-recipe",
  "schema.ead-durable-decision-recipe",
  "schema.bootstrap-trust-status-recipe",
  "schema.bootstrap-trust-roster-genesis-recipe",
  "schema.bootstrap-challenge-refusal-recipe",
  "schema.campaign-admitted-recipe",
  "schema.executor-epoch-admission-recipe",
  "schema.pre-marker-authority-bundle",
  "schema.credential-receive-released",
  "schema.credential-unseal-lease-issued",
  "schema.credential-unseal-lease-consumed",
  "schema.credentialless-executor-attestation",
] as const;

function materializedFrame(registrationId: string): Uint8Array {
  const frame = materializedFrameManifest.frames.find((candidate) => candidate.registrationId === registrationId);
  if (frame === undefined) throw new Error(`missing materialized frame ${registrationId}`);
  return new Uint8Array(readFileSync(resolve(materializedFrameRoot, frame.framePath)));
}

function paddedMaterializedPayloadFrame(registrationId: string, limit: number): Uint8Array {
  const base = materializedFrame(registrationId);
  const envelope = JSON.parse(new TextDecoder().decode(base)) as { payloadBase64: string };
  const original = new Uint8Array(Buffer.from(envelope.payloadBase64, "base64"));
  if (original.length >= limit + 1) throw new Error(`${registrationId} baseline already exceeds requested boundary`);
  const payload = new Uint8Array(limit + 1);
  payload.set(original);
  payload.fill(0x20, original.length);
  return serializeMaterializedBoundaryFrame(base, payload);
}

function paddedNestedMaterializedFrame(registrationId: string, logicalPath: string, limit: number): Uint8Array {
  const base = materializedFrame(registrationId);
  const envelope = JSON.parse(new TextDecoder().decode(base)) as { payloadBase64: string };
  const payload = JSON.parse(Buffer.from(envelope.payloadBase64, "base64").toString("utf8")) as Record<string, unknown>;
  const segments = logicalPath.split("/").filter(Boolean);
  let current: Record<string, unknown> = payload;
  for (const segment of segments.slice(0, -1)) current = current[segment] as Record<string, unknown>;
  const wrapper = current[segments.at(-1)!] as Record<string, unknown>;
  const original = new Uint8Array(Buffer.from(wrapper.bytesBase64 as string, "base64"));
  if (original.length >= limit + 1) throw new Error(`${registrationId} nested baseline already exceeds requested boundary`);
  const child = new Uint8Array(limit + 1);
  child.set(original);
  child.fill(0x20, original.length);
  wrapper.bytesBase64 = Buffer.from(child).toString("base64");
  wrapper.byteLength = child.length;
  wrapper.sha256 = Bun.CryptoHasher.hash("sha256", child, "hex");
  return serializeMaterializedBoundaryFrame(base, new TextEncoder().encode(canonicalJsonForTest(payload)));
}

function paddedBase64NestedMaterializedFrame(registrationId: string, logicalPath: string, limit: number): Uint8Array {
  const base = materializedFrame(registrationId);
  const envelope = JSON.parse(new TextDecoder().decode(base)) as { payloadBase64: string };
  const payload = JSON.parse(Buffer.from(envelope.payloadBase64, "base64").toString("utf8")) as Record<string, unknown>;
  const segments = logicalPath.split("/").filter(Boolean);
  let current: Record<string, unknown> = payload;
  for (const segment of segments.slice(0, -1)) current = current[segment] as Record<string, unknown>;
  const original = new Uint8Array(Buffer.from(current[segments.at(-1)!] as string, "base64"));
  if (original.length >= limit + 1) throw new Error(`${registrationId} nested baseline already exceeds requested boundary`);
  const child = new Uint8Array(limit + 1);
  child.set(original);
  child.fill(0x20, original.length);
  current[segments.at(-1)!] = Buffer.from(child).toString("base64");
  return serializeMaterializedBoundaryFrame(base, new TextEncoder().encode(JSON.stringify(payload)));
}

function expectMaterializedFrameParsed(registrationId: string): void {
  const frameBytes = materializedFrame(registrationId);
  const envelope = JSON.parse(new TextDecoder().decode(frameBytes)) as { payloadBase64: string; decodedLength: number; payloadSha256: string };
  const payload = new Uint8Array(Buffer.from(envelope.payloadBase64, "base64"));
  const result = parseBootstrapV2ArtifactForParity(frameBytes);
  expect(result.tag).toBe("Parsed");
  if (result.tag !== "Parsed") return;
  expect(result.semanticAuthority).toBe(false);
  expect(result.artifact.resolvedRegistrationId).toBe(registrationId);
  expect(result.artifact.exactPayloadBytes).toEqual(payload);
  expect(result.artifact.exactPayloadBytes).toHaveLength(envelope.decodedLength);
  expect(result.artifact.exactPayloadSha256).toBe(envelope.payloadSha256);
}

function artifactManifestAllOfViolationFrame(): Uint8Array {
  const frame = JSON.parse(new TextDecoder().decode(materializedFrame("manifest-member.artifact-manifest"))) as Record<string, unknown>;
  const payload = JSON.parse(Buffer.from(frame.payloadBase64 as string, "base64").toString("utf8")) as { artifacts: Array<Record<string, unknown>> };
  payload.artifacts[0]!.kind = "invalid-artifact-kind";
  const payloadBytes = new TextEncoder().encode(JSON.stringify(payload));
  frame.payloadBase64 = Buffer.from(payloadBytes).toString("base64");
  frame.decodedLength = payloadBytes.length;
  frame.payloadSha256 = Bun.CryptoHasher.hash("sha256", payloadBytes, "hex");
  return new TextEncoder().encode(JSON.stringify(frame));
}

describe("normative cap coverage partition", () => {
  countedTest("is exhaustive, disjoint, and derived from normative cap arithmetic", () => {
    assertCoverageManifestBlockingSurfaces(capCoverage);
    expect(capCoverage.rowCount).toBe(105);
    expect(capCoverage.provenCount + capCoverage.deferredCount).toBe(105);
    expect(capCoverage.provenCount).toBe(55);
    expect(capCoverage.deferredCount).toBe(50);
    expect([...capCoverage.blockingSurfaceVocabulary].sort()).toEqual([
      "connection-accounting",
      "enclosing-cap-dominates",
      "epoch-aggregate",
      "filesystem-scan",
      "frame-envelope-metadata",
      "frame-version-migration",
      "non-parser-local-surface",
    ]);
    const normativeIds = normativeCaps.rows.map((row) => row.capId);
    const manifestIds = capCoverage.rows.map((row) => row.capId);
    expect(new Set(manifestIds).size).toBe(105);
    expect([...manifestIds].sort()).toEqual([...normativeIds].sort());
    const proven = capCoverage.rows.filter((row) => row.vectorStatus === "proven");
    const deferred = capCoverage.rows.filter((row) => row.vectorStatus === "deferred");
    expect(proven).toHaveLength(55);
    expect(deferred).toHaveLength(50);
    const deferredIds = new Set(deferred.map((row) => row.capId));
    expect(proven.every((row) => !deferredIds.has(row.capId))).toBe(true);
    for (const row of normativeCaps.rows) {
      const manifestRow = capCoverage.rows.find((candidate) => candidate.capId === row.capId)!;
      const expected = row.boundaryKind === "bytes"
        ? [row.inclusiveLimitBytes!, row.inclusiveLimitBytes! + 1]
        : [...(row.inclusiveCountRange!.minimum > 0 ? [row.inclusiveCountRange!.minimum - 1] : []), row.inclusiveCountRange!.minimum, row.inclusiveCountRange!.maximum, row.inclusiveCountRange!.maximum + 1];
      expect(manifestRow.boundaryValues).toEqual(expected);
      expect(manifestRow.boundaryKind).toBe(row.boundaryKind);
      expect(manifestRow.accountingDomain).toBe(row.accountingDomain);
      expect(manifestRow.proofMode).toBe(row.proofMode);
      if (manifestRow.vectorStatus === "proven") {
        expect(manifestRow.vectors).toHaveLength(2);
        expect(manifestRow.vectors[0]).toMatchObject({ observed: expected[row.boundaryKind === "bytes" ? 0 : row.inclusiveCountRange!.minimum > 0 ? 1 : 0], expectedDisposition: "WithinCap", expectedErrorCode: null });
        expect(manifestRow.vectors[1]).toMatchObject({ observed: expected.at(-1)!, expectedDisposition: "Rejected" });
        expect(manifestRow.blockingSurface).toBeUndefined();
      } else {
        expect(manifestRow.vectors).toHaveLength(0);
        expect(capCoverage.blockingSurfaceVocabulary).toContain(manifestRow.blockingSurface!);
        expect(manifestRow.blockingSurface).toBeDefined();
        expect(manifestRow.enclosingRoutes).toBeDefined();
        if (manifestRow.blockingSurface === "enclosing-cap-dominates") {
          expect(manifestRow.dominatingRoutes!.length).toBeGreaterThan(0);
          expect(manifestRow.dominanceEvidence).toEqual({ accountingDomain: row.accountingDomain, proofMode: row.proofMode });
        }
      }
    }
  });

  countedTest("rejects a deferred row with an unknown or missing blocking surface", () => {
    const unknown = structuredClone(capCoverage) as typeof capCoverage;
    const unknownRow = unknown.rows.find((row) => row.vectorStatus === "deferred")! as { blockingSurface?: string };
    unknownRow.blockingSurface = "not-a-surface";
    expect(() => assertCoverageManifestBlockingSurfaces(unknown)).toThrow("unknown blockingSurface");
    const missing = structuredClone(capCoverage) as typeof capCoverage;
    const missingRow = missing.rows.find((row) => row.vectorStatus === "deferred")! as { blockingSurface?: string };
    delete missingRow.blockingSurface;
    expect(() => assertCoverageManifestBlockingSurfaces(missing)).toThrow("missing blockingSurface");
  });
});

describe("materialized Bootstrap v2 frame parser parity", () => {
  for (const registrationId of parserDefectRegistrations) {
    countedTest(`accepts schema-valid frame ${registrationId}`, () => {
      expectMaterializedFrameParsed(registrationId);
    });
  }

  countedTest("agrees with every materialized JSON route", () => {
    expect(materializedFrameManifest.reachableJsonRouteCount).toBe(38);
    expect(materializedFrameManifest.frames).toHaveLength(38);
    for (const frame of materializedFrameManifest.frames) {
      expectMaterializedFrameParsed(frame.registrationId);
    }
  });

  countedTest("cap enforcement reports the resolved identity and measured value", () => {
    const catalog = JSON.parse(readFileSync(parserCatalogPath, "utf8")) as {
      readonly catalogRegistrations: { readonly registrations: readonly { readonly registrationId: string; readonly directCapId: string | null }[] };
      readonly capsCounts: { readonly rows: readonly { readonly capId: string; readonly inclusiveLimitBytes: number | null }[] };
    };
    const registrationById = new Map(catalog.catalogRegistrations.registrations.map((registration) => [registration.registrationId, registration]));
    const capById = new Map(catalog.capsCounts.rows.filter((row) => row.inclusiveLimitBytes !== null).map((row) => [row.capId, row.inclusiveLimitBytes!]));
    for (const frame of materializedFrameManifest.frames) {
      const frameBytes = materializedFrame(frame.registrationId);
      const envelope = JSON.parse(new TextDecoder().decode(frameBytes)) as { payloadBase64: string };
      const expectedObserved = Buffer.from(envelope.payloadBase64, "base64").byteLength;
      const parsed = parseBootstrapV2ArtifactForParity(frameBytes);
      expect(parsed.tag).toBe("Parsed");
      if (parsed.tag !== "Parsed") continue;
      const cap = enforceBootstrapV2CapForParity(parsed.artifact);
      expect(cap.tag).toBe("WithinCap");
      if (cap.tag !== "WithinCap") continue;
      const registration = registrationById.get(frame.registrationId)!;
      expect(cap.resolvedRegistrationId).toBe(frame.registrationId);
      expect(registration.directCapId).not.toBeNull();
      expect(cap.limit).toBe(capById.get(registration.directCapId!)!);
      expect(Number.isSafeInteger(cap.observed)).toBe(true);
      expect(cap.observed).toBe(expectedObserved);
      expect(cap.observed).toBeLessThanOrEqual(cap.limit!);
      expect(cap.semanticAuthority).toBe(false);
    }
  });

  countedTest("refuses a materializer-serialized payload at cap plus one", () => {
    const base = materializedFrame("manifest-member.artifact-manifest");
    const source = JSON.parse(new TextDecoder().decode(base)) as { payloadBase64: string };
    const original = new Uint8Array(Buffer.from(source.payloadBase64, "base64"));
    const limit = 524_288;
    const payload = new Uint8Array(limit + 1);
    payload.set(original);
    payload.fill(0x20, original.length);
    const over = serializeMaterializedBoundaryFrame(base, payload);
    const parsed = parseBootstrapV2ArtifactForParity(over);
    expect(parsed.tag).toBe("Parsed");
    if (parsed.tag !== "Parsed") return;
    const cap = enforceBootstrapV2CapForParity(parsed.artifact);
    expect(cap.tag).toBe("Rejected");
    if (cap.tag !== "Rejected") return;
    expect(cap.error).toEqual({ code: "FramePayloadLimitExceeded", path: "/payload", observed: limit + 1, limit });
  });

  countedTest("rejects eight named cap-plus-one vectors across decoded and validated proof modes", () => {
    const directVectors = [
      ["manifest-member.artifact-manifest", 524_288],
      ["manifest-member.checkout-record-set", 262_144],
      ["manifest-member.network-allowlist", 524_288],
      ["manifest-member.network-compiler-input", 524_288],
      ["manifest-member.network-forbidden", 524_288],
      ["manifest-member.release-manifest", 262_144],
      ["manifest-member.runtime-image-policy", 262_144],
      ["manifest-member.scenario-catalog", 262_144],
    ] as const;
    for (const [registrationId, limit] of directVectors) {
      const parsed = parseBootstrapV2ArtifactForParity(paddedMaterializedPayloadFrame(registrationId, limit));
      expect(parsed.tag, `${registrationId} did not parse at cap plus one`).toBe("Parsed");
      if (parsed.tag !== "Parsed") continue;
      const result = enforceBootstrapV2CapForParity(parsed.artifact);
      expect(result, `${registrationId} cap-plus-one vector survived`).toMatchObject({ tag: "Rejected", semanticAuthority: false });
      if (result.tag !== "Rejected") continue;
      expect(result.error).toMatchObject({ code: "FramePayloadLimitExceeded", path: "/payload", observed: limit + 1, limit });
    }
      const nested = parseBootstrapV2ArtifactForParity(paddedBase64NestedMaterializedFrame("manifest-member.campaign-provenance-admission", "/payloadBase64", 1_048_576));
    expect(nested.tag, "cap.inner.campaign-provenance-payload did not parse at cap plus one").toBe("Parsed");
    if (nested.tag !== "Parsed") return;
    const nestedResult = enforceBootstrapV2CapForParity(nested.artifact);
    expect(nestedResult.tag, "cap.inner.campaign-provenance-payload cap-plus-one vector survived").toBe("Rejected");
    if (nestedResult.tag !== "Rejected") return;
    expect(nestedResult.error).toMatchObject({ code: "EncodedInnerCapExceeded", path: "/payload", observed: 1_048_577, limit: 1_048_576 });
  });

  countedTest("rejects an artifact kind constrained by allOf", () => {
    expectArtifactError(artifactManifestAllOfViolationFrame(), "SchemaConstMismatch", "/payload");
  });
});


function canonicalJsonForTest(value: unknown): string {
  if (value === null || typeof value === "boolean" || typeof value === "number" || typeof value === "string") return JSON.stringify(value);
  if (Array.isArray(value)) return `[${value.map(canonicalJsonForTest).join(",")}]`;
  if (typeof value !== "object") throw new Error("test vector contains non-JSON data");
  const object = value as Record<string, unknown>;
  return `{${Object.keys(object).sort().map((key) => `${JSON.stringify(key)}:${canonicalJsonForTest(object[key])}`).join(",")}}`;
}

function canonicalBytesWrapperForTest(schemaId: string, value: unknown): Record<string, unknown> {
  const bytes = new TextEncoder().encode(canonicalJsonForTest(value));
  return {
    schemaVersion: "chaos.canonical-bytes/v2",
    schemaId,
    encoding: "CanonicalJson",
    bytesBase64: Buffer.from(bytes).toString("base64"),
    byteLength: bytes.length,
    sha256: Bun.CryptoHasher.hash("sha256", bytes, "hex"),
  };
}

function discriminatorMismatchFrame(): Uint8Array {
  const frame = JSON.parse(new TextDecoder().decode(materializedFrame("schema.credential-receive-released"))) as Record<string, unknown>;
  const payload = JSON.parse(Buffer.from(frame.payloadBase64 as string, "base64").toString("utf8")) as Record<string, unknown>;
  const action = JSON.parse(readFileSync(resolve(materializedFrameRoot, "fixtures/chaos-wire/bootstrap-v2-schema/admission-control-action-recipe.v2.valid.json"), "utf8")) as Record<string, unknown>;
  const proof = JSON.parse(readFileSync(resolve(materializedFrameRoot, "fixtures/chaos-wire/bootstrap-v2-schema/enrollment-role-proof-of-possession.v2.valid.json"), "utf8")) as Record<string, unknown>;
  action.evidence = canonicalBytesWrapperForTest("chaos.enrollment-role-proof-of-possession/v2", proof);
  const signedFrame = {
    schemaVersion: "chaos.admission-authority-signed-frame/v2",
    recordKind: "SubjectRevoked",
    signedRecipe: canonicalBytesWrapperForTest("chaos.admission-control-action-recipe/v2", action),
    signatures: [{
      keyId: "x",
      role: "AdmissionSigner",
      spkiDerBase64: "",
      spkiSha256: "0".repeat(64),
      algorithm: "Ed25519",
      signatureBase64: "",
    }],
  };
  const authorityRecord = payload.authorityRecord as Record<string, unknown>;
  authorityRecord.signedFrame = canonicalBytesWrapperForTest("chaos.admission-authority-signed-frame/v2", signedFrame);
  const payloadBytes = new TextEncoder().encode(canonicalJsonForTest(payload));
  frame.payloadBase64 = Buffer.from(payloadBytes).toString("base64");
  frame.decodedLength = payloadBytes.length;
  frame.payloadSha256 = Bun.CryptoHasher.hash("sha256", payloadBytes, "hex");
  return new TextEncoder().encode(JSON.stringify(frame));
}

describe("admission signed-frame discriminator", () => {
  countedTest("a valid action recipe with a conflicting signed-frame record kind reaches the discriminator", () => {
    expectArtifactError(discriminatorMismatchFrame(), "EncodedInnerDiscriminatorMismatch", "/payload");
  });
});


interface SchemaKeywordVector {
  readonly keyword: "anyOf" | "minProperties" | "propertyNames" | "maxProperties";
  readonly frame: Uint8Array;
  readonly code: BootstrapV2ParityErrorCode;
}

function rewrittenMaterializedFrame(registrationId: string, mutate: (payload: Record<string, unknown>) => void): Uint8Array {
  const frame = JSON.parse(new TextDecoder().decode(materializedFrame(registrationId))) as Record<string, unknown>;
  const payload = JSON.parse(Buffer.from(frame.payloadBase64 as string, "base64").toString("utf8")) as Record<string, unknown>;
  mutate(payload);
  const payloadBytes = new TextEncoder().encode(canonicalJsonForTest(payload));
  frame.payloadBase64 = Buffer.from(payloadBytes).toString("base64");
  frame.decodedLength = payloadBytes.length;
  frame.payloadSha256 = Bun.CryptoHasher.hash("sha256", payloadBytes, "hex");
  return new TextEncoder().encode(JSON.stringify(frame));
}

function schemaKeywordVectors(): readonly SchemaKeywordVector[] {
  return [
    {
      keyword: "anyOf",
      frame: rewrittenMaterializedFrame("schema.volume-enrollment-head-v1", (payload) => { payload.authorityReceipt = { bogusField: "not a StoreAppendReceipt" }; }),
      code: "SchemaTypeMismatch",
    },
    {
      keyword: "minProperties",
      frame: rewrittenMaterializedFrame("manifest-member.release-manifest", (payload) => { payload.valuesVariants = {}; }),
      code: "SchemaClosedShapeViolation",
    },
    {
      keyword: "propertyNames",
      frame: rewrittenMaterializedFrame("manifest-member.runtime-image-policy", (payload) => {
        const archiveMembers = payload.archiveMembers as Record<string, unknown>;
        const templates = archiveMembers.scenarioTemplates as Record<string, string>;
        delete templates.C01;
        templates.UnrecognizedScenario = "scenario-template";
      }),
      code: "SchemaEnumMismatch",
    },
    {
      keyword: "maxProperties",
      frame: rewrittenMaterializedFrame("manifest-member.runtime-image-policy", (payload) => {
        const archiveMembers = payload.archiveMembers as Record<string, unknown>;
        const templates = archiveMembers.scenarioTemplates as Record<string, string>;
        templates.UnrecognizedScenario = "scenario-template";
      }),
      // This schema pins minProperties and maxProperties to 23 while propertyNames
      // enumerates exactly 23 names. A 24th member must fail both checks, and the
      // enum code wins before the closed-shape code under minimum selection.
      code: "SchemaEnumMismatch",
    },
  ];
}

describe("Draft-07 keyword parity vectors", () => {
  for (const { keyword, frame, code } of schemaKeywordVectors()) {
    countedTest(`${keyword} rejects with its normalized error`, () => {
      expectArtifactError(frame, code, "/payload");
    });
  }
});

interface SchemaCatalogForReferenceIntegrity {
  readonly schemaDefinitions: { readonly rows: readonly { readonly schemaId: string; readonly draft07Schema: unknown }[] };
  readonly existingV1Bindings: { readonly rows: readonly { readonly bindingId: string; readonly schemaId: string; readonly repositoryPath: string }[] };
}

function isObjectForReferenceIntegrity(value: unknown): value is Record<string, unknown> {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}

function assertResolvableLocalReferences(schemaId: string, root: unknown): void {
  const visit = (node: unknown): void => {
    if (!isObjectForReferenceIntegrity(node)) {
      if (Array.isArray(node)) for (const entry of node) visit(entry);
      return;
    }
    const reference = node.$ref;
    if (typeof reference === "string") {
      const match = /^#\/(definitions|\$defs)\/([^/]+)$/.exec(reference);
      if (match === null) throw new Error(`${schemaId} contains unsupported $ref ${reference}`);
      const definitions = root as Record<string, unknown>;
      const container = definitions[match[1]!];
      if (!isObjectForReferenceIntegrity(container) || !Object.prototype.hasOwnProperty.call(container, match[2]!)) {
        throw new Error(`${schemaId} contains unresolved $ref ${reference}`);
      }
    }
    for (const entry of Object.values(node)) visit(entry);
  };
  visit(root);
}

describe("bound schema reference integrity", () => {
  const referenceCatalog = JSON.parse(readFileSync(parserCatalogPath, "utf8")) as SchemaCatalogForReferenceIntegrity;
  const embeddedBySchemaId = new Map<string, (typeof CHAOS_AIMOCK_BOOTSTRAP_V2_EXISTING_V1_BINDINGS)[number]>(
    CHAOS_AIMOCK_BOOTSTRAP_V2_EXISTING_V1_BINDINGS.map((binding) => [binding.schemaId, binding]),
  );
  const roots = [
    ...referenceCatalog.schemaDefinitions.rows.map((row) => [row.schemaId, row.draft07Schema] as const),
    ...referenceCatalog.existingV1Bindings.rows.map((row) => {
      const embedded = embeddedBySchemaId.get(row.schemaId);
      if (embedded === undefined) throw new Error(`missing embedded schema binding ${row.bindingId}`);
      return [row.schemaId, JSON.parse(embedded.content)] as const;
    }),
  ];

  countedTest("resolves every local reference in all 96 bound schema roots", () => {
    expect(roots).toHaveLength(96);
    for (const [schemaId, root] of roots) assertResolvableLocalReferences(schemaId, root);
    expect(CHAOS_AIMOCK_BOOTSTRAP_V2_EXISTING_V1_BINDINGS).toHaveLength(18);
    expect(new Set(CHAOS_AIMOCK_BOOTSTRAP_V2_EXISTING_V1_BINDINGS.map((binding) => binding.bindingId)).size).toBe(18);
    for (const binding of CHAOS_AIMOCK_BOOTSTRAP_V2_EXISTING_V1_BINDINGS) {
      expect(binding.content.length).toBeGreaterThan(0);
      expect(Bun.CryptoHasher.hash("sha256", new TextEncoder().encode(binding.content), "hex")).toBe(binding.rawFileSha256);
    }
  });

  countedTest("names an unresolved pointer as a schema-set defect", () => {
    const root = JSON.parse(JSON.stringify(roots.find(([schemaId]) => schemaId === "chaos.aimock-volume-enrollment-head/v1")![1])) as Record<string, unknown>;
    const properties = root.properties as Record<string, Record<string, unknown>>;
    const arms = properties.authorityReceipt!.anyOf as Array<Record<string, unknown>>;
    arms[0]!.$ref = "#/$defs/MissingStoreAppendReceipt";
    expect(() => assertResolvableLocalReferences("chaos.aimock-volume-enrollment-head/v1", root)).toThrow("chaos.aimock-volume-enrollment-head/v1 contains unresolved $ref #/$defs/MissingStoreAppendReceipt");
  });
});

const EXPECTED_TEST_COUNT = 105;
afterAll(() => {
  expect(registeredTestCount).toBe(EXPECTED_TEST_COUNT);
});
