import { createHash } from "node:crypto";
import { execFileSync } from "node:child_process";
import { readFile } from "node:fs/promises";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";

import { resolveCommit } from "./commit-aliases.js";

type JsonPrimitive = null | boolean | number | string;
type JsonValue = JsonPrimitive | JsonValue[] | { readonly [key: string]: JsonValue };

type Artifact = {
  readonly path: string;
  readonly oldBytes: Uint8Array;
  readonly newBytes: Uint8Array;
  readonly oldText: string;
  readonly newText: string;
  readonly oldSha256: string;
  readonly newSha256: string;
  readonly oldByteLength: number;
  readonly newByteLength: number;
};

type Replacement = {
  readonly label: string;
  readonly before: string;
  readonly after: string;
  readonly expectedOccurrences: number;
};

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const TEXT_ENCODER = new TextEncoder();
const TEXT_DECODER = new TextDecoder("utf-8", { fatal: true });
const BASE = resolveCommit("3290a309a20a47e82a02a13ffc37653cd9523c02");
const OLD_MODE = ["ExternalCanonical", "Profile"].join("");
const NEW_MODE = "OpaqueExternalBytes";

const CATALOG_INPUT_PATH = "docs/chaos-aimock-bootstrap-v2-normative/catalog-registrations.v1.json";
const SCHEMA_INPUT_PATH = "docs/chaos-aimock-bootstrap-v2-normative/schema-definitions.v1.json";
const NORMATIVE_INDEX_PATH = "docs/chaos-aimock-bootstrap-v2-normative/normative-index.v1.json";
const NATIVE_CATALOG_PATH = "native/chaos-wire/aimock-bootstrap-v2-schema-catalog.json";
const TYPESCRIPT_REGISTRY_PATH = "src/chaos/aimock-bootstrap-v2-schema-registry.generated.ts";
const RUST_REGISTRY_PATH = "native/chaos-wire/src/aimock_bootstrap_v2_registry.generated.rs";
const FOUNDATION_MANIFEST_PATH = "fixtures/chaos-wire/bootstrap-v2-contract-foundation-manifest.json";

function fail(message: string): never {
  throw new Error(`opaque-external-bytes rename proof failed: ${message}`);
}

function assert(condition: unknown, message: string): asserts condition {
  if (!condition) fail(message);
}

function sha256(bytes: Uint8Array | string): string {
  return createHash("sha256").update(bytes).digest("hex");
}

function canonicalJson(value: JsonValue): string {
  if (value === null || typeof value === "boolean" || typeof value === "number" || typeof value === "string") {
    const encoded = JSON.stringify(value);
    assert(encoded !== undefined, "JSON scalar is not serializable");
    return encoded;
  }
  if (Array.isArray(value)) return `[${value.map(canonicalJson).join(",")}]`;
  return `{${Object.keys(value).sort().map((key) => `${JSON.stringify(key)}:${canonicalJson(value[key]!)}`).join(",")}}`;
}

function object(value: JsonValue, label: string): { readonly [key: string]: JsonValue } {
  assert(value !== null && typeof value === "object" && !Array.isArray(value), `${label} must be an object`);
  return value;
}

function array(value: JsonValue | undefined, label: string): JsonValue[] {
  assert(Array.isArray(value), `${label} must be an array`);
  return value;
}

function string(value: JsonValue | undefined, label: string): string {
  assert(typeof value === "string", `${label} must be a string`);
  return value;
}

function countOccurrences(text: string, needle: string): number {
  assert(needle.length > 0, "replacement needle must not be empty");
  let count = 0;
  let offset = 0;
  while (true) {
    const index = text.indexOf(needle, offset);
    if (index === -1) return count;
    count += 1;
    offset = index + needle.length;
  }
}

function applyReplacements(path: string, text: string, replacements: readonly Replacement[]): string {
  let expected = text;
  for (const replacement of replacements) {
    assert(replacement.before !== replacement.after, `${path} replacement ${replacement.label} has identical values`);
    const occurrences = countOccurrences(expected, replacement.before);
    assert(
      occurrences === replacement.expectedOccurrences,
      `${path} replacement ${replacement.label} has ${occurrences} stale occurrences, expected ${replacement.expectedOccurrences}`,
    );
    expected = expected.replaceAll(replacement.before, replacement.after);
  }
  return expected;
}

function decodeUtf8(bytes: Uint8Array, label: string): string {
  try {
    return TEXT_DECODER.decode(bytes);
  } catch (error) {
    fail(`${label} is not valid UTF-8: ${(error as Error).message}`);
  }
}

function gitShow(path: string): Uint8Array {
  try {
    return new Uint8Array(execFileSync("git", ["show", `${BASE.resolved}:${path}`], { cwd: ROOT, maxBuffer: 4 * 1024 * 1024 }));
  } catch (error) {
    fail(`cannot read ${path} from ${BASE.label}: ${(error as Error).message}`);
  }
}

async function artifact(path: string): Promise<Artifact> {
  const [oldBytes, newBytes] = await Promise.all([Promise.resolve(gitShow(path)), readFile(resolve(ROOT, path))]);
  return {
    path,
    oldBytes,
    newBytes,
    oldText: decodeUtf8(oldBytes, `${path} at ${BASE.label}`),
    newText: decodeUtf8(newBytes, path),
    oldSha256: sha256(oldBytes),
    newSha256: sha256(newBytes),
    oldByteLength: oldBytes.byteLength,
    newByteLength: newBytes.byteLength,
  };
}

function bytesEqual(left: Uint8Array, right: Uint8Array): boolean {
  return left.byteLength === right.byteLength && left.every((byte, index) => byte === right[index]);
}

function verifyArtifact(artifactToVerify: Artifact, replacements: readonly Replacement[]): void {
  const expected = TEXT_ENCODER.encode(applyReplacements(artifactToVerify.path, artifactToVerify.oldText, replacements));
  assert(bytesEqual(expected, artifactToVerify.newBytes), `${artifactToVerify.path} differs outside the declared literal, digest, and byte-length replacements`);
  console.log(`${artifactToVerify.path}: byte-identical after declared replacements`);
  for (const replacement of replacements) {
    console.log(`  ${replacement.label}: ${replacement.before} -> ${replacement.after} (${replacement.expectedOccurrences})`);
  }
}

function canonicalDigestReplacement(label: string, artifactToHash: Artifact): Replacement {
  return {
    label,
    before: sha256(canonicalJson(JSON.parse(artifactToHash.oldText) as JsonValue)),
    after: sha256(canonicalJson(JSON.parse(artifactToHash.newText) as JsonValue)),
    expectedOccurrences: 1,
  };
}

function rawDigestReplacement(label: string, artifactToHash: Artifact): Replacement {
  return { label, before: artifactToHash.oldSha256, after: artifactToHash.newSha256, expectedOccurrences: 1 };
}

function manifestInputSetSha256(manifestText: string, label: string): string {
  const manifest = object(JSON.parse(manifestText) as JsonValue, label);
  const inputs = array(manifest.generatorInputs, `${label}.generatorInputs`);
  const declared = string(manifest.generatorInputSetSha256, `${label}.generatorInputSetSha256`);
  const calculated = sha256(canonicalJson(inputs));
  assert(declared === calculated, `${label}.generatorInputSetSha256 is not derived from generatorInputs`);
  return calculated;
}

function checkBaseIsAnAncestor(): void {
  try {
    execFileSync("git", ["merge-base", "--is-ancestor", BASE.resolved, "HEAD"], { cwd: ROOT, stdio: "ignore" });
  } catch {
    fail(`${BASE.label} is not an ancestor of HEAD`);
  }
}

async function main(): Promise<void> {
  checkBaseIsAnAncestor();

  const [catalogInput, schemaInput, normativeIndex, nativeCatalog, typescriptRegistry, rustRegistry, foundationManifest, generatorScript, normativeVerifier] = await Promise.all([
    artifact(CATALOG_INPUT_PATH),
    artifact(SCHEMA_INPUT_PATH),
    artifact(NORMATIVE_INDEX_PATH),
    artifact(NATIVE_CATALOG_PATH),
    artifact(TYPESCRIPT_REGISTRY_PATH),
    artifact(RUST_REGISTRY_PATH),
    artifact(FOUNDATION_MANIFEST_PATH),
    artifact("scripts/generate-chaos-aimock-bootstrap-v2-schemas.ts"),
    artifact("scripts/verify-chaos-aimock-bootstrap-v2-normative-inputs.ts"),
  ]);

  const pureModeReplacement = (expectedOccurrences: number): Replacement => ({
    label: "validation mode literal",
    before: OLD_MODE,
    after: NEW_MODE,
    expectedOccurrences,
  });

  // These inputs are edited by literal substitution, so this equality is definitional.
  verifyArtifact(catalogInput, [pureModeReplacement(4)]);
  verifyArtifact(schemaInput, [pureModeReplacement(5)]);

  const pureDigestReplacements = [
    rawDigestReplacement("catalog raw SHA-256", catalogInput),
    canonicalDigestReplacement("catalog RFC 8785 SHA-256", catalogInput),
    rawDigestReplacement("schema definitions raw SHA-256", schemaInput),
    canonicalDigestReplacement("schema definitions RFC 8785 SHA-256", schemaInput),
  ] as const;

  verifyArtifact(normativeIndex, pureDigestReplacements);

  assert(nativeCatalog.oldByteLength - nativeCatalog.newByteLength === 60, "native catalog must shrink by exactly 60 bytes");
  verifyArtifact(nativeCatalog, [pureModeReplacement(12), ...pureDigestReplacements]);

  const nativeCatalogDigestReplacement = rawDigestReplacement("native catalog SHA-256", nativeCatalog);
  const nativeCatalogLengthReplacement: Replacement = {
    label: "native catalog byte length",
    before: String(nativeCatalog.oldByteLength),
    after: String(nativeCatalog.newByteLength),
    expectedOccurrences: 1,
  };

  verifyArtifact(typescriptRegistry, [
    pureModeReplacement(15),
    ...pureDigestReplacements,
    nativeCatalogDigestReplacement,
    nativeCatalogLengthReplacement,
  ]);
  verifyArtifact(rustRegistry, [pureModeReplacement(3), nativeCatalogDigestReplacement, nativeCatalogLengthReplacement]);

  const normativeIndexDigestReplacement = rawDigestReplacement("normative index SHA-256", normativeIndex);
  const typescriptRegistryDigestReplacement = rawDigestReplacement("TypeScript registry SHA-256", typescriptRegistry);
  const rustRegistryDigestReplacement = rawDigestReplacement("Rust registry SHA-256", rustRegistry);
  const manifestInputSetReplacement: Replacement = {
    label: "generator input set SHA-256",
    before: manifestInputSetSha256(foundationManifest.oldText, "old foundation manifest"),
    after: manifestInputSetSha256(foundationManifest.newText, "new foundation manifest"),
    expectedOccurrences: 1,
  };

  verifyArtifact(foundationManifest, [
    rawDigestReplacement("catalog input SHA-256", catalogInput),
    rawDigestReplacement("schema definitions input SHA-256", schemaInput),
    normativeIndexDigestReplacement,
    nativeCatalogDigestReplacement,
    typescriptRegistryDigestReplacement,
    rustRegistryDigestReplacement,
    rawDigestReplacement("generator script input SHA-256", generatorScript),
    rawDigestReplacement("normative verifier input SHA-256", normativeVerifier),
    manifestInputSetReplacement,
  ]);
}

await main();
