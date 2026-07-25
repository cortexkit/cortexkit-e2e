import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";

import { describe, expect, test } from "bun:test";
import Ajv, { type AnySchema } from "ajv";

import {
  BOOTSTRAP_V2_FRAME_MANIFEST_PATH,
  materializeBootstrapV2Frames,
} from "../../scripts/materialize-chaos-aimock-bootstrap-v2-frames.js";
import { parseBootstrapV2ArtifactForParity } from "../../src/chaos/aimock-bootstrap-v2-schema.js";

type JsonRecord = Record<string, unknown>;

function sha256(bytes: Uint8Array | string): string {
  return createHash("sha256").update(bytes).digest("hex");
}

function record(value: unknown, label: string): JsonRecord {
  if (value === null || typeof value !== "object" || Array.isArray(value)) throw new Error(`${label} must be an object`);
  return value as JsonRecord;
}

function json(path: string): JsonRecord {
  return record(JSON.parse(readFileSync(path, "utf8")), path);
}

function combinedDigest(outputs: ReadonlyMap<string, Uint8Array>): string {
  return sha256(
    [...outputs]
      .sort(([left], [right]) => left.localeCompare(right))
      .map(([path, bytes]) => `${path}\u0000${sha256(bytes)}\n`)
      .join(""),
  );
}

describe("Bootstrap-v2 frame materializer", () => {
  test("committed frames are fresh schema-derived BootstrapFrame wrappers", async () => {
    const materialization = await materializeBootstrapV2Frames();
    expect(materialization.frames).toHaveLength(38);
    expect(materialization.adverseFrames).toHaveLength(4);

    const frameValidator = new Ajv({ allErrors: true, strict: false }).compile(
      JSON.parse(readFileSync("src/chaos/schema/aimock-bootstrap-v2/bootstrap-frame.v2.schema.json", "utf8")) as AnySchema,
    );
    for (const frame of materialization.frames) {
      const bytes = new Uint8Array(readFileSync(frame.framePath));
      const wrapper = record(JSON.parse(new TextDecoder().decode(bytes)), frame.framePath);
      expect(frameValidator(wrapper), `${frame.framePath}: ${JSON.stringify(frameValidator.errors)}`).toBe(true);
      const payload = JSON.parse(Buffer.from(String(wrapper.payloadBase64), "base64").toString("utf8"));
      const payloadValidator = new Ajv({ allErrors: true, strict: false }).compile(frame.payloadSchema as unknown as AnySchema);
      expect(payloadValidator(payload), `${frame.schemaId}: ${JSON.stringify(payloadValidator.errors)}`).toBe(true);
      expect(Number(wrapper.decodedLength)).toBe(Buffer.from(String(wrapper.payloadBase64), "base64").byteLength);
      expect(String(wrapper.payloadSha256)).toBe(sha256(Buffer.from(String(wrapper.payloadBase64), "base64")));
      expect(bytes, frame.framePath).toEqual(frame.frameBytes);
    }
  }, { timeout: 30_000 });

  test("manifest hashes bind every checked-in frame and frozen static witness", () => {
    const manifest = json(BOOTSTRAP_V2_FRAME_MANIFEST_PATH);
    const frames = manifest.frames as Array<JsonRecord>;
    const staticWitnesses = manifest.handAuthoredPayloads as Array<JsonRecord>;
    expect(frames).toHaveLength(38);
    expect(staticWitnesses).toHaveLength(15);
    for (const row of [...frames, ...staticWitnesses]) {
      const path = String(row.framePath ?? row.path);
      const digest = String(row.frameSha256 ?? row.rawFileSha256);
      expect(sha256(readFileSync(path)), path).toBe(digest);
    }
    for (const witness of staticWitnesses) {
      const schemaId = String(witness.schemaId);
      const schemaPath = String(witness.pinnedSchemaPath);
      expect(sha256(readFileSync(schemaPath)), `${schemaId} pinned schema ${schemaPath}`).toBe(String(witness.pinnedSchemaRawFileSha256));
    }
  });

  test("every frozen static witness validates against its pinned schema", () => {
    const manifest = json(BOOTSTRAP_V2_FRAME_MANIFEST_PATH);
    const staticWitnesses = manifest.handAuthoredPayloads as Array<JsonRecord>;
    for (const witness of staticWitnesses) {
      const schemaId = String(witness.schemaId);
      const witnessPath = String(witness.path);
      const schemaPath = String(witness.pinnedSchemaPath);
      const validator = new Ajv({ allErrors: true, strict: false }).compile(
        JSON.parse(readFileSync(schemaPath, "utf8")) as AnySchema,
      );
      const valid = validator(JSON.parse(readFileSync(witnessPath, "utf8")));
      expect(valid, `${schemaId} witness ${witnessPath} violates ${schemaPath}: ${JSON.stringify(validator.errors)}`).toBe(true);
    }
  });

  test("every wrapper derivation cites the frozen BootstrapFrame schema", () => {
    const manifest = json(BOOTSTRAP_V2_FRAME_MANIFEST_PATH);
    expect(manifest.frameSchemaId).toBe("chaos.bootstrap-frame/v2");
    expect(manifest.frameSchemaSource).toBe(
      "docs/chaos-aimock-bootstrap-v2-normative/schema-definitions.v1.json#/rows/schemaId=chaos.bootstrap-frame/v2",
    );
    for (const row of manifest.frames as Array<JsonRecord>) {
      expect(row.wrapperDerivedFromSchemaId).toBe("chaos.bootstrap-frame/v2");
      expect(String(row.payloadSchemaSource)).toMatch(/^(?:docs\/chaos-aimock-bootstrap-v2-normative\/schema-definitions\.v1\.json#|src\/chaos\/schema\/)/);
    }
  });

  test("three independent materializations have the same output digest", async () => {
    const first = await materializeBootstrapV2Frames();
    const second = await materializeBootstrapV2Frames();
    const third = await materializeBootstrapV2Frames();
    const digests = [combinedDigest(first.outputs), combinedDigest(second.outputs), combinedDigest(third.outputs)];
    expect(new Set(digests)).toEqual(new Set([digests[0]!]));
  }, { timeout: 30_000 });

  test("adverse schema violations draw their recorded parser rejection", async () => {
    const materialization = await materializeBootstrapV2Frames();
    for (const adverse of materialization.adverseFrames) {
      const result = parseBootstrapV2ArtifactForParity(adverse.frameBytes);
      expect(result.tag, adverse.id).toBe("Rejected");
      if (result.tag === "Rejected") {
        expect(result.error).toEqual({ code: adverse.expectedErrorCode, path: adverse.expectedErrorPath });
      }
    }
  }, { timeout: 30_000 });
});
