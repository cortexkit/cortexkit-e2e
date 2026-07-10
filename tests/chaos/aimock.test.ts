import { afterEach, describe, expect, test } from "bun:test";
import { mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

import { ChaosAimock } from "../../src/chaos/aimock.js";
import { DurableJournal } from "../../src/chaos/durable.js";

const roots: string[] = [];
const mocks: ChaosAimock[] = [];

function requestBody(marker: string, stream = false, metadata?: Record<string, unknown>): string {
  return JSON.stringify({
    model: "mock-model",
    stream,
    metadata,
    messages: [{ role: "user", content: marker }],
    tools: [{ type: "function", function: { name: "read", parameters: { type: "object" } } }],
  });
}

async function post(
  mock: ChaosAimock,
  marker: string,
  stream = false,
  metadata?: Record<string, unknown>,
): Promise<Response> {
  return fetch(`${mock.url}/v1/chat/completions`, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: requestBody(marker, stream, metadata),
  });
}

async function start(marker: string): Promise<{ root: string; mock: ChaosAimock }> {
  const root = mkdtempSync(join(tmpdir(), "cke2e-chaos-aimock-"));
  roots.push(root);
  const mock = await ChaosAimock.start(root, marker, "/tmp/input.json");
  mocks.push(mock);
  return { root, mock };
}

afterEach(async () => {
  for (const mock of mocks.splice(0)) await mock.stop();
  for (const root of roots.splice(0)) rmSync(root, { recursive: true, force: true });
});

describe("chaos aimock", () => {
  test("service stop terminalizes an armed but unmatched episode", async () => {
    const { mock } = await start("shutdown-marker");
    mock.arm({ actionId: "shutdown", episode: 0, promptMarker: "shutdown-marker" });
    await mock.stop();
    expect(mock.state("shutdown", 0).state).toBe("Disarmed");
    expect(() => mock.arm({ actionId: "late", episode: 0, promptMarker: "shutdown-marker" })).toThrow("stopped");
  });

  test("rejects public operations that would skip the episode transition graph", async () => {
    const { root, mock } = await start("graph");
    mock.arm({ actionId: "graph-action", episode: 0, promptMarker: "graph" });
    expect(() => mock.release("graph-action", 0)).toThrow("expected Held");
    await expect(mock.abortBeforeDelivery("graph-action", 0, "invalid abort")).rejects.toThrow("expected Held");
    expect(mock.state("graph-action", 0)).toMatchObject({ state: "Armed" });
    expect(DurableJournal.read(join(root, "aimock", "aimock-episodes.jsonl")).map((record) => record.kind)).toEqual([
      "Armed",
    ]);
  });

  test("holds a non-stream response before any bytes and records the delivered bytes", async () => {
    const marker = "hold-release-marker";
    const { root, mock } = await start(marker);
    mock.arm({ actionId: "a1", episode: 0, promptMarker: marker });

    const responsePromise = post(mock, marker);
    await mock.waitHeld("a1", 0, 2_000);
    expect(mock.state("a1", 0)).toMatchObject({ state: "Held" });

    mock.release("a1", 0);
    const response = await responsePromise;
    expect(response.ok).toBe(true);
    expect(await response.text()).toContain("tool_calls");
    expect(mock.state("a1", 0)).toMatchObject({ state: "DeliveryComplete" });

    const traffic = DurableJournal.read(join(root, "aimock", "provider-traffic.jsonl"));
    const delivered = traffic.find((record) => record.kind === "ResponseDelivered");
    expect(delivered).toBeDefined();
    const responsePath = (delivered?.response as { path: string }).path;
    expect(readFileSync(join(root, responsePath)).byteLength).toBeGreaterThan(0);
  });

  test("never forwards a duplicate action match while the canonical handler is Held", async () => {
    const marker = "duplicate-marker";
    const { root, mock } = await start(marker);
    mock.arm({ actionId: "a2", episode: 0, promptMarker: marker });

    const canonical = post(mock, marker).catch((error) => error as Error);
    await mock.waitHeld("a2", 0, 2_000);
    const duplicate = await post(mock, marker, false, { attempt: 2, timestamp: Date.now() });
    expect(duplicate.status).toBe(409);
    expect(await duplicate.json()).toEqual({ error: "DuplicateRejected" });
    expect(mock.state("a2", 0)).toMatchObject({ state: "Held" });

    await mock.abortBeforeDelivery("a2", 0, "unit duplicate cleanup");
    await canonical;
    const kinds = DurableJournal.read(join(root, "aimock", "aimock-episodes.jsonl")).map((record) => record.kind);
    expect(kinds).toContain("DuplicateRejected");
    expect(
      DurableJournal.read(join(root, "aimock", "aimock-episodes.jsonl")).find(
        (record) => record.kind === "DuplicateRejected",
      ),
    ).toMatchObject({ rawDigestChanged: true });
    expect(kinds).toContain("AbortedBeforeDelivery");
    expect(kinds).not.toContain("DeliveryStarted");
  });

  test("streams only after release and reaches one delivery terminal", async () => {
    const marker = "stream-marker";
    const { root, mock } = await start(marker);
    mock.arm({ actionId: "a3", episode: 0, promptMarker: marker });

    const responsePromise = post(mock, marker, true);
    await mock.waitHeld("a3", 0, 2_000);
    mock.release("a3", 0);
    const response = await responsePromise;
    expect(response.ok).toBe(true);
    expect(await response.text()).toContain("data:");
    expect(mock.state("a3", 0)).toMatchObject({ state: "DeliveryComplete" });

    const terminals = DurableJournal.read(join(root, "aimock", "aimock-episodes.jsonl")).filter((record) =>
      ["DeliveryComplete", "DeliveryAmbiguous", "DeliveryFailedBeforeStart"].includes(record.kind),
    );
    expect(terminals).toHaveLength(1);
  });
});
