import { afterEach, describe, expect, test } from "bun:test";
import { mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

import { ChaosAimock } from "../../src/chaos/aimock.js";
import { canonicalJson, DurableJournal, sha256 } from "../../src/chaos/durable.js";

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

function freshRoot(): string {
  const root = mkdtempSync(join(tmpdir(), "cke2e-chaos-aimock-"));
  roots.push(root);
  return root;
}

async function start(marker: string): Promise<{ root: string; mock: ChaosAimock }> {
  const root = freshRoot();
  const mock = await ChaosAimock.start(root, marker, "/tmp/input.json");
  mocks.push(mock);
  return { root, mock };
}

function appendEpisodeHistory(root: string, marker: string, states: Array<[string, string | undefined]>): void {
  const actionId = "replayed-action";
  const episode = 0;
  const actionIdentityDigest = sha256(canonicalJson({ actionId, episode, promptMarker: marker }));
  const journal = new DurableJournal(join(root, "aimock", "aimock-episodes.jsonl"));
  for (const [kind, previous] of states) {
    journal.append(kind, {
      actionId,
      episode,
      promptMarker: marker,
      actionIdentityDigest,
      previous,
      requestDigest: kind === "Armed" ? undefined : "request-digest",
    });
  }
  journal.close();
}

afterEach(async () => {
  for (const mock of mocks.splice(0)) await mock.stop();
  for (const root of roots.splice(0)) rmSync(root, { recursive: true, force: true });
});

describe("chaos aimock", () => {
  test("replays terminal episodes across a real service stop and restart without redelivery", async () => {
    const marker = "restart-marker";
    const { root, mock } = await start(marker);
    mock.arm({ actionId: "restart-action", episode: 0, promptMarker: marker });
    await mock.stop();

    const restarted = await ChaosAimock.start(root, marker, "/tmp/input.json");
    mocks.push(restarted);
    expect(restarted.state("restart-action", 0)).toMatchObject({ state: "Disarmed" });
    expect(() => restarted.arm({ actionId: "restart-action", episode: 0, promptMarker: marker })).toThrow("duplicate");
    const response = await post(restarted, marker);
    expect(response.status).toBe(409);
    expect(DurableJournal.read(join(root, "aimock", "aimock-episodes.jsonl")).map((record) => record.kind)).not.toContain(
      "DeliveryStarted",
    );
  });

  test("durably closes an orphan DeliveryStarted before accepting traffic", async () => {
    const marker = "orphan-marker";
    const root = freshRoot();
    appendEpisodeHistory(root, marker, [
      ["Armed", undefined],
      ["Matched", "Armed"],
      ["HandlerEntered", "Matched"],
      ["Held", "HandlerEntered"],
      ["Released", "Held"],
      ["DeliveryStarted", "Released"],
    ]);

    const mock = await ChaosAimock.start(root, marker, "/tmp/input.json");
    mocks.push(mock);
    expect(mock.state("replayed-action", 0)).toMatchObject({ state: "DeliveryAmbiguous" });
    const beforeTraffic = DurableJournal.read(join(root, "aimock", "aimock-episodes.jsonl"));
    expect(beforeTraffic.at(-1)).toMatchObject({ kind: "DeliveryAmbiguous", previous: "DeliveryStarted" });

    const response = await post(mock, marker);
    expect(response.status).toBe(409);
    const states = DurableJournal.read(join(root, "aimock", "aimock-episodes.jsonl"));
    expect(states.filter((record) => record.kind === "DeliveryStarted")).toHaveLength(1);
    expect(states.filter((record) => record.kind === "DeliveryAmbiguous")).toHaveLength(1);
    expect(states.filter((record) => record.kind === "DeliveryComplete")).toHaveLength(0);
  });

  test("rejects duplicate and illegal durable histories", async () => {
    const duplicateRoot = freshRoot();
    appendEpisodeHistory(duplicateRoot, "duplicate-history", [
      ["Armed", undefined],
      ["Armed", undefined],
    ]);
    await expect(ChaosAimock.start(duplicateRoot, "duplicate-history", "/tmp/input.json")).rejects.toThrow(
      "duplicate Armed history",
    );

    const illegalRoot = freshRoot();
    appendEpisodeHistory(illegalRoot, "illegal-history", [
      ["Armed", undefined],
      ["DeliveryStarted", "Armed"],
    ]);
    await expect(ChaosAimock.start(illegalRoot, "illegal-history", "/tmp/input.json")).rejects.toThrow(
      "illegal replay transition",
    );
  });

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
