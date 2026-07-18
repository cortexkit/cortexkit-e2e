import { afterEach, describe, expect, test } from "bun:test";
import { appendFileSync, existsSync, mkdtempSync, readFileSync, rmSync } from "node:fs";
import { createServer, request as httpRequest, ServerResponse } from "node:http";
import { connect } from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";

import {
  AIMOCK_PROVIDER_PATH,
  ChaosAimock,
  ChaosAimockStartupError,
  type ChaosAimockOptions,
} from "../../src/chaos/aimock.js";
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

async function start(marker: string, options: ChaosAimockOptions = {}): Promise<{ root: string; mock: ChaosAimock }> {
  const root = freshRoot();
  const mock = await ChaosAimock.start(root, marker, "/tmp/input.json", options);
  mocks.push(mock);
  return { root, mock };
}

function rawRequest(
  url: string,
  path: string,
  options: {
    method?: string;
    headers?: Record<string, string>;
    body?: string | Buffer;
    end?: boolean;
  } = {},
): Promise<{ status: number; body: string }> {
  const target = new URL(url);
  return new Promise((resolve, reject) => {
    let settled = false;
    const request = httpRequest(
      {
        hostname: target.hostname,
        port: target.port,
        path,
        method: options.method ?? "POST",
        headers: options.headers,
      },
      (response) => {
        const chunks: Buffer[] = [];
        response.on("data", (chunk) => chunks.push(Buffer.from(chunk)));
        response.once("end", () => {
          settled = true;
          request.destroy();
          resolve({ status: response.statusCode ?? 0, body: Buffer.concat(chunks).toString("utf8") });
        });
      },
    );
    request.once("error", (error) => {
      if (!settled) reject(error);
    });
    if (options.body !== undefined) request.write(options.body);
    if (options.end !== false) request.end();
  });
}

function literalTargetRequest(url: string, requestTarget: string): Promise<{ status: number; body: string }> {
  const target = new URL(url);
  return new Promise((resolve, reject) => {
    const chunks: Buffer[] = [];
    const socket = connect(Number(target.port), target.hostname, () => {
      socket.write(
        `POST ${requestTarget} HTTP/1.1\r\nHost: ${target.host}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n`,
      );
    });
    socket.on("data", (chunk) => chunks.push(Buffer.from(chunk)));
    socket.once("error", reject);
    socket.once("end", () => {
      const raw = Buffer.concat(chunks).toString("utf8");
      const status = Number(raw.match(/^HTTP\/1\.1 (\d{3})/)?.[1] ?? 0);
      resolve({ status, body: raw.split("\r\n\r\n", 2)[1] ?? "" });
    });
  });
}

function appendEpisodeHistory(
  root: string,
  marker: string,
  states: Array<[string, string | undefined, unknown?]>,
  expectedTarget?: unknown,
): void {
  const actionId = "replayed-action";
  const episode = 0;
  const actionIdentityDigest = sha256(canonicalJson({ actionId, episode, promptMarker: marker }));
  const journal = new DurableJournal(join(root, "aimock", "aimock-episodes.jsonl"));
  for (const state of states) {
    const [kind, previous, stateTarget] = state;
    journal.append(kind, {
      actionId,
      episode,
      promptMarker: marker,
      actionIdentityDigest,
      previous,
      requestDigest: kind === "Armed" ? undefined : "request-digest",
      expectedTarget: state.length === 3 ? stateTarget : expectedTarget,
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

  test("terminalizes every legal orphan once before bind and permits the next episode", async () => {
    const cases: Array<{
      orphan: string;
      terminal: string;
      history: Array<[string, string | undefined]>;
    }> = [
      { orphan: "Armed", terminal: "Disarmed", history: [["Armed", undefined]] },
      {
        orphan: "Matched",
        terminal: "Disarmed",
        history: [["Armed", undefined], ["Matched", "Armed"]],
      },
      {
        orphan: "HandlerEntered",
        terminal: "Disarmed",
        history: [["Armed", undefined], ["Matched", "Armed"], ["HandlerEntered", "Matched"]],
      },
      {
        orphan: "Held",
        terminal: "AbortedBeforeDelivery",
        history: [
          ["Armed", undefined],
          ["Matched", "Armed"],
          ["HandlerEntered", "Matched"],
          ["Held", "HandlerEntered"],
        ],
      },
      {
        orphan: "AbortAuthorized",
        terminal: "AbortedBeforeDelivery",
        history: [
          ["Armed", undefined],
          ["Matched", "Armed"],
          ["HandlerEntered", "Matched"],
          ["Held", "HandlerEntered"],
          ["AbortAuthorized", "Held"],
        ],
      },
      {
        orphan: "AbandonAuthorized",
        terminal: "Abandoned",
        history: [
          ["Armed", undefined],
          ["Matched", "Armed"],
          ["HandlerEntered", "Matched"],
          ["Held", "HandlerEntered"],
          ["AbandonAuthorized", "Held"],
        ],
      },
      {
        orphan: "Released",
        terminal: "DeliveryFailedBeforeStart",
        history: [
          ["Armed", undefined],
          ["Matched", "Armed"],
          ["HandlerEntered", "Matched"],
          ["Held", "HandlerEntered"],
          ["Released", "Held"],
        ],
      },
      {
        orphan: "DeliveryStarted",
        terminal: "DeliveryAmbiguous",
        history: [
          ["Armed", undefined],
          ["Matched", "Armed"],
          ["HandlerEntered", "Matched"],
          ["Held", "HandlerEntered"],
          ["Released", "Held"],
          ["DeliveryStarted", "Released"],
        ],
      },
    ];
    const terminalKinds = new Set([
      "DeliveryComplete",
      "Abandoned",
      "AbortedBeforeDelivery",
      "DeliveryAmbiguous",
      "DeliveryFailedBeforeStart",
      "Disarmed",
    ]);

    for (const entry of cases) {
      const marker = `orphan-${entry.orphan}`;
      const root = freshRoot();
      appendEpisodeHistory(root, marker, entry.history);
      const mock = await ChaosAimock.start(root, marker, "/tmp/input.json");
      mocks.push(mock);
      expect(mock.state("replayed-action", 0)).toMatchObject({ state: entry.terminal });
      const recovered = DurableJournal.read(join(root, "aimock", "aimock-episodes.jsonl"));
      const recoveryTerminals = recovered.filter(
        (record) => record.actionId === "replayed-action" && terminalKinds.has(record.kind),
      );
      expect(recoveryTerminals).toHaveLength(1);
      expect(recoveryTerminals[0]).toMatchObject({ kind: entry.terminal });
      expect(recovered.some((record) => record.kind === "DeliveryComplete")).toBe(false);
      await mock.stop();

      const restarted = await ChaosAimock.start(root, marker, "/tmp/input.json");
      mocks.push(restarted);
      const replayedAgain = DurableJournal.read(join(root, "aimock", "aimock-episodes.jsonl"));
      expect(
        replayedAgain.filter((record) => record.actionId === "replayed-action" && terminalKinds.has(record.kind)),
      ).toHaveLength(1);
      restarted.arm({ actionId: "rearmed-action", episode: 1, promptMarker: marker });
      expect(restarted.state("rearmed-action", 1)).toMatchObject({ state: "Armed" });
      await restarted.stop();
    }
  });

  test("replays complete identities with explicit null container evidence", async () => {
    const target = {
      pid: 42,
      startTicks: "123",
      executable: "/tmp/runner (deleted)",
      executableDevice: "0",
      executableInode: "456",
      executableSize: 1_024,
      executableSha256: "a".repeat(64),
      verifiedContainerId: null,
    };
    const root = freshRoot();
    appendEpisodeHistory(root, "null-target", [["Armed", undefined]], target);
    const raw = readFileSync(join(root, "aimock", "aimock-episodes.jsonl"), "utf8");
    expect(raw).toContain('"verifiedContainerId":null');

    const replayed = await ChaosAimock.start(root, "null-target", "/tmp/input.json");
    mocks.push(replayed);
    expect(replayed.state("replayed-action", 0)).toMatchObject({ state: "Disarmed", expectedTarget: target });
  });

  test("accepts canonical container strings and rejects incomplete or invalid journal identities", async () => {
    const target = {
      pid: 42,
      startTicks: "123",
      executable: "/tmp/runner (deleted)",
      executableDevice: "0",
      executableInode: "456",
      executableSize: 1_024,
      executableSha256: "a".repeat(64),
      verifiedContainerId: "containerd://" + "b".repeat(64),
    };
    const validRoot = freshRoot();
    appendEpisodeHistory(validRoot, "valid-target", [["Armed", undefined]], target);
    const valid = await ChaosAimock.start(validRoot, "valid-target", "/tmp/input.json");
    mocks.push(valid);
    expect(valid.state("replayed-action", 0)).toMatchObject({ state: "Disarmed", expectedTarget: target });

    const { verifiedContainerId: _, ...missingContainer } = target;
    const invalidTargets: Array<[string, unknown]> = [
      ["missing", missingContainer],
      ["undefined", { ...target, verifiedContainerId: undefined }],
      ["empty", { ...target, verifiedContainerId: "" }],
      ["sentinel", { ...target, verifiedContainerId: "host" }],
      ["null-string", { ...target, verifiedContainerId: "null" }],
      ["short", { ...target, verifiedContainerId: "docker://" + "c".repeat(63) }],
      ["uppercase", { ...target, verifiedContainerId: "docker://" + "C".repeat(64) }],
    ];
    for (const [name, invalidTarget] of invalidTargets) {
      const root = freshRoot();
      appendEpisodeHistory(root, `${name}-target`, [["Armed", undefined]], invalidTarget);
      await expect(ChaosAimock.start(root, `${name}-target`, "/tmp/input.json")).rejects.toThrow(
        name === "missing" || name === "undefined" ? "incomplete expectedTarget" : "invalid expectedTarget",
      );
    }
  });

  test("rejects null-to-string identity drift during replay", async () => {
    const nullTarget = {
      pid: 42,
      startTicks: "123",
      executable: "/tmp/runner",
      executableDevice: "0",
      executableInode: "456",
      executableSize: 1_024,
      executableSha256: "a".repeat(64),
      verifiedContainerId: null,
    };
    const stringTarget = { ...nullTarget, verifiedContainerId: "docker://" + "c".repeat(64) };
    const root = freshRoot();
    appendEpisodeHistory(root, "drift-target", [
      ["Armed", undefined, nullTarget],
      ["Matched", "Armed", stringTarget],
    ]);
    await expect(ChaosAimock.start(root, "drift-target", "/tmp/input.json")).rejects.toThrow(
      "episode identity drift",
    );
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

  test("bounds oversized and stalled inbound bodies before capture", async () => {
    const oversized = await start("oversized-request", { requestBodyMaxBytes: 64, requestBodyDeadlineMs: 100 });
    const oversizedResponse = await rawRequest(oversized.mock.url, AIMOCK_PROVIDER_PATH, {
      headers: { "content-type": "application/json" },
      body: Buffer.alloc(65, 0x61),
    });
    expect(oversizedResponse.status).toBe(413);
    expect(DurableJournal.read(join(oversized.root, "aimock", "provider-traffic.jsonl"))).toHaveLength(0);

    const stalled = await start("stalled-request", { requestBodyMaxBytes: 64, requestBodyDeadlineMs: 25 });
    const stalledResponse = await rawRequest(stalled.mock.url, AIMOCK_PROVIDER_PATH, {
      headers: { "content-type": "application/json" },
      body: "{",
      end: false,
    });
    expect(stalledResponse.status).toBe(408);
    expect(DurableJournal.read(join(stalled.root, "aimock", "provider-traffic.jsonl"))).toHaveLength(0);
  });

  test("rejects non-contract request targets without contacting an attacker or any upstream", async () => {
    let attackerRequests = 0;
    const attacker = createServer((_request, response) => {
      attackerRequests += 1;
      response.end("attacker");
    });
    await new Promise<void>((resolve) => attacker.listen(0, "127.0.0.1", resolve));
    const address = attacker.address();
    if (!address || typeof address === "string") throw new Error("attacker test server did not bind");
    const attackerUrl = `http://127.0.0.1:${address.port}`;
    let upstreamRequests = 0;
    const { root, mock } = await start("route-contract", {
      fetchImpl: async () => {
        upstreamRequests += 1;
        return new Response("unexpected");
      },
    });

    try {
      expect(mock.providerBaseUrl).toBe(`${mock.url}/v1`);
      const attempts = [
        await rawRequest(mock.url, "/chat/completions"),
        await rawRequest(mock.url, `${attackerUrl}${AIMOCK_PROVIDER_PATH}`),
        await rawRequest(mock.url, `//127.0.0.1:${address.port}${AIMOCK_PROVIDER_PATH}`),
        await literalTargetRequest(mock.url, "/v1/chat/../chat/completions"),
        await rawRequest(mock.url, `${AIMOCK_PROVIDER_PATH}?target=${encodeURIComponent(attackerUrl)}`),
        await rawRequest(mock.url, AIMOCK_PROVIDER_PATH, { method: "GET" }),
      ];
      expect(attempts.map((attempt) => attempt.status)).toEqual([404, 404, 404, 404, 404, 405]);
      expect(attackerRequests).toBe(0);
      expect(upstreamRequests).toBe(0);
      const rejections = DurableJournal.read(join(root, "aimock", "provider-traffic.jsonl"));
      expect(rejections).toHaveLength(6);
      expect(rejections.map((record) => record.reason)).toEqual(["target", "target", "target", "target", "target", "method"]);
      expect(rejections[0]).toMatchObject({
        kind: "IngressRejected",
        method: "POST",
        requestPath: "/chat/completions",
      });
    } finally {
      await new Promise<void>((resolve) => attacker.close(() => resolve()));
    }
  });

  test("forwards only safe headers to the fixed provider path", async () => {
    let observedUrl = "";
    let observedHeaders = new Headers();
    const { mock } = await start("header-contract", {
      fetchImpl: async (input, init) => {
        observedUrl = input instanceof Request ? input.url : input.toString();
        observedHeaders = new Headers(init?.headers);
        return new Response("ok", { status: 200, headers: { "content-type": "text/plain" } });
      },
    });
    const response = await rawRequest(mock.url, AIMOCK_PROVIDER_PATH, {
      headers: {
        "authorization": "Bearer caller-secret",
        "proxy-authorization": "Basic proxy-secret",
        "cookie": "session=caller-secret",
        "set-cookie": "credential=caller-secret",
        "x-api-key": "caller-secret",
        "connection": "close",
        "content-type": "application/json",
        "accept": "application/json",
      },
      body: requestBody("ordinary-prompt"),
    });

    expect(response.status).toBe(200);
    expect(new URL(observedUrl).pathname).toBe(AIMOCK_PROVIDER_PATH);
    expect(new URL(observedUrl).search).toBe("");
    expect([...observedHeaders.keys()].sort()).toEqual(["accept", "content-type"]);
    expect([...observedHeaders.values()].join(" ")).not.toContain("caller-secret");
  });

  test("caps an oversized upstream stream, captures only the cap, and terminalizes once", async () => {
    let canceled = false;
    const { root, mock } = await start("oversized-response", {
      upstreamResponseMaxBytes: 4,
      upstreamDeadlineMs: 1_000,
      fetchImpl: async () =>
        new Response(
          new ReadableStream<Uint8Array>({
            start(controller) {
              controller.enqueue(Buffer.from("abcdef"));
            },
            cancel() {
              canceled = true;
            },
          }),
          { status: 200, headers: { "content-type": "application/octet-stream" } },
        ),
    });
    mock.arm({ actionId: "oversized", episode: 0, promptMarker: "oversized-response" });
    const client = post(mock, "oversized-response").then((response) => response.text()).catch((error) => error);
    await mock.waitHeld("oversized", 0, 2_000);
    mock.release("oversized", 0);
    await client;

    expect(canceled).toBe(true);
    expect(mock.state("oversized", 0)).toMatchObject({ state: "DeliveryAmbiguous" });
    const traffic = DurableJournal.read(join(root, "aimock", "provider-traffic.jsonl"));
    const ambiguous = traffic.find((record) => record.kind === "ResponseAmbiguous");
    expect(ambiguous?.response).toMatchObject({ size: 4, outcome: "oversized" });
    const responsePath = (ambiguous?.response as { path: string }).path;
    expect(readFileSync(join(root, responsePath), "utf8")).toBe("abcd");
    const terminals = DurableJournal.read(join(root, "aimock", "aimock-episodes.jsonl")).filter((record) =>
      ["DeliveryComplete", "DeliveryAmbiguous", "DeliveryFailedBeforeStart"].includes(record.kind),
    );
    expect(terminals).toHaveLength(1);
  });

  test("cancels a stalled upstream body at the absolute deadline and retains its partial bytes", async () => {
    let canceled = false;
    const { root, mock } = await start("stalled-response", {
      upstreamResponseMaxBytes: 64,
      upstreamDeadlineMs: 30,
      fetchImpl: async () =>
        new Response(
          new ReadableStream<Uint8Array>({
            start(controller) {
              controller.enqueue(Buffer.from("partial"));
            },
            cancel() {
              canceled = true;
            },
          }),
          { status: 200, headers: { "content-type": "application/octet-stream" } },
        ),
    });
    mock.arm({ actionId: "stalled", episode: 0, promptMarker: "stalled-response" });
    const client = post(mock, "stalled-response").then((response) => response.text()).catch((error) => error);
    await mock.waitHeld("stalled", 0, 2_000);
    mock.release("stalled", 0);
    await client;

    expect(canceled).toBe(true);
    expect(mock.state("stalled", 0)).toMatchObject({ state: "DeliveryAmbiguous" });
    const traffic = DurableJournal.read(join(root, "aimock", "provider-traffic.jsonl"));
    const ambiguous = traffic.find((record) => record.kind === "ResponseAmbiguous");
    expect(ambiguous?.response).toMatchObject({ size: 7, outcome: "timeout" });
    const responsePath = (ambiguous?.response as { path: string }).path;
    expect(readFileSync(join(root, responsePath), "utf8")).toBe("partial");
    const terminals = DurableJournal.read(join(root, "aimock", "aimock-episodes.jsonl")).filter((record) =>
      ["DeliveryComplete", "DeliveryAmbiguous", "DeliveryFailedBeforeStart"].includes(record.kind),
    );
    expect(terminals).toHaveLength(1);
  });

  test("keeps the absolute deadline active through downstream finish", async () => {
    const prototype = ServerResponse.prototype as unknown as {
      end: (...args: unknown[]) => ServerResponse;
    };
    const originalEnd = prototype.end;
    let interceptedEnd = false;
    prototype.end = function(this: ServerResponse, ...args: unknown[]): ServerResponse {
      if (this.getHeader("x-chaos-stall-finish") === "yes") {
        interceptedEnd = true;
        return this;
      }
      return originalEnd.apply(this, args);
    };

    try {
      const { root, mock } = await start("stalled-finish", {
        upstreamResponseMaxBytes: 64,
        upstreamDeadlineMs: 30,
        fetchImpl: async () =>
          new Response("complete", {
            status: 200,
            headers: { "content-type": "text/plain", "x-chaos-stall-finish": "yes" },
          }),
      });
      mock.arm({ actionId: "stalled-finish", episode: 0, promptMarker: "stalled-finish" });
      const client = post(mock, "stalled-finish").then((response) => response.text()).catch((error) => error);
      await mock.waitHeld("stalled-finish", 0, 2_000);
      mock.release("stalled-finish", 0);
      await client;

      expect(interceptedEnd).toBe(true);
      expect(mock.state("stalled-finish", 0)).toMatchObject({ state: "DeliveryAmbiguous" });
      const traffic = DurableJournal.read(join(root, "aimock", "provider-traffic.jsonl"));
      const ambiguous = traffic.find((record) => record.kind === "ResponseAmbiguous");
      expect(ambiguous?.response).toMatchObject({ size: 8, outcome: "timeout" });
      const responsePath = (ambiguous?.response as { path: string }).path;
      expect(readFileSync(join(root, responsePath), "utf8")).toBe("complete");
    } finally {
      prototype.end = originalEnd;
    }
  });

  test("quarantines a torn episode journal before binding and preserves the corrupt bytes", async () => {
    const root = freshRoot();
    const marker = "torn-startup";
    appendEpisodeHistory(root, marker, [["Armed", undefined]]);
    const journalPath = join(root, "aimock", "aimock-episodes.jsonl");
    appendFileSync(journalPath, '{"seq":2');
    const corruptBytes = readFileSync(journalPath);

    await expect(ChaosAimock.start(root, marker, "/tmp/input.json")).rejects.toThrow(ChaosAimockStartupError);
    expect(readFileSync(journalPath)).toEqual(corruptBytes);
    const quarantinePath = join(root, "aimock", "startup-quarantine.json");
    expect(existsSync(quarantinePath)).toBe(true);
    expect(JSON.parse(readFileSync(quarantinePath, "utf8"))).toMatchObject({ status: "Quarantined" });
  });
});
