import { describe, expect, test } from "bun:test";

import {
  estimateCanonicalFrameBytes,
  handleConnection,
  MAX_CANONICAL_FRAME_BYTES,
  providerIngressFields,
  type ByteSource,
  type Clock,
  type Forward,
  type HeaderPair,
  type IngressOutcome,
  type IngressRequest,
} from "../../src/chaos/aimock/production/listener/http-provider.js";
import { canonicalJson } from "../../src/chaos/durable.js";

// Expected reply bytes, spelled out literally so the oracle shares no code
// with the module under test.
const EMPTY_400 = "HTTP/1.1 400 Bad Request\r\nContent-Type: text/plain\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
const EMPTY_413 = "HTTP/1.1 413 Content Too Large\r\nContent-Type: text/plain\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
const EMPTY_414 = "HTTP/1.1 414 URI Too Long\r\nContent-Type: text/plain\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
const EMPTY_431 =
  "HTTP/1.1 431 Request Header Fields Too Large\r\nContent-Type: text/plain\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
const EMPTY_501 = "HTTP/1.1 501 Not Implemented\r\nContent-Type: text/plain\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
const PINNED_404_HEAD = "HTTP/1.1 404 Not Found\r\nContent-Type: text/plain\r\nContent-Length: 24\r\nConnection: close\r\n\r\n";
const PINNED_404 = `${PINNED_404_HEAD}chaos-aimock: Unmatched\n`;
const REJECTED_400_HEAD = "HTTP/1.1 400 Bad Request\r\nContent-Type: text/plain\r\nContent-Length: 23\r\nConnection: close\r\n\r\n";
const REJECTED_400 = `${REJECTED_400_HEAD}chaos-aimock: Rejected\n`;

// The fixed body used by the enumerated and field-layout rows.
const B = "ingress-body";

const FOUR_MIB = 4 * 1024 * 1024;
// A scripted read never waits longer than this in one call, so tests can see
// that a connection was still being read at a given time.
const POLL_MS = 100;
// A read starting past this time means the handler never gave up; the source
// throws so the test fails instead of hanging.
const HORIZON_MS = 60_000;

class ManualClock implements Clock {
  current = 0;

  now(): number {
    return this.current;
  }
}

type Arrival = { at: number; bytes: Uint8Array };

// Delivers each arrival at its scheduled time on the manual clock and reports
// "timeout" while nothing is due, advancing the clock as a real wait would.
class ScriptedSource implements ByteSource {
  readonly readStarts: number[] = [];
  private next = 0;

  constructor(
    private readonly clock: ManualClock,
    private readonly arrivals: readonly Arrival[],
  ) {}

  async read(timeoutMs: number): Promise<Uint8Array | "timeout" | "eof"> {
    this.readStarts.push(this.clock.current);
    if (!(timeoutMs > 0)) throw new Error(`read called with non-positive timeout ${timeoutMs}`);
    if (this.clock.current > HORIZON_MS) throw new Error("scripted source read past the test horizon");
    const stepEnd = this.clock.current + Math.min(timeoutMs, POLL_MS);
    const arrival = this.arrivals[this.next];
    if (arrival !== undefined && arrival.at <= stepEnd) {
      this.next += 1;
      this.clock.current = Math.max(this.clock.current, arrival.at);
      return arrival.bytes;
    }
    this.clock.current = stepEnd;
    return "timeout";
  }
}

function raw(text: string): Uint8Array {
  return new Uint8Array(Buffer.from(text, "latin1"));
}

function text(bytes: Uint8Array): string {
  return Buffer.from(bytes).toString("latin1");
}

function join(...parts: (string | Uint8Array)[]): Uint8Array {
  return new Uint8Array(Buffer.concat(parts.map((part) => (typeof part === "string" ? raw(part) : part))));
}

async function run(input: string | Uint8Array | readonly Arrival[], outcome: IngressOutcome = { tag: "Unmatched" }) {
  const clock = new ManualClock();
  const arrivals =
    typeof input === "string" ? [{ at: 0, bytes: raw(input) }] : input instanceof Uint8Array ? [{ at: 0, bytes: input }] : input;
  const source = new ScriptedSource(clock, arrivals);
  const calls: IngressRequest[] = [];
  const forward: Forward = async (request) => {
    calls.push(request);
    return outcome;
  };
  const result = await handleConnection(source, forward, clock);
  return { result, calls, clock, source, written: text(result.write) };
}

function expectRefused(outcome: Awaited<ReturnType<typeof run>>, expected: string): void {
  expect(outcome.written).toBe(expected);
  expect(outcome.calls).toHaveLength(0);
  expect(outcome.result.forwarded).toBe(false);
}

function sortPairs(pairs: HeaderPair[]): HeaderPair[] {
  return [...pairs].sort(([left], [right]) => (left < right ? -1 : left > right ? 1 : 0));
}

// Distinct header names matching [a-z0-9]{3}.
function threeCharNames(count: number): string[] {
  const alphabet = "abcdefghijklmnopqrstuvwxyz0123456789";
  const names: string[] = [];
  for (let index = 0; index < count; index += 1) {
    names.push(
      `${alphabet[Math.floor(index / 1296)]}${alphabet[Math.floor(index / 36) % 36]}${alphabet[index % 36]}`,
    );
  }
  return names;
}

const CHUNKED_HEAD = "POST /v1 HTTP/1.1\r\nHost: h\r\nTransfer-Encoding: chunked\r\n\r\n";
const E1_REQUEST = `POST /v1 HTTP/1.1\r\nHost: h\r\nX-A: v\r\nContent-Length: ${B.length}\r\n\r\n${B}`;

describe("S1-U1 rejection table", () => {
  const vectorValues = [...Array.from({ length: 7 }, () => "v".repeat(8192)), "v".repeat(8177)];
  const cases: { id: string; request: string | Uint8Array; expected: string }[] = [
    { id: "R1 malformed request line", request: "GET /v1 HTTP/1.1 extra\r\nHost: h\r\n\r\n", expected: EMPTY_400 },
    { id: "R1 HTTP/1.0 request line", request: "GET /v1 HTTP/1.0\r\nHost: h\r\n\r\n", expected: EMPTY_400 },
    { id: "R1 obs-fold", request: "GET /v1 HTTP/1.1\r\nX-A: v\r\n x-b: w\r\n\r\n", expected: EMPTY_400 },
    { id: "R1 header line without colon", request: "GET /v1 HTTP/1.1\r\nHost: h\r\nX-A v\r\n\r\n", expected: EMPTY_400 },
    { id: "R1 bare CR", request: "GET /v1 HTTP/1.1\r\nX-A: v\rw\r\n\r\n", expected: EMPTY_400 },
    { id: "R1 bare LF", request: "GET /v1 HTTP/1.1\r\nX-A: v\nX-B: w\r\n\r\n", expected: EMPTY_400 },
    { id: "R1 non-token method", request: "G@T /v1 HTTP/1.1\r\nHost: h\r\n\r\n", expected: EMPTY_400 },
    { id: "R1 non-hex chunk size", request: `${CHUNKED_HEAD}zz\r\nhello\r\n0\r\n\r\n`, expected: EMPTY_400 },
    { id: "R1 chunk data without CRLF", request: `${CHUNKED_HEAD}5\r\nhelloXX0\r\n\r\n`, expected: EMPTY_400 },
    { id: "R1 two X-A", request: "GET /v1 HTTP/1.1\r\nX-A: v\r\nX-A: w\r\n\r\n", expected: EMPTY_400 },
    {
      id: "R1 two identical Content-Length",
      request: "POST /v1 HTTP/1.1\r\nContent-Length: 2\r\nContent-Length: 2\r\n\r\nhi",
      expected: EMPTY_400,
    },
    { id: "R2 TRACE", request: "TRACE /v1 HTTP/1.1\r\nHost: h\r\n\r\n", expected: EMPTY_501 },
    { id: "R2 get", request: "get /v1 HTTP/1.1\r\nHost: h\r\n\r\n", expected: EMPTY_501 },
    { id: "R3 8193-byte target", request: `GET /${"a".repeat(8192)} HTTP/1.1\r\nHost: h\r\n\r\n`, expected: EMPTY_414 },
    { id: "R4 empty target", request: "GET  HTTP/1.1\r\nHost: h\r\n\r\n", expected: EMPTY_400 },
    { id: "R4 non-UTF-8 target", request: "GET /\xff HTTP/1.1\r\nHost: h\r\n\r\n", expected: EMPTY_400 },
    { id: "R4 absolute-form target", request: "GET http://h/v1 HTTP/1.1\r\nHost: h\r\n\r\n", expected: EMPTY_400 },
    { id: "R4 asterisk-form target", request: "OPTIONS * HTTP/1.1\r\nHost: h\r\n\r\n", expected: EMPTY_400 },
    { id: "R4 0x01 in target", request: "GET /\x01 HTTP/1.1\r\nHost: h\r\n\r\n", expected: EMPTY_400 },
    { id: "R4 0x7F in target", request: "GET /\x7f HTTP/1.1\r\nHost: h\r\n\r\n", expected: EMPTY_400 },
    { id: "R5 129-byte name", request: `GET /v1 HTTP/1.1\r\n${"a".repeat(129)}: v\r\n\r\n`, expected: EMPTY_431 },
    { id: "R5 8193-byte trimmed value", request: `GET /v1 HTTP/1.1\r\nX-A: ${"v".repeat(8193)}\r\n\r\n`, expected: EMPTY_431 },
    {
      id: "R5 65537-byte header vector",
      // Eight two-byte names plus values totalling 65,521 bytes: 16 + 65,521 = 65,537.
      request: `GET /v1 HTTP/1.1\r\n${vectorValues.map((value, index) => `h${index}: ${value}\r\n`).join("")}\r\n`,
      expected: EMPTY_431,
    },
    { id: "R6 non-UTF-8 value", request: "GET /v1 HTTP/1.1\r\nX-A: a\xffb\r\n\r\n", expected: EMPTY_400 },
    { id: "R6 0x00 in value", request: "GET /v1 HTTP/1.1\r\nX-A: a\x00b\r\n\r\n", expected: EMPTY_400 },
    { id: "R6 0x0B in value", request: "GET /v1 HTTP/1.1\r\nX-A: a\x0bb\r\n\r\n", expected: EMPTY_400 },
    { id: "R6 0x1F in value", request: "GET /v1 HTTP/1.1\r\nX-A: a\x1fb\r\n\r\n", expected: EMPTY_400 },
    { id: "R6 0x7F in value", request: "GET /v1 HTTP/1.1\r\nX-A: a\x7fb\r\n\r\n", expected: EMPTY_400 },
    {
      id: "R10 Content-Length with Transfer-Encoding",
      request: "POST /v1 HTTP/1.1\r\nContent-Length: 5\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\n\r\n",
      expected: EMPTY_400,
    },
    { id: "R10 Content-Length +42", request: "POST /v1 HTTP/1.1\r\nContent-Length: +42\r\n\r\n", expected: EMPTY_400 },
    { id: "R10 empty Content-Length", request: "POST /v1 HTTP/1.1\r\nContent-Length: \r\n\r\n", expected: EMPTY_400 },
    { id: "R10 Content-Length 4 2", request: "POST /v1 HTTP/1.1\r\nContent-Length: 4 2\r\n\r\n", expected: EMPTY_400 },
    {
      id: "R10 Transfer-Encoding gzip",
      request: "POST /v1 HTTP/1.1\r\nTransfer-Encoding: gzip\r\n\r\n5\r\nhello\r\n0\r\n\r\n",
      expected: EMPTY_400,
    },
    { id: "R-T trailer field", request: `${CHUNKED_HEAD}5\r\nhello\r\n0\r\nX-T: v\r\n\r\n`, expected: EMPTY_400 },
  ];

  for (const { id, request, expected } of cases) {
    test(`S1-U1 ${id}`, async () => {
      expectRefused(await run(request), expected);
    });
  }

  test("S1-U1 R8 Content-Length 4194305 before any body byte", async () => {
    const outcome = await run("POST /v1 HTTP/1.1\r\nHost: h\r\nContent-Length: 4194305\r\n\r\n");
    expectRefused(outcome, EMPTY_413);
    // Answered straight from the head: no second read waited for a body.
    expect(outcome.source.readStarts).toEqual([0]);
  });

  test("S1-U1 R9 chunked body past 4 MiB closes with no bytes", async () => {
    const request = join(CHUNKED_HEAD, "400000\r\n", new Uint8Array(FOUR_MIB).fill(0x61), "\r\n1\r\nx\r\n0\r\n\r\n");
    const outcome = await run(request);
    expectRefused(outcome, "");
  });
});

describe("S1-U2 and S1-U3 frame budget", () => {
  test("S1-U2 R11 fixture estimates 6418905 and is refused with 413", async () => {
    const names = threeCharNames(21_800);
    const body = new Uint8Array(3 * 1024 * 1024).fill(0x61);
    const fixture: IngressRequest = {
      method: "POST",
      rawTarget: "/",
      normalizedHeaders: sortPairs([...names.map((name): HeaderPair => [name, ""]), ["content-length", "3145728"]]),
      body,
    };
    const estimate = estimateCanonicalFrameBytes(fixture);
    expect(estimate).toBe(6_418_905);
    expect(estimate).toBeGreaterThanOrEqual(6_418_800);
    expect(estimate).toBeLessThanOrEqual(6_419_000);

    const request = join("POST / HTTP/1.1\r\n", names.map((name) => `${name}:\r\n`).join(""), "Content-Length: 3145728\r\n\r\n", body);
    expectRefused(await run(request), EMPTY_413);
  });

  // Builds a request whose estimate is MAX_CANONICAL_FRAME_BYTES + extra: a
  // 4 MiB body, enough empty three-character headers to come within 102
  // bytes of the budget, and an x-pad value that closes the gap exactly.
  function boundaryRequest(extra: number): { mirror: IngressRequest; bytes: Uint8Array } {
    const body = new Uint8Array(FOUR_MIB).fill(0x62);
    const build = (count: number, padLength: number): IngressRequest => ({
      method: "POST",
      rawTarget: "/",
      normalizedHeaders: sortPairs([
        ...threeCharNames(count).map((name): HeaderPair => [name, ""]),
        ["content-length", String(FOUR_MIB)],
        ["x-pad", "p".repeat(padLength)],
      ]),
      body,
    });
    const count = Math.floor((MAX_CANONICAL_FRAME_BYTES - estimateCanonicalFrameBytes(build(0, 0))) / 102);
    const padLength = MAX_CANONICAL_FRAME_BYTES - estimateCanonicalFrameBytes(build(count, 0)) + extra;
    expect(padLength).toBeGreaterThanOrEqual(0);
    expect(padLength).toBeLessThanOrEqual(8192);
    const mirror = build(count, padLength);
    expect(estimateCanonicalFrameBytes(mirror)).toBe(MAX_CANONICAL_FRAME_BYTES + extra);
    const head = mirror.normalizedHeaders.map(([name, value]) => `${name}: ${value}\r\n`).join("");
    return { mirror, bytes: join("POST / HTTP/1.1\r\n", head, "\r\n", body) };
  }

  test("S1-U3 estimate exactly 6291456 is forwarded", async () => {
    const { mirror, bytes } = boundaryRequest(0);
    const outcome = await run(bytes);
    expect(outcome.written).toBe(PINNED_404);
    expect(outcome.calls).toHaveLength(1);
    const forwarded = outcome.calls[0]!;
    expect(forwarded.normalizedHeaders).toEqual(mirror.normalizedHeaders);
    expect(forwarded.body.byteLength).toBe(FOUR_MIB);
    expect(estimateCanonicalFrameBytes(forwarded)).toBe(6_291_456);
  });

  test("S1-U3 estimate 6291457 is refused with 413", async () => {
    const { bytes } = boundaryRequest(1);
    expectRefused(await run(bytes), EMPTY_413);
  });
});

describe("S1-U4 outcome mapping", () => {
  const GET = "GET /v1 HTTP/1.1\r\nHost: h\r\n\r\n";
  const HEAD = "HEAD /v1 HTTP/1.1\r\nHost: h\r\n\r\n";

  test("S1-U4 Unmatched writes the pinned 404", async () => {
    const outcome = await run(GET, { tag: "Unmatched" });
    expect(outcome.written).toBe(PINNED_404);
    expect(outcome.result.forwarded).toBe(true);
    expect(outcome.calls).toHaveLength(1);
  });

  test("S1-U4 Rejected writes the body-bearing 400", async () => {
    const outcome = await run(GET, { tag: "Rejected" });
    expect(outcome.written).toBe(REJECTED_400);
    expect(outcome.result.forwarded).toBe(true);
    expect(outcome.calls).toHaveLength(1);
  });

  test("S1-U4 Error writes nothing after forwarding", async () => {
    const outcome = await run(GET, { tag: "Error" });
    expect(outcome.written).toBe("");
    expect(outcome.result.forwarded).toBe(true);
    expect(outcome.calls).toHaveLength(1);
  });

  test("S1-U4 a rejected forward rejects handleConnection with the same reason", async () => {
    const clock = new ManualClock();
    const source = new ScriptedSource(clock, [{ at: 0, bytes: raw(GET) }]);
    const reason = new Error("authority session lost");
    let calls = 0;
    const forward: Forward = async () => {
      calls += 1;
      throw reason;
    };
    let settled: unknown = "not settled";
    await handleConnection(source, forward, clock).then(
      (result) => {
        settled = result;
      },
      (error: unknown) => {
        settled = error;
      },
    );
    expect(settled).toBe(reason);
    expect(calls).toBe(1);
  });

  test("S1-U4 HEAD with Unmatched writes the 404 header block only", async () => {
    const outcome = await run(HEAD, { tag: "Unmatched" });
    expect(outcome.written).toBe(PINNED_404_HEAD);
    expect(outcome.written).toContain("\r\nContent-Length: 24\r\n");
    expect(outcome.written.endsWith("\r\n\r\n")).toBe(true);
    expect(outcome.calls).toHaveLength(1);
    expect(outcome.calls[0]!.method).toBe("HEAD");
  });

  test("S1-U4 HEAD with Rejected writes the 400 header block only", async () => {
    const outcome = await run(HEAD, { tag: "Rejected" });
    expect(outcome.written).toBe(REJECTED_400_HEAD);
    expect(outcome.written).toContain("\r\nContent-Length: 23\r\n");
    expect(outcome.written.endsWith("\r\n\r\n")).toBe(true);
    expect(outcome.calls).toHaveLength(1);
  });
});

describe("S1-U5 enumerated cases", () => {
  test("S1-U5 chunked body is de-chunked", async () => {
    const outcome = await run(`${CHUNKED_HEAD}5\r\ningre\r\n7\r\nss-body\r\n0\r\n\r\n`);
    expect(outcome.written).toBe(PINNED_404);
    expect(outcome.calls).toHaveLength(1);
    expect(text(outcome.calls[0]!.body)).toBe(B);
    expect(outcome.calls[0]!.normalizedHeaders).toEqual([
      ["host", "h"],
      ["transfer-encoding", "chunked"],
    ]);
  });

  test("S1-U5 chunk extensions are ignored", async () => {
    const outcome = await run(`${CHUNKED_HEAD}5;k=v\r\ningre\r\n7;k=v\r\nss-body\r\n0\r\n\r\n`);
    expect(outcome.written).toBe(PINNED_404);
    expect(outcome.calls).toHaveLength(1);
    expect(text(outcome.calls[0]!.body)).toBe(B);
    expect(outcome.calls[0]!.normalizedHeaders).toEqual([
      ["host", "h"],
      ["transfer-encoding", "chunked"],
    ]);
  });

  test("S1-U5 Expect 100-continue is forwarded and never answered with 100 Continue", async () => {
    const outcome = await run([
      { at: 0, bytes: raw(`POST /v1 HTTP/1.1\r\nHost: h\r\nExpect: 100-continue\r\nContent-Length: ${B.length}\r\n\r\n`) },
      { at: 1000, bytes: raw(B) },
    ]);
    expect(outcome.written).toBe(PINNED_404);
    expect(outcome.written).not.toContain("100 Continue");
    expect(outcome.calls).toHaveLength(1);
    expect(outcome.calls[0]!.normalizedHeaders).toEqual([
      ["content-length", String(B.length)],
      ["expect", "100-continue"],
      ["host", "h"],
    ]);
    expect(text(outcome.calls[0]!.body)).toBe(B);
  });

  test("S1-U5 a pipelined second request is never parsed or forwarded", async () => {
    const outcome = await run(`${E1_REQUEST}${E1_REQUEST}`);
    expect(outcome.written).toBe(PINNED_404);
    expect(outcome.calls).toHaveLength(1);
    expect(text(outcome.calls[0]!.body)).toBe(B);
  });

  test("S1-U5 a head split across two reads and a body in a third is one request", async () => {
    const outcome = await run([
      { at: 0, bytes: raw("POST /v1 HTTP/1.1\r\nHo") },
      { at: 10, bytes: raw(`st: h\r\nContent-Length: ${B.length}\r\n\r\n`) },
      { at: 20, bytes: raw(B) },
    ]);
    expect(outcome.written).toBe(PINNED_404);
    expect(outcome.calls).toHaveLength(1);
    expect(outcome.calls[0]!.normalizedHeaders).toEqual([
      ["content-length", String(B.length)],
      ["host", "h"],
    ]);
    expect(text(outcome.calls[0]!.body)).toBe(B);
  });
});

describe("S1-U6 normalization order", () => {
  test("S1-U6 (1) a value is trimmed before its length check", async () => {
    const value = "v".repeat(8192);
    const outcome = await run(`GET /v1 HTTP/1.1\r\nX-Big: \t ${value} \t\r\n\r\n`);
    expect(outcome.written).toBe(PINNED_404);
    expect(outcome.calls).toHaveLength(1);
    expect(outcome.calls[0]!.normalizedHeaders).toEqual([["x-big", value]]);
  });

  test("S1-U6 (2) Content-Length is trimmed before it is parsed", async () => {
    const outcome = await run("POST /v1 HTTP/1.1\r\nContent-Length: 5 \r\n\r\nhello");
    expect(outcome.written).toBe(PINNED_404);
    expect(outcome.calls).toHaveLength(1);
    expect(outcome.calls[0]!.normalizedHeaders).toEqual([["content-length", "5"]]);
    expect(text(outcome.calls[0]!.body)).toBe("hello");
  });

  test("S1-U6 (3) names differing only in case are duplicates", async () => {
    expectRefused(await run("GET /v1 HTTP/1.1\r\nX-A: v\r\nx-a: w\r\n\r\n"), EMPTY_400);
  });

  test("S1-U6 (4) Transfer-Encoding Chunked matches case-insensitively", async () => {
    const outcome = await run("POST /v1 HTTP/1.1\r\nTransfer-Encoding: Chunked\r\n\r\n5\r\ningre\r\n7\r\nss-body\r\n0\r\n\r\n");
    expect(outcome.written).toBe(PINNED_404);
    expect(outcome.calls).toHaveLength(1);
    expect(outcome.calls[0]!.normalizedHeaders).toEqual([["transfer-encoding", "Chunked"]]);
    expect(text(outcome.calls[0]!.body)).toBe(B);
  });

  test("S1-U6 (5) a mixed-case name is forwarded lower-cased", async () => {
    const outcome = await run("GET /v1 HTTP/1.1\r\nX-Mixed: v\r\n\r\n");
    expect(outcome.written).toBe(PINNED_404);
    expect(outcome.calls).toHaveLength(1);
    expect(outcome.calls[0]!.normalizedHeaders).toEqual([["x-mixed", "v"]]);
  });
});

describe("S1-U7 idle deadline", () => {
  const PARTIAL = `POST /v1 HTTP/1.1\r\nHost: h\r\nContent-Length: ${B.length}\r\n\r\ningress`;
  const REMAINDER = "-body";

  test("S1-U7 (a) no byte for 5000 ms closes with no reply", async () => {
    const outcome = await run([]);
    expectRefused(outcome, "");
    expect(outcome.clock.current).toBe(5000);
  });

  test("S1-U7 (b) a byte at 4900 ms re-arms the deadline", async () => {
    const outcome = await run([{ at: 4900, bytes: raw("P") }]);
    expectRefused(outcome, "");
    // Still reading 4900 ms after the byte, closed exactly 5000 ms after it.
    expect(outcome.source.readStarts).toContain(9800);
    expect(outcome.clock.current).toBe(9900);
  });

  test("S1-U7 (c) a remainder 4900 ms after the last byte is forwarded", async () => {
    const outcome = await run([
      { at: 0, bytes: raw(PARTIAL) },
      { at: 4900, bytes: raw(REMAINDER) },
    ]);
    expect(outcome.written).toBe(PINNED_404);
    expect(outcome.calls).toHaveLength(1);
    expect(text(outcome.calls[0]!.body)).toBe(B);
  });

  test("S1-U7 (c) a remainder after 5000 ms of silence is never forwarded", async () => {
    const atDeadline = await run([
      { at: 0, bytes: raw(PARTIAL) },
      { at: 5000, bytes: raw(REMAINDER) },
    ]);
    expectRefused(atDeadline, "");
    const pastDeadline = await run([
      { at: 0, bytes: raw(PARTIAL) },
      { at: 6000, bytes: raw(REMAINDER) },
    ]);
    expectRefused(pastDeadline, "");
    expect(pastDeadline.clock.current).toBe(5000);
  });
});

describe("S1-U8 provider ingress fields", () => {
  test("S1-U8 owned members serialize to the expected canonical JSON", async () => {
    const outcome = await run(E1_REQUEST);
    expect(outcome.written).toBe(PINNED_404);
    expect(outcome.calls).toHaveLength(1);
    const element = (name: string, value: string) =>
      `{"name":"${name}","schemaVersion":"chaos.aimock-provider-evidence/v1","tag":"ProviderHeader","value":"${value}"}`;
    const expected =
      '{"bodyByteLength":"12","bodyBytesBase64":"aW5ncmVzcy1ib2R5",' +
      '"bodySha256":"23548fc3c2f0c923555f6738803cca13cccf32bedf87bf2024a88b8ba7488f02","method":"POST",' +
      `"normalizedHeaders":[${element("content-length", "12")},${element("host", "h")},${element("x-a", "v")}],` +
      '"rawTarget":"/v1"}';
    expect(canonicalJson(providerIngressFields(outcome.calls[0]!))).toBe(expected);
  });
});
