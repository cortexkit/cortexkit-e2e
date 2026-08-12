import { describe, expect, test } from "bun:test";

import { AbsoluteDeadline, fetchWithDeadline } from "../../src/chaos/bounded-network.ts";

// fetchWithDeadline retries connection-level failures, because a CDN closing the socket
// mid-handshake reddens a gate before any code under test runs. These tests exist to prove the
// retry did not soften the gate: a retry that outlived its deadline, swallowed a permanent error,
// or hid an HTTP status would each turn a real failure into a pass.

function transportError(code: string): Error {
  return Object.assign(new Error(`socket failure (${code})`), { code });
}

describe("fetchWithDeadline transport retry", () => {
  test("retries a transient transport failure and returns the eventual response", async () => {
    let attempts = 0;
    const deadline = new AbsoluteDeadline("retry succeeds", 5_000);
    try {
      const response = await fetchWithDeadline(
        () => {
          attempts += 1;
          if (attempts < 3) throw transportError("ECONNRESET");
          return Promise.resolve(new Response("payload"));
        },
        "https://example.invalid/asset",
        deadline,
      );
      expect(attempts).toBe(3);
      expect(await response.text()).toBe("payload");
    } finally {
      deadline.close();
    }
  });

  test("propagates a non-transport error on its first occurrence without retrying", async () => {
    let attempts = 0;
    const deadline = new AbsoluteDeadline("no retry on permanent", 5_000);
    try {
      await expect(
        fetchWithDeadline(
          () => {
            attempts += 1;
            throw new Error("certificate verification failed");
          },
          "https://example.invalid/asset",
          deadline,
        ),
      ).rejects.toThrow("certificate verification failed");
      expect(attempts).toBe(1);
    } finally {
      deadline.close();
    }
  });

  test("an aborted deadline stops further attempts even for a transient code", async () => {
    let attempts = 0;
    const deadline = new AbsoluteDeadline("deadline bounds retries", 5_000);
    try {
      await expect(
        fetchWithDeadline(
          () => {
            attempts += 1;
            deadline.abort(new Error("acquisition deadline exceeded"));
            throw transportError("ECONNRESET");
          },
          "https://example.invalid/asset",
          deadline,
        ),
      ).rejects.toThrow("acquisition deadline exceeded");
      expect(attempts).toBe(1);
    } finally {
      deadline.close();
    }
  });

  test("exhausting the attempts still fails rather than returning a partial result", async () => {
    let attempts = 0;
    const deadline = new AbsoluteDeadline("exhaustion fails closed", 5_000);
    try {
      await expect(
        fetchWithDeadline(
          () => {
            attempts += 1;
            throw transportError("ECONNRESET");
          },
          "https://example.invalid/asset",
          deadline,
        ),
      ).rejects.toThrow("socket failure (ECONNRESET)");
      expect(attempts).toBe(3);
    } finally {
      deadline.close();
    }
  });

  // An HTTP status is a response, not a transport failure: retrying one here would repeat requests
  // the callers' own assertSuccessfulResponse is responsible for judging, and would let a 500 cost
  // three attempts before the caller ever saw it.
  test("does not retry an HTTP error status, which is a response the caller judges", async () => {
    let attempts = 0;
    const deadline = new AbsoluteDeadline("http status is not transport", 5_000);
    try {
      const response = await fetchWithDeadline(
        () => {
          attempts += 1;
          return Promise.resolve(new Response("upstream unavailable", { status: 503 }));
        },
        "https://example.invalid/asset",
        deadline,
      );
      expect(attempts).toBe(1);
      expect(response.status).toBe(503);
    } finally {
      deadline.close();
    }
  });
});
