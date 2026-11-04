// aimock LLM driver for the Phase-4 module ship-gate (multi-turn lineage).
//
// Unlike the M2 single-turn mock, this scripts TWO episodes, each calling the real `read`
// tool then answering — so the multi-turn proof shows a SECOND episode (a drained queued
// submission) running a REAL tool through real aft, not just the queue mechanism.
//
// aimock is stateless: it matches each request independently. We disambiguate the two
// episodes by the user-message text (each episode's prompt carries a distinct marker), and
// the within-episode read→answer step by whether the request already carries a tool result.
// Match order matters (first match wins), so the more specific tool-result rules come first.

import { LLMock, type FixtureResponse } from "@copilotkit/aimock";

export interface UserTurnGate {
  /** Resolves when the request reaches the mock; rejects if released or stopped first. */
  held: Promise<void>;
  /** Release a held response, or cancel an armed gate if no request has reached it. */
  release(): void;
}

export interface ModuleMockHandle {
  baseUrl: string;
  /** Chat requests aimock actually served (per-turn anti-false-green markers). */
  servedChatTurns(): number;
  /**
   * Hold one first-step request for a configured episode marker.
   *
   * The gate is test-harness-only: it blocks the provider response after the request reaches
   * aimock, which makes the runner's active state observable without delaying production code.
   */
  holdNextUserTurn(marker: string): UserTurnGate;
  stop(): Promise<void>;
}

interface ArmedUserTurnGate {
  consumed: boolean;
  held: Promise<void>;
  resolveHeld(): void;
  rejectHeld(error: Error): void;
  release: Promise<void>;
  resolveRelease(): void;
  completed: Promise<void>;
  resolveCompleted(): void;
  released: boolean;
}

function deferred(): { promise: Promise<void>; resolve: () => void; reject: (error: Error) => void } {
  let resolve!: () => void;
  let reject!: (error: Error) => void;
  const promise = new Promise<void>((resolvePromise, rejectPromise) => {
    resolve = resolvePromise;
    reject = rejectPromise;
  });
  return { promise, resolve, reject };
}

/**
 * Boot an aimock that drives N episodes, each: read the file, then answer echoing the tool
 * output. `markers[i]` is a distinct substring the episode-i user prompt contains, so the
 * stateless mock routes each episode's turns correctly even though prior episodes' tool
 * results remain in history.
 */
export async function startMultiTurnReadMock(opts: {
  filePath?: string;
  toolName?: string;
  markers: string[];
}): Promise<ModuleMockHandle> {
  const toolName = opts.toolName ?? "read";
  const filePath = opts.filePath ?? "hello.txt";
  const configuredMarkers = new Set(opts.markers);
  // Keep a marker occupied from arming through the held response's completion.
  const activeGates = new Map<string, ArmedUserTurnGate>();
  const mock = new LLMock({ port: 0, logLevel: "silent" });

  const holdNextUserTurn = (marker: string): UserTurnGate => {
    if (!configuredMarkers.has(marker)) {
      throw new Error(`Cannot hold unknown module-mock marker: ${marker}`);
    }
    if (activeGates.has(marker)) {
      throw new Error(`A user-turn gate is already active for marker: ${marker}`);
    }

    const held = deferred();
    // A caller may abandon an armed gate before cleanup; keep that rejection handled internally
    // while preserving the original rejected promise for callers that await `held`.
    void held.promise.catch(() => undefined);
    const released = deferred();
    const completed = deferred();
    const gate: ArmedUserTurnGate = {
      consumed: false,
      held: held.promise,
      resolveHeld: held.resolve,
      rejectHeld: held.reject,
      release: released.promise,
      resolveRelease: released.resolve,
      completed: completed.promise,
      resolveCompleted: completed.resolve,
      released: false,
    };
    activeGates.set(marker, gate);

    return {
      held: gate.held,
      release: () => {
        if (gate.released) return;
        gate.released = true;
        gate.resolveRelease();
        // A failed send can be cleaned up before any provider request consumes the gate.
        // Free its marker now so that failure cannot leave the next test's turn blocked.
        if (!gate.consumed) {
          if (activeGates.get(marker) === gate) activeGates.delete(marker);
          gate.rejectHeld(new Error(`Module-mock gate released before ${marker}'s user-turn request reached the mock`));
        }
      },
    };
  };

  const releaseAllGates = async (): Promise<void> => {
    const completingResponses: Promise<void>[] = [];
    for (const [marker, gate] of activeGates) {
      if (!gate.consumed) {
        gate.rejectHeld(new Error(`Module-mock gate stopped before ${marker}'s user-turn request reached the mock`));
      } else {
        completingResponses.push(gate.completed);
      }
      if (!gate.released) {
        gate.released = true;
        gate.resolveRelease();
      }
    }
    activeGates.clear();
    // Let held response factories return before closing their HTTP connections.
    await Promise.all(completingResponses);
  };

  // The discriminator must work for an APPEND-EPISODE: a drained 2nd episode's request
  // carries the WHOLE prior conversation — including episode 1's tool result — so a coarse
  // `hasToolResult` is true even on episode 2's FIRST step, which would wrongly skip its tool
  // call. We instead key on the LAST message:
  //   - last message is a USER turn carrying this episode's marker → CALL the tool (the turn
  //     hasn't run its tool yet, regardless of prior episodes' results in history);
  //   - last message is a TOOL result for THIS episode's call id → ANSWER (echo the output).
  // Each episode tags its tool call id with the episode index so the answer rule binds to its
  // own result, never a prior episode's.
  opts.markers.forEach((marker, i) => {
    const callId = `call_read_ep${i}`;
    const lastMsg = (req: { messages?: Array<{ role?: string; content?: unknown; tool_call_id?: string }> }) =>
      [...(req.messages ?? [])].at(-1);

    // answer rule (more specific) — comes first: the last message is this episode's tool result.
    mock.on(
      { predicate: (req) => lastMsg(req)?.role === "tool" && lastMsg(req)?.tool_call_id === callId },
      (req) => {
        const last = lastMsg(req);
        const content = typeof last?.content === "string" ? last.content : "";
        return { content: `DONE[${marker}]: ${content}` };
      },
    );
    // call rule: the last message is a USER turn carrying this episode's marker.
    const toolCallResponse: FixtureResponse = {
      toolCalls: [{ id: callId, name: toolName, arguments: JSON.stringify({ filePath }) }],
    };
    mock.on(
      {
        predicate: (req) => {
          const last = lastMsg(req);
          if (last?.role !== "user") return false;
          const text = typeof last.content === "string" ? last.content : JSON.stringify(last.content ?? "");
          return text.includes(marker);
        },
      },
      async () => {
        const gate = activeGates.get(marker);
        if (gate && !gate.consumed) {
          // Mark before resolving `held`, so only this first request can consume the gate.
          gate.consumed = true;
          gate.resolveHeld();
          await gate.release;
          if (activeGates.get(marker) === gate) activeGates.delete(marker);
          gate.resolveCompleted();
        }
        return toolCallResponse;
      },
    );
  });

  const url = await mock.start();
  return {
    baseUrl: `${url}/v1`,
    servedChatTurns: () =>
      mock.journal.getAll().filter((e) => e.path.includes("/chat/completions")).length,
    holdNextUserTurn,
    stop: async () => {
      await releaseAllGates();
      await mock.stop();
    },
  };
}
