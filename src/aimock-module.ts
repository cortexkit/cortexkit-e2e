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

import { LLMock } from "@copilotkit/aimock";

export interface ModuleMockHandle {
  baseUrl: string;
  /** Chat requests aimock actually served (per-turn anti-false-green markers). */
  servedChatTurns(): number;
  stop(): Promise<void>;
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
  const mock = new LLMock({ port: 0, logLevel: "silent" });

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
    mock.on(
      {
        predicate: (req) => {
          const last = lastMsg(req);
          if (last?.role !== "user") return false;
          const text = typeof last.content === "string" ? last.content : JSON.stringify(last.content ?? "");
          return text.includes(marker);
        },
      },
      { toolCalls: [{ id: callId, name: toolName, arguments: { filePath } }] },
    );
  });

  const url = await mock.start();
  return {
    baseUrl: `${url}/v1`,
    servedChatTurns: () =>
      mock.journal.getAll().filter((e) => e.path.includes("/chat/completions")).length,
    stop: () => mock.stop(),
  };
}
